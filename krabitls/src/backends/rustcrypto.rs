//! The software backend on the RustCrypto crates.

use ::hkdf::Hkdf;
use digest::Digest;
use krabi_crypto_hal::{ErrorKind, Hash, HashParams, HashSnapshot, State, alg};
use sha2::Sha256;
#[cfg(feature = "mlkem")]
use zeroize::Zeroizing;

#[cfg(any(feature = "x25519-kx", feature = "p256-kx", feature = "mlkem"))]
use crate::traits::kx::{ClientShareBuf, KxError, KxGroup, SharedSecretBuf};
#[cfg(any(feature = "x25519-kx", feature = "p256-kx", feature = "mlkem"))]
use rand_core::TryCryptoRng;

#[cfg(feature = "ed25519")]
use crate::backends::ed25519_verify::PreparedEd25519;
#[cfg(not(feature = "ed25519"))]
use crate::traits::verify_provider::Unsupported;
use crate::traits::verify_provider::{Ed25519, SigVerifierProvider, VerifyProviderError};

/// The built-in software backend. As a [`Machine`](crate::traits::Machine)
/// it runs SHA-256 and HKDF on `sha2` and `hkdf`, and the record AEADs on
/// `aes-gcm` and `chacha20poly1305`.
///
/// It is also a `krabi-crypto-hal` machine for the public-key operations,
/// on the primitive crates' own software machines over the
/// `crate::bigint` carriers, each with the feature that pulls its crate:
///
/// - `ed25519`: `Verify`, `Sign` and `KeyExchange` for Ed25519 and X25519;
/// - `ecdsa`: `Verify` for ECDSA P-256 and P-384, and `Sign` for P-256;
/// - `ecdsa-certs`: SHA-384, which P-384 verification hashes with;
/// - `ecdsa` or `p256-kx`: `KeyExchange` for P-256;
/// - `rsa`: `ModExp` for public exponents and `Sign` for RSA-PSS at each
///   enabled width.
///
/// With `blinding`, key exchange and signing run the crates' masked modes.
#[derive(Clone, Copy, Debug, Default)]
pub struct RustCrypto;

impl krabi_crypto_hal::ErrorType for RustCrypto {
    type Error = krabi_crypto_hal::ErrorKind;
}

mod machine;

// ============================================================================
// Key-exchange groups
// ============================================================================

/// X25519 (0x001d), delegating to [`crate::backends::ecdhe_x25519::EcdheX25519`].
#[cfg(feature = "x25519-kx")]
pub struct X25519Group;

#[cfg(feature = "x25519-kx")]
impl<H: ?Sized> KxGroup<H> for X25519Group {
    const NAMED_GROUP: u16 = crate::consts::NAMED_GROUP_X25519;
    const CLIENT_SHARE_LEN: usize = crate::backends::ecdhe_x25519::X25519_SHARE_BYTES;
    const SHARED_SECRET_LEN: usize = crate::backends::ecdhe_x25519::X25519_SS_BYTES;
    type Secret = crate::backends::ecdhe_x25519::EcdheX25519;

    fn generate<R: TryCryptoRng + ?Sized>(
        _: &mut H,
        rng: &mut R,
    ) -> Result<(Self::Secret, ClientShareBuf), KxError> {
        let (secret, pubkey) =
            crate::backends::ecdhe_x25519::EcdheX25519::generate(rng).map_err(|_| KxError::Rng)?;
        let mut share = ClientShareBuf::new();
        share.extend_from_slice(&pubkey).map_err(|_| KxError::Rng)?;
        Ok((secret, share))
    }

    fn derive(
        _: &mut H,
        secret: Self::Secret,
        server_share: &[u8],
    ) -> Result<SharedSecretBuf, KxError> {
        let peer: &[u8; crate::backends::ecdhe_x25519::X25519_SHARE_BYTES] =
            server_share.try_into().map_err(|_| KxError::BadShare)?;
        let ss = secret.agree(peer).map_err(|_| KxError::BadShare)?;
        Ok(SharedSecretBuf::from_slice(ss.as_slice()))
    }
}

/// secp256r1 (0x0017), delegating to [`crate::backends::ecdhe::EcdheP256`].
#[cfg(feature = "p256-kx")]
pub struct P256Group;

#[cfg(feature = "p256-kx")]
impl<H: ?Sized> KxGroup<H> for P256Group {
    const NAMED_GROUP: u16 = crate::consts::NAMED_GROUP_SECP256R1;
    const CLIENT_SHARE_LEN: usize = crate::backends::ecdhe::P256_SHARE_BYTES;
    const SHARED_SECRET_LEN: usize = crate::backends::ecdhe::P256_SS_BYTES;
    type Secret = crate::backends::ecdhe::EcdheP256;

    fn generate<R: TryCryptoRng + ?Sized>(
        _: &mut H,
        rng: &mut R,
    ) -> Result<(Self::Secret, ClientShareBuf), KxError> {
        let (secret, sec1) =
            crate::backends::ecdhe::EcdheP256::generate(rng).map_err(|_| KxError::Rng)?;
        let mut share = ClientShareBuf::new();
        share.extend_from_slice(&sec1).map_err(|_| KxError::Rng)?;
        Ok((secret, share))
    }

    fn derive(
        _: &mut H,
        secret: Self::Secret,
        server_share: &[u8],
    ) -> Result<SharedSecretBuf, KxError> {
        let peer: &[u8; crate::backends::ecdhe::P256_SHARE_BYTES] =
            server_share.try_into().map_err(|_| KxError::BadShare)?;
        let ss = secret.agree(peer).map_err(|_| KxError::BadShare)?;
        Ok(SharedSecretBuf::from_slice(ss.as_slice()))
    }
}

/// X25519MLKEM768 hybrid (0x11ec) as one composite group. The secret bundles
/// the X25519 and ML-KEM ephemerals; `generate`/`derive` order the components
/// per draft-ietf-tls-ecdhe-mlkem (ML-KEM component first on the wire, ML-KEM
/// secret first in the IKM).
#[cfg(feature = "mlkem")]
pub struct X25519MlKem768Group;

#[cfg(feature = "mlkem")]
pub struct X25519MlKem768Secret {
    x25519: crate::backends::ecdhe_x25519::EcdheX25519,
    mlkem: crate::backends::mlkem::MlKem768,
}

// Both components clear themselves on drop, so the marker is sound.
#[cfg(feature = "mlkem")]
impl zeroize::ZeroizeOnDrop for X25519MlKem768Secret {}

#[cfg(feature = "mlkem")]
impl<H: ?Sized> KxGroup<H> for X25519MlKem768Group {
    const NAMED_GROUP: u16 = crate::consts::NAMED_GROUP_X25519MLKEM768;
    const CLIENT_SHARE_LEN: usize = crate::backends::mlkem::MLKEM768_EK_BYTES
        + crate::backends::ecdhe_x25519::X25519_SHARE_BYTES;
    const SHARED_SECRET_LEN: usize =
        crate::backends::mlkem::MLKEM768_SS_BYTES + crate::backends::ecdhe_x25519::X25519_SS_BYTES;
    type Secret = X25519MlKem768Secret;

    fn generate<R: TryCryptoRng + ?Sized>(
        _: &mut H,
        rng: &mut R,
    ) -> Result<(Self::Secret, ClientShareBuf), KxError> {
        // Draw the X25519 scalar before the ML-KEM keypair — the fixed order the
        // deterministic-RNG canned handshakes were captured against.
        let (x25519, x25519_pub) =
            crate::backends::ecdhe_x25519::EcdheX25519::generate(rng).map_err(|_| KxError::Rng)?;
        let (mlkem, ek) =
            crate::backends::mlkem::MlKem768::generate(rng).map_err(|_| KxError::Rng)?;
        let mut share = ClientShareBuf::new();
        share.extend_from_slice(&ek).map_err(|_| KxError::Rng)?;
        share
            .extend_from_slice(&x25519_pub)
            .map_err(|_| KxError::Rng)?;
        Ok((X25519MlKem768Secret { x25519, mlkem }, share))
    }

    fn derive(
        _: &mut H,
        secret: Self::Secret,
        server_share: &[u8],
    ) -> Result<SharedSecretBuf, KxError> {
        // Server share: ML-KEM ct ‖ X25519 pub.
        let (ct, x) = server_share
            .split_at_checked(crate::backends::mlkem::MLKEM768_CT_BYTES)
            .ok_or(KxError::BadShare)?;
        let ct: &[u8; crate::backends::mlkem::MLKEM768_CT_BYTES] =
            ct.try_into().map_err(|_| KxError::BadShare)?;
        let x: &[u8; crate::backends::ecdhe_x25519::X25519_SHARE_BYTES] =
            x.try_into().map_err(|_| KxError::BadShare)?;
        // Run X25519 agreement first: a low-order server point must abort before
        // ML-KEM decapsulation runs.
        let x25519_ss = secret.x25519.agree(x).map_err(|_| KxError::BadShare)?;
        let mlkem_ss = secret
            .mlkem
            .decapsulate(ct)
            .map_err(|_| KxError::BadShare)?;
        let mut ikm = Zeroizing::new(
            [0u8; crate::backends::mlkem::MLKEM768_SS_BYTES
                + crate::backends::ecdhe_x25519::X25519_SS_BYTES],
        );
        let split = crate::backends::mlkem::MLKEM768_SS_BYTES;
        ikm[..split].copy_from_slice(mlkem_ss.as_slice());
        ikm[split..].copy_from_slice(x25519_ss.as_slice());
        Ok(SharedSecretBuf::from_slice(ikm.as_slice()))
    }
}

impl<H: ?Sized> crate::traits::kx::KxBackend<H> for RustCrypto {
    #[cfg(feature = "x25519-kx")]
    type X25519 = X25519Group;
    #[cfg(all(feature = "x25519-group", not(feature = "x25519-kx")))]
    type X25519 = crate::traits::kx::NoGroup<{ crate::consts::NAMED_GROUP_X25519 }, 32, 32>;
    #[cfg(feature = "p256-kx")]
    type P256 = P256Group;
    #[cfg(all(feature = "p256-group", not(feature = "p256-kx")))]
    type P256 = crate::traits::kx::NoGroup<
        { crate::consts::NAMED_GROUP_SECP256R1 },
        { crate::consts::P256_SHARE_BYTES },
        32,
    >;
    #[cfg(feature = "mlkem")]
    type X25519MlKem768 = X25519MlKem768Group;
}

impl HashParams<alg::Sha256> for RustCrypto {
    type State = Sha256;
}

impl Hash<alg::Sha256> for RustCrypto {
    fn init(&mut self) -> Result<State<alg::Sha256, Sha256>, ErrorKind> {
        Ok(State::new(Sha256::new()))
    }

    fn update(
        &mut self,
        state: &mut State<alg::Sha256, Sha256>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        state.as_inner_mut().update(data);
        Ok(())
    }

    fn finalize(
        &mut self,
        state: State<alg::Sha256, Sha256>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        *out = state.into_inner().finalize().into();
        Ok(())
    }
}

impl HashSnapshot<alg::Sha256> for RustCrypto {
    fn snapshot(
        &mut self,
        state: &State<alg::Sha256, Sha256>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        *out = state.as_inner().clone().finalize().into();
        Ok(())
    }
}

#[cfg(feature = "ecdsa-certs")]
impl HashParams<alg::Sha384> for RustCrypto {
    type State = sha2::Sha384;
}

#[cfg(feature = "ecdsa-certs")]
impl Hash<alg::Sha384> for RustCrypto {
    #[inline]
    fn init(&mut self) -> Result<State<alg::Sha384, sha2::Sha384>, ErrorKind> {
        Ok(State::new(sha2::Sha384::new()))
    }

    #[inline]
    fn update(
        &mut self,
        state: &mut State<alg::Sha384, sha2::Sha384>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        state.as_inner_mut().update(data);
        Ok(())
    }

    #[inline]
    fn finalize(
        &mut self,
        state: State<alg::Sha384, sha2::Sha384>,
        out: &mut [u8; 48],
    ) -> Result<(), ErrorKind> {
        *out = state.into_inner().finalize().into();
        Ok(())
    }
}

soft_record_aeads!([] RustCrypto);

impl krabi_crypto_hal::Hkdf<alg::Sha256> for RustCrypto {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        *prk = Hkdf::<Sha256>::extract(Some(salt), ikm).0.into();
        Ok(())
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        Hkdf::<Sha256>::from_prk(prk)
            .map_err(|_| ErrorKind::InvalidInput)?
            .expand(info, out)
            .map_err(|_| ErrorKind::Length)
    }
}

// Despite the marker name, the Ed25519 verify wired here is `ed25519_heapless`
// (not from the RustCrypto org). Bundled with the default `RustCrypto` marker
// because that's the "pick the defaults" ergonomic entry point — pairing
// `TlsStream::connect` with the existing HKDF + AEAD impls.
#[cfg(feature = "ed25519")]
impl SigVerifierProvider<Ed25519> for RustCrypto {
    type Verifier = PreparedEd25519;

    #[inline]
    fn prepare(pubkey: &[u8; 32]) -> Result<Self::Verifier, VerifyProviderError> {
        Ok(PreparedEd25519::build(pubkey))
    }
}

#[cfg(not(feature = "ed25519"))]
impl SigVerifierProvider<Ed25519> for RustCrypto {
    const SUPPORTED: bool = false;
    type Verifier = Unsupported;

    fn prepare(_: &[u8; 32]) -> Result<Unsupported, VerifyProviderError> {
        Err(VerifyProviderError)
    }
}

// PSS vs PKCS#1-v1.5 is chosen from the sig's carried scheme, not the key.
#[cfg(feature = "rsa")]
impl SigVerifierProvider<crate::traits::verify_provider::Rsa> for RustCrypto {
    type Verifier = crate::backends::rsa_verify::RsaVerifierKey;

    fn prepare(
        pubkey: crate::traits::verify_strategy::RsaKeyMaterial<'_>,
    ) -> Result<Self::Verifier, VerifyProviderError> {
        crate::backends::rsa_verify::RsaVerifierKey::new(pubkey.modulus, pubkey.exponent)
            .map_err(|_| VerifyProviderError)
    }
}

#[cfg(all(feature = "rsa-certs", not(feature = "rsa")))]
impl SigVerifierProvider<crate::traits::verify_provider::Rsa> for RustCrypto {
    const SUPPORTED: bool = false;
    type Verifier = crate::traits::verify_provider::Unsupported;

    fn prepare(
        _: crate::traits::verify_strategy::RsaKeyMaterial<'_>,
    ) -> Result<Self::Verifier, VerifyProviderError> {
        Err(VerifyProviderError)
    }
}

#[cfg(feature = "ecdsa")]
impl SigVerifierProvider<crate::traits::verify_provider::EcdsaP256> for RustCrypto {
    type Verifier = crate::backends::ecdsa_verify::PreparedEcdsaP256;

    fn prepare(pubkey: &[u8; 65]) -> Result<Self::Verifier, VerifyProviderError> {
        Ok(crate::backends::ecdsa_verify::PreparedEcdsaP256(*pubkey))
    }
}

#[cfg(feature = "ecdsa")]
impl SigVerifierProvider<crate::traits::verify_provider::EcdsaP384> for RustCrypto {
    type Verifier = crate::backends::ecdsa_verify::PreparedEcdsaP384;

    fn prepare(pubkey: &[u8; 97]) -> Result<Self::Verifier, VerifyProviderError> {
        Ok(crate::backends::ecdsa_verify::PreparedEcdsaP384(*pubkey))
    }
}

#[cfg(all(feature = "ecdsa-certs", not(feature = "ecdsa")))]
impl SigVerifierProvider<crate::traits::verify_provider::EcdsaP256> for RustCrypto {
    const SUPPORTED: bool = false;
    type Verifier = crate::traits::verify_provider::Unsupported;

    fn prepare(_: &[u8; 65]) -> Result<Self::Verifier, VerifyProviderError> {
        Err(VerifyProviderError)
    }
}

#[cfg(all(feature = "ecdsa-certs", not(feature = "ecdsa")))]
impl SigVerifierProvider<crate::traits::verify_provider::EcdsaP384> for RustCrypto {
    const SUPPORTED: bool = false;
    type Verifier = crate::traits::verify_provider::Unsupported;

    fn prepare(_: &[u8; 97]) -> Result<Self::Verifier, VerifyProviderError> {
        Err(VerifyProviderError)
    }
}

#[cfg(feature = "mldsa")]
impl SigVerifierProvider<crate::traits::verify_provider::MlDsa> for RustCrypto {
    type Verifier = crate::backends::mldsa_verify::MlDsaVerifierKey;

    fn prepare(pubkey: &[u8]) -> Result<Self::Verifier, VerifyProviderError> {
        crate::backends::mldsa_verify::MlDsaVerifierKey::new(pubkey)
            .map_err(|_| VerifyProviderError)
    }
}
