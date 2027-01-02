//! Ed25519 and ECDSA P-256 and P-384 signature verification on a
//! `krabi-crypto-hal` machine.

use core::marker::PhantomData;

#[cfg(feature = "ecdsa-certs")]
use krabi_crypto_hal::Hash;
use krabi_crypto_hal::alg::Ed25519 as HalEd25519;
#[cfg(feature = "ecdsa-certs")]
use krabi_crypto_hal::alg::{
    ByteArray, EcdsaP256 as HalEcdsaP256, EcdsaP384 as HalEcdsaP384, HashAlg, Sha256, Sha384,
    SigAlg,
};
use krabi_crypto_hal::{Verify, VerifyError as HalVerifyError};
use subtle::ConstantTimeEq;

use super::RustCrypto;
#[cfg(feature = "ecdsa-certs")]
use super::ecdsa_sig::{EcdsaDerSig, der_sig_to_p1363};
#[cfg(feature = "mldsa")]
use crate::traits::verify_provider::MlDsa;
#[cfg(feature = "rsa-certs")]
use crate::traits::verify_provider::Rsa;
#[cfg(feature = "ecdsa-certs")]
use crate::traits::verify_provider::{EcdsaP256, EcdsaP384};
use crate::traits::verify_provider::{
    Ed25519, SigVerifierProvider, VerifyError, VerifyOn, VerifyProviderError, forward_verifiers,
};
use crate::traits::verify_strategy::VerifierKeyMaterial;

/// The machine's answer as krabitls reports it.
fn verdict<E>(answer: Result<(), HalVerifyError<E>>) -> Result<(), VerifyError> {
    match answer {
        Ok(()) => Ok(()),
        Err(HalVerifyError::Invalid) => Err(VerifyError::BadSignature),
        Err(HalVerifyError::Machine(_)) => Err(VerifyError::Machine),
    }
}

/// Backend `B` with Ed25519 verification on the connection's machine. Every
/// other algorithm is `B`'s.
///
/// Name it where [`RustCrypto`] would go as the verifier backend. `B`'s
/// Ed25519 verifier is then never called, so with the built-in backend the
/// software verification stays out of the image.
///
/// The machine has to do `Verify<Ed25519>` as well as what a connection asks
/// of it. It hashes the message itself.
///
/// Which signatures count as valid is the machine's rule. RFC 8032 leaves
/// room on small-order keys, non-canonical points and the cofactor, and a
/// machine may be laxer there than the built-in verifier.
#[derive(Debug, Clone, Copy, Default)]
pub struct CryptoHalEd25519<B = RustCrypto>(PhantomData<fn() -> B>);

impl<B> SigVerifierProvider<Ed25519> for CryptoHalEd25519<B> {
    type Verifier = CryptoHalEd25519Key;

    fn prepare(pubkey: &[u8; 32]) -> Result<Self::Verifier, VerifyProviderError> {
        Ok(CryptoHalEd25519Key(*pubkey))
    }
}

forward_verifiers!(
    CryptoHalEd25519:
    #[cfg(feature = "ecdsa-certs")]
    EcdsaP256,
    #[cfg(feature = "ecdsa-certs")]
    EcdsaP384,
    #[cfg(feature = "rsa-certs")]
    Rsa,
    #[cfg(feature = "mldsa")]
    MlDsa,
);

/// An Ed25519 public key whose signatures the connection's machine verifies.
#[derive(Debug, Clone, Copy)]
pub struct CryptoHalEd25519Key([u8; 32]);

impl VerifierKeyMaterial<[u8; 32]> for CryptoHalEd25519Key {
    fn matches(&self, candidate: [u8; 32]) -> subtle::Choice {
        self.0.ct_eq(&candidate)
    }
}

impl<H: Verify<HalEd25519> + ?Sized> VerifyOn<H, [u8; 64]> for CryptoHalEd25519Key {
    fn verify_on(
        &self,
        machine: &mut H,
        msg: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), VerifyError> {
        verdict(Verify::<HalEd25519>::verify(
            machine, msg, &self.0, signature,
        ))
    }
}

/// Backend `B` with ECDSA P-256 verification on the connection's machine:
/// the SHA-256 of the signed message and the curve arithmetic. Every other
/// algorithm is `B`'s.
///
/// Name it where [`RustCrypto`] would go as the verifier backend. `B`'s
/// P-256 verifier is then never called, so with the built-in backend the
/// 256-bit curve arithmetic stays out of the image.
///
/// The machine has to do `Verify<EcdsaP256>` as well as what a connection
/// asks of it. The message is hashed while the handshake's transcript hash is
/// open, so the machine needs a second hash state.
#[cfg(feature = "ecdsa-certs")]
#[derive(Debug, Clone, Copy, Default)]
pub struct CryptoHalEcdsaP256<B = RustCrypto>(PhantomData<fn() -> B>);

#[cfg(feature = "ecdsa-certs")]
impl<B> SigVerifierProvider<EcdsaP256> for CryptoHalEcdsaP256<B> {
    type Verifier = CryptoHalEcdsaP256Key;

    fn prepare(pubkey: &[u8; 65]) -> Result<Self::Verifier, VerifyProviderError> {
        CryptoHalEcdsaP256Key::new(pubkey).ok_or(VerifyProviderError)
    }
}

#[cfg(feature = "ecdsa-certs")]
forward_verifiers!(
    CryptoHalEcdsaP256:
    Ed25519,
    EcdsaP384,
    #[cfg(feature = "rsa-certs")]
    Rsa,
    #[cfg(feature = "mldsa")]
    MlDsa,
);

/// The first octet of an uncompressed SEC1 point.
#[cfg(feature = "ecdsa-certs")]
const SEC1_UNCOMPRESSED: u8 = 0x04;

/// A P-256 public key whose signatures the connection's machine verifies.
#[cfg(feature = "ecdsa-certs")]
#[derive(Debug, Clone, Copy)]
pub struct CryptoHalEcdsaP256Key {
    x_y: [u8; 64],
}

#[cfg(feature = "ecdsa-certs")]
impl CryptoHalEcdsaP256Key {
    /// `None` for a point that is not in the uncompressed SEC1 form. Whether
    /// it is on the curve is the machine's check.
    fn new(sec1: &[u8; 65]) -> Option<Self> {
        Some(Self {
            x_y: uncompressed(sec1)?,
        })
    }
}

#[cfg(feature = "ecdsa-certs")]
impl VerifierKeyMaterial<[u8; 65]> for CryptoHalEcdsaP256Key {
    fn matches(&self, candidate: [u8; 65]) -> subtle::Choice {
        sec1_matches(&self.x_y, &candidate)
    }
}

#[cfg(feature = "ecdsa-certs")]
impl<H> VerifyOn<H, EcdsaDerSig<'_>> for CryptoHalEcdsaP256Key
where
    H: Verify<HalEcdsaP256> + Hash<Sha256> + ?Sized,
{
    fn verify_on(
        &self,
        machine: &mut H,
        msg: &[u8],
        signature: &EcdsaDerSig<'_>,
    ) -> Result<(), VerifyError> {
        verify_ecdsa_on::<HalEcdsaP256, Sha256, H>(machine, msg, signature, &self.x_y)
    }
}

/// Backend `B` with ECDSA P-384 verification on the connection's machine:
/// the SHA-384 of the signed message and the curve arithmetic. Every other
/// algorithm is `B`'s.
///
/// Name it where [`RustCrypto`] would go as the verifier backend, alone or
/// around [`CryptoHalEcdsaP256`]. `B`'s P-384 verifier is then never called,
/// so with the built-in backend the 384-bit curve arithmetic stays out of the
/// image.
///
/// The machine has to do `Verify<EcdsaP384>` and `Hash<Sha384>` as well as
/// what a connection asks of it. The message is hashed while the
/// handshake's SHA-256 transcript hash is open, so a machine whose one engine
/// does both algorithms needs to hold the two states at once.
#[cfg(feature = "ecdsa-certs")]
#[derive(Debug, Clone, Copy, Default)]
pub struct CryptoHalEcdsaP384<B = RustCrypto>(PhantomData<fn() -> B>);

#[cfg(feature = "ecdsa-certs")]
impl<B> SigVerifierProvider<EcdsaP384> for CryptoHalEcdsaP384<B> {
    type Verifier = CryptoHalEcdsaP384Key;

    fn prepare(pubkey: &[u8; 97]) -> Result<Self::Verifier, VerifyProviderError> {
        uncompressed(pubkey)
            .map(|x_y| CryptoHalEcdsaP384Key { x_y })
            .ok_or(VerifyProviderError)
    }
}

#[cfg(feature = "ecdsa-certs")]
forward_verifiers!(
    CryptoHalEcdsaP384:
    Ed25519,
    EcdsaP256,
    #[cfg(feature = "rsa-certs")]
    Rsa,
    #[cfg(feature = "mldsa")]
    MlDsa,
);

/// A P-384 public key whose signatures the connection's machine verifies.
#[cfg(feature = "ecdsa-certs")]
#[derive(Debug, Clone, Copy)]
pub struct CryptoHalEcdsaP384Key {
    x_y: [u8; 96],
}

#[cfg(feature = "ecdsa-certs")]
impl VerifierKeyMaterial<[u8; 97]> for CryptoHalEcdsaP384Key {
    fn matches(&self, candidate: [u8; 97]) -> subtle::Choice {
        sec1_matches(&self.x_y, &candidate)
    }
}

#[cfg(feature = "ecdsa-certs")]
impl<H> VerifyOn<H, EcdsaDerSig<'_>> for CryptoHalEcdsaP384Key
where
    H: Verify<HalEcdsaP384> + Hash<Sha384> + ?Sized,
{
    fn verify_on(
        &self,
        machine: &mut H,
        msg: &[u8],
        signature: &EcdsaDerSig<'_>,
    ) -> Result<(), VerifyError> {
        verify_ecdsa_on::<HalEcdsaP384, Sha384, H>(machine, msg, signature, &self.x_y)
    }
}

/// `x || y` of an uncompressed SEC1 point, or `None` for another form.
/// Whether it is on the curve is the machine's check.
#[cfg(feature = "ecdsa-certs")]
fn uncompressed<const N: usize>(sec1: &[u8]) -> Option<[u8; N]> {
    let (tag, x_y) = sec1.split_first()?;
    if *tag != SEC1_UNCOMPRESSED {
        return None;
    }
    x_y.try_into().ok()
}

#[cfg(feature = "ecdsa-certs")]
fn sec1_matches(x_y: &[u8], candidate: &[u8]) -> subtle::Choice {
    candidate[0].ct_eq(&SEC1_UNCOMPRESSED) & x_y.ct_eq(&candidate[1..])
}

/// Hashes `msg` with `D` and has the machine verify `signature` on it under
/// `x_y`.
#[cfg(feature = "ecdsa-certs")]
fn verify_ecdsa_on<S, D, H>(
    machine: &mut H,
    msg: &[u8],
    signature: &EcdsaDerSig<'_>,
    x_y: &S::PublicKey,
) -> Result<(), VerifyError>
where
    S: SigAlg<Input = D::Digest>,
    D: HashAlg,
    H: Verify<S> + Hash<D> + ?Sized,
{
    // A signature that does not decode is refused without asking the
    // machine for anything.
    let mut r_s = S::Signature::zeroed();
    der_sig_to_p1363(signature.as_der(), S::Signature::LEN / 2, r_s.as_mut())
        .map_err(|_| VerifyError::BadSignature)?;
    let mut hashed = D::Digest::zeroed();
    Hash::<D>::digest(machine, msg, &mut hashed).map_err(|_| VerifyError::Machine)?;
    verdict(Verify::<S>::verify(machine, &hashed, x_y, &r_s))
}

#[cfg(test)]
mod tests;
