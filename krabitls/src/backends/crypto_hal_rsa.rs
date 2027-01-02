//! RSA signature verification on a `krabi-crypto-hal` machine.

use core::marker::PhantomData;

use krabi_crypto_hal::alg::{PublicExp, Sha256};
use krabi_crypto_hal::{Hash, ModExp};
use rsa::crypto_hal::{PublicKeyRef, verify_pss};
use subtle::ConstantTimeEq;

use super::RustCrypto;
use super::rsa_sig::RsaSig;
use crate::traits::cert::RsaCertSigAlg;
#[cfg(feature = "mldsa")]
use crate::traits::verify_provider::MlDsa;
#[cfg(feature = "ecdsa-certs")]
use crate::traits::verify_provider::{EcdsaP256, EcdsaP384};
use crate::traits::verify_provider::{
    Ed25519, Rsa, SigVerifierProvider, VerifyError, VerifyOn, VerifyProviderError,
    forward_verifiers,
};
use crate::traits::verify_strategy::{RsaKeyMaterial, VerifierKeyMaterial};

/// Octets of the widest modulus the enabled features accept.
const MAX_MODULUS_LEN: usize = if cfg!(feature = "rsa-4096") {
    512
} else if cfg!(feature = "rsa-3072") {
    384
} else {
    256
};

/// Backend `B` with RSA verification on the connection's machine: the
/// exponentiation, and the SHA-256 of the signed message and of the PSS
/// encoding. Every other algorithm is `B`'s.
///
/// Name it where [`RustCrypto`] would go as the verifier backend. `B`'s RSA
/// verifier is then never called, so with the built-in backend the software
/// exponentiation stays out of the image.
///
/// The machine has to do `ModExp<PublicExp>` as well as what a connection
/// asks of it.
///
/// A signature is verified while the handshake's transcript hash is open, so
/// the machine is asked for further hash states before that one is finished.
/// The verification itself holds one hash state at a time. A machine with a
/// single hash context has to save and restore it.
#[derive(Debug, Clone, Copy, Default)]
pub struct CryptoHalRsa<B = RustCrypto>(PhantomData<fn() -> B>);

impl<B> SigVerifierProvider<Rsa> for CryptoHalRsa<B> {
    type Verifier = CryptoHalRsaKey;

    fn prepare(pubkey: RsaKeyMaterial<'_>) -> Result<Self::Verifier, VerifyProviderError> {
        CryptoHalRsaKey::new(pubkey.modulus, pubkey.exponent).ok_or(VerifyProviderError)
    }
}

forward_verifiers!(
    CryptoHalRsa:
    Ed25519,
    #[cfg(feature = "ecdsa-certs")]
    EcdsaP256,
    #[cfg(feature = "ecdsa-certs")]
    EcdsaP384,
    #[cfg(feature = "mldsa")]
    MlDsa,
);

/// An RSA public key whose signatures the connection's machine verifies.
pub struct CryptoHalRsaKey {
    modulus: [u8; MAX_MODULUS_LEN],
    modulus_len: usize,
    exponent: u32,
}

impl CryptoHalRsaKey {
    /// `None` for a key `rsa` rejects, and for a modulus that is not 256
    /// octets with a non-zero first octet, or 128, 384 or 512 with the
    /// `rsa-1024`, `rsa-3072` or `rsa-4096` feature.
    fn new(modulus: &[u8], exponent: u32) -> Option<Self> {
        let accepted = modulus.len() == 256
            || (cfg!(feature = "rsa-1024") && modulus.len() == 128)
            || (cfg!(feature = "rsa-3072") && modulus.len() == 384)
            || (cfg!(feature = "rsa-4096") && modulus.len() == 512);
        if !accepted {
            return None;
        }
        let exponent_octets = exponent.to_be_bytes();
        let key = PublicKeyRef::new(modulus, &exponent_octets).ok()?;
        // `rsa` drops leading zero octets, so a short modulus padded to an
        // accepted width would be verified at its own size.
        if key.size() != modulus.len() {
            return None;
        }
        let mut held = [0u8; MAX_MODULUS_LEN];
        held.get_mut(..modulus.len())?.copy_from_slice(modulus);
        Some(Self {
            modulus: held,
            modulus_len: modulus.len(),
            exponent,
        })
    }

    fn modulus(&self) -> &[u8] {
        self.modulus.get(..self.modulus_len).unwrap_or(&[])
    }
}

impl VerifierKeyMaterial<RsaKeyMaterial<'_>> for CryptoHalRsaKey {
    fn matches(&self, candidate: RsaKeyMaterial<'_>) -> subtle::Choice {
        // The length is public; `ct_eq` on slices of different lengths is
        // already a constant 0.
        self.modulus().ct_eq(candidate.modulus) & self.exponent.ct_eq(&candidate.exponent)
    }
}

impl<H> VerifyOn<H, RsaSig<'_>> for CryptoHalRsaKey
where
    H: ModExp<PublicExp> + Hash<Sha256>,
{
    fn verify_on(&self, machine: &mut H, msg: &[u8], sig: &RsaSig<'_>) -> Result<(), VerifyError> {
        // A signature of the wrong length is refused without asking the
        // machine for anything.
        if sig.bytes.len() != self.modulus_len {
            return Err(VerifyError::BadSignature);
        }
        let mut hashed = [0u8; 32];
        machine
            .digest(msg, &mut hashed)
            .map_err(|_| VerifyError::Machine)?;
        let exponent = self.exponent.to_be_bytes();
        let key =
            PublicKeyRef::new(self.modulus(), &exponent).map_err(|_| VerifyError::BadSignature)?;
        let mut storage = [0u8; MAX_MODULUS_LEN];
        match sig.scheme {
            #[cfg(not(feature = "rsa_pss_only"))]
            RsaCertSigAlg::Pkcs1v15Sha256 => rsa::crypto_hal::verify_pkcs1v15::<Sha256, _>(
                machine,
                &key,
                &hashed,
                sig.bytes,
                &mut storage,
            ),
            // The salt is as long as the digest in `rsa_pss_rsae_sha256`.
            RsaCertSigAlg::PssSha256 => {
                verify_pss::<Sha256, _>(machine, &key, &hashed, sig.bytes, Some(32), &mut storage)
            }
        }
        .map_err(|e| match e {
            rsa::Error::Machine(_) => VerifyError::Machine,
            _ => VerifyError::BadSignature,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
