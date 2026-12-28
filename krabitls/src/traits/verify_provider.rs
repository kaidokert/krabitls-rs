//! Unified per-algorithm signature-verification backend surface.
//!
//! One [`SigVerifierProvider`] per algorithm ([`SigAlgo`]) routes every cert /
//! CertificateVerify signature through the same prepare→`Verifier` shape, so
//! the verify stack threads a single [`VerifierBackend`] type param rather than
//! one provider param per algorithm.

use crate::traits::verify_strategy::VerifierKeyMaterial;
#[cfg(feature = "ecdsa")]
use core::marker::PhantomData;
use signature::Verifier;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("verifier backend rejected the public key material")]
pub struct VerifyProviderError;

/// An algorithm's borrowed signature / public-key / SPKI-cross-check material,
/// expressed as GATs so one backend can serve every algorithm.
pub trait SigAlgo {
    type Sig<'a>;
    type Pubkey<'a>: Copy;
    type KeyMat<'a>;
}

/// A backend that prepares a per-key verifier for algorithm `A`. The prepared
/// verifier is a standard [`signature::Verifier`] over `A::Sig` and exposes its
/// key material for the SPKI cross-check.
pub trait SigVerifierProvider<A: SigAlgo> {
    /// Whether this backend verifies `A`. A backend that does not sets this
    /// to `false`, uses [`Unsupported`] as its `Verifier` and returns an error
    /// from `prepare`.
    ///
    /// The ClientHello writers consult it for [`EcdsaP384`] only, leaving
    /// `ecdsa_secp384r1_sha384` out. The other schemes are offered whenever
    /// their Cargo feature is on, whatever this says.
    const SUPPORTED: bool = true;
    type Verifier: for<'a> Verifier<A::Sig<'a>> + for<'a> VerifierKeyMaterial<A::KeyMat<'a>>;
    fn prepare(pubkey: A::Pubkey<'_>) -> Result<Self::Verifier, VerifyProviderError>;
}

/// The `Verifier` of a backend that does not do an algorithm. It has no
/// values, so the code that would use one is not linked.
#[derive(Debug, Clone, Copy)]
pub enum Unsupported {}

impl<S> Verifier<S> for Unsupported {
    fn verify(&self, _: &[u8], _: &S) -> Result<(), signature::Error> {
        match *self {}
    }
}

impl<K> VerifierKeyMaterial<K> for Unsupported {
    fn matches(&self, _: K) -> subtle::Choice {
        match *self {}
    }
}

pub struct Ed25519;
impl SigAlgo for Ed25519 {
    type Sig<'a> = [u8; 64];
    type Pubkey<'a> = &'a [u8; 32];
    type KeyMat<'a> = [u8; 32];
}

#[cfg(feature = "rsa")]
pub struct Rsa;
#[cfg(feature = "rsa")]
impl SigAlgo for Rsa {
    type Sig<'a> = crate::backends::rsa_verify::RsaSig<'a>;
    type Pubkey<'a> = crate::traits::verify_strategy::RsaKeyMaterial<'a>;
    type KeyMat<'a> = crate::traits::verify_strategy::RsaKeyMaterial<'a>;
}

#[cfg(feature = "ecdsa")]
pub struct EcdsaP256;
#[cfg(feature = "ecdsa")]
impl SigAlgo for EcdsaP256 {
    type Sig<'a> = crate::backends::ecdsa_verify::EcdsaDerSig<'a>;
    type Pubkey<'a> = &'a [u8; 65];
    type KeyMat<'a> = [u8; 65];
}

#[cfg(feature = "ecdsa")]
pub struct EcdsaP384;
#[cfg(feature = "ecdsa")]
impl SigAlgo for EcdsaP384 {
    type Sig<'a> = crate::backends::ecdsa_verify::EcdsaDerSig<'a>;
    type Pubkey<'a> = &'a [u8; 97];
    type KeyMat<'a> = [u8; 97];
}

#[cfg(feature = "mldsa")]
pub struct MlDsa;
#[cfg(feature = "mldsa")]
impl SigAlgo for MlDsa {
    type Sig<'a> = crate::backends::mldsa_verify::MlDsaSig<'a>;
    type Pubkey<'a> = &'a [u8];
    type KeyMat<'a> = crate::traits::verify_strategy::MlDsaKeyMaterial<'a>;
}

// Per-feature gating lives in these empty helper traits so [`VerifierBackend`]'s
// supertrait list stays cfg-free.
#[cfg(feature = "rsa")]
pub trait MaybeRsaBackend: SigVerifierProvider<Rsa> {}
#[cfg(feature = "rsa")]
impl<T: SigVerifierProvider<Rsa>> MaybeRsaBackend for T {}
#[cfg(not(feature = "rsa"))]
pub trait MaybeRsaBackend {}
#[cfg(not(feature = "rsa"))]
impl<T> MaybeRsaBackend for T {}

#[cfg(feature = "ecdsa")]
pub trait MaybeEcdsaBackend:
    SigVerifierProvider<EcdsaP256> + SigVerifierProvider<EcdsaP384>
{
    /// Whether the ClientHello offers `ecdsa_secp384r1_sha384`.
    const OFFERS_ECDSA_P384: bool = <Self as SigVerifierProvider<EcdsaP384>>::SUPPORTED;
}
#[cfg(feature = "ecdsa")]
impl<T: SigVerifierProvider<EcdsaP256> + SigVerifierProvider<EcdsaP384>> MaybeEcdsaBackend for T {}
#[cfg(not(feature = "ecdsa"))]
pub trait MaybeEcdsaBackend {
    const OFFERS_ECDSA_P384: bool = false;
}
#[cfg(not(feature = "ecdsa"))]
impl<T> MaybeEcdsaBackend for T {}

/// Backend `B` without ECDSA P-384: every other algorithm is `B`'s, and a
/// P-384 key is refused when its verifier is prepared. With the built-in
/// backend this leaves the 384-bit arithmetic out of the image.
#[cfg(feature = "ecdsa")]
#[derive(Debug, Clone, Copy, Default)]
pub struct WithoutP384<B>(PhantomData<fn() -> B>);

#[cfg(feature = "ecdsa")]
impl<B> SigVerifierProvider<EcdsaP384> for WithoutP384<B> {
    const SUPPORTED: bool = false;
    type Verifier = Unsupported;

    fn prepare(_: &[u8; 97]) -> Result<Unsupported, VerifyProviderError> {
        Err(VerifyProviderError)
    }
}

macro_rules! without_p384_forwards {
    ($($(#[$cfg:meta])? $algo:ty),+ $(,)?) => {$(
        $(#[$cfg])?
        #[cfg(feature = "ecdsa")]
        impl<B: SigVerifierProvider<$algo>> SigVerifierProvider<$algo> for WithoutP384<B> {
            const SUPPORTED: bool = B::SUPPORTED;
            type Verifier = B::Verifier;

            fn prepare(
                pubkey: <$algo as SigAlgo>::Pubkey<'_>,
            ) -> Result<Self::Verifier, VerifyProviderError> {
                B::prepare(pubkey)
            }
        }
    )+};
}

without_p384_forwards!(
    Ed25519,
    EcdsaP256,
    #[cfg(feature = "rsa")]
    Rsa,
    #[cfg(feature = "mldsa")]
    MlDsa,
);

#[cfg(feature = "mldsa")]
pub trait MaybeMlDsaBackend: SigVerifierProvider<MlDsa> {}
#[cfg(feature = "mldsa")]
impl<T: SigVerifierProvider<MlDsa>> MaybeMlDsaBackend for T {}
#[cfg(not(feature = "mldsa"))]
pub trait MaybeMlDsaBackend {}
#[cfg(not(feature = "mldsa"))]
impl<T> MaybeMlDsaBackend for T {}

/// The single backend type the verify stack threads: one type param that
/// supplies a verifier for every algorithm at once. Ed25519 is mandatory; RSA,
/// ECDSA, and ML-DSA gate in via the `Maybe*` supertraits.
pub trait VerifierBackend:
    SigVerifierProvider<Ed25519> + MaybeRsaBackend + MaybeEcdsaBackend + MaybeMlDsaBackend
{
}
impl<T> VerifierBackend for T where
    T: SigVerifierProvider<Ed25519> + MaybeRsaBackend + MaybeEcdsaBackend + MaybeMlDsaBackend
{
}
