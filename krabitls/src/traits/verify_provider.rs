//! Unified per-algorithm signature-verification backend surface.
//!
//! One [`SigVerifierProvider`] per algorithm ([`SigAlgo`]) routes every cert /
//! CertificateVerify signature through the same prepare→`Verifier` shape, so
//! the verify stack threads a single [`VerifierBackend`] type param rather than
//! one provider param per algorithm.

use crate::traits::verify_strategy::VerifierKeyMaterial;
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
    /// The ClientHello writers consult it for [`Ed25519`] and [`EcdsaP384`],
    /// leaving that scheme out of `signature_algorithms`. The other schemes
    /// are offered whenever their Cargo feature is on, whatever this says.
    const SUPPORTED: bool = true;
    type Verifier: for<'a> Verifier<A::Sig<'a>> + for<'a> VerifierKeyMaterial<A::KeyMat<'a>>;
    fn prepare(pubkey: A::Pubkey<'_>) -> Result<Self::Verifier, VerifyProviderError>;
}

/// The `Verifier` of a backend that does not verify an algorithm. It has no
/// values, so no verification code is generated for it.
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

/// Backend `B` without Ed25519: every other algorithm is `B`'s, and an
/// Ed25519 key is refused when its verifier is prepared. With the built-in
/// backend, the Ed25519 verifier is not instantiated.
///
/// Code shared with other features stays linked: X25519 key exchange keeps
/// the Curve25519 field arithmetic, P-384 keeps SHA-512's compression
/// function for SHA-384, and an Ed25519 client certificate keeps the signer.
#[derive(Debug, Clone, Copy, Default)]
pub struct WithoutEd25519<B>(PhantomData<fn() -> B>);

impl<B> SigVerifierProvider<Ed25519> for WithoutEd25519<B> {
    const SUPPORTED: bool = false;
    type Verifier = Unsupported;

    fn prepare(_: &[u8; 32]) -> Result<Unsupported, VerifyProviderError> {
        Err(VerifyProviderError)
    }
}

/// Backend `B` without ECDSA P-384: every other algorithm is `B`'s, and a
/// P-384 key is refused when its verifier is prepared. With the built-in
/// backend, the P-384 verifier and its 384-bit arithmetic are not
/// instantiated.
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

macro_rules! forward_verifiers {
    ($wrapper:ident: $($(#[$cfg:meta])* $algo:ty),+ $(,)?) => {$(
        $(#[$cfg])*
        impl<B: SigVerifierProvider<$algo>> SigVerifierProvider<$algo> for $wrapper<B> {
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

forward_verifiers!(
    WithoutEd25519:
    #[cfg(feature = "ecdsa")]
    EcdsaP256,
    #[cfg(feature = "ecdsa")]
    EcdsaP384,
    #[cfg(feature = "rsa")]
    Rsa,
    #[cfg(feature = "mldsa")]
    MlDsa,
);

forward_verifiers!(
    WithoutP384:
    #[cfg(feature = "ecdsa")]
    Ed25519,
    #[cfg(feature = "ecdsa")]
    EcdsaP256,
    #[cfg(all(feature = "ecdsa", feature = "rsa"))]
    Rsa,
    #[cfg(all(feature = "ecdsa", feature = "mldsa"))]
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
    /// Whether the ClientHello offers `ed25519`.
    const OFFERS_ED25519: bool = <Self as SigVerifierProvider<Ed25519>>::SUPPORTED;
    /// Whether the TLS ClientHello has a signature scheme left to offer.
    const HAS_OFFERED_SCHEME: bool =
        Self::OFFERS_ED25519 || cfg!(any(feature = "ecdsa", feature = "rsa", feature = "mldsa"));
    /// Evaluating this fails the build when [`Self::HAS_OFFERED_SCHEME`] is
    /// false.
    const OFFERS_A_SCHEME: () = assert!(
        Self::HAS_OFFERED_SCHEME,
        "the verify backend supports none of the signature schemes in this build"
    );
}
impl<T> VerifierBackend for T where
    T: SigVerifierProvider<Ed25519> + MaybeRsaBackend + MaybeEcdsaBackend + MaybeMlDsaBackend
{
}

/// A TLS client whose verify backend leaves no signature scheme to offer does
/// not build.
///
/// ```compile_fail
/// use krabitls::backends::{DerCert, RustCrypto};
/// use krabitls::client::{
///     ClientConfig, ClientParams, ConfigSuitePolicy, DefaultConfig, DefaultScratch, NoClock,
///     PinnedRoots, TlsStream,
/// };
/// use krabitls::client::WithoutEd25519;
/// use krabitls_fixtures::{CannedTransport, SeededRng};
///
/// struct NoScheme;
/// impl ClientConfig for NoScheme {
///     type Hkdf = RustCrypto;
///     type CertParser = DerCert;
///     type Verifiers = WithoutEd25519<RustCrypto>;
///     type Aead = RustCrypto;
///     type Kx = RustCrypto;
///     const SUITES: ConfigSuitePolicy = DefaultConfig::SUITES;
/// }
///
/// let verify: PinnedRoots<DerCert, NoClock, 4> = PinnedRoots::new(&[]);
/// let params = ClientParams::with_strategy("example.com", verify);
/// let mut scratch = DefaultScratch::new();
/// let _ = TlsStream::<_, NoScheme, _, 16384, 16645, 4096, 4>::connect(
///     &params,
///     &mut scratch,
///     CannedTransport::<512>::new(&[]),
///     &mut SeededRng::new(0),
/// );
/// ```
#[cfg(all(
    doctest,
    not(any(feature = "ecdsa", feature = "rsa", feature = "mldsa"))
))]
pub struct TlsWithoutAScheme;

/// A DTLS client whose verify backend leaves no signature scheme to offer
/// does not build.
///
/// ```compile_fail
/// use krabitls::backends::{DerCert, RustCrypto};
/// use krabitls::client::{
///     ClientConfig, ConfigSuitePolicy, DefaultConfig, NoClock, PinnedRoots, WithoutEd25519,
/// };
/// use krabitls::dtls::{DatagramTransport, DtlsStream};
/// use krabitls_fixtures::SeededRng;
///
/// struct NoScheme;
/// impl ClientConfig for NoScheme {
///     type Hkdf = RustCrypto;
///     type CertParser = DerCert;
///     type Verifiers = WithoutEd25519<RustCrypto>;
///     type Aead = RustCrypto;
///     type Kx = RustCrypto;
///     const SUITES: ConfigSuitePolicy = DefaultConfig::SUITES;
/// }
///
/// struct Silent;
/// impl DatagramTransport for Silent {
///     type Error = ();
///     fn send(&mut self, _: &[u8]) -> Result<(), ()> {
///         Ok(())
///     }
///     fn recv(&mut self, _: &mut [u8]) -> Result<Option<usize>, ()> {
///         Ok(None)
///     }
/// }
///
/// let verify: PinnedRoots<DerCert, NoClock, 4> = PinnedRoots::new(&[]);
/// let (mut flight, mut reasm) = ([0u8; 4096], [0u8; 4096]);
/// let _ = DtlsStream::<_, NoScheme>::connect::<_, _, 4>(
///     Silent,
///     &verify,
///     None,
///     None,
///     &mut SeededRng::new(0),
///     &[0; 32],
///     &mut flight,
///     &mut reasm,
/// );
/// ```
#[cfg(all(
    doctest,
    feature = "dtls",
    not(any(feature = "ecdsa", feature = "rsa"))
))]
pub struct DtlsWithoutAScheme;
