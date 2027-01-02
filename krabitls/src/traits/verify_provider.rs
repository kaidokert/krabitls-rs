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

/// Why a signature was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("the signature does not verify")]
    BadSignature,
    /// The machine failed, so there is no verdict on the signature.
    #[error("the machine failed while verifying")]
    Machine,
}

/// Verifies signatures of type `S`, with the connection's machine `H` at
/// hand for a verifier that runs on it.
pub trait VerifyOn<H: ?Sized, S: ?Sized> {
    fn verify_on(&self, machine: &mut H, msg: &[u8], signature: &S) -> Result<(), VerifyError>;
}

/// A software verifier has no use for the machine.
impl<H: ?Sized, S, T: Verifier<S>> VerifyOn<H, S> for T {
    fn verify_on(&self, _: &mut H, msg: &[u8], signature: &S) -> Result<(), VerifyError> {
        self.verify(msg, signature)
            .map_err(|_| VerifyError::BadSignature)
    }
}

/// An algorithm's borrowed signature / public-key / SPKI-cross-check material,
/// expressed as GATs so one backend can serve every algorithm.
pub trait SigAlgo {
    type Sig<'a>;
    type Pubkey<'a>: Copy;
    type KeyMat<'a>;
}

/// A backend that prepares a per-key verifier for algorithm `A`. The prepared
/// verifier exposes its key material for the SPKI cross-check. What it
/// verifies with is stated per machine, by [`VerifiesOn`].
pub trait SigVerifierProvider<A: SigAlgo> {
    /// Whether this backend verifies `A`. A backend that does not sets this
    /// to `false`, uses [`Unsupported`] as its `Verifier` and returns an error
    /// from `prepare`.
    ///
    /// The ClientHello writers consult it for [`Ed25519`], [`EcdsaP384`] and
    /// [`Rsa`], leaving that scheme out of `signature_algorithms`. The other
    /// schemes are offered whenever their Cargo feature is on, whatever this
    /// says.
    const SUPPORTED: bool = true;
    type Verifier: for<'a> VerifierKeyMaterial<A::KeyMat<'a>>;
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

#[cfg(feature = "rsa-certs")]
pub struct Rsa;
#[cfg(feature = "rsa-certs")]
impl SigAlgo for Rsa {
    type Sig<'a> = crate::backends::rsa_sig::RsaSig<'a>;
    type Pubkey<'a> = crate::traits::verify_strategy::RsaKeyMaterial<'a>;
    type KeyMat<'a> = crate::traits::verify_strategy::RsaKeyMaterial<'a>;
}

#[cfg(feature = "ecdsa-certs")]
pub struct EcdsaP256;
#[cfg(feature = "ecdsa-certs")]
impl SigAlgo for EcdsaP256 {
    type Sig<'a> = crate::backends::ecdsa_sig::EcdsaDerSig<'a>;
    type Pubkey<'a> = &'a [u8; 65];
    type KeyMat<'a> = [u8; 65];
}

#[cfg(feature = "ecdsa-certs")]
pub struct EcdsaP384;
#[cfg(feature = "ecdsa-certs")]
impl SigAlgo for EcdsaP384 {
    type Sig<'a> = crate::backends::ecdsa_sig::EcdsaDerSig<'a>;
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
#[cfg(feature = "rsa-certs")]
pub trait MaybeRsaBackend: SigVerifierProvider<Rsa> {
    /// Whether the ClientHello offers `rsa_pss_rsae_sha256`.
    const OFFERS_RSA: bool = <Self as SigVerifierProvider<Rsa>>::SUPPORTED;
}
#[cfg(feature = "rsa-certs")]
impl<T: SigVerifierProvider<Rsa>> MaybeRsaBackend for T {}
#[cfg(not(feature = "rsa-certs"))]
pub trait MaybeRsaBackend {
    const OFFERS_RSA: bool = false;
}
#[cfg(not(feature = "rsa-certs"))]
impl<T> MaybeRsaBackend for T {}

#[cfg(feature = "ecdsa-certs")]
pub trait MaybeEcdsaBackend:
    SigVerifierProvider<EcdsaP256> + SigVerifierProvider<EcdsaP384>
{
    /// Whether the ClientHello offers `ecdsa_secp256r1_sha256`.
    const OFFERS_ECDSA_P256: bool = <Self as SigVerifierProvider<EcdsaP256>>::SUPPORTED;
    /// Whether the ClientHello offers `ecdsa_secp384r1_sha384`.
    const OFFERS_ECDSA_P384: bool = <Self as SigVerifierProvider<EcdsaP384>>::SUPPORTED;
}
#[cfg(feature = "ecdsa-certs")]
impl<T: SigVerifierProvider<EcdsaP256> + SigVerifierProvider<EcdsaP384>> MaybeEcdsaBackend for T {}
#[cfg(not(feature = "ecdsa-certs"))]
pub trait MaybeEcdsaBackend {
    const OFFERS_ECDSA_P256: bool = false;
    const OFFERS_ECDSA_P384: bool = false;
}
#[cfg(not(feature = "ecdsa-certs"))]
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
#[cfg(feature = "ecdsa-certs")]
#[derive(Debug, Clone, Copy, Default)]
pub struct WithoutP384<B>(PhantomData<fn() -> B>);

#[cfg(feature = "ecdsa-certs")]
impl<B> SigVerifierProvider<EcdsaP384> for WithoutP384<B> {
    const SUPPORTED: bool = false;
    type Verifier = Unsupported;

    fn prepare(_: &[u8; 97]) -> Result<Unsupported, VerifyProviderError> {
        Err(VerifyProviderError)
    }
}

/// Gives `$wrapper<B>` the verifiers of `B` for the algorithms listed.
macro_rules! forward_verifiers {
    ($wrapper:ident: $($(#[$cfg:meta])* $algo:ty),* $(,)?) => {$(
        $(#[$cfg])*
        impl<B: $crate::traits::verify_provider::SigVerifierProvider<$algo>>
            $crate::traits::verify_provider::SigVerifierProvider<$algo> for $wrapper<B>
        {
            const SUPPORTED: bool = B::SUPPORTED;
            type Verifier = B::Verifier;

            fn prepare(
                pubkey: <$algo as $crate::traits::verify_provider::SigAlgo>::Pubkey<'_>,
            ) -> Result<Self::Verifier, $crate::traits::verify_provider::VerifyProviderError> {
                B::prepare(pubkey)
            }
        }
    )*};
}
pub(crate) use forward_verifiers;

forward_verifiers!(
    WithoutEd25519:
    #[cfg(feature = "ecdsa-certs")]
    EcdsaP256,
    #[cfg(feature = "ecdsa-certs")]
    EcdsaP384,
    #[cfg(feature = "rsa-certs")]
    Rsa,
    #[cfg(feature = "mldsa")]
    MlDsa,
);

forward_verifiers!(
    WithoutP384:
    #[cfg(feature = "ecdsa-certs")]
    Ed25519,
    #[cfg(feature = "ecdsa-certs")]
    EcdsaP256,
    #[cfg(all(feature = "ecdsa-certs", feature = "rsa-certs"))]
    Rsa,
    #[cfg(all(feature = "ecdsa-certs", feature = "mldsa"))]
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
    const HAS_OFFERED_SCHEME: bool = Self::OFFERS_ED25519
        || Self::OFFERS_RSA
        || Self::OFFERS_ECDSA_P256
        || Self::OFFERS_ECDSA_P384
        || cfg!(feature = "mldsa");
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

#[cfg(feature = "rsa-certs")]
pub trait MaybeRsaOn<H: ?Sized>:
    SigVerifierProvider<Rsa, Verifier: for<'a> VerifyOn<H, <Rsa as SigAlgo>::Sig<'a>>>
{
}
#[cfg(feature = "rsa-certs")]
impl<H: ?Sized, T> MaybeRsaOn<H> for T where
    T: SigVerifierProvider<Rsa, Verifier: for<'a> VerifyOn<H, <Rsa as SigAlgo>::Sig<'a>>>
{
}
#[cfg(not(feature = "rsa-certs"))]
pub trait MaybeRsaOn<H: ?Sized> {}
#[cfg(not(feature = "rsa-certs"))]
impl<H: ?Sized, T> MaybeRsaOn<H> for T {}

#[cfg(feature = "ecdsa-certs")]
pub trait MaybeEcdsaOn<H: ?Sized>:
    SigVerifierProvider<EcdsaP256, Verifier: for<'a> VerifyOn<H, <EcdsaP256 as SigAlgo>::Sig<'a>>>
    + SigVerifierProvider<EcdsaP384, Verifier: for<'a> VerifyOn<H, <EcdsaP384 as SigAlgo>::Sig<'a>>>
{
}
#[cfg(feature = "ecdsa-certs")]
impl<H: ?Sized, T> MaybeEcdsaOn<H> for T where
    T: SigVerifierProvider<
            EcdsaP256,
            Verifier: for<'a> VerifyOn<H, <EcdsaP256 as SigAlgo>::Sig<'a>>,
        > + SigVerifierProvider<
            EcdsaP384,
            Verifier: for<'a> VerifyOn<H, <EcdsaP384 as SigAlgo>::Sig<'a>>,
        >
{
}
#[cfg(not(feature = "ecdsa-certs"))]
pub trait MaybeEcdsaOn<H: ?Sized> {}
#[cfg(not(feature = "ecdsa-certs"))]
impl<H: ?Sized, T> MaybeEcdsaOn<H> for T {}

#[cfg(feature = "mldsa")]
pub trait MaybeMlDsaOn<H: ?Sized>:
    SigVerifierProvider<MlDsa, Verifier: for<'a> VerifyOn<H, <MlDsa as SigAlgo>::Sig<'a>>>
{
}
#[cfg(feature = "mldsa")]
impl<H: ?Sized, T> MaybeMlDsaOn<H> for T where
    T: SigVerifierProvider<MlDsa, Verifier: for<'a> VerifyOn<H, <MlDsa as SigAlgo>::Sig<'a>>>
{
}
#[cfg(not(feature = "mldsa"))]
pub trait MaybeMlDsaOn<H: ?Sized> {}
#[cfg(not(feature = "mldsa"))]
impl<H: ?Sized, T> MaybeMlDsaOn<H> for T {}

/// A [`VerifierBackend`] every one of whose verifiers works with machine `H`.
///
/// A software backend is one for any machine. A backend that verifies on the
/// machine is one for the machines that do what it asks of them.
pub trait VerifiesOn<H: ?Sized>:
    VerifierBackend
    + SigVerifierProvider<Ed25519, Verifier: VerifyOn<H, [u8; 64]>>
    + MaybeRsaOn<H>
    + MaybeEcdsaOn<H>
    + MaybeMlDsaOn<H>
{
}
impl<H: ?Sized, T> VerifiesOn<H> for T where
    T: VerifierBackend
        + SigVerifierProvider<Ed25519, Verifier: VerifyOn<H, [u8; 64]>>
        + MaybeRsaOn<H>
        + MaybeEcdsaOn<H>
        + MaybeMlDsaOn<H>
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
///     type Machine = RustCrypto;
///     type CertParser = DerCert;
///     type Verifiers = WithoutEd25519<RustCrypto>;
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
    not(any(feature = "ecdsa-certs", feature = "rsa-certs", feature = "mldsa"))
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
///     type Machine = RustCrypto;
///     type CertParser = DerCert;
///     type Verifiers = WithoutEd25519<RustCrypto>;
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
    not(any(feature = "ecdsa-certs", feature = "rsa-certs"))
))]
pub struct DtlsWithoutAScheme;
