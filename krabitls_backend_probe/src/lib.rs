//! A downstream custom backend built against krabitls's public API only —
//! nothing here uses a `krabitls::`-internal path. If any type a real hardware
//! integrator needs stops being publicly reachable, this crate fails to
//! compile, which is the whole point: the in-crate test suite reaches these
//! types via `crate::` and never proves the export surface.
#![no_std]
#![forbid(unsafe_code)]

use aead::array::Array;
use aead::{AeadInOut, KeyInit};
use rand_core::TryCryptoRng;
use sha2::Sha256;

// The backend-author surface, entirely through the public facade.
use krabitls::backends::{DerCert, RustCrypto, SoftAead};
use krabitls::client::{
    ClientAuth, ClientAuthError, ClientConfig, ClientShareBuf, ClientSignature, ConfigSuitePolicy,
    KxBackend, KxError, KxGroup, SharedSecretBuf, X25519Group,
};
use krabitls::krabi_crypto_hal::{
    self as hal, Aead, AeadError, AeadImportKey, AeadParams, ErrorKind, ErrorType, Hash,
    HashParams, HashSnapshot, Key, State, alg,
};
use zeroize::{Zeroize, Zeroizing};

// The types are `pub` so the impls (the actual export test) are reachable and
// never flagged dead under `-D warnings`. Compiling the impl blocks is what
// proves every named public type resolves.

/// A custom machine for the transcript hash, the key schedule and the
/// record AEAD — the shape a hardware SHA-256 and AES-GCM slot into.
pub struct ProbeMachine;

impl ErrorType for ProbeMachine {
    type Error = ErrorKind;
}

impl HashParams<alg::Sha256> for ProbeMachine {
    type State = Sha256;
}

impl Hash<alg::Sha256> for ProbeMachine {
    fn init(&mut self) -> Result<State<alg::Sha256, Sha256>, ErrorKind> {
        Ok(State::new(<Sha256 as sha2::Digest>::new()))
    }

    fn update(
        &mut self,
        state: &mut State<alg::Sha256, Sha256>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        sha2::Digest::update(state.as_inner_mut(), data);
        Ok(())
    }

    fn finalize(
        &mut self,
        state: State<alg::Sha256, Sha256>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        *out = sha2::Digest::finalize(state.into_inner()).into();
        Ok(())
    }
}

impl HashSnapshot<alg::Sha256> for ProbeMachine {
    fn snapshot(
        &mut self,
        state: &State<alg::Sha256, Sha256>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        *out = sha2::Digest::finalize(state.as_inner().clone()).into();
        Ok(())
    }
}

impl AeadParams<alg::Aes128Gcm> for ProbeMachine {
    type Key = Zeroizing<[u8; 16]>;
}

impl AeadImportKey<alg::Aes128Gcm> for ProbeMachine {
    fn import_key(&mut self, raw: &[u8; 16]) -> Result<Key<alg::Aes128Gcm, Self::Key>, ErrorKind> {
        Ok(Key::new(Zeroizing::new(*raw)))
    }
}

impl Aead<alg::Aes128Gcm> for ProbeMachine {
    fn seal(
        &mut self,
        key: &Key<alg::Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), ErrorKind> {
        *tag = aes_gcm::Aes128Gcm::new((&**key.as_inner()).into())
            .encrypt_inout_detached(&Array::from(*nonce), aad, buf.into())
            .map_err(|_| ErrorKind::Length)?
            .into();
        Ok(())
    }

    fn open(
        &mut self,
        key: &Key<alg::Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        aes_gcm::Aes128Gcm::new((&**key.as_inner()).into())
            .decrypt_inout_detached(
                &Array::from(*nonce),
                aad,
                (&mut *buf).into(),
                &Array::from(*tag),
            )
            .map_err(|_| {
                buf.zeroize();
                AeadError
            })
    }
}

impl hal::Hkdf<alg::Sha256> for ProbeMachine {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        // HMAC pads a short/empty key to the block with zeros, so an empty salt
        // already matches RFC 5869's zero-salt default.
        let (extracted, _) = hkdf::Hkdf::<Sha256>::extract(Some(salt), ikm);
        prk.copy_from_slice(&extracted);
        Ok(())
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        hkdf::Hkdf::<Sha256>::from_prk(prk)
            .map_err(|_| ErrorKind::InvalidInput)?
            .expand(info, out)
            .map_err(|_| ErrorKind::Length)
    }
}

/// A custom client-auth signer — must be able to name and build the public
/// `ClientSignature` heapless buffer.
pub struct ProbeSigner {
    cert: [u8; 4],
}
impl<R: TryCryptoRng + ?Sized, H: ?Sized> ClientAuth<R, H> for ProbeSigner {
    fn cert_der(&self) -> &[u8] {
        &self.cert
    }
    fn scheme(&self) -> u16 {
        0x0807 // ed25519
    }
    fn sign(
        &self,
        _machine: &mut H,
        _content: &[u8],
        _rng: &mut R,
    ) -> Result<ClientSignature, ClientAuthError> {
        let mut sig = ClientSignature::new();
        sig.extend_from_slice(&[0u8; 64])
            .map_err(|_| ClientAuthError::Signer)?;
        Ok(sig)
    }
}

/// A custom key-exchange group implemented against the public [`KxGroup`]
/// trait — the seam a hardware ECDHE accelerator slots into. It delegates to the
/// bundled [`X25519Group`] (the probe build advertises X25519 only), naming the
/// public [`ClientShareBuf`] / [`SharedSecretBuf`] holders in the process.
pub struct ProbeX25519;
impl<H: ?Sized> KxGroup<H> for ProbeX25519 {
    const NAMED_GROUP: u16 = <X25519Group as KxGroup<H>>::NAMED_GROUP;
    const CLIENT_SHARE_LEN: usize = <X25519Group as KxGroup<H>>::CLIENT_SHARE_LEN;
    const SHARED_SECRET_LEN: usize = <X25519Group as KxGroup<H>>::SHARED_SECRET_LEN;
    type Secret = <X25519Group as KxGroup<H>>::Secret;

    fn generate<R: TryCryptoRng + ?Sized>(
        machine: &mut H,
        rng: &mut R,
    ) -> Result<(Self::Secret, ClientShareBuf), KxError> {
        <X25519Group as KxGroup<H>>::generate(machine, rng)
    }

    fn derive(
        machine: &mut H,
        secret: Self::Secret,
        server_share: &[u8],
    ) -> Result<SharedSecretBuf, KxError> {
        <X25519Group as KxGroup<H>>::derive(machine, secret, server_share)
    }
}

/// A custom [`KxBackend`] aggregating the probe's group. The probe build enables
/// only `x25519-kx`, so X25519 is the sole named group.
pub struct ProbeKx;
impl<H: ?Sized> KxBackend<H> for ProbeKx {
    type X25519 = ProbeX25519;
}

/// The whole reason for the crate: a downstream `ClientConfig` mixing a custom
/// machine + custom key exchange with the bundled verifier/parser
/// defaults. Compiling this impl forces every named public type to resolve.
pub struct ProbeConfig;
impl ClientConfig for ProbeConfig {
    type Machine = ProbeMachine;
    type CertParser = DerCert;
    type Verifiers = RustCrypto;
    type Kx = ProbeKx;
    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

/// A machine with the hash and HKDF and no AEAD of its own takes the record
/// AEADs from `SoftAead`.
pub struct HashOnlyMachine;

impl ErrorType for HashOnlyMachine {
    type Error = ErrorKind;
}

impl HashParams<alg::Sha256> for HashOnlyMachine {
    type State = <ProbeMachine as HashParams<alg::Sha256>>::State;
}

impl Hash<alg::Sha256> for HashOnlyMachine {
    fn init(&mut self) -> Result<State<alg::Sha256, Self::State>, ErrorKind> {
        ProbeMachine.init()
    }

    fn update(
        &mut self,
        state: &mut State<alg::Sha256, Self::State>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        ProbeMachine.update(state, data)
    }

    fn finalize(
        &mut self,
        state: State<alg::Sha256, Self::State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        ProbeMachine.finalize(state, out)
    }
}

impl HashSnapshot<alg::Sha256> for HashOnlyMachine {
    fn snapshot(
        &mut self,
        state: &State<alg::Sha256, Self::State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        ProbeMachine.snapshot(state, out)
    }
}

impl hal::Hkdf<alg::Sha256> for HashOnlyMachine {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        ProbeMachine.extract(salt, ikm, prk)
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        ProbeMachine.expand(prk, info, out)
    }
}

pub struct HashOnlyConfig;
impl ClientConfig for HashOnlyConfig {
    type Machine = SoftAead<HashOnlyMachine>;
    type CertParser = DerCert;
    type Verifiers = RustCrypto;
    type Kx = ProbeKx;
    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

/// Guards the cert-validity policy seam: a downstream must be able to write its
/// own [`Clock`](krabitls::client::Clock), not merely pick a bundled one. A
/// device with no RTC needs exactly the policy below — reject what was already
/// expired when the firmware was built, and skip `notBefore` so a cert issued
/// after that build still validates.
pub mod clock_surface {
    use krabitls::backends::RustCrypto;
    use krabitls::client::{
        CertView, Clock, Machine, TrustRootDecision, Validity, ValidityRejected, VerifiesOn,
    };

    /// `notAfter`-only validity policy for a clockless device.
    pub struct ExpiryFloor {
        /// Firmware build time; certs that expired before it are rejected.
        pub floor_unix_secs: u64,
    }

    impl Clock for ExpiryFloor {
        fn check_validity(&self, leaf: &CertView<'_>) -> Result<(), ValidityRejected> {
            let Validity { not_after, .. } = leaf.validity().map_err(|_| ValidityRejected)?;
            if not_after < self.floor_unix_secs {
                return Err(ValidityRejected);
            }
            Ok(())
        }
    }

    /// The chain rejected by [`AnyEd25519`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Rejected;

    impl core::fmt::Display for Rejected {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("chain rejected")
        }
    }
    impl core::error::Error for Rejected {}

    /// A custom trust-root decision, which forces [`CertView`] to stay matchable
    /// downstream — and keeps a `_` arm compiling as new variants land.
    pub struct AnyEd25519;

    impl TrustRootDecision<RustCrypto> for AnyEd25519 {
        type Error = Rejected;

        fn accept_chain<'src, H>(
            &self,
            _machine: &mut H,
            chain: &[CertView<'src>],
        ) -> Result<(), Self::Error>
        where
            H: Machine,
            RustCrypto: VerifiesOn<H>,
        {
            match chain.last().ok_or(Rejected)? {
                CertView::Ed25519 { .. } => Ok(()),
                _ => Err(Rejected),
            }
        }
    }
}

/// Guards the custom verify-strategy / RSA trust-anchor surface — the seam a
/// hardware anchor-pin strategy uses, and the gap alpha.5 missed. Constructing
/// an RSA verifier from pinned key material via the public provider path forces
/// every named type to stay exported.
pub mod verify_surface {
    use krabitls::backends::{DerCert, RustCrypto};
    use krabitls::client::{
        Anchor, PinnedRoots, PinnedRootsError, Rsa, RsaCertSigAlg, RsaKeyMaterial, RsaSig,
        SigVerifierProvider, VerifyProviderError,
    };

    /// Turn a pinned RSA modulus/exponent into a verifier via the public
    /// provider — exactly what a custom RSA anchor strategy does per chain link.
    pub fn build_rsa_verifier(modulus: &[u8], exponent: u32) -> Result<(), VerifyProviderError> {
        <RustCrypto as SigVerifierProvider<Rsa>>::prepare(RsaKeyMaterial { modulus, exponent })
            .map(|_| ())
    }

    // The wire-signature + anchor-walk types a strategy names (export guard).
    pub type RsaWireSig<'a> = RsaSig<'a>;
    pub type RsaScheme = RsaCertSigAlg;
    pub type ChainAnchor<'a> = Anchor<'a>;
    pub type AnchorWalkErr = PinnedRootsError;
    pub type AnchorWalk<'a> = PinnedRoots<'a, DerCert>;
}

/// Guards the custom-parser seam, and with it the other half of the `CertView`
/// contract: the enum is `#[non_exhaustive]`, which constrains *matching* only,
/// so a downstream parser must still be able to *construct* a variant. This impl
/// is what holds that — if the variants ever became non-constructible from
/// outside, it stops compiling.
pub mod parser_surface {
    use krabitls::client::{CertParseError, CertParser, CertView};

    static SIGNATURE: [u8; 64] = [0u8; 64];
    static PUBKEY: [u8; 32] = [0u8; 32];

    /// Returns a fixed view rather than decoding anything — the export surface
    /// is the subject here, not the parsing.
    pub struct ProbeCertParser;

    impl CertParser for ProbeCertParser {
        fn parse<'a>(cert_der: &'a [u8]) -> Result<CertView<'a>, CertParseError> {
            Ok(CertView::Ed25519 {
                tbs: cert_der,
                signature: &SIGNATURE,
                pubkey: &PUBKEY,
                san: None,
                validity_der: &[],
            })
        }
    }
}
