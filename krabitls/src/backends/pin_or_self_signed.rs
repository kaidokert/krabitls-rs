//! Bundled cert-verification strategy: pin-or-self-signed.
//!
//! `pinned(pin)` accepts a leaf whose SPKI byte-matches `pin`. `self_signed()`
//! accepts a leaf whose outer signature verifies against its own pubkey.
//! Both are single-cert-chain only; rejects anything longer.

#[cfg(feature = "ecdsa-certs")]
use crate::backends::ecdsa_sig::EcdsaDerSig;
use crate::traits::Machine;
use crate::traits::cert::CertView;
#[cfg(feature = "mldsa")]
use crate::traits::verify_provider::MlDsa;
#[cfg(feature = "rsa-certs")]
use crate::traits::verify_provider::Rsa;
#[cfg(feature = "ecdsa-certs")]
use crate::traits::verify_provider::{EcdsaP256, EcdsaP384};
use crate::traits::verify_provider::{
    Ed25519, SigVerifierProvider, VerifierBackend, VerifiesOn, VerifyError, VerifyOn,
};
use crate::traits::verify_strategy::TrustRootDecision;
use subtle::ConstantTimeEq;

/// Owned pinned pubkey material. Held by [`PinOrSelfSigned`] so the pin
/// outlives the per-handshake borrows.
// no_alloc: keep the RSA variant inline rather than boxing it (Box isn't
// available in no_std/no_alloc builds).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
// 4-aligned: an all-byte payload may otherwise be placed at an odd offset,
// where a merged field write becomes an unaligned store.
#[repr(align(4))]
pub enum PinnedPubkeyOwned {
    Ed25519([u8; 32]),
    #[cfg(feature = "rsa-certs")]
    Rsa {
        modulus: heapless::Vec<u8, { MAX_RSA_MODULUS_BYTES }>,
        exponent: u32,
    },
    #[cfg(feature = "mldsa")]
    MlDsa(heapless::Vec<u8, { MAX_MLDSA_PUBKEY_BYTES }>),
    #[cfg(feature = "ecdsa-certs")]
    EcdsaP256([u8; 65]),
    #[cfg(feature = "ecdsa-certs")]
    EcdsaP384([u8; 97]),
}

/// Maximum RSA modulus size accepted in [`PinnedPubkeyOwned::Rsa`]
/// (256 = RSA-2048; 128 = RSA-1024 fits too).
#[cfg(feature = "rsa-certs")]
pub const MAX_RSA_MODULUS_BYTES: usize = 256;

/// Maximum ML-DSA public-key size accepted in [`PinnedPubkeyOwned::MlDsa`]
/// (2592 = ML-DSA-87; the smaller parameter sets fit too).
#[cfg(feature = "mldsa")]
pub const MAX_MLDSA_PUBKEY_BYTES: usize = 2592;

impl PinnedPubkeyOwned {
    pub fn ed25519(pubkey: [u8; 32]) -> Self {
        PinnedPubkeyOwned::Ed25519(pubkey)
    }

    /// RSA constructor: copies `modulus` into a heapless buffer. Errors
    /// when `modulus.len() > MAX_RSA_MODULUS_BYTES`.
    #[cfg(feature = "rsa-certs")]
    pub fn rsa(modulus: &[u8], exponent: u32) -> Result<Self, PinnedPubkeyOwnedError> {
        let mut v: heapless::Vec<u8, { MAX_RSA_MODULUS_BYTES }> = heapless::Vec::new();
        v.extend_from_slice(modulus)
            .map_err(|_| PinnedPubkeyOwnedError::ModulusTooLong)?;
        Ok(PinnedPubkeyOwned::Rsa {
            modulus: v,
            exponent,
        })
    }

    /// ML-DSA constructor: copies the raw public key into a heapless buffer.
    /// Errors when `pubkey.len() > MAX_MLDSA_PUBKEY_BYTES`.
    #[cfg(feature = "mldsa")]
    pub fn mldsa(pubkey: &[u8]) -> Result<Self, PinnedPubkeyOwnedError> {
        let mut v: heapless::Vec<u8, { MAX_MLDSA_PUBKEY_BYTES }> = heapless::Vec::new();
        v.extend_from_slice(pubkey)
            .map_err(|_| PinnedPubkeyOwnedError::PubkeyTooLong)?;
        Ok(PinnedPubkeyOwned::MlDsa(v))
    }

    #[cfg(feature = "ecdsa-certs")]
    pub fn ecdsa_p256(pubkey: [u8; 65]) -> Self {
        PinnedPubkeyOwned::EcdsaP256(pubkey)
    }

    #[cfg(feature = "ecdsa-certs")]
    pub fn ecdsa_p384(pubkey: [u8; 97]) -> Self {
        PinnedPubkeyOwned::EcdsaP384(pubkey)
    }
}

/// Errors constructing [`PinnedPubkeyOwned`]. Always-present so the
/// fallible `to_owned_pin` / `ClientParams::pinned` return type is
/// stable across feature sets; under `not(feature = "rsa-certs")` the enum
/// is uninhabited and the `Result` always succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PinnedPubkeyOwnedError {
    #[cfg(feature = "rsa-certs")]
    #[error("RSA modulus exceeds MAX_RSA_MODULUS_BYTES")]
    ModulusTooLong,
    #[cfg(feature = "mldsa")]
    #[error("ML-DSA public key exceeds MAX_MLDSA_PUBKEY_BYTES")]
    PubkeyTooLong,
}

// Same reason as PinnedPubkeyOwned — Box isn't available no_alloc.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
enum Mode {
    Pinned(PinnedPubkeyOwned),
    SelfSigned,
}

/// The bundled cert-verification strategy.
///
/// `PinOrSelfSigned::pinned(pin)` for pin-based trust;
/// `PinOrSelfSigned::self_signed()` for self-signed-cert trust.
#[derive(Debug, Clone)]
pub struct PinOrSelfSigned {
    mode: Mode,
}

impl PinOrSelfSigned {
    pub fn pinned(pin: PinnedPubkeyOwned) -> Self {
        Self {
            mode: Mode::Pinned(pin),
        }
    }

    pub fn self_signed() -> Self {
        Self {
            mode: Mode::SelfSigned,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PinOrSelfSignedError {
    /// Chain wasn't single-leaf (`PinOrSelfSigned` doesn't walk chains).
    #[error("PinOrSelfSigned expects a single-cert chain")]
    MultiCertChain,
    /// Pinned pubkey didn't match the leaf's SPKI.
    #[error("pinned pubkey did not match leaf SPKI")]
    PinMismatch,
    /// Pinned key type didn't match the leaf cert's key type.
    #[error("pinned key algorithm did not match leaf algorithm")]
    PinAlgorithmMismatch,
    /// Self-signed cert's outer signature didn't verify.
    #[error("self-signed cert signature did not verify")]
    SelfSignatureInvalid,
    #[error("the machine failed while verifying the self-signature")]
    Machine,
    /// RSA verifier construction failed (modulus length / exponent invalid).
    #[cfg(feature = "rsa-certs")]
    #[error("RSA verifier construction failed")]
    RsaVerifierInvalid,
    /// ML-DSA verifier construction failed (bad public-key length).
    #[cfg(feature = "mldsa")]
    #[error("ML-DSA verifier construction failed")]
    MlDsaVerifierInvalid,
    /// Cert outer signatureAlgorithm wasn't one we recognize (Ed25519 /
    /// PKCS#1-v1.5 / PSS).
    #[cfg(feature = "rsa-certs")]
    #[error("unrecognized cert outer signatureAlgorithm")]
    UnknownSigAlg,
}

impl<P: VerifierBackend> TrustRootDecision<P> for PinOrSelfSigned {
    type Error = PinOrSelfSignedError;

    // A pin authenticates the leaf's SPKI directly, so SafeStrategy parses and
    // trusts only `chain[0]` — a valid pinned leaf is accepted whatever
    // intermediates/root (and key widths) the server sends. Self-signed keeps
    // the full-chain path: it verifies the leaf's self-signature and rejects a
    // multi-cert chain.
    fn anchors_at_leaf(&self) -> bool {
        matches!(self.mode, Mode::Pinned(_))
    }

    fn accept_chain<'src, H>(
        &self,
        machine: &mut H,
        chain: &[CertView<'src>],
    ) -> Result<(), Self::Error>
    where
        H: Machine,
        P: VerifiesOn<H>,
    {
        // SafeStrategy guarantees non-empty (its own `EmptyChain` guard
        // fires first); `first()` is defense in depth for any
        // hand-rolled non-SafeStrategy wrapper.
        let leaf = chain.first().ok_or(PinOrSelfSignedError::MultiCertChain)?;

        match &self.mode {
            Mode::Pinned(pin) => {
                // The pin authenticates the leaf directly. `anchors_at_leaf` is
                // true for a pin, so SafeStrategy parses and passes only
                // `chain[0]` here — the intermediates/root are opaque, never
                // parsed or verified.
                verify_pin(leaf, pin)?;
            }
            Mode::SelfSigned => {
                // Self-sig semantics only make sense for a length-1
                // chain: a self-signed leaf has no upstream signer, so
                // any additional entry is contradictory. (Link verify
                // would also reject, but this lets us return a more
                // specific error.)
                if chain.len() != 1 {
                    return Err(PinOrSelfSignedError::MultiCertChain);
                }
                verify_self_sig::<H, P>(machine, leaf)?;
            }
        }

        Ok(())
    }
}

/// Constant-time SEC1-point pin compare (both sides are fixed-length here).
#[cfg(feature = "ecdsa-certs")]
fn ct_eq_pin(pubkey: &[u8], pin: &[u8]) -> Result<(), PinOrSelfSignedError> {
    if pubkey.len() == pin.len() && bool::from(pubkey.ct_eq(pin)) {
        Ok(())
    } else {
        Err(PinOrSelfSignedError::PinMismatch)
    }
}

fn verify_pin(leaf: &CertView<'_>, pin: &PinnedPubkeyOwned) -> Result<(), PinOrSelfSignedError> {
    match (leaf, pin) {
        (CertView::Ed25519 { pubkey, .. }, PinnedPubkeyOwned::Ed25519(expected)) => {
            if bool::from((**pubkey).ct_eq(expected)) {
                Ok(())
            } else {
                Err(PinOrSelfSignedError::PinMismatch)
            }
        }
        #[cfg(feature = "rsa-certs")]
        (
            CertView::Rsa {
                modulus, exponent, ..
            },
            PinnedPubkeyOwned::Rsa {
                modulus: pm,
                exponent: pe,
            },
        ) => {
            if modulus.len() != pm.len() {
                return Err(PinOrSelfSignedError::PinMismatch);
            }
            if bool::from(modulus.ct_eq(pm.as_slice()) & exponent.ct_eq(pe)) {
                Ok(())
            } else {
                Err(PinOrSelfSignedError::PinMismatch)
            }
        }
        #[cfg(feature = "mldsa")]
        (CertView::MlDsa { pubkey, .. }, PinnedPubkeyOwned::MlDsa(pin)) => {
            if pubkey.len() != pin.len() {
                return Err(PinOrSelfSignedError::PinMismatch);
            }
            if bool::from(pubkey.ct_eq(pin.as_slice())) {
                Ok(())
            } else {
                Err(PinOrSelfSignedError::PinMismatch)
            }
        }
        #[cfg(feature = "ecdsa-certs")]
        (CertView::EcdsaP256 { pubkey, .. }, PinnedPubkeyOwned::EcdsaP256(pin)) => {
            ct_eq_pin(pubkey, pin)
        }
        #[cfg(feature = "ecdsa-certs")]
        (CertView::EcdsaP384 { pubkey, .. }, PinnedPubkeyOwned::EcdsaP384(pin)) => {
            ct_eq_pin(pubkey, pin)
        }
        #[cfg(any(feature = "rsa-certs", feature = "mldsa", feature = "ecdsa-certs"))]
        _ => Err(PinOrSelfSignedError::PinAlgorithmMismatch),
    }
}

impl From<VerifyError> for PinOrSelfSignedError {
    fn from(e: VerifyError) -> Self {
        match e {
            VerifyError::BadSignature => PinOrSelfSignedError::SelfSignatureInvalid,
            VerifyError::Machine => PinOrSelfSignedError::Machine,
        }
    }
}

fn verify_self_sig<H, P>(machine: &mut H, leaf: &CertView<'_>) -> Result<(), PinOrSelfSignedError>
where
    H: Machine,
    P: VerifiesOn<H>,
{
    match leaf {
        CertView::Ed25519 {
            tbs,
            signature,
            pubkey,
            ..
        } => {
            let v = <P as SigVerifierProvider<Ed25519>>::prepare(pubkey)
                .map_err(|_| PinOrSelfSignedError::SelfSignatureInvalid)?;
            Ok(v.verify_on(machine, tbs, signature)?)
        }
        #[cfg(feature = "rsa-certs")]
        CertView::Rsa {
            tbs,
            signature,
            outer_sig_alg,
            modulus,
            exponent,
            ..
        } => {
            let alg = outer_sig_alg.ok_or(PinOrSelfSignedError::UnknownSigAlg)?;
            let v = <P as SigVerifierProvider<Rsa>>::prepare(
                crate::traits::verify_strategy::RsaKeyMaterial {
                    modulus,
                    exponent: *exponent,
                },
            )
            .map_err(|_| PinOrSelfSignedError::RsaVerifierInvalid)?;
            Ok(v.verify_on(
                machine,
                tbs,
                &crate::backends::rsa_sig::RsaSig {
                    scheme: alg,
                    bytes: signature,
                },
            )?)
        }
        #[cfg(feature = "mldsa")]
        CertView::MlDsa {
            tbs,
            signature,
            pubkey,
            ..
        } => {
            // Pure ML-DSA over the TBS, empty context — no outer-alg to classify.
            let v = <P as SigVerifierProvider<MlDsa>>::prepare(pubkey)
                .map_err(|_| PinOrSelfSignedError::MlDsaVerifierInvalid)?;
            Ok(v.verify_on(
                machine,
                tbs,
                &crate::backends::mldsa_verify::MlDsaSig(signature),
            )?)
        }
        // Curve fixes the conventional CertVerify/cert-sig hash pairing
        // (P-256↔SHA-256, P-384↔SHA-384); a non-conventional hash fails closed.
        #[cfg(feature = "ecdsa-certs")]
        CertView::EcdsaP256 {
            tbs,
            signature,
            pubkey,
            ..
        } => {
            let pubkey = (*pubkey)
                .try_into()
                .map_err(|_| PinOrSelfSignedError::SelfSignatureInvalid)?;
            let v = <P as SigVerifierProvider<EcdsaP256>>::prepare(pubkey)
                .map_err(|_| PinOrSelfSignedError::SelfSignatureInvalid)?;
            Ok(v.verify_on(machine, tbs, &EcdsaDerSig(signature))?)
        }
        #[cfg(feature = "ecdsa-certs")]
        CertView::EcdsaP384 {
            tbs,
            signature,
            pubkey,
            ..
        } => {
            let pubkey = (*pubkey)
                .try_into()
                .map_err(|_| PinOrSelfSignedError::SelfSignatureInvalid)?;
            let v = <P as SigVerifierProvider<EcdsaP384>>::prepare(pubkey)
                .map_err(|_| PinOrSelfSignedError::SelfSignatureInvalid)?;
            Ok(v.verify_on(machine, tbs, &EcdsaDerSig(signature))?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::RustCrypto;
    use crate::traits::verify_provider::WithoutEd25519;

    const PK_A: [u8; 32] = [0xAA; 32];
    const PK_B: [u8; 32] = [0xBB; 32];

    fn ed25519_view(pubkey: &[u8; 32]) -> CertView<'_> {
        CertView::Ed25519 {
            tbs: &[],
            signature: &[0u8; 64],
            pubkey,
            san: None,
            validity_der: &[],
        }
    }

    #[cfg(feature = "mldsa")]
    fn mldsa_view<'a>(pubkey: &'a [u8], signature: &'a [u8], tbs: &'a [u8]) -> CertView<'a> {
        CertView::MlDsa {
            tbs,
            signature,
            pubkey,
            san: None,
            validity_der: &[],
        }
    }

    #[test]
    fn pinned_ed25519_accepts_matching_leaf() {
        let strategy = PinOrSelfSigned::pinned(PinnedPubkeyOwned::ed25519(PK_A));
        let leaf = ed25519_view(&PK_A);
        let chain = [leaf];
        let result = <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
            &strategy,
            &mut RustCrypto,
            &chain,
        );
        assert!(result.is_ok());
    }

    // A leaf-pin must accept even when a cert ABOVE the leaf can't be parsed at
    // all — the RSA-4096-root-under-`rsa`-2048 case that reddened hardware
    // bring-up (`C::parse` rejects the oversized modulus). SafeStrategy must
    // parse only `chain[0]` for a pinned leaf, leaving upper certs opaque.
    #[cfg(all(feature = "cert-der", feature = "ecdsa"))]
    #[test]
    fn leaf_pin_parses_only_the_leaf_and_ignores_unparseable_upper() {
        use crate::backends::DerCert;
        use crate::traits::CertParser;
        use crate::traits::verify_strategy::{CertChainView, SafeStrategy, VerifyStrategy};

        const LEAF: &[u8] = include_bytes!("../../../testdata/certs_chain/leaf.der");
        // Stands in for an upper cert of a width the build can't parse: bytes
        // that are not a valid certificate at all.
        const OPAQUE_UPPER: &[u8] = &[0xff, 0xff, 0xff, 0xff];

        // Control: the upper blob genuinely does not parse, so an accept can
        // only come from parsing the leaf alone.
        assert!(
            DerCert::parse(OPAQUE_UPPER).is_err(),
            "upper blob must be unparseable for this test to be meaningful",
        );

        let CertView::EcdsaP256 { pubkey, .. } = DerCert::parse(LEAF).unwrap() else {
            panic!("fixture leaf is ECDSA-P256");
        };
        let pin = PinnedPubkeyOwned::ecdsa_p256(pubkey.try_into().unwrap());

        let strat = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::pinned(pin));
        let mut slot = None;
        let accepted = VerifyStrategy::<RustCrypto>::verify_chain(
            &strat,
            &mut RustCrypto,
            CertChainView {
                certs: &[LEAF, OPAQUE_UPPER],
            },
            &mut slot,
        );
        assert!(
            accepted.is_ok(),
            "leaf-pin must accept despite the unparseable upper cert",
        );
    }

    #[cfg(feature = "ecdsa")]
    mod ecdsa_backend {
        use super::*;
        use crate::backends::DerCert;
        use crate::test_machine::MachineFaults;
        use crate::traits::CertParser;
        use crate::traits::verify_provider::{
            EcdsaP256, EcdsaP384, Unsupported, VerifyProviderError, WithoutP384,
        };
        use crate::traits::verify_strategy::{CertChainView, SafeStrategy, VerifyStrategy};

        const P256_SELF_SIGNED: &[u8] = include_bytes!("../../../testdata/certs_chain/ca0.der");
        const P384_SELF_SIGNED: [u8; 494] = crate::hex_decode(include_str!(
            "../../../testdata/certs_ecdsa/p384_self_signed.hex"
        ));

        /// The built-in backend with P-256 taken out.
        struct WithoutP256;

        impl SigVerifierProvider<EcdsaP256> for WithoutP256 {
            const SUPPORTED: bool = false;
            type Verifier = Unsupported;

            fn prepare(_: &[u8; 65]) -> Result<Unsupported, VerifyProviderError> {
                Err(VerifyProviderError)
            }
        }

        macro_rules! forwards {
            ($($(#[$cfg:meta])? $algo:ty),+ $(,)?) => {$(
                $(#[$cfg])?
                impl SigVerifierProvider<$algo> for WithoutP256 {
                    type Verifier = <RustCrypto as SigVerifierProvider<$algo>>::Verifier;

                    fn prepare(
                        pubkey: <$algo as crate::traits::SigAlgo>::Pubkey<'_>,
                    ) -> Result<Self::Verifier, VerifyProviderError> {
                        <RustCrypto as SigVerifierProvider<$algo>>::prepare(pubkey)
                    }
                }
            )+};
        }

        forwards!(
            Ed25519,
            EcdsaP384,
            #[cfg(feature = "rsa-certs")]
            Rsa,
            #[cfg(feature = "mldsa")]
            MlDsa,
        );

        fn self_signed<P: VerifiesOn<RustCrypto>>(der: &[u8]) -> Result<(), PinOrSelfSignedError> {
            let chain = [DerCert::parse(der).expect("fixture parses")];
            <PinOrSelfSigned as TrustRootDecision<P>>::accept_chain(
                &PinOrSelfSigned::self_signed(),
                &mut RustCrypto,
                &chain,
            )
        }

        #[test]
        fn self_signature_is_checked_by_the_backend() {
            assert_eq!(self_signed::<RustCrypto>(P256_SELF_SIGNED), Ok(()));
            assert_eq!(self_signed::<RustCrypto>(&P384_SELF_SIGNED), Ok(()));
            assert_eq!(
                self_signed::<WithoutP256>(P256_SELF_SIGNED),
                Err(PinOrSelfSignedError::SelfSignatureInvalid)
            );
            assert_eq!(self_signed::<WithoutP256>(&P384_SELF_SIGNED), Ok(()));
            assert_eq!(
                self_signed::<MachineFaults<RustCrypto>>(P256_SELF_SIGNED),
                Err(PinOrSelfSignedError::Machine)
            );
            assert_eq!(
                self_signed::<WithoutP384<RustCrypto>>(&P384_SELF_SIGNED),
                Err(PinOrSelfSignedError::SelfSignatureInvalid)
            );
            assert_eq!(
                self_signed::<WithoutP384<RustCrypto>>(P256_SELF_SIGNED),
                Ok(())
            );
        }

        /// A pin matches by bytes alone, so it is the leaf's verifier that a
        /// backend without P-384 refuses.
        #[test]
        fn a_pinned_p384_leaf_is_refused_by_a_backend_without_p384() {
            let CertView::EcdsaP384 { pubkey, .. } = DerCert::parse(&P384_SELF_SIGNED).unwrap()
            else {
                panic!("fixture is ECDSA-P384");
            };
            let pin = PinnedPubkeyOwned::ecdsa_p384(pubkey.try_into().unwrap());
            let strategy = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::pinned(pin));
            let chain = || CertChainView {
                certs: &[&P384_SELF_SIGNED],
            };

            let mut slot = None;
            let built_in = VerifyStrategy::<RustCrypto>::verify_chain(
                &strategy,
                &mut RustCrypto,
                chain(),
                &mut slot,
            );
            assert!(built_in.is_ok());
            let mut slot = None;
            let without = VerifyStrategy::<WithoutP384<RustCrypto>>::verify_chain(
                &strategy,
                &mut RustCrypto,
                chain(),
                &mut slot,
            );
            assert!(without.is_err());
        }
    }

    #[test]
    fn pinned_ed25519_rejects_mismatched_leaf() {
        let strategy = PinOrSelfSigned::pinned(PinnedPubkeyOwned::ed25519(PK_A));
        let leaf = ed25519_view(&PK_B);
        let chain = [leaf];
        let err = <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
            &strategy,
            &mut RustCrypto,
            &chain,
        )
        .expect_err("must reject mismatched pin");
        assert_eq!(err, PinOrSelfSignedError::PinMismatch);
    }

    #[test]
    fn pin_algorithm_mismatch_rejects() {
        #[cfg(feature = "rsa-certs")]
        {
            let pin = PinnedPubkeyOwned::rsa(&[0xCCu8; 256], 65537).unwrap();
            let strategy = PinOrSelfSigned::pinned(pin);
            let leaf = ed25519_view(&PK_A);
            let chain = [leaf];
            let err = <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
                &strategy,
                &mut RustCrypto,
                &chain,
            )
            .expect_err("must reject algorithm mismatch");
            assert_eq!(err, PinOrSelfSignedError::PinAlgorithmMismatch);
        }
    }

    #[test]
    fn pinned_accepts_multi_cert_chain_when_leaf_matches() {
        // Real-world public-server pinning sees `leaf + intermediate(s)`;
        // the pin only constrains `chain[0]`, so the strategy must
        // accept and only check the leaf SPKI.
        let strategy = PinOrSelfSigned::pinned(PinnedPubkeyOwned::ed25519(PK_A));
        let v1 = ed25519_view(&PK_A);
        let v2 = ed25519_view(&PK_B);
        let chain = [v1, v2];
        let result = <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
            &strategy,
            &mut RustCrypto,
            &chain,
        );
        assert!(result.is_ok());
    }

    #[cfg(feature = "mldsa")]
    #[test]
    fn pinned_mldsa_accepts_matching_and_rejects_other() {
        use krabipqc::{KeyGenSeed, ml_dsa_44};

        let (pk, _) = ml_dsa_44::keygen_from_seed(&KeyGenSeed([3; 32])).unwrap();
        let strategy = PinOrSelfSigned::pinned(PinnedPubkeyOwned::mldsa(&pk).unwrap());
        let leaf = mldsa_view(&pk, &[], &[]);
        assert!(
            <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
                &strategy,
                &mut RustCrypto,
                &[leaf],
            )
            .is_ok()
        );

        let (other, _) = ml_dsa_44::keygen_from_seed(&KeyGenSeed([4; 32])).unwrap();
        let mismatch = mldsa_view(&other, &[], &[]);
        assert_eq!(
            <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
                &strategy,
                &mut RustCrypto,
                &[mismatch],
            )
            .expect_err("pin mismatch"),
            PinOrSelfSignedError::PinMismatch
        );
    }

    #[cfg(feature = "mldsa")]
    #[test]
    fn self_signed_mldsa_verifies_and_rejects_tamper() {
        use krabipqc::{KeyGenSeed, SigningRandomness, ml_dsa_44};

        let (pk, sk) = ml_dsa_44::keygen_from_seed(&KeyGenSeed([5; 32])).unwrap();
        let tbs: &[u8] = b"synthetic TBSCertificate bytes for ml-dsa self-sig";
        let sig = ml_dsa_44::sign(&sk, tbs, &[], &SigningRandomness([6; 32])).unwrap();
        let strategy = PinOrSelfSigned::self_signed();

        let leaf = mldsa_view(&pk, &sig, tbs);
        assert!(
            <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
                &strategy,
                &mut RustCrypto,
                &[leaf],
            )
            .is_ok()
        );

        let tampered = mldsa_view(&pk, &sig, b"different tbs");
        assert_eq!(
            <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
                &strategy,
                &mut RustCrypto,
                &[tampered],
            )
            .expect_err("self-sig over wrong tbs"),
            PinOrSelfSignedError::SelfSignatureInvalid
        );
    }

    /// RFC 8032 §7.1 test 1, standing in for a certificate: the signature
    /// is over the empty `tbs`.
    #[test]
    fn self_signed_ed25519_is_refused_by_a_backend_without_ed25519() {
        const PUBKEY: [u8; 32] =
            crate::hex_decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        const SIGNATURE: [u8; 64] = crate::hex_decode(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ));
        let chain = [CertView::Ed25519 {
            tbs: &[],
            signature: &SIGNATURE,
            pubkey: &PUBKEY,
            san: None,
            validity_der: &[],
        }];
        let strategy = PinOrSelfSigned::self_signed();

        assert_eq!(
            <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
                &strategy,
                &mut RustCrypto,
                &chain
            ),
            Ok(())
        );
        assert_eq!(
            <PinOrSelfSigned as TrustRootDecision<WithoutEd25519<RustCrypto>>>::accept_chain(
                &strategy,
                &mut RustCrypto,
                &chain
            ),
            Err(PinOrSelfSignedError::SelfSignatureInvalid)
        );
    }

    #[test]
    fn self_signed_rejects_multi_cert_chain() {
        // Self-sig semantics only apply to a length-1 chain.
        let strategy = PinOrSelfSigned::self_signed();
        let v1 = ed25519_view(&PK_A);
        let v2 = ed25519_view(&PK_B);
        let chain = [v1, v2];
        let err = <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
            &strategy,
            &mut RustCrypto,
            &chain,
        )
        .expect_err("self-signed must reject multi-cert");
        assert_eq!(err, PinOrSelfSignedError::MultiCertChain);
    }
}
