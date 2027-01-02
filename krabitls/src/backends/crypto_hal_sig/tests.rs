use krabi_crypto_hal::alg::Ed25519 as HalEd25519;
#[cfg(feature = "ecdsa-certs")]
use krabi_crypto_hal::alg::{EcdsaP256 as HalEcdsaP256, EcdsaP384 as HalEcdsaP384, Sha256, Sha384};
use krabi_crypto_hal::{ErrorKind, ErrorType, Verify, VerifyError as HalVerifyError};
#[cfg(feature = "ecdsa-certs")]
use krabi_crypto_hal::{Hash, HashParams, State};

use super::*;
use crate::traits::verify_provider::{VerifierBackend, WithoutEd25519};
use fixed_bigint::FixedUInt;

/// Verification by the `ed25519_heapless` and `krabiecdsa` software
/// machines, hashing by [`RustCrypto`].
#[derive(Default)]
struct Machine {
    verifications: u32,
    verify_fails: bool,
    #[cfg(feature = "ecdsa-certs")]
    hashes: u32,
    #[cfg(feature = "ecdsa-certs")]
    hash_fails: bool,
}

impl ErrorType for Machine {
    type Error = ErrorKind;
}

impl Machine {
    fn verification(&mut self) -> Result<(), ErrorKind> {
        self.verifications += 1;
        if self.verify_fails {
            return Err(ErrorKind::Backend);
        }
        Ok(())
    }
}

impl Verify<HalEd25519> for Machine {
    fn verify(
        &mut self,
        input: &[u8],
        public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), HalVerifyError<ErrorKind>> {
        self.verification()?;
        ed25519_heapless::crypto_hal::Soft::<FixedUInt<u32, 16>>::new()
            .verify(input, public_key, signature)
    }
}

#[cfg(feature = "ecdsa-certs")]
impl Verify<HalEcdsaP256> for Machine {
    fn verify(
        &mut self,
        input: &[u8; 32],
        public_key: &[u8; 64],
        signature: &[u8; 64],
    ) -> Result<(), HalVerifyError<ErrorKind>> {
        self.verification()?;
        krabiecdsa::crypto_hal::Soft::<FixedUInt<u32, 8>>::new()
            .verify(input, public_key, signature)
    }
}

#[cfg(feature = "ecdsa-certs")]
impl Verify<HalEcdsaP384> for Machine {
    fn verify(
        &mut self,
        input: &[u8; 48],
        public_key: &[u8; 96],
        signature: &[u8; 96],
    ) -> Result<(), HalVerifyError<ErrorKind>> {
        self.verification()?;
        krabiecdsa::crypto_hal::Soft::<
            FixedUInt<u32, 12>,
            FixedUInt<u32, 12>,
            krabiecdsa::crypto_hal::NoMac,
            krabiecdsa::crypto_hal::Plain,
            krabiecdsa::p384::P384,
        >::new()
        .verify(input, public_key, signature)
    }
}

#[cfg(feature = "ecdsa-certs")]
impl HashParams<Sha384> for Machine {
    type State = sha2::Sha384;
}

#[cfg(feature = "ecdsa-certs")]
impl Hash<Sha384> for Machine {
    fn init(&mut self) -> Result<State<Sha384, Self::State>, ErrorKind> {
        self.hashes += 1;
        if self.hash_fails {
            return Err(ErrorKind::Backend);
        }
        Ok(State::new(sha2::Digest::new()))
    }

    fn update(
        &mut self,
        state: &mut State<Sha384, Self::State>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        sha2::Digest::update(state.as_inner_mut(), data);
        Ok(())
    }

    fn finalize(
        &mut self,
        state: State<Sha384, Self::State>,
        out: &mut [u8; 48],
    ) -> Result<(), ErrorKind> {
        out.copy_from_slice(&sha2::Digest::finalize(state.into_inner()));
        Ok(())
    }
}

#[cfg(feature = "ecdsa-certs")]
impl HashParams<Sha256> for Machine {
    type State = <RustCrypto as HashParams<Sha256>>::State;
}

#[cfg(feature = "ecdsa-certs")]
impl Hash<Sha256> for Machine {
    fn init(&mut self) -> Result<State<Sha256, Self::State>, ErrorKind> {
        self.hashes += 1;
        if self.hash_fails {
            return Err(ErrorKind::Backend);
        }
        RustCrypto.init()
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, Self::State>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        RustCrypto.update(state, data)
    }

    fn finalize(
        &mut self,
        state: State<Sha256, Self::State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        RustCrypto.finalize(state, out)
    }
}

mod ed25519 {
    use super::*;

    // RFC 8032 section 7.1, test 2.
    pub(super) const KEY: [u8; 32] =
        crate::hex_decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    pub(super) const MESSAGE: &[u8] = &[0x72];
    pub(super) const SIGNATURE: [u8; 64] = crate::hex_decode(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );

    fn key() -> CryptoHalEd25519Key {
        <CryptoHalEd25519 as SigVerifierProvider<Ed25519>>::prepare(&KEY).expect("any key")
    }

    #[test]
    fn the_machine_gives_the_verdict() {
        let mut machine = Machine::default();
        assert_eq!(key().verify_on(&mut machine, MESSAGE, &SIGNATURE), Ok(()));
        assert_eq!(
            key().verify_on(&mut machine, b"other", &SIGNATURE),
            Err(VerifyError::BadSignature)
        );
        let mut flipped = SIGNATURE;
        flipped[10] ^= 1;
        assert_eq!(
            key().verify_on(&mut machine, MESSAGE, &flipped),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(machine.verifications, 3);
    }

    #[test]
    fn a_failing_machine_is_not_a_bad_signature() {
        let mut machine = Machine {
            verify_fails: true,
            ..Machine::default()
        };
        assert_eq!(
            key().verify_on(&mut machine, MESSAGE, &SIGNATURE),
            Err(VerifyError::Machine)
        );
    }

    #[test]
    fn key_material_matches_only_the_prepared_key() {
        assert!(bool::from(key().matches(KEY)));
        let mut other = KEY;
        other[0] ^= 1;
        assert!(!bool::from(key().matches(other)));
    }

    #[test]
    fn other_algorithms_are_the_inner_backend_s() {
        const { assert!(<CryptoHalEd25519 as VerifierBackend>::OFFERS_ED25519) };
        // The machine verifies Ed25519 whatever the inner backend does.
        const {
            assert!(
                <CryptoHalEd25519<WithoutEd25519<RustCrypto>> as VerifierBackend>::OFFERS_ED25519
            )
        };
    }
}

#[cfg(feature = "ecdsa-certs")]
mod ecdsa_p256 {
    use super::*;
    use crate::backends::DerCert;
    use crate::traits::verify_provider::MaybeEcdsaBackend;
    use crate::traits::{CertParser, CertView};

    const SELF_SIGNED: &[u8] = include_bytes!("../../../../testdata/certs_chain/ca0.der");

    /// The fixture's signed part, its signature and its key.
    pub(super) fn fixture() -> (&'static [u8], &'static [u8], [u8; 65]) {
        let CertView::EcdsaP256 {
            tbs,
            signature,
            pubkey,
            ..
        } = DerCert::parse(SELF_SIGNED).expect("fixture parses")
        else {
            panic!("fixture is ECDSA P-256");
        };
        (tbs, signature, pubkey.try_into().expect("65 octets"))
    }

    fn key() -> CryptoHalEcdsaP256Key {
        <CryptoHalEcdsaP256 as SigVerifierProvider<EcdsaP256>>::prepare(&fixture().2)
            .expect("an uncompressed point")
    }

    #[test]
    fn the_machine_hashes_and_gives_the_verdict() {
        let (tbs, signature, _) = fixture();
        let mut machine = Machine::default();
        assert_eq!(
            key().verify_on(&mut machine, tbs, &EcdsaDerSig(signature)),
            Ok(())
        );
        assert_eq!((machine.hashes, machine.verifications), (1, 1));
        assert_eq!(
            key().verify_on(&mut machine, b"other", &EcdsaDerSig(signature)),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn a_signature_that_does_not_decode_never_reaches_the_machine() {
        let (tbs, signature, _) = fixture();
        let mut machine = Machine::default();
        for der in [&signature[..signature.len() - 1], &[], &[0x30, 0x00]] {
            assert_eq!(
                key().verify_on(&mut machine, tbs, &EcdsaDerSig(der)),
                Err(VerifyError::BadSignature)
            );
        }
        assert_eq!((machine.hashes, machine.verifications), (0, 0));
    }

    #[test]
    fn a_failing_machine_is_not_a_bad_signature() {
        let (tbs, signature, _) = fixture();
        let mut hash_fails = Machine {
            hash_fails: true,
            ..Machine::default()
        };
        assert_eq!(
            key().verify_on(&mut hash_fails, tbs, &EcdsaDerSig(signature)),
            Err(VerifyError::Machine)
        );
        let mut verify_fails = Machine {
            verify_fails: true,
            ..Machine::default()
        };
        assert_eq!(
            key().verify_on(&mut verify_fails, tbs, &EcdsaDerSig(signature)),
            Err(VerifyError::Machine)
        );
    }

    #[test]
    fn prepare_takes_only_an_uncompressed_point() {
        let mut compressed = fixture().2;
        compressed[0] = 0x02;
        assert!(
            <CryptoHalEcdsaP256 as SigVerifierProvider<EcdsaP256>>::prepare(&compressed).is_err()
        );
    }

    #[test]
    fn a_point_off_the_curve_is_the_machine_s_to_refuse() {
        let (tbs, signature, mut point) = fixture();
        point[64] ^= 1;
        let key = <CryptoHalEcdsaP256 as SigVerifierProvider<EcdsaP256>>::prepare(&point)
            .expect("an uncompressed point");
        let mut machine = Machine::default();
        assert_eq!(
            key.verify_on(&mut machine, tbs, &EcdsaDerSig(signature)),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(machine.verifications, 1);
    }

    #[test]
    fn key_material_matches_only_the_prepared_key() {
        let point = fixture().2;
        assert!(bool::from(key().matches(point)));
        let mut other = point;
        other[1] ^= 1;
        assert!(!bool::from(key().matches(other)));
    }

    #[test]
    fn other_algorithms_are_the_inner_backend_s() {
        assert_eq!(
            <CryptoHalEcdsaP256 as VerifierBackend>::OFFERS_ED25519,
            <RustCrypto as VerifierBackend>::OFFERS_ED25519
        );
        assert_eq!(
            <CryptoHalEcdsaP256 as MaybeEcdsaBackend>::OFFERS_ECDSA_P384,
            <RustCrypto as MaybeEcdsaBackend>::OFFERS_ECDSA_P384
        );
    }
}

#[cfg(feature = "ecdsa-certs")]
mod ecdsa_p384 {
    use super::*;
    use crate::backends::DerCert;
    use crate::traits::verify_provider::MaybeEcdsaBackend;
    use crate::traits::{CertParser, CertView};

    const SELF_SIGNED: [u8; 494] = crate::hex_decode(include_str!(
        "../../../../testdata/certs_ecdsa/p384_self_signed.hex"
    ));

    /// The fixture's signed part, its signature and its key.
    fn fixture() -> (&'static [u8], &'static [u8], [u8; 97]) {
        let CertView::EcdsaP384 {
            tbs,
            signature,
            pubkey,
            ..
        } = DerCert::parse(&SELF_SIGNED).expect("fixture parses")
        else {
            panic!("fixture is ECDSA P-384");
        };
        (tbs, signature, pubkey.try_into().expect("97 octets"))
    }

    fn key() -> CryptoHalEcdsaP384Key {
        <CryptoHalEcdsaP384 as SigVerifierProvider<EcdsaP384>>::prepare(&fixture().2)
            .expect("an uncompressed point")
    }

    #[test]
    fn the_machine_hashes_and_gives_the_verdict() {
        let (tbs, signature, _) = fixture();
        let mut machine = Machine::default();
        assert_eq!(
            key().verify_on(&mut machine, tbs, &EcdsaDerSig(signature)),
            Ok(())
        );
        assert_eq!((machine.hashes, machine.verifications), (1, 1));
        assert_eq!(
            key().verify_on(&mut machine, b"other", &EcdsaDerSig(signature)),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn a_signature_that_does_not_decode_never_reaches_the_machine() {
        let (tbs, signature, _) = fixture();
        let mut machine = Machine::default();
        for der in [&signature[..signature.len() - 1], &[], &[0x30, 0x00]] {
            assert_eq!(
                key().verify_on(&mut machine, tbs, &EcdsaDerSig(der)),
                Err(VerifyError::BadSignature)
            );
        }
        assert_eq!((machine.hashes, machine.verifications), (0, 0));
    }

    #[test]
    fn a_failing_machine_is_not_a_bad_signature() {
        let (tbs, signature, _) = fixture();
        for mut machine in [
            Machine {
                hash_fails: true,
                ..Machine::default()
            },
            Machine {
                verify_fails: true,
                ..Machine::default()
            },
        ] {
            assert_eq!(
                key().verify_on(&mut machine, tbs, &EcdsaDerSig(signature)),
                Err(VerifyError::Machine)
            );
        }
    }

    #[test]
    fn prepare_takes_only_an_uncompressed_point() {
        let mut compressed = fixture().2;
        compressed[0] = 0x03;
        assert!(
            <CryptoHalEcdsaP384 as SigVerifierProvider<EcdsaP384>>::prepare(&compressed).is_err()
        );
    }

    #[test]
    fn key_material_matches_only_the_prepared_key() {
        let point = fixture().2;
        assert!(bool::from(key().matches(point)));
        let mut other = point;
        other[96] ^= 1;
        assert!(!bool::from(key().matches(other)));
    }

    #[test]
    fn it_offers_p384_and_leaves_the_rest_to_the_inner_backend() {
        const { assert!(<CryptoHalEcdsaP384 as MaybeEcdsaBackend>::OFFERS_ECDSA_P384) };
        assert_eq!(
            <CryptoHalEcdsaP384 as MaybeEcdsaBackend>::OFFERS_ECDSA_P256,
            <RustCrypto as MaybeEcdsaBackend>::OFFERS_ECDSA_P256
        );
        const {
            assert!(
                <CryptoHalEcdsaP256<CryptoHalEcdsaP384> as MaybeEcdsaBackend>::OFFERS_ECDSA_P384
            )
        };
        const {
            assert!(
                <CryptoHalEcdsaP256<CryptoHalEcdsaP384> as MaybeEcdsaBackend>::OFFERS_ECDSA_P256
            )
        };
    }
}

/// The three adapters nested, with the built-in backend innermost.
#[cfg(all(feature = "ecdsa-certs", feature = "rsa-crypto-hal"))]
mod nested {
    use const_num_traits::Nct;
    use fixed_bigint::HeaplessBigInt;
    use krabi_crypto_hal::ModExp;
    use krabi_crypto_hal::alg::PublicExp;
    use modmath::SoftModExp;

    use super::*;
    use crate::backends::CryptoHalRsa;
    use crate::backends::crypto_hal_rsa::tests::{CONTENT, PSS_SIG};
    use crate::backends::rsa_sig::RsaSig;
    use crate::tests::rsa_key::{CLIENT_E, CLIENT_N};
    use crate::traits::cert::RsaCertSigAlg;
    use crate::traits::verify_provider::{
        MaybeEcdsaBackend, MaybeRsaBackend, VerifiesOn, WithoutP384,
    };
    use crate::traits::verify_strategy::RsaKeyMaterial;

    type Stack = CryptoHalEd25519<CryptoHalEcdsaP256<CryptoHalRsa<WithoutP384<RustCrypto>>>>;

    impl ModExp<PublicExp> for Machine {
        fn exp(
            &mut self,
            base: &[u8],
            exponent: &[u8],
            modulus: &[u8],
            out: &mut [u8],
        ) -> Result<(), ErrorKind> {
            self.verification()?;
            SoftModExp::<HeaplessBigInt<u32, 128, Nct>>::new().exp(base, exponent, modulus, out)
        }
    }

    fn verifies_on<B: VerifiesOn<H>, H>() {}

    #[test]
    fn each_algorithm_reaches_the_machine_through_the_stack() {
        verifies_on::<Stack, Machine>();
        const { assert!(<Stack as VerifierBackend>::OFFERS_ED25519) };
        const { assert!(<Stack as MaybeRsaBackend>::OFFERS_RSA) };
        const { assert!(!<Stack as MaybeEcdsaBackend>::OFFERS_ECDSA_P384) };

        let mut machine = Machine::default();

        let key = <Stack as SigVerifierProvider<Ed25519>>::prepare(&ed25519::KEY).unwrap();
        assert_eq!(
            key.verify_on(&mut machine, ed25519::MESSAGE, &ed25519::SIGNATURE),
            Ok(())
        );
        assert_eq!(machine.verifications, 1);

        let (tbs, signature, point) = ecdsa_p256::fixture();
        let key = <Stack as SigVerifierProvider<EcdsaP256>>::prepare(&point).unwrap();
        assert_eq!(
            key.verify_on(&mut machine, tbs, &EcdsaDerSig(signature)),
            Ok(())
        );
        assert_eq!(machine.verifications, 2);

        let key = <Stack as SigVerifierProvider<Rsa>>::prepare(RsaKeyMaterial {
            modulus: &CLIENT_N,
            exponent: CLIENT_E,
        })
        .unwrap();
        let pss = RsaSig {
            scheme: RsaCertSigAlg::PssSha256,
            bytes: &PSS_SIG,
        };
        assert_eq!(key.verify_on(&mut machine, CONTENT, &pss), Ok(()));
        assert_eq!(machine.verifications, 3);
    }
}
