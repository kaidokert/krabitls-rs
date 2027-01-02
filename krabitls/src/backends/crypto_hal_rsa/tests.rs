use const_num_traits::Nct;
use fixed_bigint::HeaplessBigInt;
use krabi_crypto_hal::alg::{PublicExp, Sha256};
use krabi_crypto_hal::{ErrorKind, ErrorType, Hash, HashParams, ModExp, State};
use modmath::SoftModExp;
#[cfg(feature = "rsa")]
use signature::Verifier;

use super::CryptoHalRsa;
#[cfg(feature = "rsa")]
use crate::backends::RsaVerifierKey;
use crate::backends::RustCrypto;
use crate::backends::rsa_sig::RsaSig;
use crate::tests::rsa_key::{CLIENT_E, CLIENT_N};
#[cfg(feature = "rsa-3072")]
use crate::tests::rsa_key::{KAT_3072_MSG, KAT_3072_N, KAT_3072_SIG};
#[cfg(feature = "rsa-4096")]
use crate::tests::rsa_key::{KAT_4096_MSG, KAT_4096_N, KAT_4096_SIG};
use crate::traits::cert::RsaCertSigAlg;
use crate::traits::verify_provider::{
    Ed25519, MaybeRsaBackend, Rsa, SigVerifierProvider, VerifierBackend, VerifyError, VerifyOn,
    WithoutEd25519,
};
use crate::traits::verify_strategy::{RsaKeyMaterial, VerifierKeyMaterial};

/// Exponentiation by `modmath` up to 4096 bits, hashing by [`RustCrypto`].
struct Machine {
    exp_fails: bool,
    hashes: u32,
    /// The hash, counted from 1, that fails to start. 0 for none.
    hash_fails_at: u32,
}

impl ErrorType for Machine {
    type Error = ErrorKind;
}

impl Machine {
    fn sound() -> Self {
        Self {
            exp_fails: false,
            hashes: 0,
            hash_fails_at: 0,
        }
    }

    fn exp_failing() -> Self {
        Self {
            exp_fails: true,
            ..Self::sound()
        }
    }

    fn hash_failing_at(at: u32) -> Self {
        Self {
            hash_fails_at: at,
            ..Self::sound()
        }
    }
}

impl ModExp<PublicExp> for Machine {
    fn exp(
        &mut self,
        base: &[u8],
        exponent: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), ErrorKind> {
        if self.exp_fails {
            return Err(ErrorKind::Backend);
        }
        SoftModExp::<HeaplessBigInt<u32, 128, Nct>>::new().exp(base, exponent, modulus, out)
    }
}

impl HashParams<Sha256> for Machine {
    type State = <RustCrypto as HashParams<Sha256>>::State;
}

impl Hash<Sha256> for Machine {
    fn init(&mut self) -> Result<State<Sha256, Self::State>, ErrorKind> {
        self.hashes += 1;
        if self.hashes == self.hash_fails_at {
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

type OnMachine = CryptoHalRsa;
type Key = <OnMachine as SigVerifierProvider<Rsa>>::Verifier;

fn prepare(modulus: &[u8], exponent: u32) -> Option<Key> {
    <OnMachine as SigVerifierProvider<Rsa>>::prepare(RsaKeyMaterial { modulus, exponent }).ok()
}

fn key() -> Key {
    prepare(&CLIENT_N, CLIENT_E).expect("the fixture key is accepted")
}

fn pss(bytes: &[u8]) -> RsaSig<'_> {
    RsaSig {
        scheme: RsaCertSigAlg::PssSha256,
        bytes,
    }
}

pub(crate) const CONTENT: &[u8] = b"stand-in CertificateVerify signed content";

/// `CONTENT` signed with the fixture key, PSS with SHA-256 and a 32-octet
/// salt.
pub(crate) const PSS_SIG: [u8; 256] = crate::hex_decode(
    "1ed2ff47ae91a4f0cb4e32be650da72dcb97044202037e067a805e6858992363\
     425f8bf92ec75c804133ed1c04db1941a58b78521cd43899ce91c02eef62b10a\
     94269ebda941ff12a8bff74bbd34287644082f00b6c77b6ba1c6fa21cb440456\
     1f669c430a92fd97615e607c626a79da1434c6e075190349f5be477f10ae8180\
     85be65e450c5eba899b6c0f3ef65fe8f0c6f3f07ef7c93430366888bbd4f9e3a\
     4b5065b3d0b1163e44d8f7f0fad70247db77f08754cee46c7851d2057b6ff54e\
     0bb6ce5c4230cb2780c64559c2ee38dbbddfa3a116da692d96d5254f61213af3\
     2a25a717121ea1e6ea8511e7fd67bdeb7875389ba5959ebb2c15e5a69c8edcc7",
);

/// Whether the machine accepts `sig` as a PSS signature of `content` by the
/// key `(modulus, exponent)`.
pub(crate) fn verifies_pss(modulus: &[u8], exponent: u32, content: &[u8], sig: &[u8]) -> bool {
    prepare(modulus, exponent).is_some_and(|key| {
        key.verify_on(&mut Machine::sound(), content, &pss(sig))
            .is_ok()
    })
}

#[test]
fn pss_verifies_as_in_software() {
    let sig = &PSS_SIG;
    let vk = key();

    #[cfg(feature = "rsa")]
    RsaVerifierKey::new(&CLIENT_N, CLIENT_E)
        .expect("vk")
        .verify(CONTENT, &pss(sig))
        .expect("in software");
    vk.verify_on(&mut Machine::sound(), CONTENT, &pss(sig))
        .expect("on the machine");
    assert!(verifies_pss(&CLIENT_N, CLIENT_E, CONTENT, sig));
    assert!(!verifies_pss(&CLIENT_N, CLIENT_E, b"other content", sig));
    let mut machine = Machine::sound();
    assert_eq!(
        vk.verify_on(&mut machine, CONTENT, &pss(&sig[..255])),
        Err(VerifyError::BadSignature)
    );
    assert_eq!(machine.hashes, 0);
    let mut flipped = sig.to_vec();
    flipped[100] ^= 1;
    assert_eq!(
        vk.verify_on(&mut Machine::sound(), CONTENT, &pss(&flipped)),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn a_failing_exponentiation_is_a_machine_failure() {
    assert_eq!(
        key().verify_on(&mut Machine::exp_failing(), CONTENT, &pss(&PSS_SIG)),
        Err(VerifyError::Machine)
    );
}

#[test]
fn a_failing_hash_is_a_machine_failure() {
    let vk = key();
    // The message digest, the seven MGF1 blocks of a 2048-bit key and the
    // salted hash.
    const HASHES_PER_PSS: u32 = 9;
    for at in 1..=HASHES_PER_PSS {
        assert_eq!(
            vk.verify_on(&mut Machine::hash_failing_at(at), CONTENT, &pss(&PSS_SIG)),
            Err(VerifyError::Machine),
            "hash {at}"
        );
    }
    let mut machine = Machine::sound();
    vk.verify_on(&mut machine, CONTENT, &pss(&PSS_SIG))
        .expect("on the machine");
    assert_eq!(machine.hashes, HASHES_PER_PSS);
}

#[test]
fn prepare_refuses_keys_the_software_verifier_refuses() {
    assert!(prepare(&CLIENT_N[..255], CLIENT_E).is_none());
    assert!(prepare(&[0xff; 100], CLIENT_E).is_none());
    let mut even = CLIENT_N;
    even[255] &= 0xfe;
    assert!(prepare(&even, CLIENT_E).is_none());
    assert!(prepare(&CLIENT_N, 1).is_none());
    assert!(prepare(&CLIENT_N, 65536).is_none());
}

#[test]
fn prepare_accepts_the_widths_the_features_enable() {
    assert!(prepare(&[0xff; 256], CLIENT_E).is_some());
    assert_eq!(
        prepare(&[0xff; 128], CLIENT_E).is_some(),
        cfg!(feature = "rsa-1024")
    );
    assert_eq!(
        prepare(&[0xff; 384], CLIENT_E).is_some(),
        cfg!(feature = "rsa-3072")
    );
    assert_eq!(
        prepare(&[0xff; 512], CLIENT_E).is_some(),
        cfg!(feature = "rsa-4096")
    );
}

#[cfg(feature = "rsa-3072")]
#[test]
fn pss_verifies_at_3072_bits() {
    assert!(verifies_pss(
        &KAT_3072_N,
        65537,
        KAT_3072_MSG,
        &KAT_3072_SIG
    ));
    assert!(!verifies_pss(&KAT_3072_N, 65537, CONTENT, &KAT_3072_SIG));
}

#[cfg(feature = "rsa-4096")]
#[test]
fn pss_verifies_at_4096_bits() {
    assert!(verifies_pss(
        &KAT_4096_N,
        65537,
        KAT_4096_MSG,
        &KAT_4096_SIG
    ));
    assert!(!verifies_pss(&KAT_4096_N, 65537, CONTENT, &KAT_4096_SIG));
}

#[test]
fn prepare_refuses_a_short_modulus_padded_to_an_accepted_width() {
    for significant in [128, 66, 62] {
        let mut padded = [0u8; 256];
        padded[256 - significant..].fill(0xff);
        assert!(prepare(&padded, CLIENT_E).is_none(), "{significant}");
    }
}

#[test]
fn key_material_matches_only_the_prepared_key() {
    let vk = key();
    let matches = |modulus: &[u8], exponent| -> bool {
        vk.matches(RsaKeyMaterial { modulus, exponent }).into()
    };
    assert!(matches(&CLIENT_N, CLIENT_E));
    assert!(!matches(&CLIENT_N, 3));
    assert!(!matches(&CLIENT_N[..255], CLIENT_E));
    let mut other = CLIENT_N;
    other[0] ^= 1;
    assert!(!matches(&other, CLIENT_E));
}

#[test]
fn other_algorithms_are_the_inner_backend_s() {
    type NoEd25519 = CryptoHalRsa<WithoutEd25519<RustCrypto>>;
    // The public key of RFC 8032 section 7.1, test 1.
    const ED25519_KEY: [u8; 32] =
        crate::hex_decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");

    const { assert!(<OnMachine as MaybeRsaBackend>::OFFERS_RSA) };
    assert_eq!(
        <OnMachine as VerifierBackend>::OFFERS_ED25519,
        <RustCrypto as VerifierBackend>::OFFERS_ED25519
    );
    assert_eq!(
        <OnMachine as SigVerifierProvider<Ed25519>>::prepare(&ED25519_KEY).is_ok(),
        <RustCrypto as SigVerifierProvider<Ed25519>>::prepare(&ED25519_KEY).is_ok()
    );
    const { assert!(!<NoEd25519 as VerifierBackend>::OFFERS_ED25519) };
    assert!(<NoEd25519 as SigVerifierProvider<Ed25519>>::prepare(&ED25519_KEY).is_err());
    assert!(
        <NoEd25519 as SigVerifierProvider<Rsa>>::prepare(RsaKeyMaterial {
            modulus: &CLIENT_N,
            exponent: CLIENT_E,
        })
        .is_ok()
    );
}

#[cfg(not(feature = "rsa_pss_only"))]
mod pkcs1v15 {
    use super::*;

    const MESSAGE: &[u8] = b"a PKCS#1 v1.5 signed message";
    /// `MESSAGE` signed with `CLIENT_D`, SHA-256.
    const PKCS1V15_SIG: [u8; 256] = crate::hex_decode(
        "3cbc56b09d0da0ea63b39846194e8ebf5aac3f6a03a546855d2ea0e2fd234c0e\
         7438e12527499a019935d7abf485bdd71afc2302340ece3d01965ef16d7ba026\
         bbffaf99426c30ce0a7c8cd49fffc7f7522485f42372d66ce4ca3f3a70559020\
         e56bc1c757056abd8976ffc66bce89de4cd9e24b8c2eef366d49aa63d4068ed4\
         c968d3d39e08571382e24c87b0a6457eb5b0c88131d4cdf4e7b07a61679fee0f\
         b4624cd597a331d2c7047cc2304b870d52eb2a78c9fecf5d85b4077d5a1bf049\
         4179a0face2a41e29405dbe8b2337641b576f985df228a0fc46be001fd92031c\
         7e33d958bab7d633d8a4f25dd4b6bbf8dfea952aba424476e52321403e6e4490",
    );

    fn pkcs1v15(bytes: &[u8]) -> RsaSig<'_> {
        RsaSig {
            scheme: RsaCertSigAlg::Pkcs1v15Sha256,
            bytes,
        }
    }

    #[test]
    fn verifies_as_in_software() {
        let vk = key();
        let sig = pkcs1v15(&PKCS1V15_SIG);

        #[cfg(feature = "rsa")]
        RsaVerifierKey::new(&CLIENT_N, CLIENT_E)
            .expect("vk")
            .verify(MESSAGE, &sig)
            .expect("in software");
        vk.verify_on(&mut Machine::sound(), MESSAGE, &sig)
            .expect("on the machine");
        assert_eq!(
            vk.verify_on(&mut Machine::sound(), b"another message", &sig),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn a_signature_verifies_only_under_its_own_scheme() {
        let vk = key();
        assert_eq!(
            vk.verify_on(&mut Machine::sound(), MESSAGE, &pss(&PKCS1V15_SIG)),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            vk.verify_on(&mut Machine::sound(), CONTENT, &pkcs1v15(&PSS_SIG)),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn a_failing_machine_is_not_a_bad_signature() {
        let sig = pkcs1v15(&PKCS1V15_SIG);
        assert_eq!(
            key().verify_on(&mut Machine::hash_failing_at(1), MESSAGE, &sig),
            Err(VerifyError::Machine)
        );
        assert_eq!(
            key().verify_on(&mut Machine::exp_failing(), MESSAGE, &sig),
            Err(VerifyError::Machine)
        );
    }
}
