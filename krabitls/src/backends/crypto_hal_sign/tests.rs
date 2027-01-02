use fixed_bigint::FixedUInt;
use krabi_crypto_hal::alg::{EcdsaP256 as HalEcdsaP256, Ed25519 as HalEd25519, Sha256};
use krabi_crypto_hal::{ErrorKind, Hash, Sign, Verify};
use krabitls_fixtures::{EntropyExhausted, SeededRng};
use rand_core::{TryCryptoRng, TryRng};

use super::{CryptoHalEcdsaP256Signer, CryptoHalEd25519Signer};
use crate::test_machine::OneHashAtATime;
use crate::traits::client_auth::{ClientAuth, ClientAuthError};

const CONTENT: &[u8] = b"TLS 1.3, client CertificateVerify\x00<transcript-hash>";
const SEED: [u8; 32] = [0x11; 32];
const LEAF: &[u8] = b"leaf-der";

struct NoEntropy;

impl TryRng for NoEntropy {
    type Error = EntropyExhausted;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(EntropyExhausted)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(EntropyExhausted)
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        Err(EntropyExhausted)
    }
}

impl TryCryptoRng for NoEntropy {}

/// `r || s` from the DER `ECDSA-Sig-Value` the signer produced.
fn p1363(der: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut rest = &der[2..];
    for half in out.chunks_mut(32) {
        let len = usize::from(rest[1]);
        let int = &rest[2..2 + len];
        let int = &int[int.len().saturating_sub(32)..];
        half[32 - int.len()..].copy_from_slice(int);
        rest = &rest[2 + len..];
    }
    out
}

#[test]
fn ed25519_is_signed_on_the_machine() {
    let mut machine = OneHashAtATime::default();
    let key = OneHashAtATime::ed25519_key(&SEED);
    let signer = CryptoHalEd25519Signer::new(&key, LEAF);
    let sig = signer
        .sign(&mut machine, CONTENT, &mut SeededRng::new(0))
        .unwrap();

    let mut public = [0u8; 32];
    Sign::<HalEd25519>::public_key(&mut machine, &key, &mut public).unwrap();
    ed25519_heapless::crypto_hal::Soft::<FixedUInt<u32, 16>>::new()
        .verify(CONTENT, &public, &sig[..].try_into().unwrap())
        .unwrap();
    assert_eq!(machine.signatures, 1);
    assert_eq!(
        ClientAuth::<SeededRng, OneHashAtATime>::cert_der(&signer),
        LEAF
    );
}

#[test]
fn ecdsa_p256_is_hashed_and_signed_on_the_machine() {
    let mut machine = OneHashAtATime::default();
    let key = OneHashAtATime::ecdsa_p256_key(&SEED);
    let signer = CryptoHalEcdsaP256Signer::new(&key, LEAF);
    let der = signer
        .sign(&mut machine, CONTENT, &mut SeededRng::new(0))
        .unwrap();

    let mut public = [0u8; 64];
    Sign::<HalEcdsaP256>::public_key(&mut machine, &key, &mut public).unwrap();
    let mut hashed = [0u8; 32];
    Hash::<Sha256>::digest(&mut crate::backends::RustCrypto, CONTENT, &mut hashed).unwrap();
    krabiecdsa::crypto_hal::Soft::<FixedUInt<u32, 8>>::new()
        .verify(&hashed, &public, &p1363(&der))
        .unwrap();
    assert_eq!((machine.signatures, machine.opened), (1, 1));
}

#[test]
fn the_machine_fault_decides_the_error() {
    for (fault, expected) in [
        (None, ClientAuthError::Machine),
        (Some(ErrorKind::Busy), ClientAuthError::Machine),
        (Some(ErrorKind::InvalidInput), ClientAuthError::BadKey),
        (Some(ErrorKind::Denied), ClientAuthError::Refused),
    ] {
        let mut machine = OneHashAtATime {
            fail_signature_at: 1,
            signature_fault: fault,
            ..OneHashAtATime::default()
        };
        let key = OneHashAtATime::ed25519_key(&SEED);
        let signed = CryptoHalEd25519Signer::new(&key, LEAF).sign(
            &mut machine,
            CONTENT,
            &mut SeededRng::new(0),
        );
        assert_eq!(signed.err(), Some(expected), "{fault:?}");

        let key = OneHashAtATime::ecdsa_p256_key(&SEED);
        let signed = CryptoHalEcdsaP256Signer::new(&key, LEAF).sign(
            &mut machine,
            CONTENT,
            &mut SeededRng::new(0),
        );
        // The second signature goes through.
        assert!(signed.is_ok(), "{fault:?}");
    }
}

#[test]
fn no_entropy_asks_the_machine_for_no_signature() {
    let mut machine = OneHashAtATime::default();
    let key = OneHashAtATime::ed25519_key(&SEED);
    let signed =
        CryptoHalEd25519Signer::new(&key, LEAF).sign(&mut machine, CONTENT, &mut NoEntropy);
    assert_eq!(signed.err(), Some(ClientAuthError::Rng));

    let key = OneHashAtATime::ecdsa_p256_key(&SEED);
    let signed =
        CryptoHalEcdsaP256Signer::new(&key, LEAF).sign(&mut machine, CONTENT, &mut NoEntropy);
    assert_eq!(signed.err(), Some(ClientAuthError::Rng));
    assert_eq!((machine.signatures, machine.opened), (0, 0));
}

#[test]
fn a_hash_the_machine_cannot_open_is_a_machine_failure() {
    let mut machine = OneHashAtATime::default();
    let transcript = Hash::<Sha256>::init(&mut machine).unwrap();
    let key = OneHashAtATime::ecdsa_p256_key(&SEED);
    let signed = CryptoHalEcdsaP256Signer::new(&key, LEAF).sign(
        &mut machine,
        CONTENT,
        &mut SeededRng::new(0),
    );
    assert_eq!(signed.err(), Some(ClientAuthError::Machine));
    assert_eq!(machine.signatures, 0);
    Hash::<Sha256>::discard_state(&mut machine, transcript).unwrap();
}

/// A key the machine can hold but not sign with: the tests reach the
/// signature only to fail it.
#[cfg(feature = "rsa-certs")]
fn unusable_rsa_key<S, const K: usize, const H: usize>()
-> krabi_crypto_hal::SigningKey<S, rsa::crypto_hal::CrtKey<K, H>> {
    krabi_crypto_hal::SigningKey::new(
        rsa::crypto_hal::CrtKey::from_components(
            &[0xff; K],
            &[1, 0, 1],
            &[0xff; H],
            &[0xff; H],
            &[1],
            &[1],
            &[1],
        )
        .unwrap(),
    )
}

/// The RSA signer at width `S`: how a refused signature, missing entropy and
/// a busy hash are reported, and that none of them leaves a hash open.
#[cfg(feature = "rsa-certs")]
fn rsa_failures_are_reported<S, const K: usize, const H: usize>()
where
    S: super::RsaPssWidth,
    OneHashAtATime: Sign<S, SigningKey = rsa::crypto_hal::CrtKey<K, H>>,
{
    let key = unusable_rsa_key::<S, K, H>();
    let signer = super::CryptoHalRsaSigner::new(&key, LEAF);
    for (fault, expected) in [
        (None, ClientAuthError::Machine),
        (Some(ErrorKind::Busy), ClientAuthError::Machine),
        (Some(ErrorKind::InvalidInput), ClientAuthError::BadKey),
        (Some(ErrorKind::Denied), ClientAuthError::Refused),
    ] {
        let mut machine = OneHashAtATime {
            fail_signature_at: 1,
            signature_fault: fault,
            ..OneHashAtATime::default()
        };
        let signed = signer.sign(&mut machine, CONTENT, &mut SeededRng::new(0));
        assert_eq!(signed.err(), Some(expected), "{fault:?}");
        assert_eq!((machine.signatures, machine.opened), (1, 1), "{fault:?}");
        assert!(!machine.open, "{fault:?}");
    }

    let mut machine = OneHashAtATime::default();
    let signed = signer.sign(&mut machine, CONTENT, &mut NoEntropy);
    assert_eq!(signed.err(), Some(ClientAuthError::Rng));
    assert_eq!((machine.signatures, machine.opened), (0, 0));

    let transcript = Hash::<Sha256>::init(&mut machine).unwrap();
    let signed = signer.sign(&mut machine, CONTENT, &mut SeededRng::new(0));
    assert_eq!(signed.err(), Some(ClientAuthError::Machine));
    assert_eq!(machine.signatures, 0);
    Hash::<Sha256>::discard_state(&mut machine, transcript).unwrap();
    assert_eq!(
        ClientAuth::<SeededRng, OneHashAtATime>::scheme(&signer),
        crate::consts::SIG_SCHEME_RSA_PSS_RSAE_SHA256
    );
}

#[test]
#[cfg(feature = "rsa-certs")]
fn rsa_2048_failures_are_reported() {
    rsa_failures_are_reported::<krabi_crypto_hal::alg::RsaPss2048Sha256, 256, 128>();
}

#[test]
#[cfg(feature = "rsa-3072")]
fn rsa_3072_failures_are_reported() {
    rsa_failures_are_reported::<krabi_crypto_hal::alg::RsaPss3072Sha256, 384, 192>();
}

#[test]
#[cfg(feature = "rsa-4096")]
fn rsa_4096_failures_are_reported() {
    rsa_failures_are_reported::<krabi_crypto_hal::alg::RsaPss4096Sha256, 512, 256>();
}
