//! [`RustCrypto`] as a public-key machine over the [`crate::bigint`] carriers
//! this build selects, and the canned handshakes replayed on it.

use core::any::TypeId;

use ed25519_heapless::crypto_hal::{Hardening as _, SoftSecret};
use krabi_crypto_hal::alg::{Ed25519, X25519};
use krabi_crypto_hal::{KxParams, Sign};
#[cfg(any(feature = "ecdsa", feature = "p256-kx"))]
use krabiecdsa::crypto_hal::Hardening as _;
#[cfg(feature = "rsa")]
use {
    krabi_crypto_hal::SigningKey,
    krabi_crypto_hal::alg::{RsaPss2048Sha256, Sha256},
    rsa::crypto_hal::{CrtKey, PublicKeyRef, verify_pss},
    rsa_client_key::crt::{
        CLIENT_DP_HEX, CLIENT_DQ_HEX, CLIENT_P_HEX, CLIENT_Q_HEX, CLIENT_QINV_HEX,
    },
    rsa_client_key::{CLIENT_E, CLIENT_N_HEX},
};

use crate::backends::RustCrypto;

#[cfg(feature = "rsa")]
#[allow(dead_code, reason = "the replays sign with the CRT form only")]
#[path = "../../../../tests/common/rsa_client_key.rs"]
mod rsa_client_key;

#[cfg(all(
    feature = "cert-der",
    feature = "cipher-aes",
    feature = "x25519-group",
    any(not(feature = "p256-group"), feature = "ecdsa", feature = "p256-kx"),
    not(feature = "mldsa"),
    not(feature = "mlkem")
))]
mod replay;

/// The client key of the RSA mTLS capture.
#[cfg(feature = "rsa")]
fn rsa_client_key() -> SigningKey<RsaPss2048Sha256, CrtKey<256, 128>> {
    SigningKey::new(
        CrtKey::from_components(
            &crate::hex_decode::<256>(CLIENT_N_HEX),
            &CLIENT_E.to_be_bytes(),
            &crate::hex_decode::<128>(CLIENT_P_HEX),
            &crate::hex_decode::<128>(CLIENT_Q_HEX),
            &crate::hex_decode::<128>(CLIENT_DP_HEX),
            &crate::hex_decode::<128>(CLIENT_DQ_HEX),
            &crate::hex_decode::<128>(CLIENT_QINV_HEX),
        )
        .unwrap(),
    )
}

#[test]
fn ed25519_signing_is_deterministic_blinded_or_not() {
    let mut machine = RustCrypto;
    let key = machine.import_ed25519_key(&[7; 32], &[0; 32]).unwrap();
    let mut signatures = [[0; 64]; 2];
    for (signature, entropy) in signatures.iter_mut().zip([[1; 32], [2; 32]]) {
        Sign::<Ed25519>::sign(&mut machine, &key, b"signed content", &entropy, signature).unwrap();
    }
    // RFC 8032: blinding masks the computation and leaves the signature alone.
    assert_eq!(signatures[0], signatures[1]);
}

#[test]
fn x25519_follows_blinding() {
    assert_eq!(
        TypeId::of::<<RustCrypto as KxParams<X25519>>::Secret>(),
        TypeId::of::<SoftSecret<super::curve25519::Hardening>>()
    );
    assert_eq!(
        super::curve25519::Hardening::BLIND,
        cfg!(feature = "blinding")
    );
}

#[cfg(any(feature = "ecdsa", feature = "p256-kx"))]
#[test]
fn nist_curves_follow_blinding() {
    assert_eq!(super::nist::Hardening::BLIND, cfg!(feature = "blinding"));
}

#[cfg(feature = "rsa")]
#[test]
fn rsa_pss_signs_and_verifies_on_the_machine() {
    let digest = [0x5a; 32];
    let mut signature = [0; 256];
    Sign::<RsaPss2048Sha256>::sign(
        &mut RustCrypto,
        &rsa_client_key(),
        &digest,
        &[3; 32],
        &mut signature,
    )
    .unwrap();
    let n = crate::hex_decode::<256>(CLIENT_N_HEX);
    let e = CLIENT_E.to_be_bytes();
    let public = PublicKeyRef::new(&n, &e).unwrap();
    verify_pss::<Sha256, _>(
        &mut RustCrypto,
        &public,
        &digest,
        &signature,
        Some(32),
        &mut [0; 256],
    )
    .expect("the signature verifies");
}
