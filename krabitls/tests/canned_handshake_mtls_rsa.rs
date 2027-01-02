//! Hermetic RSA mutual-TLS regression test: drives `DefaultStream::connect`
//! end-to-end through a seed-0 fixture whose server flight carries a
//! `CertificateRequest`, exercising the `WithClientAuth` path with an
//! [`RsaClientAuth`] signer (RSA-2048, `rsa_pss_rsae_sha256`
//! `CertificateVerify`) — no network, no OS RNG. The PSS salt comes from the
//! seeded connection entropy, so the client flight replays byte-exact.
//! Fixtures were captured once against a local `openssl s_server -tls1_3
//! -Verify` mutual-auth handshake (see `gen_mtls_rsa_fixtures.rs`).

// AES-128-GCM + ed25519 server leaf, `rsa` on (it shifts the ClientHello's
// signature_algorithms, so the capture requires it). `mldsa`/`mlkem`/
// `chacha20`/`ecdsa` shift the captured bytes further and are excluded like
// the sibling fixtures.
#![cfg(all(
    feature = "cipher-aes",
    feature = "rsa",
    not(feature = "chacha20"),
    not(feature = "mldsa"),
    not(feature = "mlkem"),
    not(feature = "ecdsa-certs"),
    // Blinding draws extra keygen entropy, shifting the seed-0 wire bytes off the
    // capture; this byte-golden fixture only reproduces with blinding off.
    not(feature = "blinding")
))]

use const_num_traits::Nct;
use fixed_bigint::HeaplessBigInt;
use krabi_crypto_hal::alg::{RsaPss2048Sha256, Sha256};
use krabi_crypto_hal::{ErrorKind as MachineError, SigningKey};
use krabitls::backends::{CryptoHalRsaSigner, DerCert, RustCrypto};
use krabitls::client::error::ClientAuthFlightError;
use krabitls::client::{
    ClientAuthError, ClientConfig, ClientParams, ConfigSuitePolicy, ConnectError, ConnectionError,
    DefaultScratch, DefaultStream, DefaultVerify, HandshakeError, RsaClientAuth,
    RuntimeSuitePolicy, TlsStream,
};
use krabitls_fixtures::{CannedError, CannedTransport, SeededRng};
use modmath::SoftModExp;
use rsa::crypto_hal::{CrtKey, PublicKeyRef, verify_pss_split};

#[path = "common/board.rs"]
mod board;
mod common;
#[path = "common/rsa_client_key.rs"]
mod rsa_client_key;

use board::{Board, Lent};
use common::parse_hex;
use rsa_client_key::crt::{
    CLIENT_DP_HEX, CLIENT_DQ_HEX, CLIENT_P_HEX, CLIENT_Q_HEX, CLIENT_QINV_HEX,
};
use rsa_client_key::{CLIENT_D_HEX, CLIENT_E, CLIENT_N_HEX};

const CLIENT_HELLO_HEX: &str =
    include_str!("../../testdata/packets_mtls_rsa/001_c2s_ClientHello.hex");
const SERVER_HELLO_HEX: &str =
    include_str!("../../testdata/packets_mtls_rsa/002_s2c_ServerHello.hex");
const SERVER_FLIGHT_HEX: &str =
    include_str!("../../testdata/packets_mtls_rsa/003_s2c_ServerFlight_encrypted.hex");
const CLIENT_FLIGHT_HEX: &str =
    include_str!("../../testdata/packets_mtls_rsa/004_c2s_ClientSecondFlight_encrypted.hex");

/// The client's RSA-2048 leaf, sent in the client `Certificate`.
const CLIENT_LEAF_DER: &[u8] = include_bytes!("../../testdata/packets_mtls_rsa/client_leaf.der");

#[test]
fn facade_completes_rsa_mtls_handshake_against_canned_fixtures() {
    let mut server_stream = parse_hex(SERVER_HELLO_HEX);
    server_stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));

    let n = parse_hex(CLIENT_N_HEX);
    let d = parse_hex(CLIENT_D_HEX);
    let signer = RsaClientAuth::from_components(&n, CLIENT_E, &d, CLIENT_LEAF_DER)
        .expect("fixture RSA components accepted");
    let params = ClientParams::self_signed("mtls-fixture.local")
        .suite_policy(RuntimeSuitePolicy::Default)
        .with_client_auth(&signer);

    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let transport = CannedTransport::<2048>::new(&server_stream);

    let tls = DefaultStream::connect(&params, &mut scratch, transport, &mut rng)
        .expect("facade must complete the seed-0 RSA mTLS handshake against canned fixtures");

    // Protected TX must be byte-identical to the capture: ClientHello plus
    // the coalesced `Certificate || CertificateVerify || Finished`. This
    // pins the whole path — CertificateRequest parse, sig_algs check, the
    // PSS signature (incl. the entropy-derived salt), and flight framing.
    let mut expected_tx = parse_hex(CLIENT_HELLO_HEX);
    expected_tx.extend_from_slice(&parse_hex(CLIENT_FLIGHT_HEX));
    assert_eq!(
        tls.transport().captured_tx(),
        expected_tx.as_slice(),
        "client RSA mTLS second flight diverged from the captured reference",
    );
}

/// The client's signature on the board; the server's verified in software.
struct SignedOnBoard<'a>(Lent<'a>);

impl<'a> ClientConfig for SignedOnBoard<'a> {
    type Machine = &'a mut Board;
    type CertParser = DerCert;
    type Verifiers = RustCrypto;
    type Kx = RustCrypto;

    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

fn client_key() -> SigningKey<RsaPss2048Sha256, CrtKey<256, 128>> {
    SigningKey::new(
        CrtKey::from_components(
            &parse_hex(CLIENT_N_HEX),
            &CLIENT_E.to_be_bytes(),
            &parse_hex(CLIENT_P_HEX),
            &parse_hex(CLIENT_Q_HEX),
            &parse_hex(CLIENT_DP_HEX),
            &parse_hex(CLIENT_DQ_HEX),
            &parse_hex(CLIENT_QINV_HEX),
        )
        .unwrap(),
    )
}

/// The mTLS handshake with the client's signature on `board`. What the
/// client sent.
fn mtls_signed_on(board: &mut Board) -> Result<Vec<u8>, ConnectError<CannedError>> {
    let key = client_key();
    let signer = CryptoHalRsaSigner::new(&key, CLIENT_LEAF_DER);
    let params = ClientParams::self_signed("mtls-fixture.local")
        .suite_policy(RuntimeSuitePolicy::Default)
        .with_client_auth(&signer);
    let mut server_stream = parse_hex(SERVER_HELLO_HEX);
    server_stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));
    let mut scratch = DefaultScratch::new();
    TlsStream::<_, SignedOnBoard, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        board,
        &params,
        &mut scratch,
        CannedTransport::<2048>::new(&server_stream),
        &mut SeededRng::new(0),
    )
    .map(|tls| tls.transport().captured_tx().to_vec())
}

/// A board with the hash state the signed content needs beside the
/// transcript's.
fn spare_hash() -> Board {
    Board {
        extra_hash_states: 1,
        ..Board::default()
    }
}

#[test]
fn rsa_pss_is_signed_on_the_lent_board() {
    let mut board = spare_hash();
    let sent = mtls_signed_on(&mut board).expect("the handshake completes");

    // The salt is derived differently from the built-in signer's, so the
    // signature differs from the capture's. Under the same record keys the
    // rest of the ciphertext matches up to it: the ClientHello, the second
    // flight's record header, the Certificate, and the CertificateVerify's
    // type and scheme.
    let mut captured = parse_hex(CLIENT_HELLO_HEX);
    let flight = captured.len();
    captured.extend_from_slice(&parse_hex(CLIENT_FLIGHT_HEX));
    let scheme = flight + 5 + (4 + 1 + 3 + 3 + CLIENT_LEAF_DER.len() + 2) + 4;
    assert_eq!(sent.len(), captured.len());
    assert_eq!(sent[..scheme + 2], captured[..scheme + 2]);
    assert_eq!(board.signatures, 1);
    assert!(board.holds_nothing());

    // The signature verifies under the key the client certificate carries.
    let n = parse_hex(CLIENT_N_HEX);
    let e = CLIENT_E.to_be_bytes();
    assert!(CLIENT_LEAF_DER.windows(n.len()).any(|window| window == n));
    let (digest, signature) = board.rsa_signed.expect("the board signed");
    let public = PublicKeyRef::new(&n, &e).unwrap();
    let mut storage = [0u8; 256];
    verify_pss_split::<Sha256, _, _>(
        &mut SoftModExp::<HeaplessBigInt<u32, 64, Nct>>::new(),
        &mut RustCrypto,
        &public,
        &digest,
        &signature,
        Some(32),
        &mut storage,
    )
    .expect("the CertificateVerify signature verifies");
}

#[test]
fn signing_needs_a_second_hash_state() {
    let mut board = Board::default();
    let failed = mtls_signed_on(&mut board);
    assert!(
        matches!(
            failed,
            Err(ConnectError::Handshake(HandshakeError::Connection(
                ConnectionError::ClientAuth(ClientAuthFlightError::Sign(ClientAuthError::Machine))
            )))
        ),
        "{failed:?}"
    );
    assert_eq!(board.signatures, 0);
    assert!(board.holds_nothing());
}

#[test]
fn a_failing_signature_is_reported_by_its_cause() {
    for (fault, expected) in [
        (None, ClientAuthError::Machine),
        (Some(MachineError::InvalidInput), ClientAuthError::BadKey),
        (Some(MachineError::Denied), ClientAuthError::Refused),
    ] {
        let mut board = Board {
            fail_signature_at: 1,
            signature_fault: fault,
            ..spare_hash()
        };
        let failed = mtls_signed_on(&mut board);
        assert!(
            matches!(
                failed,
                Err(ConnectError::Handshake(HandshakeError::Connection(
                    ConnectionError::ClientAuth(ClientAuthFlightError::Sign(e))
                ))) if e == expected
            ),
            "{fault:?}: {failed:?}"
        );
        assert!(board.holds_nothing(), "{fault:?}");
    }
}

#[test]
fn a_failure_of_any_machine_call_leaves_nothing_on_the_board() {
    let mut board = spare_hash();
    mtls_signed_on(&mut board).expect("the handshake completes");
    for fail_at in 1..=board.calls {
        let mut board = Board {
            fail_at,
            ..spare_hash()
        };
        assert!(mtls_signed_on(&mut board).is_err(), "call {fail_at}");
        assert!(board.holds_nothing(), "call {fail_at}");
    }
}
