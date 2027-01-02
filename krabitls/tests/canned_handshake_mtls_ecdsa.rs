//! Mutual TLS with an ECDSA P-256 client key, replayed from the seed-0
//! `packets_mtls_ecdsa` capture: an ECDSA P-256 server that requests a
//! client certificate.

// The capture's ClientHello: AES-128-GCM, X25519 only, the ECDSA
// signature_algorithms and no others. Its CertificateVerify is plain
// RFC 6979, which `blinding` hedges.
#![cfg(all(
    feature = "cipher-aes",
    feature = "ecdsa",
    feature = "x25519-group",
    not(feature = "chacha20"),
    not(feature = "rsa-certs"),
    not(feature = "mldsa"),
    not(feature = "mlkem"),
    not(feature = "p256-group"),
    not(feature = "blinding")
))]

use krabi_crypto_hal::ErrorKind as MachineError;
use krabitls::backends::{
    CryptoHalEcdsaP256, CryptoHalEcdsaP256Signer, CryptoHalX25519, DerCert, RustCrypto,
};
use krabitls::client::error::ClientAuthFlightError;
use krabitls::client::{
    ClientAuthError, ClientConfig, ClientParams, ConfigSuitePolicy, ConnectError, ConnectionError,
    DefaultScratch, DefaultStream, DefaultVerify, EcdsaClientAuth, HandshakeError,
    RuntimeSuitePolicy, TlsStream,
};
use krabitls_fixtures::{CannedError, CannedTransport, SeededRng};

#[path = "common/board.rs"]
mod board;
mod common;
use board::{Board, Lent};
use common::parse_hex;

const CLIENT_HELLO_HEX: &str =
    include_str!("../../testdata/packets_mtls_ecdsa/001_c2s_ClientHello.hex");
const SERVER_HELLO_HEX: &str =
    include_str!("../../testdata/packets_mtls_ecdsa/002_s2c_ServerHello.hex");
const SERVER_FLIGHT_HEX: &str =
    include_str!("../../testdata/packets_mtls_ecdsa/003_s2c_ServerFlight_encrypted.hex");
const CLIENT_FLIGHT_HEX: &str =
    include_str!("../../testdata/packets_mtls_ecdsa/004_c2s_ClientSecondFlight_encrypted.hex");

const CLIENT_LEAF_DER: &[u8] = include_bytes!("../../testdata/packets_mtls_ecdsa/client_leaf.der");
/// Big-endian P-256 client scalar for `client_leaf.der` — a test vector.
const CLIENT_SCALAR: [u8; 32] = [
    0xec, 0x79, 0x8c, 0x9d, 0x6a, 0xb9, 0x74, 0xfe, 0x4b, 0x9d, 0x5e, 0x5e, 0x85, 0x3e, 0x50, 0x03,
    0xe2, 0xe2, 0xbc, 0xef, 0x64, 0x21, 0x91, 0xc1, 0x1b, 0x97, 0xb7, 0x67, 0x96, 0x4a, 0xbf, 0xdd,
];

fn server_stream() -> Vec<u8> {
    let mut stream = parse_hex(SERVER_HELLO_HEX);
    stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));
    stream
}

fn captured_tx() -> Vec<u8> {
    let mut tx = parse_hex(CLIENT_HELLO_HEX);
    tx.extend_from_slice(&parse_hex(CLIENT_FLIGHT_HEX));
    tx
}

#[test]
fn the_built_in_signer_replays_the_capture() {
    let signer = EcdsaClientAuth::p256_from_scalar(&CLIENT_SCALAR, CLIENT_LEAF_DER).unwrap();
    let params = ClientParams::self_signed("tls-fixture.local")
        .suite_policy(RuntimeSuitePolicy::Default)
        .with_client_auth(&signer);
    let mut scratch = DefaultScratch::new();
    let stream = server_stream();
    let tls = DefaultStream::connect(
        &params,
        &mut scratch,
        CannedTransport::<2048>::new(&stream),
        &mut SeededRng::new(0),
    )
    .expect("the handshake completes");
    assert_eq!(tls.transport().captured_tx(), captured_tx().as_slice());
}

/// Everything on the board: the hashing and records, the key exchange, the
/// server's signatures and the client's.
struct AllOnBoard<'a>(Lent<'a>);

impl<'a> ClientConfig for AllOnBoard<'a> {
    type Machine = &'a mut Board;
    type CertParser = DerCert;
    type Verifiers = CryptoHalEcdsaP256;
    type Kx = CryptoHalX25519;

    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

fn mtls_signed_on(board: &mut Board) -> Result<Vec<u8>, ConnectError<CannedError>> {
    let key = Board::ecdsa_p256_key(&CLIENT_SCALAR);
    let signer = CryptoHalEcdsaP256Signer::new(&key, CLIENT_LEAF_DER);
    let params = ClientParams::self_signed("tls-fixture.local")
        .suite_policy(RuntimeSuitePolicy::Default)
        .with_client_auth(&signer);
    let mut scratch = DefaultScratch::new();
    let stream = server_stream();
    TlsStream::<_, AllOnBoard, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        board,
        &params,
        &mut scratch,
        CannedTransport::<2048>::new(&stream),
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
fn ecdsa_p256_is_signed_on_the_lent_board() {
    let mut board = spare_hash();
    let sent = mtls_signed_on(&mut board).expect("the handshake completes");
    let captured = captured_tx();
    // The machine hedges its nonce, so the signature differs from the
    // capture's, and so may its length. Under the same record keys the rest
    // of the ciphertext matches: the ClientHello, the second flight's record
    // header, the Certificate, and the CertificateVerify's type and scheme.
    let flight = parse_hex(CLIENT_HELLO_HEX).len();
    let certificate_verify = flight + 5 + (4 + 1 + 3 + 3 + CLIENT_LEAF_DER.len() + 2);
    let scheme = certificate_verify + 4;
    assert_eq!(sent[..flight + 3], captured[..flight + 3]);
    assert_eq!(
        sent[flight + 5..=certificate_verify],
        captured[flight + 5..=certificate_verify]
    );
    assert_eq!(sent[scheme..scheme + 2], captured[scheme..scheme + 2]);
    assert_eq!(board.signatures, 1);
    // The certificate's own signature and the server's CertificateVerify.
    assert_eq!(board.verifications, 2);
    assert!(board.holds_nothing());
}

/// The server's signatures verified in software, so the handshake reaches
/// the client's signature on a board with one hash state.
struct SignedOnBoard<'a>(Lent<'a>);

impl<'a> ClientConfig for SignedOnBoard<'a> {
    type Machine = &'a mut Board;
    type CertParser = DerCert;
    type Verifiers = RustCrypto;
    type Kx = CryptoHalX25519;

    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

#[test]
fn signing_needs_a_second_hash_state() {
    let key = Board::ecdsa_p256_key(&CLIENT_SCALAR);
    let signer = CryptoHalEcdsaP256Signer::new(&key, CLIENT_LEAF_DER);
    let params = ClientParams::self_signed("tls-fixture.local")
        .suite_policy(RuntimeSuitePolicy::Default)
        .with_client_auth(&signer);
    let mut scratch = DefaultScratch::new();
    let stream = server_stream();
    let mut board = Board::default();
    let failed = TlsStream::<_, SignedOnBoard, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        &mut board,
        &params,
        &mut scratch,
        CannedTransport::<2048>::new(&stream),
        &mut SeededRng::new(0),
    )
    .map(drop);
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
