//! Host integration test: AES-128-GCM + ECDSA-P256 server-cert facade
//! end-to-end through the seed-0 fixtures (captured from openssl 3.6, see
//! `gen_ecdsa_fixtures`). Exercises the ECDSA verify path with no network:
//! self-signed P-256 leaf verify + the ECDSA-P256 CertificateVerify. Gated to
//! `ecdsa` + `cipher-aes` to match the captured ClientHello (its two ECDSA
//! signature_algorithms entries shift the bytes vs the Ed25519 fixtures). The
//! capture is an X25519 key exchange, so it also needs `x25519-kx`: a P-256-only
//! build offers no X25519 key_share and rejects the fixture's server share.

#![cfg(all(
    feature = "cipher-aes",
    feature = "ecdsa",
    feature = "x25519-kx",
    not(feature = "chacha20"),
    not(feature = "rsa-certs"),
    not(feature = "mldsa"),
    not(feature = "mlkem")
))]

#[path = "common/board.rs"]
mod board;
mod common;

use board::{Board, Lent};
use common::parse_hex;
use krabitls::backends::{CryptoHalEcdsaP256, DerCert, RustCrypto};
use krabitls::client::error::FlightError;
use krabitls::client::{
    CertView, ClientConfig, ClientParams, ConfigSuitePolicy, ConnectError, ConnectionError,
    DefaultScratch, DefaultStream, HandshakeError, Machine, RuntimeSuitePolicy, SafeStrategy,
    TlsStream, TrustRootDecision, VerifiesOn, VerifyStrategy,
};
use krabitls_fixtures::{CannedError, CannedTransport, SeededRng};

const CLIENT_HELLO_HEX: &str = include_str!("../../testdata/packets_ecdsa/001_c2s_ClientHello.hex");
const SERVER_HELLO_HEX: &str = include_str!("../../testdata/packets_ecdsa/002_s2c_ServerHello.hex");
const SERVER_FLIGHT_HEX: &str =
    include_str!("../../testdata/packets_ecdsa/003_s2c_ServerFlight_encrypted.hex");
const CLIENT_FINISHED_HEX: &str =
    include_str!("../../testdata/packets_ecdsa/004_c2s_ClientFinished_encrypted.hex");
const APP_DATA_SEND_HEX: &str =
    include_str!("../../testdata/packets_ecdsa/005_c2s_AppData_send_0.hex");
const APP_DATA_REPLY_HEX: &str =
    include_str!("../../testdata/packets_ecdsa/006_s2c_AppData_reply_0.hex");

/// The plaintext the seed-0 client sent at capture (`gen_ecdsa_fixtures`).
const APP_DATA_SEND_PLAINTEXT: &[u8] = b"krabitls roundtrip probe\n";
/// The capture server's fixed reply.
const APP_DATA_REPLY_PLAINTEXT: &[u8] = b"hello back from the test server";

#[test]
fn facade_completes_ecdsa_handshake_against_canned_fixtures() {
    let server_hello = parse_hex(SERVER_HELLO_HEX);
    let server_flight = parse_hex(SERVER_FLIGHT_HEX);
    let mut server_stream = Vec::with_capacity(server_hello.len() + server_flight.len());
    server_stream.extend_from_slice(&server_hello);
    server_stream.extend_from_slice(&server_flight);

    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let transport = CannedTransport::<1024>::new(&server_stream);
    let params =
        ClientParams::self_signed("tls-fixture.local").suite_policy(RuntimeSuitePolicy::Default);

    let tls = DefaultStream::connect(&params, &mut scratch, transport, &mut rng)
        .expect("facade must complete the seed-0 ECDSA handshake against canned fixtures");

    let expected_ch = parse_hex(CLIENT_HELLO_HEX);
    let expected_cf = parse_hex(CLIENT_FINISHED_HEX);
    let mut expected_tx = expected_ch;
    expected_tx.extend_from_slice(&expected_cf);
    assert_eq!(
        tls.transport().captured_tx(),
        expected_tx.as_slice(),
        "ECDSA wire bytes diverged from the captured fixtures",
    );
}

#[test]
fn facade_round_trips_first_ecdsa_app_record_pair() {
    let server_hello = parse_hex(SERVER_HELLO_HEX);
    let server_flight = parse_hex(SERVER_FLIGHT_HEX);
    let app_reply = parse_hex(APP_DATA_REPLY_HEX);

    let mut server_stream =
        Vec::with_capacity(server_hello.len() + server_flight.len() + app_reply.len());
    server_stream.extend_from_slice(&server_hello);
    server_stream.extend_from_slice(&server_flight);
    server_stream.extend_from_slice(&app_reply);

    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let transport = CannedTransport::<1024>::new(&server_stream);
    let params =
        ClientParams::self_signed("tls-fixture.local").suite_policy(RuntimeSuitePolicy::Default);

    let mut tls = DefaultStream::connect(&params, &mut scratch, transport, &mut rng)
        .expect("handshake against canned ECDSA fixtures");

    tls.write_all(APP_DATA_SEND_PLAINTEXT)
        .expect("write_all on freshly-connected stream");

    let mut buf = [0u8; 128];
    let n = tls.read(&mut buf).expect("read reply");
    assert_eq!(
        &buf[..n],
        APP_DATA_REPLY_PLAINTEXT,
        "decrypted ECDSA reply must match the captured server plaintext",
    );

    let expected_ch = parse_hex(CLIENT_HELLO_HEX);
    let expected_cf = parse_hex(CLIENT_FINISHED_HEX);
    let expected_app = parse_hex(APP_DATA_SEND_HEX);
    let mut expected_tx = expected_ch;
    expected_tx.extend_from_slice(&expected_cf);
    expected_tx.extend_from_slice(&expected_app);
    assert_eq!(
        tls.transport().captured_tx(),
        expected_tx.as_slice(),
        "facade-encrypted ECDSA app record must byte-match the captured 005",
    );
}

struct VerifyingOnBoard<'a>(Lent<'a>);

impl<'a> ClientConfig for VerifyingOnBoard<'a> {
    type Machine = &'a mut Board;
    type CertParser = DerCert;
    type Verifiers = CryptoHalEcdsaP256;
    type Kx = RustCrypto;

    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

/// The handshake with the server's P-256 signatures verified on `board`.
fn verified_on(board: &mut Board) -> Result<Vec<u8>, ConnectError<CannedError>> {
    let params =
        ClientParams::self_signed("tls-fixture.local").suite_policy(RuntimeSuitePolicy::Default);
    connect_on(board, &params)
}

fn connect_on<V: VerifyStrategy<CryptoHalEcdsaP256>>(
    board: &mut Board,
    params: &ClientParams<'_, V>,
) -> Result<Vec<u8>, ConnectError<CannedError>> {
    let mut server_stream = parse_hex(SERVER_HELLO_HEX);
    server_stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));
    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);

    TlsStream::<_, VerifyingOnBoard, V, 16384, 16645, 4096, 8>::connect_on(
        board,
        params,
        &mut scratch,
        CannedTransport::<1024>::new(&server_stream),
        &mut rng,
    )
    .map(|tls| tls.transport().captured_tx().to_vec())
}

/// The signed message is hashed while the transcript hash is open.
fn board_with_two_hash_states() -> Board {
    Board {
        extra_hash_states: 1,
        ..Board::default()
    }
}

#[test]
fn p256_is_verified_on_the_lent_board() {
    let mut board = board_with_two_hash_states();
    let sent = verified_on(&mut board).expect("the handshake completes");
    let mut expected_tx = parse_hex(CLIENT_HELLO_HEX);
    expected_tx.extend_from_slice(&parse_hex(CLIENT_FINISHED_HEX));
    assert_eq!(sent, expected_tx);
    // The certificate's own signature and the CertificateVerify, and a hash
    // of the signed message for each beside the transcript.
    assert_eq!(board.verifications, 2);
    assert_eq!((board.opened, board.released), (3, 3));
}

#[test]
fn a_failing_p256_verification_is_a_machine_failure() {
    let mut board = Board {
        fail_verification_at: 1,
        ..board_with_two_hash_states()
    };
    assert!(matches!(
        verified_on(&mut board),
        Err(ConnectError::Handshake(HandshakeError::StrategyRejected))
    ));
    assert_eq!(board.opened, board.released);
    assert_eq!(board.keys_imported, board.keys_destroyed);

    let mut board = Board {
        fail_verification_at: 2,
        ..board_with_two_hash_states()
    };
    assert!(matches!(
        verified_on(&mut board),
        Err(ConnectError::Handshake(HandshakeError::Connection(
            ConnectionError::Flight(FlightError::CertVerifyMachine)
        )))
    ));
    assert_eq!(board.opened, board.released);
    assert_eq!(board.keys_imported, board.keys_destroyed);
}

#[test]
fn p256_on_a_board_with_one_hash_state_fails_and_leaves_nothing_open() {
    let mut board = Board::default();
    assert!(matches!(
        verified_on(&mut board),
        Err(ConnectError::Handshake(HandshakeError::StrategyRejected))
    ));
    assert_eq!(board.opened, board.released);
    assert_eq!(board.keys_imported, board.keys_destroyed);
}

/// Trusts whatever leaf it is shown, as a pin does, so no signature is
/// checked before the CertificateVerify.
struct AnyLeaf;

impl TrustRootDecision<CryptoHalEcdsaP256> for AnyLeaf {
    type Error = core::convert::Infallible;

    fn anchors_at_leaf(&self) -> bool {
        true
    }

    fn accept_chain<'src, H>(&self, _: &mut H, _: &[CertView<'src>]) -> Result<(), Self::Error>
    where
        H: Machine,
        CryptoHalEcdsaP256: VerifiesOn<H>,
    {
        Ok(())
    }
}

#[test]
fn one_hash_state_short_in_certificate_verify_is_a_machine_failure() {
    let params = ClientParams::with_strategy(
        "tls-fixture.local",
        SafeStrategy::<_, DerCert>::new(AnyLeaf),
    )
    .suite_policy(RuntimeSuitePolicy::Default);

    let mut board = Board::default();
    assert!(matches!(
        connect_on(&mut board, &params),
        Err(ConnectError::Handshake(HandshakeError::Connection(
            ConnectionError::Flight(FlightError::CertVerifyMachine)
        )))
    ));
    assert_eq!(board.verifications, 0);
    assert_eq!(board.opened, board.released);
    assert_eq!(board.keys_imported, board.keys_destroyed);

    let mut board = board_with_two_hash_states();
    connect_on(&mut board, &params).expect("the handshake completes");
    assert_eq!(board.verifications, 1);
}
