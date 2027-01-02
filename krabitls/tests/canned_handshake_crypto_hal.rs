//! The captured RSA handshake with the RSA verification on a
//! `krabi-crypto-hal` machine, and the transcript hash and the key schedule
//! on a machine the stream borrows.

// The gate of the RSA cases in `canned_handshake.rs`, whose capture this
// replays, plus the machines' feature.
#![cfg(all(
    feature = "rsa-crypto-hal",
    feature = "cert-der",
    feature = "cipher-aes",
    feature = "x25519-group",
    not(feature = "chacha20"),
    not(feature = "mldsa"),
    not(feature = "mlkem"),
    not(feature = "ecdsa-certs"),
    not(feature = "p256-group"),
    not(feature = "blinding")
))]

use krabitls::backends::{CryptoHalRsa, DerCert, RustCrypto};
use krabitls::client::error::FlightError;
use krabitls::client::{
    ClientConfig, ClientParams, ConfigSuitePolicy, ConnectError, ConnectionError, DefaultScratch,
    DefaultVerify, HandshakeError, RuntimeSuitePolicy, TlsStream,
};
use krabitls_fixtures::{CannedTransport, SeededRng};

#[path = "common/board.rs"]
mod board;
mod common;
use board::{Board, Lent};
use common::parse_hex;

const CLIENT_HELLO_HEX: &str = include_str!("../../testdata/packets_rsa/001_c2s_ClientHello.hex");
const SERVER_HELLO_HEX: &str = include_str!("../../testdata/packets_rsa/002_s2c_ServerHello.hex");
const SERVER_FLIGHT_HEX: &str =
    include_str!("../../testdata/packets_rsa/003_s2c_ServerFlight_encrypted.hex");
const CLIENT_FINISHED_HEX: &str =
    include_str!("../../testdata/packets_rsa/004_c2s_ClientFinished_encrypted.hex");
const APP_DATA_SEND_HEX: &str =
    include_str!("../../testdata/packets_rsa/005_c2s_AppData_send_0.hex");
const APP_DATA_REPLY_HEX: &str =
    include_str!("../../testdata/packets_rsa/006_s2c_AppData_reply_0.hex");

struct OnMachines<'a>(Lent<'a>);

impl<'a> ClientConfig for OnMachines<'a> {
    type Machine = &'a mut Board;
    type CertParser = DerCert;
    type Verifiers = CryptoHalRsa;
    type Kx = RustCrypto;

    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

/// A signature is verified while the transcript hash is open, so the board
/// needs a second hash state.
fn verifying_board() -> Board {
    Board {
        extra_hash_states: 1,
        ..Board::default()
    }
}

#[test]
fn a_board_with_one_hash_state_cannot_verify_and_leaves_nothing_open() {
    let mut server_stream = parse_hex(SERVER_HELLO_HEX);
    server_stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));

    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let params =
        ClientParams::self_signed("tls-fixture.local").suite_policy(RuntimeSuitePolicy::Default);

    let mut board = Board::default();
    let connected = TlsStream::<_, OnMachines, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        &mut board,
        &params,
        &mut scratch,
        CannedTransport::<2048>::new(&server_stream),
        &mut rng,
    );
    // The certificate's own signature is the first to need a second state.
    assert!(matches!(
        connected.err(),
        Some(ConnectError::Handshake(HandshakeError::StrategyRejected))
    ));
    assert_eq!(board.opened, board.released);
    assert_eq!(board.keys_imported, board.keys_destroyed);
}

#[test]
fn a_machine_failure_in_certificate_verify_is_not_a_bad_signature() {
    let mut server_stream = parse_hex(SERVER_HELLO_HEX);
    server_stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));

    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let params =
        ClientParams::self_signed("tls-fixture.local").suite_policy(RuntimeSuitePolicy::Default);

    let mut board = Board {
        // The first exponentiation is the certificate's own signature.
        fail_exponentiation_at: 2,
        ..verifying_board()
    };
    let connected = TlsStream::<_, OnMachines, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        &mut board,
        &params,
        &mut scratch,
        CannedTransport::<2048>::new(&server_stream),
        &mut rng,
    );
    assert!(matches!(
        connected.err(),
        Some(ConnectError::Handshake(HandshakeError::Connection(
            ConnectionError::Flight(FlightError::CertVerifyMachine)
        )))
    ));
    assert_eq!(board.opened, board.released);
    assert_eq!(board.keys_imported, board.keys_destroyed);
}

#[test]
fn rsa_handshake_verifies_on_the_machine() {
    let mut server_stream = parse_hex(SERVER_HELLO_HEX);
    server_stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));

    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let transport = CannedTransport::<2048>::new(&server_stream);
    let params =
        ClientParams::self_signed("tls-fixture.local").suite_policy(RuntimeSuitePolicy::Default);

    let mut board = verifying_board();
    let tls = TlsStream::<_, OnMachines, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        &mut board,
        &params,
        &mut scratch,
        transport,
        &mut rng,
    )
    .expect("the captured RSA handshake completes");

    let mut expected_tx = parse_hex(CLIENT_HELLO_HEX);
    expected_tx.extend_from_slice(&parse_hex(CLIENT_FINISHED_HEX));
    assert_eq!(tls.transport().captured_tx(), expected_tx.as_slice());

    // The certificate's own signature and the CertificateVerify.
    drop(tls);
    // The transcript, and for each signature the signed message, the seven
    // MGF1 blocks of a 2048-bit key and the salted hash.
    assert_eq!((board.opened, board.released), (19, 19));
    // The certificate's own signature and the CertificateVerify.
    assert_eq!(board.exponentiations, 2);
    assert!(board.derivations > 0);
    // At least the server's flight and the client Finished.
    assert!(board.records >= 2);
    assert_eq!(board.keys_imported, board.keys_destroyed);
}

#[test]
fn application_records_run_on_the_lent_board() {
    let mut server_stream = parse_hex(SERVER_HELLO_HEX);
    server_stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));
    server_stream.extend_from_slice(&parse_hex(APP_DATA_REPLY_HEX));

    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let params =
        ClientParams::self_signed("tls-fixture.local").suite_policy(RuntimeSuitePolicy::Default);

    let mut board = verifying_board();
    let mut tls = TlsStream::<_, OnMachines, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        &mut board,
        &params,
        &mut scratch,
        CannedTransport::<2048>::new(&server_stream),
        &mut rng,
    )
    .expect("the captured RSA handshake completes");

    tls.write_all(b"krabitls roundtrip probe\n")
        .expect("the record is sealed");
    let mut reply = [0u8; 128];
    let len = tls.read(&mut reply).expect("the reply is opened");
    assert_eq!(&reply[..len], b"hello back from the test server");

    let mut expected_tx = parse_hex(CLIENT_HELLO_HEX);
    expected_tx.extend_from_slice(&parse_hex(CLIENT_FINISHED_HEX));
    expected_tx.extend_from_slice(&parse_hex(APP_DATA_SEND_HEX));
    let sent = tls.transport().captured_tx().to_vec();
    assert_eq!(sent, expected_tx);

    let handshake_and_data = {
        drop(tls);
        board.records
    };
    // The server's flight, the client Finished, the two application records
    // and the close_notify of the drop.
    assert!(handshake_and_data >= 5);
    assert_eq!(board.keys_imported, board.keys_destroyed);
}

#[test]
fn a_stream_dropped_mid_handshake_releases_the_transcript() {
    let server_stream = parse_hex(SERVER_HELLO_HEX);

    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let transport = CannedTransport::<2048>::new(&server_stream);
    let params =
        ClientParams::self_signed("tls-fixture.local").suite_policy(RuntimeSuitePolicy::Default);

    let mut board = verifying_board();
    let failed = TlsStream::<_, OnMachines, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        &mut board,
        &params,
        &mut scratch,
        transport,
        &mut rng,
    );
    assert!(failed.is_err(), "the server flight never arrives");
    drop(failed);
    assert_eq!((board.opened, board.released), (1, 1));
    // The server's handshake key was in the board when the stream went.
    assert_eq!((board.keys_imported, board.keys_destroyed), (1, 1));
}
