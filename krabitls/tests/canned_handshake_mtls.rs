//! Hermetic mutual-TLS regression test: drives `DefaultStream::connect`
//! end-to-end through a seed-0 fixture whose server flight carries a
//! `CertificateRequest`, exercising the full `WithClientAuth` path (client
//! `Certificate` + `CertificateVerify` + `Finished`) with no network and no
//! OS RNG. Fixtures were captured once against a local `openssl s_server
//! -tls1_3 -Verify` mutual-auth handshake.

// AES-128-GCM + Ed25519, the suite the seed-0 fixtures were captured under.
// `rsa` (rsa_pss) and `mldsa` (the three ML-DSA schemes) each add entries to
// the ClientHello's signature_algorithms and shift the captured bytes, so
// they're excluded like the sibling AES fixture.
#![cfg(all(
    feature = "cipher-aes",
    feature = "x25519-kx",
    not(feature = "chacha20"),
    not(feature = "rsa-certs"),
    not(feature = "mldsa"),
    not(feature = "ecdsa-certs"),
    not(feature = "mlkem"),
    // X25519-only fixtures; p256-kx shifts the ClientHello transcript.
    not(feature = "p256-group"),
    // The captured CertificateVerify is deterministic Ed25519; `blinding` hedges
    // it (non-deterministic), so this byte-golden only holds with blinding off.
    not(feature = "blinding")
))]

use krabi_crypto_hal::ErrorKind as MachineError;
use krabitls::backends::{
    CryptoHalEd25519, CryptoHalEd25519Signer, CryptoHalX25519, DerCert, RustCrypto,
};
use krabitls::client::error::{ClientAuthFlightError, FlightError};
use krabitls::client::{
    ClientAuthError, ClientConfig, ClientParams, ConfigSuitePolicy, ConnectError, ConnectionError,
    DefaultScratch, DefaultStream, DefaultVerify, Ed25519ClientAuth, HandshakeError,
    RuntimeSuitePolicy, TlsStream, Transport,
};
use krabitls_fixtures::{CannedError, CannedTransport, SeededRng};

#[path = "common/board.rs"]
mod board;
mod common;
use board::{Board, Lent};
use common::parse_hex;

const CLIENT_HELLO_HEX: &str = include_str!("../../testdata/packets_mtls/001_c2s_ClientHello.hex");
const SERVER_HELLO_HEX: &str = include_str!("../../testdata/packets_mtls/002_s2c_ServerHello.hex");
const SERVER_FLIGHT_HEX: &str =
    include_str!("../../testdata/packets_mtls/003_s2c_ServerFlight_encrypted.hex");
const CLIENT_FLIGHT_HEX: &str =
    include_str!("../../testdata/packets_mtls/004_c2s_ClientSecondFlight_encrypted.hex");

/// The client's Ed25519 leaf, sent in the client `Certificate`.
const CLIENT_LEAF_DER: &[u8] = include_bytes!("../../testdata/packets_mtls/client_leaf.der");

/// Throwaway Ed25519 seed the fixture client signs `CertificateVerify` with —
/// a test vector, not a real credential. Derives the public key in
/// `client_leaf.der`.
const CLIENT_SEED: [u8; 32] = [
    0xf2, 0x7f, 0x8c, 0xfc, 0xe9, 0x94, 0x5f, 0x91, 0x13, 0xab, 0xbb, 0xd4, 0x1a, 0x35, 0x94, 0x91,
    0xe6, 0x95, 0xaf, 0x92, 0x35, 0x65, 0xf8, 0xda, 0xc6, 0x25, 0xd1, 0xdd, 0x98, 0x80, 0x1b, 0xc9,
];

#[test]
fn facade_completes_mtls_handshake_against_canned_fixtures() {
    let mut server_stream = parse_hex(SERVER_HELLO_HEX);
    server_stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));

    let signer = Ed25519ClientAuth::from_seed(&CLIENT_SEED, CLIENT_LEAF_DER)
        .expect("seed derives the fixture client key");
    let params = ClientParams::self_signed("mtls-fixture.local")
        .suite_policy(RuntimeSuitePolicy::Default)
        .with_client_auth(&signer);

    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let transport = CannedTransport::<2048>::new(&server_stream);

    let tls = DefaultStream::connect(&params, &mut scratch, transport, &mut rng)
        .expect("facade must complete the seed-0 mTLS handshake against canned fixtures");

    // The client's protected TX is `ClientHello` followed by the coalesced
    // second flight (`Certificate || CertificateVerify || Finished`) — byte
    // identical to the captured reference, which proves the engine parsed the
    // CertificateRequest and emitted a conformant, correctly-signed flight.
    let mut expected_tx = parse_hex(CLIENT_HELLO_HEX);
    expected_tx.extend_from_slice(&parse_hex(CLIENT_FLIGHT_HEX));
    assert_eq!(
        tls.transport().captured_tx(),
        expected_tx.as_slice(),
        "client mTLS second flight diverged from the captured reference",
    );
}

struct OnBoard<'a>(Lent<'a>);

impl<'a> ClientConfig for OnBoard<'a> {
    type Machine = &'a mut Board;
    type CertParser = DerCert;
    type Verifiers = RustCrypto;
    type Kx = RustCrypto;

    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

/// The mTLS handshake on `board`. Whether it completed.
fn mtls_on(board: &mut Board) -> bool {
    let mut server_stream = parse_hex(SERVER_HELLO_HEX);
    server_stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));
    let signer = Ed25519ClientAuth::from_seed(&CLIENT_SEED, CLIENT_LEAF_DER)
        .expect("seed derives the fixture client key");
    let params = ClientParams::self_signed("mtls-fixture.local")
        .suite_policy(RuntimeSuitePolicy::Default)
        .with_client_auth(&signer);
    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let transport = CannedTransport::<2048>::new(&server_stream);

    TlsStream::<_, OnBoard, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        board,
        &params,
        &mut scratch,
        transport,
        &mut rng,
    )
    .is_ok()
}

#[test]
fn a_failure_of_any_machine_call_releases_the_transcript() {
    let mut board = Board::default();
    assert!(mtls_on(&mut board));
    assert_eq!((board.opened, board.released), (1, 1));
    // The stream is dropped connected, and gives its keys back.
    assert_eq!((board.keys_imported, board.keys_destroyed), (4, 4));
    assert_eq!(board.most_keys_held, 2);

    let calls = board.calls;
    assert!(calls > 20, "{calls} calls");
    for fail_at in 1..=calls {
        let mut board = Board {
            fail_at,
            ..Board::default()
        };
        assert!(!mtls_on(&mut board), "call {fail_at}");
        assert_eq!(board.opened, board.released, "call {fail_at}");
        assert_eq!(board.keys_imported, board.keys_destroyed, "call {fail_at}");
    }
}

#[test]
fn a_refused_key_releases_the_transcript_and_the_keys_held() {
    for refuse_key_at in 1..=4 {
        let mut board = Board {
            refuse_key_at,
            ..Board::default()
        };
        assert!(!mtls_on(&mut board), "key {refuse_key_at}");
        assert_eq!(board.opened, board.released, "key {refuse_key_at}");
        assert_eq!(
            board.keys_imported, board.keys_destroyed,
            "key {refuse_key_at}"
        );
    }
}

#[test]
fn a_failed_record_releases_the_transcript_and_its_key() {
    let mut board = Board::default();
    assert!(mtls_on(&mut board));
    // The last record is the close_notify a dropped stream sends, whose
    // failure nothing can report.
    let records = board.records - 1;
    // At least the server's flight and the client's.
    assert!(records >= 2, "{records} records");
    for fail_record_at in 1..=records {
        let mut board = Board {
            fail_record_at,
            ..Board::default()
        };
        assert!(!mtls_on(&mut board), "record {fail_record_at}");
        assert_eq!(board.opened, board.released, "record {fail_record_at}");
        assert_eq!(board.keys_imported, board.keys_destroyed);
    }
}

struct VerifyingOnBoard<'a>(Lent<'a>);

impl<'a> ClientConfig for VerifyingOnBoard<'a> {
    type Machine = &'a mut Board;
    type CertParser = DerCert;
    type Verifiers = CryptoHalEd25519;
    type Kx = RustCrypto;

    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

/// The mTLS handshake with the server's Ed25519 signatures verified on
/// `board`.
fn mtls_verified_on(board: &mut Board) -> Result<Vec<u8>, ConnectError<CannedError>> {
    let mut server_stream = parse_hex(SERVER_HELLO_HEX);
    server_stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));
    let signer = Ed25519ClientAuth::from_seed(&CLIENT_SEED, CLIENT_LEAF_DER)
        .expect("seed derives the fixture client key");
    let params = ClientParams::self_signed("mtls-fixture.local")
        .suite_policy(RuntimeSuitePolicy::Default)
        .with_client_auth(&signer);
    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let transport = CannedTransport::<2048>::new(&server_stream);

    TlsStream::<_, VerifyingOnBoard, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        board,
        &params,
        &mut scratch,
        transport,
        &mut rng,
    )
    .map(|tls| tls.transport().captured_tx().to_vec())
}

#[test]
fn ed25519_is_verified_on_the_lent_board() {
    // Ed25519 hashes inside the machine's `verify`, so one hash state does.
    let mut board = Board::default();
    let sent = mtls_verified_on(&mut board).expect("the handshake completes");
    let mut expected_tx = parse_hex(CLIENT_HELLO_HEX);
    expected_tx.extend_from_slice(&parse_hex(CLIENT_FLIGHT_HEX));
    assert_eq!(sent, expected_tx);
    // The certificate's own signature and the CertificateVerify.
    assert_eq!(board.verifications, 2);
    assert_eq!((board.opened, board.released), (1, 1));
    assert_eq!(board.keys_imported, board.keys_destroyed);
}

#[test]
fn a_failing_ed25519_verification_is_a_machine_failure() {
    let mut board = Board {
        fail_verification_at: 1,
        ..Board::default()
    };
    assert!(matches!(
        mtls_verified_on(&mut board),
        Err(ConnectError::Handshake(HandshakeError::StrategyRejected))
    ));
    assert_eq!(board.opened, board.released);
    assert_eq!(board.keys_imported, board.keys_destroyed);

    let mut board = Board {
        fail_verification_at: 2,
        ..Board::default()
    };
    assert!(matches!(
        mtls_verified_on(&mut board),
        Err(ConnectError::Handshake(HandshakeError::Connection(
            ConnectionError::Flight(FlightError::CertVerifyMachine)
        )))
    ));
    assert_eq!(board.opened, board.released);
    assert_eq!(board.keys_imported, board.keys_destroyed);
}

/// Everything on the board: the hashing and records, the key exchange, the
/// server's signatures and the client's.
struct AllOnBoard<'a>(Lent<'a>);

impl<'a> ClientConfig for AllOnBoard<'a> {
    type Machine = &'a mut Board;
    type CertParser = DerCert;
    type Verifiers = CryptoHalEd25519;
    type Kx = CryptoHalX25519;

    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

/// The mTLS handshake with the client's key held by `board`, on the stream
/// `server_stream`.
fn mtls_signed_on(
    board: &mut Board,
    server_stream: &[u8],
) -> Result<Vec<u8>, ConnectError<CannedError>> {
    mtls_signed_on_sending::<2048>(board, server_stream)
}

/// As [`mtls_signed_on`], with a transport that takes `TX` octets.
fn mtls_signed_on_sending<const TX: usize>(
    board: &mut Board,
    server_stream: &[u8],
) -> Result<Vec<u8>, ConnectError<CannedError>> {
    let key = Board::ed25519_key(&CLIENT_SEED);
    let signer = CryptoHalEd25519Signer::new(&key, CLIENT_LEAF_DER);
    let params = ClientParams::self_signed("mtls-fixture.local")
        .suite_policy(RuntimeSuitePolicy::Default)
        .with_client_auth(&signer);
    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let transport = CannedTransport::<TX>::new(server_stream);

    TlsStream::<_, AllOnBoard, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        board,
        &params,
        &mut scratch,
        transport,
        &mut rng,
    )
    .map(|tls| tls.transport().captured_tx().to_vec())
}

fn server_stream() -> Vec<u8> {
    let mut stream = parse_hex(SERVER_HELLO_HEX);
    stream.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));
    stream
}

#[test]
fn ed25519_is_signed_on_the_lent_board() {
    let mut board = Board::default();
    let sent = mtls_signed_on(&mut board, &server_stream()).expect("the handshake completes");
    let mut expected_tx = parse_hex(CLIENT_HELLO_HEX);
    expected_tx.extend_from_slice(&parse_hex(CLIENT_FLIGHT_HEX));
    assert_eq!(sent, expected_tx);
    assert_eq!(board.signatures, 1);
    assert_eq!(board.verifications, 2);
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
            ..Board::default()
        };
        let failed = mtls_signed_on(&mut board, &server_stream());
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
    let mut board = Board::default();
    mtls_signed_on(&mut board, &server_stream()).expect("the handshake completes");
    for fail_at in 1..=board.calls {
        let mut board = Board {
            fail_at,
            ..Board::default()
        };
        assert!(
            mtls_signed_on(&mut board, &server_stream()).is_err(),
            "call {fail_at}"
        );
        assert!(board.holds_nothing(), "call {fail_at}");
    }
    // Not the close_notify a dropped stream sends, whose failure nothing can
    // report.
    for fail_record_at in 1..board.records {
        let mut board = Board {
            fail_record_at,
            ..Board::default()
        };
        assert!(mtls_signed_on(&mut board, &server_stream()).is_err());
        assert!(board.holds_nothing(), "record {fail_record_at}");
    }
}

#[test]
fn a_handshake_abandoned_anywhere_leaves_nothing_on_the_board() {
    let stream = server_stream();
    // Short of each record, and at its end.
    let mut cuts = Vec::new();
    let mut at = 0;
    while at + 5 <= stream.len() {
        cuts.extend([at, at + 3]);
        at += 5 + usize::from(u16::from_be_bytes([stream[at + 3], stream[at + 4]]));
        cuts.push(at - 1);
    }
    assert!(cuts.len() > 6, "{cuts:?}");
    for cut in cuts {
        let mut board = Board::default();
        assert!(
            mtls_signed_on(&mut board, &stream[..cut]).is_err(),
            "cut {cut}"
        );
        assert!(board.holds_nothing(), "cut {cut}");
        assert_eq!(board.signatures, 0, "cut {cut}");
    }
}

#[test]
fn a_signed_flight_the_transport_cannot_send_leaves_nothing_on_the_board() {
    // Room for the 150-octet ClientHello only.
    let mut board = Board::default();
    let failed = mtls_signed_on_sending::<400>(&mut board, &server_stream());
    assert!(matches!(failed, Err(ConnectError::Io(_))), "{failed:?}");
    assert_eq!(board.signatures, 1);
    assert!(board.holds_nothing());
}

/// Delivers the first `first_read` bytes in one read and the rest in the next.
struct SplitReads<'r> {
    inner: CannedTransport<'r, 2048>,
    first_read: usize,
}

impl Transport for SplitReads<'_> {
    type Error = CannedError;
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, CannedError> {
        let cap = match self.inner.rx_consumed() {
            0 => self.first_read,
            _ => buf.len(),
        };
        let len = cap.min(buf.len());
        self.inner.read(&mut buf[..len])
    }
    fn write_all(&mut self, buf: &[u8]) -> Result<(), CannedError> {
        self.inner.write_all(buf)
    }
}

/// Offset of the last TLS record in `records`.
fn last_record_start(records: &[u8]) -> usize {
    let mut at = 0;
    loop {
        let next = at + 5 + usize::from(u16::from_be_bytes([records[at + 3], records[at + 4]]));
        if next == records.len() {
            return at;
        }
        at = next;
    }
}

type Outcome = Result<usize, ConnectError<CannedError>>;

/// Connects over the canned mTLS exchange with `trailing` appended, delivering
/// the server Finished and `trailing` in the same read, then reads once. The
/// outer result is the handshake's, the inner one the read's.
fn connect_with_trailing_record(trailing: &[u8]) -> Result<Outcome, ConnectError<CannedError>> {
    let server_hello = parse_hex(SERVER_HELLO_HEX);
    let server_flight = parse_hex(SERVER_FLIGHT_HEX);
    let mut server_stream = server_hello.clone();
    server_stream.extend_from_slice(&server_flight);
    server_stream.extend_from_slice(trailing);

    let signer = Ed25519ClientAuth::from_seed(&CLIENT_SEED, CLIENT_LEAF_DER)
        .expect("seed derives the fixture client key");
    let params = ClientParams::self_signed("mtls-fixture.local")
        .suite_policy(RuntimeSuitePolicy::Default)
        .with_client_auth(&signer);
    let mut scratch = DefaultScratch::new();
    let mut rng = SeededRng::new(0);
    let transport = SplitReads {
        inner: CannedTransport::<2048>::new(&server_stream),
        first_read: server_hello.len() + last_record_start(&server_flight),
    };

    let mut tls = DefaultStream::connect(&params, &mut scratch, transport, &mut rng)?;
    let mut buf = [0u8; 16];
    Ok(tls.read(&mut buf))
}

/// A record the server sends right after its Finished, arriving in the same
/// read, is still there for the first application read once the client flight
/// has been built and sent.
#[test]
fn a_record_after_the_server_finished_survives_the_client_flight() {
    // A plaintext handshake record where only application_data may arrive.
    let read = connect_with_trailing_record(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x00])
        .expect("the mTLS handshake completes");
    assert!(matches!(
        read,
        Err(ConnectError::Handshake(HandshakeError::Connection(
            ConnectionError::UnknownContentType(0x16)
        )))
    ));
}

/// A maximum-size record after the server Finished leaves the client flight
/// its full scratch space: the handshake completes, and the record is only
/// rejected when read.
#[test]
fn a_max_size_record_after_the_server_finished_does_not_fail_the_handshake() {
    // 16 384 bytes of plaintext, its content-type byte, and the AEAD tag.
    let body_len: u16 = 16384 + 1 + 16;
    let mut trailing = vec![0x17, 0x03, 0x03];
    trailing.extend_from_slice(&body_len.to_be_bytes());
    trailing.resize(5 + usize::from(body_len), 0);
    let read = connect_with_trailing_record(&trailing).expect("the mTLS handshake completes");
    assert!(read.is_err(), "the zeroed record must not decrypt");
}
