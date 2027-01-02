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
    not(feature = "chacha20"),
    not(feature = "rsa"),
    not(feature = "mldsa"),
    not(feature = "ecdsa"),
    not(feature = "mlkem"),
    // X25519-only fixtures; p256-kx shifts the ClientHello transcript.
    not(feature = "p256-kx"),
    // The captured CertificateVerify is deterministic Ed25519; `blinding` hedges
    // it (non-deterministic), so this byte-golden only holds with blinding off.
    not(feature = "blinding")
))]

use krabitls::client::{
    ClientParams, ConnectError, ConnectionError, DefaultScratch, DefaultStream, Ed25519ClientAuth,
    HandshakeError, RuntimeSuitePolicy, Transport,
};
use krabitls_fixtures::{CannedError, CannedTransport, SeededRng};

mod common;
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
