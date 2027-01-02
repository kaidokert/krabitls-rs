//! A mutually authenticated P-256 handshake with every public-key operation
//! on a `krabi-crypto-hal` board: the key exchange, the server's ECDSA
//! signatures and the client's.
//!
//! The capture comes from an `openssl s_server` restricted to P-256, with an
//! ECDSA P-256 leaf for `tls-fixture.local`, asking for a client certificate:
//!
//! ```text
//! openssl ecparam -genkey -name prime256v1 -noout -out ecsrv.key
//! openssl req -x509 -new -key ecsrv.key -out ecsrv.crt -days 36500 \
//!   -subj "/CN=tls-fixture.local" -addext "subjectAltName=DNS:tls-fixture.local"
//! openssl s_server -accept 14466 -tls1_3 -cert ecsrv.crt -key ecsrv.key -Verify 1 \
//!   -ciphersuites TLS_AES_128_GCM_SHA256 -groups P-256 -num_tickets 0 -www -quiet
//! KB_PORT=14466 cargo test --test canned_handshake -- --ignored capture
//! ```

use std::io::{Read as _, Write as _};
use std::net::TcpStream;

use krabitls::backends::{
    CryptoHalEcdsaP256, CryptoHalEcdsaP256Signer, CryptoHalEd25519, CryptoHalP256, CryptoHalRsa,
    CryptoHalX25519, DerCert,
};
use krabitls::client::{
    ClientConfig, ClientParams, ConfigSuitePolicy, ConnectError, DefaultScratch, DefaultVerify,
    RuntimeSuitePolicy, TlsStream, Transport,
};
use krabitls_fixtures::{CannedError, CannedTransport, SeededRng};

#[path = "../../krabitls/tests/common/board.rs"]
mod board;
#[path = "../../krabitls/tests/common/mod.rs"]
mod common;
use board::{Board, Lent};
use common::parse_hex;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../testdata/packets_crypto_hal_mtls"
);

const CLIENT_HELLO_HEX: &str =
    include_str!("../../testdata/packets_crypto_hal_mtls/001_c2s_ClientHello.hex");
const SERVER_HELLO_HEX: &str =
    include_str!("../../testdata/packets_crypto_hal_mtls/002_s2c_ServerHello.hex");
const SERVER_FLIGHT_HEX: &str =
    include_str!("../../testdata/packets_crypto_hal_mtls/003_s2c_ServerFlight_encrypted.hex");
const CLIENT_FLIGHT_HEX: &str =
    include_str!("../../testdata/packets_crypto_hal_mtls/004_c2s_ClientSecondFlight_encrypted.hex");

const CLIENT_LEAF_DER: &[u8] =
    include_bytes!("../../testdata/packets_mtls_p256_ecdsa/client_leaf.der");
/// Big-endian P-256 client scalar for `client_leaf.der`, a test vector.
const CLIENT_SCALAR: [u8; 32] = [
    0xec, 0x79, 0x8c, 0x9d, 0x6a, 0xb9, 0x74, 0xfe, 0x4b, 0x9d, 0x5e, 0x5e, 0x85, 0x3e, 0x50, 0x03,
    0xe2, 0xe2, 0xbc, 0xef, 0x64, 0x21, 0x91, 0xc1, 0x1b, 0x97, 0xb7, 0x67, 0x96, 0x4a, 0xbf, 0xdd,
];

struct AllOnBoard<'a>(Lent<'a>);

impl<'a> ClientConfig for AllOnBoard<'a> {
    type Machine = &'a mut Board;
    type CertParser = DerCert;
    type Verifiers = CryptoHalEd25519<CryptoHalEcdsaP256<CryptoHalRsa>>;
    type Kx = CryptoHalX25519<CryptoHalP256>;

    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

type Stream<'a, T> = TlsStream<'a, T, AllOnBoard<'a>, DefaultVerify, 16384, 16645, 4096, 8>;

/// Connects on `board` and hands the stream to `then`.
fn handshake<T: Transport, R>(
    board: &mut Board,
    transport: T,
    then: impl FnOnce(&mut Stream<'_, T>) -> Result<R, ConnectError<T::Error>>,
) -> Result<R, ConnectError<T::Error>> {
    let key = Board::ecdsa_p256_key(&CLIENT_SCALAR);
    let signer = CryptoHalEcdsaP256Signer::new(&key, CLIENT_LEAF_DER);
    let params = ClientParams::self_signed("tls-fixture.local")
        .suite_policy(RuntimeSuitePolicy::Default)
        .with_client_auth(&signer);
    let mut scratch = DefaultScratch::new();
    let mut tls = Stream::connect_on(
        board,
        &params,
        &mut scratch,
        transport,
        &mut SeededRng::new(0),
    )?;
    then(&mut tls)
}

/// A signature is verified or made while the transcript hash is open.
fn board() -> Board {
    Board {
        extra_hash_states: 1,
        ..Board::default()
    }
}

#[test]
fn the_capture_replays_with_every_public_key_operation_on_the_board() {
    let mut server = parse_hex(SERVER_HELLO_HEX);
    server.extend_from_slice(&parse_hex(SERVER_FLIGHT_HEX));
    let mut captured = parse_hex(CLIENT_HELLO_HEX);
    captured.extend_from_slice(&parse_hex(CLIENT_FLIGHT_HEX));

    let mut board = board();
    let sent: Result<Vec<u8>, ConnectError<CannedError>> =
        handshake(&mut board, CannedTransport::<2048>::new(&server), |tls| {
            Ok(tls.transport().captured_tx().to_vec())
        });
    assert_eq!(sent.expect("the handshake completes"), captured);
    assert_eq!(board.secrets_generated, 2);
    assert_eq!(board.secrets_agreed, 1);
    // The server certificate's own signature and its CertificateVerify.
    assert_eq!(board.verifications, 2);
    assert_eq!(board.signatures, 1);
    assert!(board.holds_nothing());
}

/// Records what crosses the socket.
struct Tee {
    sock: TcpStream,
    rx: Vec<u8>,
    tx: Vec<u8>,
}

impl Transport for Tee {
    type Error = std::io::Error;

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let n = self.sock.read(buf)?;
        self.rx.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        self.sock.write_all(buf)?;
        self.tx.extend_from_slice(buf);
        Ok(())
    }
}

fn records(mut b: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while let Some(len) = b
        .get(3..5)
        .map(|l| u16::from_be_bytes([l[0], l[1]]) as usize)
    {
        let Some((record, rest)) = b.split_at_checked(5 + len) else {
            break;
        };
        out.push(record);
        b = rest;
    }
    out
}

fn write_hex(name: &str, what: &str, bytes: &[u8]) {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let body = format!(
        "# krabitls seed-0 AES-128-GCM P-256 ECDHE ECDSA-P256 mTLS {what} ({} bytes),\n\
         # captured from a local openssl s_server. Regenerate with the `#[ignore]`d\n\
         # `capture` test in krabitls_hal_probe; do not hand-edit.\n\
         {hex}\n",
        bytes.len(),
    );
    std::fs::write(format!("{DIR}/{name}"), body).expect("write the capture");
}

#[test]
#[ignore = "needs a local openssl s_server, see the module docs"]
fn capture() {
    let port = std::env::var("KB_PORT").unwrap_or_else(|_| "14466".into());
    let tee = Tee {
        sock: TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect to s_server"),
        rx: Vec::new(),
        tx: Vec::new(),
    };
    let (tx, rx, flight_end) = handshake(&mut board(), tee, |tls| {
        let flight_end = tls.transport().rx.len();
        // The server answers only once it has accepted the client's
        // certificate and Finished.
        tls.write_all(b"GET / HTTP/1.0\r\n\r\n")?;
        let mut reply = [0u8; 64];
        assert!(tls.read(&mut reply)? > 0, "the server answers");
        let tee = tls.transport();
        Ok((tee.tx.clone(), tee.rx.clone(), flight_end))
    })
    .expect("the handshake completes and the server answers");

    let tx = records(&tx);
    // The legacy ChangeCipherSpec is not replayed.
    let rx: Vec<&[u8]> = records(&rx[..flight_end])
        .into_iter()
        .filter(|r| r[0] != 0x14)
        .collect();
    assert!(tx.len() >= 2, "ClientHello and the second flight");
    assert!(rx.len() >= 2 && rx[0][0] == 0x16 && rx[1..].iter().all(|r| r[0] == 0x17));

    std::fs::create_dir_all(DIR).expect("create the capture directory");
    write_hex("001_c2s_ClientHello.hex", "ClientHello", tx[0]);
    write_hex("002_s2c_ServerHello.hex", "ServerHello", rx[0]);
    write_hex(
        "003_s2c_ServerFlight_encrypted.hex",
        "encrypted server flight",
        &rx[1..].concat(),
    );
    write_hex(
        "004_c2s_ClientSecondFlight_encrypted.hex",
        "encrypted client second flight",
        tx[1],
    );
}
