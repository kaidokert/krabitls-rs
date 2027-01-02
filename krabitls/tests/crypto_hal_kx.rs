//! The key-exchange groups that run on a `krabi-crypto-hal` machine, against
//! the built-in software groups.

#![cfg(any(feature = "x25519-kx", feature = "p256-kx"))]

use krabitls::client::{KxError, KxGroup};
use krabitls_fixtures::SeededRng;

#[path = "common/board.rs"]
#[allow(dead_code)]
mod board;
#[allow(dead_code)]
mod common;
use board::Board;

/// Every secret the board handed out has come back.
fn holds_no_secret(board: &Board) -> bool {
    board.secrets_generated == board.secrets_agreed + board.secrets_discarded
}

#[cfg(feature = "x25519-kx")]
mod x25519 {
    use super::*;
    use krabitls::backends::CryptoHalX25519Group;
    use krabitls::client::X25519Group;

    // RFC 7748 §6.1: Bob's public key.
    const PEER: [u8; 32] = [
        0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35,
        0x37, 0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88,
        0x2b, 0x4f,
    ];

    #[test]
    fn the_board_agrees_with_the_built_in_group() {
        let mut board = Board::default();
        let (secret, share) =
            CryptoHalX25519Group::generate(&mut board, &mut SeededRng::new(7)).unwrap();
        let shared = CryptoHalX25519Group::derive(&mut board, secret, &PEER).unwrap();

        let (soft, soft_share) =
            <X25519Group as KxGroup<()>>::generate(&mut (), &mut SeededRng::new(7)).unwrap();
        let soft_shared = <X25519Group as KxGroup<()>>::derive(&mut (), soft, &PEER).unwrap();

        assert_eq!(share.as_slice(), soft_share.as_slice());
        assert_eq!(shared.as_slice(), soft_shared.as_slice());
        assert_eq!((board.secrets_generated, board.secrets_agreed), (1, 1));
    }

    // Every 32 octets clamp to an X25519 scalar, so a rejection is a fault.
    #[test]
    fn a_rejected_draw_is_a_machine_failure() {
        let mut board = Board {
            rejected_entropy: 1,
            ..Board::default()
        };
        let generated = CryptoHalX25519Group::generate(&mut board, &mut SeededRng::new(0));
        assert_eq!(generated.err(), Some(KxError::Machine));
        assert_eq!(board.key_exchanges, 1);
    }

    #[test]
    fn a_failing_generation_is_a_machine_failure() {
        let mut board = Board {
            fail_key_exchange_at: 1,
            ..Board::default()
        };
        let generated = CryptoHalX25519Group::generate(&mut board, &mut SeededRng::new(0));
        assert_eq!(generated.err(), Some(KxError::Machine));
    }

    #[test]
    fn a_short_share_is_rejected_and_the_secret_given_back() {
        let mut board = Board::default();
        let (secret, _) =
            CryptoHalX25519Group::generate(&mut board, &mut SeededRng::new(0)).unwrap();
        let derived = CryptoHalX25519Group::derive(&mut board, secret, &PEER[..31]);
        assert_eq!(derived.err(), Some(KxError::BadShare));
        assert_eq!(board.secrets_discarded, 1);
        assert!(holds_no_secret(&board));
    }

    #[test]
    fn a_low_order_share_is_rejected() {
        let mut board = Board::default();
        let (secret, _) =
            CryptoHalX25519Group::generate(&mut board, &mut SeededRng::new(0)).unwrap();
        let derived = CryptoHalX25519Group::derive(&mut board, secret, &[0; 32]);
        assert_eq!(derived.err(), Some(KxError::BadShare));
        assert!(holds_no_secret(&board));
    }

    #[test]
    fn a_failing_agreement_is_a_machine_failure() {
        let mut board = Board {
            fail_key_exchange_at: 2,
            ..Board::default()
        };
        let (secret, _) =
            CryptoHalX25519Group::generate(&mut board, &mut SeededRng::new(0)).unwrap();
        let derived = CryptoHalX25519Group::derive(&mut board, secret, &PEER);
        assert_eq!(derived.err(), Some(KxError::Machine));
        assert!(holds_no_secret(&board));
    }
}

#[cfg(feature = "p256-kx")]
mod p256 {
    use super::*;
    use krabitls::backends::CryptoHalP256Group;
    use krabitls::client::P256Group;

    /// A second software key pair's SEC1 public point, as a server's share.
    fn peer() -> Vec<u8> {
        let (_, share) =
            <P256Group as KxGroup<()>>::generate(&mut (), &mut SeededRng::new(99)).unwrap();
        share.as_slice().to_vec()
    }

    #[test]
    fn the_board_agrees_with_the_built_in_group() {
        let peer = peer();
        let mut board = Board::default();
        let (secret, share) =
            CryptoHalP256Group::generate(&mut board, &mut SeededRng::new(7)).unwrap();
        let shared = CryptoHalP256Group::derive(&mut board, secret, &peer).unwrap();

        let (soft, soft_share) =
            <P256Group as KxGroup<()>>::generate(&mut (), &mut SeededRng::new(7)).unwrap();
        let soft_shared = <P256Group as KxGroup<()>>::derive(&mut (), soft, &peer).unwrap();

        assert_eq!(share.as_slice()[0], 0x04);
        assert_eq!(share.as_slice(), soft_share.as_slice());
        assert_eq!(shared.as_slice(), soft_shared.as_slice());
        assert!(holds_no_secret(&board));
    }

    #[test]
    fn a_rejected_draw_is_drawn_again() {
        let mut board = Board {
            rejected_entropy: 2,
            ..Board::default()
        };
        let (secret, _) = CryptoHalP256Group::generate(&mut board, &mut SeededRng::new(0)).unwrap();
        CryptoHalP256Group::discard(&mut board, secret);
        assert_eq!((board.key_exchanges, board.secrets_generated), (3, 1));
        assert!(holds_no_secret(&board));
    }

    #[test]
    fn a_machine_that_rejects_every_draw_is_out_of_entropy() {
        let mut board = Board {
            rejected_entropy: u32::MAX,
            ..Board::default()
        };
        let generated = CryptoHalP256Group::generate(&mut board, &mut SeededRng::new(0));
        assert_eq!(generated.err(), Some(KxError::Rng));
        assert_eq!(board.secrets_generated, 0);
    }

    #[test]
    fn a_compressed_share_is_rejected_and_the_secret_given_back() {
        let mut peer = peer();
        peer[0] = 0x02;
        let mut board = Board::default();
        let (secret, _) = CryptoHalP256Group::generate(&mut board, &mut SeededRng::new(0)).unwrap();
        let derived = CryptoHalP256Group::derive(&mut board, secret, &peer);
        assert_eq!(derived.err(), Some(KxError::BadShare));
        assert_eq!(board.secrets_discarded, 1);
    }

    #[test]
    fn a_point_off_the_curve_is_rejected() {
        let mut peer = peer();
        peer[64] ^= 1;
        let mut board = Board::default();
        let (secret, _) = CryptoHalP256Group::generate(&mut board, &mut SeededRng::new(0)).unwrap();
        let derived = CryptoHalP256Group::derive(&mut board, secret, &peer);
        assert_eq!(derived.err(), Some(KxError::BadShare));
        assert!(holds_no_secret(&board));
    }
}

/// The captured handshakes, with the key exchange on the board the stream
/// borrows.
#[cfg(all(
    feature = "cipher-aes",
    feature = "x25519-group",
    not(feature = "chacha20"),
    not(feature = "rsa-certs"),
    not(feature = "mldsa"),
    not(feature = "ecdsa-certs"),
    not(feature = "mlkem"),
    // Blinding draws extra keygen entropy in the built-in X25519 group,
    // shifting the seed-0 wire bytes of the P-256 capture.
    not(all(feature = "p256-group", feature = "blinding"))
))]
mod handshake {
    use super::*;
    use board::Lent;
    use krabitls::backends::{CryptoHalX25519, DerCert, RustCrypto};
    use krabitls::client::{
        ClientConfig, ClientParams, ConfigSuitePolicy, ConnectError, ConnectionError,
        DefaultScratch, DefaultVerify, HandshakeError, KxBackend, RuntimeSuitePolicy, TlsStream,
    };
    use krabitls_fixtures::{CannedError, CannedTransport, EntropyExhausted};
    use rand_core::{TryCryptoRng, TryRng};

    use common::parse_hex;

    struct KxOn<'a, K>(Lent<'a>, K);

    impl<'a, K: KxBackend<&'a mut Board>> ClientConfig for KxOn<'a, K> {
        type Machine = &'a mut Board;
        type CertParser = DerCert;
        type Verifiers = RustCrypto;
        type Kx = K;

        const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
    }

    fn connect<K>(board: &mut Board, server_stream: &[u8]) -> Result<(), ConnectError<CannedError>>
    where
        for<'a> K: KxBackend<&'a mut Board>,
    {
        connect_with::<K, 2048>(board, server_stream, &mut SeededRng::new(0), false)
    }

    fn connect_with<K, const TX: usize>(
        board: &mut Board,
        server_stream: &[u8],
        rng: &mut impl TryCryptoRng,
        middlebox_compat: bool,
    ) -> Result<(), ConnectError<CannedError>>
    where
        for<'a> K: KxBackend<&'a mut Board>,
    {
        let mut scratch = DefaultScratch::new();
        let params = ClientParams::self_signed("tls-fixture.local")
            .suite_policy(RuntimeSuitePolicy::Default)
            .middlebox_compat(middlebox_compat);
        TlsStream::<_, KxOn<K>, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
            board,
            &params,
            &mut scratch,
            CannedTransport::<TX>::new(server_stream),
            rng,
        )
        .map(drop)
    }

    /// The fixture entropy, failing the fill `fail_at` names, counted from 1.
    struct FailingRng {
        inner: SeededRng,
        fills: u32,
        fail_at: u32,
    }

    impl FailingRng {
        fn new(fail_at: u32) -> Self {
            Self {
                inner: SeededRng::new(0),
                fills: 0,
                fail_at,
            }
        }
    }

    impl TryRng for FailingRng {
        type Error = EntropyExhausted;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut buf = [0; 4];
            self.try_fill_bytes(&mut buf)?;
            Ok(u32::from_le_bytes(buf))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut buf = [0; 8];
            self.try_fill_bytes(&mut buf)?;
            Ok(u64::from_le_bytes(buf))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            self.fills += 1;
            if self.fills == self.fail_at {
                return Err(EntropyExhausted);
            }
            self.inner.try_fill_bytes(dst)
        }
    }

    impl TryCryptoRng for FailingRng {}

    fn machine_failed(connected: Result<(), ConnectError<CannedError>>) -> bool {
        matches!(
            connected,
            Err(ConnectError::Handshake(HandshakeError::Connection(
                ConnectionError::KeyExchangeMachine
            )))
        )
    }

    #[cfg(not(feature = "p256-group"))]
    mod x25519 {
        use super::*;

        fn server_stream() -> Vec<u8> {
            let mut stream = parse_hex(include_str!(
                "../../testdata/packets/002_s2c_ServerHello.hex"
            ));
            stream.extend_from_slice(&parse_hex(include_str!(
                "../../testdata/packets/003_s2c_ServerFlight_encrypted.hex"
            )));
            stream
        }

        #[test]
        fn x25519_runs_on_the_board() {
            let mut board = Board::default();
            connect::<CryptoHalX25519>(&mut board, &server_stream()).unwrap();
            assert_eq!((board.secrets_generated, board.secrets_agreed), (1, 1));
        }

        #[test]
        fn a_failing_agreement_is_a_machine_failure() {
            let mut board = Board {
                fail_key_exchange_at: 2,
                ..Board::default()
            };
            assert!(machine_failed(connect::<CryptoHalX25519>(
                &mut board,
                &server_stream()
            )));
            assert!(holds_no_secret(&board));
            assert_eq!(board.opened, board.released);
        }

        #[test]
        fn a_handshake_without_a_server_hello_gives_the_secret_back() {
            let mut board = Board::default();
            assert!(connect::<CryptoHalX25519>(&mut board, &[]).is_err());
            assert_eq!(board.secrets_discarded, 1);
            assert!(holds_no_secret(&board));
        }

        #[test]
        fn a_failure_before_the_client_hello_is_sent_gives_the_secret_back() {
            // The transcript's first hash state, then its first update.
            for fail_at in 1..=2 {
                let mut board = Board {
                    fail_at,
                    ..Board::default()
                };
                assert!(connect::<CryptoHalX25519>(&mut board, &server_stream()).is_err());
                assert_eq!(board.secrets_discarded, 1, "call {fail_at}");
                assert_eq!(board.opened, board.released, "call {fail_at}");
            }
        }

        #[test]
        fn a_client_hello_the_transport_cannot_send_gives_the_secret_back() {
            let mut board = Board::default();
            let connected = connect_with::<CryptoHalX25519, 16>(
                &mut board,
                &server_stream(),
                &mut SeededRng::new(0),
                false,
            );
            assert!(matches!(connected, Err(ConnectError::Io(_))));
            assert_eq!(board.secrets_discarded, 1);
        }

        #[test]
        fn a_failed_session_id_draw_gives_the_secret_back() {
            let mut board = Board::default();
            // client_random, the X25519 scalar, then the session id.
            let connected = connect_with::<CryptoHalX25519, 2048>(
                &mut board,
                &server_stream(),
                &mut FailingRng::new(3),
                true,
            );
            assert!(matches!(
                connected,
                Err(ConnectError::Handshake(HandshakeError::Rng))
            ));
            assert_eq!((board.secrets_generated, board.secrets_discarded), (1, 1));
        }

        #[test]
        fn a_server_hello_with_a_suite_not_offered_gives_the_secret_back() {
            let mut stream = server_stream();
            // Record and handshake headers, version, random, empty session id.
            let suite = 5 + 4 + 2 + 32 + 1;
            stream[suite..suite + 2].copy_from_slice(&[0x13, 0x02]);
            let mut board = Board::default();
            assert!(matches!(
                connect::<CryptoHalX25519>(&mut board, &stream),
                Err(ConnectError::Handshake(HandshakeError::Connection(_)))
            ));
            assert_eq!(board.secrets_discarded, 1);
        }
    }

    #[cfg(feature = "p256-group")]
    mod p256 {
        use super::*;
        use krabitls::backends::CryptoHalP256;

        type BothOnBoard = CryptoHalP256<CryptoHalX25519>;

        fn server_stream() -> Vec<u8> {
            let mut stream = parse_hex(include_str!(
                "../../testdata/packets_p256/002_s2c_ServerHello.hex"
            ));
            stream.extend_from_slice(&parse_hex(include_str!(
                "../../testdata/packets_p256/003_s2c_ServerFlight_encrypted.hex"
            )));
            stream
        }

        #[test]
        fn the_server_picks_p256_and_the_x25519_secret_goes_back() {
            let mut board = Board::default();
            connect::<BothOnBoard>(&mut board, &server_stream()).unwrap();
            assert_eq!(
                (
                    board.secrets_generated,
                    board.secrets_agreed,
                    board.secrets_discarded
                ),
                (2, 1, 1)
            );
        }

        #[test]
        fn the_groups_nest_either_way() {
            let mut board = Board::default();
            connect::<CryptoHalX25519<CryptoHalP256>>(&mut board, &server_stream()).unwrap();
            assert_eq!(
                (
                    board.secrets_generated,
                    board.secrets_agreed,
                    board.secrets_discarded
                ),
                (2, 1, 1)
            );
        }

        #[test]
        fn a_failed_p256_draw_gives_the_x25519_secret_back() {
            let mut board = Board::default();
            // client_random, the X25519 scalar, the session id, then P-256.
            let connected = connect_with::<BothOnBoard, 2048>(
                &mut board,
                &server_stream(),
                &mut FailingRng::new(4),
                true,
            );
            assert!(matches!(
                connected,
                Err(ConnectError::Handshake(HandshakeError::Rng))
            ));
            assert_eq!((board.secrets_generated, board.secrets_discarded), (1, 1));
        }

        #[test]
        fn p256_alone_on_the_board() {
            let mut board = Board::default();
            connect::<CryptoHalP256>(&mut board, &server_stream()).unwrap();
            assert_eq!((board.secrets_generated, board.secrets_agreed), (1, 1));
        }

        #[test]
        fn a_failing_second_generation_gives_the_first_secret_back() {
            let mut board = Board {
                fail_key_exchange_at: 2,
                ..Board::default()
            };
            assert!(machine_failed(connect::<BothOnBoard>(
                &mut board,
                &server_stream()
            )));
            assert_eq!(board.secrets_discarded, 1);
            assert!(holds_no_secret(&board));
            assert_eq!(board.opened, board.released);
        }
    }
}
