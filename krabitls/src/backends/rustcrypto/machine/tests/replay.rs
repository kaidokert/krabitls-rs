//! The canned handshakes with [`RustCrypto`] as the machine and every
//! public-key operation on it: the `CryptoHal*` verifiers, groups and signers.
//! A refusing verifier backend sits under the verifiers, so the ClientHello
//! offers exactly the schemes of each capture.

use core::convert::Infallible;
use core::marker::PhantomData;

use krabitls_fixtures::SeededRng;

use crate::backends::{CryptoHalEd25519, CryptoHalX25519, DerCert, RustCrypto};
use crate::client::{
    ClientAuthSign, ClientConfig, ClientParams, ConfigSuitePolicy, DefaultScratch, DefaultVerify,
    KxBackend, RuntimeSuitePolicy, TlsStream, Transport, VerifiesOn, VerifyStrategy,
};
use crate::traits::verify_provider::{self, SigVerifierProvider, Unsupported, VerifyProviderError};

/// The octets of a hex capture, without its `#` comment lines.
fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .flat_map(str::bytes)
        .filter(u8::is_ascii_hexdigit)
        .collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// A verifier backend that does no algorithm.
struct Refusing;

macro_rules! refuses {
    ($($(#[$cfg:meta])* $algo:ty),* $(,)?) => {$(
        $(#[$cfg])*
        impl SigVerifierProvider<$algo> for Refusing {
            const SUPPORTED: bool = false;
            type Verifier = Unsupported;

            fn prepare(
                _: <$algo as verify_provider::SigAlgo>::Pubkey<'_>,
            ) -> Result<Unsupported, VerifyProviderError> {
                Err(VerifyProviderError)
            }
        }
    )*};
}

refuses!(
    verify_provider::Ed25519,
    #[cfg(feature = "ecdsa-certs")]
    verify_provider::EcdsaP256,
    #[cfg(feature = "ecdsa-certs")]
    verify_provider::EcdsaP384,
    #[cfg(feature = "rsa-certs")]
    verify_provider::Rsa,
);

type Ed25519Only = CryptoHalEd25519<Refusing>;

struct OnMachine<V, K>(PhantomData<fn() -> (V, K)>);

impl<V: VerifiesOn<RustCrypto>, K: KxBackend<RustCrypto>> ClientConfig for OnMachine<V, K> {
    type Machine = RustCrypto;
    type CertParser = DerCert;
    type Verifiers = V;
    type Kx = K;

    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
}

/// Replays the server's side of a capture and keeps what the client sends.
struct Canned<'a> {
    server: &'a [u8],
    sent: Vec<u8>,
}

impl Transport for Canned<'_> {
    type Error = Infallible;

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Infallible> {
        let take = self.server.len().min(buf.len());
        let (head, rest) = self.server.split_at(take);
        buf[..take].copy_from_slice(head);
        self.server = rest;
        Ok(take)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), Infallible> {
        self.sent.extend_from_slice(buf);
        Ok(())
    }
}

/// A capture's ClientHello and the server's records.
struct Capture {
    client_hello: Vec<u8>,
    server: Vec<u8>,
}

macro_rules! capture {
    ($dir:literal) => {
        Capture {
            client_hello: hex(include_str!(concat!(
                "../../../../../../testdata/",
                $dir,
                "/001_c2s_ClientHello.hex"
            ))),
            server: [
                hex(include_str!(concat!(
                    "../../../../../../testdata/",
                    $dir,
                    "/002_s2c_ServerHello.hex"
                ))),
                hex(include_str!(concat!(
                    "../../../../../../testdata/",
                    $dir,
                    "/003_s2c_ServerFlight_encrypted.hex"
                ))),
            ]
            .concat(),
        }
    };
}

/// The capture's client records after the ClientHello.
#[cfg(any(not(feature = "p256-group"), feature = "ecdsa"))]
macro_rules! client_tail {
    ($dir:literal, $file:literal) => {
        hex(include_str!(concat!(
            "../../../../../../testdata/",
            $dir,
            "/",
            $file
        )))
    };
}

/// Runs the handshake on [`RustCrypto`]. What the client sent.
fn handshake<V, K, A>(capture: &Capture, params: &ClientParams<'_, DefaultVerify, A>) -> Vec<u8>
where
    V: VerifiesOn<RustCrypto>,
    K: KxBackend<RustCrypto>,
    A: ClientAuthSign<SeededRng, RustCrypto>,
    DefaultVerify: VerifyStrategy<V>,
{
    let mut scratch = DefaultScratch::new();
    let transport = Canned {
        server: &capture.server,
        sent: Vec::new(),
    };
    let tls = TlsStream::<_, OnMachine<V, K>, DefaultVerify, 16384, 16645, 4096, 8>::connect_on(
        RustCrypto,
        params,
        &mut scratch,
        transport,
        &mut SeededRng::new(0),
    )
    .expect("the handshake completes");
    tls.transport().sent.clone()
}

/// A mutual-TLS second flight beside the capture's. A signature that differs
/// from the capture's (hedged, or with another salt) encrypts differently,
/// and an ECDSA one may differ in length, but under the same record keys the
/// rest matches up to it: the ClientHello, the flight's record type and
/// version, the Certificate, and the CertificateVerify's type and scheme.
#[cfg(any(not(feature = "p256-group"), feature = "ecdsa"))]
fn assert_signed_flight(sent: &[u8], capture: &Capture, flight: &[u8], leaf: &[u8]) {
    let hello = capture.client_hello.len();
    let expected = [capture.client_hello.as_slice(), flight].concat();
    let certificate_verify = hello + 5 + (4 + 1 + 3 + 3 + leaf.len() + 2);
    let scheme = certificate_verify + 4;
    assert_eq!(sent[..hello + 3], expected[..hello + 3]);
    assert_eq!(
        sent[hello + 5..=certificate_verify],
        expected[hello + 5..=certificate_verify]
    );
    assert_eq!(sent[scheme..scheme + 2], expected[scheme..scheme + 2]);
}

/// The X25519 captures.
#[cfg(not(feature = "p256-group"))]
mod x25519 {
    use super::*;
    use crate::backends::CryptoHalEd25519Signer;

    type Kx = CryptoHalX25519;

    /// A server-authenticated handshake: the ClientHello and the client's
    /// Finished match the capture's.
    fn replays<V, K>(capture: &Capture, host: &str, finished: &[u8])
    where
        V: VerifiesOn<RustCrypto>,
        K: KxBackend<RustCrypto>,
        DefaultVerify: VerifyStrategy<V>,
    {
        let params = ClientParams::self_signed(host).suite_policy(RuntimeSuitePolicy::Default);
        let sent = handshake::<V, K, _>(capture, &params);
        assert_eq!(sent, [capture.client_hello.as_slice(), finished].concat());
    }

    #[test]
    fn ed25519_server() {
        let capture = capture!("packets");
        let finished = client_tail!("packets", "004_c2s_ClientFinished_encrypted.hex");
        replays::<Ed25519Only, Kx>(&capture, "tls-fixture.local", &finished);
    }

    #[test]
    fn ed25519_client() {
        const SEED: [u8; 32] =
            crate::hex_decode("f27f8cfce9945f9113abbbd41a359491e695af923565f8dac625d1dd98801bc9");
        const LEAF: &[u8] =
            include_bytes!("../../../../../../testdata/packets_mtls/client_leaf.der");
        let capture = capture!("packets_mtls");
        let flight = client_tail!("packets_mtls", "004_c2s_ClientSecondFlight_encrypted.hex");
        let key = RustCrypto.import_ed25519_key(&SEED, &[0; 32]).unwrap();
        let signer = CryptoHalEd25519Signer::new(&key, LEAF);
        let params = ClientParams::self_signed("mtls-fixture.local")
            .suite_policy(RuntimeSuitePolicy::Default)
            .with_client_auth(&signer);
        let sent = handshake::<Ed25519Only, Kx, _>(&capture, &params);
        if cfg!(feature = "blinding") {
            assert_signed_flight(&sent, &capture, &flight, LEAF);
            assert_eq!(sent.len(), capture.client_hello.len() + flight.len());
        } else {
            assert_eq!(sent, [capture.client_hello.as_slice(), &flight].concat());
        }
    }

    #[cfg(feature = "ecdsa")]
    mod ecdsa {
        use super::*;
        use crate::backends::{CryptoHalEcdsaP256, CryptoHalEcdsaP256Signer, CryptoHalEcdsaP384};

        type Ecdsa = CryptoHalEd25519<CryptoHalEcdsaP256<CryptoHalEcdsaP384<Refusing>>>;

        #[test]
        fn p256_server() {
            let capture = capture!("packets_ecdsa");
            let finished = client_tail!("packets_ecdsa", "004_c2s_ClientFinished_encrypted.hex");
            replays::<Ecdsa, Kx>(&capture, "tls-fixture.local", &finished);
        }

        #[test]
        fn p384_server() {
            let capture = capture!("packets_p384_ecdsa");
            let finished =
                client_tail!("packets_p384_ecdsa", "004_c2s_ClientFinished_encrypted.hex");
            replays::<Ecdsa, Kx>(&capture, "tls-fixture.local", &finished);
        }

        #[test]
        fn p256_client() {
            const SCALAR: [u8; 32] = crate::hex_decode(
                "ec798c9d6ab974fe4b9d5e5e853e5003e2e2bcef642191c11b97b767964abfdd",
            );
            const LEAF: &[u8] =
                include_bytes!("../../../../../../testdata/packets_mtls_ecdsa/client_leaf.der");
            let capture = capture!("packets_mtls_ecdsa");
            let flight = client_tail!(
                "packets_mtls_ecdsa",
                "004_c2s_ClientSecondFlight_encrypted.hex"
            );
            let key = RustCrypto.import_ecdsa_p256_key(&SCALAR).unwrap();
            let signer = CryptoHalEcdsaP256Signer::new(&key, LEAF);
            let params = ClientParams::self_signed("tls-fixture.local")
                .suite_policy(RuntimeSuitePolicy::Default)
                .with_client_auth(&signer);
            let sent = handshake::<Ecdsa, Kx, _>(&capture, &params);
            assert_signed_flight(&sent, &capture, &flight, LEAF);
        }
    }

    #[cfg(all(feature = "rsa", not(feature = "rsa_pss_only")))]
    mod rsa {
        use super::*;
        use crate::backends::CryptoHalRsa;
        use crate::backends::CryptoHalRsaSigner;

        type Rsa = CryptoHalEd25519<CryptoHalRsa<Refusing>>;

        #[test]
        fn server() {
            let capture = capture!("packets_rsa");
            let finished = client_tail!("packets_rsa", "004_c2s_ClientFinished_encrypted.hex");
            replays::<Rsa, Kx>(&capture, "tls-fixture.local", &finished);
        }
        #[test]
        fn client() {
            const LEAF: &[u8] =
                include_bytes!("../../../../../../testdata/packets_mtls_rsa/client_leaf.der");
            let capture = capture!("packets_mtls_rsa");
            let flight = client_tail!(
                "packets_mtls_rsa",
                "004_c2s_ClientSecondFlight_encrypted.hex"
            );
            let key = super::super::super::rsa_client_key();
            let signer = CryptoHalRsaSigner::new(&key, LEAF);
            let params = ClientParams::self_signed("mtls-fixture.local")
                .suite_policy(RuntimeSuitePolicy::Default)
                .with_client_auth(&signer);
            let sent = handshake::<Rsa, Kx, _>(&capture, &params);
            assert_signed_flight(&sent, &capture, &flight, LEAF);
            assert_eq!(sent.len(), capture.client_hello.len() + flight.len());
        }
    }
}

/// The captures that offer X25519 and P-256 and agree on P-256.
#[cfg(all(feature = "p256-group", any(feature = "ecdsa", feature = "p256-kx")))]
mod p256 {
    use super::*;
    use crate::backends::CryptoHalP256;

    type Kx = CryptoHalX25519<CryptoHalP256>;

    /// The captures end at the server's flight, so the handshake completing
    /// is what shows the shared secret and the signatures were right.
    fn completes<V>(capture: &Capture)
    where
        V: VerifiesOn<RustCrypto>,
        DefaultVerify: VerifyStrategy<V>,
    {
        let params = ClientParams::self_signed("tls-fixture.local")
            .suite_policy(RuntimeSuitePolicy::Default);
        let sent = handshake::<V, Kx, _>(capture, &params);
        assert_eq!(sent[..capture.client_hello.len()], capture.client_hello);
    }

    #[test]
    fn ed25519_server() {
        completes::<Ed25519Only>(&capture!("packets_p256"));
    }

    #[cfg(feature = "ecdsa")]
    mod ecdsa {
        use super::*;
        use crate::backends::{CryptoHalEcdsaP256, CryptoHalEcdsaP256Signer, CryptoHalEcdsaP384};

        type Ecdsa = CryptoHalEd25519<CryptoHalEcdsaP256<CryptoHalEcdsaP384<Refusing>>>;

        #[test]
        fn p256_server() {
            completes::<Ecdsa>(&capture!("packets_p256_ecdsa"));
        }

        #[test]
        fn p256_client() {
            const SCALAR: [u8; 32] = crate::hex_decode(
                "ec798c9d6ab974fe4b9d5e5e853e5003e2e2bcef642191c11b97b767964abfdd",
            );
            const LEAF: &[u8] = include_bytes!(
                "../../../../../../testdata/packets_mtls_p256_ecdsa/client_leaf.der"
            );
            let capture = capture!("packets_mtls_p256_ecdsa");
            let flight = client_tail!(
                "packets_mtls_p256_ecdsa",
                "004_c2s_ClientSecondFlight_encrypted.hex"
            );
            let key = RustCrypto.import_ecdsa_p256_key(&SCALAR).unwrap();
            let signer = CryptoHalEcdsaP256Signer::new(&key, LEAF);
            let params = ClientParams::self_signed("tls-fixture.local")
                .suite_policy(RuntimeSuitePolicy::Default)
                .with_client_auth(&signer);
            let sent = handshake::<Ecdsa, Kx, _>(&capture, &params);
            assert_signed_flight(&sent, &capture, &flight, LEAF);
        }
    }
}
