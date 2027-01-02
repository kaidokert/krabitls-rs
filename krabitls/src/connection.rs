//! Typestate TLS 1.3 client. `TlsConnection<State, H>`'s only legal
//! next move is the one named by `State` — wrong-method-for-state is a
//! compile error.

use core::marker::PhantomData;

use embedded_io::Write;

#[cfg(feature = "cipher-aes")]
use crate::aead::Aes128GcmSha256;
#[cfg(feature = "chacha20")]
use crate::aead::ChaCha20Poly1305Sha256;
use crate::aead::split_inner_plaintext;
use crate::aead::{CipherSuite, RecordKeys};
use crate::aead::{DecryptError, EncryptError};
use crate::backends::RustCrypto;
use crate::client_flight::{ClientAuthFlightError, ClientAuthSign, ClientFinishedError};
#[cfg(feature = "cipher-aes")]
use crate::consts::CIPHER_AES_128_GCM_SHA256;
#[cfg(feature = "chacha20")]
use crate::consts::CIPHER_CHACHA20_POLY1305_SHA256;
use crate::consts::{
    CONTENT_TYPE_LEN, CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, HS_KEY_UPDATE,
    LEGACY_SESSION_ID_LEN,
};
use crate::errors::{ClientHelloError, ParseError};
use crate::hkdf::{
    HkdfLabelError, TranscriptError, TranscriptHash, application_traffic_secrets, handshake_secret,
    handshake_traffic_secrets, master_secret, next_application_traffic_secret,
};
use crate::newtype::Secret;
use crate::parse_server_hello;
use crate::reassembler::{ReassemblyError, ServerFlightReassembler};
use crate::server_flight::FlightError;
use crate::server_flight::ServerPubkey;
use crate::server_flight::verify_server_flight;
use crate::traits::verify_provider::VerifiesOn;
use crate::traits::verify_strategy::PreparedVerifier;
use crate::traits::{CertView, KxBackend, KxError, KxGroup, Machine};
use rand_core::TryCryptoRng;

/// Internal scratch for the outgoing ClientHello before it's forwarded to the
/// caller's `Write`. Sized for the locked profile with a 255-char SNI, the full
/// signature_algorithms set, the optional 33-byte `legacy_session_id`, and an
/// ALPN advertisement; under `mlkem` the `X25519MLKEM768` key_share adds the
/// 1184-byte ML-KEM ek. A ClientHello that still overflows (say a pathologically
/// large ALPN list) returns a clean `MessageTooLong`, never a truncated record.
/// Authoritative ClientHello scratch capacity; the engine-path
/// [`crate::client::scratch::CH_LEN`] derives from this.
#[cfg(not(feature = "mlkem"))]
pub(crate) const CH_SCRATCH: usize = 768;
#[cfg(feature = "mlkem")]
pub(crate) const CH_SCRATCH: usize = 2048;

/// `E` is the caller `Write::Error` for transitions that write records;
/// non-write transitions yield `ConnectionError<Infallible>`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ConnectionError<E = core::convert::Infallible> {
    ClientHello(ClientHelloError<E>),
    Parse(ParseError),
    Hkdf(HkdfLabelError),
    Flight(FlightError),
    Decrypt(DecryptError),
    Encrypt(EncryptError),
    Transcript(TranscriptError),
    Reassembly(ReassemblyError),
    ClientFinished(ClientFinishedError),
    ClientAuth(ClientAuthFlightError),
    WrongSuite {
        expected: u16,
        got: u16,
    },
    IncompleteFlight,
    UnexpectedSuite {
        selected_id: u16,
    },
    /// RFC 8446 §6: `level` 1=warning, 2=fatal; `description` is AlertDescription.
    Alert {
        level: u8,
        description: u8,
    },
    UnknownContentType(u8),
    /// The machine failed while generating or agreeing a key share.
    KeyExchangeMachine,
    /// ML-KEM-768 decapsulation of the server's `X25519MLKEM768` ciphertext
    /// failed. Structurally unreachable for well-formed inputs (FIPS 203 decaps
    /// uses implicit rejection); surfaced rather than panicked.
    #[cfg(feature = "mlkem")]
    MlKemDecapsulation,
}

impl<E> ConnectionError<E> {
    pub fn map_writer<F, U>(self, f: F) -> ConnectionError<U>
    where
        F: FnOnce(E) -> U,
    {
        match self {
            ConnectionError::ClientHello(ch) => ConnectionError::ClientHello(ch.map_writer(f)),
            ConnectionError::Parse(p) => ConnectionError::Parse(p),
            ConnectionError::Hkdf(h) => ConnectionError::Hkdf(h),
            ConnectionError::Flight(fl) => ConnectionError::Flight(fl),
            ConnectionError::Decrypt(d) => ConnectionError::Decrypt(d),
            ConnectionError::Encrypt(en) => ConnectionError::Encrypt(en),
            ConnectionError::Transcript(t) => ConnectionError::Transcript(t),
            ConnectionError::Reassembly(r) => ConnectionError::Reassembly(r),
            ConnectionError::ClientFinished(cf) => ConnectionError::ClientFinished(cf),
            ConnectionError::ClientAuth(ca) => ConnectionError::ClientAuth(ca),
            ConnectionError::WrongSuite { expected, got } => {
                ConnectionError::WrongSuite { expected, got }
            }
            ConnectionError::IncompleteFlight => ConnectionError::IncompleteFlight,
            ConnectionError::UnexpectedSuite { selected_id } => {
                ConnectionError::UnexpectedSuite { selected_id }
            }
            ConnectionError::Alert { level, description } => {
                ConnectionError::Alert { level, description }
            }
            ConnectionError::UnknownContentType(c) => ConnectionError::UnknownContentType(c),
            ConnectionError::KeyExchangeMachine => ConnectionError::KeyExchangeMachine,
            #[cfg(feature = "mlkem")]
            ConnectionError::MlKemDecapsulation => ConnectionError::MlKemDecapsulation,
        }
    }
}

impl<E> From<ClientHelloError<E>> for ConnectionError<E> {
    fn from(e: ClientHelloError<E>) -> Self {
        Self::ClientHello(e)
    }
}

impl<E> From<ParseError> for ConnectionError<E> {
    fn from(e: ParseError) -> Self {
        Self::Parse(e)
    }
}

impl<E> From<HkdfLabelError> for ConnectionError<E> {
    fn from(e: HkdfLabelError) -> Self {
        Self::Hkdf(e)
    }
}

impl<E> From<FlightError> for ConnectionError<E> {
    fn from(e: FlightError) -> Self {
        Self::Flight(e)
    }
}

impl<E> From<DecryptError> for ConnectionError<E> {
    fn from(e: DecryptError) -> Self {
        Self::Decrypt(e)
    }
}

impl<E> From<EncryptError> for ConnectionError<E> {
    fn from(e: EncryptError) -> Self {
        Self::Encrypt(e)
    }
}

impl<E> From<TranscriptError> for ConnectionError<E> {
    fn from(e: TranscriptError) -> Self {
        Self::Transcript(e)
    }
}

impl<E> From<ReassemblyError> for ConnectionError<E> {
    fn from(e: ReassemblyError) -> Self {
        Self::Reassembly(e)
    }
}

impl<E> From<ClientFinishedError> for ConnectionError<E> {
    fn from(e: ClientFinishedError) -> Self {
        Self::ClientFinished(e)
    }
}

impl<E> From<ClientAuthFlightError> for ConnectionError<E> {
    fn from(e: ClientAuthFlightError) -> Self {
        Self::ClientAuth(e)
    }
}

impl<E: core::fmt::Display> core::fmt::Display for ConnectionError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ClientHello(e) => write!(f, "ClientHello: {e}"),
            Self::Parse(e) => write!(f, "parse: {e}"),
            Self::Hkdf(e) => write!(f, "HKDF: {e}"),
            Self::Flight(e) => write!(f, "server flight: {e}"),
            Self::Decrypt(e) => write!(f, "decrypt: {e}"),
            Self::Encrypt(e) => write!(f, "encrypt: {e}"),
            Self::Transcript(e) => write!(f, "transcript: {e}"),
            Self::Reassembly(e) => write!(f, "reassembly: {e}"),
            Self::ClientFinished(e) => write!(f, "ClientFinished: {e}"),
            Self::ClientAuth(e) => write!(f, "client auth: {e}"),
            Self::WrongSuite { expected, got } => write!(
                f,
                "cipher suite mismatch: expected 0x{expected:04x}, got 0x{got:04x}"
            ),
            Self::IncompleteFlight => f.write_str("server flight reassembly incomplete"),
            Self::UnexpectedSuite { selected_id } => write!(
                f,
                "server selected unadvertised cipher suite 0x{selected_id:04x}"
            ),
            Self::Alert { level, description } => {
                write!(f, "peer alert: level {level}, description {description}")
            }
            Self::UnknownContentType(ct) => {
                write!(f, "unknown TLS record content_type 0x{ct:02x}")
            }
            Self::KeyExchangeMachine => f.write_str("the machine failed in key exchange"),
            #[cfg(feature = "mlkem")]
            Self::MlKemDecapsulation => f.write_str("ML-KEM-768 decapsulation failed"),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for ConnectionError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::ClientHello(e) => Some(e),
            Self::Parse(e) => Some(e),
            Self::Hkdf(e) => Some(e),
            Self::Flight(e) => Some(e),
            Self::Decrypt(e) => Some(e),
            Self::Encrypt(e) => Some(e),
            Self::Transcript(e) => Some(e),
            Self::Reassembly(e) => Some(e),
            Self::ClientFinished(e) => Some(e),
            Self::ClientAuth(e) => Some(e),
            Self::WrongSuite { .. }
            | Self::IncompleteFlight
            | Self::UnexpectedSuite { .. }
            | Self::Alert { .. }
            | Self::UnknownContentType(_)
            | Self::KeyExchangeMachine => None,
            #[cfg(feature = "mlkem")]
            Self::MlKemDecapsulation => None,
        }
    }
}

// ============================================================================
// State markers
// ============================================================================

/// The ephemeral key-exchange secrets of one ClientHello, one per group it
/// offers. Each reaches the machine again: the server's group through
/// [`KxGroup::derive`], every other one, and all of them on an abort, through
/// [`KxGroup::discard`].
pub struct KeyShares<KX: KxBackend<H>, H: ?Sized> {
    // Under `mlkem` the X25519MLKEM768 composite secret already bundles the
    // X25519 ephemeral, so the standalone one is gated off there (else the
    // X25519 keypair is generated twice).
    #[cfg(all(feature = "x25519-group", not(feature = "mlkem")))]
    pub(crate) x25519: <KX::X25519 as KxGroup<H>>::Secret,
    #[cfg(feature = "mlkem")]
    pub(crate) hybrid: <KX::X25519MlKem768 as KxGroup<H>>::Secret,
    #[cfg(feature = "p256-group")]
    pub(crate) p256: <KX::P256 as KxGroup<H>>::Secret,
}

impl<KX: KxBackend<H>, H: ?Sized> KeyShares<KX, H> {
    /// One secret for each group the build offers.
    pub fn new(
        #[cfg(all(feature = "x25519-group", not(feature = "mlkem")))]
        x25519: <KX::X25519 as KxGroup<H>>::Secret,
        #[cfg(feature = "mlkem")] hybrid: <KX::X25519MlKem768 as KxGroup<H>>::Secret,
        #[cfg(feature = "p256-group")] p256: <KX::P256 as KxGroup<H>>::Secret,
    ) -> Self {
        Self {
            #[cfg(all(feature = "x25519-group", not(feature = "mlkem")))]
            x25519,
            #[cfg(feature = "mlkem")]
            hybrid,
            #[cfg(feature = "p256-group")]
            p256,
        }
    }

    /// Give every secret back to the machine.
    pub fn release(self, machine: &mut H) {
        #[cfg(all(feature = "x25519-group", not(feature = "mlkem")))]
        <KX::X25519 as KxGroup<H>>::discard(machine, self.x25519);
        #[cfg(feature = "mlkem")]
        <KX::X25519MlKem768 as KxGroup<H>>::discard(machine, self.hybrid);
        #[cfg(feature = "p256-group")]
        <KX::P256 as KxGroup<H>>::discard(machine, self.p256);
    }

    /// The IKM for the group the server selected. Every secret is consumed,
    /// whatever the outcome.
    pub(crate) fn agree(
        self,
        machine: &mut H,
        sh: &crate::ServerHelloView<'_>,
    ) -> Result<crate::traits::kx::SharedSecretBuf, ConnectionError> {
        #[cfg(feature = "p256-group")]
        if sh.selected_group == crate::NAMED_GROUP_SECP256R1 {
            #[cfg(all(feature = "x25519-group", not(feature = "mlkem")))]
            <KX::X25519 as KxGroup<H>>::discard(machine, self.x25519);
            #[cfg(feature = "mlkem")]
            <KX::X25519MlKem768 as KxGroup<H>>::discard(machine, self.hybrid);
            let Some(server_share) = sh.p256_share else {
                <KX::P256 as KxGroup<H>>::discard(machine, self.p256);
                return Err(ConnectionError::Parse(ParseError::BadKeyShare));
            };
            // `derive` validates the peer point (on-curve, not identity) — the
            // P-256 analogue of the X25519 all-zero abort.
            return <KX::P256 as KxGroup<H>>::derive(machine, self.p256, server_share)
                .map_err(kx_failure);
        }
        #[cfg(feature = "p256-group")]
        <KX::P256 as KxGroup<H>>::discard(machine, self.p256);
        // With `x25519-group` off, secp256r1 is the only group, so a server that
        // selected anything else fails here without linking X25519.
        #[cfg(not(feature = "x25519-group"))]
        {
            let _ = (machine, sh);
            Err(ConnectionError::Parse(ParseError::BadKeyShare))
        }
        // The composite `derive` runs X25519 first (a low-order / all-zero
        // server share aborts there, RFC 7748 §6.1 / RFC 8446 §7.4.2.1), then
        // ML-KEM decapsulation, and returns `ML-KEM ss || X25519 ss`.
        // Decapsulation cannot fail (implicit rejection).
        #[cfg(feature = "mlkem")]
        {
            let Some(server_share) = sh.hybrid_share else {
                <KX::X25519MlKem768 as KxGroup<H>>::discard(machine, self.hybrid);
                return Err(ConnectionError::Parse(ParseError::BadKeyShare));
            };
            <KX::X25519MlKem768 as KxGroup<H>>::derive(machine, self.hybrid, server_share)
                .map_err(kx_failure)
        }
        // `derive` rejects a low-order / all-zero shared secret (RFC 7748
        // §6.1, RFC 8446 §7.4.2.1 `illegal_parameter`).
        #[cfg(all(feature = "x25519-group", not(feature = "mlkem")))]
        {
            let Some(server_share) = sh.x25519_share else {
                <KX::X25519 as KxGroup<H>>::discard(machine, self.x25519);
                return Err(ConnectionError::Parse(ParseError::BadKeyShare));
            };
            <KX::X25519 as KxGroup<H>>::derive(machine, self.x25519, server_share)
                .map_err(kx_failure)
        }
    }
}

/// A rejected server share keeps the X25519 abort's error; a machine fault
/// is reported as one.
fn kx_failure(e: KxError) -> ConnectionError {
    match e {
        KxError::Machine => ConnectionError::KeyExchangeMachine,
        KxError::Rng | KxError::BadShare => ConnectionError::Parse(ParseError::DhAllZero),
    }
}

pub struct Init<KX: KxBackend<H> = RustCrypto, H: ?Sized = RustCrypto> {
    pub(crate) client_random: [u8; 32],
    pub(crate) shares: KeyShares<KX, H>,
}

pub struct WaitServerHello<KX: KxBackend<H> = RustCrypto, H: ?Sized = RustCrypto> {
    /// `legacy_session_id` we sent (`None` = empty), retained to verify the
    /// ServerHello echoes it back verbatim (RFC 8446 §4.1.3).
    pub(crate) session_id: Option<[u8; LEGACY_SESSION_ID_LEN]>,
    /// Held from ClientHello until the server's share arrives in ServerHello.
    pub(crate) shares: KeyShares<KX, H>,
    /// Cipher suites we advertised in the ClientHello. `read_server_hello`
    /// rejects a selected suite that wasn't on this list. Only consulted
    /// under `feature = "chacha20"` — without it, AES is the only suite.
    pub(crate) advertised: crate::SuiteList,
}

mod sealed {
    pub trait Sealed {}
}

/// What a state carries of the transcript, given back to the machine.
pub trait Released<H: Machine>: sealed::Sealed {
    fn release(self, machine: &mut H);
}

impl<H: Machine> sealed::Sealed for TranscriptHash<H> {}
impl<H: Machine> Released<H> for TranscriptHash<H> {
    fn release(self, machine: &mut H) {
        self.discard(machine);
    }
}

impl sealed::Sealed for () {}
impl<H: Machine> Released<H> for () {
    fn release(self, _machine: &mut H) {}
}

/// A connection state, and what it carries of the transcript: the running
/// hash during the handshake, nothing after it.
pub trait Phase<H: Machine>: sealed::Sealed {
    type Transcript: Released<H>;

    /// Give the machine back the record keys the state holds.
    fn release_keys(self, _machine: &mut H)
    where
        Self: Sized,
    {
    }
}

impl<KX: KxBackend<H>, H: Machine> sealed::Sealed for Init<KX, H> {}
impl<KX: KxBackend<H>, H: Machine> Phase<H> for Init<KX, H> {
    type Transcript = TranscriptHash<H>;

    fn release_keys(self, machine: &mut H) {
        self.shares.release(machine);
    }
}
impl<KX: KxBackend<H>, H: Machine> sealed::Sealed for WaitServerHello<KX, H> {}
impl<KX: KxBackend<H>, H: Machine> Phase<H> for WaitServerHello<KX, H> {
    type Transcript = TranscriptHash<H>;

    fn release_keys(self, machine: &mut H) {
        self.shares.release(machine);
    }
}
impl<S: CipherSuite, M: HandshakeMode, H: Machine> sealed::Sealed for WaitServerFlight<S, H, M> {}
impl<S: CipherSuite, M: HandshakeMode, H: Machine> Phase<H> for WaitServerFlight<S, H, M> {
    type Transcript = TranscriptHash<H>;

    fn release_keys(self, machine: &mut H) {
        self.s_hs_keys.destroy(machine);
    }
}
impl<S: CipherSuite, M: HandshakeMode> sealed::Sealed for ServerFlightDone<S, M> {}
impl<S: CipherSuite, M: HandshakeMode, H: Machine> Phase<H> for ServerFlightDone<S, M> {
    type Transcript = TranscriptHash<H>;
}
impl<S: CipherSuite, H: Machine> sealed::Sealed for AppData<S, H> {}
impl<S: CipherSuite, H: Machine> Phase<H> for AppData<S, H> {
    type Transcript = ();

    fn release_keys(mut self, machine: &mut H) {
        self.release(machine);
    }
}

impl<S: CipherSuite, H: Machine> AppData<S, H> {
    /// Give both application keys back to the machine, in place. Records
    /// fail after this.
    fn release(&mut self, machine: &mut H) {
        if let Some(keys) = self.c_ap_keys.take() {
            keys.destroy(machine);
        }
        if let Some(keys) = self.s_ap_keys.take() {
            keys.destroy(machine);
        }
    }

    /// Move one direction to the keys of `traffic_secret`. The old key goes
    /// first, so the machine never holds both. A direction that has no key,
    /// because it was released or an earlier update failed, fails with
    /// `released` and is not given one.
    fn rekey(
        machine: &mut H,
        keys: &mut Option<RecordKeys<S, H>>,
        traffic_secret: &Secret,
        released: ConnectionError,
    ) -> Result<(), ConnectionError> {
        let Some(old) = keys.take() else {
            return Err(released);
        };
        old.destroy(machine);
        *keys = Some(RecordKeys::derive(machine, traffic_secret)?);
        Ok(())
    }
}

/// Typestate marker on `WaitServerFlight`. Only [`Live`] exists — the param
/// is retained so the handshake states stay generic over it.
pub trait HandshakeMode: sealed::Sealed {}

pub struct Live;
impl sealed::Sealed for Live {}
impl HandshakeMode for Live {}

pub struct WaitServerFlight<S: CipherSuite, H: Machine, M: HandshakeMode = Live> {
    pub(crate) hs: Secret,
    pub(crate) c_hs_ts: Secret,
    pub(crate) s_hs_ts: Secret,
    pub(crate) s_hs_keys: RecordKeys<S, H>,
    pub(crate) seq_in: u64,
    pub(crate) _mode: PhantomData<M>,
}

/// Server flight verified; transcript through sFin.
pub struct ServerFlightDone<S: CipherSuite, M: HandshakeMode = Live> {
    pub(crate) hs: Secret,
    pub(crate) c_hs_ts: Secret,
    // Read only by the `cfg(all(test, not(chacha20), not(rsa)))` accessor
    // `server_pubkey()`; carrying the value uniformly costs an
    // \`#[allow(dead_code)]\` rather than feature-gating the field.
    #[allow(dead_code)]
    pub(crate) server_pubkey: ServerPubkeyOwned,
    pub(crate) _suite: PhantomData<S>,
    pub(crate) _mode: PhantomData<M>,
}

/// The widest RSA modulus this build verifies, so a leaf the verifier accepts
/// also fits the copy taken once the flight has verified.
#[cfg(feature = "rsa-certs")]
const SERVER_RSA_MODULUS_BYTES: usize = if cfg!(feature = "rsa-4096") {
    512
} else if cfg!(feature = "rsa-3072") {
    384
} else {
    256
};

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
// Carries a concrete pubkey for replay tooling.
#[allow(dead_code)]
// 4-aligned: an all-byte payload may otherwise be placed at an odd offset,
// where a merged field write becomes an unaligned store.
#[repr(align(4))]
pub enum ServerPubkeyOwned {
    Ed25519([u8; 32]),
    #[cfg(feature = "rsa-certs")]
    Rsa {
        modulus: heapless::Vec<u8, SERVER_RSA_MODULUS_BYTES>,
        exponent: u32,
    },
    #[cfg(feature = "mldsa")]
    MlDsa(heapless::Vec<u8, 2592>),
    #[cfg(feature = "ecdsa-certs")]
    EcdsaP256([u8; 65]),
    #[cfg(feature = "ecdsa-certs")]
    EcdsaP384([u8; 97]),
}

impl ServerPubkeyOwned {
    fn from_view(view: &ServerPubkey<'_>) -> Result<Self, FlightError> {
        match view {
            ServerPubkey::Ed25519(pk, _) => Ok(Self::Ed25519(*pk)),
            #[cfg(feature = "rsa-certs")]
            ServerPubkey::Rsa { modulus, exponent } => {
                let mut v = heapless::Vec::new();
                v.extend_from_slice(modulus)
                    .map_err(|_| FlightError::InternalEncoding)?;
                Ok(Self::Rsa {
                    modulus: v,
                    exponent: *exponent,
                })
            }
            #[cfg(feature = "mldsa")]
            ServerPubkey::MlDsa(pk) => {
                let mut v = heapless::Vec::new();
                v.extend_from_slice(pk)
                    .map_err(|_| FlightError::InternalEncoding)?;
                Ok(Self::MlDsa(v))
            }
            #[cfg(feature = "ecdsa-certs")]
            ServerPubkey::EcdsaP256(pk) => Ok(Self::EcdsaP256(
                (*pk)
                    .try_into()
                    .map_err(|_| FlightError::InternalEncoding)?,
            )),
            #[cfg(feature = "ecdsa-certs")]
            ServerPubkey::EcdsaP384(pk) => Ok(Self::EcdsaP384(
                (*pk)
                    .try_into()
                    .map_err(|_| FlightError::InternalEncoding)?,
            )),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum FlightStep {
    Pending,
    Ready,
}

pub struct AppData<S: CipherSuite, H: Machine> {
    // `None` once released or when a KeyUpdate could not replace them: a
    // connected state gives its keys back where it lies.
    pub(crate) c_ap_keys: Option<RecordKeys<S, H>>,
    pub(crate) s_ap_keys: Option<RecordKeys<S, H>>,
    /// Live application-traffic secrets, retained so a post-handshake
    /// `KeyUpdate` (RFC 8446 §4.6.3) can derive the next generation via
    /// `HKDF-Expand-Label(secret, "traffic upd", "", 32)`.
    pub(crate) c_ap_ts: Secret,
    pub(crate) s_ap_ts: Secret,
    pub(crate) seq_out: u64,
    pub(crate) seq_in: u64,
}

// ============================================================================
// Carrier
// ============================================================================

/// `H` is the machine the transcript hash, the key schedule and the record
/// AEAD run on. Every method that uses one takes it as `machine`, and it has to
/// be the same machine throughout: the transcript is one of its hash states.
///
/// A transition that consumes the connection releases the transcript and
/// the record keys when it fails. A connection that is abandoned, in any
/// state, is handed to `discard`: a machine may hold a key in a slot that
/// dropping the connection does not free.
pub struct TlsConnection<State, H = RustCrypto>
where
    H: Machine,
    State: Phase<H>,
{
    transcript: State::Transcript,
    state: State,
}

impl<State, H> TlsConnection<State, H>
where
    H: Machine,
    State: Phase<H>,
{
    /// Release the transcript's hash state and the record keys.
    pub fn discard(self, machine: &mut H) {
        self.transcript.release(machine);
        self.state.release_keys(machine);
    }
}

// ============================================================================
// Init -> WaitServerHello
// ============================================================================

type ClientHelloWritten<KX, H, E> =
    Result<TlsConnection<WaitServerHello<KX, H>, H>, ConnectionError<E>>;

/// Carries `written_len` rather than `&buf[..n]` so the borrow ends before the next state.
pub type WriteClientHelloToSliceWithResult<KX, H> = Result<
    (usize, TlsConnection<WaitServerHello<KX, H>, H>),
    ConnectionError<embedded_io::SliceWriteError>,
>;

impl<KX, H> TlsConnection<Init<KX, H>, H>
where
    KX: KxBackend<H>,
    H: Machine,
{
    /// On failure the shares go back to the machine.
    pub fn new(
        machine: &mut H,
        client_random: [u8; 32],
        shares: KeyShares<KX, H>,
    ) -> Result<Self, ConnectionError> {
        match TranscriptHash::new(machine) {
            Ok(transcript) => Ok(Self {
                transcript,
                state: Init {
                    client_random,
                    shares,
                },
            }),
            Err(e) => {
                shares.release(machine);
                Err(e.into())
            }
        }
    }

    pub fn write_client_hello_with<W: Write>(
        self,
        machine: &mut H,
        out: &mut W,
        primary_pub: &[u8],
        opts: &crate::ClientHelloOptions<'_>,
    ) -> ClientHelloWritten<KX, H, W::Error> {
        let Self {
            mut transcript,
            state,
        } = self;
        match write_client_hello_step(machine, &mut transcript, &state, out, primary_pub, opts) {
            Ok(()) => Ok(TlsConnection {
                transcript,
                state: WaitServerHello {
                    session_id: opts.session_id.copied(),
                    shares: state.shares,
                    advertised: opts.suites,
                },
            }),
            Err(e) => {
                transcript.discard(machine);
                state.shares.release(machine);
                Err(e)
            }
        }
    }
    // `inline(never)`: the ClientHello builder's scratch stays out of the
    // long-lived `connect` frame (peak-stack containment).
    #[inline(never)]
    pub fn write_client_hello_to_slice_with(
        self,
        machine: &mut H,
        buf: &mut [u8],
        primary_pub: &[u8],
        opts: &crate::ClientHelloOptions<'_>,
    ) -> WriteClientHelloToSliceWithResult<KX, H> {
        let total = buf.len();
        let mut cursor = &mut *buf;
        let next = self.write_client_hello_with(machine, &mut cursor, primary_pub, opts)?;
        let written = total - cursor.len();
        Ok((written, next))
    }
}

fn write_client_hello_step<KX, H, W>(
    machine: &mut H,
    transcript: &mut TranscriptHash<H>,
    state: &Init<KX, H>,
    out: &mut W,
    primary_pub: &[u8],
    opts: &crate::ClientHelloOptions<'_>,
) -> Result<(), ConnectionError<W::Error>>
where
    KX: KxBackend<H>,
    H: Machine,
    W: Write,
{
    // Scratch first so the transcript sees the exact wire bytes.
    let mut scratch = [0u8; CH_SCRATCH];
    let mut cursor: &mut [u8] = &mut scratch[..];
    let n = crate::write_client_hello_with(&mut cursor, &state.client_random, primary_pub, opts)
        .map_err(|e| match e {
            ClientHelloError::HostnameTooLong => {
                ConnectionError::ClientHello(ClientHelloError::HostnameTooLong)
            }
            ClientHelloError::MessageTooLong | ClientHelloError::Write(_) => {
                ConnectionError::ClientHello(ClientHelloError::MessageTooLong)
            }
            ClientHelloError::IntegerOverflow => {
                ConnectionError::ClientHello(ClientHelloError::IntegerOverflow)
            }
            ClientHelloError::RecordSizeLimitOutOfRange => {
                ConnectionError::ClientHello(ClientHelloError::RecordSizeLimitOutOfRange)
            }
            ClientHelloError::AlpnNameLen => {
                ConnectionError::ClientHello(ClientHelloError::AlpnNameLen)
            }
            #[cfg(feature = "mlkem")]
            ClientHelloError::MissingMlKemKeyShare => {
                ConnectionError::ClientHello(ClientHelloError::MissingMlKemKeyShare)
            }
            #[cfg(feature = "p256-group")]
            ClientHelloError::MissingP256KeyShare => {
                ConnectionError::ClientHello(ClientHelloError::MissingP256KeyShare)
            }
        })?;
    let ch_bytes = &scratch[..n];

    out.write_all(ch_bytes)
        .map_err(|e| ConnectionError::ClientHello(ClientHelloError::Write(e)))?;
    transcript
        .update_record(machine, ch_bytes)
        .map_err(ConnectionError::Transcript)
}

// ============================================================================
// WaitServerHello -> NegotiatedSuite
// ============================================================================

/// Pre-known suite? Use `assume_*` to skip the runtime match.
#[allow(clippy::large_enum_variant)]
pub enum NegotiatedSuite<H = RustCrypto>
where
    H: Machine,
{
    #[cfg(feature = "cipher-aes")]
    Aes128Gcm(TlsConnection<WaitServerFlight<Aes128GcmSha256, H>, H>),
    #[cfg(feature = "chacha20")]
    ChaCha20Poly1305(TlsConnection<WaitServerFlight<ChaCha20Poly1305Sha256, H>, H>),
}

impl<H> NegotiatedSuite<H>
where
    H: Machine,
{
    // Test-only; production matches on `NegotiatedSuite`. Sole consumer is the
    // seed-0 AES fixture replay, which is gated off when extra
    // signature_algorithms entries (`rsa`/`mldsa`) shift the ClientHello bytes.
    #[cfg(all(
        test,
        feature = "x25519-kx",
        feature = "cipher-aes",
        not(feature = "chacha20"),
        not(feature = "rsa-certs"),
        not(feature = "mldsa"),
        not(feature = "ecdsa-certs"),
        not(feature = "mlkem"),
        not(feature = "p256-group")
    ))]
    pub fn assume_aes_128_gcm(
        self,
    ) -> Result<TlsConnection<WaitServerFlight<Aes128GcmSha256, H>, H>, ConnectionError> {
        match self {
            Self::Aes128Gcm(c) => Ok(c),
            #[cfg(feature = "chacha20")]
            Self::ChaCha20Poly1305(_) => Err(ConnectionError::WrongSuite {
                expected: CIPHER_AES_128_GCM_SHA256,
                got: CIPHER_CHACHA20_POLY1305_SHA256,
            }),
        }
    }
}

impl<KX, H> TlsConnection<WaitServerHello<KX, H>, H>
where
    KX: KxBackend<H>,
    H: Machine,
{
    /// Process `ServerHello` and derive the handshake keys of the suite the
    /// server selected.
    pub fn read_server_hello(
        self,
        machine: &mut H,
        sh_record: &[u8],
    ) -> Result<NegotiatedSuite<H>, ConnectionError> {
        let Self {
            mut transcript,
            state,
        } = self;
        match server_hello_step::<KX, H>(machine, &mut transcript, state, sh_record) {
            #[cfg(feature = "cipher-aes")]
            Ok(Keyed::Aes128Gcm(state)) => Ok(NegotiatedSuite::Aes128Gcm(TlsConnection {
                transcript,
                state,
            })),
            #[cfg(feature = "chacha20")]
            Ok(Keyed::ChaCha20Poly1305(state)) => {
                Ok(NegotiatedSuite::ChaCha20Poly1305(TlsConnection {
                    transcript,
                    state,
                }))
            }
            Err(e) => {
                transcript.discard(machine);
                Err(e)
            }
        }
    }
}

/// The state after ServerHello, for the suite the server selected.
#[allow(clippy::large_enum_variant)]
enum Keyed<H: Machine> {
    #[cfg(feature = "cipher-aes")]
    Aes128Gcm(WaitServerFlight<Aes128GcmSha256, H>),
    #[cfg(feature = "chacha20")]
    ChaCha20Poly1305(WaitServerFlight<ChaCha20Poly1305Sha256, H>),
}

/// Parse ServerHello and check it answers our ClientHello.
fn accepted_server_hello<'a>(
    sh_record: &'a [u8],
    session_id: Option<&[u8; LEGACY_SESSION_ID_LEN]>,
    #[cfg_attr(not(feature = "chacha20"), allow(unused_variables))] advertised: crate::SuiteList,
) -> Result<crate::ServerHelloView<'a>, ConnectionError> {
    let sh = parse_server_hello(sh_record)?;
    // RFC 8446 §4.1.3: the server MUST echo our `legacy_session_id`
    // verbatim (the empty string when we sent none). A mismatch means the
    // ServerHello isn't a response to our ClientHello — abort rather than
    // key off a foreign transcript.
    let sent_id: &[u8] = match session_id {
        Some(id) => id,
        None => &[],
    };
    if sh.session_id_echo != sent_id {
        return Err(ConnectionError::Parse(ParseError::UnexpectedSessionIdEcho));
    }
    // Selected suite must have been in the advertised cipher_suites list.
    let advertised_ok = match sh.cipher_suite {
        #[cfg(feature = "cipher-aes")]
        CIPHER_AES_128_GCM_SHA256 => {
            #[cfg(feature = "chacha20")]
            {
                !matches!(advertised, crate::SuiteList::ChaChaOnly)
            }
            #[cfg(not(feature = "chacha20"))]
            {
                true
            }
        }
        #[cfg(feature = "chacha20")]
        CIPHER_CHACHA20_POLY1305_SHA256 => matches!(
            advertised,
            crate::SuiteList::Default | crate::SuiteList::ChaChaOnly,
        ),
        _ => false,
    };
    if !advertised_ok {
        return Err(ConnectionError::UnexpectedSuite {
            selected_id: sh.cipher_suite,
        });
    }
    Ok(sh)
}

#[inline(always)]
fn server_hello_step<KX, H>(
    machine: &mut H,
    transcript: &mut TranscriptHash<H>,
    state: WaitServerHello<KX, H>,
    sh_record: &[u8],
) -> Result<Keyed<H>, ConnectionError>
where
    KX: KxBackend<H>,
    H: Machine,
{
    {
        let WaitServerHello {
            session_id,
            shares,
            advertised,
        } = state;
        let sh = match accepted_server_hello(sh_record, session_id.as_ref(), advertised) {
            Ok(sh) => sh,
            Err(e) => {
                shares.release(machine);
                return Err(e);
            }
        };
        let ikm = shares.agree(machine, &sh)?;

        // handshake_traffic_secrets needs H(CH‖SH).
        transcript.update_record(machine, sh_record)?;
        let th_ch_sh = transcript.snapshot(machine)?;

        let hs = handshake_secret(machine, ikm.as_slice())?;
        let (c_hs_ts, s_hs_ts) = handshake_traffic_secrets(machine, &hs, &th_ch_sh)?;

        match sh.cipher_suite {
            #[cfg(feature = "cipher-aes")]
            CIPHER_AES_128_GCM_SHA256 => {
                let s_hs_keys = RecordKeys::<Aes128GcmSha256, H>::derive(machine, &s_hs_ts)?;
                Ok(Keyed::Aes128Gcm(WaitServerFlight {
                    hs,
                    c_hs_ts,
                    s_hs_ts,
                    s_hs_keys,
                    seq_in: 0,
                    _mode: PhantomData,
                }))
            }
            #[cfg(feature = "chacha20")]
            CIPHER_CHACHA20_POLY1305_SHA256 => {
                let s_hs_keys = RecordKeys::<ChaCha20Poly1305Sha256, H>::derive(machine, &s_hs_ts)?;
                Ok(Keyed::ChaCha20Poly1305(WaitServerFlight {
                    hs,
                    c_hs_ts,
                    s_hs_ts,
                    s_hs_keys,
                    seq_in: 0,
                    _mode: PhantomData,
                }))
            }
            other => Err(ConnectionError::Parse(ParseError::UnsupportedCipherSuite(
                other,
            ))),
        }
    }
}

// ============================================================================
// WaitServerFlight -> ServerFlightDone
// ============================================================================

/// `record` must be the full TLS record. On error the buffer is
/// undefined — MUST NOT inspect.
fn feed_server_record_inplace_inner<const N: usize, F>(
    record: &mut [u8],
    seq_in: &mut u64,
    reassembler: &mut ServerFlightReassembler<N>,
    decrypt: F,
) -> Result<FlightStep, ConnectionError>
where
    F: FnOnce(&mut [u8], u64) -> Result<usize, DecryptError>,
{
    if record.is_empty() {
        return Err(ConnectionError::Decrypt(DecryptError::Truncated));
    }
    match record[0] {
        CT_CHANGE_CIPHER_SPEC => Ok(if reassembler.is_complete() {
            FlightStep::Ready
        } else {
            FlightStep::Pending
        }),
        CT_APPLICATION_DATA => {
            let inner_len = decrypt(record, *seq_in)?;
            let inner = &record[5..5 + inner_len];
            let (content, inner_ct) = split_inner_plaintext(inner)?;
            if inner_ct != CT_HANDSHAKE {
                return Err(ConnectionError::Decrypt(
                    DecryptError::UnexpectedContentType(inner_ct),
                ));
            }
            reassembler.push_content(content)?;
            *seq_in += 1;
            Ok(if reassembler.is_complete() {
                FlightStep::Ready
            } else {
                FlightStep::Pending
            })
        }
        other => Err(ConnectionError::Decrypt(
            DecryptError::UnexpectedContentType(other),
        )),
    }
}

impl<S, H, M> TlsConnection<WaitServerFlight<S, H, M>, H>
where
    S: CipherSuite,
    H: Machine,
    M: HandshakeMode,
{
    pub fn feed_server_record_inplace<const N: usize>(
        &mut self,
        machine: &mut H,
        record: &mut [u8],
        reassembler: &mut ServerFlightReassembler<N>,
    ) -> Result<FlightStep, ConnectionError> {
        feed_server_record_inplace_inner(record, &mut self.state.seq_in, reassembler, |r, s| {
            self.state.s_hs_keys.decrypt_record_inplace(machine, r, s)
        })
    }

    /// Verify CV + Finished against the caller-supplied prepared verifier
    /// and advance to [`ServerFlightDone`]. The typestate boundary
    /// defensively re-checks `prepared.matches_cert(leaf_view)` so a
    /// non-engine caller can't sneak in a verifier built from one cert
    /// while the stored `server_pubkey` comes from another.
    pub fn finalize_server_flight<const N: usize, P: VerifiesOn<H>>(
        self,
        machine: &mut H,
        reassembler: &ServerFlightReassembler<N>,
        prepared: &PreparedVerifier<P>,
        leaf_view: &CertView<'_>,
    ) -> Result<TlsConnection<ServerFlightDone<S, M>, H>, ConnectionError> {
        let Self {
            mut transcript,
            state,
        } = self;
        // The server's flight is read; its key has no further use.
        state.s_hs_keys.destroy(machine);
        let verified = (|| {
            if !bool::from(prepared.matches_cert(leaf_view)) {
                return Err(ConnectionError::Flight(FlightError::CertVerifyInvalid));
            }
            let plaintext = reassembler
                .flight_bytes()
                .ok_or(ConnectionError::IncompleteFlight)?;
            let verified = verify_server_flight::<_, P>(
                machine,
                &mut transcript,
                plaintext,
                &state.s_hs_ts,
                prepared,
                leaf_view,
            )?;
            Ok(ServerPubkeyOwned::from_view(&verified.server_pubkey)?)
        })();
        match verified {
            Ok(server_pubkey) => Ok(TlsConnection {
                transcript,
                state: ServerFlightDone {
                    hs: state.hs,
                    c_hs_ts: state.c_hs_ts,
                    server_pubkey,
                    _suite: PhantomData,
                    _mode: PhantomData,
                },
            }),
            Err(e) => {
                transcript.discard(machine);
                Err(e)
            }
        }
    }
}

// ============================================================================
// ServerFlightDone -> AppData
// ============================================================================

type FinishHandshakeOut<'a, S, H> = (&'a [u8], RecordKeys<S, H>, RecordKeys<S, H>, Secret, Secret);

type FinishHandshakeOk<'a, S, H> = (&'a [u8], TlsConnection<AppData<S, H>, H>);

// `inline(never)`: isolates the client-finished / app-key-derivation working
// set from the handshake driver frame (peak-stack containment).
#[inline(never)]
fn finish_handshake_inner<'a, S, H, BuildFn, DeriveFn>(
    machine: &mut H,
    hs: &Secret,
    c_hs_ts: &Secret,
    th_through_sfin: &crate::newtype::TranscriptDigest,
    out_buf: &'a mut [u8],
    build_client_finished: BuildFn,
    derive_record_keys: DeriveFn,
) -> Result<FinishHandshakeOut<'a, S, H>, ConnectionError>
where
    S: CipherSuite,
    H: Machine,
    BuildFn: FnOnce(
        &mut H,
        &Secret,
        &crate::newtype::TranscriptDigest,
        u64,
        &'a mut [u8],
    ) -> Result<&'a [u8], ClientFinishedError>,
    DeriveFn: Fn(&mut H, &Secret) -> Result<RecordKeys<S, H>, HkdfLabelError>,
{
    let record = build_client_finished(machine, c_hs_ts, th_through_sfin, 0, out_buf)?;

    let ms = master_secret(machine, hs)?;
    let (c_ap_ts, s_ap_ts) = application_traffic_secrets(machine, &ms, th_through_sfin)?;
    let c_ap_keys = derive_record_keys(machine, &c_ap_ts)?;
    let s_ap_keys = match derive_record_keys(machine, &s_ap_ts) {
        Ok(keys) => keys,
        Err(e) => {
            c_ap_keys.destroy(machine);
            return Err(e.into());
        }
    };
    Ok((record, c_ap_keys, s_ap_keys, c_ap_ts, s_ap_ts))
}

/// Encrypt `plaintext` as one or more `CT_HANDSHAKE` records into `out`, each
/// record's inner plaintext (data + content-type byte) capped at `peer_rsl` so
/// the peer won't `record_overflow` (RFC 8449). Handshake messages may span
/// records (RFC 8446 §5.1), so the split is on raw byte boundaries. The caller
/// sizes `out` for the worst-case fragmentation. Returns the concatenated
/// records.
pub(crate) fn encrypt_handshake_flight<'a, S: CipherSuite, H: Machine>(
    machine: &mut H,
    keys: &RecordKeys<S, H>,
    plaintext: &[u8],
    peer_rsl: u16,
    out: &'a mut [u8],
) -> Result<&'a [u8], ConnectionError> {
    let max_chunk = (peer_rsl as usize).saturating_sub(CONTENT_TYPE_LEN).max(1);
    let mut written = 0usize;
    for (i, chunk) in plaintext.chunks(max_chunk).enumerate() {
        written += keys
            .encrypt_record(machine, chunk, CT_HANDSHAKE, i as u64, &mut out[written..])?
            .len();
    }
    Ok(&out[..written])
}

impl<S, H> TlsConnection<ServerFlightDone<S, Live>, H>
where
    S: CipherSuite,
    H: Machine,
{
    /// `out_buf` ≥ 58 B. `Live`-only.
    pub fn finish_handshake<'a>(
        self,
        machine: &mut H,
        out_buf: &'a mut [u8],
    ) -> Result<FinishHandshakeOk<'a, S, H>, ConnectionError> {
        // `finish` would save a machine one call, and costs a software build
        // about 90 B of flash on a Cortex-M3.
        let th = self.transcript.snapshot(machine);
        self.transcript.discard(machine);
        let (record, c_ap_keys, s_ap_keys, c_ap_ts, s_ap_ts) = finish_handshake_inner::<S, H, _, _>(
            machine,
            &self.state.hs,
            &self.state.c_hs_ts,
            &th?,
            out_buf,
            RecordKeys::<S, H>::build_client_finished,
            RecordKeys::<S, H>::derive,
        )?;
        Ok((
            record,
            TlsConnection {
                transcript: (),
                state: AppData {
                    c_ap_keys: Some(c_ap_keys),
                    s_ap_keys: Some(s_ap_keys),
                    c_ap_ts,
                    s_ap_ts,
                    seq_out: 0,
                    seq_in: 0,
                },
            },
        ))
    }

    /// Respond to a server `CertificateRequest` (RFC 8446 §4.4.2) under the
    /// caller's compile-time [`ClientAuthPolicy`](crate::client_flight::ClientAuthPolicy): emit the client second
    /// flight the policy builds (real `Certificate` + `CertificateVerify`,
    /// an empty certificate, or an abort) coalesced into one handshake
    /// record. `cert_request_context` echoes the context from the server's
    /// request. `rng` is the live connection RNG for randomized / blinded
    /// `CertificateVerify` schemes (see [`ClientAuth::sign`]).
    ///
    /// Generic over `A`, so a binary that only ever instantiates
    /// [`NoClientAuth`](crate::client_flight::NoClientAuth) never codegens the
    /// certificate/signing builders. `out_buf` must hold the full second
    /// flight (the public-profile
    /// [`DefaultScratch`](crate::client::DefaultScratch) is sized for it).
    /// `Live`-only.
    // Typestate primitive: callers are the engine + tests, and each argument
    // is a distinct borrowed resource — a params struct would only rename the
    // eight-ness.
    #[allow(clippy::too_many_arguments)]
    // Keep the client-auth build+sign working set in its own frame rather than
    // the finish path's (peak-stack containment).
    #[inline(never)]
    pub fn finish_handshake_with_policy<'a, R: TryCryptoRng + ?Sized, A: ClientAuthSign<R, H>>(
        self,
        machine: &mut H,
        policy: &A,
        cert_request_context: &[u8],
        cert_request_sig_algs: &[u8],
        rng: &mut R,
        peer_record_size_limit: u16,
        flight_scratch: &mut [u8],
        out_buf: &'a mut [u8],
    ) -> Result<FinishHandshakeOk<'a, S, H>, ConnectionError> {
        let Self {
            mut transcript,
            state,
        } = self;
        // Application keys bind to the transcript through the *server*
        // Finished — snapshot before the client flight advances it.
        //
        // `flight_scratch` is a caller-owned plaintext buffer (the engine
        // passes the idle recv buffer) — avoids a ~1.6 KB stack frame on
        // constrained targets. `validate_construction` guarantees it holds
        // `A::MAX_FLIGHT_LEN`.
        let built = match transcript.snapshot(machine) {
            Ok(th) => policy
                .build_flight(
                    machine,
                    cert_request_context,
                    cert_request_sig_algs,
                    rng,
                    &state.c_hs_ts,
                    &mut transcript,
                    flight_scratch,
                )
                .map(|plaintext| (th, plaintext))
                .map_err(ConnectionError::from),
            Err(e) => Err(e.into()),
        };
        // Nothing below hashes into the transcript.
        transcript.discard(machine);
        let (th_through_sfin, plaintext) = built?;
        // Enforce the policy's own `MAX_FLIGHT_LEN` contract (what
        // `validate_construction` sized `SEND` against) — catches a custom
        // policy that understates its flight size.
        debug_assert!(
            plaintext.len() <= A::MAX_FLIGHT_LEN,
            "ClientAuthPolicy::build_flight produced {} bytes, exceeding MAX_FLIGHT_LEN {}",
            plaintext.len(),
            A::MAX_FLIGHT_LEN
        );
        let keys = RecordKeys::<S, H>::derive(machine, &state.c_hs_ts)?;
        // RFC 8449 + RFC 8446 §5.1: fragment the coalesced flight so each
        // record's inner plaintext (data + content-type byte) fits the peer's
        // record_size_limit; handshake messages may span records.
        // `validate_construction` sizes `SEND`/`out_buf` for the worst-case
        // fragmentation at the minimum legal record_size_limit.
        let record =
            encrypt_handshake_flight(machine, &keys, plaintext, peer_record_size_limit, out_buf);
        keys.destroy(machine);
        let record = record?;

        let ms = master_secret(machine, &state.hs)?;
        let (c_ap_ts, s_ap_ts) = application_traffic_secrets(machine, &ms, &th_through_sfin)?;
        let c_ap_keys = RecordKeys::<S, H>::derive(machine, &c_ap_ts)?;
        let s_ap_keys = match RecordKeys::<S, H>::derive(machine, &s_ap_ts) {
            Ok(keys) => keys,
            Err(e) => {
                c_ap_keys.destroy(machine);
                return Err(e.into());
            }
        };
        Ok((
            record,
            TlsConnection {
                transcript: (),
                state: AppData {
                    c_ap_keys: Some(c_ap_keys),
                    s_ap_keys: Some(s_ap_keys),
                    c_ap_ts,
                    s_ap_ts,
                    seq_out: 0,
                    seq_in: 0,
                },
            },
        ))
    }
}

// ============================================================================
// AppData: encrypt_record / decrypt_record / close_notify
// ============================================================================

impl<S, H> TlsConnection<AppData<S, H>, H>
where
    S: CipherSuite,
    H: Machine,
{
    /// Release the record keys and leave the connection where it is, with
    /// nothing it can seal or open.
    pub fn release_keys(&mut self, machine: &mut H) {
        self.state.release(machine);
    }

    /// `content_type` is the inner TLS 1.3 type (`CT_APPLICATION_DATA` / `CT_ALERT`).
    pub fn encrypt_record<'a>(
        &mut self,
        machine: &mut H,
        content: &[u8],
        content_type: u8,
        out_buf: &'a mut [u8],
    ) -> Result<&'a [u8], ConnectionError> {
        let keys = self
            .state
            .c_ap_keys
            .as_ref()
            .ok_or(crate::aead::EncryptError::AeadFailed)?;
        let record =
            keys.encrypt_record(machine, content, content_type, self.state.seq_out, out_buf)?;
        self.state.seq_out += 1;
        Ok(record)
    }

    /// Plaintext lands at `record[5..5 + content_len]`; `record` must
    /// be the full record (5-byte header used as AAD). On error
    /// `record` is undefined — MUST NOT inspect.
    pub fn decrypt_record_inplace(
        &mut self,
        machine: &mut H,
        record: &mut [u8],
    ) -> Result<(usize, u8), ConnectionError> {
        let keys = self
            .state
            .s_ap_keys
            .as_ref()
            .ok_or(crate::aead::DecryptError::AeadFailed)?;
        let inner_len = keys.decrypt_record_inplace(machine, record, self.state.seq_in)?;
        let (content_len, ct) = {
            let inner = &record[5..5 + inner_len];
            let (content, ct) = split_inner_plaintext(inner)?;
            (content.len(), ct)
        };
        self.state.seq_in += 1;
        Ok((content_len, ct))
    }

    /// Encrypt a `KeyUpdate` handshake record (RFC 8446 §4.6.3) under the
    /// current send keys; `request_update` sets the `update_requested` flag.
    /// Does NOT rotate the send keys — call [`Self::apply_send_key_update`]
    /// once the record is handed to the transport.
    pub fn encrypt_key_update<'a>(
        &mut self,
        machine: &mut H,
        request_update: bool,
        out_buf: &'a mut [u8],
    ) -> Result<&'a [u8], ConnectionError> {
        let msg = [HS_KEY_UPDATE, 0x00, 0x00, 0x01, request_update as u8];
        self.encrypt_record(machine, &msg, CT_HANDSHAKE, out_buf)
    }

    /// Rotate the *receive* secret/keys to the next generation after a peer
    /// `KeyUpdate` (RFC 8446 §4.6.3) and reset the receive sequence number.
    /// The peer's next record uses these keys.
    ///
    /// The old key is destroyed before the new one is imported. An error
    /// can leave the connection with no receive key; it is fatal either
    /// way, since the peer has already moved on.
    pub fn apply_recv_key_update(&mut self, machine: &mut H) -> Result<(), ConnectionError> {
        let next = next_application_traffic_secret(machine, &self.state.s_ap_ts)?;
        AppData::rekey(
            machine,
            &mut self.state.s_ap_keys,
            &next,
            crate::aead::DecryptError::AeadFailed.into(),
        )?;
        self.state.s_ap_ts = next;
        self.state.seq_in = 0;
        Ok(())
    }

    /// Rotate the *send* secret/keys to the next generation after we emit a
    /// `KeyUpdate` (RFC 8446 §4.6.3) and reset the send sequence number. Call
    /// only after the `KeyUpdate` record — encrypted under the current keys —
    /// has been produced.
    ///
    /// The old key is destroyed before the new one is imported. An error
    /// can leave the connection with no send key; it is fatal either way,
    /// since the old key must not seal another record.
    pub fn apply_send_key_update(&mut self, machine: &mut H) -> Result<(), ConnectionError> {
        let next = next_application_traffic_secret(machine, &self.state.c_ap_ts)?;
        AppData::rekey(
            machine,
            &mut self.state.c_ap_keys,
            &next,
            crate::aead::EncryptError::AeadFailed.into(),
        )?;
        self.state.c_ap_ts = next;
        self.state.seq_out = 0;
        Ok(())
    }
}

// ============================================================================
// Tests
// ============================================================================

// Replay helpers shared by the engine/stream test modules. Kept here (not in the
// `tests` fixtures module) so they stay available under `p256-group`, where the
// fixtures are gated off.
#[cfg(all(test, not(feature = "chacha20"), not(feature = "rsa-certs")))]
impl<S> TlsConnection<AppData<S, RustCrypto>, RustCrypto>
where
    S: crate::aead::CipherSuite,
{
    pub(crate) fn decrypt_record<'a>(
        &mut self,
        record: &[u8],
        scratch: &'a mut [u8],
    ) -> Result<(&'a [u8], u8), ConnectionError> {
        let inner = self
            .state
            .s_ap_keys
            .as_ref()
            .ok_or(crate::aead::DecryptError::AeadFailed)?
            .decrypt_record(record, self.state.seq_in, scratch)?;
        let (content_len, ct) = {
            let (content, ct) = crate::aead::split_inner_plaintext(inner)?;
            (content.len(), ct)
        };
        self.state.seq_in += 1;
        Ok((&scratch[..content_len], ct))
    }

    #[cfg(all(
        feature = "x25519-kx",
        not(feature = "mldsa"),
        not(feature = "ecdsa-certs"),
        not(feature = "mlkem"),
        not(feature = "p256-group")
    ))]
    pub(crate) fn close_notify<'a>(
        mut self,
        machine: &mut RustCrypto,
        out_buf: &'a mut [u8],
    ) -> Result<&'a [u8], ConnectionError> {
        self.encrypt_record(
            machine,
            &crate::consts::CLOSE_NOTIFY_ALERT,
            crate::consts::CT_ALERT,
            out_buf,
        )
    }
}

#[cfg(all(test, feature = "cipher-aes"))]
impl<S, H> TlsConnection<AppData<S, H>, H>
where
    S: crate::aead::CipherSuite,
    H: crate::traits::Machine,
{
    pub(crate) fn from_app_secrets(
        machine: &mut H,
        c_ap_ts: crate::newtype::Secret,
        s_ap_ts: crate::newtype::Secret,
        seq_out: u64,
        seq_in: u64,
    ) -> Result<Self, ConnectionError> {
        let c_ap_keys = crate::aead::RecordKeys::<S, H>::derive(machine, &c_ap_ts)?;
        let s_ap_keys = crate::aead::RecordKeys::<S, H>::derive(machine, &s_ap_ts)?;
        Ok(Self {
            transcript: (),
            state: AppData {
                c_ap_keys: Some(c_ap_keys),
                s_ap_keys: Some(s_ap_keys),
                c_ap_ts,
                s_ap_ts,
                seq_out,
                seq_in,
            },
        })
    }
}

// Byte-golden ClientHello + canned-handshake replays keyed to the default
// (single primary group) key_share layout. `p256-group` adds a second key_share
// entry, shifting the ClientHello bytes and every transcript derived from them,
// so the fixtures don't apply — gated off there, same as the ML-KEM path. The
// P-256 key exchange is covered by the `ecdhe` round-trip test and live interop.
#[cfg(all(test, not(feature = "p256-group")))]
// These are all X25519-primary ClientHello byte-golden writer tests; they don't
// apply to a P-256-primary build.
#[cfg(feature = "x25519-kx")]
mod tests;
