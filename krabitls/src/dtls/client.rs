//! DTLS 1.3 client handshake driver over a [`DatagramTransport`].
//!
//! This lifts the record/handshake framing, the `"dtls13"` key schedule, and the
//! epoch progression into a reusable driver: [`DtlsClient::connect`] runs
//! CH1 → HelloRetryRequest → CH2 → ServerHello, decrypts and reassembles the
//! epoch-2 server flight, sends the client Finished, and derives the epoch-3
//! application keys, then [`DtlsClient::send`] / [`DtlsClient::recv`] carry
//! application data.
//!
//! Server-certificate verification reuses the TLS path behind a caller
//! [`VerifyStrategy`]: the same chain trust decision, leaf pubkey cross-check,
//! hostname match, and CertificateVerify signature check. The server Finished MAC
//! is the one piece that cannot be reused — the TLS `verify_server_flight` bundles
//! a `"tls13 "`-prefixed Finished — so DTLS sequences the transcript here and
//! verifies the Finished with the `"dtls13"` schedule.
//!
//! Reliability (RFC 9147 §5.8, §7): each ClientHello flight is buffered and
//! retransmitted on a receive timeout, up to [`MAX_FLIGHT_ATTEMPTS`] sends, so an
//! early lost datagram no longer aborts the handshake; a timeout while awaiting
//! the encrypted epoch-2 flight likewise retransmits CH2 to prompt the server to
//! resend it; after the client Finished an ACK of the server flight is sent so
//! the peer stops retransmitting; and a lost Finished is recovered — a
//! retransmitted epoch-2 server flight (detected by the record's epoch bits, no
//! decrypt) triggers a resend of the buffered Finished.

use crate::consts::{CT_ACK, CT_APPLICATION_DATA, CT_HANDSHAKE, HS_FINISHED};
use crate::dtls::ack::{MAX_ACK_BODY_LEN, MAX_ACK_RECORDS, write_ack_bitmap};
use crate::dtls::framing::{HS_HEADER_LEN, HandshakeHeader, PlaintextRecord};
use crate::dtls::handshake::{
    CLIENT_HELLO_MSG_TYPE, ServerHelloKind, SigOffer, parse_ee_record_size_limit,
    parse_server_hello, write_client_hello,
};
use crate::dtls::keys::{HandshakeKeys, derive_handshake_keys};
use crate::dtls::reassembly::Reassembler;
use crate::dtls::record::{DtlsRecordError, DtlsSuite, EpochKeys, SealHeader, SeqNumLen, TAG_LEN};
use crate::dtls::replay::ReplayWindow;
use crate::dtls::transport::DatagramTransport;
use crate::hkdf::{
    TranscriptError, TranscriptHash, dtls_application_traffic_secrets, dtls_finished_mac,
    dtls_master_secret,
};
use crate::identity::verify_hostname;
use crate::server_flight::{
    FlightError, extract_chain, parse_server_flight, verify_certificate_verify_with_prepared,
};
use crate::traits::verify_provider::VerifiesOn;
use crate::traits::verify_strategy::{CertChainView, PreparedVerifier, VerifyStrategy};
use crate::traits::{CertParser, KxError, KxGroup, Machine};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The two DTLS 1.3 epochs this driver produces after the handshake plus the
/// per-epoch send/receive counters. Epoch 2 (handshake) keys are destroyed
/// during [`DtlsClient::connect`]; the epoch-3 application keys live on until
/// [`discard`](Self::discard) gives them back to the machine.
pub(crate) struct DtlsClient<S: DtlsSuite, H: Machine> {
    client_app: EpochKeys<S, H>,
    server_app: EpochKeys<S, H>,
    send_seq: u64,
    /// Monotonic hint for reconstructing the next inbound record's full sequence
    /// number from its truncated on-wire form; the replay window is the actual
    /// duplicate/too-old gate.
    recv_hint: u64,
    /// Anti-replay window over the epoch-3 record sequence space (RFC 9147 §4.5.1).
    server_replay: ReplayWindow,
    /// The sealed client Finished record, retained so it can be resent if the
    /// server retransmits its (epoch-2) flight — the sign that the Finished was
    /// lost (RFC 9147 §5.8).
    fin_flight: [u8; 128],
    fin_flight_len: usize,
    /// Remaining Finished resends. The epoch-2 retransmit trigger is an
    /// unauthenticated cleartext-header test, so it is budget-capped; it also
    /// drops to zero once any authenticated epoch-3 record confirms the server
    /// completed the handshake (so an injected epoch-2 header can't spin `recv`).
    fin_resends_left: u8,
    /// Negotiated RFC 9146 connection ids. `recv_cid_len` is the length of our
    /// own CID that inbound records carry (0 = not negotiated); `send_cid` /
    /// `send_cid_len` is the peer's CID we stamp on records we send.
    recv_cid_len: usize,
    send_cid: [u8; MAX_CID_LEN],
    send_cid_len: usize,
    /// Records coalesced after a delivered application_data record in one
    /// datagram, held (as a suffix from offset 0) so the next `recv` drains them
    /// before reading a new datagram — a peer may pack several records per UDP
    /// datagram (RFC 9147 §4.3). `recv_stash_len` == 0 means empty.
    recv_stash: [u8; MAX_DATAGRAM],
    recv_stash_len: usize,
    /// The peer's advertised `record_size_limit` (RFC 8449), if it sent one:
    /// the largest TLSInnerPlaintext we may send. `None` = no limit to enforce.
    peer_record_limit: Option<u16>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DtlsClientError<E> {
    /// The transport surfaced an error.
    Transport(E),
    /// No reply arrived after exhausting a flight's retransmissions (a
    /// ClientHello flight or the encrypted epoch-2 flight it drives).
    Timeout,
    /// A received datagram was not a well-formed DTLS record for this phase.
    Protocol,
    /// The server sent a HelloRetryRequest without a cookie, or a ServerHello
    /// missing its key share, or otherwise deviated from the expected flight.
    Handshake,
    /// Key derivation failed: an all-zero DH share, an HKDF error, or a
    /// machine that did not take a record key.
    KeySchedule,
    /// The caller-supplied RNG failed while generating the ephemeral key share.
    Rng,
    /// A working buffer (ClientHello, record, or the flight-reassembly buffer)
    /// was too small.
    BufferTooSmall,
    /// The verify strategy rejected the server certificate chain.
    StrategyRejected,
    /// The strategy's prepared verifier did not match the leaf certificate.
    PubkeyMismatch,
    /// The leaf certificate did not match the requested hostname.
    HostnameMismatch,
    /// CertificateVerify signature or the server Finished MAC failed.
    CertVerify,
    /// The application payload exceeds the peer's advertised record_size_limit
    /// (RFC 8449) — sending it would violate the negotiated limit.
    RecordSizeLimit,
    /// The machine could not seal a record, or failed while verifying
    /// CertificateVerify.
    Machine,
}

impl<E> DtlsClientError<E> {
    /// A record that could not be sealed: the machine's failure, or `other`
    /// for a record the caller framed wrongly.
    fn from_seal(e: DtlsRecordError, other: Self) -> Self {
        match e {
            DtlsRecordError::Machine => Self::Machine,
            _ => other,
        }
    }
}

impl<E> From<TranscriptError> for DtlsClientError<E> {
    fn from(_: TranscriptError) -> Self {
        Self::KeySchedule
    }
}

/// Total sends of a handshake flight before giving up (RFC 9147 §5.8): the
/// initial transmission plus retransmissions on receive timeout.
const MAX_FLIGHT_ATTEMPTS: u8 = 5;

/// Largest connection id, in either direction (RFC 9146 permits up to 255; real
/// CIDs are a handful of bytes, so this cap keeps the client's state small and
/// bounds the inbound record header for the advertised record size limit).
pub(crate) const MAX_CID_LEN: usize = 20;

/// Receive buffer for one inbound UDP datagram. This bounds the whole datagram,
/// not a single record: a peer may coalesce several records into one datagram
/// (RFC 9147 §4.3), and a datagram exceeding this is truncated by the socket
/// read. The advertised record_size_limit (RFC 8449) is a per-record bound
/// derived from this so any one conforming record fits; it does not constrain
/// the datagram total, which stays PMTU-bounded in practice.
pub(crate) const MAX_DATAGRAM: usize = 2048;

/// Worst-case bytes [`EpochKeys::seal`] adds around an ACK body: the unified
/// header (1 flags byte, a full-length connection id, a 2-byte sequence number,
/// the 2-byte length) plus the inner content-type byte and the AEAD tag.
const MAX_ACK_SEAL_OVERHEAD: usize = 1 + MAX_CID_LEN + 2 + 2 + 1 + TAG_LEN;

/// Distinct handshake messages the server flight reassembler tracks at once
/// (EncryptedExtensions, optional CertificateRequest, Certificate,
/// CertificateVerify, Finished — plus slack).
const MAX_FLIGHT_MSGS: usize = 8;

/// Disjoint received fragment ranges tracked per message before they merge.
const MAX_MSG_FRAGS: usize = 16;

/// Upper bound on datagrams accepted while reassembling one server flight. A
/// legitimate flight is a few dozen even at a tiny MTU with retransmits; the cap
/// stops a peer that streams endless partial/duplicate fragments (which never
/// complete the flight and keep resetting the receive timeout) from spinning the
/// client forever.
const MAX_FLIGHT_DATAGRAMS: usize = 256;

/// The synthetic `message_hash` handshake header prefixed to `Hash(ClientHello1)`
/// when a HelloRetryRequest intervenes (RFC 8446 §4.4.1): message type 254, u24
/// length 32 (the SHA-256 digest size).
const HRR_MESSAGE_HASH_HEADER: [u8; 4] = [0xFE, 0x00, 0x00, 0x20];

impl<S: DtlsSuite, H: Machine> DtlsClient<S, H> {
    /// Drive a full DTLS 1.3 handshake against the connected peer and return a
    /// client ready to carry application data. `strategy` decides trust in the
    /// server chain; `hostname`, when `Some`, is matched against the leaf SAN
    /// (`None` skips the check — sound only when the strategy pins the key, since
    /// then the pin is the identity binding). `flight_buf` receives the
    /// reassembled epoch-2 server flight (`msg_type ‖ u24 len ‖ body` messages)
    /// and `reasm_buf` is scratch for the fragment bodies before reassembly; both
    /// must be large enough for the whole flight (a few KiB for a typical
    /// certificate chain).
    ///
    /// The transcript hash, the key schedule and the records of the
    /// handshake run on `machine`, one hash state at a time. A connected
    /// client holds the two application keys until
    /// [`discard`](Self::discard); a failed connect holds nothing.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn connect<T, V, B, Rng, P, X, const MAX_CHAIN: usize>(
        transport: &mut T,
        machine: &mut H,
        strategy: &V,
        hostname: Option<&str>,
        client_cid: Option<&[u8]>,
        rng: &mut Rng,
        client_random: &[u8; 32],
        flight_buf: &mut [u8],
        reasm_buf: &mut [u8],
    ) -> Result<Self, DtlsClientError<T::Error>>
    where
        T: DatagramTransport,
        V: VerifyStrategy<B>,
        B: VerifiesOn<H>,
        Rng: rand_core::TryCryptoRng + ?Sized,
        P: CertParser,
        X: KxGroup<H>,
    {
        let mut transcript = None;
        let mut kx_secret = None;
        let mut handshake_keys = None;
        let connected = Self::handshake::<T, V, B, Rng, P, X, MAX_CHAIN>(
            transport,
            machine,
            &mut transcript,
            &mut kx_secret,
            &mut handshake_keys,
            strategy,
            hostname,
            client_cid,
            rng,
            client_random,
            flight_buf,
            reasm_buf,
        );
        if let Some(transcript) = transcript {
            transcript.discard(machine);
        }
        if let Some(secret) = kx_secret {
            X::discard(machine, secret);
        }
        if let Some(keys) = handshake_keys {
            keys.destroy(machine);
        }
        connected
    }

    #[allow(clippy::too_many_arguments)]
    fn handshake<T, V, B, Rng, P, X, const MAX_CHAIN: usize>(
        transport: &mut T,
        machine: &mut H,
        // Filled once the first ClientHello is answered; the caller releases it.
        open: &mut Option<TranscriptHash<H>>,
        // Filled at the first ClientHello and emptied when the ServerHello is
        // agreed; the caller discards what is left in it.
        kx_secret: &mut Option<X::Secret>,
        // Filled once the ServerHello is read; the caller destroys what is
        // left in it.
        handshake_keys: &mut Option<HandshakeKeys<S, H>>,
        strategy: &V,
        hostname: Option<&str>,
        client_cid: Option<&[u8]>,
        rng: &mut Rng,
        client_random: &[u8; 32],
        flight_buf: &mut [u8],
        reasm_buf: &mut [u8],
    ) -> Result<Self, DtlsClientError<T::Error>>
    where
        T: DatagramTransport,
        V: VerifyStrategy<B>,
        B: VerifiesOn<H>,
        Rng: rand_core::TryCryptoRng + ?Sized,
        P: CertParser,
        X: KxGroup<H>,
    {
        // Ephemeral X25519 via the config's pluggable KX backend (`C::Kx::X25519`),
        // the same seam TLS uses — so a hardware accelerator handles the private
        // scalar here too. `kx_secret` holds it until the server share arrives.
        // DTLS 1.3 is X25519-only, so the 32-byte conversions below are infallible;
        // the error arms guard against a mis-wired non-X25519 group.
        let (secret, client_share) = X::generate(machine, rng).map_err(|e| match e {
            KxError::Machine => DtlsClientError::Machine,
            KxError::Rng | KxError::BadShare => DtlsClientError::Rng,
        })?;
        *kx_secret = Some(secret);
        let pub_key: [u8; 32] = client_share
            .as_slice()
            .try_into()
            .map_err(|_| DtlsClientError::Rng)?;

        // A single reused receive buffer + a reused flight buffer carry both
        // ClientHello exchanges; each flight is retransmitted on timeout. The
        // transcript is folded in as messages arrive, so no borrowed datagram has
        // to outlive the reused receive buffer.
        let mut rbuf = [0u8; 2048];
        let mut ch_dgram = [0u8; HS_HEADER_LEN + 512 + 16];

        // --- CH1 -> HelloRetryRequest or a cookie-less ServerHello ---
        let mut ch1 = [0u8; 512];
        let ch1_len = write_client_hello(
            client_random,
            &pub_key,
            S::CIPHER_SUITE_ID,
            None,
            None,
            client_cid,
            SigOffer::of::<B>(),
            &mut ch1,
        )
        .map_err(|_| DtlsClientError::BufferTooSmall)?;
        let ch1_rec = build_client_hello_record(&ch1[..ch1_len], 0, 0, &mut ch_dgram)?;
        let ch1_rec_len = ch1_rec.len();
        let first_len =
            send_flight_await_reply(transport, ch1_rec, &mut rbuf, MAX_FLIGHT_ATTEMPTS)?;

        // A server enforcing return-routability answers CH1 with a
        // HelloRetryRequest bearing a cookie (CH1 → HRR → CH2 → ServerHello); one
        // that does not replies with the ServerHello straight away (CH1 →
        // ServerHello). The paths differ only in the transcript: the HRR path
        // substitutes CH1 with `message_hash(H(CH1))` (RFC 8446 §4.4.1) and folds
        // the HRR then CH2, while the direct path folds CH1 verbatim. Both leave
        // the ServerHello in `rbuf[..sh_len]` for the common block below.
        // The message_seq the client's Finished carries: it continues the
        // ClientHello numbering, so 2 after an HRR (CH1=0, CH2=1) but 1 on the
        // direct path (CH1=0, no CH2). DTLS has no client-auth messages here.
        let (transcript, sh_len, retransmit_len, client_fin_msg_seq) = {
            let (first_body, _, _) = parse_hello_body::<T::Error>(&rbuf[..first_len])?;
            match parse_server_hello(first_body).map_err(|_| DtlsClientError::Handshake)? {
                ServerHelloKind::Retry {
                    selected_suite,
                    cookie,
                } => {
                    // RFC 8446 §4.1.4: reject an HRR naming a suite we did not
                    // offer; the later ServerHello suite check then enforces
                    // HRR↔ServerHello consistency (both must equal our suite).
                    if selected_suite != S::CIPHER_SUITE_ID {
                        return Err(DtlsClientError::Handshake);
                    }
                    // Copy the cookie out before CH2 reuses `rbuf`.
                    let mut cb = [0u8; 256];
                    let n = cookie.len();
                    cb.get_mut(..n)
                        .ok_or(DtlsClientError::BufferTooSmall)?
                        .copy_from_slice(cookie);

                    // HRR message-hash substitution: message_hash(H(CH1)) ‖ HRR.
                    let ch1_hash = {
                        let mut t = TranscriptHash::new(machine)?;
                        let fed = t
                            .update(
                                machine,
                                &transcript_msg_header(CLIENT_HELLO_MSG_TYPE, ch1_len),
                            )
                            .and_then(|()| t.update(machine, &ch1[..ch1_len]));
                        match fed {
                            Ok(()) => t.finish(machine)?,
                            Err(e) => {
                                t.discard(machine);
                                return Err(e.into());
                            }
                        }
                    };
                    // Opened only now: a machine may hold one hash at a time.
                    let transcript = open.insert(TranscriptHash::new(machine)?);
                    transcript.update(machine, &HRR_MESSAGE_HASH_HEADER)?;
                    transcript.update(machine, ch1_hash.as_bytes())?;
                    transcript.update(machine, &transcript_msg_header(2, first_body.len()))?;
                    transcript.update(machine, first_body)?;

                    // --- CH2 (echo cookie) -> ServerHello ---
                    let mut ch2 = [0u8; 512];
                    let ch2_len = write_client_hello(
                        client_random,
                        &pub_key,
                        S::CIPHER_SUITE_ID,
                        None,
                        Some(&cb[..n]),
                        client_cid,
                        SigOffer::of::<B>(),
                        &mut ch2,
                    )
                    .map_err(|_| DtlsClientError::BufferTooSmall)?;
                    let ch2_rec = build_client_hello_record(&ch2[..ch2_len], 1, 1, &mut ch_dgram)?;
                    let ch2_rec_len = ch2_rec.len();
                    let sh_len = send_flight_await_reply(
                        transport,
                        ch2_rec,
                        &mut rbuf,
                        MAX_FLIGHT_ATTEMPTS,
                    )?;
                    transcript.update(
                        machine,
                        &transcript_msg_header(CLIENT_HELLO_MSG_TYPE, ch2_len),
                    )?;
                    transcript.update(machine, &ch2[..ch2_len])?;
                    (transcript, sh_len, ch2_rec_len, 2)
                }
                ServerHelloKind::Hello { .. } => {
                    // No cookie round-trip: fold CH1 verbatim (no message_hash
                    // substitution) and take this first reply as the ServerHello.
                    let transcript = open.insert(TranscriptHash::new(machine)?);
                    transcript.update(
                        machine,
                        &transcript_msg_header(CLIENT_HELLO_MSG_TYPE, ch1_len),
                    )?;
                    transcript.update(machine, &ch1[..ch1_len])?;
                    (transcript, first_len, ch1_rec_len, 1)
                }
            }
        };
        // The last ClientHello flight — CH2 under an HRR, else CH1 — is still in
        // `ch_dgram`; retransmit it to prompt a resend if the encrypted flight is
        // lost (RFC 9147 §5.8).
        let retransmit_rec = &ch_dgram[..retransmit_len];
        // Negotiated CID state, filled from the ServerHello. `recv_cid_len` is our
        // own advertised CID's length (present on inbound records once the server
        // agrees); `send_cid` is the server's CID we stamp on outbound records.
        let mut recv_cid_len = 0usize;
        let mut send_cid_buf = [0u8; MAX_CID_LEN];
        let mut send_cid_len = 0usize;
        let (server_share, sh_seq, sh_trailing) = {
            let (sh_body, sh_seq, sh_trailing) = parse_hello_body::<T::Error>(&rbuf[..sh_len])?;
            transcript.update(machine, &transcript_msg_header(2, sh_body.len()))?;
            transcript.update(machine, sh_body)?;
            let share = match parse_server_hello(sh_body).map_err(|_| DtlsClientError::Handshake)? {
                ServerHelloKind::Hello {
                    selected_suite,
                    server_key_share,
                    server_cid,
                } => {
                    if selected_suite != S::CIPHER_SUITE_ID {
                        return Err(DtlsClientError::Handshake);
                    }
                    // CID is negotiated only if we advertised one AND the server
                    // returned the extension. Then inbound records carry our CID,
                    // and we send with the server's CID (empty = send none).
                    if let (Some(our_cid), Some(their_cid)) = (client_cid, server_cid) {
                        recv_cid_len = our_cid.len();
                        if their_cid.len() > MAX_CID_LEN {
                            return Err(DtlsClientError::Handshake);
                        }
                        send_cid_buf[..their_cid.len()].copy_from_slice(their_cid);
                        send_cid_len = their_cid.len();
                    }
                    *server_key_share
                }
                ServerHelloKind::Retry { .. } => return Err(DtlsClientError::Handshake),
            };
            (share, sh_seq, sh_trailing)
        };
        let send_cid: Option<&[u8]> = (send_cid_len > 0).then_some(&send_cid_buf[..send_cid_len]);
        // The encrypted flight's messages are numbered from one past ServerHello.
        let base_seq = sh_seq.wrapping_add(1);

        let secret = kx_secret.take().ok_or(DtlsClientError::KeySchedule)?;
        let ikm = X::derive(machine, secret, &server_share).map_err(|e| match e {
            KxError::Machine => DtlsClientError::Machine,
            KxError::Rng | KxError::BadShare => DtlsClientError::KeySchedule,
        })?;
        let shared_secret: Zeroizing<[u8; 32]> = Zeroizing::new(
            ikm.as_slice()
                .try_into()
                .map_err(|_| DtlsClientError::KeySchedule)?,
        );
        let transcript_ch_sh = transcript
            .snapshot(machine)
            .map_err(|_| DtlsClientError::KeySchedule)?;
        let hk: &HandshakeKeys<S, H> = handshake_keys.insert(
            derive_handshake_keys::<S, _>(machine, &shared_secret, &transcript_ch_sh)
                .map_err(|_| DtlsClientError::KeySchedule)?,
        );

        // --- decrypt the epoch-2 server flight, reassembling fragmented and/or
        // reordered handshake messages, then serialize it in `message_seq` order.
        let mut reasm = Reassembler::<MAX_FLIGHT_MSGS, MAX_MSG_FRAGS>::new();
        let mut srv_seq = 0u64;
        // Bitmap of epoch-2 record sequence numbers actually received, for the ACK.
        let mut acked_seqs = 0u128;
        // The server may coalesce EncryptedExtensions (epoch 2) into the tail of
        // the ServerHello (epoch 0) datagram; feed those records before reading on.
        if sh_trailing > 0 {
            let start = sh_len - sh_trailing;
            feed_epoch2_records::<S, H, T::Error>(
                machine,
                &hk.server,
                recv_cid_len,
                &mut rbuf[start..sh_len],
                &mut reasm,
                reasm_buf,
                &mut srv_seq,
                &mut acked_seqs,
            )?;
        }
        let mut datagrams = 0usize;
        // The last ClientHello flight was already sent once (it drew the
        // ServerHello), so the remaining sends toward MAX_FLIGHT_ATTEMPTS are one
        // fewer.
        let mut resends_left = MAX_FLIGHT_ATTEMPTS - 1;
        let mut dg = [0u8; MAX_DATAGRAM];
        while !reasm.flight_complete(base_seq, HS_FINISHED) {
            if datagrams >= MAX_FLIGHT_DATAGRAMS {
                return Err(DtlsClientError::Timeout);
            }
            datagrams += 1;
            let n = match transport
                .recv(&mut dg)
                .map_err(DtlsClientError::Transport)?
            {
                Some(n) => n,
                None => {
                    // A datagram of the encrypted flight was lost. Retransmit the
                    // last ClientHello flight so the server resends (RFC 9147
                    // §5.8), up to a budget, rather than aborting the handshake.
                    if resends_left == 0 {
                        return Err(DtlsClientError::Timeout);
                    }
                    resends_left -= 1;
                    transport
                        .send(retransmit_rec)
                        .map_err(DtlsClientError::Transport)?;
                    continue;
                }
            };
            // A retransmitted flight re-sends the ServerHello (epoch-0 plaintext),
            // possibly with epoch-2 records coalesced in its tail. The SH is
            // already in the transcript, so skip past it and feed only the
            // trailing records; an unparseable (injected) datagram is ignored
            // rather than aborting the handshake.
            let start = match dg.first() {
                Some(&b) if is_ciphertext_record(b) => 0,
                _ => match parse_hello_body::<T::Error>(&dg[..n]) {
                    Ok((_, _, trailing)) => n - trailing,
                    Err(_) => continue,
                },
            };
            feed_epoch2_records::<S, H, T::Error>(
                machine,
                &hk.server,
                recv_cid_len,
                &mut dg[start..n],
                &mut reasm,
                reasm_buf,
                &mut srv_seq,
                &mut acked_seqs,
            )?;
        }
        let flight_len = reasm
            .serialize_flight(reasm_buf, flight_buf)
            .map_err(|_| DtlsClientError::Protocol)?;
        // Verify the flight. The cert-chain trust decision, the leaf pubkey
        // cross-check, the hostname match, and the CertificateVerify signature
        // reuse the TLS path unchanged. The server Finished MAC does NOT:
        // `verify_server_flight` bundles a `"tls13 "`-prefixed Finished check, so
        // DTLS must sequence the transcript itself and verify the Finished with
        // the `"dtls13"` schedule (`dtls_finished_mac`).
        let flight_plaintext = &flight_buf[..flight_len];
        let flight_view =
            parse_server_flight(flight_plaintext).map_err(|_| DtlsClientError::Protocol)?;
        // Honor the peer's record_size_limit (RFC 8449) when it answers ours; a
        // malformed or below-64 value is fatal (§4).
        let peer_record_limit = parse_ee_record_size_limit(flight_view.ee_body)
            .map_err(|_| DtlsClientError::Handshake)?;
        let chain = extract_chain::<MAX_CHAIN>(flight_view.cert_body)
            .map_err(|_| DtlsClientError::Protocol)?;
        let mut slot: Option<PreparedVerifier<B>> = None;
        let trusted = strategy
            .verify_chain(machine, CertChainView { certs: &chain }, &mut slot)
            .map_err(|_| DtlsClientError::StrategyRejected)?;
        let leaf_der = chain.first().copied().ok_or(DtlsClientError::Protocol)?;
        let leaf_view = P::parse(leaf_der).map_err(|_| DtlsClientError::Protocol)?;
        if !bool::from(trusted.prepared().matches_cert(&leaf_view)) {
            return Err(DtlsClientError::PubkeyMismatch);
        }
        if let Some(host) = hostname {
            verify_hostname(&leaf_view, host).map_err(|_| DtlsClientError::HostnameMismatch)?;
        }

        transcript.update(machine, flight_view.ee_full)?;
        if let Some(creq) = flight_view.cert_request_full {
            transcript.update(machine, creq)?;
        }
        transcript.update(machine, flight_view.cert_full)?;
        let th_after_cert = transcript
            .snapshot(machine)
            .map_err(|_| DtlsClientError::KeySchedule)?;
        verify_certificate_verify_with_prepared::<H, B>(
            machine,
            trusted.prepared(),
            &th_after_cert,
            flight_view.cv_body,
        )
        .map_err(|e| match e {
            FlightError::CertVerifyMachine => DtlsClientError::Machine,
            _ => DtlsClientError::CertVerify,
        })?;
        transcript.update(machine, flight_view.cv_full)?;
        let th_after_cv = transcript
            .snapshot(machine)
            .map_err(|_| DtlsClientError::KeySchedule)?;

        // Server Finished: recompute the verify-data with the DTLS schedule and
        // compare in constant time.
        let expected_fin = dtls_finished_mac(machine, &hk.server_hs_ts, &th_after_cv)
            .map_err(|_| DtlsClientError::KeySchedule)?;
        if flight_view.fin_body.len() != expected_fin.len()
            || !bool::from(expected_fin[..].ct_eq(flight_view.fin_body))
        {
            return Err(DtlsClientError::CertVerify);
        }
        transcript.update(machine, flight_view.fin_full)?;
        // Nothing reads the transcript after this, so the machine's hash is
        // free before the client Finished goes out.
        let th_server_fin = open
            .take()
            .ok_or(DtlsClientError::KeySchedule)?
            .finish(machine)
            .map_err(|_| DtlsClientError::KeySchedule)?;

        // --- client Finished (epoch 2). The server accepts a bare Finished when
        // it does not require client auth; its message_seq continues the
        // ClientHello numbering (2 after an HRR, else 1). ---
        let fin_data = dtls_finished_mac(machine, &hk.client_hs_ts, &th_server_fin)
            .map_err(|_| DtlsClientError::KeySchedule)?;
        let mut fin_msg = [0u8; HS_HEADER_LEN + 48];
        let fin_msg = write_hs_msg(&mut fin_msg, HS_FINISHED, client_fin_msg_seq, &fin_data[..])?;
        let mut rec = [0u8; 128];
        let sealed = hk
            .client
            .seal(
                machine,
                SealHeader {
                    epoch: 2,
                    seq: 0,
                    seq_len: SeqNumLen::Two,
                    cid: send_cid,
                },
                fin_msg,
                CT_HANDSHAKE,
                &mut rec,
            )
            .map_err(|e| DtlsClientError::from_seal(e, DtlsClientError::Protocol))?;
        // Retain the sealed Finished for retransmission before sending it.
        let mut fin_flight = [0u8; 128];
        let fin_flight_len = sealed.len();
        fin_flight
            .get_mut(..fin_flight_len)
            .ok_or(DtlsClientError::BufferTooSmall)?
            .copy_from_slice(sealed);
        transport.send(sealed).map_err(DtlsClientError::Transport)?;

        // ACK the server's handshake flight (RFC 9147 §7) so it can stop
        // retransmitting without waiting to observe the client Finished. Every
        // epoch-2 record that authenticated is acknowledged by its real sequence
        // number, so retransmits and reordering can't skew the list. The ACK rides
        // epoch 2 at the next sequence number after the Finished.
        let mut ack_body = [0u8; MAX_ACK_BODY_LEN];
        let ack_len = write_ack_bitmap(2, acked_seqs, &mut ack_body)
            .map_err(|_| DtlsClientError::BufferTooSmall)?;
        let mut ack_rec = [0u8; MAX_ACK_BODY_LEN + MAX_ACK_SEAL_OVERHEAD];
        let ack_sealed = hk
            .client
            .seal(
                machine,
                SealHeader {
                    epoch: 2,
                    seq: 1,
                    seq_len: SeqNumLen::Two,
                    cid: send_cid,
                },
                &ack_body[..ack_len],
                CT_ACK,
                &mut ack_rec,
            )
            .map_err(|e| DtlsClientError::from_seal(e, DtlsClientError::Protocol))?;
        transport
            .send(ack_sealed)
            .map_err(DtlsClientError::Transport)?;

        // --- epoch-3 application keys ---
        let master =
            dtls_master_secret(machine, &hk.hs_secret).map_err(|_| DtlsClientError::KeySchedule)?;
        let (c_ap, s_ap) = dtls_application_traffic_secrets(machine, &master, &th_server_fin)
            .map_err(|_| DtlsClientError::KeySchedule)?;
        // The epoch-2 keys go before the epoch-3 ones arrive, so the machine
        // holds two keys at most.
        if let Some(keys) = handshake_keys.take() {
            keys.destroy(machine);
        }
        let client_app =
            EpochKeys::<S, H>::derive(machine, &c_ap).map_err(|_| DtlsClientError::KeySchedule)?;
        let server_app = match EpochKeys::<S, H>::derive(machine, &s_ap) {
            Ok(keys) => keys,
            Err(_) => {
                client_app.destroy(machine);
                return Err(DtlsClientError::KeySchedule);
            }
        };
        Ok(Self {
            client_app,
            server_app,
            send_seq: 0,
            recv_hint: 0,
            server_replay: ReplayWindow::new(),
            fin_flight,
            fin_flight_len,
            fin_resends_left: MAX_FLIGHT_ATTEMPTS,
            recv_cid_len,
            send_cid: send_cid_buf,
            send_cid_len,
            recv_stash: [0u8; MAX_DATAGRAM],
            recv_stash_len: 0,
            peer_record_limit,
        })
    }

    /// Give the application keys back to the machine, in place. Nothing is
    /// sent or received after this.
    pub(crate) fn discard(&mut self, machine: &mut H) {
        self.client_app.release(machine);
        self.server_app.release(machine);
    }

    /// Seal `payload` as an epoch-3 application_data record and send it.
    pub(crate) fn send<T>(
        &mut self,
        transport: &mut T,
        machine: &mut H,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<(), DtlsClientError<T::Error>>
    where
        T: DatagramTransport,
    {
        // RFC 8449: never send a record whose TLSInnerPlaintext (payload + the
        // content-type byte) exceeds the peer's advertised record_size_limit.
        if let Some(limit) = self.peer_record_limit
            && payload.len() + 1 > limit as usize
        {
            return Err(DtlsClientError::RecordSizeLimit);
        }
        let cid = (self.send_cid_len > 0).then_some(&self.send_cid[..self.send_cid_len]);
        let sealed = self
            .client_app
            .seal(
                machine,
                SealHeader {
                    epoch: 3,
                    seq: self.send_seq,
                    seq_len: SeqNumLen::Two,
                    cid,
                },
                payload,
                CT_APPLICATION_DATA,
                out,
            )
            .map_err(|e| DtlsClientError::from_seal(e, DtlsClientError::BufferTooSmall))?;
        // The sequence number is spent once sealed: a transport may have put the
        // datagram on the wire before reporting an error, and sealing another
        // payload under the same number would reuse the AEAD nonce.
        self.send_seq += 1;
        transport.send(sealed).map_err(DtlsClientError::Transport)
    }

    /// Receive and decrypt the next epoch-3 application_data record into `buf`,
    /// returning the plaintext length. Every record in a datagram is processed —
    /// non-application records (the server's post-handshake NewSessionTicket/ACK)
    /// are skipped, and records coalesced after the delivered one are stashed for
    /// the next call, so a control record ahead of application data never hides
    /// it. `Ok(None)` on timeout. Duplicates and records older than the
    /// anti-replay window are dropped.
    pub(crate) fn recv<T>(
        &mut self,
        transport: &mut T,
        machine: &mut H,
        buf: &mut [u8],
    ) -> Result<Option<usize>, DtlsClientError<T::Error>>
    where
        T: DatagramTransport,
    {
        let mut dg = [0u8; MAX_DATAGRAM];
        loop {
            // Drain records stashed from a previously coalesced datagram before
            // reading a new one.
            let n = if self.recv_stash_len > 0 {
                let len = self.recv_stash_len;
                dg[..len].copy_from_slice(&self.recv_stash[..len]);
                self.recv_stash_len = 0;
                len
            } else {
                match transport
                    .recv(&mut dg)
                    .map_err(DtlsClientError::Transport)?
                {
                    Some(n) => n,
                    None => return Ok(None),
                }
            };

            let mut pos = 0;
            while pos < n {
                let first = dg[pos];
                // Only unified-header (epoch >0) records belong here.
                if !is_ciphertext_record(first) {
                    break;
                }
                // A leading epoch-2 record (0b10, no decrypt needed) means the
                // server missed our Finished, so resend it (RFC 9147 §5.8) and
                // keep waiting. Budget-capped since the test is unauthenticated;
                // it stops once an epoch-3 record confirms the handshake. Only at
                // the datagram head: a mid-datagram epoch-2 record can't be
                // decrypted post-handshake, so it falls through to `open` and ends
                // the walk. (Only epochs 2 and 3 exist without KeyUpdate; a future
                // epoch 6 would also be `0b10` and need the full epoch.)
                if pos == 0 && first & 0b11 == 0b10 {
                    if self.fin_resends_left > 0 {
                        self.fin_resends_left -= 1;
                        transport
                            .send(&self.fin_flight[..self.fin_flight_len])
                            .map_err(DtlsClientError::Transport)?;
                    }
                    break;
                }
                let Ok(opened) = self.server_app.open(
                    machine,
                    self.recv_cid_len,
                    self.recv_hint,
                    &mut dg[pos..n],
                ) else {
                    // Injected/garbage record: its length is unknown, so stop
                    // walking this datagram.
                    break;
                };
                let record_len = opened.record_len;
                let seq = opened.seq;
                let is_app = opened.content_type == CT_APPLICATION_DATA;
                if record_len == 0 {
                    break;
                }
                // Anti-replay over the epoch-3 sequence space, decided before any
                // application-buffer handling so a replay never touches `buf`
                // (RFC 9147 §4.5.1). Marked only after the AEAD tag verifies.
                if !self.server_replay.accepts(seq) {
                    pos += record_len;
                    continue;
                }
                self.server_replay.mark(seq);
                self.recv_hint = self.recv_hint.max(seq + 1);
                // An authenticated epoch-3 record proves the server derived
                // epoch-3 keys, i.e. it received our Finished — stop resending it.
                self.fin_resends_left = 0;
                if is_app {
                    let len = opened.content.len();
                    buf.get_mut(..len)
                        .ok_or(DtlsClientError::BufferTooSmall)?
                        .copy_from_slice(opened.content);
                    // Hold any records coalesced after this one for the next call.
                    let rest = pos + record_len;
                    if rest < n {
                        self.recv_stash[..n - rest].copy_from_slice(&dg[rest..n]);
                        self.recv_stash_len = n - rest;
                    }
                    return Ok(Some(len));
                }
                pos += record_len;
            }
        }
    }
}

/// Frame a ClientHello body in a 12-byte DTLS handshake header + a plaintext
/// (epoch-0) record into `out`, returning the record slice. The bytes are
/// retained by the caller so a lost flight can be retransmitted.
fn build_client_hello_record<'o, E>(
    body: &[u8],
    message_seq: u16,
    record_seq: u64,
    out: &'o mut [u8],
) -> Result<&'o [u8], DtlsClientError<E>> {
    let mut msg = [0u8; HS_HEADER_LEN + 512];
    let msg = write_hs_msg(&mut msg, CLIENT_HELLO_MSG_TYPE, message_seq, body)?;
    PlaintextRecord::write(CT_HANDSHAKE, 0, record_seq, msg, out)
        .map_err(|_| DtlsClientError::BufferTooSmall)
}

/// Send `flight`, then wait for one reply datagram, retransmitting the buffered
/// flight on each timeout up to `max_attempts` sends total (RFC 9147 §5.8). The
/// per-attempt deadline is the transport's own receive timeout; true exponential
/// backoff would need a transport deadline hook, so this retransmits at a fixed
/// interval. Returns the reply length in `reply`.
fn send_flight_await_reply<T: DatagramTransport>(
    transport: &mut T,
    flight: &[u8],
    reply: &mut [u8],
    max_attempts: u8,
) -> Result<usize, DtlsClientError<T::Error>> {
    transport.send(flight).map_err(DtlsClientError::Transport)?;
    let mut attempts: u8 = 1;
    loop {
        match transport.recv(reply).map_err(DtlsClientError::Transport)? {
            Some(n) => return Ok(n),
            None => {
                if attempts >= max_attempts {
                    return Err(DtlsClientError::Timeout);
                }
                attempts += 1;
                transport.send(flight).map_err(DtlsClientError::Transport)?;
            }
        }
    }
}

/// Parse a received plaintext handshake datagram and return its ServerHello/HRR
/// message body, the message's `message_seq` (needed to anchor the encrypted
/// flight's base sequence), and the number of trailing bytes after the record —
/// the ServerHello datagram can coalesce a following epoch-2 record (typically
/// EncryptedExtensions), which the caller must not drop. ServerHello/HRR are
/// small and never fragmented, so a single record carries the whole message.
fn parse_hello_body<E>(datagram: &[u8]) -> Result<(&[u8], u16, usize), DtlsClientError<E>> {
    let (rec, consumed) =
        PlaintextRecord::parse(datagram).map_err(|_| DtlsClientError::Protocol)?;
    if rec.content_type != CT_HANDSHAKE {
        return Err(DtlsClientError::Protocol);
    }
    let hh = HandshakeHeader::parse(rec.fragment).map_err(|_| DtlsClientError::Protocol)?;
    let body = rec
        .fragment
        .get(HS_HEADER_LEN..HS_HEADER_LEN + hh.fragment_length as usize)
        .ok_or(DtlsClientError::Protocol)?;
    Ok((body, hh.message_seq, datagram.len() - consumed))
}

/// Whether `first` is the first byte of a DTLS 1.3 ciphertext (unified-header)
/// record — top three bits `0b001` (RFC 9147 §4). Distinguishes an encrypted
/// epoch-2/3 record from an epoch-0 plaintext handshake record.
fn is_ciphertext_record(first: u8) -> bool {
    first & 0xE0 == 0x20
}

/// Decrypt the epoch-2 records packed in `records` (one datagram, possibly
/// several coalesced records) and feed each handshake fragment to `reasm`.
/// `next_seq` seeds sequence-number reconstruction (the expected next in-order
/// record) and advances per record; `acked` records the reconstructed sequence
/// number of every authenticated record so the flight can be ACKed by what was
/// actually received rather than a running count. Stops at the first
/// non-ciphertext record (e.g. a coalesced epoch-0 retransmit or trailing padding).
#[allow(clippy::too_many_arguments)]
fn feed_epoch2_records<S: DtlsSuite, H: Machine, E>(
    machine: &mut H,
    server_keys: &EpochKeys<S, H>,
    cid_len: usize,
    records: &mut [u8],
    reasm: &mut Reassembler<MAX_FLIGHT_MSGS, MAX_MSG_FRAGS>,
    reasm_buf: &mut [u8],
    next_seq: &mut u64,
    acked: &mut u128,
) -> Result<(), DtlsClientError<E>> {
    let n = records.len();
    let mut rec_pos = 0usize;
    while rec_pos < n {
        // Only DTLS 1.3 ciphertext (unified-header) records belong to the flight.
        if !is_ciphertext_record(records[rec_pos]) {
            break;
        }
        let Ok(opened) = server_keys.open(machine, cid_len, *next_seq, &mut records[rec_pos..n])
        else {
            // A record that fails to decrypt — injected junk, or a corrupt or
            // truncated coalesced tail — is not fatal: stop walking this datagram
            // and let the caller wait for or retransmit the flight.
            break;
        };
        let record_len = opened.record_len;
        if record_len == 0 {
            break;
        }
        // Epoch-2 record sequence numbers start at 0; the bitmap covers the
        // MAX_ACK_RECORDS lowest, matching the reassembler's fragment ceiling so
        // every record a conforming flight produces is ackable. A record numbered
        // beyond that goes unacked, but the client Finished (which requires the
        // whole flight) already tells the server everything arrived.
        if (opened.seq as usize) < MAX_ACK_RECORDS {
            *acked |= 1u128 << opened.seq;
        }
        if opened.content_type == CT_HANDSHAKE {
            // A record may carry several coalesced handshake fragments.
            let content = opened.content;
            let mut p = 0usize;
            while p + HS_HEADER_LEN <= content.len() {
                let hh =
                    HandshakeHeader::parse(&content[p..]).map_err(|_| DtlsClientError::Protocol)?;
                let frag_len = hh.fragment_length as usize;
                let frag = content
                    .get(p + HS_HEADER_LEN..p + HS_HEADER_LEN + frag_len)
                    .ok_or(DtlsClientError::Protocol)?;
                reasm
                    .push(
                        reasm_buf,
                        hh.msg_type,
                        hh.message_seq,
                        hh.length as usize,
                        hh.fragment_offset as usize,
                        frag,
                    )
                    .map_err(|_| DtlsClientError::Protocol)?;
                p += HS_HEADER_LEN + frag_len;
            }
        }
        *next_seq += 1;
        rec_pos += record_len;
    }
    Ok(())
}

/// Write a 12-byte DTLS handshake header (unfragmented) + `body` into `out`,
/// returning the message slice.
fn write_hs_msg<'o, E>(
    out: &'o mut [u8],
    msg_type: u8,
    message_seq: u16,
    body: &[u8],
) -> Result<&'o [u8], DtlsClientError<E>> {
    HandshakeHeader {
        msg_type,
        length: body.len() as u32,
        message_seq,
        fragment_offset: 0,
        fragment_length: body.len() as u32,
    }
    .write(out)
    .map_err(|_| DtlsClientError::BufferTooSmall)?;
    let end = HS_HEADER_LEN + body.len();
    out.get_mut(HS_HEADER_LEN..end)
        .ok_or(DtlsClientError::BufferTooSmall)?
        .copy_from_slice(body);
    out.get(..end).ok_or(DtlsClientError::BufferTooSmall)
}

/// The 4-byte TLS handshake-message header (`msg_type ‖ u24 length`) used for
/// transcript hashing, which strips DTLS's fragment fields (RFC 9147 §5.2).
fn transcript_msg_header(msg_type: u8, len: usize) -> [u8; 4] {
    let l = len as u32;
    [msg_type, (l >> 16) as u8, (l >> 8) as u8, l as u8]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "cipher-aes")]
    use crate::aead::Aes128GcmSha256;
    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    use crate::backends::PinnedPubkeyOwned;
    #[cfg(feature = "cipher-aes")]
    use crate::backends::{DerCert, PinOrSelfSigned, RustCrypto};
    #[cfg(feature = "cipher-aes")]
    use crate::dtls::DtlsStream;
    use crate::dtls::transport::UdpTransport;
    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    use crate::test_machine::MachineFaults;
    #[cfg(feature = "cipher-aes")]
    use crate::test_machine::{Lent, OneHashAtATime};
    #[cfg(feature = "cipher-aes")]
    use crate::traits::verify_strategy::SafeStrategy;
    use std::net::UdpSocket;
    use std::time::Duration;

    /// Constant-byte RNG so the KEM's ephemeral scalar reproduces the captured
    /// fixtures' `x25519_priv = [0x42; 32]`. Reproducible, NOT a CSPRNG.
    struct FixedRng(u8);
    impl rand_core::TryRng for FixedRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(u32::from_le_bytes([self.0; 4]))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(u64::from_le_bytes([self.0; 8]))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.fill(self.0);
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for FixedRng {}

    /// Drive the production [`DtlsClient`] against a live DTLS 1.3 server
    /// over the real [`DatagramTransport`], completing the handshake and an
    /// application-data round trip. Same peer contract as the handshake-module
    /// live tests: server on `KRABITLS_DTLS_PORT`, run with `-d` (no client auth)
    /// and an Ed25519 certificate.
    #[cfg(feature = "cipher-aes")]
    #[test]
    #[ignore = "needs a live DTLS 1.3 server (set KRABITLS_DTLS_PORT)"]
    fn live_client_round_trips_app_data() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::PinnedPubkeyOwned;
        #[cfg(feature = "cipher-aes")]
        use crate::backends::{DerCert, PinOrSelfSigned, RustCrypto};
        use crate::traits::verify_strategy::SafeStrategy;

        let port: u16 = std::env::var("KRABITLS_DTLS_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut transport = UdpTransport::new(sock);

        // Pin the server-ed25519.pem leaf key (the cert carries no SAN,
        // so hostname matching is skipped and the pin is the identity binding).
        let pin = PinnedPubkeyOwned::ed25519([
            0x23, 0xaa, 0x4d, 0x60, 0x50, 0xe0, 0x13, 0xd3, 0x3a, 0xed, 0xab, 0xf6, 0xa9, 0xcc,
            0x4a, 0xfe, 0xd7, 0x4d, 0x2f, 0xd2, 0x5b, 0x1a, 0x10, 0x05, 0xef, 0x5a, 0x41, 0x25,
            0xce, 0x1b, 0x53, 0x78,
        ]);
        let strategy = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::pinned(pin));

        let mut flight_buf = [0u8; 4096];
        let mut reasm_buf = [0u8; 4096];
        let mut client = DtlsClient::<Suite, _>::connect::<
            _,
            _,
            RustCrypto,
            _,
            DerCert,
            crate::backends::rustcrypto::X25519Group,
            4,
        >(
            &mut transport,
            &mut RustCrypto,
            &strategy,
            None,
            None,
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        )
        .expect("handshake completes");

        let mut out = [0u8; 128];
        client
            .send(
                &mut transport,
                &mut RustCrypto,
                b"hello from krabitls",
                &mut out,
            )
            .expect("app data sends");

        // `recv` skips the server's post-handshake records internally, so the
        // server's application reply comes back on a single call. (The
        // example server sends a fixed reply, not an echo, so only the decrypt
        // is asserted, not the content.)
        let mut buf = [0u8; 256];
        let reply = client
            .recv(&mut transport, &mut RustCrypto, &mut buf)
            .expect("recv succeeds")
            .expect("an application_data reply, not a timeout");
        assert!(reply > 0, "decrypted a non-empty application_data reply");
    }

    /// Complete a full DTLS 1.3 handshake over ChaCha20-Poly1305 against a live
    /// server — proving the suite-generic ClientHello advertisement, the
    /// ServerHello suite check, and ChaCha decryption of the epoch-2 flight.
    /// Trust is TOFU self-signed. Set `KRABITLS_DTLS_ADDR=host:port` to a DTLS
    /// 1.3 server offering an Ed25519 (or other self-signed) leaf.
    #[cfg(feature = "chacha20")]
    #[test]
    #[ignore = "needs a live DTLS 1.3 server (set KRABITLS_DTLS_ADDR=host:port)"]
    fn live_handshake_chacha() {
        use crate::aead::ChaCha20Poly1305Sha256 as Suite;
        use crate::backends::{DerCert, PinOrSelfSigned, RustCrypto};
        use crate::traits::verify_strategy::SafeStrategy;

        let addr = std::env::var("KRABITLS_DTLS_ADDR").unwrap();
        let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
        sock.connect(&*addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut transport = UdpTransport::new(sock);

        let strategy = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::self_signed());

        let mut flight_buf = [0u8; 4096];
        let mut reasm_buf = [0u8; 4096];
        DtlsClient::<Suite, _>::connect::<
            _,
            _,
            RustCrypto,
            _,
            DerCert,
            crate::backends::rustcrypto::X25519Group,
            4,
        >(
            &mut transport,
            &mut RustCrypto,
            &strategy,
            None,
            None,
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        )
        .expect("ChaCha20-Poly1305 DTLS 1.3 handshake completes");
    }

    /// The handshake negotiates an RFC 9146 connection id and the whole
    /// encrypted exchange carries CIDs. Run a DTLS 1.3 server with
    /// `--cid <str>` (needs `--enable-dtlscid`), then set `KRABITLS_DTLS_PORT`.
    #[cfg(feature = "cipher-aes")]
    #[test]
    #[ignore = "needs a CID-enabled DTLS 1.3 server (server --cid + KRABITLS_DTLS_PORT)"]
    fn live_handshake_with_connection_id() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::PinnedPubkeyOwned;
        #[cfg(feature = "cipher-aes")]
        use crate::backends::{DerCert, PinOrSelfSigned, RustCrypto};
        use crate::traits::verify_strategy::SafeStrategy;

        let port: u16 = std::env::var("KRABITLS_DTLS_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut transport = UdpTransport::new(sock);

        let pin = PinnedPubkeyOwned::ed25519([
            0x23, 0xaa, 0x4d, 0x60, 0x50, 0xe0, 0x13, 0xd3, 0x3a, 0xed, 0xab, 0xf6, 0xa9, 0xcc,
            0x4a, 0xfe, 0xd7, 0x4d, 0x2f, 0xd2, 0x5b, 0x1a, 0x10, 0x05, 0xef, 0x5a, 0x41, 0x25,
            0xce, 0x1b, 0x53, 0x78,
        ]);
        let strategy = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::pinned(pin));

        let mut flight_buf = [0u8; 8192];
        let mut reasm_buf = [0u8; 8192];
        let mut client = DtlsClient::<Suite, _>::connect::<
            _,
            _,
            RustCrypto,
            _,
            DerCert,
            crate::backends::rustcrypto::X25519Group,
            4,
        >(
            &mut transport,
            &mut RustCrypto,
            &strategy,
            None,
            Some(b"cl01"),
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        )
        .expect("handshake completes with a negotiated connection id");

        // Epoch-3 app data now rides CID-tagged records in both directions.
        let mut out = [0u8; 128];
        client
            .send(&mut transport, &mut RustCrypto, b"hello over cid", &mut out)
            .expect("app data sends");
        let mut buf = [0u8; 256];
        let reply = client
            .recv(&mut transport, &mut RustCrypto, &mut buf)
            .expect("recv succeeds")
            .expect("an application_data reply, not a timeout");
        assert!(reply > 0, "decrypted a non-empty application_data reply");
    }

    /// The handshake completes when the server fragments its flight across the
    /// path MTU — the Certificate arrives as several offset-indexed fragments the
    /// client reassembles, and EncryptedExtensions rides the tail of the
    /// ServerHello datagram. Run a DTLS 1.3 server with a small MTU:
    /// `KRABITLS_DTLS_MTU=512 ./examples/server/server -v 4 -u -d …` (needs
    /// `--enable-dtls-mtu`), then set `KRABITLS_DTLS_PORT`.
    #[cfg(feature = "cipher-aes")]
    #[test]
    #[ignore = "needs a small-MTU DTLS 1.3 server (KRABITLS_DTLS_PORT + server MTU)"]
    fn live_handshake_over_fragmented_flight() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::PinnedPubkeyOwned;
        #[cfg(feature = "cipher-aes")]
        use crate::backends::{DerCert, PinOrSelfSigned, RustCrypto};
        use crate::traits::verify_strategy::SafeStrategy;

        let port: u16 = std::env::var("KRABITLS_DTLS_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut transport = UdpTransport::new(sock);

        let pin = PinnedPubkeyOwned::ed25519([
            0x23, 0xaa, 0x4d, 0x60, 0x50, 0xe0, 0x13, 0xd3, 0x3a, 0xed, 0xab, 0xf6, 0xa9, 0xcc,
            0x4a, 0xfe, 0xd7, 0x4d, 0x2f, 0xd2, 0x5b, 0x1a, 0x10, 0x05, 0xef, 0x5a, 0x41, 0x25,
            0xce, 0x1b, 0x53, 0x78,
        ]);
        let strategy = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::pinned(pin));

        let mut flight_buf = [0u8; 8192];
        let mut reasm_buf = [0u8; 8192];
        let mut client = DtlsClient::<Suite, _>::connect::<
            _,
            _,
            RustCrypto,
            _,
            DerCert,
            crate::backends::rustcrypto::X25519Group,
            4,
        >(
            &mut transport,
            &mut RustCrypto,
            &strategy,
            None,
            None,
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        )
        .expect("handshake completes over a fragmented flight");

        let mut out = [0u8; 128];
        client
            .send(
                &mut transport,
                &mut RustCrypto,
                b"hello over fragments",
                &mut out,
            )
            .expect("app data sends");
        let mut buf = [0u8; 256];
        let reply = client
            .recv(&mut transport, &mut RustCrypto, &mut buf)
            .expect("recv succeeds")
            .expect("an application_data reply, not a timeout");
        assert!(reply > 0, "decrypted a non-empty application_data reply");
    }

    /// A [`DatagramTransport`] that replays queued datagrams — no socket needed.
    struct QueueTransport {
        inbound: std::collections::VecDeque<Vec<u8>>,
    }

    impl DatagramTransport for QueueTransport {
        type Error = ();
        fn send(&mut self, _datagram: &[u8]) -> Result<(), ()> {
            Ok(())
        }
        fn recv(&mut self, buf: &mut [u8]) -> Result<Option<usize>, ()> {
            match self.inbound.pop_front() {
                Some(d) => {
                    buf[..d.len()].copy_from_slice(&d);
                    Ok(Some(d.len()))
                }
                None => Ok(None),
            }
        }
    }

    /// A server that skips return-routability sends a ServerHello as the first
    /// reply to CH1, with no HelloRetryRequest/cookie round-trip (RFC 9147 §5.1).
    /// The driver must accept it: replaying a captured ServerHello (with a valid
    /// X25519 key share) as CH1's reply derives the handshake keys and proceeds
    /// to await the encrypted flight, which — absent here — times out. The
    /// pre-fix driver rejected a direct ServerHello outright with `Handshake`, so
    /// reaching `Timeout` is the signal that the direct path was taken.
    #[cfg(feature = "cipher-aes")]
    #[test]
    fn direct_server_hello_without_cookie_is_accepted() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::{DerCert, PinOrSelfSigned, RustCrypto};
        use crate::traits::verify_strategy::SafeStrategy;

        const SH: &str = "16fefd00000000000000010062020000560001000000000056fefd24ed4dc49e4a797e5705a6434a563d1c04569128adcef7d4e79b5c88e235ee2300130100002e00330024001d0020b748adf1b22ecfdc07de16ac75c0f8e90d8c6b7215cf67edd9096a12e39b4f0f002b0002fefc";
        let sh: Vec<u8> = (0..SH.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&SH[i..i + 2], 16).unwrap())
            .collect();

        let mut transport = RecordingTransport {
            inbound: [sh].into(),
            sent: Vec::new(),
        };
        let strategy = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::self_signed());
        let mut flight_buf = [0u8; 2048];
        let mut reasm_buf = [0u8; 2048];
        let res = DtlsClient::<Suite, _>::connect::<
            _,
            _,
            RustCrypto,
            _,
            DerCert,
            crate::backends::rustcrypto::X25519Group,
            4,
        >(
            &mut transport,
            &mut RustCrypto,
            &strategy,
            None,
            None,
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        );
        match res {
            Err(DtlsClientError::Timeout) => {}
            Err(e) => panic!("expected Timeout (direct SH accepted), got {e:?}"),
            Ok(_) => panic!("direct ServerHello unexpectedly completed the handshake"),
        }
        // The flight lost after the ServerHello triggers retransmits: one initial
        // CH1 plus MAX_FLIGHT_ATTEMPTS - 1 resends, every one the same CH1 flight
        // (the direct path never built a CH2 to resend).
        assert_eq!(transport.sent.len(), MAX_FLIGHT_ATTEMPTS as usize);
        assert!(
            transport.sent.iter().all(|d| *d == transport.sent[0]),
            "every retransmit resends the CH1 flight verbatim"
        );
    }

    /// The handshake against [`retry_transport`] on `machine`.
    #[cfg(feature = "cipher-aes")]
    fn retry_then_silence(machine: &mut OneHashAtATime) -> DtlsClientError<()> {
        retry_then_silence_on::<crate::backends::rustcrypto::X25519Group>(machine)
    }

    #[cfg(feature = "cipher-aes")]
    fn retry_then_silence_on<X: KxGroup<OneHashAtATime>>(
        machine: &mut OneHashAtATime,
    ) -> DtlsClientError<()> {
        let mut transport = retry_transport();
        let strategy = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::self_signed());
        let mut flight_buf = [0u8; 2048];
        let mut reasm_buf = [0u8; 2048];
        let res = DtlsClient::<Aes128GcmSha256, _>::connect::<_, _, RustCrypto, _, DerCert, X, 4>(
            &mut transport,
            machine,
            &strategy,
            None,
            None,
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        );
        match res {
            Err(e) => e,
            Ok(_) => panic!("the server flight never arrives"),
        }
    }

    /// A captured HelloRetryRequest then ServerHello, then silence.
    #[cfg(feature = "cipher-aes")]
    fn retry_transport() -> QueueTransport {
        const HRR: &str = "16fefd00000000000000000083020000770000000000000077fefdcf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c00130100004f002b0002fefc002c0045004320e33ec347cc57f35d058d68cba061f15deb179939f01fc2cdcbed463b284063891301a8a3d91799f0bbbd8c869def24e56b09b8148fd752a866cafd3e4a458bf1918e";
        const SH: &str = "16fefd00000000000000010062020000560001000000000056fefd24ed4dc49e4a797e5705a6434a563d1c04569128adcef7d4e79b5c88e235ee2300130100002e00330024001d0020b748adf1b22ecfdc07de16ac75c0f8e90d8c6b7215cf67edd9096a12e39b4f0f002b0002fefc";
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };

        QueueTransport {
            inbound: [unhex(HRR), unhex(SH)].into(),
        }
    }

    /// A captured handshake, whole: HelloRetryRequest, ServerHello, the four
    /// records of the encrypted flight, then the server's ACK and its reply
    /// to an application record. It answers a ClientHello that
    /// offers Ed25519 alone, so a build that offers more cannot replay it.
    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    fn captured_transport() -> QueueTransport {
        let unhex = |file: &str| -> Vec<u8> {
            let hex: String = file.lines().filter(|l| !l.starts_with('#')).collect();
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        };
        QueueTransport {
            inbound: [
                include_str!("../../../testdata/packets_dtls/001_s2c_HelloRetryRequest.hex"),
                include_str!("../../../testdata/packets_dtls/002_s2c_ServerHello.hex"),
                include_str!("../../../testdata/packets_dtls/003_s2c_EncryptedExtensions.hex"),
                include_str!("../../../testdata/packets_dtls/004_s2c_Certificate.hex"),
                include_str!("../../../testdata/packets_dtls/005_s2c_CertificateVerify.hex"),
                include_str!("../../../testdata/packets_dtls/006_s2c_Finished.hex"),
                include_str!("../../../testdata/packets_dtls/007_s2c_Ack.hex"),
                include_str!("../../../testdata/packets_dtls/008_s2c_AppData_reply.hex"),
            ]
            .map(unhex)
            .into(),
        }
    }

    /// What the captured server answers an application record with.
    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    const SERVER_REPLY: &[u8] = b"I hear you fa shizzle!";

    /// The key the captured server's leaf carries.
    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    fn captured_pin() -> SafeStrategy<PinOrSelfSigned, DerCert> {
        SafeStrategy::new(PinOrSelfSigned::pinned(PinnedPubkeyOwned::ed25519([
            0x23, 0xaa, 0x4d, 0x60, 0x50, 0xe0, 0x13, 0xd3, 0x3a, 0xed, 0xab, 0xf6, 0xa9, 0xcc,
            0x4a, 0xfe, 0xd7, 0x4d, 0x2f, 0xd2, 0x5b, 0x1a, 0x10, 0x05, 0xef, 0x5a, 0x41, 0x25,
            0xce, 0x1b, 0x53, 0x78,
        ])))
    }

    /// The client's half is fixed by the RNG and the client random, so the
    /// capture replays.
    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    fn captured_handshake(
        machine: &mut OneHashAtATime,
    ) -> Result<DtlsClient<Aes128GcmSha256, OneHashAtATime>, DtlsClientError<()>> {
        captured_handshake_verified_by::<RustCrypto>(machine)
    }

    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    fn captured_handshake_verified_by<B: VerifiesOn<OneHashAtATime>>(
        machine: &mut OneHashAtATime,
    ) -> Result<DtlsClient<Aes128GcmSha256, OneHashAtATime>, DtlsClientError<()>> {
        captured_handshake_on::<B, crate::backends::rustcrypto::X25519Group>(machine)
    }

    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    fn captured_handshake_on<B: VerifiesOn<OneHashAtATime>, X: KxGroup<OneHashAtATime>>(
        machine: &mut OneHashAtATime,
    ) -> Result<DtlsClient<Aes128GcmSha256, OneHashAtATime>, DtlsClientError<()>> {
        let mut transport = captured_transport();
        let mut flight_buf = [0u8; 4096];
        let mut reasm_buf = [0u8; 4096];
        DtlsClient::<Aes128GcmSha256, _>::connect::<_, _, B, _, DerCert, X, 4>(
            &mut transport,
            machine,
            &captured_pin(),
            None,
            None,
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        )
    }

    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    #[test]
    fn a_machine_failure_in_certificate_verify_is_not_a_bad_signature() {
        let mut machine = OneHashAtATime::default();
        assert!(matches!(
            captured_handshake_verified_by::<MachineFaults<RustCrypto>>(&mut machine),
            Err(DtlsClientError::Machine)
        ));
        assert!(!machine.open);
        assert_eq!(machine.keys_imported, machine.keys_destroyed);
    }

    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    #[test]
    fn x25519_on_the_machine_gives_every_secret_back() {
        type OnMachine = crate::backends::CryptoHalX25519Group;
        let mut machine = OneHashAtATime::default();
        let mut client = captured_handshake_on::<RustCrypto, OnMachine>(&mut machine)
            .ok()
            .unwrap();
        client.discard(&mut machine);
        assert_eq!((machine.secrets_generated, machine.secrets_agreed), (1, 1));

        let calls = machine.calls;
        for fail_at in 1..=calls {
            let mut machine = OneHashAtATime {
                fail_at,
                ..OneHashAtATime::default()
            };
            assert!(captured_handshake_on::<RustCrypto, OnMachine>(&mut machine).is_err());
            assert!(machine.holds_no_secret(), "call {fail_at}");
        }
        for fail_key_exchange_at in 1..=2 {
            let mut machine = OneHashAtATime {
                fail_key_exchange_at,
                ..OneHashAtATime::default()
            };
            assert!(matches!(
                captured_handshake_on::<RustCrypto, OnMachine>(&mut machine),
                Err(DtlsClientError::Machine)
            ));
            assert!(
                machine.holds_no_secret(),
                "key exchange {fail_key_exchange_at}"
            );
            assert!(!machine.open);
        }
    }

    #[cfg(feature = "cipher-aes")]
    #[test]
    fn a_handshake_abandoned_after_the_server_hello_has_agreed_its_secret() {
        let mut machine = OneHashAtATime::default();
        retry_then_silence_on::<crate::backends::CryptoHalX25519Group>(&mut machine);
        assert_eq!((machine.secrets_generated, machine.secrets_agreed), (1, 1));
        assert!(machine.holds_no_secret());
    }

    #[cfg(feature = "cipher-aes")]
    #[test]
    fn a_server_that_never_answers_gets_the_secret_given_back() {
        let mut transport = RecordingTransport {
            inbound: std::collections::VecDeque::new(),
            sent: Vec::new(),
        };
        let strategy = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::self_signed());
        let mut flight_buf = [0u8; 2048];
        let mut reasm_buf = [0u8; 2048];
        let mut machine = OneHashAtATime::default();
        let res = DtlsClient::<Aes128GcmSha256, _>::connect::<
            _,
            _,
            RustCrypto,
            _,
            DerCert,
            crate::backends::CryptoHalX25519Group,
            4,
        >(
            &mut transport,
            &mut machine,
            &strategy,
            None,
            None,
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        );
        assert!(matches!(res, Err(DtlsClientError::Timeout)));
        assert_eq!(
            (machine.secrets_generated, machine.secrets_discarded),
            (1, 1)
        );
    }

    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    #[test]
    fn a_failure_of_any_machine_call_in_a_full_handshake_releases_the_hash() {
        let mut machine = OneHashAtATime::default();
        let mut client = captured_handshake(&mut machine).ok().unwrap();
        // The hash of the first ClientHello, then the transcript.
        assert_eq!(machine.opened, 2);
        assert!(!machine.open);
        // The connected client holds its two application keys; the two of
        // the handshake went before those arrived.
        assert_eq!((machine.keys_imported, machine.keys_destroyed), (4, 2));
        assert_eq!(machine.most_keys_held, 2);
        client.discard(&mut machine);
        assert_eq!(machine.keys_destroyed, 4);

        let calls = machine.calls;
        for fail_at in 1..=calls {
            let mut machine = OneHashAtATime {
                fail_at,
                ..OneHashAtATime::default()
            };
            assert!(
                matches!(
                    captured_handshake(&mut machine),
                    Err(DtlsClientError::KeySchedule)
                ),
                "call {fail_at}"
            );
            assert!(!machine.open, "call {fail_at} left a hash open");
            assert_eq!(
                machine.keys_imported, machine.keys_destroyed,
                "call {fail_at}"
            );
        }
    }

    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    #[test]
    fn a_refused_key_in_a_full_handshake_releases_the_hash_and_the_keys_held() {
        for refuse_key_at in 1..=4 {
            let mut machine = OneHashAtATime {
                refuse_key_at,
                ..OneHashAtATime::default()
            };
            assert!(
                matches!(
                    captured_handshake(&mut machine),
                    Err(DtlsClientError::KeySchedule)
                ),
                "key {refuse_key_at}"
            );
            assert!(!machine.open, "key {refuse_key_at} left a hash open");
            assert_eq!(
                machine.keys_imported, machine.keys_destroyed,
                "key {refuse_key_at}"
            );
        }
    }

    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    #[test]
    fn a_failed_record_in_a_full_handshake_releases_the_hash_and_its_key() {
        // The four records of the server's flight, the client Finished and
        // its ACK.
        for fail_record_at in 1..=6 {
            let mut machine = OneHashAtATime {
                fail_record_at,
                ..OneHashAtATime::default()
            };
            let failed = captured_handshake(&mut machine).err();
            // A record the machine will not open is dropped like a forged
            // one; a record it will not seal is the machine's failure.
            if fail_record_at > 4 {
                assert!(
                    matches!(failed, Some(DtlsClientError::Machine)),
                    "record {fail_record_at}"
                );
            } else {
                assert!(failed.is_some(), "record {fail_record_at}");
            }
            assert!(!machine.open, "record {fail_record_at} left a hash open");
            assert_eq!(machine.keys_imported, machine.keys_destroyed);
        }
    }

    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    #[test]
    fn a_connected_client_reports_a_record_its_machine_cannot_seal() {
        let mut machine = OneHashAtATime::default();
        let mut client = captured_handshake(&mut machine).ok().unwrap();
        machine.fail_record_at = machine.records + 1;
        let mut transport = captured_transport();
        let mut out = [0u8; 64];
        assert!(matches!(
            client.send(&mut transport, &mut machine, b"ping", &mut out),
            Err(DtlsClientError::Machine)
        ));
        client.discard(&mut machine);
        assert_eq!(machine.keys_imported, machine.keys_destroyed);
    }

    /// The transcript is finished on the server Finished, so every later
    /// call is a key derivation and the machine has no hash open for it.
    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    #[test]
    fn the_hash_is_released_before_the_client_finished_is_built() {
        let mut machine = OneHashAtATime::default();
        assert!(captured_handshake(&mut machine).is_ok());
        assert!(machine.since_release > 0);
        assert_eq!(machine.hashing_since_release, 0);
    }

    #[cfg(all(
        feature = "cipher-aes",
        not(feature = "rsa"),
        not(feature = "ecdsa-certs")
    ))]
    #[test]
    fn an_open_stream_keeps_a_lent_machine_for_its_records() {
        let mut machine = OneHashAtATime::default();
        let mut flight_buf = [0u8; 4096];
        let mut reasm_buf = [0u8; 4096];
        let mut stream = DtlsStream::<_, Lent>::connect_on::<_, _, 4>(
            &mut machine,
            captured_transport(),
            &captured_pin(),
            None,
            None,
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        )
        .expect("the captured handshake completes");
        let mut out = [0u8; 64];
        stream.send(b"ping", &mut out).expect("the record is sent");
        let mut reply = [0u8; 64];
        let len = stream
            .recv(&mut reply)
            .expect("the reply is opened")
            .expect("a reply arrived");
        assert_eq!(&reply[..len], SERVER_REPLY);
        // The stream's type names the borrow, so the machine is read after it.
        drop(stream);
        assert_eq!(machine.opened, 2);
        assert!(!machine.open);
        // The four records of the server's flight, the client Finished, its
        // ACK and the application record; then the server's ACK and reply.
        assert_eq!(machine.records, 9);
        assert_eq!((machine.keys_imported, machine.keys_destroyed), (4, 4));
        assert_eq!(machine.most_keys_held, 2);
    }

    #[cfg(feature = "cipher-aes")]
    #[test]
    fn the_stream_gives_a_lent_machine_back() {
        let mut machine = OneHashAtATime::default();
        let strategy = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::self_signed());
        let mut flight_buf = [0u8; 2048];
        let mut reasm_buf = [0u8; 2048];
        let res = DtlsStream::<_, Lent>::connect_on::<_, _, 4>(
            &mut machine,
            retry_transport(),
            &strategy,
            None,
            None,
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        );
        // The stream's type names the borrow, so it ends with the result.
        let timed_out = matches!(res, Err(DtlsClientError::Timeout));
        drop(res);
        assert!(timed_out);
        assert_eq!(machine.opened, 2);
        assert!(!machine.open);
    }

    #[cfg(feature = "cipher-aes")]
    #[test]
    fn a_retry_holds_one_hash_at_a_time_and_releases_it() {
        let mut machine = OneHashAtATime::default();
        assert!(matches!(
            retry_then_silence(&mut machine),
            DtlsClientError::Timeout
        ));
        // The hash of the first ClientHello, then the transcript.
        assert_eq!(machine.opened, 2);
        assert!(!machine.open);

        let calls = machine.calls;
        assert!(calls > 10, "{calls} calls");
        for fail_at in 1..=calls {
            let mut machine = OneHashAtATime {
                fail_at,
                ..OneHashAtATime::default()
            };
            assert!(
                matches!(
                    retry_then_silence(&mut machine),
                    DtlsClientError::KeySchedule
                ),
                "call {fail_at}"
            );
            assert!(!machine.open, "call {fail_at} left a hash open");
        }
    }

    /// A duplicated epoch-3 application record must be delivered once and then
    /// dropped by the anti-replay window (RFC 9147 §4.5.1), even though its AEAD
    /// tag verifies on the replay.
    #[cfg(feature = "cipher-aes")]
    #[test]
    fn recv_delivers_once_then_drops_replay() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::RustCrypto;
        use crate::newtype::Secret;
        use zeroize::Zeroizing;

        let s_ap = Secret::new(Zeroizing::new([0x5au8; 32]));
        let mut client = DtlsClient::<Suite, RustCrypto> {
            client_app: EpochKeys::<Suite, RustCrypto>::derive(
                &mut RustCrypto,
                &Secret::new(Zeroizing::new([0xc1u8; 32])),
            )
            .unwrap(),
            server_app: EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &s_ap).unwrap(),
            send_seq: 0,
            recv_hint: 0,
            server_replay: ReplayWindow::new(),
            fin_flight: [0u8; 128],
            fin_flight_len: 0,
            fin_resends_left: 0,
            recv_cid_len: 0,
            send_cid: [0u8; MAX_CID_LEN],
            send_cid_len: 0,
            recv_stash: [0u8; MAX_DATAGRAM],
            recv_stash_len: 0,
            peer_record_limit: None,
        };

        // Seal one epoch-3 record with the server's app keys, then feed it twice.
        let sealer = EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &s_ap).unwrap();
        let mut rec = [0u8; 128];
        let sealed = sealer
            .seal(
                &mut RustCrypto,
                SealHeader {
                    epoch: 3,
                    seq: 0,
                    seq_len: SeqNumLen::Two,
                    cid: None,
                },
                b"payload",
                CT_APPLICATION_DATA,
                &mut rec,
            )
            .unwrap()
            .to_vec();
        let mut transport = QueueTransport {
            inbound: [sealed.clone(), sealed].into(),
        };

        let mut buf = [0u8; 64];
        assert_eq!(
            client
                .recv(&mut transport, &mut RustCrypto, &mut buf)
                .unwrap(),
            Some(7)
        );
        assert_eq!(&buf[..7], b"payload");
        // Second copy authenticates but is a replay → dropped; the queue then
        // drains to a timeout (`Ok(None)`).
        assert_eq!(
            client
                .recv(&mut transport, &mut RustCrypto, &mut buf)
                .unwrap(),
            None
        );
    }

    /// A payload whose TLSInnerPlaintext exceeds the peer's advertised
    /// record_size_limit (RFC 8449) is refused before sending.
    #[cfg(feature = "cipher-aes")]
    #[test]
    fn send_refuses_payload_over_peer_record_limit() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::RustCrypto;
        use crate::newtype::Secret;
        use zeroize::Zeroizing;

        let key = Secret::new(Zeroizing::new([0x3cu8; 32]));
        let mut client = DtlsClient::<Suite, RustCrypto> {
            client_app: EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &key).unwrap(),
            server_app: EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &key).unwrap(),
            send_seq: 0,
            recv_hint: 0,
            server_replay: ReplayWindow::new(),
            fin_flight: [0u8; 128],
            fin_flight_len: 0,
            fin_resends_left: 0,
            recv_cid_len: 0,
            send_cid: [0u8; MAX_CID_LEN],
            send_cid_len: 0,
            recv_stash: [0u8; MAX_DATAGRAM],
            recv_stash_len: 0,
            peer_record_limit: Some(16),
        };
        let mut transport = QueueTransport {
            inbound: Default::default(),
        };
        let mut out = [0u8; 128];
        // 15 payload + 1 content-type byte == the 16-byte limit: allowed.
        assert!(
            client
                .send(&mut transport, &mut RustCrypto, &[0u8; 15], &mut out)
                .is_ok()
        );
        // 16 payload + 1 == 17 > 16: refused before sealing.
        assert_eq!(
            client.send(&mut transport, &mut RustCrypto, &[0u8; 16], &mut out),
            Err(DtlsClientError::RecordSizeLimit)
        );
    }

    /// A transport that reports an error for a datagram it did transmit.
    #[cfg(feature = "cipher-aes")]
    struct SentThenFailedTransport;

    #[cfg(feature = "cipher-aes")]
    impl DatagramTransport for SentThenFailedTransport {
        type Error = ();
        fn send(&mut self, _datagram: &[u8]) -> Result<(), ()> {
            Err(())
        }
        fn recv(&mut self, _buf: &mut [u8]) -> Result<Option<usize>, ()> {
            Ok(None)
        }
    }

    /// A send the transport reports as failed still spends its sequence
    /// number, so the next record is sealed under a fresh nonce.
    #[cfg(feature = "cipher-aes")]
    #[test]
    fn a_failed_send_spends_its_sequence_number() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::RustCrypto;
        use crate::newtype::Secret;
        use zeroize::Zeroizing;

        let key = Secret::new(Zeroizing::new([0x3cu8; 32]));
        let mut client = DtlsClient::<Suite, RustCrypto> {
            client_app: EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &key).unwrap(),
            server_app: EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &key).unwrap(),
            send_seq: 0,
            recv_hint: 0,
            server_replay: ReplayWindow::new(),
            fin_flight: [0u8; 128],
            fin_flight_len: 0,
            fin_resends_left: 0,
            recv_cid_len: 0,
            send_cid: [0u8; MAX_CID_LEN],
            send_cid_len: 0,
            recv_stash: [0u8; MAX_DATAGRAM],
            recv_stash_len: 0,
            peer_record_limit: None,
        };
        let mut out = [0u8; 128];
        assert_eq!(
            client.send(
                &mut SentThenFailedTransport,
                &mut RustCrypto,
                b"first",
                &mut out
            ),
            Err(DtlsClientError::Transport(()))
        );
        assert_eq!(client.send_seq, 1);
    }

    /// A control record coalesced before application data in one datagram must
    /// not hide it, and two application records in one datagram must both be
    /// delivered (the second from the stash), never dropped (RFC 9147 §4.3).
    #[cfg(feature = "cipher-aes")]
    #[test]
    fn recv_processes_records_coalesced_in_one_datagram() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::RustCrypto;
        use crate::newtype::Secret;
        use zeroize::Zeroizing;

        let s_ap = Secret::new(Zeroizing::new([0x5au8; 32]));
        let mut client = DtlsClient::<Suite, RustCrypto> {
            client_app: EpochKeys::<Suite, RustCrypto>::derive(
                &mut RustCrypto,
                &Secret::new(Zeroizing::new([0xc1u8; 32])),
            )
            .unwrap(),
            server_app: EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &s_ap).unwrap(),
            send_seq: 0,
            recv_hint: 0,
            server_replay: ReplayWindow::new(),
            fin_flight: [0u8; 128],
            fin_flight_len: 0,
            fin_resends_left: 0,
            recv_cid_len: 0,
            send_cid: [0u8; MAX_CID_LEN],
            send_cid_len: 0,
            recv_stash: [0u8; MAX_DATAGRAM],
            recv_stash_len: 0,
            peer_record_limit: None,
        };

        let sealer = EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &s_ap).unwrap();
        let seal = |seq: u64, ct: u8, payload: &[u8]| {
            let mut rec = [0u8; 128];
            sealer
                .seal(
                    &mut RustCrypto,
                    SealHeader {
                        epoch: 3,
                        seq,
                        seq_len: SeqNumLen::Two,
                        cid: None,
                    },
                    payload,
                    ct,
                    &mut rec,
                )
                .unwrap()
                .to_vec()
        };

        // Datagram A: an ACK (control) ahead of application data.
        let mut dgram_a = seal(0, CT_ACK, b"ack");
        dgram_a.extend_from_slice(&seal(1, CT_APPLICATION_DATA, b"first"));
        // Datagram B: two application records coalesced.
        let mut dgram_b = seal(2, CT_APPLICATION_DATA, b"second");
        dgram_b.extend_from_slice(&seal(3, CT_APPLICATION_DATA, b"third"));

        let mut transport = QueueTransport {
            inbound: [dgram_a, dgram_b].into(),
        };

        let mut buf = [0u8; 64];
        assert_eq!(
            client
                .recv(&mut transport, &mut RustCrypto, &mut buf)
                .unwrap(),
            Some(5)
        );
        assert_eq!(&buf[..5], b"first");
        assert_eq!(
            client
                .recv(&mut transport, &mut RustCrypto, &mut buf)
                .unwrap(),
            Some(6)
        );
        assert_eq!(&buf[..6], b"second");
        assert_eq!(
            client
                .recv(&mut transport, &mut RustCrypto, &mut buf)
                .unwrap(),
            Some(5)
        );
        assert_eq!(&buf[..5], b"third");
        assert_eq!(
            client
                .recv(&mut transport, &mut RustCrypto, &mut buf)
                .unwrap(),
            None
        );
    }

    #[cfg(feature = "cipher-aes")]
    #[test]
    fn epoch2_ack_covers_real_seqs_dedups_and_exceeds_eight() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::RustCrypto;
        use crate::dtls::ack::{MAX_ACK_BODY_LEN, parse_ack};
        use crate::newtype::Secret;
        use zeroize::Zeroizing;

        let s_hs = Secret::new(Zeroizing::new([0x7bu8; 32]));
        let server_keys = EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &s_hs).unwrap();

        // Ten epoch-2 records (seq 0..=9, past the old ACK cap of 8) coalesced into
        // one datagram, then a retransmit of seq 3 appended.
        let mut datagram: Vec<u8> = Vec::new();
        for seq in (0..10).chain(core::iter::once(3)) {
            let mut rec = [0u8; 64];
            let sealed = server_keys
                .seal(
                    &mut RustCrypto,
                    SealHeader {
                        epoch: 2,
                        seq,
                        seq_len: SeqNumLen::Two,
                        cid: None,
                    },
                    b"x",
                    CT_ACK,
                    &mut rec,
                )
                .unwrap();
            datagram.extend_from_slice(sealed);
        }

        let mut reasm = Reassembler::<MAX_FLIGHT_MSGS, MAX_MSG_FRAGS>::new();
        let mut reasm_buf = [0u8; 512];
        let mut next_seq = 0u64;
        let mut acked = 0u128;
        feed_epoch2_records::<Suite, RustCrypto, ()>(
            &mut RustCrypto,
            &server_keys,
            0,
            &mut datagram,
            &mut reasm,
            &mut reasm_buf,
            &mut next_seq,
            &mut acked,
        )
        .unwrap();

        // Every distinct seq acknowledged by its real number; the retransmit of 3
        // folds into the same bit (no inflation, no cap at 8).
        assert_eq!(acked, 0b11_1111_1111);
        let mut ack_body = [0u8; MAX_ACK_BODY_LEN];
        let n = write_ack_bitmap(2, acked, &mut ack_body).unwrap();
        let records: heapless::Vec<(u64, u64), 16> = parse_ack(&ack_body[..n]).unwrap().collect();
        assert_eq!(records.len(), 10);
        assert_eq!(records[9], (2, 9));
    }

    /// A transport that reports `n` receive timeouts before finally delivering a
    /// reply, counting every send so a test can assert the retransmit behaviour.
    struct FlakyTransport {
        sent: usize,
        timeouts_before_reply: usize,
        reply: Vec<u8>,
    }

    impl DatagramTransport for FlakyTransport {
        type Error = ();
        fn send(&mut self, _datagram: &[u8]) -> Result<(), ()> {
            self.sent += 1;
            Ok(())
        }
        fn recv(&mut self, buf: &mut [u8]) -> Result<Option<usize>, ()> {
            if self.timeouts_before_reply > 0 {
                self.timeouts_before_reply -= 1;
                return Ok(None);
            }
            buf[..self.reply.len()].copy_from_slice(&self.reply);
            Ok(Some(self.reply.len()))
        }
    }

    #[test]
    fn flight_is_retransmitted_until_the_reply_arrives() {
        let mut t = FlakyTransport {
            sent: 0,
            timeouts_before_reply: 2,
            reply: vec![1, 2, 3],
        };
        let mut buf = [0u8; 8];
        let n = send_flight_await_reply(&mut t, b"flight", &mut buf, MAX_FLIGHT_ATTEMPTS).unwrap();
        assert_eq!(&buf[..n], &[1, 2, 3]);
        assert_eq!(t.sent, 3, "1 initial send + 2 retransmits after 2 timeouts");
    }

    #[test]
    fn flight_gives_up_after_max_attempts() {
        let mut t = FlakyTransport {
            sent: 0,
            timeouts_before_reply: usize::MAX,
            reply: vec![],
        };
        let mut buf = [0u8; 8];
        let err = send_flight_await_reply(&mut t, b"flight", &mut buf, MAX_FLIGHT_ATTEMPTS);
        assert_eq!(err, Err(DtlsClientError::Timeout));
        assert_eq!(t.sent, MAX_FLIGHT_ATTEMPTS as usize);
    }

    /// Wraps a transport and silently drops the first `drop_sends` outbound
    /// datagrams, simulating early-flight loss on the wire.
    struct DropFirstSends<T> {
        inner: T,
        drop_sends: usize,
    }

    impl<T: DatagramTransport> DatagramTransport for DropFirstSends<T> {
        type Error = T::Error;
        fn send(&mut self, datagram: &[u8]) -> Result<(), T::Error> {
            if self.drop_sends > 0 {
                self.drop_sends -= 1;
                return Ok(());
            }
            self.inner.send(datagram)
        }
        fn recv(&mut self, buf: &mut [u8]) -> Result<Option<usize>, T::Error> {
            self.inner.recv(buf)
        }
    }

    /// The handshake still completes when the first ClientHello datagram is lost:
    /// the client retransmits CH1 after the receive timeout. Uses a short socket
    /// timeout so the single retransmit is quick. Same server contract as
    /// [`live_client_round_trips_app_data`].
    #[cfg(feature = "cipher-aes")]
    #[test]
    #[ignore = "needs a live DTLS 1.3 server (set KRABITLS_DTLS_PORT)"]
    fn live_handshake_survives_first_flight_loss() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::PinnedPubkeyOwned;
        #[cfg(feature = "cipher-aes")]
        use crate::backends::{DerCert, PinOrSelfSigned, RustCrypto};
        use crate::traits::verify_strategy::SafeStrategy;

        let port: u16 = std::env::var("KRABITLS_DTLS_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(800)))
            .unwrap();
        let mut transport = DropFirstSends {
            inner: UdpTransport::new(sock),
            drop_sends: 1,
        };

        let pin = PinnedPubkeyOwned::ed25519([
            0x23, 0xaa, 0x4d, 0x60, 0x50, 0xe0, 0x13, 0xd3, 0x3a, 0xed, 0xab, 0xf6, 0xa9, 0xcc,
            0x4a, 0xfe, 0xd7, 0x4d, 0x2f, 0xd2, 0x5b, 0x1a, 0x10, 0x05, 0xef, 0x5a, 0x41, 0x25,
            0xce, 0x1b, 0x53, 0x78,
        ]);
        let strategy = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::pinned(pin));

        let mut flight_buf = [0u8; 4096];
        let mut reasm_buf = [0u8; 4096];
        let mut client = DtlsClient::<Suite, _>::connect::<
            _,
            _,
            RustCrypto,
            _,
            DerCert,
            crate::backends::rustcrypto::X25519Group,
            4,
        >(
            &mut transport,
            &mut RustCrypto,
            &strategy,
            None,
            None,
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        )
        .expect("handshake completes despite the dropped CH1");

        let mut out = [0u8; 128];
        client
            .send(
                &mut transport,
                &mut RustCrypto,
                b"hello from krabitls",
                &mut out,
            )
            .expect("app data sends");
    }

    /// Drops the first inbound epoch-2 (unified-header) datagram, returning a
    /// timeout instead, to exercise the encrypted-flight retransmit.
    struct DropFirstEpoch2Recv<T> {
        inner: T,
        armed: bool,
    }

    impl<T: DatagramTransport> DatagramTransport for DropFirstEpoch2Recv<T> {
        type Error = T::Error;
        fn send(&mut self, datagram: &[u8]) -> Result<(), T::Error> {
            self.inner.send(datagram)
        }
        fn recv(&mut self, buf: &mut [u8]) -> Result<Option<usize>, T::Error> {
            let got = self.inner.recv(buf)?;
            if self.armed
                && matches!(got, Some(n) if n > 0)
                && buf.first().is_some_and(|&b| is_ciphertext_record(b))
            {
                self.armed = false;
                return Ok(None); // simulate the epoch-2 datagram being lost
            }
            Ok(got)
        }
    }

    /// A datagram of the encrypted epoch-2 flight is lost; the client retransmits
    /// CH2 on the receive timeout and still completes the handshake (RFC 9147
    /// §5.8). Set `KRABITLS_DTLS_ADDR=host:port`.
    #[cfg(feature = "cipher-aes")]
    #[test]
    #[ignore = "needs a live DTLS 1.3 server (set KRABITLS_DTLS_ADDR=host:port)"]
    fn live_handshake_recovers_from_epoch2_flight_loss() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::{DerCert, PinOrSelfSigned, RustCrypto};
        use crate::traits::verify_strategy::SafeStrategy;

        let addr = std::env::var("KRABITLS_DTLS_ADDR").unwrap();
        let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
        sock.connect(&*addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(800)))
            .unwrap();
        let mut transport = DropFirstEpoch2Recv {
            inner: UdpTransport::new(sock),
            armed: true,
        };
        let strategy = SafeStrategy::<_, DerCert>::new(PinOrSelfSigned::self_signed());

        let mut flight_buf = [0u8; 4096];
        let mut reasm_buf = [0u8; 4096];
        DtlsClient::<Suite, _>::connect::<
            _,
            _,
            RustCrypto,
            _,
            DerCert,
            crate::backends::rustcrypto::X25519Group,
            4,
        >(
            &mut transport,
            &mut RustCrypto,
            &strategy,
            None,
            None,
            &mut FixedRng(0x42),
            &[0x77u8; 32],
            &mut flight_buf,
            &mut reasm_buf,
        )
        .expect("handshake completes despite the dropped epoch-2 datagram");
    }

    /// Records every outbound datagram and serves queued inbound ones.
    struct RecordingTransport {
        inbound: std::collections::VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
    }

    impl DatagramTransport for RecordingTransport {
        type Error = ();
        fn send(&mut self, datagram: &[u8]) -> Result<(), ()> {
            self.sent.push(datagram.to_vec());
            Ok(())
        }
        fn recv(&mut self, buf: &mut [u8]) -> Result<Option<usize>, ()> {
            match self.inbound.pop_front() {
                Some(d) => {
                    buf[..d.len()].copy_from_slice(&d);
                    Ok(Some(d.len()))
                }
                None => Ok(None),
            }
        }
    }

    /// A retransmitted epoch-2 server flight (recognised by the record's epoch
    /// bits, no decrypt) makes `recv` resend the buffered Finished before going on
    /// to deliver the real application record (RFC 9147 §5.8).
    #[cfg(feature = "cipher-aes")]
    #[test]
    fn recv_resends_finished_on_server_flight_retransmit() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::RustCrypto;
        use crate::newtype::Secret;
        use zeroize::Zeroizing;

        let s_ap = Secret::new(Zeroizing::new([0x5au8; 32]));
        let mut fin_flight = [0u8; 128];
        fin_flight[..3].copy_from_slice(b"FIN");
        let mut client = DtlsClient::<Suite, RustCrypto> {
            client_app: EpochKeys::<Suite, RustCrypto>::derive(
                &mut RustCrypto,
                &Secret::new(Zeroizing::new([0xc1u8; 32])),
            )
            .unwrap(),
            server_app: EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &s_ap).unwrap(),
            send_seq: 0,
            recv_hint: 0,
            server_replay: ReplayWindow::new(),
            fin_flight,
            fin_flight_len: 3,
            fin_resends_left: MAX_FLIGHT_ATTEMPTS,
            recv_cid_len: 0,
            send_cid: [0u8; MAX_CID_LEN],
            send_cid_len: 0,
            recv_stash: [0u8; MAX_DATAGRAM],
            recv_stash_len: 0,
            peer_record_limit: None,
        };

        // Seal a real epoch-3 application record to deliver after the retransmit.
        let sealer = EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &s_ap).unwrap();
        let mut rec = [0u8; 128];
        let app = sealer
            .seal(
                &mut RustCrypto,
                SealHeader {
                    epoch: 3,
                    seq: 0,
                    seq_len: SeqNumLen::Two,
                    cid: None,
                },
                b"data",
                CT_APPLICATION_DATA,
                &mut rec,
            )
            .unwrap()
            .to_vec();
        // A one-byte datagram whose unified header marks epoch 2 (0x20 | 0b10).
        let mut transport = RecordingTransport {
            inbound: [vec![0x22u8], app].into(),
            sent: Vec::new(),
        };

        let mut buf = [0u8; 64];
        assert_eq!(
            client
                .recv(&mut transport, &mut RustCrypto, &mut buf)
                .unwrap(),
            Some(4)
        );
        assert_eq!(&buf[..4], b"data");
        // The Finished was resent exactly once, in response to the epoch-2 record.
        assert_eq!(transport.sent, vec![b"FIN".to_vec()]);
    }
}
