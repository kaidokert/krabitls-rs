//! TLS 1.3 key-schedule helpers on top of the
//! [`Machine`](crate::traits::Machine) trait.
//!
//! Trait definitions (`Machine`, `HkdfExpandError`)
//! live in [`crate::traits::hkdf`]. This module owns the TLS-1.3-specific
//! key-schedule layer: `early_secret`, `handshake_secret`, `derive_secret`,
//! `traffic_keys`, `application_traffic_secrets`, `finished_mac`, the
//! `TranscriptHash` running-hash wrapper, the `hkdf_expand_label`
//! encoder, and the `HkdfLabelError` enum.

use crate::newtype::{AeadIv, Secret, TranscriptDigest, ZeroBuf};
use krabi_crypto_hal::State;
use krabi_crypto_hal::alg::Sha256;

use crate::traits::{HkdfBackendError, HkdfExpandError, Machine};

/// Maximum size of the encoded `HkdfLabel` struct in TLS 1.3.
///
/// `HkdfLabel = uint16 length || opaque label<7..255> || opaque context<0..255>`.
/// All TLS 1.3 labels are short (longest is `"derived"` or `"finished"`, both
/// under 16 chars after the `"tls13 "` prefix), and the context is at most a
/// 32-byte transcript hash. 64 bytes is a comfortable upper bound that fits
/// every standard label.
const HKDF_LABEL_MAX: usize = 64;

/// Errors while encoding a TLS 1.3 `HkdfLabel`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, thiserror::Error)]
pub enum HkdfLabelError {
    /// The requested output length does not fit in the `uint16 length` field.
    #[error("HKDF-Label length field overflowed")]
    OutputTooLong,
    /// `"tls13 " || label` does not fit in the TLS vector's `u8` length field.
    #[error("HKDF label exceeds the u8 length field")]
    LabelTooLong,
    /// The context does not fit in the TLS vector's `u8` length field.
    #[error("HKDF context exceeds the u8 length field")]
    ContextTooLong,
    /// The encoded label exceeds krabitls's fixed scratch buffer.
    #[error("encoded HKDF label exceeds the scratch buffer")]
    EncodedTooLong,
    /// The HKDF backend rejected the requested output length.
    #[error("HKDF backend rejected the requested output length")]
    Expand(#[from] HkdfExpandError),
    /// The transcript hash or HKDF extract backend failed.
    #[error(transparent)]
    Backend(#[from] HkdfBackendError),
    /// The machine did not take a record key: it has no slot for it, or
    /// does not run the suite's AEAD.
    #[error("the machine refused the record key")]
    KeyRefused,
}

impl From<heapless::CapacityError> for HkdfLabelError {
    fn from(_: heapless::CapacityError) -> Self {
        HkdfLabelError::EncodedTooLong
    }
}

/// TLS 1.3 label prefix (RFC 8446 §7.1).
const TLS13_LABEL_PREFIX: &[u8] = b"tls13 ";
/// DTLS 1.3 label prefix (RFC 9147 §5.9) — note: `"dtls13"` with no trailing
/// space, unlike TLS's `"tls13 "`.
#[cfg(feature = "dtls")]
const DTLS13_LABEL_PREFIX: &[u8] = b"dtls13";

/// `HKDF-Expand-Label(secret, label, context, len)` per RFC 8446 §7.1, using the
/// TLS 1.3 `"tls13 "` label prefix.
pub(crate) fn hkdf_expand_label<H: Machine>(
    machine: &mut H,
    secret: &[u8; 32],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), HkdfLabelError> {
    hkdf_expand_label_prefixed(machine, TLS13_LABEL_PREFIX, secret, label, context, out)
}

/// DTLS 1.3 counterpart of [`hkdf_expand_label`], using the `"dtls13"` label
/// prefix (RFC 9147 §5.9). Every derived secret in the DTLS key schedule differs
/// from TLS solely because of this prefix.
#[cfg(feature = "dtls")]
pub(crate) fn dtls_expand_label<H: Machine>(
    machine: &mut H,
    secret: &[u8; 32],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), HkdfLabelError> {
    hkdf_expand_label_prefixed(machine, DTLS13_LABEL_PREFIX, secret, label, context, out)
}

fn hkdf_expand_label_prefixed<H: Machine>(
    machine: &mut H,
    prefix: &[u8],
    secret: &[u8; 32],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), HkdfLabelError> {
    if out.len() > u16::MAX as usize {
        return Err(HkdfLabelError::OutputTooLong);
    }
    let label_total = prefix.len() + label.len();
    if label_total > u8::MAX as usize {
        return Err(HkdfLabelError::LabelTooLong);
    }
    if context.len() > u8::MAX as usize {
        return Err(HkdfLabelError::ContextTooLong);
    }

    let mut info: heapless::Vec<u8, HKDF_LABEL_MAX> = heapless::Vec::new();
    let output_len = (out.len() as u16).to_be_bytes();
    crate::bytecopy::push_bytes(&mut info, &output_len)?;
    let label_len = [label_total as u8];
    crate::bytecopy::push_bytes(&mut info, &label_len)?;
    crate::bytecopy::push_bytes(&mut info, prefix)?;
    crate::bytecopy::push_bytes(&mut info, label)?;
    let context_len = [context.len() as u8];
    crate::bytecopy::push_bytes(&mut info, &context_len)?;
    crate::bytecopy::push_bytes(&mut info, context)?;

    machine
        .expand(secret, &info, out)
        .map_err(HkdfExpandError::from)?;
    Ok(())
}

/// `Derive-Secret(secret, label, transcript_hash)` per RFC 8446 §7.1.
pub(crate) fn derive_secret<H: Machine>(
    machine: &mut H,
    secret: &Secret,
    label: &[u8],
    transcript_hash: &TranscriptDigest,
) -> Result<Secret, HkdfLabelError> {
    // `ZeroBuf` wipes the stack buffer when the binding goes out of scope
    // (covers the `?` early-return path too); it's then moved into the
    // returned `Secret`, which zeroes on its own drop.
    let mut out = ZeroBuf::<32>::new([0; 32]);
    hkdf_expand_label(
        machine,
        secret.as_bytes(),
        label,
        transcript_hash.as_bytes(),
        &mut out[..],
    )?;
    Ok(Secret::new(out))
}

/// `SHA-256("")` — the empty-transcript hash used by `Derive-Secret(., x, "")`.
pub(crate) const EMPTY_TRANSCRIPT_HASH: TranscriptDigest = TranscriptDigest::new([
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
]);

/// `HKDF-Extract(salt, ikm)`.
pub(crate) fn extract<H: Machine>(
    machine: &mut H,
    salt: &[u8],
    ikm: &[u8],
) -> Result<ZeroBuf<32>, HkdfBackendError> {
    let mut prk = ZeroBuf::<32>::new([0; 32]);
    machine.extract(salt, ikm, &mut prk)?;
    Ok(prk)
}

/// Running SHA-256 over the TLS 1.3 handshake transcript, held as a hash
/// state of machine `H`.
///
/// Every method takes the machine the transcript was started on. Hand a
/// transcript that is no longer needed to [`discard`](Self::discard), so a
/// machine that keeps the state in a slot can free it.
pub struct TranscriptHash<H: Machine> {
    state: State<Sha256, H::State>,
}

impl<H: Machine> TranscriptHash<H> {
    /// Start with an empty transcript.
    pub fn new(machine: &mut H) -> Result<Self, TranscriptError> {
        Ok(Self {
            state: machine.init().map_err(HkdfBackendError::from)?,
        })
    }

    /// Feed a complete TLS record (5-byte record header + handshake-message
    /// body). The transcript hash covers only the handshake-message bytes per
    /// RFC 8446 §4.4.1, so the 5-byte header is stripped internally.
    ///
    /// Uses the record header's declared `length` to decide how many body
    /// bytes to hash. A caller-supplied buffer holding a complete record
    /// followed by trailing bytes (e.g. the start of the next record on a
    /// buffered socket read) will hash only the declared `length` bytes;
    /// silently absorbing the trailing tail would diverge the transcript
    /// from the peer's.
    ///
    /// Returns `Err(TranscriptError::RecordTooShort)` if `record.len() < 5`
    /// or if `record.len() < 5 + declared_length`.
    pub fn update_record(&mut self, machine: &mut H, record: &[u8]) -> Result<(), TranscriptError> {
        if record.len() < 5 {
            return Err(TranscriptError::RecordTooShort);
        }
        let body_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let end = 5usize
            .checked_add(body_len)
            .ok_or(TranscriptError::RecordTooShort)?;
        if record.len() < end {
            return Err(TranscriptError::RecordTooShort);
        }
        self.update(machine, &record[5..end])
    }

    /// Feed raw handshake-message bytes that have no TLS record header.
    /// Use this for inner handshake messages recovered from decrypted records
    /// (EncryptedExtensions / Certificate / CertificateVerify / Finished).
    pub fn update(&mut self, machine: &mut H, msg: &[u8]) -> Result<(), TranscriptError> {
        machine
            .update(&mut self.state, msg)
            .map_err(HkdfBackendError::from)?;
        Ok(())
    }

    /// The transcript hash at the current point. The transcript stays open.
    pub fn snapshot(&self, machine: &mut H) -> Result<TranscriptDigest, TranscriptError> {
        let mut digest = [0u8; 32];
        machine
            .snapshot(&self.state, &mut digest)
            .map_err(HkdfBackendError::from)?;
        Ok(TranscriptDigest::new(digest))
    }

    /// The hash of everything fed, ending the transcript. For a machine
    /// this is cheaper than a snapshot followed by a discard.
    pub fn finish(self, machine: &mut H) -> Result<TranscriptDigest, TranscriptError> {
        let mut digest = [0u8; 32];
        machine
            .finalize(self.state, &mut digest)
            .map_err(HkdfBackendError::from)?;
        Ok(TranscriptDigest::new(digest))
    }

    /// Release the hash state. A failure to release is not reported: the
    /// transcript is abandoned either way.
    pub fn discard(self, machine: &mut H) {
        let _ = machine.discard_state(self.state);
    }
}

/// Errors returnable by `TranscriptHash::update_record`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, thiserror::Error)]
pub enum TranscriptError {
    /// `update_record` was called with a slice shorter than the 5-byte TLS
    /// record header — almost always a caller bug (wrong slice end).
    #[error("record slice is shorter than the 5-byte TLS record header")]
    RecordTooShort,
    /// The transcript hash backend failed.
    #[error(transparent)]
    Backend(#[from] HkdfBackendError),
}

/// `early_secret` for no-PSK: `HKDF-Extract(salt=00..00, IKM=00..00)`. RFC 8446 §7.1.
pub(crate) fn early_secret<H: Machine>(machine: &mut H) -> Result<Secret, HkdfLabelError> {
    let zeros = [0u8; 32];
    Ok(Secret::new(extract(machine, &zeros, &zeros)?))
}

/// `handshake_secret = HKDF-Extract(Derive-Secret(early_secret, "derived", H("")), DHE)`.
///
/// `dhe` is the (EC)DHE / KEM shared secret used as the HKDF-Extract IKM: the
/// 32-byte X25519 secret, or the 64-byte `ML-KEM ss || X25519 ss` concatenation
/// under `feature = "mlkem"`. HKDF-Extract accepts any-length IKM, so the slice
/// type stays uniform across both.
///
/// Returns `Err(HkdfLabelError)` only if the underlying
/// [`hkdf_expand_label`] rejects the inputs, which is statically
/// unreachable for the fixed TLS 1.3 labels this function uses — but
/// the error is propagated rather than `expect`-ed so the public API
/// stays uniformly fallible.
pub(crate) fn handshake_secret<H: Machine>(
    machine: &mut H,
    dhe: &[u8],
) -> Result<Secret, HkdfLabelError> {
    debug_assert!(
        dhe.len() == 32 || dhe.len() == 64,
        "dhe must be the 32-byte X25519 secret or the 64-byte ML-KEM||X25519 concatenation"
    );
    let early = early_secret(machine)?;
    let salt = derive_secret(machine, &early, b"derived", &EMPTY_TRANSCRIPT_HASH)?;
    Ok(Secret::new(extract(machine, salt.as_bytes(), dhe)?))
}

/// `(client_handshake_traffic_secret, server_handshake_traffic_secret)` from
/// `handshake_secret` and `transcript_hash(ClientHello || ServerHello)`.
pub(crate) fn handshake_traffic_secrets<H: Machine>(
    machine: &mut H,
    hs: &Secret,
    transcript_hash_ch_sh: &TranscriptDigest,
) -> Result<(Secret, Secret), HkdfLabelError> {
    Ok((
        derive_secret(machine, hs, b"c hs traffic", transcript_hash_ch_sh)?,
        derive_secret(machine, hs, b"s hs traffic", transcript_hash_ch_sh)?,
    ))
}

/// Derive the `(key, iv)` pair for this suite's AEAD from a traffic secret
/// (RFC 8446 §7.3). `N` is the suite's key length in bytes (16 for AES-128-GCM,
/// 32 for ChaCha20-Poly1305); IV is always 12 bytes. Callers wrap `key` in
/// the suite's key newtype.
pub(crate) fn traffic_keys<H: Machine, const N: usize>(
    machine: &mut H,
    traffic_secret: &Secret,
) -> Result<(ZeroBuf<N>, AeadIv), HkdfLabelError> {
    // Wrap the temp stack buffers so they auto-zero when the bindings
    // go out of scope (covers the `?` error-return paths too).
    let mut key = ZeroBuf::<N>::new([0; N]);
    let mut iv = ZeroBuf::<12>::new([0; 12]);
    hkdf_expand_label(
        machine,
        traffic_secret.as_bytes(),
        b"key",
        &[],
        &mut key[..],
    )?;
    hkdf_expand_label(machine, traffic_secret.as_bytes(), b"iv", &[], &mut iv[..])?;
    Ok((key, AeadIv::new(iv)))
}

/// Derive the DTLS 1.3 record-number-encryption key (RFC 9147 §5.9) from a
/// traffic secret: `sn_key = HKDF-Expand-Label(secret, "sn", "", key_length)`.
/// `N` matches the AEAD key length (16 for AES-128, 32 for ChaCha20), since the
/// mask is produced by that suite's primitive keyed with `sn_key`.
#[cfg(feature = "dtls")]
pub(crate) fn sn_key<H: Machine, const N: usize>(
    machine: &mut H,
    traffic_secret: &Secret,
) -> Result<ZeroBuf<N>, HkdfLabelError> {
    let mut key = ZeroBuf::<N>::new([0; N]);
    dtls_expand_label(machine, traffic_secret.as_bytes(), b"sn", &[], &mut key[..])?;
    Ok(key)
}

/// DTLS 1.3 `Derive-Secret` — the `"dtls13"`-prefixed counterpart of
/// [`derive_secret`].
#[cfg(feature = "dtls")]
pub(crate) fn dtls_derive_secret<H: Machine>(
    machine: &mut H,
    secret: &Secret,
    label: &[u8],
    transcript_hash: &TranscriptDigest,
) -> Result<Secret, HkdfLabelError> {
    let mut out = ZeroBuf::<32>::new([0; 32]);
    dtls_expand_label(
        machine,
        secret.as_bytes(),
        label,
        transcript_hash.as_bytes(),
        &mut out[..],
    )?;
    Ok(Secret::new(out))
}

/// DTLS 1.3 handshake secret — the `"dtls13"`-prefixed counterpart of
/// [`handshake_secret`]. `early_secret` is prefix-independent (a bare
/// HKDF-Extract), so only the `"derived"` step changes.
#[cfg(feature = "dtls")]
pub(crate) fn dtls_handshake_secret<H: Machine>(
    machine: &mut H,
    dhe: &[u8],
) -> Result<Secret, HkdfLabelError> {
    let early = early_secret(machine)?;
    let salt = dtls_derive_secret(machine, &early, b"derived", &EMPTY_TRANSCRIPT_HASH)?;
    Ok(Secret::new(extract(machine, salt.as_bytes(), dhe)?))
}

/// DTLS 1.3 handshake traffic secrets — the `"dtls13"`-prefixed counterpart of
/// [`handshake_traffic_secrets`].
#[cfg(feature = "dtls")]
pub(crate) fn dtls_handshake_traffic_secrets<H: Machine>(
    machine: &mut H,
    hs: &Secret,
    transcript_hash_ch_sh: &TranscriptDigest,
) -> Result<(Secret, Secret), HkdfLabelError> {
    Ok((
        dtls_derive_secret(machine, hs, b"c hs traffic", transcript_hash_ch_sh)?,
        dtls_derive_secret(machine, hs, b"s hs traffic", transcript_hash_ch_sh)?,
    ))
}

/// DTLS 1.3 AEAD `(key, iv)` — the `"dtls13"`-prefixed counterpart of
/// [`traffic_keys`].
#[cfg(feature = "dtls")]
pub(crate) fn dtls_traffic_keys<H: Machine, const N: usize>(
    machine: &mut H,
    traffic_secret: &Secret,
) -> Result<(ZeroBuf<N>, AeadIv), HkdfLabelError> {
    let mut key = ZeroBuf::<N>::new([0; N]);
    let mut iv = ZeroBuf::<12>::new([0; 12]);
    dtls_expand_label(
        machine,
        traffic_secret.as_bytes(),
        b"key",
        &[],
        &mut key[..],
    )?;
    dtls_expand_label(machine, traffic_secret.as_bytes(), b"iv", &[], &mut iv[..])?;
    Ok((key, AeadIv::new(iv)))
}

/// DTLS 1.3 Finished verify-data — the `"dtls13"`-prefixed counterpart of
/// [`finished_mac`].
#[cfg(feature = "dtls")]
pub(crate) fn dtls_finished_mac<H: Machine>(
    machine: &mut H,
    traffic_secret: &Secret,
    transcript_hash: &TranscriptDigest,
) -> Result<ZeroBuf<32>, HkdfLabelError> {
    let mut finished_key = ZeroBuf::<32>::new([0; 32]);
    dtls_expand_label(
        machine,
        traffic_secret.as_bytes(),
        b"finished",
        &[],
        &mut finished_key[..],
    )?;
    Ok(extract(
        machine,
        &finished_key[..],
        transcript_hash.as_bytes(),
    )?)
}

/// DTLS 1.3 master secret — the `"dtls13"`-prefixed counterpart of
/// [`master_secret`].
#[cfg(feature = "dtls")]
pub(crate) fn dtls_master_secret<H: Machine>(
    machine: &mut H,
    handshake_secret: &Secret,
) -> Result<Secret, HkdfLabelError> {
    let salt = dtls_derive_secret(
        machine,
        handshake_secret,
        b"derived",
        &EMPTY_TRANSCRIPT_HASH,
    )?;
    Ok(Secret::new(extract(machine, salt.as_bytes(), &[0u8; 32])?))
}

/// DTLS 1.3 application traffic secrets — the `"dtls13"`-prefixed counterpart of
/// [`application_traffic_secrets`].
#[cfg(feature = "dtls")]
pub(crate) fn dtls_application_traffic_secrets<H: Machine>(
    machine: &mut H,
    master_secret: &Secret,
    transcript_hash_through_server_finished: &TranscriptDigest,
) -> Result<(Secret, Secret), HkdfLabelError> {
    Ok((
        dtls_derive_secret(
            machine,
            master_secret,
            b"c ap traffic",
            transcript_hash_through_server_finished,
        )?,
        dtls_derive_secret(
            machine,
            master_secret,
            b"s ap traffic",
            transcript_hash_through_server_finished,
        )?,
    ))
}

/// `master_secret = HKDF-Extract(Derive-Secret(handshake_secret, "derived", H("")), 0_hash)`
/// per RFC 8446 §7.1.
pub(crate) fn master_secret<H: Machine>(
    machine: &mut H,
    handshake_secret: &Secret,
) -> Result<Secret, HkdfLabelError> {
    let salt = derive_secret(
        machine,
        handshake_secret,
        b"derived",
        &EMPTY_TRANSCRIPT_HASH,
    )?;
    Ok(Secret::new(extract(machine, salt.as_bytes(), &[0u8; 32])?))
}

/// `(client_application_traffic_secret_0, server_application_traffic_secret_0)`
/// from `master_secret` and `transcript_hash(CH..server Finished)` (RFC 8446 §7.1).
///
/// Note: the transcript hash here ends at the *server's* Finished — the
/// client's own Finished does NOT enter the app-traffic-secret derivation.
pub(crate) fn application_traffic_secrets<H: Machine>(
    machine: &mut H,
    master_secret: &Secret,
    transcript_hash_through_server_finished: &TranscriptDigest,
) -> Result<(Secret, Secret), HkdfLabelError> {
    Ok((
        derive_secret(
            machine,
            master_secret,
            b"c ap traffic",
            transcript_hash_through_server_finished,
        )?,
        derive_secret(
            machine,
            master_secret,
            b"s ap traffic",
            transcript_hash_through_server_finished,
        )?,
    ))
}

/// `application_traffic_secret_{N+1} = HKDF-Expand-Label(secret, "traffic upd", "", Hash.length)`
/// — the post-handshake key-update derivation (RFC 8446 §7.2). Empty context.
pub(crate) fn next_application_traffic_secret<H: Machine>(
    machine: &mut H,
    secret: &Secret,
) -> Result<Secret, HkdfLabelError> {
    let mut out = ZeroBuf::<32>::new([0; 32]);
    hkdf_expand_label(
        machine,
        secret.as_bytes(),
        b"traffic upd",
        &[],
        &mut out[..],
    )?;
    Ok(Secret::new(out))
}

/// Finished MAC: HMAC-SHA256 keyed by `finished_key` over the running
/// transcript hash. Used for both server and client Finished verify_data —
/// the only thing that changes is which traffic secret you derive
/// `finished_key` from.
///
/// Returns the 32-byte MAC wrapped in `ZeroBuf` (= `Zeroizing<[u8; 32]>`).
/// The MAC isn't a long-term secret but it's derived from the
/// `finished_key` and shouldn't linger on the stack after consumption.
pub(crate) fn finished_mac<H: Machine>(
    machine: &mut H,
    traffic_secret: &Secret,
    transcript_hash: &TranscriptDigest,
) -> Result<ZeroBuf<32>, HkdfLabelError> {
    let mut finished_key = ZeroBuf::<32>::new([0; 32]);
    hkdf_expand_label(
        machine,
        traffic_secret.as_bytes(),
        b"finished",
        &[],
        &mut finished_key[..],
    )?;
    // HKDF-Extract(salt, IKM) == HMAC(salt, IKM) under SHA-256.
    Ok(extract(
        machine,
        &finished_key[..],
        transcript_hash.as_bytes(),
    )?)
}
