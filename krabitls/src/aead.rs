//! TLS 1.3 record-layer encrypt / decrypt.

use crate::newtype::{AeadIv, ZeroBuf};
use crate::traits::{AeadError, Machine};
#[cfg(any(feature = "cipher-aes", feature = "chacha20"))]
use krabi_crypto_hal::AeadParams;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// Per-record AEAD nonce: `iv` XOR `seq` (8-byte sequence number,
/// big-endian, left-padded). RFC 8446 §5.3.
pub(crate) fn aead_nonce(iv: &AeadIv, seq: u64) -> ZeroBuf<12> {
    let seq_be = seq.to_be_bytes();
    let mut nonce = ZeroBuf::<12>::new(*iv.as_bytes());
    for (n, s) in nonce[4..12].iter_mut().zip(seq_be) {
        *n ^= s;
    }
    nonce
}

/// On `Ok(ct_len)`, the inner plaintext occupies `record[5..5 + ct_len]`.
/// On `Err`, the plaintext region is zeroed.
fn decrypt_record_inplace_with<F>(
    record: &mut [u8],
    iv: &AeadIv,
    seq: u64,
    aead_decrypt: F,
) -> Result<usize, DecryptError>
where
    F: FnOnce(&[u8; 12], &[u8], &mut [u8], &[u8; 16]) -> Result<(), AeadError>,
{
    if record.len() < 5 {
        return Err(DecryptError::Truncated);
    }
    let content_type = record[0];
    if content_type != crate::consts::CT_APPLICATION_DATA {
        return Err(DecryptError::UnexpectedContentType(content_type));
    }
    let legacy_version = u16::from_be_bytes([record[1], record[2]]);
    if legacy_version != crate::consts::LEGACY_VERSION {
        return Err(DecryptError::UnexpectedLegacyVersion(legacy_version));
    }
    let body_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if body_len > TLS_CIPHERTEXT_MAX {
        return Err(DecryptError::RecordTooLarge);
    }
    if record.len() < 5 + body_len {
        return Err(DecryptError::Truncated);
    }
    if record.len() != 5 + body_len {
        return Err(DecryptError::TrailingBytes);
    }
    if body_len < 16 {
        return Err(DecryptError::Truncated);
    }
    let ct_len = body_len - 16;

    let (header, body) = record.split_at_mut(5);
    let (ciphertext, tag_slice) = body.split_at_mut(ct_len);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(tag_slice);

    let nonce = aead_nonce(iv, seq);
    let aad: &[u8] = header;
    match aead_decrypt(&nonce, aad, ciphertext, &tag) {
        Ok(()) => Ok(ct_len),
        Err(_) => {
            ciphertext.zeroize();
            Err(DecryptError::AeadFailed)
        }
    }
}

/// Split TLS 1.3 inner plaintext into content and content type.
///
/// The trailing-zero padding (RFC 8446 §5.4) is meant to hide the true
/// payload length from a network observer. A naive `while end > 0 &&
/// inner[end - 1] == 0` scan short-circuits at the first non-zero from the
/// end, so its run-time leaks the exact padding length — physically
/// defeating the padding. We iterate every byte of `inner` unconditionally
/// and use `subtle`'s conditional-select primitives to remember the
/// position of the most recent non-zero byte without branching on its
/// value.
///
/// The post-loop bounds and emptiness checks branch on the final
/// content_type-position, but that value is the public protocol-level
/// outcome (record-too-large / empty-record), not the padding length.
pub(crate) fn split_inner_plaintext(inner: &[u8]) -> Result<(&[u8], u8), DecryptError> {
    // Upfront DoS / overflow guard. Without this a public caller could
    // hand in a multi-GB slice and force a full unconditional scan, and
    // the `(i + 1) as u32` cast below would wrap on `inner.len() > u32::MAX`
    // — silently breaking the bounds check.
    if inner.len() > TLS_CIPHERTEXT_MAX {
        return Err(DecryptError::RecordTooLarge);
    }

    // u32 so `conditional_select` works on a small type even when usize is 64-bit
    // on the host; inner.len() is now bounded by `TLS_CIPHERTEXT_MAX`, well
    // under 2^32.
    let mut last_nonzero_plus_one: u32 = 0;
    let mut content_type: u8 = 0;
    for (i, &b) in inner.iter().enumerate() {
        let is_nonzero = !b.ct_eq(&0u8);
        last_nonzero_plus_one =
            u32::conditional_select(&last_nonzero_plus_one, &((i + 1) as u32), is_nonzero);
        content_type = u8::conditional_select(&content_type, &b, is_nonzero);
    }

    let end = last_nonzero_plus_one as usize;
    if end == 0 {
        return Err(DecryptError::EmptyInnerPlaintext);
    }
    if end - 1 > TLS_PLAINTEXT_MAX {
        return Err(DecryptError::RecordTooLarge);
    }
    Ok((&inner[..end - 1], content_type))
}

fn encrypt_record_with<'a, F>(
    content: &[u8],
    content_type: u8,
    iv: &AeadIv,
    seq: u64,
    out_buf: &'a mut [u8],
    aead_encrypt: F,
) -> Result<&'a [u8], EncryptError>
where
    F: FnOnce(&[u8; 12], &[u8], &mut [u8]) -> Result<[u8; 16], AeadError>,
{
    // RFC 8446 §5.1: TLSPlaintext.length cap (separate from the §5.2 cap below).
    if content.len() > TLS_PLAINTEXT_MAX {
        return Err(EncryptError::RecordTooLarge);
    }
    let inner_len = content
        .len()
        .checked_add(1)
        .ok_or(EncryptError::RecordTooLarge)?;
    let cipher_body_len = inner_len
        .checked_add(AEAD_TAG_LEN)
        .ok_or(EncryptError::RecordTooLarge)?;
    let total_len = cipher_body_len
        .checked_add(5)
        .ok_or(EncryptError::RecordTooLarge)?;
    // TLSCiphertext.length cap (RFC 8446 §5.2): the encrypted body
    // (inner_plaintext || tag) must fit in 2^14 + 256 bytes.
    if cipher_body_len > TLS_CIPHERTEXT_MAX {
        return Err(EncryptError::RecordTooLarge);
    }
    if out_buf.len() < total_len {
        return Err(EncryptError::BufferTooSmall {
            needed: total_len,
            got: out_buf.len(),
        });
    }

    // u16 cast safe given the cap above.
    let legacy = crate::consts::LEGACY_VERSION.to_be_bytes();
    let body_len_be = (cipher_body_len as u16).to_be_bytes();
    let aad: [u8; 5] = [
        crate::consts::CT_APPLICATION_DATA,
        legacy[0],
        legacy[1],
        body_len_be[0],
        body_len_be[1],
    ];
    out_buf[..5].copy_from_slice(&aad);

    out_buf[5..5 + content.len()].copy_from_slice(content);
    out_buf[5 + content.len()] = content_type;

    let nonce = aead_nonce(iv, seq);
    let tag = match aead_encrypt(&nonce, &aad, &mut out_buf[5..5 + inner_len]) {
        Ok(tag) => tag,
        Err(_) => {
            // A machine that fails may leave the plaintext where it was.
            out_buf[5..5 + inner_len].zeroize();
            return Err(EncryptError::AeadFailed);
        }
    };
    out_buf[5 + inner_len..5 + inner_len + AEAD_TAG_LEN].copy_from_slice(&tag);

    Ok(&out_buf[..total_len])
}

const AEAD_TAG_LEN: usize = 16;

mod sealed {
    pub trait Sealed {}
}

/// TLS 1.3 cipher suite marker. Sealed.
///
/// The record AEAD runs on the connection's [`Machine`], which holds each
/// traffic key from the moment it is derived until it is destroyed.
pub trait CipherSuite: sealed::Sealed + Sized {
    type KeyBytes: zeroize::Zeroize;

    /// Machine `H`'s key for this suite's AEAD.
    type Key<H: Machine>;

    /// Hand the traffic key to the machine.
    fn import<H: Machine>(
        machine: &mut H,
        raw: &Self::KeyBytes,
    ) -> Result<Self::Key<H>, krabi_crypto_hal::ErrorKind>;

    /// Encrypt `buf` in place and return the tag.
    fn seal<H: Machine>(
        machine: &mut H,
        key: &Self::Key<H>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; 16], AeadError>;

    /// Check `tag` and decrypt `buf` in place.
    fn open<H: Machine>(
        machine: &mut H,
        key: &Self::Key<H>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError>;

    /// Give the key up. A failure to release it is not reported: nothing
    /// the caller does next depends on it.
    fn destroy<H: Machine>(machine: &mut H, key: Self::Key<H>);

    fn derive_keys<H: Machine>(
        machine: &mut H,
        traffic_secret: &crate::newtype::Secret,
    ) -> Result<RecordKeys<Self, H>, crate::hkdf::HkdfLabelError>;
}

macro_rules! suite {
    ($(#[$doc:meta])* $name:ident, $alg:ident, $key_len:literal) => {
        $(#[$doc])*
        pub struct $name;
        impl sealed::Sealed for $name {}
        impl CipherSuite for $name {
            type KeyBytes = [u8; $key_len];
            type Key<H: Machine> = krabi_crypto_hal::Key<
                krabi_crypto_hal::alg::$alg,
                <H as AeadParams<krabi_crypto_hal::alg::$alg>>::Key,
            >;
            fn import<H: Machine>(
                machine: &mut H,
                raw: &Self::KeyBytes,
            ) -> Result<Self::Key<H>, krabi_crypto_hal::ErrorKind> {
                machine
                    .import_key(raw)
                    .map_err(|e| krabi_crypto_hal::Error::kind(&e))
            }
            fn seal<H: Machine>(
                machine: &mut H,
                key: &Self::Key<H>,
                nonce: &[u8; 12],
                aad: &[u8],
                buf: &mut [u8],
            ) -> Result<[u8; 16], AeadError> {
                let mut tag = [0u8; 16];
                machine
                    .seal(key, nonce, aad, buf, &mut tag)
                    .map(|()| tag)
                    .map_err(|_| AeadError)
            }
            fn open<H: Machine>(
                machine: &mut H,
                key: &Self::Key<H>,
                nonce: &[u8; 12],
                aad: &[u8],
                buf: &mut [u8],
                tag: &[u8; 16],
            ) -> Result<(), AeadError> {
                machine
                    .open(key, nonce, aad, buf, tag)
                    .map_err(|_| AeadError)
            }
            fn destroy<H: Machine>(machine: &mut H, key: Self::Key<H>) {
                let _ = machine.destroy_key(key);
            }
            fn derive_keys<H: Machine>(
                machine: &mut H,
                traffic_secret: &crate::newtype::Secret,
            ) -> Result<RecordKeys<Self, H>, crate::hkdf::HkdfLabelError> {
                let (key, iv) = crate::hkdf::traffic_keys::<_, $key_len>(machine, traffic_secret)?;
                RecordKeys::import(machine, &*key, iv)
            }
        }
    };
}

#[cfg(feature = "cipher-aes")]
suite!(
    /// `TLS_AES_128_GCM_SHA256` (`0x1301`).
    Aes128GcmSha256,
    Aes128Gcm,
    16
);

#[cfg(feature = "chacha20")]
suite!(
    /// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
    ChaCha20Poly1305Sha256,
    ChaCha20Poly1305,
    32
);

/// One direction's record protection: the machine's key and the IV.
///
/// The key belongs to machine `H`, which may hold it in a slot, so a
/// `RecordKeys` is handed back with [`destroy`](Self::destroy) and never
/// just dropped.
pub struct RecordKeys<S: CipherSuite, H: Machine = crate::backends::RustCrypto> {
    pub(crate) key: S::Key<H>,
    pub iv: AeadIv,
}

impl<S: CipherSuite, H: Machine> RecordKeys<S, H> {
    pub fn derive(
        machine: &mut H,
        traffic_secret: &crate::newtype::Secret,
    ) -> Result<Self, crate::hkdf::HkdfLabelError> {
        S::derive_keys(machine, traffic_secret)
    }

    /// Hand `raw` to the machine and pair its key with `iv`.
    pub(crate) fn import(
        machine: &mut H,
        raw: &S::KeyBytes,
        iv: AeadIv,
    ) -> Result<Self, crate::hkdf::HkdfLabelError> {
        let key = S::import(machine, raw).map_err(|_| crate::hkdf::HkdfLabelError::KeyRefused)?;
        Ok(Self { key, iv })
    }

    /// Give the key back to the machine.
    pub fn destroy(self, machine: &mut H) {
        S::destroy(machine, self.key);
    }

    pub fn decrypt_record_inplace(
        &self,
        machine: &mut H,
        record: &mut [u8],
        seq: u64,
    ) -> Result<usize, DecryptError> {
        decrypt_record_inplace_with(record, &self.iv, seq, |nonce, aad, pt, tag| {
            S::open(machine, &self.key, nonce, aad, pt, tag)
        })
    }

    /// Encrypt one inner plaintext into an `application_data` record.
    pub fn encrypt_record<'a>(
        &self,
        machine: &mut H,
        content: &[u8],
        content_type: u8,
        seq: u64,
        out_buf: &'a mut [u8],
    ) -> Result<&'a [u8], EncryptError> {
        encrypt_record_with(
            content,
            content_type,
            &self.iv,
            seq,
            out_buf,
            |nonce, aad, buf| S::seal(machine, &self.key, nonce, aad, buf),
        )
    }

    /// AEAD-seal `buf` in place under an explicit `aad`, returning the tag. The
    /// DTLS record layer (RFC 9147) builds its own unified-header AAD, so it
    /// drives the cipher directly rather than through the TLS-shaped
    /// [`encrypt_record`](Self::encrypt_record); `seq` is the epoch-local
    /// record sequence number.
    #[cfg(feature = "dtls")]
    pub(crate) fn seal_in_place(
        &self,
        machine: &mut H,
        aad: &[u8],
        seq: u64,
        buf: &mut [u8],
    ) -> Result<[u8; 16], AeadError> {
        S::seal(machine, &self.key, &aead_nonce(&self.iv, seq), aad, buf)
    }

    /// AEAD-open `buf` in place under an explicit `aad`. DTLS counterpart of
    /// [`seal_in_place`](Self::seal_in_place).
    #[cfg(feature = "dtls")]
    pub(crate) fn open_in_place(
        &self,
        machine: &mut H,
        aad: &[u8],
        seq: u64,
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        S::open(
            machine,
            &self.key,
            &aead_nonce(&self.iv, seq),
            aad,
            buf,
            tag,
        )
    }
}

/// TLS 1.3 `TLSPlaintext.length` cap (RFC 8446 §5.1 / §5.4): the
/// inner-plaintext content (before the `content_type` byte and any
/// zero padding) must not exceed `2^14` bytes.
const TLS_PLAINTEXT_MAX: usize = 1 << 14;

/// TLS 1.3 `TLSCiphertext.length` cap (RFC 8446 §5.2): the encrypted body
/// (inner plaintext + AEAD tag) must not exceed `2^14 + 256` bytes.
const TLS_CIPHERTEXT_MAX: usize = (1 << 14) + 256;

#[derive(Debug, PartialEq, Eq, Clone, Copy, thiserror::Error)]
pub enum EncryptError {
    /// `out_buf` cannot fit the resulting record.
    #[error("encrypt output buffer too small (needed {needed}, got {got})")]
    BufferTooSmall { needed: usize, got: usize },
    /// Plaintext is too large to fit in a single TLS 1.3 record. Hits
    /// either the `TLSPlaintext.length` cap (`2^14`, RFC 8446 §5.1) or
    /// the `TLSCiphertext.length` cap (`2^14 + 256`, §5.2). Caller must
    /// split across multiple records.
    #[error("plaintext exceeds the TLS 1.3 record-size cap")]
    RecordTooLarge,
    /// The machine could not seal the record.
    #[error("the machine could not seal the record")]
    AeadFailed,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy, thiserror::Error)]
pub enum DecryptError {
    /// Record shorter than its declared length, or shorter than `5 + tag_len`.
    #[error("record shorter than its declared length or AEAD tag")]
    Truncated,
    /// Record size exceeds spec (RFC 8446 §5.1 / §5.2 / §5.4).
    #[error("record exceeds the TLS 1.3 record-size cap")]
    RecordTooLarge,
    /// Bytes left in `record` after the declared `5 + body_len`. Almost
    /// always means the caller handed in more than one TLS record at once.
    #[error("bytes left after the declared record body")]
    TrailingBytes,
    /// Record `content_type` wasn't `application_data` (23).
    #[error("record content_type was 0x{0:02x}, expected application_data (23)")]
    UnexpectedContentType(u8),
    /// Record `legacy_version` wasn't 0x0303.
    #[error("record legacy_version was 0x{0:04x}, expected 0x0303")]
    UnexpectedLegacyVersion(u16),
    /// `plaintext_buf` cannot fit the ciphertext (= plaintext length).
    #[error("plaintext buffer too small (needed {needed}, got {got})")]
    BufferTooSmall { needed: usize, got: usize },
    /// AEAD tag verification failed.
    #[error("AEAD tag verification failed")]
    AeadFailed,
    /// `TLSInnerPlaintext` was all zeros — has no `content_type` byte.
    #[error("inner plaintext was all zeros")]
    EmptyInnerPlaintext,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::backends::RustCrypto;
    use crate::newtype::{AeadIv, ZeroBuf};
    use crate::test_machine::OneHashAtATime;

    /// Compile-time default cipher. Tests and other call sites that need
    /// "some concrete cipher" (and are not exercising AES- or ChaCha-specific
    /// wire behavior) refer to this alias rather than naming a specific
    /// suite. Resolves to whichever cipher feature is enabled. Test-only.
    #[cfg(feature = "cipher-aes")]
    pub(crate) type DefaultCipher = Aes128GcmSha256;
    #[cfg(all(not(feature = "cipher-aes"), feature = "chacha20"))]
    pub(crate) type DefaultCipher = ChaCha20Poly1305Sha256;

    mod no_cipher {
        use super::*;

        /// Test-only suite whose AEAD does nothing.
        pub struct NoCipher;

        impl sealed::Sealed for NoCipher {}

        impl CipherSuite for NoCipher {
            type KeyBytes = [u8; 16];
            type Key<H: Machine> = ();
            fn import<H: Machine>(
                _: &mut H,
                _: &[u8; 16],
            ) -> Result<(), krabi_crypto_hal::ErrorKind> {
                Ok(())
            }
            fn destroy<H: Machine>(_: &mut H, _: ()) {}
            fn seal<H: Machine>(
                _: &mut H,
                _: &(),
                _: &[u8; 12],
                _: &[u8],
                _: &mut [u8],
            ) -> Result<[u8; 16], AeadError> {
                Ok([0; 16])
            }
            fn open<H: Machine>(
                _: &mut H,
                _: &(),
                _: &[u8; 12],
                _: &[u8],
                _: &mut [u8],
                _: &[u8; 16],
            ) -> Result<(), AeadError> {
                Ok(())
            }
            fn derive_keys<H: Machine>(
                machine: &mut H,
                traffic_secret: &crate::newtype::Secret,
            ) -> Result<RecordKeys<Self, H>, crate::hkdf::HkdfLabelError> {
                let (_, iv) = crate::hkdf::traffic_keys::<_, 16>(machine, traffic_secret)?;
                Ok(RecordKeys { key: (), iv })
            }
        }
    }

    pub(crate) use no_cipher::NoCipher;

    fn decrypt_record_with<'a, F>(
        record: &[u8],
        iv: &AeadIv,
        seq: u64,
        plaintext_buf: &'a mut [u8],
        aead_decrypt: F,
    ) -> Result<&'a [u8], DecryptError>
    where
        F: FnOnce(&[u8; 12], &[u8], &mut [u8], &[u8; 16]) -> Result<(), AeadError>,
    {
        if record.len() < 5 {
            return Err(DecryptError::Truncated);
        }
        let content_type = record[0];
        if content_type != crate::consts::CT_APPLICATION_DATA {
            return Err(DecryptError::UnexpectedContentType(content_type));
        }
        let legacy_version = u16::from_be_bytes([record[1], record[2]]);
        if legacy_version != crate::consts::LEGACY_VERSION {
            return Err(DecryptError::UnexpectedLegacyVersion(legacy_version));
        }
        let body_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        // RFC 8446 §5.2 caps TLSCiphertext.length at 2^14 + 256. Symmetric with
        // the encrypt path's `TLS_CIPHERTEXT_MAX` enforcement.
        if body_len > TLS_CIPHERTEXT_MAX {
            return Err(DecryptError::RecordTooLarge);
        }
        if record.len() < 5 + body_len {
            return Err(DecryptError::Truncated);
        }
        if record.len() != 5 + body_len {
            return Err(DecryptError::TrailingBytes);
        }

        if body_len < 16 {
            return Err(DecryptError::Truncated);
        }
        let ct_len = body_len - 16;
        let body = &record[5..5 + body_len];
        let (ciphertext, tag_slice) = body.split_at(ct_len);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(tag_slice);

        if plaintext_buf.len() < ct_len {
            return Err(DecryptError::BufferTooSmall {
                needed: ct_len,
                got: plaintext_buf.len(),
            });
        }
        let plaintext = &mut plaintext_buf[..ct_len];
        plaintext.copy_from_slice(ciphertext);

        let nonce = aead_nonce(iv, seq);
        let aad = &record[..5];
        match aead_decrypt(&nonce, aad, plaintext, &tag) {
            Ok(()) => Ok(plaintext),
            Err(_) => {
                // Defensive zeroize: AEADs may have written partial plaintext before tag check failed.
                plaintext.zeroize();
                Err(DecryptError::AeadFailed)
            }
        }
    }

    impl<S: CipherSuite> RecordKeys<S, RustCrypto> {
        /// Decrypt one `application_data` record under this suite's AEAD.
        pub(crate) fn decrypt_record<'a>(
            &self,
            record: &[u8],
            seq: u64,
            plaintext_buf: &'a mut [u8],
        ) -> Result<&'a [u8], DecryptError> {
            decrypt_record_with(
                record,
                &self.iv,
                seq,
                plaintext_buf,
                |nonce, aad, pt, tag| S::open(&mut RustCrypto, &self.key, nonce, aad, pt, tag),
            )
        }
    }

    /// Decrypt one TLS 1.3 application_data-wrapped record.
    ///
    /// On `Ok` the returned slice is `TLSInnerPlaintext`; call
    /// [`split_inner_plaintext`] to peel off the content_type byte and padding.
    pub(crate) fn decrypt_record<'a, S: CipherSuite>(
        record: &[u8],
        key: &zeroize::Zeroizing<S::KeyBytes>,
        iv: &AeadIv,
        seq: u64,
        plaintext_buf: &'a mut [u8],
    ) -> Result<&'a [u8], DecryptError> {
        let key = S::import(&mut RustCrypto, key).unwrap();
        decrypt_record_with(record, iv, seq, plaintext_buf, |nonce, aad, pt, tag| {
            S::open(&mut RustCrypto, &key, nonce, aad, pt, tag)
        })
    }

    pub(crate) fn encrypt_record<'a, S: CipherSuite>(
        content: &[u8],
        content_type: u8,
        key: &zeroize::Zeroizing<S::KeyBytes>,
        iv: &AeadIv,
        seq: u64,
        out_buf: &'a mut [u8],
    ) -> Result<&'a [u8], EncryptError> {
        let key = S::import(&mut RustCrypto, key).unwrap();
        encrypt_record_with(
            content,
            content_type,
            iv,
            seq,
            out_buf,
            |nonce, aad, buf| S::seal(&mut RustCrypto, &key, nonce, aad, buf),
        )
    }

    #[test]
    fn split_no_padding() {
        let inner = b"hello\x17";
        let (content, ct) = split_inner_plaintext(inner).unwrap();
        assert_eq!(content, b"hello");
        assert_eq!(ct, 0x17);
    }

    #[test]
    fn split_strips_trailing_zeros() {
        let inner = b"hello\x17\x00\x00\x00";
        let (content, ct) = split_inner_plaintext(inner).unwrap();
        assert_eq!(content, b"hello");
        assert_eq!(ct, 0x17);
    }

    #[test]
    fn split_empty_inner_rejected() {
        assert_eq!(
            split_inner_plaintext(&[]),
            Err(DecryptError::EmptyInnerPlaintext)
        );
    }

    #[test]
    fn split_all_zero_inner_rejected() {
        let inner = [0u8; 16];
        assert_eq!(
            split_inner_plaintext(&inner),
            Err(DecryptError::EmptyInnerPlaintext)
        );
    }

    #[test]
    fn split_oversize_rejected_upfront() {
        // DoS / `(i + 1) as u32` cast safety.
        let inner = vec![0xab; TLS_CIPHERTEXT_MAX + 1];
        assert_eq!(
            split_inner_plaintext(&inner),
            Err(DecryptError::RecordTooLarge)
        );
    }

    #[test]
    fn split_zero_then_nonzero_keeps_zero_as_content() {
        let inner = b"\x00\x00\xab\x17";
        let (content, ct) = split_inner_plaintext(inner).unwrap();
        assert_eq!(content, b"\x00\x00\xab");
        assert_eq!(ct, 0x17);
    }

    fn secret() -> crate::newtype::Secret {
        crate::newtype::Secret::new(zeroize::Zeroizing::new([0xa5u8; 32]))
    }

    /// One record of `b"plaintext"` under the keys of `secret`, in software.
    fn software_record<S: CipherSuite>(out: &mut [u8; 64]) -> usize {
        let keys = RecordKeys::<S, RustCrypto>::derive(&mut RustCrypto, &secret()).unwrap();
        keys.encrypt_record(
            &mut RustCrypto,
            b"plaintext",
            crate::consts::CT_APPLICATION_DATA,
            3,
            out,
        )
        .unwrap()
        .len()
    }

    fn the_machine_holds_the_key_from_derive_to_destroy<S: CipherSuite>() {
        let mut machine = OneHashAtATime::default();
        let keys = RecordKeys::<S, _>::derive(&mut machine, &secret()).unwrap();
        assert_eq!((machine.keys_imported, machine.keys_destroyed), (1, 0));

        let mut record = [0u8; 64];
        let len = keys
            .encrypt_record(
                &mut machine,
                b"plaintext",
                crate::consts::CT_APPLICATION_DATA,
                3,
                &mut record,
            )
            .unwrap()
            .len();
        let mut software = [0u8; 64];
        assert_eq!(len, software_record::<S>(&mut software));
        assert_eq!(record[..len], software[..len]);

        keys.decrypt_record_inplace(&mut machine, &mut record[..len], 3)
            .unwrap();
        let mut forged = software;
        forged[len - 1] ^= 1;
        assert_eq!(
            keys.decrypt_record_inplace(&mut machine, &mut forged[..len], 3),
            Err(DecryptError::AeadFailed)
        );
        // Three records, and the one key throughout.
        assert_eq!(machine.records, 3);
        assert_eq!((machine.keys_imported, machine.keys_destroyed), (1, 0));

        keys.destroy(&mut machine);
        assert_eq!((machine.keys_imported, machine.keys_destroyed), (1, 1));
    }

    fn a_machine_that_refuses_the_key_fails_the_derivation<S: CipherSuite>() {
        let mut machine = OneHashAtATime {
            refuse_keys: true,
            ..OneHashAtATime::default()
        };
        assert!(matches!(
            RecordKeys::<S, _>::derive(&mut machine, &secret()),
            Err(crate::hkdf::HkdfLabelError::KeyRefused)
        ));
    }

    fn a_failed_seal_leaves_no_plaintext<S: CipherSuite>() {
        let mut machine = OneHashAtATime {
            fail_record_at: 1,
            ..OneHashAtATime::default()
        };
        let keys = RecordKeys::<S, _>::derive(&mut machine, &secret()).unwrap();
        let mut out = [0xeeu8; 64];
        assert_eq!(
            keys.encrypt_record(
                &mut machine,
                b"plaintext",
                crate::consts::CT_APPLICATION_DATA,
                3,
                &mut out
            ),
            Err(EncryptError::AeadFailed)
        );
        // The content and its type octet.
        assert_eq!(out[5..5 + 10], [0u8; 10]);
        keys.destroy(&mut machine);
    }

    /// The test machine leaves the buffer as it was when it fails an open,
    /// so the zeros are the caller's.
    fn a_failed_open_leaves_nothing_of_the_record<S: CipherSuite>() {
        let mut record = [0u8; 64];
        let len = software_record::<S>(&mut record);
        let mut machine = OneHashAtATime {
            fail_record_at: 1,
            ..OneHashAtATime::default()
        };
        let keys = RecordKeys::<S, _>::derive(&mut machine, &secret()).unwrap();
        assert_eq!(
            keys.decrypt_record_inplace(&mut machine, &mut record[..len], 3),
            Err(DecryptError::AeadFailed)
        );
        assert_eq!(record[5..len - 16], [0u8; 10]);
        keys.destroy(&mut machine);
    }

    macro_rules! on_each_suite {
        ($($test:ident),*) => {
            #[cfg(feature = "cipher-aes")]
            mod aes_128_gcm {
                $(#[test] fn $test() { super::$test::<super::Aes128GcmSha256>(); })*
            }
            #[cfg(feature = "chacha20")]
            mod chacha20_poly1305 {
                $(#[test] fn $test() { super::$test::<super::ChaCha20Poly1305Sha256>(); })*
            }
        };
    }
    on_each_suite!(
        the_machine_holds_the_key_from_derive_to_destroy,
        a_machine_that_refuses_the_key_fails_the_derivation,
        a_failed_seal_leaves_no_plaintext,
        a_failed_open_leaves_nothing_of_the_record
    );

    #[test]
    fn decrypt_record_inplace_matches_copying() {
        const N: usize = core::mem::size_of::<<DefaultCipher as CipherSuite>::KeyBytes>();
        let key = ZeroBuf::new([0xa5u8; N]);
        let iv = AeadIv::new(ZeroBuf::new([0x42; 12]));
        let content = b"hello world, this is plaintext";
        let seq = 7;
        let keys = RecordKeys::<DefaultCipher>::import(&mut RustCrypto, &key, iv).unwrap();

        let mut record_buf = [0u8; 128];
        let record = keys
            .encrypt_record(
                &mut RustCrypto,
                content,
                crate::consts::CT_APPLICATION_DATA,
                seq,
                &mut record_buf,
            )
            .expect("encrypt");
        let record_len = record.len();

        let mut copy_pt = [0u8; 128];
        let copy = keys
            .decrypt_record(&record_buf[..record_len], seq, &mut copy_pt)
            .expect("copying decrypt");
        let copy_bytes: heapless::Vec<u8, 128> = heapless::Vec::from_slice(copy).unwrap();

        let mut inplace = [0u8; 128];
        inplace[..record_len].copy_from_slice(&record_buf[..record_len]);
        let pt_len = keys
            .decrypt_record_inplace(&mut RustCrypto, &mut inplace[..record_len], seq)
            .expect("in-place decrypt");

        assert_eq!(&inplace[5..5 + pt_len], &copy_bytes[..]);
    }

    #[cfg(feature = "chacha20")]
    #[test]
    fn decrypt_record_inplace_matches_copying_chacha() {
        let key = ZeroBuf::new([0xc3u8; 32]);
        let iv = AeadIv::new(ZeroBuf::new([0x99; 12]));
        let content = b"chacha plaintext sample bytes";
        let seq = 11;
        let keys = RecordKeys::<ChaCha20Poly1305Sha256>::import(&mut RustCrypto, &key, iv).unwrap();

        let mut record_buf = [0u8; 128];
        let record = keys
            .encrypt_record(
                &mut RustCrypto,
                content,
                crate::consts::CT_APPLICATION_DATA,
                seq,
                &mut record_buf,
            )
            .expect("encrypt");
        let record_len = record.len();

        let mut copy_pt = [0u8; 128];
        let copy = keys
            .decrypt_record(&record_buf[..record_len], seq, &mut copy_pt)
            .expect("copying decrypt");
        let copy_bytes: heapless::Vec<u8, 128> = heapless::Vec::from_slice(copy).unwrap();

        let mut inplace = [0u8; 128];
        inplace[..record_len].copy_from_slice(&record_buf[..record_len]);
        let pt_len = keys
            .decrypt_record_inplace(&mut RustCrypto, &mut inplace[..record_len], seq)
            .expect("in-place decrypt");

        assert_eq!(&inplace[5..5 + pt_len], &copy_bytes[..]);
    }
}
