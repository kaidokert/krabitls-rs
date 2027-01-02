//! DTLS 1.3 handshake-message bodies for the client's flights.
//!
//! Only the record/handshake framing and a few version/cookie fields differ
//! from the TLS 1.3 ClientHello ([`crate::write_client_hello_with`]); the
//! extension bodies (key_share, supported_groups, signature_algorithms) are
//! byte-identical. The TLS writer is tightly coupled to the TLS record shape,
//! so the DTLS ClientHello is written here rather than by parameterising it.

#[cfg(feature = "rsa-certs")]
use crate::consts::SIG_SCHEME_RSA_PSS_RSAE_SHA256;
use crate::consts::{
    HS_CLIENT_HELLO, LEGACY_SESSION_ID_LEN, NAMED_GROUP_X25519, SIG_SCHEME_ED25519,
};
#[cfg(feature = "ecdsa-certs")]
use crate::consts::{SIG_SCHEME_ECDSA_P256, SIG_SCHEME_ECDSA_P384};
use crate::dtls::client::{MAX_CID_LEN, MAX_DATAGRAM};
use crate::dtls::framing::{DTLS_1_2_LEGACY_VERSION, DTLS_1_3_VERSION};
use crate::dtls::record::TAG_LEN;
use crate::traits::verify_provider::VerifierBackend;

const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_RECORD_SIZE_LIMIT: u16 = 28;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_COOKIE: u16 = 44;
const EXT_KEY_SHARE: u16 = 51;
/// RFC 9146 connection_id extension.
const EXT_CONNECTION_ID: u16 = 54;

/// Advertised inbound record size limit (RFC 8449): the largest TLSInnerPlaintext
/// the client will accept. Derived so a conforming record always fits the
/// datagram buffer — the widest unified header (flags + a full-length connection
/// id + a 2-byte sequence number + the 2-byte length) plus the AEAD tag around
/// this many plaintext bytes must not exceed [`MAX_DATAGRAM`].
const MAX_INBOUND_HEADER: usize = 1 + MAX_CID_LEN + 2 + 2;
const RECORD_SIZE_LIMIT: u16 = (MAX_DATAGRAM - MAX_INBOUND_HEADER - TAG_LEN) as u16;

#[derive(Debug, PartialEq, Eq, Clone, Copy, thiserror::Error)]
pub(crate) enum ClientHelloError {
    #[error("output buffer too small for the ClientHello")]
    BufferTooSmall,
    #[error("connection ID exceeds the RFC 9146 single-byte length")]
    CidTooLong,
}

/// A minimal fallible cursor over a byte buffer. Every write is bounds-checked;
/// on overflow the whole message-build fails rather than truncating.
struct Cursor<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            overflow: false,
        }
    }

    fn put(&mut self, bytes: &[u8]) {
        match self.buf.get_mut(self.pos..self.pos + bytes.len()) {
            Some(slot) => {
                crate::bytecopy::copy_bytes(slot, bytes);
                self.pos += bytes.len();
            }
            None => self.overflow = true,
        }
    }

    fn u8(&mut self, v: u8) {
        self.put(&[v]);
    }

    fn u16(&mut self, v: u16) {
        self.put(&v.to_be_bytes());
    }

    /// Reserve a 2-byte big-endian length placeholder; returns its offset so a
    /// later [`patch_u16`](Self::patch_u16) can backfill the measured length.
    fn reserve_u16(&mut self) -> usize {
        let at = self.pos;
        self.u16(0);
        at
    }

    fn patch_u16(&mut self, at: usize, v: u16) {
        if let Some(slot) = self.buf.get_mut(at..at + 2) {
            crate::bytecopy::copy_bytes(slot, &v.to_be_bytes());
        }
    }
}

/// The signature schemes the verify backend decides on; the rest follow the
/// Cargo features.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SigOffer {
    pub ed25519: bool,
    #[cfg(feature = "ecdsa-certs")]
    pub ecdsa_p256: bool,
    #[cfg(feature = "ecdsa-certs")]
    pub ecdsa_p384: bool,
    #[cfg(feature = "rsa-certs")]
    pub rsa: bool,
}

impl SigOffer {
    #[cfg(test)]
    pub(crate) const ALL: Self = Self {
        ed25519: true,
        #[cfg(feature = "ecdsa-certs")]
        ecdsa_p256: true,
        #[cfg(feature = "ecdsa-certs")]
        ecdsa_p384: true,
        #[cfg(feature = "rsa-certs")]
        rsa: true,
    };

    /// Whether backend `B` leaves this writer a scheme to offer. It writes no
    /// ML-DSA scheme, so that feature does not count.
    pub(crate) const fn has_scheme<B: VerifierBackend>() -> bool {
        B::OFFERS_ED25519 || B::OFFERS_RSA || B::OFFERS_ECDSA_P256 || B::OFFERS_ECDSA_P384
    }

    pub(crate) const fn of<B: VerifierBackend>() -> Self {
        const {
            assert!(
                Self::has_scheme::<B>(),
                "the verify backend supports none of the DTLS signature schemes in this build"
            )
        };
        Self {
            ed25519: B::OFFERS_ED25519,
            #[cfg(feature = "ecdsa-certs")]
            ecdsa_p256: B::OFFERS_ECDSA_P256,
            #[cfg(feature = "ecdsa-certs")]
            ecdsa_p384: B::OFFERS_ECDSA_P384,
            #[cfg(feature = "rsa-certs")]
            rsa: B::OFFERS_RSA,
        }
    }
}

/// Write a DTLS 1.3 ClientHello *handshake-message body* (the bytes after the
/// handshake header) into `out`. `cookie` carries the HRR cookie on the second
/// flight (`None` on the first). Returns the body length.
///
/// Body: `legacy_version(0xFEFD) random session_id<0..32> cookie<0..2^8-1>
/// cipher_suites compression extensions` (RFC 9147 §5.3 keeps DTLS 1.2's
/// `legacy_cookie` field, always empty in 1.3; the real cookie rides the
/// cookie extension).
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_client_hello(
    random: &[u8; 32],
    x25519_pub: &[u8; 32],
    cipher_suite: u16,
    session_id: Option<&[u8; LEGACY_SESSION_ID_LEN]>,
    cookie: Option<&[u8]>,
    client_cid: Option<&[u8]>,
    offer: SigOffer,
    out: &mut [u8],
) -> Result<usize, ClientHelloError> {
    let mut c = Cursor::new(out);

    c.u16(DTLS_1_2_LEGACY_VERSION);
    c.put(random);
    match session_id {
        Some(id) => {
            c.u8(LEGACY_SESSION_ID_LEN as u8);
            c.put(id);
        }
        None => c.u8(0),
    }
    // legacy_cookie: always empty in DTLS 1.3.
    c.u8(0);
    // cipher_suites: the single suite this client was built to speak.
    c.u16(2);
    c.u16(cipher_suite);
    // legacy_compression_methods: just null.
    c.u8(1);
    c.u8(0);

    let ext_len_at = c.reserve_u16();
    let ext_start = c.pos;

    // supported_versions: DTLS 1.3.
    c.u16(EXT_SUPPORTED_VERSIONS);
    c.u16(3);
    c.u8(2);
    c.u16(DTLS_1_3_VERSION);

    // supported_groups: X25519.
    c.u16(EXT_SUPPORTED_GROUPS);
    c.u16(4);
    c.u16(2);
    c.u16(NAMED_GROUP_X25519);

    // record_size_limit (RFC 8449): bound inbound records to our receive buffer.
    c.u16(EXT_RECORD_SIZE_LIMIT);
    c.u16(2);
    c.u16(RECORD_SIZE_LIMIT);

    // signature_algorithms: each of Ed25519, ECDSA (with `ecdsa-certs`) and
    // RSA-PSS (with `rsa-certs`) that the verify backend verifies, so the
    // server may present any of those leaf types.
    c.u16(EXT_SIGNATURE_ALGORITHMS);
    let sa_ext_len_at = c.reserve_u16();
    let sa_list_len_at = c.reserve_u16();
    let sa_start = c.pos;
    if offer.ed25519 {
        c.u16(SIG_SCHEME_ED25519);
    }
    #[cfg(feature = "ecdsa-certs")]
    {
        if offer.ecdsa_p256 {
            c.u16(SIG_SCHEME_ECDSA_P256);
        }
        if offer.ecdsa_p384 {
            c.u16(SIG_SCHEME_ECDSA_P384);
        }
    }
    #[cfg(feature = "rsa-certs")]
    if offer.rsa {
        c.u16(SIG_SCHEME_RSA_PSS_RSAE_SHA256);
    }
    let sa_list_len = (c.pos - sa_start) as u16;
    c.patch_u16(sa_list_len_at, sa_list_len);
    c.patch_u16(sa_ext_len_at, sa_list_len + 2);

    // key_share: one X25519 KeyShareEntry.
    c.u16(EXT_KEY_SHARE);
    c.u16(2 + 2 + 2 + 32);
    c.u16(2 + 2 + 32);
    c.u16(NAMED_GROUP_X25519);
    c.u16(32);
    c.put(x25519_pub);

    // connection_id (RFC 9146): the CID we want the server to echo on records
    // it sends to us. Advertising it negotiates CID for this connection; the
    // server signals agreement by returning its own connection_id in ServerHello.
    if let Some(cid) = client_cid {
        // Bounded by MAX_CID_LEN (< the RFC 9146 §4 single-byte prefix limit) so
        // the advertised record_size_limit's header budget holds for inbound
        // records, which carry this cid.
        if cid.len() > MAX_CID_LEN {
            return Err(ClientHelloError::CidTooLong);
        }
        c.u16(EXT_CONNECTION_ID);
        c.u16((1 + cid.len()) as u16);
        c.u8(cid.len() as u8);
        c.put(cid);
    }

    // cookie (only on the post-HRR ClientHello).
    if let Some(cookie) = cookie {
        c.u16(EXT_COOKIE);
        c.u16((2 + cookie.len()) as u16);
        c.u16(cookie.len() as u16);
        c.put(cookie);
    }

    let ext_len = c.pos - ext_start;
    c.patch_u16(ext_len_at, ext_len as u16);

    if c.overflow {
        return Err(ClientHelloError::BufferTooSmall);
    }
    Ok(c.pos)
}

/// The `msg_type` of a ClientHello, for the caller assembling the handshake
/// header around the body from [`write_client_hello`].
pub(crate) const CLIENT_HELLO_MSG_TYPE: u8 = HS_CLIENT_HELLO;

/// The fixed ServerHello.random that marks a HelloRetryRequest: SHA-256 of
/// "HelloRetryRequest" (RFC 8446 §4.1.3).
pub(crate) const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, PartialEq, Eq, Clone, Copy, thiserror::Error)]
pub(crate) enum ParseError {
    #[error("server hello truncated or malformed")]
    Malformed,
    #[error("server selected an unexpected key-share group")]
    UnexpectedGroup,
    #[error("HelloRetryRequest without a cookie")]
    MissingCookie,
    #[error("ServerHello without a key_share")]
    MissingKeyShare,
}

/// A parsed ServerHello handshake-message body.
pub(crate) enum ServerHelloKind<'a> {
    /// HelloRetryRequest — resend the ClientHello echoing this cookie. Carries
    /// the selected suite so the client can reject an HRR that names a suite it
    /// did not offer (RFC 8446 §4.1.4).
    Retry {
        selected_suite: u16,
        cookie: &'a [u8],
    },
    /// The real ServerHello, carrying the server's X25519 key share and, when
    /// the server agreed to RFC 9146 CID, its connection_id (the CID the client
    /// must put on records it sends; may be empty = server wants no CID inbound).
    Hello {
        selected_suite: u16,
        server_key_share: &'a [u8; 32],
        server_cid: Option<&'a [u8]>,
    },
}

/// Parse a ServerHello *handshake-message body* (after the handshake header).
/// Distinguishes a HelloRetryRequest (fixed random) from the real ServerHello
/// and pulls the field the client needs next.
pub(crate) fn parse_server_hello(body: &[u8]) -> Result<ServerHelloKind<'_>, ParseError> {
    // legacy_version(2) random(32) session_id<0..32> cipher_suite(2)
    // legacy_compression(1) extensions<..>
    let mut i = 2usize;
    let random = body.get(i..i + 32).ok_or(ParseError::Malformed)?;
    let is_retry = random == HRR_RANDOM;
    i += 32;
    let sid_len = *body.get(i).ok_or(ParseError::Malformed)? as usize;
    i += 1 + sid_len;
    let selected_suite = read_u16(body, i)?;
    i += 2 + 1; // cipher_suite + compression
    let ext_len = read_u16(body, i)? as usize;
    i += 2;
    let ext_end = i.checked_add(ext_len).ok_or(ParseError::Malformed)?;
    if body.len() < ext_end {
        return Err(ParseError::Malformed);
    }

    let mut cookie: Option<&[u8]> = None;
    let mut key_share: Option<&[u8; 32]> = None;
    let mut server_cid: Option<&[u8]> = None;
    while i + 4 <= ext_end {
        let et = read_u16(body, i)?;
        let el = read_u16(body, i + 2)? as usize;
        let data = body.get(i + 4..i + 4 + el).ok_or(ParseError::Malformed)?;
        match et {
            EXT_COOKIE => {
                // cookie<2..2^16-1>: 2-byte length then the cookie.
                let clen = read_u16(data, 0)? as usize;
                cookie = Some(data.get(2..2 + clen).ok_or(ParseError::Malformed)?);
            }
            EXT_CONNECTION_ID => {
                // cid<0..2^8-1>: 1-byte length then the server's CID.
                let clen = *data.first().ok_or(ParseError::Malformed)? as usize;
                server_cid = Some(data.get(1..1 + clen).ok_or(ParseError::Malformed)?);
            }
            EXT_KEY_SHARE => {
                // ServerHello key_share is a single KeyShareEntry: group(2) len(2) key.
                let group = read_u16(data, 0)?;
                if group != NAMED_GROUP_X25519 {
                    return Err(ParseError::UnexpectedGroup);
                }
                let klen = read_u16(data, 2)? as usize;
                let key = data.get(4..4 + klen).ok_or(ParseError::Malformed)?;
                key_share = Some(key.try_into().map_err(|_| ParseError::UnexpectedGroup)?);
            }
            _ => {}
        }
        i += 4 + el;
    }

    if is_retry {
        Ok(ServerHelloKind::Retry {
            selected_suite,
            cookie: cookie.ok_or(ParseError::MissingCookie)?,
        })
    } else {
        Ok(ServerHelloKind::Hello {
            selected_suite,
            server_key_share: key_share.ok_or(ParseError::MissingKeyShare)?,
            server_cid,
        })
    }
}

/// The server's `record_size_limit` (RFC 8449) from an EncryptedExtensions
/// message body — the largest TLSInnerPlaintext the client may send.
/// `Ok(None)` when absent (no limit to enforce); `Err` when the extension is
/// present but malformed or below the RFC 8449 §4 floor of 64, which the peer
/// MUST NOT send and the client MUST treat as fatal.
pub(crate) fn parse_ee_record_size_limit(ee_body: &[u8]) -> Result<Option<u16>, ParseError> {
    let ext_len = u16::from_be_bytes([
        *ee_body.first().ok_or(ParseError::Malformed)?,
        *ee_body.get(1).ok_or(ParseError::Malformed)?,
    ]) as usize;
    let exts = ee_body.get(2..2 + ext_len).ok_or(ParseError::Malformed)?;
    let mut i = 0;
    while i + 4 <= exts.len() {
        let et = u16::from_be_bytes([exts[i], exts[i + 1]]);
        let el = u16::from_be_bytes([exts[i + 2], exts[i + 3]]) as usize;
        let data = exts.get(i + 4..i + 4 + el).ok_or(ParseError::Malformed)?;
        if et == EXT_RECORD_SIZE_LIMIT {
            if data.len() != 2 {
                return Err(ParseError::Malformed);
            }
            let limit = u16::from_be_bytes([data[0], data[1]]);
            if limit < 64 {
                return Err(ParseError::Malformed);
            }
            return Ok(Some(limit));
        }
        i += 4 + el;
    }
    Ok(None)
}

fn read_u16(b: &[u8], at: usize) -> Result<u16, ParseError> {
    let bytes = b.get(at..at + 2).ok_or(ParseError::Malformed)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(feature = "ecdsa-certs", feature = "rsa-certs", not(feature = "mldsa")))]
    use crate::backends::RustCrypto;
    use crate::consts::CIPHER_AES_128_GCM_SHA256;
    use crate::dtls::framing::{HS_HEADER_LEN, HandshakeHeader, PlaintextRecord};
    #[cfg(any(feature = "ecdsa-certs", feature = "rsa-certs"))]
    use crate::tests::{SigSchemes, offered_sig_schemes};
    #[cfg(any(feature = "ecdsa", not(any(feature = "rsa", feature = "mldsa"))))]
    use crate::traits::verify_provider::WithoutEd25519;
    #[cfg(feature = "ecdsa")]
    use crate::traits::verify_provider::WithoutP384;

    #[test]
    fn client_hello_body_is_well_formed() {
        let random = [0x11u8; 32];
        let pubkey = [0x22u8; 32];
        let mut body = [0u8; 256];
        let n = write_client_hello(
            &random,
            &pubkey,
            CIPHER_AES_128_GCM_SHA256,
            None,
            None,
            None,
            SigOffer::ALL,
            &mut body,
        )
        .unwrap();
        let body = &body[..n];

        // legacy_version, random, empty session_id, empty cookie, then suites.
        assert_eq!(&body[0..2], &[0xFE, 0xFD]);
        assert_eq!(&body[2..34], &random);
        assert_eq!(body[34], 0, "session_id length");
        assert_eq!(body[35], 0, "legacy_cookie length");
        assert_eq!(&body[36..38], &[0x00, 0x02], "cipher_suites length");
        assert_eq!(&body[38..40], &CIPHER_AES_128_GCM_SHA256.to_be_bytes());
        // The X25519 public key appears verbatim in the key_share.
        assert!(body.windows(32).any(|w| w == pubkey));
        // record_size_limit (RFC 8449): ext 0x001C, length 2, value 2007 (0x07D7).
        assert!(
            body.windows(6)
                .any(|w| w == [0x00, 0x1C, 0x00, 0x02, 0x07, 0xD7]),
            "record_size_limit extension advertised"
        );
    }

    #[cfg(any(feature = "ecdsa-certs", feature = "rsa-certs"))]
    fn sig_schemes_with(offer: SigOffer) -> (usize, SigSchemes) {
        let mut body = [0u8; 256];
        let n = write_client_hello(
            &[0x11; 32],
            &[0x22; 32],
            CIPHER_AES_128_GCM_SHA256,
            None,
            None,
            None,
            offer,
            &mut body,
        )
        .unwrap();
        (n, offered_sig_schemes(&body[..n]))
    }

    #[cfg(any(feature = "ecdsa-certs", feature = "rsa-certs"))]
    #[test]
    fn client_hello_offers_ed25519_only_when_asked() {
        let (len, all) = sig_schemes_with(SigOffer::ALL);
        assert_eq!(all[0], SIG_SCHEME_ED25519);
        let mut offer = SigOffer::ALL;
        offer.ed25519 = false;
        let (without_len, without) = sig_schemes_with(offer);
        assert_eq!(without_len, len - 2);
        assert_eq!(without, all[1..]);
    }

    #[cfg(feature = "ecdsa")]
    #[test]
    fn client_hello_offers_only_p256_of_the_three_for_a_p256_only_backend() {
        type Both = WithoutP384<WithoutEd25519<RustCrypto>>;
        const { assert!(SigOffer::has_scheme::<Both>()) };

        let (len, all) = sig_schemes_with(SigOffer::of::<RustCrypto>());
        let (p256_len, p256) = sig_schemes_with(SigOffer::of::<Both>());
        assert_eq!(p256_len, len - 4);
        assert_eq!(p256[0], SIG_SCHEME_ECDSA_P256);
        assert_eq!(p256[1..], all[3..]);
        assert_eq!(
            sig_schemes_with(SigOffer::of::<WithoutEd25519<WithoutP384<RustCrypto>>>()).1,
            p256
        );
    }

    #[cfg(feature = "rsa-certs")]
    #[test]
    fn client_hello_offers_rsa_only_for_a_backend_that_verifies_it() {
        assert_eq!(SigOffer::of::<RustCrypto>().rsa, cfg!(feature = "rsa"));

        let (len, all) = sig_schemes_with(SigOffer::ALL);
        let mut offer = SigOffer::ALL;
        offer.rsa = false;
        let (without_len, without) = sig_schemes_with(offer);
        assert!(all.contains(&SIG_SCHEME_RSA_PSS_RSAE_SHA256));
        assert!(!without.contains(&SIG_SCHEME_RSA_PSS_RSAE_SHA256));
        assert_eq!(without.len(), all.len() - 1);
        assert_eq!(without_len, len - 2);
    }

    #[cfg(not(any(feature = "ecdsa", feature = "rsa", feature = "mldsa")))]
    #[test]
    fn a_backend_without_ed25519_leaves_no_dtls_scheme() {
        const { assert!(SigOffer::has_scheme::<RustCrypto>()) };
        const { assert!(!SigOffer::has_scheme::<WithoutEd25519<RustCrypto>>()) };
    }

    #[cfg(feature = "ecdsa-certs")]
    #[test]
    fn client_hello_offers_p384_only_when_asked() {
        let (len, all) = sig_schemes_with(SigOffer::ALL);
        assert_eq!(
            all[..3],
            [
                SIG_SCHEME_ED25519,
                SIG_SCHEME_ECDSA_P256,
                SIG_SCHEME_ECDSA_P384
            ]
        );
        let (without_len, without) = sig_schemes_with(SigOffer {
            ecdsa_p384: false,
            ..SigOffer::ALL
        });
        assert_eq!(without_len, len - 2);
        assert_eq!(without[..2], all[..2]);
        assert_eq!(without[2..], all[3..]);
    }

    #[cfg(feature = "ecdsa-certs")]
    #[test]
    fn client_hello_offers_p256_only_for_a_backend_that_verifies_it() {
        assert_eq!(
            SigOffer::of::<RustCrypto>().ecdsa_p256,
            cfg!(feature = "ecdsa")
        );

        let (len, all) = sig_schemes_with(SigOffer::ALL);
        let (without_len, without) = sig_schemes_with(SigOffer {
            ecdsa_p256: false,
            ..SigOffer::ALL
        });
        assert_eq!(without_len, len - 2);
        assert_eq!(without[..1], all[..1]);
        assert_eq!(without[1..], all[2..]);
    }

    #[test]
    fn over_long_cid_is_rejected_not_truncated() {
        let random = [0x11u8; 32];
        let pubkey = [0x22u8; 32];
        let cid = [0xABu8; 256];
        let mut body = [0u8; 512];
        let err = write_client_hello(
            &random,
            &pubkey,
            CIPHER_AES_128_GCM_SHA256,
            None,
            None,
            Some(&cid),
            SigOffer::ALL,
            &mut body,
        );
        assert_eq!(err, Err(ClientHelloError::CidTooLong));
    }

    #[test]
    fn frames_into_a_parseable_record() {
        let random = [0x33u8; 32];
        let pubkey = [0x44u8; 32];
        let mut body = [0u8; 256];
        let n = write_client_hello(
            &random,
            &pubkey,
            CIPHER_AES_128_GCM_SHA256,
            None,
            None,
            None,
            SigOffer::ALL,
            &mut body,
        )
        .unwrap();

        // Wrap body in a 12-byte handshake header, then a DTLSPlaintext record.
        let mut msg = [0u8; 300];
        let hh = HandshakeHeader {
            msg_type: CLIENT_HELLO_MSG_TYPE,
            length: n as u32,
            message_seq: 0,
            fragment_offset: 0,
            fragment_length: n as u32,
        };
        hh.write(&mut msg).unwrap();
        msg[12..12 + n].copy_from_slice(&body[..n]);

        let mut dgram = [0u8; 320];
        let rec = PlaintextRecord::write(
            crate::consts::CT_HANDSHAKE,
            0,
            0,
            &msg[..12 + n],
            &mut dgram,
        )
        .unwrap();
        let (parsed, _) = PlaintextRecord::parse(rec).unwrap();
        let ph = HandshakeHeader::parse(parsed.fragment).unwrap();
        assert_eq!(ph.msg_type, CLIENT_HELLO_MSG_TYPE);
        assert_eq!(ph.fragment_length as usize, n);
    }

    #[test]
    fn cookie_extension_present_on_retry() {
        let random = [0x55u8; 32];
        let pubkey = [0x66u8; 32];
        let cookie = [0xABu8; 20];
        let mut a = [0u8; 256];
        let mut b = [0u8; 256];
        let na = write_client_hello(
            &random,
            &pubkey,
            CIPHER_AES_128_GCM_SHA256,
            None,
            None,
            None,
            SigOffer::ALL,
            &mut a,
        )
        .unwrap();
        let nb = write_client_hello(
            &random,
            &pubkey,
            CIPHER_AES_128_GCM_SHA256,
            None,
            Some(&cookie),
            None,
            SigOffer::ALL,
            &mut b,
        )
        .unwrap();
        assert_eq!(nb - na, 4 + 2 + cookie.len(), "cookie ext header + body");
        assert!(b[..nb].windows(cookie.len()).any(|w| w == cookie));
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Captured HelloRetryRequest and real ServerHello.
    const HRR: &str = "16fefd00000000000000000083020000770000000000000077fefdcf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c00130100004f002b0002fefc002c0045004320e33ec347cc57f35d058d68cba061f15deb179939f01fc2cdcbed463b284063891301a8a3d91799f0bbbd8c869def24e56b09b8148fd752a866cafd3e4a458bf1918e";
    const SH: &str = "16fefd00000000000000010062020000560001000000000056fefd24ed4dc49e4a797e5705a6434a563d1c04569128adcef7d4e79b5c88e235ee2300130100002e00330024001d0020b748adf1b22ecfdc07de16ac75c0f8e90d8c6b7215cf67edd9096a12e39b4f0f002b0002fefc";

    fn hello_body(datagram_hex: &str) -> Vec<u8> {
        let bytes = unhex(datagram_hex);
        let (rec, _) = PlaintextRecord::parse(&bytes).unwrap();
        let hh = HandshakeHeader::parse(rec.fragment).unwrap();
        rec.fragment[HS_HEADER_LEN..HS_HEADER_LEN + hh.fragment_length as usize].to_vec()
    }

    #[test]
    fn parses_hello_retry_request_cookie() {
        let body = hello_body(HRR);
        match parse_server_hello(&body).unwrap() {
            ServerHelloKind::Retry { cookie, .. } => assert_eq!(cookie.len(), 67),
            ServerHelloKind::Hello { .. } => panic!("expected a retry"),
        }
    }

    #[test]
    fn parses_peer_record_size_limit_from_encrypted_extensions() {
        // EE body: extensions<len=6> = one record_size_limit(0x001C) = 512.
        let ee = [0x00, 0x06, 0x00, 0x1C, 0x00, 0x02, 0x02, 0x00];
        assert_eq!(parse_ee_record_size_limit(&ee), Ok(Some(512)));
        // No extensions → nothing to enforce.
        assert_eq!(parse_ee_record_size_limit(&[0x00, 0x00]), Ok(None));
        // A value below the RFC 8449 §4 floor of 64 is fatal.
        let ee_zero = [0x00, 0x06, 0x00, 0x1C, 0x00, 0x02, 0x00, 0x00];
        assert_eq!(
            parse_ee_record_size_limit(&ee_zero),
            Err(ParseError::Malformed)
        );
        // Wrong extension length is malformed.
        let ee_bad = [0x00, 0x05, 0x00, 0x1C, 0x00, 0x01, 0x40];
        assert_eq!(
            parse_ee_record_size_limit(&ee_bad),
            Err(ParseError::Malformed)
        );
    }

    #[test]
    fn hrr_surfaces_its_cipher_suite_for_the_mismatch_check() {
        use crate::consts::CIPHER_CHACHA20_POLY1305_SHA256;
        // A minimal HRR naming ChaCha: a client that offered only AES compares
        // this against `S::CIPHER_SUITE_ID` and rejects (RFC 8446 §4.1.4).
        let cookie = [0xABu8, 0xCD];
        let mut exts = Vec::new();
        exts.extend_from_slice(&EXT_COOKIE.to_be_bytes());
        exts.extend_from_slice(&((2 + cookie.len()) as u16).to_be_bytes());
        exts.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
        exts.extend_from_slice(&cookie);

        let mut body = Vec::new();
        body.extend_from_slice(&DTLS_1_2_LEGACY_VERSION.to_be_bytes());
        body.extend_from_slice(&HRR_RANDOM);
        body.push(0); // empty session_id
        body.extend_from_slice(&CIPHER_CHACHA20_POLY1305_SHA256.to_be_bytes());
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        match parse_server_hello(&body).unwrap() {
            ServerHelloKind::Retry {
                selected_suite,
                cookie,
            } => {
                assert_eq!(selected_suite, CIPHER_CHACHA20_POLY1305_SHA256);
                assert_ne!(selected_suite, CIPHER_AES_128_GCM_SHA256);
                assert_eq!(cookie, &[0xAB, 0xCD]);
            }
            ServerHelloKind::Hello { .. } => panic!("expected a retry"),
        }
    }

    #[test]
    fn parses_server_hello_key_share() {
        let body = hello_body(SH);
        match parse_server_hello(&body).unwrap() {
            ServerHelloKind::Hello {
                server_key_share, ..
            } => {
                assert_eq!(server_key_share.len(), 32);
                assert_eq!(server_key_share[0], 0xb7);
            }
            ServerHelloKind::Retry { .. } => panic!("expected the real ServerHello"),
        }
    }

    /// Send a ClientHello with the given cookie/message_seq/record seq and
    /// return the raw reply datagram.
    fn live_send_ch(
        sock: &std::net::UdpSocket,
        pubkey: &[u8; 32],
        cookie: Option<&[u8]>,
        msg_seq: u16,
        seq: u64,
    ) -> Vec<u8> {
        let random = [0x77u8; 32];
        let mut body = [0u8; 512];
        let n = write_client_hello(
            &random,
            pubkey,
            CIPHER_AES_128_GCM_SHA256,
            None,
            cookie,
            None,
            SigOffer::ALL,
            &mut body,
        )
        .unwrap();
        let mut msg = [0u8; 560];
        HandshakeHeader {
            msg_type: CLIENT_HELLO_MSG_TYPE,
            length: n as u32,
            message_seq: msg_seq,
            fragment_offset: 0,
            fragment_length: n as u32,
        }
        .write(&mut msg)
        .unwrap();
        msg[12..12 + n].copy_from_slice(&body[..n]);
        let mut dgram = [0u8; 600];
        let rec = PlaintextRecord::write(
            crate::consts::CT_HANDSHAKE,
            0,
            seq,
            &msg[..12 + n],
            &mut dgram,
        )
        .unwrap();
        sock.send(rec).unwrap();
        let mut resp = vec![0u8; 2048];
        let len = sock.recv(&mut resp).expect("no reply from server");
        resp.truncate(len);
        resp
    }

    fn hello_body_of(reply: &[u8]) -> Vec<u8> {
        let (rec, _) = PlaintextRecord::parse(reply).unwrap();
        assert_eq!(rec.content_type, crate::consts::CT_HANDSHAKE);
        let hh = HandshakeHeader::parse(rec.fragment).unwrap();
        rec.fragment[HS_HEADER_LEN..HS_HEADER_LEN + hh.fragment_length as usize].to_vec()
    }

    /// Live check against a running DTLS 1.3 server: the full plaintext
    /// exchange CH1 → HelloRetryRequest → CH2(+cookie) → ServerHello. Proves the
    /// record/handshake framing, extensions, and cookie echo are accepted by a
    /// real peer. Requires `KRABITLS_DTLS_PORT`; ignored so CI needs no peer.
    #[test]
    #[ignore = "needs a live DTLS 1.3 server (set KRABITLS_DTLS_PORT)"]
    fn live_handshake_reaches_server_hello() {
        use std::net::UdpSocket;
        use std::time::Duration;

        let port: u16 = std::env::var("KRABITLS_DTLS_PORT")
            .expect("set KRABITLS_DTLS_PORT")
            .parse()
            .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let pubkey = [0x88u8; 32];

        // CH1 → HelloRetryRequest with a cookie.
        let reply = live_send_ch(&sock, &pubkey, None, 0, 0);
        let cookie = match parse_server_hello(&hello_body_of(&reply)).unwrap() {
            ServerHelloKind::Retry { cookie, .. } => cookie.to_vec(),
            ServerHelloKind::Hello { .. } => panic!("expected HelloRetryRequest first"),
        };

        // CH2 echoing the cookie (message_seq=1, record seq=1) → real ServerHello.
        let reply = live_send_ch(&sock, &pubkey, Some(&cookie), 1, 1);
        match parse_server_hello(&hello_body_of(&reply)).unwrap() {
            ServerHelloKind::Hello {
                server_key_share, ..
            } => {
                assert_eq!(server_key_share.len(), 32)
            }
            ServerHelloKind::Retry { .. } => panic!("expected ServerHello after the cookie"),
        }
    }

    #[cfg(test)]
    fn transcript_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + body.len());
        v.push(msg_type);
        v.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
        v.extend_from_slice(body);
        v
    }

    #[cfg(test)]
    fn x25519_keypair(seed: [u8; 32]) -> ([u8; 32], [u8; 32]) {
        let mut base = [0u8; 32];
        base[0] = 9;
        let public =
            ed25519_heapless::hazmat::x25519::<crate::bigint::Curve25519CtBn>(&seed, &base)
                .unwrap();
        (seed, public)
    }

    #[cfg(test)]
    fn x25519_shared(priv_key: &[u8; 32], peer: &[u8; 32]) -> [u8; 32] {
        ed25519_heapless::hazmat::x25519::<crate::bigint::Curve25519CtBn>(priv_key, peer).unwrap()
    }

    #[cfg(test)]
    fn send_ch_body(sock: &std::net::UdpSocket, body: &[u8], msg_seq: u16, seq: u64) {
        let mut msg = [0u8; 560];
        HandshakeHeader {
            msg_type: CLIENT_HELLO_MSG_TYPE,
            length: body.len() as u32,
            message_seq: msg_seq,
            fragment_offset: 0,
            fragment_length: body.len() as u32,
        }
        .write(&mut msg)
        .unwrap();
        msg[12..12 + body.len()].copy_from_slice(body);
        let mut dgram = [0u8; 600];
        let rec = PlaintextRecord::write(
            crate::consts::CT_HANDSHAKE,
            0,
            seq,
            &msg[..12 + body.len()],
            &mut dgram,
        )
        .unwrap();
        sock.send(rec).unwrap();
    }

    #[cfg(test)]
    fn recv_dgram(sock: &std::net::UdpSocket) -> Vec<u8> {
        let mut resp = vec![0u8; 2048];
        let len = sock.recv(&mut resp).unwrap();
        resp.truncate(len);
        resp
    }

    /// After the plaintext handshake, build the HRR
    /// transcript, derive the handshake-epoch keys (DTLS `"dtls13"` schedule),
    /// and decrypt the server's first epoch-2 record — proving the key schedule
    /// and protected record layer interoperate with a real DTLS 1.3 peer.
    #[cfg(feature = "cipher-aes")]
    #[test]
    #[ignore = "needs a live DTLS 1.3 server (set KRABITLS_DTLS_PORT)"]
    fn live_derives_keys_and_decrypts_encrypted_extensions() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::RustCrypto;
        use crate::consts::{CT_HANDSHAKE, HS_ENCRYPTED_EXTENSIONS};
        use crate::dtls::keys::derive_handshake_keys;
        use crate::hkdf::TranscriptHash;
        use std::net::UdpSocket;
        use std::time::Duration;

        let port: u16 = std::env::var("KRABITLS_DTLS_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        let (priv_key, pub_key) = x25519_keypair([0x42u8; 32]);
        let random = [0x77u8; 32];

        let mut ch1 = [0u8; 512];
        let ch1_len = write_client_hello(
            &random,
            &pub_key,
            CIPHER_AES_128_GCM_SHA256,
            None,
            None,
            None,
            SigOffer::ALL,
            &mut ch1,
        )
        .unwrap();
        send_ch_body(&sock, &ch1[..ch1_len], 0, 0);
        let hrr_body = hello_body_of(&recv_dgram(&sock));
        let cookie = match parse_server_hello(&hrr_body).unwrap() {
            ServerHelloKind::Retry { cookie, .. } => cookie.to_vec(),
            _ => panic!("expected HRR"),
        };

        let mut ch2 = [0u8; 512];
        let ch2_len = write_client_hello(
            &random,
            &pub_key,
            CIPHER_AES_128_GCM_SHA256,
            None,
            Some(&cookie),
            None,
            SigOffer::ALL,
            &mut ch2,
        )
        .unwrap();
        send_ch_body(&sock, &ch2[..ch2_len], 1, 1);
        let sh_body = hello_body_of(&recv_dgram(&sock));
        let server_share = match parse_server_hello(&sh_body).unwrap() {
            ServerHelloKind::Hello {
                server_key_share, ..
            } => *server_key_share,
            _ => panic!("expected ServerHello"),
        };
        let mut flight = recv_dgram(&sock);

        // HRR transcript: message_hash(H(CH1)) ‖ HRR ‖ CH2 ‖ SH (RFC 8446 §4.4.1).
        let ch1_hash = {
            let mut t = TranscriptHash::new(&mut RustCrypto).unwrap();
            t.update(&mut RustCrypto, &transcript_msg(1, &ch1[..ch1_len]))
                .unwrap();
            t.snapshot(&mut RustCrypto).unwrap()
        };
        let mut transcript = TranscriptHash::new(&mut RustCrypto).unwrap();
        transcript
            .update(&mut RustCrypto, &[0xFE, 0x00, 0x00, 0x20])
            .unwrap();
        transcript
            .update(&mut RustCrypto, ch1_hash.as_bytes())
            .unwrap();
        transcript
            .update(&mut RustCrypto, &transcript_msg(2, &hrr_body))
            .unwrap();
        transcript
            .update(&mut RustCrypto, &transcript_msg(1, &ch2[..ch2_len]))
            .unwrap();
        transcript
            .update(&mut RustCrypto, &transcript_msg(2, &sh_body))
            .unwrap();
        let th = transcript.snapshot(&mut RustCrypto).unwrap();

        let hk = derive_handshake_keys::<Suite, _>(
            &mut RustCrypto,
            &x25519_shared(&priv_key, &server_share),
            &th,
        )
        .unwrap();
        let opened = hk
            .server
            .open(&mut RustCrypto, 0, 0, &mut flight)
            .expect("AEAD open of the epoch-2 flight failed");
        assert_eq!(opened.content_type, CT_HANDSHAKE);
        let hh = HandshakeHeader::parse(opened.content).unwrap();
        assert_eq!(hh.msg_type, HS_ENCRYPTED_EXTENSIONS);
    }

    /// Decrypt the whole epoch-2 server flight (one message per record on
    /// loopback), reassemble it into the TLS 4-byte-header form, and confirm the
    /// existing `parse_server_flight` accepts it — validating the flight-verify
    /// reuse path against a real DTLS 1.3 peer.
    #[cfg(feature = "cipher-aes")]
    #[test]
    #[ignore = "needs a live DTLS 1.3 server (set KRABITLS_DTLS_PORT)"]
    fn live_decrypts_and_parses_full_server_flight() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::RustCrypto;
        use crate::consts::HS_FINISHED;
        use crate::dtls::keys::derive_handshake_keys;
        use crate::hkdf::TranscriptHash;
        use crate::server_flight::parse_server_flight;
        use std::net::UdpSocket;
        use std::time::Duration;

        let port: u16 = std::env::var("KRABITLS_DTLS_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        let (priv_key, pub_key) = x25519_keypair([0x42u8; 32]);
        let random = [0x77u8; 32];
        let mut ch1 = [0u8; 512];
        let ch1_len = write_client_hello(
            &random,
            &pub_key,
            CIPHER_AES_128_GCM_SHA256,
            None,
            None,
            None,
            SigOffer::ALL,
            &mut ch1,
        )
        .unwrap();
        send_ch_body(&sock, &ch1[..ch1_len], 0, 0);
        let hrr_body = hello_body_of(&recv_dgram(&sock));
        let cookie = match parse_server_hello(&hrr_body).unwrap() {
            ServerHelloKind::Retry { cookie, .. } => cookie.to_vec(),
            _ => panic!("expected HRR"),
        };
        let mut ch2 = [0u8; 512];
        let ch2_len = write_client_hello(
            &random,
            &pub_key,
            CIPHER_AES_128_GCM_SHA256,
            None,
            Some(&cookie),
            None,
            SigOffer::ALL,
            &mut ch2,
        )
        .unwrap();
        send_ch_body(&sock, &ch2[..ch2_len], 1, 1);
        let sh_body = hello_body_of(&recv_dgram(&sock));
        let server_share = match parse_server_hello(&sh_body).unwrap() {
            ServerHelloKind::Hello {
                server_key_share, ..
            } => *server_key_share,
            _ => panic!("expected ServerHello"),
        };

        let ch1_hash = {
            let mut t = TranscriptHash::new(&mut RustCrypto).unwrap();
            t.update(&mut RustCrypto, &transcript_msg(1, &ch1[..ch1_len]))
                .unwrap();
            t.snapshot(&mut RustCrypto).unwrap()
        };
        let mut transcript = TranscriptHash::new(&mut RustCrypto).unwrap();
        transcript
            .update(&mut RustCrypto, &[0xFE, 0x00, 0x00, 0x20])
            .unwrap();
        transcript
            .update(&mut RustCrypto, ch1_hash.as_bytes())
            .unwrap();
        transcript
            .update(&mut RustCrypto, &transcript_msg(2, &hrr_body))
            .unwrap();
        transcript
            .update(&mut RustCrypto, &transcript_msg(1, &ch2[..ch2_len]))
            .unwrap();
        transcript
            .update(&mut RustCrypto, &transcript_msg(2, &sh_body))
            .unwrap();
        let hk = derive_handshake_keys::<Suite, _>(
            &mut RustCrypto,
            &x25519_shared(&priv_key, &server_share),
            &transcript.snapshot(&mut RustCrypto).unwrap(),
        )
        .unwrap();

        // Decrypt each epoch-2 record (one per datagram here) and rebuild the
        // flight as `msg_type ‖ u24 len ‖ body` messages.
        let mut plaintext: Vec<u8> = Vec::new();
        let mut seq = 0u64;
        loop {
            let mut dg = recv_dgram(&sock);
            let opened = hk.server.open(&mut RustCrypto, 0, seq, &mut dg).unwrap();
            let hh = HandshakeHeader::parse(opened.content).unwrap();
            let body = &opened.content[HS_HEADER_LEN..HS_HEADER_LEN + hh.length as usize];
            plaintext.extend_from_slice(&transcript_msg(hh.msg_type, body));
            seq += 1;
            if hh.msg_type == HS_FINISHED {
                break;
            }
        }

        let flight = parse_server_flight(&plaintext).expect("reassembled flight parses");
        assert!(!flight.ee_full.is_empty(), "EncryptedExtensions present");
        assert!(
            flight.cert_request_full.is_some(),
            "CertificateRequest present"
        );
        assert!(!flight.cert_full.is_empty(), "Certificate present");
        assert!(!flight.cv_full.is_empty(), "CertificateVerify present");
        assert!(!flight.fin_full.is_empty(), "Finished present");
    }

    /// Wrap a handshake-message body in a 12-byte DTLS handshake header
    /// (unfragmented).
    #[cfg(test)]
    fn dtls_hs_msg(msg_type: u8, msg_seq: u16, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.push(msg_type);
        v.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
        v.extend_from_slice(&msg_seq.to_be_bytes());
        v.extend_from_slice(&[0, 0, 0]); // fragment_offset
        v.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..4]); // fragment_length
        v.extend_from_slice(body);
        v
    }

    /// Complete the full DTLS 1.3 handshake against a live server
    /// (client Certificate + Finished) and round-trip application data.
    #[cfg(feature = "cipher-aes")]
    #[test]
    #[ignore = "needs a live DTLS 1.3 server (set KRABITLS_DTLS_PORT)"]
    fn live_full_handshake_and_app_data_round_trip() {
        use crate::aead::Aes128GcmSha256 as Suite;
        use crate::backends::RustCrypto;
        use crate::consts::{CT_APPLICATION_DATA, CT_HANDSHAKE, HS_FINISHED};
        use crate::dtls::keys::derive_handshake_keys;
        use crate::dtls::record::{EpochKeys, SealHeader, SeqNumLen};
        use crate::hkdf::{
            TranscriptHash, dtls_application_traffic_secrets, dtls_finished_mac, dtls_master_secret,
        };
        use crate::server_flight::parse_server_flight;
        use std::net::UdpSocket;
        use std::time::Duration;

        let port: u16 = std::env::var("KRABITLS_DTLS_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(("127.0.0.1", port)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        // --- CH1 -> HRR -> CH2 -> SH ---
        let (priv_key, pub_key) = x25519_keypair([0x42u8; 32]);
        let random = [0x77u8; 32];
        let mut ch1 = [0u8; 512];
        let ch1_len = write_client_hello(
            &random,
            &pub_key,
            CIPHER_AES_128_GCM_SHA256,
            None,
            None,
            None,
            SigOffer::ALL,
            &mut ch1,
        )
        .unwrap();
        send_ch_body(&sock, &ch1[..ch1_len], 0, 0);
        let hrr_body = hello_body_of(&recv_dgram(&sock));
        let cookie = match parse_server_hello(&hrr_body).unwrap() {
            ServerHelloKind::Retry { cookie, .. } => cookie.to_vec(),
            _ => panic!("HRR"),
        };
        let mut ch2 = [0u8; 512];
        let ch2_len = write_client_hello(
            &random,
            &pub_key,
            CIPHER_AES_128_GCM_SHA256,
            None,
            Some(&cookie),
            None,
            SigOffer::ALL,
            &mut ch2,
        )
        .unwrap();
        send_ch_body(&sock, &ch2[..ch2_len], 1, 1);
        let sh_body = hello_body_of(&recv_dgram(&sock));
        let server_share = match parse_server_hello(&sh_body).unwrap() {
            ServerHelloKind::Hello {
                server_key_share, ..
            } => *server_key_share,
            _ => panic!("SH"),
        };

        // --- transcript through ServerHello + handshake keys ---
        let mut transcript = TranscriptHash::new(&mut RustCrypto).unwrap();
        let ch1_hash = {
            let mut t = TranscriptHash::new(&mut RustCrypto).unwrap();
            t.update(&mut RustCrypto, &transcript_msg(1, &ch1[..ch1_len]))
                .unwrap();
            t.snapshot(&mut RustCrypto).unwrap()
        };
        transcript
            .update(&mut RustCrypto, &[0xFE, 0x00, 0x00, 0x20])
            .unwrap();
        transcript
            .update(&mut RustCrypto, ch1_hash.as_bytes())
            .unwrap();
        transcript
            .update(&mut RustCrypto, &transcript_msg(2, &hrr_body))
            .unwrap();
        transcript
            .update(&mut RustCrypto, &transcript_msg(1, &ch2[..ch2_len]))
            .unwrap();
        transcript
            .update(&mut RustCrypto, &transcript_msg(2, &sh_body))
            .unwrap();
        let hk = derive_handshake_keys::<Suite, _>(
            &mut RustCrypto,
            &x25519_shared(&priv_key, &server_share),
            &transcript.snapshot(&mut RustCrypto).unwrap(),
        )
        .unwrap();

        // --- decrypt + reassemble the server flight, feeding the transcript ---
        let mut plaintext: Vec<u8> = Vec::new();
        let mut srv_seq = 0u64;
        loop {
            let mut dg = recv_dgram(&sock);
            let opened = hk
                .server
                .open(&mut RustCrypto, 0, srv_seq, &mut dg)
                .unwrap();
            let hh = HandshakeHeader::parse(opened.content).unwrap();
            let body = &opened.content[HS_HEADER_LEN..HS_HEADER_LEN + hh.length as usize];
            plaintext.extend_from_slice(&transcript_msg(hh.msg_type, body));
            srv_seq += 1;
            if hh.msg_type == HS_FINISHED {
                break;
            }
        }
        let flight = parse_server_flight(&plaintext).unwrap();
        transcript.update(&mut RustCrypto, flight.ee_full).unwrap();
        if let Some(creq) = flight.cert_request_full {
            transcript.update(&mut RustCrypto, creq).unwrap();
        }
        transcript
            .update(&mut RustCrypto, flight.cert_full)
            .unwrap();
        transcript.update(&mut RustCrypto, flight.cv_full).unwrap();
        transcript.update(&mut RustCrypto, flight.fin_full).unwrap();
        let th_server_fin = transcript.snapshot(&mut RustCrypto).unwrap();

        // --- client Finished, epoch 2 (server runs with `-d`, no client auth,
        // so the client flight is a bare Finished; message_seq continues 0,1,2) ---
        let fin_data =
            dtls_finished_mac(&mut RustCrypto, &hk.client_hs_ts, &th_server_fin).unwrap();
        let fin_msg = dtls_hs_msg(HS_FINISHED, 2, &fin_data[..]);
        let mut rec = [0u8; 128];
        let n = hk
            .client
            .seal(
                &mut RustCrypto,
                SealHeader {
                    epoch: 2,
                    seq: 0,
                    seq_len: SeqNumLen::Two,
                    cid: None,
                },
                &fin_msg,
                CT_HANDSHAKE,
                &mut rec,
            )
            .unwrap()
            .len();
        sock.send(&rec[..n]).unwrap();

        // --- epoch-3 application keys ---
        let master = dtls_master_secret(&mut RustCrypto, &hk.hs_secret).unwrap();
        let (c_ap, s_ap) =
            dtls_application_traffic_secrets(&mut RustCrypto, &master, &th_server_fin).unwrap();
        let client_app = EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &c_ap).unwrap();
        let server_app = EpochKeys::<Suite, RustCrypto>::derive(&mut RustCrypto, &s_ap).unwrap();

        // --- send app data, then read the server's echo (epoch 3) ---
        let mut apprec = [0u8; 128];
        let m = client_app
            .seal(
                &mut RustCrypto,
                SealHeader {
                    epoch: 3,
                    seq: 0,
                    seq_len: SeqNumLen::Two,
                    cid: None,
                },
                b"hello from krabitls",
                CT_APPLICATION_DATA,
                &mut apprec,
            )
            .unwrap()
            .len();
        sock.send(&apprec[..m]).unwrap();

        // The server may send epoch-3 handshake records (NewSessionTicket/ACK)
        // before the app-data echo; scan for the application_data record.
        let mut got_echo = false;
        for app_seq in 0..16u64 {
            let dg = match recv_dgram_opt(&sock) {
                Some(dg) => dg,
                None => break,
            };
            let mut dg = dg;
            if dg.first().is_none_or(|&b| b & 0xE0 != 0x20) {
                continue;
            }
            if let Ok(opened) = server_app.open(&mut RustCrypto, 0, app_seq, &mut dg)
                && opened.content_type == CT_APPLICATION_DATA
            {
                got_echo = true;
                break;
            }
        }
        assert!(
            got_echo,
            "expected an application_data echo from the server"
        );
    }

    #[cfg(test)]
    fn recv_dgram_opt(sock: &std::net::UdpSocket) -> Option<Vec<u8>> {
        let mut resp = vec![0u8; 2048];
        match sock.recv(&mut resp) {
            Ok(len) => {
                resp.truncate(len);
                Some(resp)
            }
            Err(_) => None,
        }
    }
}
