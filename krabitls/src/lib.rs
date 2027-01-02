//! `krabitls` — a sans-io, `no_std` TLS 1.3 client for a fixed embedded
//! profile.
//!
//! Public surface lives in [`client`] (connection facade) and
//! [`backends`] (config markers + RustCrypto trait impls). Everything
//! else is internal.
//!
//! # Security
//!
//! A hobby project — don't use it for anything you care about. The crypto is
//! hand-rolled and unaudited. The primitives are constant-time; power/EM-DPA
//! blinding (TLS and DTLS key exchange + signing) is an opt-in behind the
//! `blinding` feature, best-effort and not leakage-lab-validated. The
//! bundled trust is pin-a-pubkey or trust-SAN — no CA bundle or chain walking —
//! but verification is a pluggable `VerifyStrategy`, so a caller can
//! supply their own. See the README for the full threat model.
//!
//! # Quick start
//!
//! Drive a handshake with the bundled [`client::DefaultStream`] +
//! [`client::DefaultScratch`]:
//!
//! ```ignore
//! use krabitls::client::{
//!     ClientParams, DefaultScratch, DefaultStream, PinnedPubkey,
//! };
//!
//! let mut scratch = DefaultScratch::new();
//! let params = ClientParams::pinned(
//!     "example.com",
//!     PinnedPubkey::Ed25519(server_pubkey),
//! )?;
//!
//! let mut tls = DefaultStream::connect(
//!     &params, &mut scratch, transport, &mut rng,
//! )?;
//! tls.write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")?;
//!
//! let mut buf = [0u8; 1024];
//! let n = tls.read(&mut buf)?;
//! tls.close()?;
//! ```
//!
//! `transport` is any [`client::Transport`] (typically a blocking
//! `TcpStream` wrapper); `rng` is any [`rand_core::TryCryptoRng`].

#![cfg_attr(not(test), no_std)]
// This crate contains no `unsafe` — a compile-time guarantee, not a convention.
// (Dependencies may use `unsafe` internally; this only governs krabitls itself.)
#![forbid(unsafe_code)]

pub(crate) mod aead;
/// The machine traits, re-exported so a backend implements the version
/// krabitls is built against.
pub use krabi_crypto_hal;

pub mod backends;
pub(crate) mod bigint;
pub(crate) mod bytecopy;
pub mod client;
pub(crate) mod client_flight;
pub(crate) mod connection;
#[cfg(feature = "dtls")]
pub mod dtls;
pub(crate) mod errors;
pub(crate) mod hkdf;
pub(crate) mod identity;
pub(crate) mod newtype;
pub(crate) mod reassembler;
pub(crate) mod server_flight;
#[cfg(test)]
pub(crate) mod test_machine;
pub(crate) mod traits;

use errors::{ClientHelloError, ParseError, Write24Error};

#[cfg(all(test, feature = "cipher-aes"))]
pub(crate) use {
    aead::RecordKeys,
    hkdf::{application_traffic_secrets, master_secret},
    server_flight::{tests::verify_self_signed_cert, verify_server_flight},
};
#[cfg(test)]
pub(crate) use {
    aead::{aead_nonce, split_inner_plaintext},
    hkdf::{derive_secret, handshake_secret, handshake_traffic_secrets, hkdf_expand_label},
};

use embedded_io::Write;

/// Compile-time hex decoder for `testdata/*.hex` fixtures.
#[cfg(any(test, feature = "dev-utils"))]
pub const fn hex_decode<const N: usize>(s: &str) -> [u8; N] {
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    let mut i = 0;
    let mut o = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
            i += 1;
            continue;
        }
        if c == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let hi = hex_nibble(bytes[i]);
        if i + 1 >= bytes.len() {
            panic!("hex_decode: dangling nibble at end of input");
        }
        let lo = hex_nibble(bytes[i + 1]);
        if o >= N {
            panic!("hex_decode: more bytes in input than the declared N");
        }
        out[o] = (hi << 4) | lo;
        i += 2;
        o += 1;
    }
    if o != N {
        panic!("hex_decode: fewer bytes in input than the declared N");
    }
    out
}

#[cfg(any(test, feature = "dev-utils"))]
const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("hex_decode: non-hex byte in input"),
    }
}

pub(crate) mod consts {
    pub const CT_HANDSHAKE: u8 = 22;
    pub const CT_APPLICATION_DATA: u8 = 23;
    pub const CT_ALERT: u8 = 21;
    /// DTLS 1.3 ACK record content type (RFC 9147 §7).
    #[cfg(feature = "dtls")]
    pub const CT_ACK: u8 = 26;
    /// Middlebox-compat ChangeCipherSpec — accepted and dropped without
    /// bumping `seq_in` in TLS 1.3.
    pub const CT_CHANGE_CIPHER_SPEC: u8 = 0x14;
    /// `warning` (level 1) + `close_notify` (description 0) — the only alert
    /// krabitls ever sends.
    pub const CLOSE_NOTIFY_ALERT: [u8; 2] = [0x01, 0x00];

    /// RFC 8446 mandates 0x0303 in the record header and in
    /// `ClientHello.legacy_version`, even when negotiating TLS 1.3.
    pub const LEGACY_VERSION: u16 = 0x0303;
    pub const TLS_1_3: u16 = 0x0304;

    /// Length of the `legacy_session_id` we send. RFC 8446 §4.1.2 lets a
    /// TLS 1.3 client send a 32-byte value here to drive middlebox-
    /// compatibility mode (§D.4) — a resumed-1.2 look that lets the handshake
    /// traverse TLS-terminating load balancers (some cloud front doors abort
    /// on an empty id). The server echoes it verbatim (§4.1.3).
    pub const LEGACY_SESSION_ID_LEN: usize = 32;

    pub const HS_CLIENT_HELLO: u8 = 1;
    pub const HS_SERVER_HELLO: u8 = 2;
    pub const HS_NEW_SESSION_TICKET: u8 = 4;
    pub const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
    pub const HS_CERTIFICATE_REQUEST: u8 = 13;
    pub const HS_CERTIFICATE: u8 = 11;
    pub const HS_CERTIFICATE_VERIFY: u8 = 15;
    pub const HS_FINISHED: u8 = 20;
    pub const HS_KEY_UPDATE: u8 = 24;

    /// TLS 1.3 `TLSInnerPlaintext` content-type byte appended before
    /// encryption; counts against the peer's `record_size_limit` (RFC 8449 §4).
    pub const CONTENT_TYPE_LEN: usize = 1;

    pub const CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;
    pub const CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
    pub const NAMED_GROUP_X25519: u16 = 0x001D;
    /// secp256r1 (NIST P-256) classical ECDHE group. Unconditional so
    /// `KEY_SHARE_GROUP` / the key-share writer can name it from a
    /// `cfg!`-false branch; advertised as a second group under `p256-group`, or as
    /// the primary group in a P-256-primary build (`x25519-group` off).
    pub const NAMED_GROUP_SECP256R1: u16 = 0x0017;
    /// An uncompressed SEC1 P-256 point, the secp256r1 key share.
    #[cfg(feature = "p256-group")]
    pub const P256_SHARE_BYTES: usize = 65;
    /// `X25519MLKEM768` hybrid group (draft-ietf-tls-ecdhe-mlkem). Unconditional
    /// so the key-share writer can name it from a `cfg!(feature = "mlkem")`-false
    /// branch; only advertised when the feature is on.
    pub const NAMED_GROUP_X25519MLKEM768: u16 = 0x11EC;
    pub const SIG_SCHEME_ED25519: u16 = 0x0807;
    /// `ecdsa_secp256r1_sha256` / `ecdsa_secp384r1_sha384` — ECDSA over the
    /// CertificateVerify content, the signature carried as a DER `ECDSA-Sig-Value`.
    /// RFC 8446 §4.2.3. Unconditional so the ClientHello writer can name them from
    /// a `cfg!(feature = "ecdsa-certs")`-false branch; emission and verification are gated.
    pub const SIG_SCHEME_ECDSA_P256: u16 = 0x0403;
    pub const SIG_SCHEME_ECDSA_P384: u16 = 0x0503;
    /// `rsa_pss_rsae_sha256` — RSASSA-PSS with the leaf's RSAE key encoding,
    /// MGF1-SHA-256, salt_len = hash output (32 B). RFC 8446 §4.2.3.
    // Unconditional so it can be named from `cfg!(feature = "rsa-certs")`-false
    // branches in the ClientHello writer; the actual emission stays gated.
    pub const SIG_SCHEME_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
    /// `mldsa44` / `mldsa65` / `mldsa87` — pure ML-DSA (FIPS 204) over the
    /// CertificateVerify content, empty context. Codepoints from
    /// draft-ietf-tls-mldsa. Unconditional so the ClientHello writer can name
    /// them from a `cfg!(feature = "mldsa")`-false branch; emission and
    /// verification are gated.
    pub const SIG_SCHEME_MLDSA44: u16 = 0x0904;
    pub const SIG_SCHEME_MLDSA65: u16 = 0x0905;
    pub const SIG_SCHEME_MLDSA87: u16 = 0x0906;

    pub const EXT_SERVER_NAME: u16 = 0;
    pub const EXT_SUPPORTED_GROUPS: u16 = 10;
    pub const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
    pub const EXT_RECORD_SIZE_LIMIT: u16 = 28;
    pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
    pub const EXT_KEY_SHARE: u16 = 51;
    pub const EXT_ALPN: u16 = 16;
    /// `name_type` value inside the SNI extension (RFC 6066 §3). Krabitls
    /// only ever writes `host_name`; we don't carry other NameType values.
    pub const SNI_NAME_TYPE_HOST_NAME: u8 = 0;

    /// Magic value a TLS-1.3-capable server places in `ServerHello.random`
    /// when the message is actually a HelloRetryRequest. From RFC 8446
    /// §4.1.3: `SHA-256("HelloRetryRequest")`.
    pub const HRR_RANDOM: [u8; 32] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8,
        0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8,
        0x33, 0x9C,
    ];

    /// Last 8 bytes of `ServerHello.random` when a TLS-1.3-capable server
    /// has been downgraded to TLS 1.2. RFC 8446 §4.1.3.
    pub const DOWNGRADE_TLS12: [u8; 8] = *b"DOWNGRD\x01";
    /// Same as `DOWNGRADE_TLS12` but for downgrade to TLS 1.1 or earlier.
    pub const DOWNGRADE_TLS11_OR_BELOW: [u8; 8] = *b"DOWNGRD\x00";
}

use consts::*;

const EXT_SUPPORTED_VERSIONS_TOTAL: u16 = 4 + 3;
// supported_groups: the primary group, plus secp256r1 under `p256-group`.
const SUPPORTED_GROUPS_COUNT: u16 =
    cfg!(feature = "x25519-group") as u16 + cfg!(feature = "p256-group") as u16;
// ext header (4) + list_len (2) + 2 bytes per group.
const EXT_SUPPORTED_GROUPS_TOTAL: u16 = 4 + 2 + 2 * SUPPORTED_GROUPS_COUNT;
// Schemes this build can advertise in signature_algorithms: ed25519, the two
// ECDSA schemes with `ecdsa-certs`, rsa_pss with `rsa-certs`, the three ML-DSA
// schemes with `mldsa`. The writer drops the ones `ClientHelloOptions` omits.
// Single source for both the ext sizing and the writer below.
const SIG_SCHEME_COUNT: u16 = 1
    + cfg!(feature = "rsa-certs") as u16
    + 3 * cfg!(feature = "mldsa") as u16
    + 2 * cfg!(feature = "ecdsa-certs") as u16;
// 4-byte ext header + 2-byte list-len + 2 bytes per scheme.
const EXT_SIGNATURE_ALGORITHMS_TOTAL: u16 = 4 + 2 + 2 * SIG_SCHEME_COUNT;
// The single named group we advertise in supported_groups + key_share:
// X25519MLKEM768 under `mlkem`, otherwise plain X25519.
const KEY_SHARE_GROUP: u16 = if cfg!(feature = "mlkem") {
    NAMED_GROUP_X25519MLKEM768
} else if cfg!(feature = "x25519-group") {
    NAMED_GROUP_X25519
} else {
    // `x25519-group` off ⇒ secp256r1 is the sole/primary group (the
    // at-least-one-KX guard below rejects the no-KX build).
    NAMED_GROUP_SECP256R1
};
// key_exchange byte length of our primary key_share entry. X25519MLKEM768
// prepends the ML-KEM-768 encapsulation key (1184) to the X25519 public key
// (32); plain X25519 is 32; a P-256-primary build carries the 65-byte SEC1 point.
#[cfg(feature = "mlkem")]
const KEY_SHARE_KEY_LEN: usize = backends::mlkem::MLKEM768_EK_BYTES + 32;
#[cfg(all(not(feature = "mlkem"), feature = "x25519-group"))]
const KEY_SHARE_KEY_LEN: usize = 32;
#[cfg(all(not(feature = "mlkem"), not(feature = "x25519-group")))]
const KEY_SHARE_KEY_LEN: usize = crate::consts::P256_SHARE_BYTES;
// key_exchange is a u16-prefixed wire field; a future KEM whose key overflowed
// u16 would silently truncate the length prefixes derived from it.
const _: () = assert!(KEY_SHARE_KEY_LEN <= u16::MAX as usize);
const KEY_SHARE_KEY_LEN_U16: u16 = KEY_SHARE_KEY_LEN as u16;
// The primary group's DH public the caller hands the writer: 32 B X25519 (the
// ek is written separately under mlkem) or 65 B P-256.
#[cfg(feature = "mlkem")]
pub(crate) const PRIMARY_PUB_LEN: usize = 32;
#[cfg(not(feature = "mlkem"))]
pub(crate) const PRIMARY_PUB_LEN: usize = KEY_SHARE_KEY_LEN;
// Primary client_shares entry: group (2) + key_len (2) + key.
const PRIMARY_KEY_SHARE_ENTRY: u16 = 4 + KEY_SHARE_KEY_LEN_U16;
// secp256r1 second key_share entry: group (2) + key_len (2) + SEC1 point (65).
// Only present when P-256 is a secondary group (X25519 primary + p256-kx); when
// `x25519-group` is off, P-256 is the primary entry, so there is no second entry.
#[cfg(all(feature = "p256-group", feature = "x25519-group"))]
const P256_KX_ENTRY_LEN: u16 = 4 + 65;
#[cfg(not(all(feature = "p256-group", feature = "x25519-group")))]
const P256_KX_ENTRY_LEN: u16 = 0;
#[cfg(feature = "p256-group")]
const _: () = assert!(crate::consts::P256_SHARE_BYTES == 65);
// client_shares list: the primary entry, plus the secp256r1 entry under p256-kx.
const KEY_SHARE_LIST_LEN: u16 = PRIMARY_KEY_SHARE_ENTRY + P256_KX_ENTRY_LEN;
// key_share extension_data: client_shares list_len (2) + the entries.
const KEY_SHARE_EXT_DATA_LEN: u16 = 2 + KEY_SHARE_LIST_LEN;
// ext header (4) + extension_data.
const EXT_KEY_SHARE_TOTAL: u16 = 4 + KEY_SHARE_EXT_DATA_LEN;

// At least one cipher feature must be on. We can't form a valid
// ClientHello otherwise — there's no cipher_suite to advertise.
#[cfg(not(any(feature = "cipher-aes", feature = "chacha20")))]
compile_error!(
    "krabitls requires at least one of `cipher-aes` (default) or `chacha20` to provide a cipher suite"
);

// A ClientHello with no supported_groups / key_share is unusable. `x25519-group`
// and `p256-group` are the two key-exchange groups; at least one must be on.
// `mlkem` (X25519MLKEM768) is a hybrid on X25519, so it pulls in `x25519-kx`.
#[cfg(not(any(feature = "x25519-group", feature = "p256-group")))]
compile_error!(
    "krabitls requires at least one key-exchange group: `x25519-group` (default) or `p256-group`"
);

const CH_CIPHER_SUITES_COUNT: usize =
    cfg!(feature = "cipher-aes") as usize + cfg!(feature = "chacha20") as usize;

/// Wire size of the RFC 8449 `record_size_limit` extension: 4-byte header
/// (ext_type + ext_data_len) + 2-byte value.
const EXT_RECORD_SIZE_LIMIT_TOTAL: u16 = 4 + 2;

/// Runtime narrowing of the compile-time suite advertisement.
///
/// Compile-time capability is fixed by the `chacha20` Cargo feature:
/// `Default` matches whatever was compiled in. `AesOnly` forces AES-only
/// advertisement even when `chacha20` is enabled — the facade uses this
/// to honour a caller's `ClientParams::aes_only()` request without
/// recompiling the crate.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SuiteList {
    #[default]
    Default,
    #[cfg(feature = "cipher-aes")]
    AesOnly,
    #[cfg(feature = "chacha20")]
    ChaChaOnly,
}

/// Options for the opts-aware ClientHello writer and its typestate
/// wrapper, [`crate::TlsConnection::<Init>::write_client_hello_to_slice_with`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ClientHelloOptions<'a> {
    /// SNI hostname bytes. `None` omits the extension.
    pub hostname: Option<&'a [u8]>,
    /// RFC 8449 `record_size_limit` value to advertise. `None` omits the
    /// extension. Must be in `[64, 2^14 + 1]`; the writer enforces this
    /// and returns [`ClientHelloError::RecordSizeLimitOutOfRange`] otherwise.
    pub record_size_limit: Option<u16>,
    /// `legacy_session_id` to send. `None` emits an empty id (the default);
    /// `Some` sends the 32 bytes to enable middlebox-compatibility mode
    /// (RFC 8446 §D.4). The server echoes it back verbatim (§4.1.3).
    pub session_id: Option<&'a [u8; LEGACY_SESSION_ID_LEN]>,
    /// ALPN protocol names to advertise, in preference order. `None` omits the
    /// `application_layer_protocol_negotiation` extension. Each name must be
    /// 1..=255 bytes (e.g. `b"h2"`, `b"http/1.1"`).
    pub alpn: Option<&'a [&'a [u8]]>,
    /// Suite list to advertise. See [`SuiteList`].
    pub suites: SuiteList,
    /// Leave `ecdsa_secp256r1_sha256` out of `signature_algorithms`, for a
    /// verify backend that does not verify P-256. Ignored without
    /// `feature = "ecdsa-certs"`, where it is never offered.
    pub omit_ecdsa_p256: bool,
    /// Leave `ecdsa_secp384r1_sha384` out of `signature_algorithms`, for a
    /// verify backend that does not verify P-384. Ignored without
    /// `feature = "ecdsa-certs"`, where it is never offered.
    pub omit_ecdsa_p384: bool,
    /// Leave `ed25519` out of `signature_algorithms`, for a verify backend
    /// that does not verify Ed25519. Another scheme must remain.
    pub omit_ed25519: bool,
    /// Leave `rsa_pss_rsae_sha256` out of `signature_algorithms`. Ignored
    /// without the `rsa-certs` feature.
    pub omit_rsa: bool,
    /// ML-KEM-768 encapsulation key for the `X25519MLKEM768` key_share. Set by
    /// the connection layer once it has generated the ephemeral KEM keypair;
    /// the writer prepends it to the X25519 public key. `None` is a bug under
    /// `mlkem` (the writer errors rather than emit a short key_share).
    #[cfg(feature = "mlkem")]
    pub mlkem_ek: Option<&'a [u8; backends::mlkem::MLKEM768_EK_BYTES]>,
    /// secp256r1 SEC1 public point for the P-256 *second* `key_share` entry. Set
    /// by the connection layer from the generated ephemeral; `None` is a bug (the
    /// writer errors rather than emit a short key_share). Only present when P-256
    /// is a second group (X25519 primary + `p256-group`); in a P-256-primary build
    /// (`x25519-group` off) the point is passed as the primary `primary_pub`.
    #[cfg(all(feature = "p256-group", feature = "x25519-group"))]
    pub p256_pub: Option<&'a [u8; crate::consts::P256_SHARE_BYTES]>,
}

/// Fixed-extension total when the caller supplies no SNI.
const CH_EXTENSIONS_FIXED_TOTAL: u16 = EXT_SUPPORTED_VERSIONS_TOTAL
    + EXT_SUPPORTED_GROUPS_TOTAL
    + EXT_SIGNATURE_ALGORITHMS_TOTAL
    + EXT_KEY_SHARE_TOTAL;

/// Total wire size of the server_name extension for a given hostname length.
const fn sni_ext_total(hostname_len: usize) -> usize {
    // 4 (ext type+len header) + 2 (list_len) + 1 (name_type) + 2 (hostname_len) + N
    9 + hostname_len
}

/// Number of cipher_suites advertised on the wire for the given suite list.
const fn ch_n_suites(suites: SuiteList) -> usize {
    match suites {
        SuiteList::Default => CH_CIPHER_SUITES_COUNT,
        #[cfg(feature = "cipher-aes")]
        SuiteList::AesOnly => 1,
        #[cfg(feature = "chacha20")]
        SuiteList::ChaChaOnly => 1,
    }
}

/// Wire size of `cipher_suites`: 2-byte length prefix + 2 bytes per suite.
const fn ch_cipher_suites_field_len(suites: SuiteList) -> usize {
    2 + 2 * ch_n_suites(suites)
}

/// Total wire size of the `application_layer_protocol_negotiation` extension
/// for a protocol-name list, or 0 when ALPN is not advertised. Layout: 4
/// (ext type+len) + 2 (ProtocolNameList length) + Σ (1 + name.len()).
const fn alpn_ext_total(protocols: Option<&[&[u8]]>) -> usize {
    match protocols {
        None => 0,
        Some(list) => {
            let mut names = 0;
            let mut i = 0;
            while i < list.len() {
                names += 1 + list[i].len();
                i += 1;
            }
            4 + 2 + names
        }
    }
}

/// Total wire size of the variable extensions: fixed extensions + optional
/// SNI + optional `record_size_limit` + optional ALPN.
const fn ch_extensions_total(
    sni_host_len: Option<usize>,
    has_record_size_limit: bool,
    alpn_total: usize,
) -> usize {
    let sni = match sni_host_len {
        None => 0,
        Some(n) => sni_ext_total(n),
    };
    let rsl = if has_record_size_limit {
        EXT_RECORD_SIZE_LIMIT_TOTAL as usize
    } else {
        0
    };
    CH_EXTENSIONS_FIXED_TOTAL as usize + sni + rsl + alpn_total
}

/// ClientHello body length (the bytes after the 4-byte handshake header).
const fn ch_body_len(
    suites: SuiteList,
    sni_host_len: Option<usize>,
    has_record_size_limit: bool,
    has_session_id: bool,
    alpn_total: usize,
) -> usize {
    let session_id = if has_session_id {
        LEGACY_SESSION_ID_LEN
    } else {
        0
    };
    2 + 32
        + (1 + session_id)
        + ch_cipher_suites_field_len(suites)
        + (1 + 1)
        + 2
        + ch_extensions_total(sni_host_len, has_record_size_limit, alpn_total)
}

/// Total wire size of a ClientHello with the given dimensions (record
/// header + handshake header + body). Source of truth for both
/// [`client_hello_len`] and [`client_hello_len_with`].
const fn ch_total_len(
    suites: SuiteList,
    sni_host_len: Option<usize>,
    has_record_size_limit: bool,
    has_session_id: bool,
    alpn_total: usize,
) -> usize {
    5 + 4
        + ch_body_len(
            suites,
            sni_host_len,
            has_record_size_limit,
            has_session_id,
            alpn_total,
        )
}

/// Compute the exact serialized size of a ClientHello with the given
/// hostname option, using the compile-time default suite list, no
/// `record_size_limit`, no `legacy_session_id`, and no ALPN. Use
/// [`client_hello_len_with`] when emitting opts-driven extensions or
/// narrowing the suite advertisement.
pub(crate) const fn client_hello_len(hostname_len: Option<usize>) -> usize {
    ch_total_len(SuiteList::Default, hostname_len, false, false, 0)
}

/// Opts-aware sibling of [`client_hello_len`]. Returns the exact byte size
/// the corresponding opts-aware ClientHello writer call will emit for the
/// supplied options. Single source of truth shared with the writer — the
/// two cannot drift on the opts-driven (`record_size_limit`, `session_id`,
/// ALPN, `SuiteList::AesOnly`) paths.
pub(crate) const fn client_hello_len_with(opts: &ClientHelloOptions<'_>) -> usize {
    let sni_host_len = match opts.hostname {
        None => None,
        Some(h) => Some(h.len()),
    };
    ch_total_len_fixed_schemes(opts, sni_host_len) - 2 * omitted_sig_schemes(opts) as usize
}

/// Signature schemes of the compile-time list that `opts` leaves out.
const fn omitted_sig_schemes(opts: &ClientHelloOptions<'_>) -> u16 {
    (cfg!(feature = "ecdsa-certs") && opts.omit_ecdsa_p256) as u16
        + (cfg!(feature = "ecdsa-certs") && opts.omit_ecdsa_p384) as u16
        + (cfg!(feature = "rsa-certs") && opts.omit_rsa) as u16
        + opts.omit_ed25519 as u16
}

const fn ch_total_len_fixed_schemes(
    opts: &ClientHelloOptions<'_>,
    sni_host_len: Option<usize>,
) -> usize {
    ch_total_len(
        opts.suites,
        sni_host_len,
        opts.record_size_limit.is_some(),
        opts.session_id.is_some(),
        alpn_ext_total(opts.alpn),
    )
}

/// Serialized size of the ClientHello the default-opts writer produces
/// when no SNI is supplied. 117 bytes by default, 119 with
/// `feature = "rsa-certs"` (one extra scheme entry), 123 with `feature = "mldsa"`
/// (three extra scheme entries) in the signature_algorithms extension. The
/// optional `legacy_session_id` and ALPN extension are off in the default
/// opts, so this baseline is unaffected by them.
pub(crate) const CLIENT_HELLO_LEN: usize = client_hello_len(None);

// Combo-independent pin: 117-byte baseline (1 suite, ed25519-only) + 2 per
// extra advertised suite + 2 per signature scheme beyond the baseline ed25519.
// The per-scheme term is derived from `SIG_SCHEME_COUNT` so the scheme count
// and its byte contribution can't drift apart when the advertised set changes.
const _: () = assert!(
    CLIENT_HELLO_LEN
        == 117
            + 2 * CH_CIPHER_SUITES_COUNT.saturating_sub(1)
            + 2 * (SIG_SCHEME_COUNT as usize - 1)
            // Primary key_share point vs the 32-byte X25519 baseline: +ek under
            // mlkem, +33 when secp256r1 (65) is the primary group (x25519-kx off).
            + (KEY_SHARE_KEY_LEN - 32)
            // p256-kx as a second group adds a supported_groups entry (2) and a
            // full secp256r1 key_share entry (P256_KX_ENTRY_LEN). Both are zero
            // when P-256 is the primary group (x25519-kx off).
            + P256_KX_ENTRY_LEN as usize
            + 2 * cfg!(all(feature = "p256-group", feature = "x25519-group")) as usize
);

/// Big-endian byte-emission helpers layered on top of [`embedded_io::Write`].
trait WriteExt: Write {
    fn write_u8(&mut self, n: u8) -> Result<(), Self::Error> {
        self.write_all(&[n])
    }

    fn write_u16(&mut self, n: u16) -> Result<(), Self::Error> {
        self.write_all(&n.to_be_bytes())
    }

    /// Writes the low 3 bytes of `n` big-endian. Returns
    /// [`Write24Error::Overflow`] if `n > 0xFF_FFFF`. Checked in both
    /// debug and release — a silently truncated handshake length would
    /// corrupt the TLS framing.
    fn write_u24(&mut self, n: u32) -> Result<(), Write24Error<Self::Error>> {
        if n > 0xFF_FFFF {
            return Err(Write24Error::Overflow);
        }
        let bytes = n.to_be_bytes();
        self.write_all(&bytes[1..])?;
        Ok(())
    }
}

impl<W: Write + ?Sized> WriteExt for W {}

/// TLS 1.3 plaintext fragment maximum (RFC 8446 §5.1). The record body of
/// a ClientHello must not exceed this; `write_client_hello` enforces it.
const TLS_PLAINTEXT_MAX: usize = 1 << 14;

/// Serialize a TLS 1.3 ClientHello into `out` using caller-supplied
/// [`ClientHelloOptions`]. `opts.hostname` (if `Some`) produces an SNI
/// extension (RFC 6066 §3); `opts.record_size_limit` (if `Some`) adds
/// the RFC 8449 extension; `opts.suites` narrows the suite advertisement.
/// Returns bytes written, equal to [`client_hello_len_with`]`(opts)`.
pub(crate) fn write_client_hello_with<W: Write>(
    out: &mut W,
    random: &[u8; 32],
    primary_pub: &[u8],
    opts: &ClientHelloOptions<'_>,
) -> Result<usize, ClientHelloError<W::Error>> {
    debug_assert_eq!(
        primary_pub.len(),
        PRIMARY_PUB_LEN,
        "primary key_share pub must be the primary group's DH public length"
    );
    let hostname = opts.hostname;
    let host_len = hostname.map(|h| h.len()).unwrap_or(0);
    if host_len > u16::MAX as usize {
        return Err(ClientHelloError::HostnameTooLong);
    }
    // RFC 8449 §4: record_size_limit must be in [64, 2^14 + 1].
    if let Some(rsl) = opts.record_size_limit
        && !(64..=16385).contains(&rsl)
    {
        return Err(ClientHelloError::RecordSizeLimitOutOfRange);
    }
    // RFC 7301 §3.1: the ProtocolNameList is `<2..2^16-1>` (≥1 entry) and each
    // ProtocolName is a 1..=255-byte opaque. An empty list would serialize a
    // zero-length list a conformant peer rejects.
    if let Some(protocols) = opts.alpn
        && (protocols.is_empty() || protocols.iter().any(|n| n.is_empty() || n.len() > 255))
    {
        return Err(ClientHelloError::AlpnNameLen);
    }

    // Compute the exact total in `usize` BEFORE any narrowing cast: an
    // oversized hostname can otherwise wrap intermediate `as u16` casts
    // and slip past the cap check, then panic on `host_len as u16` or
    // emit wrapped length fields on the wire. Route through the same
    // const helpers the public `client_hello_len_with` uses so the writer
    // and the sizer cannot drift on the new (RFC 8449 / `AesOnly`) paths.
    let total_len = client_hello_len_with(opts);
    if total_len > 5 + TLS_PLAINTEXT_MAX {
        return Err(ClientHelloError::MessageTooLong);
    }
    // Past this point every sub-length is provably ≤ total_len
    // ≤ 5 + 2^14 < u16::MAX, so the casts below are non-truncating.

    let sni_host_len = hostname.map(|h| h.len());
    let has_rsl = opts.record_size_limit.is_some();
    let has_session_id = opts.session_id.is_some();
    let alpn_total = alpn_ext_total(opts.alpn);
    let n_suites = ch_n_suites(opts.suites);
    let sig_schemes = SIG_SCHEME_COUNT - omitted_sig_schemes(opts);
    debug_assert!(sig_schemes > 0, "signature_algorithms may not be empty");
    let omitted = 2 * omitted_sig_schemes(opts) as usize;
    let extensions_total = ch_extensions_total(sni_host_len, has_rsl, alpn_total) - omitted;
    let body_len = ch_body_len(
        opts.suites,
        sni_host_len,
        has_rsl,
        has_session_id,
        alpn_total,
    ) - omitted;
    let hs_len = 4 + body_len;

    // ChaCha appears in the wire output iff the feature was compiled in
    // AND the runtime opts allow the default suite list. Only bound under
    // the feature — no-chacha20 builds have no use for the binding.
    #[cfg(feature = "chacha20")]
    let advertise_chacha = matches!(opts.suites, SuiteList::Default | SuiteList::ChaChaOnly);

    out.write_u8(CT_HANDSHAKE)?;
    out.write_u16(LEGACY_VERSION)?;
    out.write_u16(hs_len as u16)?;

    out.write_u8(HS_CLIENT_HELLO)?;
    out.write_u24(body_len as u32)?;

    out.write_u16(LEGACY_VERSION)?;
    out.write_all(random)?;
    match opts.session_id {
        None => out.write_u8(0)?,
        Some(id) => {
            out.write_u8(LEGACY_SESSION_ID_LEN as u8)?;
            out.write_all(id)?;
        }
    }
    out.write_u16((2 * n_suites) as u16)?;
    // ChaCha first when offered (server preference convention). Then AES
    // when both `cipher-aes` is on and the suite list isn't ChaCha-only.
    #[cfg(feature = "chacha20")]
    if advertise_chacha {
        out.write_u16(CIPHER_CHACHA20_POLY1305_SHA256)?;
    }
    #[cfg(all(feature = "cipher-aes", feature = "chacha20"))]
    let advertise_aes = !matches!(opts.suites, SuiteList::ChaChaOnly);
    #[cfg(all(feature = "cipher-aes", not(feature = "chacha20")))]
    let advertise_aes = true;
    #[cfg(feature = "cipher-aes")]
    if advertise_aes {
        out.write_u16(CIPHER_AES_128_GCM_SHA256)?;
    }
    out.write_u8(1)?;
    out.write_u8(0)?;
    out.write_u16(extensions_total as u16)?;

    out.write_u16(EXT_SUPPORTED_VERSIONS)?;
    out.write_u16(3)?;
    out.write_u8(2)?;
    out.write_u16(TLS_1_3)?;

    out.write_u16(EXT_SUPPORTED_GROUPS)?;
    out.write_u16(2 + 2 * SUPPORTED_GROUPS_COUNT)?; // ext_data: list_len (2) + groups
    out.write_u16(2 * SUPPORTED_GROUPS_COUNT)?; // named_group_list len
    out.write_u16(KEY_SHARE_GROUP)?;
    // secp256r1 as a second named group only when X25519 is the primary; with
    // `x25519-group` off, KEY_SHARE_GROUP already is secp256r1.
    #[cfg(all(feature = "p256-group", feature = "x25519-group"))]
    out.write_u16(NAMED_GROUP_SECP256R1)?;

    out.write_u16(EXT_SIGNATURE_ALGORITHMS)?;
    out.write_u16(2 + 2 * sig_schemes)?; // ext_data: list_len field (2) + schemes
    out.write_u16(2 * sig_schemes)?; // supported_signature_algorithms list_len
    if !opts.omit_ed25519 {
        out.write_u16(SIG_SCHEME_ED25519)?;
    }
    if cfg!(feature = "ecdsa-certs") {
        if !opts.omit_ecdsa_p256 {
            out.write_u16(SIG_SCHEME_ECDSA_P256)?;
        }
        if !opts.omit_ecdsa_p384 {
            out.write_u16(SIG_SCHEME_ECDSA_P384)?;
        }
    }
    if cfg!(feature = "rsa-certs") && !opts.omit_rsa {
        out.write_u16(SIG_SCHEME_RSA_PSS_RSAE_SHA256)?;
    }
    if cfg!(feature = "mldsa") {
        out.write_u16(SIG_SCHEME_MLDSA44)?;
        out.write_u16(SIG_SCHEME_MLDSA65)?;
        out.write_u16(SIG_SCHEME_MLDSA87)?;
    }

    if let Some(h) = hostname {
        let host_len = h.len() as u16;
        let list_len: u16 = 1 + 2 + host_len;
        let ext_data_len: u16 = 2 + list_len;
        out.write_u16(EXT_SERVER_NAME)?;
        out.write_u16(ext_data_len)?;
        out.write_u16(list_len)?;
        out.write_u8(SNI_NAME_TYPE_HOST_NAME)?;
        out.write_u16(host_len)?;
        out.write_all(h)?;
    }

    if let Some(value) = opts.record_size_limit {
        out.write_u16(EXT_RECORD_SIZE_LIMIT)?;
        out.write_u16(2)?;
        out.write_u16(value)?;
    }

    if let Some(protocols) = opts.alpn {
        // ProtocolNameList: each name is a 1-byte-length-prefixed opaque.
        let list_len = alpn_ext_total(Some(protocols)) - 6; // minus the two headers
        out.write_u16(EXT_ALPN)?;
        out.write_u16((2 + list_len) as u16)?;
        out.write_u16(list_len as u16)?;
        for name in protocols {
            out.write_u8(name.len() as u8)?;
            out.write_all(name)?;
        }
    }

    // Primary key_share entry. Under `mlkem` the key_exchange is
    // `ML-KEM-768 ek (1184) || X25519 pub (32)` (draft-ietf-tls-ecdhe-mlkem
    // orders ML-KEM first for X25519MLKEM768); otherwise it is `primary_pub`
    // alone — the 32-byte X25519 pub, or the 65-byte secp256r1 SEC1 point when
    // P-256 is the primary group.
    out.write_u16(EXT_KEY_SHARE)?;
    out.write_u16(KEY_SHARE_EXT_DATA_LEN)?;
    out.write_u16(KEY_SHARE_LIST_LEN)?;
    out.write_u16(KEY_SHARE_GROUP)?;
    out.write_u16(KEY_SHARE_KEY_LEN_U16)?;
    #[cfg(feature = "mlkem")]
    out.write_all(
        opts.mlkem_ek
            .ok_or(ClientHelloError::MissingMlKemKeyShare)?,
    )?;
    out.write_all(primary_pub)?;
    // Second key_share entry: the secp256r1 SEC1 point, only when X25519 is the
    // primary and P-256 is offered alongside (RFC 8446 orders entries by client
    // preference; the server picks whichever group it supports).
    #[cfg(all(feature = "p256-group", feature = "x25519-group"))]
    {
        out.write_u16(NAMED_GROUP_SECP256R1)?;
        out.write_u16(crate::consts::P256_SHARE_BYTES as u16)?;
        out.write_all(opts.p256_pub.ok_or(ClientHelloError::MissingP256KeyShare)?)?;
    }

    Ok(total_len)
}

/// Parsed view of a ServerHello, with borrows into the caller's input.
///
/// Returned by [`parse_server_hello`]. Lifetime is tied to the input slice
/// so the random and X25519 share don't need to be copied out unless the
/// caller chooses to.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) struct ServerHelloView<'a> {
    /// `ServerHello.random` (32 bytes).
    pub random: &'a [u8; 32],
    /// Echoed `legacy_session_id`. The caller matches it against the 32-byte
    /// value it sent (RFC 8446 §4.1.3); a mismatch aborts the handshake.
    pub session_id_echo: &'a [u8],
    /// Selected cipher suite. `TLS_AES_128_GCM_SHA256` (`0x1301`), or
    /// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) when `feature = "chacha20"`
    /// is enabled. Callers must dispatch their record-layer code on this value.
    pub cipher_suite: u16,
    /// Selected TLS version (from `supported_versions`). Validated to be `0x0304`.
    pub selected_version: u16,
    /// The named group the server selected in its key_share — the primary
    /// (`KEY_SHARE_GROUP`) or, under `p256-group`, `NAMED_GROUP_SECP256R1`. The DH
    /// path dispatches on it.
    pub selected_group: u16,
    /// Server's ephemeral X25519 public key (32 bytes) — `Some` iff the server
    /// selected the primary group (under `mlkem`, the trailing 32 bytes of the
    /// `X25519MLKEM768` share). `None` when it selected secp256r1. Absent from a
    /// P-256-primary build (`x25519-group` off), where secp256r1 is the primary
    /// group and its share lands in `p256_share`.
    #[cfg(feature = "x25519-group")]
    pub x25519_share: Option<&'a [u8; 32]>,
    /// The full `X25519MLKEM768` server key_share (`ML-KEM ct || X25519 pub`) as
    /// one contiguous slice, `Some` iff the hybrid group was selected — exactly
    /// the `server_share` the hybrid `KxGroup::derive` consumes.
    #[cfg(feature = "mlkem")]
    pub hybrid_share: Option<&'a [u8]>,
    /// Server's secp256r1 SEC1 point (65 bytes), `Some` iff the server selected
    /// secp256r1.
    #[cfg(feature = "p256-group")]
    pub p256_share: Option<&'a [u8; crate::consts::P256_SHARE_BYTES]>,
}

/// Parse a complete TLS record carrying a `server_hello` handshake message.
///
/// Validates the locked profile (TLS 1.3, x25519, AES-128-GCM-SHA256 or
/// `TLS_CHACHA20_POLY1305_SHA256` under `feature = "chacha20"`) and returns
/// a [`ServerHelloView`] borrowing into `input`.
pub(crate) fn parse_server_hello(input: &[u8]) -> Result<ServerHelloView<'_>, ParseError> {
    let mut r = Reader::new(input);

    let content_type = r.u8()?;
    if content_type != CT_HANDSHAKE {
        return Err(ParseError::UnexpectedContentType(content_type));
    }
    let record_version = r.u16()?;
    if record_version != LEGACY_VERSION {
        return Err(ParseError::UnexpectedLegacyVersion(record_version));
    }
    let record_body = r.vec_u16()?;
    if !r.at_end() {
        return Err(ParseError::TrailingBytes);
    }

    let mut hr = Reader::new(record_body);
    let hs_type = hr.u8()?;
    if hs_type != HS_SERVER_HELLO {
        return Err(ParseError::UnexpectedHandshakeType(hs_type));
    }
    let hs_body = hr.vec_u24()?;
    if !hr.at_end() {
        return Err(ParseError::LengthMismatch);
    }

    let mut b = Reader::new(hs_body);
    let legacy_version = b.u16()?;
    if legacy_version != LEGACY_VERSION {
        return Err(ParseError::UnexpectedLegacyVersion(legacy_version));
    }
    let random: &[u8; 32] = b.take_array()?;
    // HelloRetryRequest is signalled by a magic ServerHello.random value (RFC 8446
    // §4.1.3). Our locked profile already advertises the only group the server can
    // pick, so HRR can only mean misconfiguration or an attack — refuse it.
    if random == &HRR_RANDOM {
        return Err(ParseError::HelloRetryRequested);
    }
    // Downgrade sentinels live in the last 8 bytes of random. A real TLS 1.3-only
    // server would never emit these; an MITM forcing TLS 1.2 would.
    // Slice equality avoids the `try_into().expect(...)` path (the
    // sentinels are `&[u8; 8]`, comparing them against `&[u8]` works
    // via `PartialEq<[u8; 8]> for [u8]`).
    let suffix = &random[24..];
    if suffix == DOWNGRADE_TLS12 || suffix == DOWNGRADE_TLS11_OR_BELOW {
        return Err(ParseError::DowngradeDetected);
    }

    let session_id_echo = b.vec_u8()?;
    // The server MUST echo the client's `legacy_session_id` verbatim
    // (RFC 8446 §4.1.3). The exact match against what we sent happens in the
    // caller (which holds it); here we only bound it to the legal 0..=32.
    if session_id_echo.len() > LEGACY_SESSION_ID_LEN {
        return Err(ParseError::UnexpectedSessionIdEcho);
    }
    let cipher_suite = b.u16()?;
    let suite_accepted = cipher_suite == CIPHER_AES_128_GCM_SHA256
        || (cfg!(feature = "chacha20") && cipher_suite == CIPHER_CHACHA20_POLY1305_SHA256);
    if !suite_accepted {
        return Err(ParseError::UnsupportedCipherSuite(cipher_suite));
    }
    let compression = b.u8()?;
    if compression != 0 {
        return Err(ParseError::UnexpectedCompressionMethod(compression));
    }
    let ext_body = b.vec_u16()?;
    if !b.at_end() {
        return Err(ParseError::TrailingBytes);
    }

    let mut selected_version: Option<u16> = None;
    let mut selected_group: Option<u16> = None;
    #[cfg(feature = "x25519-group")]
    let mut x25519_share: Option<&[u8; 32]> = None;
    #[cfg(feature = "mlkem")]
    let mut hybrid_share: Option<&[u8]> = None;
    #[cfg(feature = "p256-group")]
    let mut p256_share: Option<&[u8; crate::consts::P256_SHARE_BYTES]> = None;

    let mut e = Reader::new(ext_body);
    while !e.at_end() {
        let ext_type = e.u16()?;
        let ext_data = e.vec_u16()?;
        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                if selected_version.is_some() {
                    return Err(ParseError::DuplicateExtension(ext_type));
                }
                // In ServerHello, the body is exactly one ProtocolVersion (u16).
                if ext_data.len() != 2 {
                    return Err(ParseError::BadSupportedVersions);
                }
                let v = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                if v != TLS_1_3 {
                    return Err(ParseError::BadSupportedVersions);
                }
                selected_version = Some(v);
            }
            EXT_KEY_SHARE => {
                if selected_group.is_some() {
                    return Err(ParseError::DuplicateExtension(ext_type));
                }
                // ServerHello key_share: single KeyShareEntry = group(u16) + key(u16-len-prefixed).
                let mut kr = Reader::new(ext_data);
                let group = kr.u16()?;
                let key = kr.vec_u16()?;
                if !kr.at_end() {
                    return Err(ParseError::BadKeyShare);
                }
                if group == KEY_SHARE_GROUP {
                    // Under `mlkem` the key is `ML-KEM-768 ct (1088) || X25519 (32)`.
                    #[cfg(feature = "mlkem")]
                    {
                        // Split only to validate the fixed CT length and expose
                        // the trailing X25519 point; the derive consumes the full
                        // `hybrid_share`.
                        let (_ct, x) = key
                            .split_at_checked(backends::mlkem::MLKEM768_CT_BYTES)
                            .ok_or(ParseError::BadKeyShare)?;
                        x25519_share = Some(x.try_into().map_err(|_| ParseError::BadKeyShare)?);
                        hybrid_share = Some(key);
                    }
                    #[cfg(all(not(feature = "mlkem"), feature = "x25519-group"))]
                    {
                        x25519_share = Some(key.try_into().map_err(|_| ParseError::BadKeyShare)?);
                    }
                    // `x25519-group` off ⇒ KEY_SHARE_GROUP *is* secp256r1: the primary
                    // share is the P-256 SEC1 point.
                    #[cfg(all(not(feature = "mlkem"), not(feature = "x25519-group")))]
                    {
                        p256_share = Some(key.try_into().map_err(|_| ParseError::BadKeyShare)?);
                    }
                } else {
                    // The only other group we can have advertised is secp256r1 as a
                    // second group (X25519 primary + p256-kx).
                    #[cfg(all(feature = "p256-group", feature = "x25519-group"))]
                    if group == NAMED_GROUP_SECP256R1 {
                        p256_share = Some(key.try_into().map_err(|_| ParseError::BadKeyShare)?);
                    } else {
                        return Err(ParseError::BadKeyShare);
                    }
                    #[cfg(not(all(feature = "p256-group", feature = "x25519-group")))]
                    return Err(ParseError::BadKeyShare);
                }
                selected_group = Some(group);
            }
            // RFC 8446 §4.1.4: a client that receives an unrecognized extension
            // in ServerHello MUST abort with `illegal_parameter`. We didn't ask
            // for it, so it shouldn't be here.
            _ => return Err(ParseError::UnknownExtension(ext_type)),
        }
    }

    let selected_group = selected_group.ok_or(ParseError::BadKeyShare)?;
    // The selected group's share must be present (under mlkem the primary path
    // also carries the X25519 component; the ML-KEM ciphertext is checked at
    // decapsulation). The primary group is X25519(MLKEM) under `x25519-group`, else
    // secp256r1.
    #[cfg(feature = "x25519-group")]
    if selected_group == KEY_SHARE_GROUP && x25519_share.is_none() {
        return Err(ParseError::BadKeyShare);
    }
    #[cfg(not(feature = "x25519-group"))]
    if selected_group == KEY_SHARE_GROUP && p256_share.is_none() {
        return Err(ParseError::BadKeyShare);
    }
    Ok(ServerHelloView {
        random,
        session_id_echo,
        cipher_suite,
        selected_version: selected_version.ok_or(ParseError::BadSupportedVersions)?,
        selected_group,
        #[cfg(feature = "x25519-group")]
        x25519_share,
        #[cfg(feature = "mlkem")]
        hybrid_share,
        #[cfg(feature = "p256-group")]
        p256_share,
    })
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn at_end(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        if self.remaining() < n {
            return Err(ParseError::Truncated);
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn take_array<const N: usize>(&mut self) -> Result<&'a [u8; N], ParseError> {
        let slice = self.take(N)?;
        // `take(N)` guarantees `slice.len() == N`, so the `try_from` here
        // is statically infallible — but we map the error rather than
        // `expect(...)`-ing to keep the panic-machinery path out of the
        // binary. The dead `Err` arm is dropped by codegen.
        <&[u8; N]>::try_from(slice).map_err(|_| ParseError::Truncated)
    }

    fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ParseError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u24(&mut self) -> Result<u32, ParseError> {
        let bytes = self.take(3)?;
        Ok(u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]))
    }

    fn vec_u8(&mut self) -> Result<&'a [u8], ParseError> {
        let n = self.u8()? as usize;
        self.take(n)
    }

    fn vec_u16(&mut self) -> Result<&'a [u8], ParseError> {
        let n = self.u16()? as usize;
        self.take(n)
    }

    fn vec_u24(&mut self) -> Result<&'a [u8], ParseError> {
        // 24-bit lengths exceed `u16::MAX` and so don't fit a 16-bit `usize`.
        // Use `try_into` instead of `as usize` so the truncation surfaces
        // as a clean parse error rather than a silent slice underflow.
        let n: usize = self.u24()?.try_into().map_err(|_| ParseError::Truncated)?;
        self.take(n)
    }
}

// In this repository the fixtures dev-dependency turns `ed25519` on. The
// published crate has that path dependency stripped, so there the feature
// has to be asked for.
#[cfg(all(test, not(feature = "ed25519")))]
compile_error!("krabitls's tests replay Ed25519 fixtures: add `--features ed25519`");

#[cfg(test)]
mod tests;

// Gated behind `backend-matrix` (not bare `cfg(test)`) so the git-only
// `_patched` dev-deps it references don't break `cargo test` on the published
// crate, where cargo strips them from the manifest. CI runs it explicitly.
#[cfg(all(test, feature = "backend-matrix"))]
mod backend_matrix;
