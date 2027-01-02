//! Caller-supplied client authentication for TLS 1.3 mutual auth.

use heapless::Vec;
use rand_core::TryCryptoRng;

/// Largest client-auth signature krabitls buffers. RSA-PSS is modulus-width, so
/// this tracks the widest enabled RSA width (512 for 4096, 384 for 3072, 256 for
/// 2048). Below RSA it floors at 112 — a DER-encoded P-384 `ECDSA-Sig-Value`
/// (SEQUENCE of two ≤49-byte INTEGERs) — so a caller-supplied ECDSA/HSM signer
/// fits with no `ecdsa-certs` cargo feature toggled; Ed25519 (64 B) fits within it.
pub const MAX_CLIENT_SIG_LEN: usize = if cfg!(feature = "rsa-4096") {
    512
} else if cfg!(feature = "rsa-3072") {
    384
} else if cfg!(feature = "rsa-certs") {
    256
} else {
    112
};

/// A `CertificateVerify` signature produced by a [`ClientAuth`] implementation.
/// Length depends on the scheme (64 B for ed25519).
pub type ClientSignature = Vec<u8, MAX_CLIENT_SIG_LEN>;

/// A [`ClientAuth`] implementation could not produce a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClientAuthError {
    #[error("client signer failed to produce a signature")]
    Signer,
    #[error("no entropy for the client signature")]
    Rng,
    #[error("the machine rejected the client signing key")]
    BadKey,
    #[error("the machine refused to sign with the client key")]
    Refused,
    #[error("the machine failed while signing")]
    Machine,
}

impl<E: krabi_crypto_hal::Error> From<E> for ClientAuthError {
    fn from(e: E) -> Self {
        match e.kind() {
            krabi_crypto_hal::ErrorKind::InvalidInput => Self::BadKey,
            krabi_crypto_hal::ErrorKind::Denied => Self::Refused,
            _ => Self::Machine,
        }
    }
}

/// Client authentication material, supplied by the caller when the server
/// sends a `CertificateRequest` (RFC 8446 §4.3.2).
///
/// The private key never enters krabitls: implement [`ClientAuth::sign`]
/// against an in-memory key, an HSM, a secure element, etc. Single-certificate
/// chains only for now (one leaf, no intermediates).
///
/// `R` is the connection's RNG type and `H` its machine. The trait is
/// parameterized over them (rather than taking generic methods) so it stays
/// object-safe: a signer can be erased behind `dyn ClientAuth<R, H>` for one
/// fixed `R` and `H` per binary, so wiring a signer doesn't monomorphize the
/// handshake per key type. A signer that does not use the machine implements
/// the trait for every `H`.
pub trait ClientAuth<R: TryCryptoRng + ?Sized, H: ?Sized = ()> {
    /// DER of the client's leaf certificate, sent in the client `Certificate`
    /// message.
    fn cert_der(&self) -> &[u8];

    /// The TLS 1.3 `SignatureScheme` code point this signer produces for
    /// `CertificateVerify` (e.g. `0x0807` = ed25519).
    fn scheme(&self) -> u16;

    /// Sign the `CertificateVerify` signed-content (RFC 8446 §4.4.3) — the
    /// 64-space pad, the `"TLS 1.3, client CertificateVerify"` context, a
    /// separator, and the handshake transcript hash, assembled by krabitls.
    ///
    /// `machine` is the connection's, between its other operations of the
    /// handshake. `rng` is the live connection RNG. Every bundled signer —
    /// RSA-PSS, ECDSA, and Ed25519 (via `RandomizedSigner`) — draws its nonce
    /// hedge / PSS salt / DPA blinder from it, so a failing `rng` yields
    /// `ClientAuthError`. A custom deterministic impl may ignore it.
    fn sign(
        &self,
        machine: &mut H,
        content: &[u8],
        rng: &mut R,
    ) -> Result<ClientSignature, ClientAuthError>;
}
