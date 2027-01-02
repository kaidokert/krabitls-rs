//! The [`Machine`] krabitls runs SHA-256, HKDF-SHA-256 and the record AEAD
//! on, and the errors the key schedule reports for it.
//!
//! The TLS 1.3 key-schedule helpers built on top live in [`crate::hkdf`].

#[cfg(any(feature = "cipher-aes", feature = "chacha20"))]
use krabi_crypto_hal::AeadImportKey;
#[cfg(feature = "cipher-aes")]
use krabi_crypto_hal::alg::Aes128Gcm;
#[cfg(feature = "chacha20")]
use krabi_crypto_hal::alg::ChaCha20Poly1305;
use krabi_crypto_hal::alg::Sha256;
use krabi_crypto_hal::{ErrorKind, HashSnapshot, Hkdf};

/// What krabitls asks of a crypto machine: SHA-256 with a snapshot for the
/// handshake transcript, HKDF-SHA-256 for the key schedule, and the AEAD of
/// each record cipher suite the build has.
///
/// Implemented for every type with the `krabi-crypto-hal` traits it names,
/// which includes `&mut T`. [`RustCrypto`](crate::backends::RustCrypto) is
/// the software machine.
///
/// The transcript hash stays open while the key schedule and certificate
/// verification run, so a machine has to serve other SHA-256 work while one
/// state is outstanding.
///
/// The machine holds each traffic key from the moment it is derived until
/// the connection destroys it: two at a time, and a third for the moment a
/// `KeyUpdate` takes to replace one.
pub trait Machine: Hkdf<Sha256> + HashSnapshot<Sha256> + AesGcmMachine + ChaChaMachine {}

impl<T> Machine for T where
    T: Hkdf<Sha256> + HashSnapshot<Sha256> + AesGcmMachine + ChaChaMachine + ?Sized
{
}

/// AES-128-GCM, asked of a [`Machine`] when the `cipher-aes` feature is on.
#[cfg(feature = "cipher-aes")]
pub trait AesGcmMachine: AeadImportKey<Aes128Gcm> {}
#[cfg(feature = "cipher-aes")]
impl<T: AeadImportKey<Aes128Gcm> + ?Sized> AesGcmMachine for T {}
#[cfg(not(feature = "cipher-aes"))]
pub trait AesGcmMachine {}
#[cfg(not(feature = "cipher-aes"))]
impl<T: ?Sized> AesGcmMachine for T {}

/// ChaCha20-Poly1305, asked of a [`Machine`] when the `chacha20` feature is
/// on.
#[cfg(feature = "chacha20")]
pub trait ChaChaMachine: AeadImportKey<ChaCha20Poly1305> {}
#[cfg(feature = "chacha20")]
impl<T: AeadImportKey<ChaCha20Poly1305> + ?Sized> ChaChaMachine for T {}
#[cfg(not(feature = "chacha20"))]
pub trait ChaChaMachine {}
#[cfg(not(feature = "chacha20"))]
impl<T: ?Sized> ChaChaMachine for T {}

/// The portable error exposed when a SHA-256/HKDF engine fails.
///
/// Hardware adapters retain their device-specific diagnostic separately; the
/// TLS core only needs to distinguish a backend failure from input sizing.
#[derive(Debug, PartialEq, Eq, Clone, Copy, thiserror::Error)]
pub enum HkdfBackendError {
    /// The selected SHA-256/HKDF backend could not complete the operation.
    #[error("SHA-256/HKDF backend failed")]
    Failed,
}

/// How an HKDF-Expand on the machine failed.
#[derive(Debug, PartialEq, Eq, Clone, Copy, thiserror::Error)]
pub enum HkdfExpandError {
    /// `out.len() > 255 * hash_len`. For SHA-256 that's 8160 bytes
    /// (RFC 5869's hard cap on HKDF-Expand output).
    #[error("HKDF-Expand output exceeds 255 * hash_len")]
    OutputTooLong,
    /// PRK was rejected by the backend (e.g. wrong size). The trait's
    /// `prk: &[u8; 32]` type makes this statically unreachable for
    /// well-behaved backends, but the variant exists so impls don't have
    /// to `.expect()` the underlying crate's fallible constructor.
    #[error("HKDF backend rejected the PRK")]
    InvalidPrk,
    /// The backend could not complete the operation.
    #[error(transparent)]
    Backend(#[from] HkdfBackendError),
}

impl<E: krabi_crypto_hal::Error> From<E> for HkdfBackendError {
    fn from(_: E) -> Self {
        Self::Failed
    }
}

impl<E: krabi_crypto_hal::Error> From<E> for HkdfExpandError {
    fn from(e: E) -> Self {
        match e.kind() {
            ErrorKind::Length => Self::OutputTooLong,
            _ => Self::Backend(HkdfBackendError::Failed),
        }
    }
}
