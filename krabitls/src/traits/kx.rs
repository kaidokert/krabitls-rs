//! Pluggable key-exchange backend
//! and [`VerifierBackend`](crate::traits::VerifierBackend).
//!
//! A [`KxBackend`] names one [`KxGroup`] per TLS 1.3 named group the profile
//! can advertise. Each group is KEM/DH-shaped: [`KxGroup::generate`] draws an
//! ephemeral keypair and yields the wire `key_share`, [`KxGroup::derive`]
//! consumes the ephemeral secret against the server's share to produce the IKM.
//! The default [`RustCrypto`](crate::backends::RustCrypto) wiring delegates to
//! the bundled X25519 / P-256 / ML-KEM primitives.

use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

// Longest client `key_share` this build can emit — the largest enabled group's
// `CLIENT_SHARE_LEN`. X25519MLKEM768 (ML-KEM ek ‖ X25519 pub) dominates when
// present; otherwise P-256's SEC1 point (65) or X25519's 32. Mirrors the
// `KEY_SHARE_KEY_LEN` selection in the crate root.
#[cfg(feature = "mlkem")]
pub const MAX_CLIENT_SHARE_LEN: usize = crate::backends::mlkem::MLKEM768_EK_BYTES + 32;
#[cfg(all(not(feature = "mlkem"), feature = "p256-group"))]
pub const MAX_CLIENT_SHARE_LEN: usize = crate::consts::P256_SHARE_BYTES;
#[cfg(all(not(feature = "mlkem"), not(feature = "p256-group")))]
pub const MAX_CLIENT_SHARE_LEN: usize = 32;

/// Longest IKM a group derives: 64 for the X25519MLKEM768 hybrid (two 32-byte
/// secrets concatenated), 32 for the classical groups.
pub const MAX_SHARED_SECRET_LEN: usize = 64;

/// Fixed-capacity holder for a client `key_share`, sized to the largest group
/// this build can emit ([`MAX_CLIENT_SHARE_LEN`]). Filled by
/// [`KxGroup::generate`] and read by the ClientHello writer.
/// A [`ClientShareBuf::extend_from_slice`] would exceed [`MAX_CLIENT_SHARE_LEN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("client key_share exceeds the maximum length")]
pub struct CapacityError;

#[derive(Clone)]
pub struct ClientShareBuf {
    buf: [u8; MAX_CLIENT_SHARE_LEN],
    len: usize,
}

impl ClientShareBuf {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; MAX_CLIENT_SHARE_LEN],
            len: 0,
        }
    }

    /// A share of exactly `bytes`, sized to fit at compile time.
    pub(crate) const fn from_array<const N: usize>(bytes: [u8; N]) -> Self {
        const { assert!(N <= MAX_CLIENT_SHARE_LEN) }
        let mut buf = [0u8; MAX_CLIENT_SHARE_LEN];
        let mut i = 0;
        while i < N {
            buf[i] = bytes[i];
            i += 1;
        }
        Self { buf, len: N }
    }

    /// Append `bytes`; `Err` if it would exceed [`MAX_CLIENT_SHARE_LEN`].
    pub fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), CapacityError> {
        let end = self.len.checked_add(bytes.len()).ok_or(CapacityError)?;
        if end > MAX_CLIENT_SHARE_LEN {
            return Err(CapacityError);
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Default for ClientShareBuf {
    fn default() -> Self {
        Self::new()
    }
}

/// Zeroize-on-drop holder for a derived IKM (32 or 64 bytes).
pub struct SharedSecretBuf {
    buf: Zeroizing<[u8; MAX_SHARED_SECRET_LEN]>,
    len: usize,
}

impl SharedSecretBuf {
    /// Copy `bytes` (its length clamped to [`MAX_SHARED_SECRET_LEN`]) into a
    /// fresh zeroizing holder.
    pub fn from_slice(bytes: &[u8]) -> Self {
        let len = bytes.len().min(MAX_SHARED_SECRET_LEN);
        let mut buf = Zeroizing::new([0u8; MAX_SHARED_SECRET_LEN]);
        buf[..len].copy_from_slice(&bytes[..len]);
        Self { buf, len }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Why a [`KxGroup`] operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KxError {
    /// No usable entropy could be drawn.
    #[error("no usable entropy for the key share")]
    Rng,
    /// The server's share is malformed, or the group rejects it (off the
    /// curve, low order, an all-zero result).
    #[error("server key share rejected")]
    BadShare,
    /// The machine failed.
    #[error("the machine failed in key exchange")]
    Machine,
}

/// One TLS 1.3 key-exchange named group, run on a machine of type `H`.
/// Ephemeral-only: [`generate`](Self::generate) hands back the `key_share`
/// bytes and a secret held through the typestate; [`derive`](Self::derive)
/// consumes that secret against the server's share to yield the IKM, and
/// [`discard`](Self::discard) gives back one the handshake will not use.
/// A software group ignores the machine.
pub trait KxGroup<H: ?Sized> {
    /// `supported_groups` / `key_share` codepoint (e.g. `0x001d` X25519).
    const NAMED_GROUP: u16;
    /// Bytes written into the client `key_share` entry.
    const CLIENT_SHARE_LEN: usize;
    /// IKM length (32 for X25519 / P-256, 64 for the hybrid).
    const SHARED_SECRET_LEN: usize;

    /// Ephemeral private holder, moved (not copied) through the typestate.
    /// Every one reaches [`derive`](Self::derive) or
    /// [`discard`](Self::discard), so a handle to a hardware slot is freed;
    /// one that holds the scalar itself should still clear it on drop, as the
    /// bundled groups do with [`Zeroizing`].
    type Secret;

    fn generate<R: TryCryptoRng + ?Sized>(
        machine: &mut H,
        rng: &mut R,
    ) -> Result<(Self::Secret, ClientShareBuf), KxError>;

    /// Consume `secret` against the server's `key_share` and return the IKM.
    fn derive(
        machine: &mut H,
        secret: Self::Secret,
        server_share: &[u8],
    ) -> Result<SharedSecretBuf, KxError>;

    /// Give back a secret that will not be agreed.
    fn discard(machine: &mut H, secret: Self::Secret) {
        let _ = machine;
        drop(secret);
    }
}

/// A named group the backend cannot run. Its key share is never generated, so
/// a connection that needs it fails with [`KxError::Machine`].
#[cfg(any(
    all(feature = "x25519-group", not(feature = "x25519-kx")),
    all(feature = "p256-group", not(feature = "p256-kx"))
))]
#[derive(Debug, Clone, Copy, Default)]
pub struct NoGroup<const NAMED_GROUP: u16, const SHARE_LEN: usize, const SECRET_LEN: usize>;

#[cfg(any(
    all(feature = "x25519-group", not(feature = "x25519-kx")),
    all(feature = "p256-group", not(feature = "p256-kx"))
))]
impl<H: ?Sized, const NAMED_GROUP: u16, const SHARE_LEN: usize, const SECRET_LEN: usize> KxGroup<H>
    for NoGroup<NAMED_GROUP, SHARE_LEN, SECRET_LEN>
{
    const NAMED_GROUP: u16 = NAMED_GROUP;
    const CLIENT_SHARE_LEN: usize = SHARE_LEN;
    const SHARED_SECRET_LEN: usize = SECRET_LEN;
    type Secret = core::convert::Infallible;

    fn generate<R: TryCryptoRng + ?Sized>(
        _: &mut H,
        _: &mut R,
    ) -> Result<(Self::Secret, ClientShareBuf), KxError> {
        Err(KxError::Machine)
    }

    fn derive(_: &mut H, secret: Self::Secret, _: &[u8]) -> Result<SharedSecretBuf, KxError> {
        match secret {}
    }
}

/// The single key-exchange backend a [`ClientConfig`](crate::client::ClientConfig)
/// threads: it names the concrete [`KxGroup`] for each named group the build can
/// advertise, on machines of type `H`.
pub trait KxBackend<H: ?Sized> {
    #[cfg(feature = "x25519-group")]
    type X25519: KxGroup<H>;
    #[cfg(feature = "p256-group")]
    type P256: KxGroup<H>;
    /// The X25519MLKEM768 hybrid as one composite group
    /// (draft-ietf-tls-ecdhe-mlkem).
    #[cfg(feature = "mlkem")]
    type X25519MlKem768: KxGroup<H>;
}
