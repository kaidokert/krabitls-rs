//! Default backend implementations of the crate-internal swap-point
//! interfaces.
//!
//! - [`RustCrypto`] — bundled defaults wired to the RustCrypto crates
//!   (`sha2 + hmac + hkdf + aes-gcm`) for HKDF + AEAD, and, with
//!   `feature = "ed25519"`, to `ed25519_heapless` for Ed25519 verification.
//!   Without that feature it refuses Ed25519 keys. Pick this marker when you
//!   want "the obvious thing." Most callers do. As a machine it also runs,
//!   with the feature that pulls each crate, Ed25519, ECDSA P-256/P-384,
//!   X25519, P-256 and RSA, so the `CryptoHal*` backends and signers run on
//!   it unchanged.
//! - [`DerCert`] — `CertParser` impl. With `feature = "cert-der"`
//!   (default), backed by the `der` crate. Without it, backed by an
//!   in-tree hand-rolled TLV walker — drops the `der` dependency at the
//!   cost of an unaudited parser.
//! - `JedisctCrypto` (feature `jedisct`) — alternate machine for SHA-256
//!   and HKDF on jedisct1's `hmac-sha256`.
//! - [`SoftAead`] — wraps a machine that has the hash and HKDF and gives
//!   it the record AEADs in software.
//! - [`CryptoHalEd25519<B>`], `CryptoHalEcdsaP256<B>` and
//!   `CryptoHalEcdsaP384<B>` (feature `ecdsa-certs`) —
//!   verifier backend `B` with that algorithm verified by the connection's
//!   machine.
//! - `CryptoHalRsa<B>` (feature `rsa-crypto-hal`) — verifier backend `B`
//!   with RSA verification on the connection's machine, such as one with a
//!   public-key accelerator.

// Backend submodules are private; reach the public markers via the
// re-exports at this level (`krabitls::backends::{RustCrypto, ...}`).
// First: its macros are used by the machines below.
#[macro_use]
mod soft_aead;

#[cfg(any(feature = "ed25519", feature = "rsa", feature = "ecdsa"))]
pub(crate) mod client_auth;
pub(crate) mod crypto_hal_kx;
#[cfg(feature = "rsa-crypto-hal")]
pub(crate) mod crypto_hal_rsa;
pub(crate) mod crypto_hal_sig;
pub(crate) mod crypto_hal_sign;
#[cfg(feature = "cert-der")]
pub(crate) mod der_cert;
#[cfg(feature = "p256-kx")]
pub(crate) mod ecdhe;
#[cfg(feature = "x25519-kx")]
pub(crate) mod ecdhe_x25519;
#[cfg(feature = "ecdsa-certs")]
pub(crate) mod ecdsa_sig;
#[cfg(feature = "ecdsa")]
pub(crate) mod ecdsa_verify;
#[cfg(feature = "ed25519")]
pub(crate) mod ed25519_verify;
#[cfg(feature = "jedisct")]
pub(crate) mod jedisct;
#[cfg(feature = "mldsa")]
pub(crate) mod mldsa_verify;
#[cfg(feature = "mlkem")]
pub(crate) mod mlkem;
pub(crate) mod pin_or_self_signed;
pub(crate) mod pinned_roots;
#[cfg(feature = "rsa-certs")]
pub(crate) mod rsa_sig;
#[cfg(feature = "rsa")]
pub(crate) mod rsa_verify;
pub(crate) mod rustcrypto;
pub use soft_aead::{SoftAead, SoftAeadError};
pub(crate) mod tlv;
#[cfg(not(feature = "cert-der"))]
pub(crate) mod tlv_cert;

#[cfg(feature = "ecdsa")]
pub use client_auth::EcdsaClientAuth;
#[cfg(feature = "ed25519")]
pub use client_auth::Ed25519ClientAuth;
#[cfg(feature = "rsa")]
pub use client_auth::RsaClientAuth;
#[cfg(feature = "p256-group")]
pub use crypto_hal_kx::{CryptoHalP256, CryptoHalP256Group};
#[cfg(feature = "x25519-group")]
pub use crypto_hal_kx::{CryptoHalX25519, CryptoHalX25519Group};
#[cfg(feature = "rsa-crypto-hal")]
pub use crypto_hal_rsa::{CryptoHalRsa, CryptoHalRsaKey};
#[cfg(feature = "ecdsa-certs")]
pub use crypto_hal_sig::{
    CryptoHalEcdsaP256, CryptoHalEcdsaP256Key, CryptoHalEcdsaP384, CryptoHalEcdsaP384Key,
};
pub use crypto_hal_sig::{CryptoHalEd25519, CryptoHalEd25519Key};
pub use crypto_hal_sign::{CryptoHalEcdsaP256Signer, CryptoHalEd25519Signer};
#[cfg(feature = "rsa-certs")]
pub use crypto_hal_sign::{CryptoHalRsaSigner, RsaPssWidth};
#[cfg(feature = "cert-der")]
pub use der_cert::DerCert;
#[allow(unused_imports)]
#[cfg(feature = "ecdsa-certs")]
pub use ecdsa_sig::EcdsaDerSig;
#[cfg(feature = "jedisct")]
pub use jedisct::JedisctCrypto;
// Re-exports purely for the external API surface — nothing in-crate
// uses these paths, so silence the unused-import lint.
#[allow(unused_imports)]
#[cfg(feature = "mldsa")]
pub use mldsa_verify::{MlDsaSig, MlDsaVerifierKey, MlDsaVerifyError};
#[allow(unused_imports)]
#[cfg(feature = "mlkem")]
pub use mlkem::{MLKEM768_CT_BYTES, MLKEM768_EK_BYTES, MLKEM768_SS_BYTES, MlKem768, MlKem768Error};
pub use pin_or_self_signed::{
    PinOrSelfSigned, PinOrSelfSignedError, PinnedPubkeyOwned, PinnedPubkeyOwnedError,
};
pub use pinned_roots::{Anchor, DEFAULT_CHAIN_DEPTH, PinnedRoots, PinnedRootsError};
#[allow(unused_imports)]
#[cfg(all(feature = "rsa-certs", not(feature = "rsa_pss_only")))]
pub use rsa_sig::RsaPkcs1Sig;
#[allow(unused_imports)]
#[cfg(feature = "rsa-certs")]
pub use rsa_sig::RsaPssSig;
#[allow(unused_imports)]
#[cfg(feature = "rsa-certs")]
pub use rsa_sig::RsaSig;
#[cfg(feature = "rsa")]
pub use rsa_verify::{RsaVerifierKey, RsaVerifyError};
pub use rustcrypto::RustCrypto;
// Bundled key-exchange group markers a downstream `KxBackend` names, cfg-gated
// like the primitives they wrap.
#[cfg(feature = "p256-kx")]
pub use rustcrypto::P256Group;
#[cfg(feature = "x25519-kx")]
pub use rustcrypto::X25519Group;
#[cfg(feature = "mlkem")]
pub use rustcrypto::X25519MlKem768Group;
#[cfg(not(feature = "cert-der"))]
pub use tlv_cert::DerCert;
