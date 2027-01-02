//! `ClientConfig` trait + bundled `DefaultConfig` / `AesOnlyConfig`.
//! Buffer sizes live on [`super::Scratch`], not here.

use crate::backends::{DerCert, RustCrypto};
use crate::traits::verify_provider::VerifiesOn;
use crate::traits::{CertParser, KxBackend, Machine};

/// Compile-time suite policy. Each variant exists only when its
/// corresponding `feature = "cipher-aes"` / `feature = "chacha20"`
/// pair is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSuitePolicy {
    /// AES-128-GCM only.
    #[cfg(feature = "cipher-aes")]
    AesOnly,
    /// Both suites; ChaCha advertised first.
    #[cfg(all(feature = "cipher-aes", feature = "chacha20"))]
    AesAndChaCha,
    /// ChaCha20-Poly1305 only.
    #[cfg(feature = "chacha20")]
    ChaChaOnly,
}

pub trait ClientConfig {
    /// The machine for the transcript hash, the key schedule and the record
    /// AEAD. A stream holds one: a value of a software machine, or `&mut` a board's.
    type Machine: Machine;
    /// Cert DER parser (extracts SAN, validity, subject pubkey).
    type CertParser: CertParser;
    /// Signature-verification backend covering every cert-signature algorithm
    /// behind one type (see [`VerifierBackend`](crate::traits::VerifierBackend)).
    /// Its verifiers are handed the machine, so one that verifies on it names
    /// what the machine has to do (see [`VerifiesOn`]).
    type Verifiers: VerifiesOn<Self::Machine>;
    /// Key-exchange backend naming the [`KxGroup`](crate::traits::KxGroup) for
    /// each named group the build advertises (see [`KxBackend`]). Its groups
    /// are handed the machine too.
    type Kx: KxBackend<Self::Machine>;

    const SUITES: ConfigSuitePolicy;
}

/// Bundled default: `RustCrypto` for all slots; suite policy follows `chacha20`.
#[derive(Debug, Clone, Copy)]
pub struct DefaultConfig;

impl ClientConfig for DefaultConfig {
    type Machine = RustCrypto;
    type CertParser = DerCert;
    type Verifiers = RustCrypto;
    type Kx = RustCrypto;

    #[cfg(all(feature = "cipher-aes", feature = "chacha20"))]
    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesAndChaCha;
    #[cfg(all(feature = "cipher-aes", not(feature = "chacha20")))]
    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
    #[cfg(all(not(feature = "cipher-aes"), feature = "chacha20"))]
    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::ChaChaOnly;
}
