//! RSA signatures as the verifier seam carries them.

/// RSA-PSS signature wrapper for the canonical [`signature::Verifier`]
/// interface. Borrows the raw signature bytes; length must match the
/// modulus (128 B for RSA-1024, 256 B for RSA-2048).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaPssSig<'a>(pub &'a [u8]);

/// RSA-PKCS#1-v1.5 signature wrapper for [`signature::Verifier`].
#[cfg(not(feature = "rsa_pss_only"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaPkcs1Sig<'a>(pub &'a [u8]);

/// Cert / CertificateVerify RSA signature carrying its padding scheme alongside
/// the raw bytes, so one prepared verifier serves the unified
/// [`signature::Verifier`] surface across PSS and PKCS#1-v1.5 without the caller
/// picking the wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaSig<'a> {
    pub scheme: crate::traits::cert::RsaCertSigAlg,
    pub bytes: &'a [u8],
}
