//! Client-auth signing on a `krabi-crypto-hal` machine.

#[cfg(feature = "rsa-3072")]
use krabi_crypto_hal::alg::RsaPss3072Sha256;
#[cfg(feature = "rsa-4096")]
use krabi_crypto_hal::alg::RsaPss4096Sha256;
#[cfg(feature = "rsa-certs")]
use krabi_crypto_hal::alg::{ByteArray, RsaPss2048Sha256, SigAlg};
use krabi_crypto_hal::alg::{EcdsaP256 as HalEcdsaP256, Ed25519 as HalEd25519, Sha256};
use krabi_crypto_hal::{Hash, Sign, SigningKey};
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

#[cfg(feature = "rsa-certs")]
use crate::consts::SIG_SCHEME_RSA_PSS_RSAE_SHA256;
use crate::consts::{SIG_SCHEME_ECDSA_P256, SIG_SCHEME_ED25519};
use crate::traits::client_auth::{ClientAuth, ClientAuthError, ClientSignature};

fn draw<R: TryCryptoRng + ?Sized>(
    rng: &mut R,
    entropy: &mut [u8; 32],
) -> Result<(), ClientAuthError> {
    rng.try_fill_bytes(entropy)
        .map_err(|_| ClientAuthError::Rng)
}

/// Signs the client's `CertificateVerify` with an Ed25519 key the
/// connection's machine holds.
///
/// `K` is the machine's own key representation: in memory, or a slot in a
/// secure element. krabitls only lends the handle back to the machine. The
/// machine hashes the signed content itself.
pub struct CryptoHalEd25519Signer<'a, K> {
    key: &'a SigningKey<HalEd25519, K>,
    cert_der: &'a [u8],
}

impl<'a, K> CryptoHalEd25519Signer<'a, K> {
    /// `cert_der` is the DER leaf certifying the key's public half.
    pub const fn new(key: &'a SigningKey<HalEd25519, K>, cert_der: &'a [u8]) -> Self {
        Self { key, cert_der }
    }
}

impl<R, H> ClientAuth<R, H> for CryptoHalEd25519Signer<'_, H::SigningKey>
where
    R: TryCryptoRng + ?Sized,
    H: Sign<HalEd25519> + ?Sized,
{
    fn cert_der(&self) -> &[u8] {
        self.cert_der
    }

    fn scheme(&self) -> u16 {
        SIG_SCHEME_ED25519
    }

    fn sign(
        &self,
        machine: &mut H,
        content: &[u8],
        rng: &mut R,
    ) -> Result<ClientSignature, ClientAuthError> {
        let mut entropy = Zeroizing::new([0u8; 32]);
        draw(rng, &mut entropy)?;
        let mut signature = [0u8; 64];
        machine.sign(self.key, content, &entropy, &mut signature)?;
        ClientSignature::from_slice(&signature).map_err(|_| ClientAuthError::Signer)
    }
}

/// Signs the client's `CertificateVerify` with an ECDSA P-256 key the
/// connection's machine holds: the SHA-256 of the signed content and the
/// signature.
///
/// `K` is the machine's own key representation, as for
/// [`CryptoHalEd25519Signer`]. The content is hashed while the handshake's
/// transcript hash is open, so the machine needs a second hash state.
pub struct CryptoHalEcdsaP256Signer<'a, K> {
    key: &'a SigningKey<HalEcdsaP256, K>,
    cert_der: &'a [u8],
}

impl<'a, K> CryptoHalEcdsaP256Signer<'a, K> {
    /// `cert_der` is the DER leaf certifying the key's public half.
    pub const fn new(key: &'a SigningKey<HalEcdsaP256, K>, cert_der: &'a [u8]) -> Self {
        Self { key, cert_der }
    }
}

impl<R, H> ClientAuth<R, H> for CryptoHalEcdsaP256Signer<'_, H::SigningKey>
where
    R: TryCryptoRng + ?Sized,
    H: Sign<HalEcdsaP256> + Hash<Sha256> + ?Sized,
{
    fn cert_der(&self) -> &[u8] {
        self.cert_der
    }

    fn scheme(&self) -> u16 {
        SIG_SCHEME_ECDSA_P256
    }

    fn sign(
        &self,
        machine: &mut H,
        content: &[u8],
        rng: &mut R,
    ) -> Result<ClientSignature, ClientAuthError> {
        let mut entropy = Zeroizing::new([0u8; 32]);
        draw(rng, &mut entropy)?;
        let mut hashed = [0u8; 32];
        Hash::<Sha256>::digest(machine, content, &mut hashed)
            .map_err(|_| ClientAuthError::Machine)?;
        let mut r_s = [0u8; 64];
        Sign::<HalEcdsaP256>::sign(machine, self.key, &hashed, &entropy, &mut r_s)?;
        let (r, s) = r_s.split_at(32);
        der_ecdsa_sig(r, s)
    }
}

/// An RSA-PSS marker at a modulus width this build accepts: 2048 bits, and
/// 3072 or 4096 under `rsa-3072` or `rsa-4096`.
#[cfg(feature = "rsa-certs")]
pub trait RsaPssWidth: SigAlg<Input = [u8; 32], Entropy = [u8; 32]> + sealed::Sealed {}

#[cfg(feature = "rsa-certs")]
mod sealed {
    pub trait Sealed {}
}

#[cfg(feature = "rsa-certs")]
macro_rules! rsa_pss_width {
    ($marker:ty) => {
        impl sealed::Sealed for $marker {}
        impl RsaPssWidth for $marker {}
    };
}

#[cfg(feature = "rsa-certs")]
rsa_pss_width!(RsaPss2048Sha256);
#[cfg(feature = "rsa-3072")]
rsa_pss_width!(RsaPss3072Sha256);
#[cfg(feature = "rsa-4096")]
rsa_pss_width!(RsaPss4096Sha256);

/// Signs the client's `CertificateVerify` with `rsa_pss_rsae_sha256` and an
/// RSA key the connection's machine holds, at the width of marker `S`.
///
/// `K` is the machine's own key representation, as for
/// [`CryptoHalEd25519Signer`]. The machine does the PSS encoding and any
/// blinding. As for [`CryptoHalEcdsaP256Signer`], the content is hashed on
/// the machine while the transcript hash is open.
#[cfg(feature = "rsa-certs")]
pub struct CryptoHalRsaSigner<'a, S, K> {
    key: &'a SigningKey<S, K>,
    cert_der: &'a [u8],
}

#[cfg(feature = "rsa-certs")]
impl<'a, S, K> CryptoHalRsaSigner<'a, S, K> {
    /// `cert_der` is the DER leaf certifying the key's public half.
    pub const fn new(key: &'a SigningKey<S, K>, cert_der: &'a [u8]) -> Self {
        Self { key, cert_der }
    }
}

#[cfg(feature = "rsa-certs")]
impl<R, H, S> ClientAuth<R, H> for CryptoHalRsaSigner<'_, S, H::SigningKey>
where
    R: TryCryptoRng + ?Sized,
    S: RsaPssWidth,
    H: Sign<S> + Hash<Sha256> + ?Sized,
{
    fn cert_der(&self) -> &[u8] {
        self.cert_der
    }

    fn scheme(&self) -> u16 {
        SIG_SCHEME_RSA_PSS_RSAE_SHA256
    }

    fn sign(
        &self,
        machine: &mut H,
        content: &[u8],
        rng: &mut R,
    ) -> Result<ClientSignature, ClientAuthError> {
        let mut entropy = Zeroizing::new([0u8; 32]);
        draw(rng, &mut entropy)?;
        let mut hashed = [0u8; 32];
        Hash::<Sha256>::digest(machine, content, &mut hashed)
            .map_err(|_| ClientAuthError::Machine)?;
        let mut signature = S::Signature::zeroed();
        Sign::<S>::sign(machine, self.key, &hashed, &entropy, &mut signature)?;
        ClientSignature::from_slice(signature.as_ref()).map_err(|_| ClientAuthError::Signer)
    }
}

/// Append `bytes` (a big-endian scalar half) as a minimal DER INTEGER.
fn der_int(bytes: &[u8], out: &mut ClientSignature) -> Result<(), ClientAuthError> {
    let mut v = bytes;
    while v.len() > 1 && v[0] == 0 {
        v = &v[1..];
    }
    // A leading 0x80+ byte reads as a negative INTEGER; prepend 0x00 to keep it
    // positive, per DER.
    let pad = v[0] & 0x80 != 0;
    out.push(0x02).map_err(|_| ClientAuthError::Signer)?;
    out.push((v.len() + pad as usize) as u8)
        .map_err(|_| ClientAuthError::Signer)?;
    if pad {
        out.push(0x00).map_err(|_| ClientAuthError::Signer)?;
    }
    out.extend_from_slice(v)
        .map_err(|_| ClientAuthError::Signer)?;
    Ok(())
}

/// DER `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` from the P1363
/// halves. P-256/P-384 bodies stay < 128 bytes, so the SEQUENCE length is one
/// byte.
pub(crate) fn der_ecdsa_sig(r: &[u8], s: &[u8]) -> Result<ClientSignature, ClientAuthError> {
    let mut body = ClientSignature::new();
    der_int(r, &mut body)?;
    der_int(s, &mut body)?;
    let mut out = ClientSignature::new();
    out.push(0x30).map_err(|_| ClientAuthError::Signer)?;
    out.push(body.len() as u8)
        .map_err(|_| ClientAuthError::Signer)?;
    out.extend_from_slice(&body)
        .map_err(|_| ClientAuthError::Signer)?;
    Ok(out)
}

#[cfg(test)]
mod tests;
