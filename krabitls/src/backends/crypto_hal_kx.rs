//! X25519 and P-256 key exchange on a `krabi-crypto-hal` machine.

use core::marker::PhantomData;

#[cfg(feature = "p256-group")]
use krabi_crypto_hal::alg::P256 as HalP256;
#[cfg(feature = "x25519-group")]
use krabi_crypto_hal::alg::X25519 as HalX25519;
use krabi_crypto_hal::alg::{ByteArray, DhAlg};
use krabi_crypto_hal::{Error, ErrorKind, KeyExchange, KxParams, Secret};
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

use super::RustCrypto;
use crate::traits::kx::{ClientShareBuf, KxBackend, KxError, KxGroup, SharedSecretBuf};

/// Entropy draws before giving up on a P-256 machine that rejects every
/// scalar; it rejects a uniform draw with probability below 2^-32.
const DRAWS: usize = 8;

#[cfg(feature = "p256-group")]
const SEC1_UNCOMPRESSED: u8 = 0x04;

/// Generate on `machine`. A machine that maps entropy straight to a scalar
/// rejects the rare draw outside the group's range; when `rejects_draws`, a
/// rejected draw is drawn again, otherwise a rejection is a machine fault.
fn generate<G, H, R>(
    machine: &mut H,
    rng: &mut R,
    rejects_draws: bool,
    frame: impl Fn(&G::Public) -> ClientShareBuf,
) -> Result<(Secret<G, H::Secret>, ClientShareBuf), KxError>
where
    G: DhAlg<Entropy = [u8; 32]>,
    H: KeyExchange<G> + ?Sized,
    R: TryCryptoRng + ?Sized,
{
    let mut entropy = Zeroizing::new([0u8; 32]);
    for _ in 0..DRAWS {
        rng.try_fill_bytes(&mut *entropy)
            .map_err(|_| KxError::Rng)?;
        let mut public = G::Public::zeroed();
        match machine.generate(&entropy, &mut public) {
            Ok(secret) => return Ok((secret, frame(&public))),
            Err(e) if rejects_draws && e.kind() == ErrorKind::InvalidInput => {}
            Err(_) => return Err(KxError::Machine),
        }
    }
    Err(KxError::Rng)
}

fn agree<G, H>(
    machine: &mut H,
    secret: Secret<G, H::Secret>,
    peer: Option<&G::Public>,
) -> Result<SharedSecretBuf, KxError>
where
    G: DhAlg<Shared = [u8; 32]>,
    H: KeyExchange<G> + ?Sized,
{
    let Some(peer) = peer else {
        let _ = machine.discard_secret(secret);
        return Err(KxError::BadShare);
    };
    let mut shared = Zeroizing::new([0u8; 32]);
    match machine.agree(secret, peer, &mut shared) {
        Ok(()) => Ok(SharedSecretBuf::from_slice(&shared[..])),
        Err(e) if e.kind() == ErrorKind::InvalidInput => Err(KxError::BadShare),
        Err(_) => Err(KxError::Machine),
    }
}

/// Backend `B` with X25519 on the connection's machine. Every other group is
/// `B`'s.
///
/// Name it where [`RustCrypto`] would go as the key-exchange backend. The
/// machine has to do `KeyExchange<X25519>` as well as what a connection asks
/// of it. Under `mlkem` the TLS key share is `B`'s X25519MLKEM768 group,
/// which keeps its own X25519; DTLS uses this one.
#[cfg(feature = "x25519-group")]
#[derive(Debug, Clone, Copy, Default)]
pub struct CryptoHalX25519<B = RustCrypto>(PhantomData<fn() -> B>);

/// X25519 run by `KeyExchange<X25519>`.
#[cfg(feature = "x25519-group")]
#[derive(Debug, Clone, Copy, Default)]
pub struct CryptoHalX25519Group;

#[cfg(feature = "x25519-group")]
impl<H: KeyExchange<HalX25519> + ?Sized> KxGroup<H> for CryptoHalX25519Group {
    const NAMED_GROUP: u16 = crate::consts::NAMED_GROUP_X25519;
    const CLIENT_SHARE_LEN: usize = 32;
    const SHARED_SECRET_LEN: usize = 32;
    type Secret = Secret<HalX25519, <H as KxParams<HalX25519>>::Secret>;

    fn generate<R: TryCryptoRng + ?Sized>(
        machine: &mut H,
        rng: &mut R,
    ) -> Result<(Self::Secret, ClientShareBuf), KxError> {
        // Clamping makes every 32 octets a scalar.
        generate::<HalX25519, _, _>(machine, rng, false, |public| {
            ClientShareBuf::from_array(*public)
        })
    }

    fn derive(
        machine: &mut H,
        secret: Self::Secret,
        server_share: &[u8],
    ) -> Result<SharedSecretBuf, KxError> {
        agree::<HalX25519, _>(machine, secret, server_share.try_into().ok())
    }

    fn discard(machine: &mut H, secret: Self::Secret) {
        let _ = machine.discard_secret(secret);
    }
}

#[cfg(feature = "x25519-group")]
impl<H, B> KxBackend<H> for CryptoHalX25519<B>
where
    H: KeyExchange<HalX25519> + ?Sized,
    B: KxBackend<H>,
{
    type X25519 = CryptoHalX25519Group;
    #[cfg(feature = "p256-group")]
    type P256 = B::P256;
    #[cfg(feature = "mlkem")]
    type X25519MlKem768 = B::X25519MlKem768;
}

/// Backend `B` with P-256 on the connection's machine. Every other group is
/// `B`'s.
///
/// Name it where [`RustCrypto`] would go as the key-exchange backend. The
/// machine has to do `KeyExchange<P256>` as well as what a connection asks
/// of it.
#[cfg(feature = "p256-group")]
#[derive(Debug, Clone, Copy, Default)]
pub struct CryptoHalP256<B = RustCrypto>(PhantomData<fn() -> B>);

/// P-256 run by `KeyExchange<P256>`. The key shares are SEC1 uncompressed
/// points.
#[cfg(feature = "p256-group")]
#[derive(Debug, Clone, Copy, Default)]
pub struct CryptoHalP256Group;

#[cfg(feature = "p256-group")]
impl<H: KeyExchange<HalP256> + ?Sized> KxGroup<H> for CryptoHalP256Group {
    const NAMED_GROUP: u16 = crate::consts::NAMED_GROUP_SECP256R1;
    const CLIENT_SHARE_LEN: usize = 65;
    const SHARED_SECRET_LEN: usize = 32;
    type Secret = Secret<HalP256, <H as KxParams<HalP256>>::Secret>;

    fn generate<R: TryCryptoRng + ?Sized>(
        machine: &mut H,
        rng: &mut R,
    ) -> Result<(Self::Secret, ClientShareBuf), KxError> {
        generate::<HalP256, _, _>(machine, rng, true, |x_y| {
            let mut sec1 = [SEC1_UNCOMPRESSED; 65];
            sec1[1..].copy_from_slice(x_y);
            ClientShareBuf::from_array(sec1)
        })
    }

    fn derive(
        machine: &mut H,
        secret: Self::Secret,
        server_share: &[u8],
    ) -> Result<SharedSecretBuf, KxError> {
        let x_y = match server_share.split_first() {
            Some((&SEC1_UNCOMPRESSED, x_y)) => x_y.try_into().ok(),
            _ => None,
        };
        agree::<HalP256, _>(machine, secret, x_y)
    }

    fn discard(machine: &mut H, secret: Self::Secret) {
        let _ = machine.discard_secret(secret);
    }
}

#[cfg(feature = "p256-group")]
impl<H, B> KxBackend<H> for CryptoHalP256<B>
where
    H: KeyExchange<HalP256> + ?Sized,
    B: KxBackend<H>,
{
    #[cfg(feature = "x25519-group")]
    type X25519 = B::X25519;
    type P256 = CryptoHalP256Group;
    #[cfg(feature = "mlkem")]
    type X25519MlKem768 = B::X25519MlKem768;
}

#[cfg(test)]
mod tests;
