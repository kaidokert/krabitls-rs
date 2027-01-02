//! Alternate [`Machine`](crate::traits::Machine) wired to jedisct1's `hmac-sha256`
//! crate (a standalone all-in-one SHA-256 + HMAC + HKDF impl, no `digest` /
//! `crypto-common` / `generic-array` deps).
//!
//! Useful when the consumer wants a SHA/HKDF impl outside RustCrypto's
//! `digest 0.10` trait family — e.g. to avoid version-mismatch friction
//! with another crate in the tree, or to use a single dep instead of the
//! `sha2 + hmac + hkdf + digest + crypto-common + generic-array` chain.
//!
//! Note: just enabling `--features jedisct` does *not* by itself shrink the
//! binary, because the [`crate::RustCrypto`] backend (and its `sha2` /
//! `hmac` / `hkdf` deps) is still compiled in. To actually drop the
//! RustCrypto SHA chain, the consumer also has to avoid referencing
//! `RustCrypto` anywhere in their call sites. The record AEADs of this
//! machine are still the RustCrypto ciphers: jedisct1's family has none.

use hmac_sha256::{HKDF, Hash};
use krabi_crypto_hal::alg::Sha256;
use krabi_crypto_hal::{ErrorKind, HashParams, HashSnapshot, Hkdf, State};

#[derive(Clone, Copy, Debug, Default)]
pub struct JedisctCrypto;

impl krabi_crypto_hal::ErrorType for JedisctCrypto {
    type Error = ErrorKind;
}

impl HashParams<Sha256> for JedisctCrypto {
    type State = Hash;
}

impl krabi_crypto_hal::Hash<Sha256> for JedisctCrypto {
    fn init(&mut self) -> Result<State<Sha256, Hash>, ErrorKind> {
        Ok(State::new(Hash::new()))
    }

    fn update(&mut self, state: &mut State<Sha256, Hash>, data: &[u8]) -> Result<(), ErrorKind> {
        state.as_inner_mut().update(data);
        Ok(())
    }

    fn finalize(
        &mut self,
        state: State<Sha256, Hash>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        *out = state.into_inner().finalize();
        Ok(())
    }
}

impl HashSnapshot<Sha256> for JedisctCrypto {
    fn snapshot(
        &mut self,
        state: &State<Sha256, Hash>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        *out = (*state.as_inner()).finalize();
        Ok(())
    }
}

// jedisct1's family has no AEAD, so the records stay on the RustCrypto
// ciphers.
soft_record_aeads!([] JedisctCrypto);

impl Hkdf<Sha256> for JedisctCrypto {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        *prk = HKDF::extract(salt, ikm);
        Ok(())
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        // `HKDF::expand` adds one to its `u8` block counter after each block,
        // so the 255th block, which RFC 5869 allows, overflows it.
        if out.len() > 254 * 32 {
            return Err(ErrorKind::Length);
        }
        HKDF::expand(out, prk.as_slice(), info);
        Ok(())
    }
}
