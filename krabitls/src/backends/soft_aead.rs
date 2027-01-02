//! The record AEADs in software, for the software machines.
//!
//! A key is the traffic key's octets; the cipher's schedule is built for
//! each record, so a connection that holds several keys carries nothing
//! larger than their octets.

use krabi_crypto_hal::alg::{DhAlg, HashAlg, PublicExp, SigAlg};
use krabi_crypto_hal::{
    Error, ErrorKind, ErrorType, Hash, HashParams, HashSnapshot, Hkdf, KeyExchange, KxParams,
    ModExp, Secret, Sign, SignParams, SigningKey, State, Verify, VerifyError,
};

/// Implements the `krabi-crypto-hal` AEAD traits for a machine on the
/// RustCrypto cipher `$cipher`.
macro_rules! soft_aead {
    ([$($gen:tt)*] $machine:ty, $alg:ty, $cipher:ty, $key_len:literal) => {
        impl<$($gen)*> krabi_crypto_hal::AeadParams<$alg> for $machine {
            type Key = zeroize::Zeroizing<[u8; $key_len]>;
        }

        impl<$($gen)*> krabi_crypto_hal::AeadImportKey<$alg> for $machine {
            fn import_key(
                &mut self,
                raw: &[u8; $key_len],
            ) -> Result<krabi_crypto_hal::Key<$alg, Self::Key>, Self::Error> {
                Ok(krabi_crypto_hal::Key::new(zeroize::Zeroizing::new(*raw)))
            }
        }

        impl<$($gen)*> krabi_crypto_hal::Aead<$alg> for $machine {
            fn seal(
                &mut self,
                key: &krabi_crypto_hal::Key<$alg, Self::Key>,
                nonce: &[u8; 12],
                aad: &[u8],
                buf: &mut [u8],
                tag: &mut [u8; 16],
            ) -> Result<(), Self::Error> {
                // By reference: a copy of the key here would not be wiped.
                let cipher = <$cipher as ::aead::KeyInit>::new((&**key.as_inner()).into());
                *tag = ::aead::AeadInOut::encrypt_inout_detached(
                    &cipher,
                    &::aead::array::Array::from(*nonce),
                    aad,
                    buf.into(),
                )
                .map_err(|_| krabi_crypto_hal::ErrorKind::Length)?
                .into();
                Ok(())
            }

            fn open(
                &mut self,
                key: &krabi_crypto_hal::Key<$alg, Self::Key>,
                nonce: &[u8; 12],
                aad: &[u8],
                buf: &mut [u8],
                tag: &[u8; 16],
            ) -> Result<(), krabi_crypto_hal::AeadError> {
                // By reference: a copy of the key here would not be wiped.
                let cipher = <$cipher as ::aead::KeyInit>::new((&**key.as_inner()).into());
                ::aead::AeadInOut::decrypt_inout_detached(
                    &cipher,
                    &::aead::array::Array::from(*nonce),
                    aad,
                    (&mut *buf).into(),
                    &::aead::array::Array::from(*tag),
                )
                .map_err(|_| {
                    zeroize::Zeroize::zeroize(buf);
                    krabi_crypto_hal::AeadError
                })
            }
        }
    };
}

/// Both record AEADs the build has, for one machine.
macro_rules! soft_record_aeads {
    ([$($gen:tt)*] $machine:ty) => {
        #[cfg(feature = "cipher-aes")]
        soft_aead!(
            [$($gen)*] $machine,
            krabi_crypto_hal::alg::Aes128Gcm,
            aes_gcm::Aes128Gcm,
            16
        );
        #[cfg(feature = "chacha20")]
        soft_aead!(
            [$($gen)*] $machine,
            krabi_crypto_hal::alg::ChaCha20Poly1305,
            chacha20poly1305::ChaCha20Poly1305,
            32
        );
    };
}

/// Machine `M` with the record AEADs in software.
///
/// For a machine that has the hash and HKDF and no AEAD: `SoftAead(machine)`
/// is a [`Machine`](crate::traits::Machine) whose hash and HKDF are `M`'s and
/// whose records run on `aes-gcm` and `chacha20poly1305`. Every record AEAD
/// the build has runs in software; an AEAD that `M` has is not used.
///
/// Signing, verification, key exchange and public modular exponentiation
/// are `M`'s, so a machine's hardware signer stays reachable through it.
#[derive(Clone, Copy, Debug, Default)]
pub struct SoftAead<M>(pub M);

/// A failure of [`SoftAead`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftAeadError<E> {
    /// The wrapped machine failed.
    Machine(E),
    /// A record the software AEAD cannot take.
    Aead(ErrorKind),
}

impl<E> From<ErrorKind> for SoftAeadError<E> {
    fn from(kind: ErrorKind) -> Self {
        Self::Aead(kind)
    }
}

impl<E: Error> Error for SoftAeadError<E> {
    fn kind(&self) -> ErrorKind {
        match self {
            Self::Machine(error) => error.kind(),
            Self::Aead(kind) => *kind,
        }
    }
}

impl<M: ErrorType> ErrorType for SoftAead<M> {
    type Error = SoftAeadError<M::Error>;
}

impl<H: HashAlg, M: HashParams<H>> HashParams<H> for SoftAead<M> {
    type State = M::State;
}

impl<H: HashAlg, M: Hash<H>> Hash<H> for SoftAead<M> {
    fn init(&mut self) -> Result<State<H, M::State>, Self::Error> {
        self.0.init().map_err(SoftAeadError::Machine)
    }

    fn update(&mut self, state: &mut State<H, M::State>, data: &[u8]) -> Result<(), Self::Error> {
        self.0.update(state, data).map_err(SoftAeadError::Machine)
    }

    fn finalize(
        &mut self,
        state: State<H, M::State>,
        out: &mut H::Digest,
    ) -> Result<(), Self::Error> {
        self.0.finalize(state, out).map_err(SoftAeadError::Machine)
    }

    fn discard_state(&mut self, state: State<H, M::State>) -> Result<(), Self::Error> {
        self.0.discard_state(state).map_err(SoftAeadError::Machine)
    }

    fn digest(&mut self, data: &[u8], out: &mut H::Digest) -> Result<(), Self::Error> {
        self.0.digest(data, out).map_err(SoftAeadError::Machine)
    }
}

impl<H: HashAlg, M: HashSnapshot<H>> HashSnapshot<H> for SoftAead<M> {
    fn snapshot(
        &mut self,
        state: &State<H, M::State>,
        out: &mut H::Digest,
    ) -> Result<(), Self::Error> {
        self.0.snapshot(state, out).map_err(SoftAeadError::Machine)
    }
}

impl<H: HashAlg, M: Hkdf<H>> Hkdf<H> for SoftAead<M> {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut H::Digest) -> Result<(), Self::Error> {
        self.0
            .extract(salt, ikm, prk)
            .map_err(SoftAeadError::Machine)
    }

    fn expand(&mut self, prk: &H::Digest, info: &[u8], out: &mut [u8]) -> Result<(), Self::Error> {
        self.0
            .expand(prk, info, out)
            .map_err(SoftAeadError::Machine)
    }
}

soft_record_aeads!([M: ErrorType] SoftAead<M>);

impl<S: SigAlg, M: SignParams<S>> SignParams<S> for SoftAead<M> {
    type SigningKey = M::SigningKey;
}

impl<S: SigAlg, M: Sign<S>> Sign<S> for SoftAead<M> {
    fn public_key(
        &mut self,
        key: &SigningKey<S, M::SigningKey>,
        out: &mut S::PublicKey,
    ) -> Result<(), Self::Error> {
        self.0.public_key(key, out).map_err(SoftAeadError::Machine)
    }

    fn sign(
        &mut self,
        key: &SigningKey<S, M::SigningKey>,
        input: &S::Input,
        entropy: &S::Entropy,
        signature: &mut S::Signature,
    ) -> Result<(), Self::Error> {
        self.0
            .sign(key, input, entropy, signature)
            .map_err(SoftAeadError::Machine)
    }

    fn destroy_signing_key(
        &mut self,
        key: SigningKey<S, M::SigningKey>,
    ) -> Result<(), Self::Error> {
        self.0
            .destroy_signing_key(key)
            .map_err(SoftAeadError::Machine)
    }
}

impl<S: SigAlg, M: Verify<S>> Verify<S> for SoftAead<M> {
    fn verify(
        &mut self,
        input: &S::Input,
        public_key: &S::PublicKey,
        signature: &S::Signature,
    ) -> Result<(), VerifyError<Self::Error>> {
        self.0
            .verify(input, public_key, signature)
            .map_err(|e| match e {
                VerifyError::Invalid => VerifyError::Invalid,
                VerifyError::Machine(e) => VerifyError::Machine(SoftAeadError::Machine(e)),
            })
    }
}

impl<G: DhAlg, M: KxParams<G>> KxParams<G> for SoftAead<M> {
    type Secret = M::Secret;
}

impl<G: DhAlg, M: KeyExchange<G>> KeyExchange<G> for SoftAead<M> {
    fn generate(
        &mut self,
        entropy: &G::Entropy,
        public: &mut G::Public,
    ) -> Result<Secret<G, M::Secret>, Self::Error> {
        self.0
            .generate(entropy, public)
            .map_err(SoftAeadError::Machine)
    }

    fn agree(
        &mut self,
        secret: Secret<G, M::Secret>,
        peer: &G::Public,
        shared: &mut G::Shared,
    ) -> Result<(), Self::Error> {
        self.0
            .agree(secret, peer, shared)
            .map_err(SoftAeadError::Machine)
    }

    fn discard_secret(&mut self, secret: Secret<G, M::Secret>) -> Result<(), Self::Error> {
        self.0
            .discard_secret(secret)
            .map_err(SoftAeadError::Machine)
    }
}

impl<M: ModExp<PublicExp>> ModExp<PublicExp> for SoftAead<M> {
    fn exp(
        &mut self,
        base: &[u8],
        exponent: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), Self::Error> {
        self.0
            .exp(base, exponent, modulus, out)
            .map_err(SoftAeadError::Machine)
    }
}

#[cfg(test)]
mod tests;
