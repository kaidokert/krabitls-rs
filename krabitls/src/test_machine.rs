//! A machine for tests that checks how krabitls uses its hash states.

// Some feature sets have no test that uses it.
#![allow(dead_code)]

use core::marker::PhantomData;

use const_num_traits::Ct;
use fixed_bigint::FixedUInt;
use krabi_crypto_hal::alg::{AeadAlg, DhAlg, EcdsaP256, Ed25519, P256, Sha256, SigAlg, X25519};
use krabi_crypto_hal::{
    Aead, AeadError, AeadImportKey, AeadParams, ErrorKind, ErrorType, Hash, HashParams,
    HashSnapshot, Hkdf, Key, KeyExchange, KxParams, Secret as KxSecret, Sign, SignParams,
    SigningKey, State,
};

use crate::backends::{DerCert, RustCrypto};
use crate::client::{ClientConfig, ConfigSuitePolicy};
use crate::traits::verify_provider::{
    SigAlgo, SigVerifierProvider, VerifyError, VerifyOn, VerifyProviderError,
};
use crate::traits::verify_strategy::VerifierKeyMaterial;

/// Backend `B` whose every verifier reports a machine failure in place of a
/// verdict. Keys are prepared and matched as `B` does.
pub(crate) struct MachineFaults<B>(PhantomData<fn() -> B>);

pub(crate) struct Faulting<V>(V);

impl<A: SigAlgo, B: SigVerifierProvider<A>> SigVerifierProvider<A> for MachineFaults<B> {
    const SUPPORTED: bool = B::SUPPORTED;
    type Verifier = Faulting<B::Verifier>;

    fn prepare(pubkey: A::Pubkey<'_>) -> Result<Self::Verifier, VerifyProviderError> {
        B::prepare(pubkey).map(Faulting)
    }
}

impl<K, V: VerifierKeyMaterial<K>> VerifierKeyMaterial<K> for Faulting<V> {
    fn matches(&self, candidate: K) -> subtle::Choice {
        self.0.matches(candidate)
    }
}

// One impl per signature type: an impl for every `S` would overlap the one
// `signature::Verifier` types get.
macro_rules! faults_on {
    ($($(#[$cfg:meta])* $sig:ty),+ $(,)?) => {$(
        $(#[$cfg])*
        impl<H: ?Sized, V> VerifyOn<H, $sig> for Faulting<V> {
            fn verify_on(&self, _: &mut H, _: &[u8], _: &$sig) -> Result<(), VerifyError> {
                Err(VerifyError::Machine)
            }
        }
    )+};
}

faults_on!(
    [u8; 64],
    #[cfg(feature = "rsa-certs")]
    crate::backends::rsa_sig::RsaSig<'_>,
    #[cfg(feature = "ecdsa-certs")]
    crate::backends::ecdsa_sig::EcdsaDerSig<'_>,
    #[cfg(feature = "mldsa")]
    crate::backends::mldsa_verify::MlDsaSig<'_>,
);

/// Holds one hash state at a time, counts its calls and fails the one
/// `fail_at` names, counted from 1. `since_release` counts the calls after
/// the last hash state came back, and `hashing_since_release` those of them
/// that were hash calls. The record AEAD is counted apart: `keys_imported`
/// and `keys_destroyed` for its keys with `most_keys_held` at once, `records` for the records it was asked
/// to seal or open, of which it fails the one `fail_record_at` names. `refuse_keys` makes it refuse every key, as a
/// machine with no free slot does, and `refuse_key_at` the one request it
/// names. Its ephemeral secrets are counted as `secrets_generated`,
/// `secrets_agreed` and `secrets_discarded`; it fails the key-exchange call
/// `fail_key_exchange_at` names. It counts its `signatures` and fails the
/// one `fail_signature_at` names with `signature_fault`, or else
/// [`ErrorKind::Backend`].
#[derive(Default)]
pub(crate) struct OneHashAtATime {
    pub(crate) open: bool,
    pub(crate) opened: u32,
    pub(crate) calls: u32,
    pub(crate) fail_at: u32,
    pub(crate) since_release: u32,
    pub(crate) hashing_since_release: u32,
    pub(crate) keys_imported: u32,
    pub(crate) keys_destroyed: u32,
    pub(crate) most_keys_held: u32,
    pub(crate) key_requests: u32,
    pub(crate) refuse_key_at: u32,
    pub(crate) records: u32,
    pub(crate) fail_record_at: u32,
    pub(crate) refuse_keys: bool,
    pub(crate) secrets_generated: u32,
    pub(crate) secrets_agreed: u32,
    pub(crate) secrets_discarded: u32,
    pub(crate) key_exchanges: u32,
    pub(crate) fail_key_exchange_at: u32,
    pub(crate) signatures: u32,
    pub(crate) fail_signature_at: u32,
    pub(crate) signature_fault: Option<ErrorKind>,
}

impl ErrorType for OneHashAtATime {
    type Error = ErrorKind;
}

impl OneHashAtATime {
    fn hash_call(&mut self) -> Result<(), ErrorKind> {
        self.hashing_since_release += 1;
        self.call()
    }

    fn released(&mut self) {
        self.open = false;
        self.since_release = 0;
        self.hashing_since_release = 0;
    }

    fn call(&mut self) -> Result<(), ErrorKind> {
        self.calls += 1;
        self.since_release += 1;
        if self.calls == self.fail_at {
            return Err(ErrorKind::Backend);
        }
        Ok(())
    }
}

impl OneHashAtATime {
    /// Every secret handed out has come back.
    pub(crate) fn holds_no_secret(&self) -> bool {
        self.secrets_generated == self.secrets_agreed + self.secrets_discarded
    }

    fn key_exchange(&mut self) -> Result<(), ErrorKind> {
        self.key_exchanges += 1;
        if self.key_exchanges == self.fail_key_exchange_at {
            return Err(ErrorKind::Backend);
        }
        Ok(())
    }
}

type SoftX25519 = ed25519_heapless::crypto_hal::Soft<FixedUInt<u32, 8, Ct>>;
type SoftP256 = krabiecdsa::crypto_hal::Soft<FixedUInt<u32, 8>, FixedUInt<u32, 8, Ct>>;

macro_rules! counted_key_exchange {
    ($group:ty, $soft:ty) => {
        impl KxParams<$group> for OneHashAtATime {
            type Secret = <$soft as KxParams<$group>>::Secret;
        }

        impl KeyExchange<$group> for OneHashAtATime {
            fn generate(
                &mut self,
                entropy: &<$group as DhAlg>::Entropy,
                public: &mut <$group as DhAlg>::Public,
            ) -> Result<KxSecret<$group, Self::Secret>, ErrorKind> {
                self.key_exchange()?;
                let secret = <$soft>::new().generate(entropy, public)?;
                self.secrets_generated += 1;
                Ok(secret)
            }

            fn agree(
                &mut self,
                secret: KxSecret<$group, Self::Secret>,
                peer: &<$group as DhAlg>::Public,
                shared: &mut <$group as DhAlg>::Shared,
            ) -> Result<(), ErrorKind> {
                self.secrets_agreed += 1;
                self.key_exchange()?;
                <$soft>::new().agree(secret, peer, shared)
            }

            fn discard_secret(
                &mut self,
                secret: KxSecret<$group, Self::Secret>,
            ) -> Result<(), ErrorKind> {
                self.secrets_discarded += 1;
                drop(secret);
                Ok(())
            }
        }
    };
}

counted_key_exchange!(X25519, SoftX25519);
counted_key_exchange!(P256, SoftP256);

type SoftEd25519 = ed25519_heapless::crypto_hal::Soft<FixedUInt<u32, 16>, FixedUInt<u32, 16, Ct>>;
type SoftEcdsaP256 = krabiecdsa::crypto_hal::Soft<
    FixedUInt<u32, 8>,
    FixedUInt<u32, 8, Ct>,
    hmac::Hmac<sha2::Sha256>,
>;

impl OneHashAtATime {
    fn signature(&mut self) -> Result<(), ErrorKind> {
        self.signatures += 1;
        if self.signatures == self.fail_signature_at {
            return Err(self.signature_fault.unwrap_or(ErrorKind::Backend));
        }
        Ok(())
    }

    pub(crate) fn ed25519_key(
        seed: &[u8; 32],
    ) -> SigningKey<Ed25519, <Self as SignParams<Ed25519>>::SigningKey> {
        // An unblinded machine does not read the entropy.
        SoftEd25519::new()
            .import_signing_key(seed, &[0; 32])
            .unwrap()
    }

    pub(crate) fn ecdsa_p256_key(
        scalar: &[u8; 32],
    ) -> SigningKey<EcdsaP256, <Self as SignParams<EcdsaP256>>::SigningKey> {
        SoftEcdsaP256::new().import_signing_key(scalar).unwrap()
    }
}

macro_rules! counted_sign {
    ($scheme:ty, $soft:ty) => {
        impl SignParams<$scheme> for OneHashAtATime {
            type SigningKey = <$soft as SignParams<$scheme>>::SigningKey;
        }

        impl Sign<$scheme> for OneHashAtATime {
            fn public_key(
                &mut self,
                key: &SigningKey<$scheme, Self::SigningKey>,
                out: &mut <$scheme as SigAlg>::PublicKey,
            ) -> Result<(), ErrorKind> {
                <$soft>::new().public_key(key, out)
            }

            fn sign(
                &mut self,
                key: &SigningKey<$scheme, Self::SigningKey>,
                input: &<$scheme as SigAlg>::Input,
                entropy: &<$scheme as SigAlg>::Entropy,
                signature: &mut <$scheme as SigAlg>::Signature,
            ) -> Result<(), ErrorKind> {
                self.signature()?;
                <$soft>::new().sign(key, input, entropy, signature)
            }
        }
    };
}

counted_sign!(Ed25519, SoftEd25519);
counted_sign!(EcdsaP256, SoftEcdsaP256);

/// RSA-PSS in software, on carriers that hold a 4096-bit modulus.
#[cfg(feature = "rsa-certs")]
type SoftRsaPss = rsa::crypto_hal::PssSigner<
    modmath::SoftModExp<fixed_bigint::HeaplessBigInt<u32, 64, Ct>>,
    fixed_bigint::HeaplessBigInt<u32, 128, Ct>,
>;

#[cfg(feature = "rsa-certs")]
macro_rules! counted_rsa_sign {
    ($scheme:ty, $len:literal, $half:literal) => {
        impl SignParams<$scheme> for OneHashAtATime {
            type SigningKey = rsa::crypto_hal::CrtKey<$len, $half>;
        }

        impl Sign<$scheme> for OneHashAtATime {
            fn public_key(
                &mut self,
                key: &SigningKey<$scheme, Self::SigningKey>,
                out: &mut <$scheme as SigAlg>::PublicKey,
            ) -> Result<(), ErrorKind> {
                SoftRsaPss::new(modmath::SoftModExp::new())
                    .public_key(key, out)
                    .map_err(|e| krabi_crypto_hal::Error::kind(&e))
            }

            fn sign(
                &mut self,
                key: &SigningKey<$scheme, Self::SigningKey>,
                input: &[u8; 32],
                entropy: &[u8; 32],
                signature: &mut <$scheme as SigAlg>::Signature,
            ) -> Result<(), ErrorKind> {
                // The RSA markers leave the signature zeroed on every error.
                if let Err(fault) = self.signature() {
                    signature.fill(0);
                    return Err(fault);
                }
                SoftRsaPss::new(modmath::SoftModExp::new())
                    .sign(key, input, entropy, signature)
                    .map_err(|e| krabi_crypto_hal::Error::kind(&e))
            }
        }
    };
}

#[cfg(feature = "rsa-certs")]
counted_rsa_sign!(krabi_crypto_hal::alg::RsaPss2048Sha256, 256, 128);
#[cfg(feature = "rsa-3072")]
counted_rsa_sign!(krabi_crypto_hal::alg::RsaPss3072Sha256, 384, 192);
#[cfg(feature = "rsa-4096")]
counted_rsa_sign!(krabi_crypto_hal::alg::RsaPss4096Sha256, 512, 256);

impl HashParams<Sha256> for OneHashAtATime {
    type State = <RustCrypto as HashParams<Sha256>>::State;
}

impl Hash<Sha256> for OneHashAtATime {
    fn init(&mut self) -> Result<State<Sha256, Self::State>, ErrorKind> {
        self.hash_call()?;
        if self.open {
            return Err(ErrorKind::Busy);
        }
        self.open = true;
        self.opened += 1;
        RustCrypto.init()
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, Self::State>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        self.hash_call()?;
        RustCrypto.update(state, data)
    }

    fn finalize(
        &mut self,
        state: State<Sha256, Self::State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        self.released();
        self.calls += 1;
        if self.calls == self.fail_at {
            return Err(ErrorKind::Backend);
        }
        RustCrypto.finalize(state, out)
    }

    fn discard_state(&mut self, state: State<Sha256, Self::State>) -> Result<(), ErrorKind> {
        self.released();
        RustCrypto.discard_state(state)
    }
}

impl HashSnapshot<Sha256> for OneHashAtATime {
    fn snapshot(
        &mut self,
        state: &State<Sha256, Self::State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        self.hash_call()?;
        RustCrypto.snapshot(state, out)
    }
}

impl Hkdf<Sha256> for OneHashAtATime {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        self.call()?;
        RustCrypto.extract(salt, ikm, prk)
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        self.call()?;
        RustCrypto.expand(prk, info, out)
    }
}

/// The record AEAD of [`RustCrypto`], counted.
macro_rules! counted_aead {
    ($alg:ty) => {
        impl AeadParams<$alg> for OneHashAtATime {
            type Key = <RustCrypto as AeadParams<$alg>>::Key;
        }

        impl AeadImportKey<$alg> for OneHashAtATime {
            fn import_key(
                &mut self,
                raw: &<$alg as AeadAlg>::KeyBytes,
            ) -> Result<Key<$alg, Self::Key>, ErrorKind> {
                self.key_requests += 1;
                if self.refuse_keys || self.key_requests == self.refuse_key_at {
                    return Err(ErrorKind::NoSlot);
                }
                self.keys_imported += 1;
                self.most_keys_held = self
                    .most_keys_held
                    .max(self.keys_imported - self.keys_destroyed);
                RustCrypto.import_key(raw)
            }
        }

        impl Aead<$alg> for OneHashAtATime {
            fn seal(
                &mut self,
                key: &Key<$alg, Self::Key>,
                nonce: &[u8; 12],
                aad: &[u8],
                buf: &mut [u8],
                tag: &mut [u8; 16],
            ) -> Result<(), ErrorKind> {
                self.records += 1;
                if self.records == self.fail_record_at {
                    return Err(ErrorKind::Backend);
                }
                RustCrypto.seal(key, nonce, aad, buf, tag)
            }

            fn open(
                &mut self,
                key: &Key<$alg, Self::Key>,
                nonce: &[u8; 12],
                aad: &[u8],
                buf: &mut [u8],
                tag: &[u8; 16],
            ) -> Result<(), AeadError> {
                self.records += 1;
                if self.records == self.fail_record_at {
                    return Err(AeadError);
                }
                RustCrypto.open(key, nonce, aad, buf, tag)
            }

            fn destroy_key(&mut self, key: Key<$alg, Self::Key>) -> Result<(), ErrorKind> {
                self.keys_destroyed += 1;
                RustCrypto.destroy_key(key)
            }
        }
    };
}

#[cfg(feature = "cipher-aes")]
counted_aead!(krabi_crypto_hal::alg::Aes128Gcm);
#[cfg(feature = "chacha20")]
counted_aead!(krabi_crypto_hal::alg::ChaCha20Poly1305);

/// A config whose machine is a borrowed [`OneHashAtATime`]; everything else
/// is the built-in backend.
pub(crate) struct Lent<'a>(PhantomData<&'a mut OneHashAtATime>);

impl<'a> ClientConfig for Lent<'a> {
    type Machine = &'a mut OneHashAtATime;
    type CertParser = DerCert;
    type Verifiers = RustCrypto;
    type Kx = RustCrypto;

    #[cfg(feature = "cipher-aes")]
    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
    #[cfg(not(feature = "cipher-aes"))]
    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::ChaChaOnly;
}
