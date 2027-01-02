//! A board's hash engine, in software, for a stream to borrow.

use core::marker::PhantomData;

use const_num_traits::{Ct, Nct};
use fixed_bigint::{FixedUInt, HeaplessBigInt};
use krabi_crypto_hal::alg::{
    AeadAlg, EcdsaP256, EcdsaP384, Ed25519, P256, PublicExp, RsaPss2048Sha256, Sha256, Sha384,
    X25519,
};
use krabi_crypto_hal::{
    Aead, AeadError, AeadImportKey, AeadParams, Error as _, ErrorKind, ErrorType, Hash, HashParams,
    HashSnapshot, Hkdf, Key, KeyExchange, KxParams, ModExp, Secret, Sign, SignParams, SigningKey,
    State, Verify, VerifyError,
};
use krabitls::backends::RustCrypto;
use modmath::SoftModExp;
use rsa::crypto_hal::{CrtKey, PssSigner};

/// Holds one hash state at a time, and `extra_hash_states` more. Counts the states it has handed out and
/// taken back, its calls and its key derivations, and fails the call
/// `fail_at` names, counted from 1. The record AEAD is counted apart: its
/// keys in `keys_imported` and `keys_destroyed` with `most_keys_held` at once, and in `records` the records
/// it was asked to seal or open, of which it fails the one `fail_record_at`
/// names. It refuses the key request `refuse_key_at` names. Its public-key
/// accelerator counts `exponentiations` and fails the one
/// `fail_exponentiation_at` names, and likewise the signatures it verifies
/// in `verifications` and `fail_verification_at`. Its ephemeral secrets are
/// counted as `secrets_generated`, `secrets_agreed` and `secrets_discarded`;
/// it rejects the first `rejected_entropy` draws as out of range and fails
/// the key-exchange call `fail_key_exchange_at` names. It counts its
/// `signatures` and fails the one `fail_signature_at` names, with
/// `signature_fault` or else [`ErrorKind::Backend`]. It keeps the digest it last
/// signed with RSA, and the signature, in `rsa_signed`.
#[derive(Default)]
pub struct Board {
    pub opened: u32,
    pub released: u32,
    pub calls: u32,
    pub derivations: u32,
    pub keys_imported: u32,
    pub keys_destroyed: u32,
    pub most_keys_held: u32,
    pub key_requests: u32,
    pub refuse_key_at: u32,
    pub records: u32,
    pub fail_record_at: u32,
    pub fail_at: u32,
    pub extra_hash_states: u32,
    pub exponentiations: u32,
    pub fail_exponentiation_at: u32,
    pub verifications: u32,
    pub fail_verification_at: u32,
    pub secrets_generated: u32,
    pub secrets_agreed: u32,
    pub secrets_discarded: u32,
    pub rejected_entropy: u32,
    pub key_exchanges: u32,
    pub fail_key_exchange_at: u32,
    pub signatures: u32,
    pub fail_signature_at: u32,
    pub signature_fault: Option<ErrorKind>,
    #[allow(dead_code, reason = "read only by the RSA signing test")]
    pub rsa_signed: Option<([u8; 32], [u8; 256])>,
}

impl ErrorType for Board {
    type Error = ErrorKind;
}

impl Board {
    fn call(&mut self) -> Result<(), ErrorKind> {
        self.calls += 1;
        if self.calls == self.fail_at {
            return Err(ErrorKind::Backend);
        }
        Ok(())
    }
}

impl ModExp<PublicExp> for Board {
    fn exp(
        &mut self,
        base: &[u8],
        exponent: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), ErrorKind> {
        self.exponentiations += 1;
        if self.exponentiations == self.fail_exponentiation_at {
            return Err(ErrorKind::Backend);
        }
        SoftModExp::<HeaplessBigInt<u32, 64, Nct>>::new().exp(base, exponent, modulus, out)
    }
}

impl Board {
    fn verification(&mut self) -> Result<(), ErrorKind> {
        self.verifications += 1;
        if self.verifications == self.fail_verification_at {
            return Err(ErrorKind::Backend);
        }
        Ok(())
    }
}

impl Verify<Ed25519> for Board {
    fn verify(
        &mut self,
        input: &[u8],
        public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), VerifyError<ErrorKind>> {
        self.verification()?;
        ed25519_heapless::crypto_hal::Soft::<FixedUInt<u32, 16>>::new()
            .verify(input, public_key, signature)
    }
}

impl Verify<EcdsaP256> for Board {
    fn verify(
        &mut self,
        input: &[u8; 32],
        public_key: &[u8; 64],
        signature: &[u8; 64],
    ) -> Result<(), VerifyError<ErrorKind>> {
        self.verification()?;
        krabiecdsa::crypto_hal::Soft::<FixedUInt<u32, 8>>::new()
            .verify(input, public_key, signature)
    }
}

type SoftEcdsaP384Verify = krabiecdsa::crypto_hal::Soft<
    FixedUInt<u32, 12>,
    FixedUInt<u32, 12>,
    krabiecdsa::crypto_hal::NoMac,
    krabiecdsa::crypto_hal::Plain,
    krabiecdsa::p384::P384,
>;

impl Verify<EcdsaP384> for Board {
    fn verify(
        &mut self,
        input: &[u8; 48],
        public_key: &[u8; 96],
        signature: &[u8; 96],
    ) -> Result<(), VerifyError<ErrorKind>> {
        self.verification()?;
        SoftEcdsaP384Verify::new().verify(input, public_key, signature)
    }
}

type SoftX25519 = ed25519_heapless::crypto_hal::Soft<FixedUInt<u32, 16, Ct>>;
type SoftP256 = krabiecdsa::crypto_hal::Soft<FixedUInt<u32, 8>, FixedUInt<u32, 8, Ct>>;

impl Board {
    fn key_exchange(&mut self) -> Result<(), ErrorKind> {
        self.key_exchanges += 1;
        if self.key_exchanges == self.fail_key_exchange_at {
            return Err(ErrorKind::Backend);
        }
        Ok(())
    }

    fn draw_accepted(&mut self) -> Result<(), ErrorKind> {
        if self.rejected_entropy > 0 {
            self.rejected_entropy -= 1;
            return Err(ErrorKind::InvalidInput);
        }
        Ok(())
    }
}

macro_rules! counted_key_exchange {
    ($group:ty, $soft:ty) => {
        impl KxParams<$group> for Board {
            type Secret = <$soft as KxParams<$group>>::Secret;
        }

        impl KeyExchange<$group> for Board {
            fn generate(
                &mut self,
                entropy: &<$group as krabi_crypto_hal::alg::DhAlg>::Entropy,
                public: &mut <$group as krabi_crypto_hal::alg::DhAlg>::Public,
            ) -> Result<Secret<$group, Self::Secret>, ErrorKind> {
                self.key_exchange()?;
                self.draw_accepted()?;
                let secret = <$soft>::new().generate(entropy, public)?;
                self.secrets_generated += 1;
                Ok(secret)
            }

            fn agree(
                &mut self,
                secret: Secret<$group, Self::Secret>,
                peer: &<$group as krabi_crypto_hal::alg::DhAlg>::Public,
                shared: &mut <$group as krabi_crypto_hal::alg::DhAlg>::Shared,
            ) -> Result<(), ErrorKind> {
                self.secrets_agreed += 1;
                self.key_exchange()?;
                <$soft>::new().agree(secret, peer, shared)
            }

            fn discard_secret(
                &mut self,
                secret: Secret<$group, Self::Secret>,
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

// Each test binary that includes the board imports the keys of its own
// scheme only.
#[allow(dead_code)]
impl Board {
    fn signature(&mut self) -> Result<(), ErrorKind> {
        self.signatures += 1;
        if self.signatures == self.fail_signature_at {
            return Err(self.signature_fault.unwrap_or(ErrorKind::Backend));
        }
        Ok(())
    }

    /// An Ed25519 key from its RFC 8032 seed, held as the board holds it.
    pub fn ed25519_key(
        seed: &[u8; 32],
    ) -> SigningKey<Ed25519, <Board as SignParams<Ed25519>>::SigningKey> {
        // An unblinded machine does not read the entropy.
        SoftEd25519::new()
            .import_signing_key(seed, &[0; 32])
            .unwrap()
    }

    /// No hash state, record key or ephemeral secret is left on the board.
    pub fn holds_nothing(&self) -> bool {
        self.opened == self.released
            && self.keys_imported == self.keys_destroyed
            && self.secrets_generated == self.secrets_agreed + self.secrets_discarded
    }

    /// A P-256 key from its big-endian scalar, held as the board holds it.
    pub fn ecdsa_p256_key(
        scalar: &[u8; 32],
    ) -> SigningKey<EcdsaP256, <Board as SignParams<EcdsaP256>>::SigningKey> {
        SoftEcdsaP256::new().import_signing_key(scalar).unwrap()
    }
}

macro_rules! counted_sign {
    ($scheme:ty, $soft:ty) => {
        impl SignParams<$scheme> for Board {
            type SigningKey = <$soft as SignParams<$scheme>>::SigningKey;
        }

        impl Sign<$scheme> for Board {
            fn public_key(
                &mut self,
                key: &SigningKey<$scheme, Self::SigningKey>,
                out: &mut <$scheme as krabi_crypto_hal::alg::SigAlg>::PublicKey,
            ) -> Result<(), ErrorKind> {
                <$soft>::new().public_key(key, out)
            }

            fn sign(
                &mut self,
                key: &SigningKey<$scheme, Self::SigningKey>,
                input: &<$scheme as krabi_crypto_hal::alg::SigAlg>::Input,
                entropy: &<$scheme as krabi_crypto_hal::alg::SigAlg>::Entropy,
                signature: &mut <$scheme as krabi_crypto_hal::alg::SigAlg>::Signature,
            ) -> Result<(), ErrorKind> {
                self.signature()?;
                <$soft>::new().sign(key, input, entropy, signature)
            }
        }
    };
}

counted_sign!(Ed25519, SoftEd25519);
counted_sign!(EcdsaP256, SoftEcdsaP256);

/// RSA-PSS in software: exponentiation at a prime's width, the rest at the
/// modulus's.
type SoftRsaPss = PssSigner<SoftModExp<HeaplessBigInt<u32, 32, Ct>>, HeaplessBigInt<u32, 64, Ct>>;

impl SignParams<RsaPss2048Sha256> for Board {
    type SigningKey = CrtKey<256, 128>;
}

impl Sign<RsaPss2048Sha256> for Board {
    fn public_key(
        &mut self,
        key: &SigningKey<RsaPss2048Sha256, CrtKey<256, 128>>,
        out: &mut [u8; 264],
    ) -> Result<(), ErrorKind> {
        SoftRsaPss::new(SoftModExp::new())
            .public_key(key, out)
            .map_err(|e| e.kind())
    }

    fn sign(
        &mut self,
        key: &SigningKey<RsaPss2048Sha256, CrtKey<256, 128>>,
        input: &[u8; 32],
        entropy: &[u8; 32],
        signature: &mut [u8; 256],
    ) -> Result<(), ErrorKind> {
        // The RSA markers leave the signature zeroed on every error.
        if let Err(fault) = self.signature() {
            signature.fill(0);
            return Err(fault);
        }
        SoftRsaPss::new(SoftModExp::new())
            .sign(key, input, entropy, signature)
            .map_err(|e| e.kind())?;
        self.rsa_signed = Some((*input, *signature));
        Ok(())
    }
}

impl HashParams<Sha256> for Board {
    type State = <RustCrypto as HashParams<Sha256>>::State;
}

impl Hash<Sha256> for Board {
    fn init(&mut self) -> Result<State<Sha256, Self::State>, ErrorKind> {
        self.call()?;
        if self.opened - self.released > self.extra_hash_states {
            return Err(ErrorKind::Busy);
        }
        self.opened += 1;
        RustCrypto.init()
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, Self::State>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        self.call()?;
        RustCrypto.update(state, data)
    }

    fn finalize(
        &mut self,
        state: State<Sha256, Self::State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        self.released += 1;
        self.call()?;
        RustCrypto.finalize(state, out)
    }

    fn discard_state(&mut self, state: State<Sha256, Self::State>) -> Result<(), ErrorKind> {
        self.released += 1;
        RustCrypto.discard_state(state)
    }
}

/// SHA-384, for P-384 signatures, on the same engine and counters.
impl HashParams<Sha384> for Board {
    type State = sha2::Sha384;
}

impl Hash<Sha384> for Board {
    fn init(&mut self) -> Result<State<Sha384, Self::State>, ErrorKind> {
        self.call()?;
        if self.opened - self.released > self.extra_hash_states {
            return Err(ErrorKind::Busy);
        }
        self.opened += 1;
        Ok(State::new(sha2::Digest::new()))
    }

    fn update(
        &mut self,
        state: &mut State<Sha384, Self::State>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        self.call()?;
        sha2::Digest::update(state.as_inner_mut(), data);
        Ok(())
    }

    fn finalize(
        &mut self,
        state: State<Sha384, Self::State>,
        out: &mut [u8; 48],
    ) -> Result<(), ErrorKind> {
        self.released += 1;
        self.call()?;
        out.copy_from_slice(&sha2::Digest::finalize(state.into_inner()));
        Ok(())
    }

    fn discard_state(&mut self, state: State<Sha384, Self::State>) -> Result<(), ErrorKind> {
        self.released += 1;
        drop(state);
        Ok(())
    }
}

impl HashSnapshot<Sha256> for Board {
    fn snapshot(
        &mut self,
        state: &State<Sha256, Self::State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        self.call()?;
        RustCrypto.snapshot(state, out)
    }
}

impl Hkdf<Sha256> for Board {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        self.call()?;
        self.derivations += 1;
        RustCrypto.extract(salt, ikm, prk)
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        self.call()?;
        self.derivations += 1;
        RustCrypto.expand(prk, info, out)
    }
}

macro_rules! counted_aead {
    ($alg:ty) => {
        impl AeadParams<$alg> for Board {
            type Key = <RustCrypto as AeadParams<$alg>>::Key;
        }

        impl AeadImportKey<$alg> for Board {
            fn import_key(
                &mut self,
                raw: &<$alg as AeadAlg>::KeyBytes,
            ) -> Result<Key<$alg, Self::Key>, ErrorKind> {
                self.key_requests += 1;
                if self.key_requests == self.refuse_key_at {
                    return Err(ErrorKind::NoSlot);
                }
                self.keys_imported += 1;
                self.most_keys_held = self
                    .most_keys_held
                    .max(self.keys_imported - self.keys_destroyed);
                RustCrypto.import_key(raw)
            }
        }

        impl Aead<$alg> for Board {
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

/// Names the lifetime of the borrow in a `ClientConfig`.
pub struct Lent<'a>(PhantomData<&'a mut Board>);
