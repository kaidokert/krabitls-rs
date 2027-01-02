//! [`RustCrypto`]'s public-key operations as a `krabi-crypto-hal` machine, on
//! the primitive crates' own software machines over the [`crate::bigint`]
//! carriers. With `blinding` the key exchanges and signatures are masked.

#[cfg(any(feature = "ed25519", feature = "ecdsa"))]
macro_rules! soft_verify {
    ($scheme:ty, $soft:ty) => {
        impl Verify<$scheme> for RustCrypto {
            #[inline]
            fn verify(
                &mut self,
                input: &<$scheme as SigAlg>::Input,
                public_key: &<$scheme as SigAlg>::PublicKey,
                signature: &<$scheme as SigAlg>::Signature,
            ) -> Result<(), VerifyError<ErrorKind>> {
                <$soft>::new().verify(input, public_key, signature)
            }
        }
    };
}

#[cfg(any(feature = "ed25519", feature = "ecdsa", feature = "p256-kx"))]
macro_rules! soft_key_exchange {
    ($group:ty, $soft:ty) => {
        impl KxParams<$group> for RustCrypto {
            type Secret = <$soft as KxParams<$group>>::Secret;
        }

        impl KeyExchange<$group> for RustCrypto {
            #[inline]
            fn generate(
                &mut self,
                entropy: &<$group as DhAlg>::Entropy,
                public: &mut <$group as DhAlg>::Public,
            ) -> Result<Secret<$group, Self::Secret>, ErrorKind> {
                <$soft>::new().generate(entropy, public)
            }

            #[inline]
            fn agree(
                &mut self,
                secret: Secret<$group, Self::Secret>,
                peer: &<$group as DhAlg>::Public,
                shared: &mut <$group as DhAlg>::Shared,
            ) -> Result<(), ErrorKind> {
                <$soft>::new().agree(secret, peer, shared)
            }
        }
    };
}

#[cfg(any(feature = "ed25519", feature = "ecdsa", feature = "rsa"))]
macro_rules! soft_sign {
    ($scheme:ty, $soft:expr, $soft_ty:ty) => {
        impl SignParams<$scheme> for RustCrypto {
            type SigningKey = <$soft_ty as SignParams<$scheme>>::SigningKey;
        }

        impl Sign<$scheme> for RustCrypto {
            #[inline]
            fn public_key(
                &mut self,
                key: &SigningKey<$scheme, Self::SigningKey>,
                out: &mut <$scheme as SigAlg>::PublicKey,
            ) -> Result<(), ErrorKind> {
                $soft
                    .public_key(key, out)
                    .map_err(|e| krabi_crypto_hal::Error::kind(&e))
            }

            #[inline]
            fn sign(
                &mut self,
                key: &SigningKey<$scheme, Self::SigningKey>,
                input: &<$scheme as SigAlg>::Input,
                entropy: &<$scheme as SigAlg>::Entropy,
                signature: &mut <$scheme as SigAlg>::Signature,
            ) -> Result<(), ErrorKind> {
                $soft
                    .sign(key, input, entropy, signature)
                    .map_err(|e| krabi_crypto_hal::Error::kind(&e))
            }
        }
    };
}

#[cfg(feature = "ed25519")]
mod curve25519 {
    use ed25519_heapless::crypto_hal::Soft;
    use krabi_crypto_hal::alg::{DhAlg, Ed25519, SigAlg, X25519};
    use krabi_crypto_hal::{
        ErrorKind, KeyExchange, KxParams, Secret, Sign, SignParams, SigningKey, Verify, VerifyError,
    };

    use super::super::RustCrypto;
    use crate::bigint::{Curve25519CtBn, Curve25519VerifyBn};

    #[cfg(feature = "blinding")]
    pub(super) type Hardening = ed25519_heapless::crypto_hal::Blinded;
    #[cfg(not(feature = "blinding"))]
    pub(super) type Hardening = ed25519_heapless::crypto_hal::Unblinded;

    type SoftCurve25519 = Soft<Curve25519VerifyBn, Curve25519CtBn, Hardening>;

    soft_verify!(Ed25519, SoftCurve25519);
    soft_key_exchange!(X25519, SoftCurve25519);
    soft_sign!(Ed25519, SoftCurve25519::new(), SoftCurve25519);

    impl RustCrypto {
        /// An Ed25519 signing key from its 32-octet seed, for
        /// [`CryptoHalEd25519Signer`](crate::backends::CryptoHalEd25519Signer).
        /// With `blinding`, `entropy` masks the public-key computation and
        /// must be fresh; without it, `entropy` is not read.
        #[inline]
        pub fn import_ed25519_key(
            &mut self,
            seed: &[u8; 32],
            entropy: &[u8; 32],
        ) -> Result<SigningKey<Ed25519, <Self as SignParams<Ed25519>>::SigningKey>, ErrorKind>
        {
            SoftCurve25519::new().import_signing_key(seed, entropy)
        }
    }
}

#[cfg(any(feature = "ecdsa", feature = "p256-kx"))]
mod nist {
    use krabi_crypto_hal::alg::{DhAlg, P256};
    use krabi_crypto_hal::{ErrorKind, KeyExchange, KxParams, Secret};
    use krabiecdsa::crypto_hal::Soft;

    use super::super::RustCrypto;
    use crate::bigint::EcdsaP256CtBn;

    #[cfg(feature = "blinding")]
    pub(super) type Hardening = krabiecdsa::crypto_hal::Blinded;
    #[cfg(not(feature = "blinding"))]
    pub(super) type Hardening = krabiecdsa::crypto_hal::Plain;

    /// Key exchange alone needs no verification carrier.
    #[cfg(feature = "ecdsa")]
    type P256Tv = crate::bigint::EcdsaP256Bn;
    #[cfg(not(feature = "ecdsa"))]
    type P256Tv = EcdsaP256CtBn;

    pub(super) type SoftP256 = Soft<P256Tv, EcdsaP256CtBn, hmac::Hmac<sha2::Sha256>, Hardening>;

    soft_key_exchange!(P256, SoftP256);
}

#[cfg(feature = "ecdsa")]
mod ecdsa {
    use krabi_crypto_hal::alg::{EcdsaP256, EcdsaP384, SigAlg};
    use krabi_crypto_hal::{ErrorKind, Sign, SignParams, SigningKey, Verify, VerifyError};
    use krabiecdsa::crypto_hal::Soft;
    use krabiecdsa::p384::P384;

    use super::super::RustCrypto;
    use super::nist::{Hardening, SoftP256};
    use crate::bigint::{EcdsaP384Bn, EcdsaP384CtBn};

    type SoftP384 = Soft<EcdsaP384Bn, EcdsaP384CtBn, hmac::Hmac<sha2::Sha384>, Hardening, P384>;

    soft_verify!(EcdsaP256, SoftP256);
    soft_verify!(EcdsaP384, SoftP384);
    soft_sign!(EcdsaP256, SoftP256::new(), SoftP256);

    impl RustCrypto {
        /// A P-256 signing key from its big-endian scalar, for
        /// [`CryptoHalEcdsaP256Signer`](crate::backends::CryptoHalEcdsaP256Signer).
        /// [`ErrorKind::InvalidInput`] when the scalar is outside `[1, n-1]`.
        #[inline]
        pub fn import_ecdsa_p256_key(
            &mut self,
            scalar: &[u8; 32],
        ) -> Result<SigningKey<EcdsaP256, <Self as SignParams<EcdsaP256>>::SigningKey>, ErrorKind>
        {
            SoftP256::new().import_signing_key(scalar)
        }
    }
}

#[cfg(feature = "rsa")]
mod rsa_exp {
    use krabi_crypto_hal::alg::PublicExp;
    use krabi_crypto_hal::{ErrorKind, ModExp};
    use modmath::SoftModExp;

    use super::super::RustCrypto;
    use crate::bigint::RsaU2048;

    /// Runs on the carrier of the modulus's width, as the built-in verifier
    /// does, so a narrow key is not exponentiated at the widest width.
    impl ModExp<PublicExp> for RustCrypto {
        #[inline]
        fn exp(
            &mut self,
            base: &[u8],
            exponent: &[u8],
            modulus: &[u8],
            out: &mut [u8],
        ) -> Result<(), ErrorKind> {
            match modulus.len() {
                #[cfg(feature = "rsa-1024")]
                128 => {
                    SoftModExp::<crate::bigint::RsaU1024>::new().exp(base, exponent, modulus, out)
                }
                256 => SoftModExp::<RsaU2048>::new().exp(base, exponent, modulus, out),
                #[cfg(feature = "rsa-3072")]
                384 => {
                    SoftModExp::<crate::bigint::RsaU3072>::new().exp(base, exponent, modulus, out)
                }
                #[cfg(feature = "rsa-4096")]
                512 => {
                    SoftModExp::<crate::bigint::RsaU4096>::new().exp(base, exponent, modulus, out)
                }
                _ => Err(ErrorKind::Unsupported),
            }
        }
    }
}

#[cfg(feature = "rsa")]
mod rsa_pss {
    use krabi_crypto_hal::alg::{RsaPss2048Sha256, SigAlg};
    use krabi_crypto_hal::{ErrorKind, Sign, SignParams, SigningKey};
    use modmath::SoftModExp;
    use rsa::crypto_hal::PssSigner;

    use super::super::RustCrypto;
    use crate::bigint::{RsaCrtBn, RsaSignBn};

    type SoftRsaPss = PssSigner<SoftModExp<RsaCrtBn>, RsaSignBn>;

    soft_sign!(
        RsaPss2048Sha256,
        SoftRsaPss::new(SoftModExp::new()),
        SoftRsaPss
    );
    #[cfg(feature = "rsa-3072")]
    soft_sign!(
        krabi_crypto_hal::alg::RsaPss3072Sha256,
        SoftRsaPss::new(SoftModExp::new()),
        SoftRsaPss
    );
    #[cfg(feature = "rsa-4096")]
    soft_sign!(
        krabi_crypto_hal::alg::RsaPss4096Sha256,
        SoftRsaPss::new(SoftModExp::new()),
        SoftRsaPss
    );
}

#[cfg(test)]
mod tests;
