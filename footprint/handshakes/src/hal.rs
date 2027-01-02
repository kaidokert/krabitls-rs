//! The asymmetric crypto of every handshake on a `krabi-crypto-hal` machine
//! assembled from the primitive crates' own software machines. Hashing, HKDF
//! and the record AEAD stay on `RustCrypto`.

use const_num_traits::Ct;
use fixed_bigint::FixedUInt;
#[cfg(feature = "cipher-aes")]
use krabi_crypto_hal::alg::Aes128Gcm;
#[cfg(feature = "chacha20")]
use krabi_crypto_hal::alg::ChaCha20Poly1305;
use krabi_crypto_hal::alg::{
    AeadAlg, DhAlg, EcdsaP256, Ed25519, P256, PublicExp, RsaPss2048Sha256, Sha256, SigAlg, X25519,
};
use krabi_crypto_hal::{
    Aead, AeadError, AeadImportKey, AeadParams, Error, ErrorKind, ErrorType, Hash, HashParams,
    HashSnapshot, Hkdf, Key, KeyExchange, KxParams, ModExp, Secret, Sign, SignParams, SigningKey,
    State, Verify, VerifyError,
};
#[cfg(feature = "ecdsa")]
use krabitls::backends::CryptoHalEcdsaP256;
#[cfg(feature = "p256-kx")]
use krabitls::backends::CryptoHalP256;
#[cfg(feature = "hal-rsa")]
use krabitls::backends::CryptoHalRsa;
use krabitls::backends::{CryptoHalEd25519, CryptoHalX25519, DerCert, RustCrypto};
use krabitls::client::{ClientConfig, ConfigSuitePolicy, DefaultVerify, TlsStream};
use modmath::SoftModExp;
use rsa::crypto_hal::PssSigner;

type SoftEd25519 = ed25519_heapless::crypto_hal::Soft<FixedUInt<u32, 16>, FixedUInt<u32, 16, Ct>>;
type SoftX25519 = ed25519_heapless::crypto_hal::Soft<FixedUInt<u32, 16, Ct>>;
type SoftEcdsaP256 = krabiecdsa::crypto_hal::Soft<
    FixedUInt<u32, 8>,
    FixedUInt<u32, 8, Ct>,
    hmac::Hmac<sha2::Sha256>,
>;
type SoftP256 = krabiecdsa::crypto_hal::Soft<FixedUInt<u32, 8>, FixedUInt<u32, 8, Ct>>;
type SoftRsaPss = PssSigner<SoftModExp<FixedUInt<u32, 32, Ct>>, FixedUInt<u32, 64, Ct>>;

/// The software machine every handshake runs on.
#[derive(Debug, Default)]
pub struct HalMachine;

impl ErrorType for HalMachine {
    type Error = ErrorKind;
}

impl HashParams<Sha256> for HalMachine {
    type State = <RustCrypto as HashParams<Sha256>>::State;
}

impl Hash<Sha256> for HalMachine {
    fn init(&mut self) -> Result<State<Sha256, Self::State>, ErrorKind> {
        RustCrypto.init()
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, Self::State>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        RustCrypto.update(state, data)
    }

    fn finalize(
        &mut self,
        state: State<Sha256, Self::State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        RustCrypto.finalize(state, out)
    }

    fn discard_state(&mut self, state: State<Sha256, Self::State>) -> Result<(), ErrorKind> {
        RustCrypto.discard_state(state)
    }
}

impl HashSnapshot<Sha256> for HalMachine {
    fn snapshot(
        &mut self,
        state: &State<Sha256, Self::State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        RustCrypto.snapshot(state, out)
    }
}

impl Hkdf<Sha256> for HalMachine {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        RustCrypto.extract(salt, ikm, prk)
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        RustCrypto.expand(prk, info, out)
    }
}

macro_rules! rustcrypto_aead {
    ($alg:ty) => {
        impl AeadParams<$alg> for HalMachine {
            type Key = <RustCrypto as AeadParams<$alg>>::Key;
        }

        impl AeadImportKey<$alg> for HalMachine {
            fn import_key(
                &mut self,
                raw: &<$alg as AeadAlg>::KeyBytes,
            ) -> Result<Key<$alg, Self::Key>, ErrorKind> {
                RustCrypto.import_key(raw)
            }
        }

        impl Aead<$alg> for HalMachine {
            fn seal(
                &mut self,
                key: &Key<$alg, Self::Key>,
                nonce: &[u8; 12],
                aad: &[u8],
                buf: &mut [u8],
                tag: &mut [u8; 16],
            ) -> Result<(), ErrorKind> {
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
                RustCrypto.open(key, nonce, aad, buf, tag)
            }

            fn destroy_key(&mut self, key: Key<$alg, Self::Key>) -> Result<(), ErrorKind> {
                RustCrypto.destroy_key(key)
            }
        }
    };
}

#[cfg(feature = "cipher-aes")]
rustcrypto_aead!(Aes128Gcm);
#[cfg(feature = "chacha20")]
rustcrypto_aead!(ChaCha20Poly1305);

impl ModExp<PublicExp> for HalMachine {
    fn exp(
        &mut self,
        base: &[u8],
        exponent: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), ErrorKind> {
        SoftModExp::<FixedUInt<u32, 64>>::new().exp(base, exponent, modulus, out)
    }
}

impl Verify<Ed25519> for HalMachine {
    fn verify(
        &mut self,
        input: &[u8],
        public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), VerifyError<ErrorKind>> {
        ed25519_heapless::crypto_hal::Soft::<FixedUInt<u32, 16>>::new()
            .verify(input, public_key, signature)
    }
}

impl Verify<EcdsaP256> for HalMachine {
    fn verify(
        &mut self,
        input: &[u8; 32],
        public_key: &[u8; 64],
        signature: &[u8; 64],
    ) -> Result<(), VerifyError<ErrorKind>> {
        krabiecdsa::crypto_hal::Soft::<FixedUInt<u32, 8>>::new()
            .verify(input, public_key, signature)
    }
}

macro_rules! soft_key_exchange {
    ($group:ty, $soft:ty) => {
        impl KxParams<$group> for HalMachine {
            type Secret = <$soft as KxParams<$group>>::Secret;
        }

        impl KeyExchange<$group> for HalMachine {
            fn generate(
                &mut self,
                entropy: &<$group as DhAlg>::Entropy,
                public: &mut <$group as DhAlg>::Public,
            ) -> Result<Secret<$group, Self::Secret>, ErrorKind> {
                <$soft>::new().generate(entropy, public)
            }

            fn agree(
                &mut self,
                secret: Secret<$group, Self::Secret>,
                peer: &<$group as DhAlg>::Public,
                shared: &mut <$group as DhAlg>::Shared,
            ) -> Result<(), ErrorKind> {
                <$soft>::new().agree(secret, peer, shared)
            }

            fn discard_secret(
                &mut self,
                secret: Secret<$group, Self::Secret>,
            ) -> Result<(), ErrorKind> {
                <$soft>::new().discard_secret(secret)
            }
        }
    };
}

soft_key_exchange!(X25519, SoftX25519);
soft_key_exchange!(P256, SoftP256);

macro_rules! soft_sign {
    ($scheme:ty, $soft:expr, $soft_ty:ty) => {
        impl SignParams<$scheme> for HalMachine {
            type SigningKey = <$soft_ty as SignParams<$scheme>>::SigningKey;
        }

        impl Sign<$scheme> for HalMachine {
            fn public_key(
                &mut self,
                key: &SigningKey<$scheme, Self::SigningKey>,
                out: &mut <$scheme as SigAlg>::PublicKey,
            ) -> Result<(), ErrorKind> {
                $soft.public_key(key, out).map_err(|e| e.kind())
            }

            fn sign(
                &mut self,
                key: &SigningKey<$scheme, Self::SigningKey>,
                input: &<$scheme as SigAlg>::Input,
                entropy: &<$scheme as SigAlg>::Entropy,
                signature: &mut <$scheme as SigAlg>::Signature,
            ) -> Result<(), ErrorKind> {
                $soft
                    .sign(key, input, entropy, signature)
                    .map_err(|e| e.kind())
            }
        }
    };
}

soft_sign!(Ed25519, SoftEd25519::new(), SoftEd25519);
soft_sign!(EcdsaP256, SoftEcdsaP256::new(), SoftEcdsaP256);
soft_sign!(
    RsaPss2048Sha256,
    SoftRsaPss::new(SoftModExp::new()),
    SoftRsaPss
);

#[cfg(feature = "hal-rsa")]
type RsaVerifiers = CryptoHalRsa<RustCrypto>;
#[cfg(not(feature = "hal-rsa"))]
type RsaVerifiers = RustCrypto;
#[cfg(feature = "ecdsa")]
type EcdsaVerifiers = CryptoHalEcdsaP256<RsaVerifiers>;
#[cfg(not(feature = "ecdsa"))]
type EcdsaVerifiers = RsaVerifiers;

#[cfg(feature = "p256-kx")]
type P256Kx = CryptoHalP256<RustCrypto>;
#[cfg(not(feature = "p256-kx"))]
type P256Kx = RustCrypto;

/// Every verifier and key exchange the build has a hal marker for on
/// [`HalMachine`]; ML-DSA and the ML-KEM hybrid stay on `RustCrypto`.
#[derive(Debug, Clone, Copy)]
pub struct Config;

impl ClientConfig for Config {
    type Machine = HalMachine;
    type CertParser = DerCert;
    type Verifiers = CryptoHalEd25519<EcdsaVerifiers>;
    type Kx = CryptoHalX25519<P256Kx>;

    #[cfg(all(feature = "cipher-aes", feature = "chacha20"))]
    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesAndChaCha;
    #[cfg(all(feature = "cipher-aes", not(feature = "chacha20")))]
    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::AesOnly;
    #[cfg(all(not(feature = "cipher-aes"), feature = "chacha20"))]
    const SUITES: ConfigSuitePolicy = ConfigSuitePolicy::ChaChaOnly;
}

/// `krabitls::client::DefaultStream` on [`HalMachine`].
pub type DefaultStream<'s, T> = TlsStream<'s, T, Config, DefaultVerify, 16384, 16645, 4096, 8>;

// `rsa` without `hal-rsa` keeps the built-in RSA signer.
#[cfg(feature = "client-auth")]
#[allow(unused_imports)]
pub use client_auth::*;

#[cfg(feature = "client-auth")]
mod client_auth {
    // Each build signs with the one client key its fixture certifies.
    #![allow(dead_code)]

    #[cfg(feature = "hal-rsa")]
    use krabi_crypto_hal::alg::RsaPss2048Sha256;
    use krabi_crypto_hal::alg::{EcdsaP256, Ed25519};
    use krabi_crypto_hal::{ErrorKind, SignParams, SigningKey};
    #[cfg(feature = "hal-rsa")]
    use krabitls::backends::CryptoHalRsaSigner;
    use krabitls::backends::{CryptoHalEcdsaP256Signer, CryptoHalEd25519Signer};
    use krabitls::client::{ClientAuth, ClientAuthError, ClientSignature};
    use rand_core::TryCryptoRng;
    #[cfg(feature = "hal-rsa")]
    use rsa::crypto_hal::CrtKey;

    use super::{HalMachine, SoftEcdsaP256, SoftEd25519};

    /// A client certificate whose key [`HalMachine`] holds.
    pub struct HalClientAuth<S, K> {
        key: SigningKey<S, K>,
        cert_der: &'static [u8],
    }

    pub type Ed25519ClientAuth =
        HalClientAuth<Ed25519, <HalMachine as SignParams<Ed25519>>::SigningKey>;
    pub type EcdsaClientAuth =
        HalClientAuth<EcdsaP256, <HalMachine as SignParams<EcdsaP256>>::SigningKey>;
    #[cfg(feature = "hal-rsa")]
    pub type RsaClientAuth = HalClientAuth<RsaPss2048Sha256, CrtKey<256, 128>>;

    impl Ed25519ClientAuth {
        pub fn from_seed(seed: &[u8; 32], cert_der: &'static [u8]) -> Result<Self, ErrorKind> {
            Ok(Self {
                // An unblinded machine does not read the entropy.
                key: SoftEd25519::new().import_signing_key(seed, &[0; 32])?,
                cert_der,
            })
        }
    }

    impl EcdsaClientAuth {
        pub fn p256_from_scalar(
            scalar: &[u8; 32],
            cert_der: &'static [u8],
        ) -> Result<Self, ErrorKind> {
            Ok(Self {
                key: SoftEcdsaP256::new().import_signing_key(scalar)?,
                cert_der,
            })
        }
    }

    #[cfg(feature = "hal-rsa")]
    impl RsaClientAuth {
        /// The RSA mTLS fixtures' client key, in the CRT form the machine signs
        /// with.
        pub fn fixture_key(n: &[u8; 256], e: u32, cert_der: &'static [u8]) -> Result<Self, ()> {
            let key = CrtKey::from_components(
                n,
                &e.to_be_bytes(),
                &crt::P,
                &crt::Q,
                &crt::DP,
                &crt::DQ,
                &crt::QINV,
            )
            .map_err(|_| ())?;
            Ok(Self {
                key: SigningKey::new(key),
                cert_der,
            })
        }
    }

    macro_rules! hal_client_auth {
        ($scheme:ty, $signer:ident) => {
            impl<R: TryCryptoRng + ?Sized> ClientAuth<R, HalMachine>
                for HalClientAuth<$scheme, <HalMachine as SignParams<$scheme>>::SigningKey>
            {
                fn cert_der(&self) -> &[u8] {
                    self.cert_der
                }

                fn scheme(&self) -> u16 {
                    ClientAuth::<R, HalMachine>::scheme(&$signer::new(&self.key, self.cert_der))
                }

                fn sign(
                    &self,
                    machine: &mut HalMachine,
                    content: &[u8],
                    rng: &mut R,
                ) -> Result<ClientSignature, ClientAuthError> {
                    $signer::new(&self.key, self.cert_der).sign(machine, content, rng)
                }
            }
        };
    }

    hal_client_auth!(Ed25519, CryptoHalEd25519Signer);
    hal_client_auth!(EcdsaP256, CryptoHalEcdsaP256Signer);
    #[cfg(feature = "hal-rsa")]
    hal_client_auth!(RsaPss2048Sha256, CryptoHalRsaSigner);

    /// CRT parts of the RSA mTLS fixtures' client key, a test vector.
    #[cfg(feature = "hal-rsa")]
    mod crt {
        pub const P: [u8; 128] = krabitls::hex_decode(
            "dfad14f9fd983b099a9b16213708963e8a95b6d77344025e16ca9d270863b5a8\
             84931317e4764098570bde49de8de49ff9fb7fcc0ae0c863c853c4b7ee20284c\
             74d1cc2a58656e68051b12893d068aa717f0fad5498b7114df1d73947975deae\
             2118a994f996207ced2161f80e1dbf81df180b5500a6d288081384515ba964fd",
        );
        pub const Q: [u8; 128] = krabitls::hex_decode(
            "ba0e7b044b30d3215bb4b50d14bc8f1c7d9bf44cd197031b54d99801ed52502a\
             3a283e4ae68d2d0a0ecc7befae4d7bbd9ba034b0e742ac42fae25e9ae7dac3be\
             580c72066b19281ae6714287d73fee273956202121bf76b3865046658f8a8208\
             2c864ecf5a54bb869477be4a5aecedbca702bcb96a72959cf36d5ff0606d65c9",
        );
        pub const DP: [u8; 128] = krabitls::hex_decode(
            "77797e20e2223436b70c6bcfa613c21cf9ed6a52bed0eeeacf05bed7a09591ec\
             c793bfb91d6144b39a9b4e4aeac3a40107881d0522325b176163cd49e9b9e78c\
             9f4188ea7d7900763373f87cb1ca12b99a0230194945604ba3b999890f2fb498\
             1239982b68fd95b0e500d5d1a7c8a00880dfd8fdb871633722093abe3255d309",
        );
        pub const DQ: [u8; 128] = krabitls::hex_decode(
            "3ba6f0e20b8977e7b6135608ffa104f149847aeb3637889376bcdcf3a13746e4\
             8308ec0fefa34bd171b535f73e973119359043d48410e85201461ab6e7a74822\
             faefe28f143f58906759e0ced4c07686b4e75c1dc34833b29359a17866712e07\
             98dee6ddac44866b3ba6b8a7f6470861f7d9f4d02dc4d71b1f20ee258f8503a1",
        );
        pub const QINV: [u8; 128] = krabitls::hex_decode(
            "afe2786d26867acd407c975ef2015f80a9a7156107043288e4fd3b1efe50200e\
             f78ef7693a329359a9cfea5833cdc72d63e15f7d87ced5600fa2e40e61479ab6\
             8fd9680498a117a5e407fc996fbefa97916ac6ed5829eaa675f90365a04227f0\
             3c8a94a23cae575df5400a048eb692a31be93f534ba2e425ee4c51efeac717d8",
        );
    }
}
