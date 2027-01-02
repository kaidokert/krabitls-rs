use super::*;
#[cfg(any(feature = "ed25519", feature = "rsa"))]
use crate::backends::RustCrypto;
use krabi_crypto_hal::alg::Ed25519;
#[cfg(feature = "ed25519")]
use krabi_crypto_hal::alg::X25519;

/// Fails every operation with `Backend`.
struct Failing;

impl ErrorType for Failing {
    type Error = ErrorKind;
}

impl Verify<Ed25519> for Failing {
    fn verify(
        &mut self,
        _: &[u8],
        _: &[u8; 32],
        _: &[u8; 64],
    ) -> Result<(), VerifyError<ErrorKind>> {
        Err(VerifyError::Machine(ErrorKind::Backend))
    }
}

impl ModExp<PublicExp> for Failing {
    fn exp(&mut self, _: &[u8], _: &[u8], _: &[u8], _: &mut [u8]) -> Result<(), ErrorKind> {
        Err(ErrorKind::Backend)
    }
}

#[test]
fn a_wrapped_machine_error_is_reported_as_a_machine_error() {
    let mut wrapped = SoftAead(Failing);
    assert_eq!(
        Verify::<Ed25519>::verify(&mut wrapped, b"message", &[0; 32], &[0; 64]),
        Err(VerifyError::Machine(SoftAeadError::Machine(
            ErrorKind::Backend
        )))
    );
    assert_eq!(
        wrapped.exp(&[2], &[3], &[7], &mut [0]),
        Err(SoftAeadError::Machine(ErrorKind::Backend))
    );
}

#[cfg(feature = "ed25519")]
#[test]
fn signing_verification_and_key_exchange_reach_the_wrapped_machine() {
    let mut wrapped = SoftAead(RustCrypto);
    let key = RustCrypto.import_ed25519_key(&[7; 32], &[0; 32]).unwrap();
    let mut public = [0u8; 32];
    Sign::<Ed25519>::public_key(&mut wrapped, &key, &mut public).unwrap();
    let mut signature = [0u8; 64];
    Sign::<Ed25519>::sign(&mut wrapped, &key, b"message", &[1; 32], &mut signature).unwrap();
    assert_eq!(
        Verify::<Ed25519>::verify(&mut wrapped, b"message", &public, &signature),
        Ok(())
    );
    assert_eq!(
        Verify::<Ed25519>::verify(&mut wrapped, b"other", &public, &signature),
        Err(VerifyError::Invalid)
    );
    Sign::<Ed25519>::destroy_signing_key(&mut wrapped, key).unwrap();

    let mut ours = [0u8; 32];
    let mut theirs = [0u8; 32];
    let a: Secret<X25519, _> = wrapped.generate(&[3; 32], &mut ours).unwrap();
    let b: Secret<X25519, _> = RustCrypto.generate(&[4; 32], &mut theirs).unwrap();
    let (mut left, mut right) = ([0u8; 32], [0u8; 32]);
    wrapped.agree(a, &theirs, &mut left).unwrap();
    RustCrypto.agree(b, &ours, &mut right).unwrap();
    assert_eq!(left, right);

    let unused: Secret<X25519, _> = wrapped.generate(&[5; 32], &mut ours).unwrap();
    wrapped.discard_secret(unused).unwrap();
}

#[cfg(feature = "rsa")]
#[test]
fn public_exponentiation_reaches_the_wrapped_machine() {
    // The built-in machine serves RSA widths only.
    let mut out = [0u8; 256];
    SoftAead(RustCrypto)
        .exp(&[2], &[3], &[0xff; 256], &mut out)
        .unwrap();
    let mut eight = [0u8; 256];
    eight[255] = 8;
    assert_eq!(out, eight);
}
