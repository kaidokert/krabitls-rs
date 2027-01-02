//! Runs krabitls's built-in verify backend in a build without `ed25519`.

#![no_std]

#[cfg(test)]
mod tests {
    use krabitls::backends::{CryptoHalEd25519, DerCert, PinOrSelfSignedError, RustCrypto};
    use krabitls::client::{
        CertParser, Ed25519, PinOrSelfSigned, SigVerifierProvider, TrustRootDecision,
        VerifierBackend, VerifyError, VerifyOn, WithoutP384,
    };
    use krabitls::krabi_crypto_hal::alg::Ed25519 as HalEd25519;
    use krabitls::krabi_crypto_hal::{ErrorKind, ErrorType, Verify, VerifyError as HalVerifyError};

    /// Stands in for a machine that verifies Ed25519: it answers `verdict`
    /// and counts what it was asked.
    struct Answers {
        verdict: Result<(), HalVerifyError<ErrorKind>>,
        asked: u32,
    }

    impl ErrorType for Answers {
        type Error = ErrorKind;
    }

    impl Verify<HalEd25519> for Answers {
        fn verify(
            &mut self,
            _: &[u8],
            _: &[u8; 32],
            _: &[u8; 64],
        ) -> Result<(), HalVerifyError<ErrorKind>> {
            self.asked += 1;
            self.verdict
        }
    }

    #[test]
    fn a_machine_verifies_ed25519_in_a_build_without_the_crate() {
        const { assert!(<CryptoHalEd25519 as VerifierBackend>::OFFERS_ED25519) };
        let key = <CryptoHalEd25519 as SigVerifierProvider<Ed25519>>::prepare(&[7; 32])
            .expect("the machine judges the key");
        for (verdict, reported) in [
            (Ok(()), Ok(())),
            (Err(HalVerifyError::Invalid), Err(VerifyError::BadSignature)),
            (
                Err(HalVerifyError::Machine(ErrorKind::Backend)),
                Err(VerifyError::Machine),
            ),
        ] {
            let mut machine = Answers { verdict, asked: 0 };
            assert_eq!(key.verify_on(&mut machine, b"message", &[9; 64]), reported);
            assert_eq!(machine.asked, 1);
        }
    }

    const P256_SELF_SIGNED: &[u8] = include_bytes!("../../testdata/certs_chain/ca0.der");

    #[test]
    fn the_built_in_backend_does_not_do_ed25519() {
        const { assert!(!<RustCrypto as VerifierBackend>::OFFERS_ED25519) };
        const { assert!(<RustCrypto as VerifierBackend>::HAS_OFFERED_SCHEME) };
        const { assert!(<WithoutP384<RustCrypto> as VerifierBackend>::HAS_OFFERED_SCHEME) };
        assert!(<RustCrypto as SigVerifierProvider<Ed25519>>::prepare(&[0; 32]).is_err());
    }

    #[test]
    fn a_self_signed_ed25519_certificate_is_refused() {
        // RFC 8032 §7.1 test 1; the signature is over the empty `tbs`.
        const PUBKEY: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        const SIGNATURE: [u8; 64] = [
            0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e,
            0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65,
            0x22, 0x49, 0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e,
            0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
            0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
        ];
        let chain = [krabitls::client::CertView::Ed25519 {
            tbs: &[],
            signature: &SIGNATURE,
            pubkey: &PUBKEY,
            san: None,
            validity_der: &[],
        }];
        assert_eq!(
            <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
                &PinOrSelfSigned::self_signed(),
                &mut RustCrypto,
                &chain
            ),
            Err(PinOrSelfSignedError::SelfSignatureInvalid)
        );
    }

    #[test]
    fn a_self_signed_p256_certificate_is_accepted() {
        let chain = [DerCert::parse(P256_SELF_SIGNED).expect("fixture parses")];
        assert_eq!(
            <PinOrSelfSigned as TrustRootDecision<RustCrypto>>::accept_chain(
                &PinOrSelfSigned::self_signed(),
                &mut RustCrypto,
                &chain
            ),
            Ok(())
        );
    }
}
