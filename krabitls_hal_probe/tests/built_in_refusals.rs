//! In this build the built-in backend has no public-key software: its key
//! exchange groups and ECDSA verifiers refuse at run time, and a ClientHello
//! leaves out the schemes it cannot verify.

use krabitls::backends::{CryptoHalRsa, RustCrypto};
use krabitls::client::{
    EcdsaP256, EcdsaP384, KxBackend, KxError, KxGroup, SigVerifierProvider, VerifierBackend,
};
use krabitls_fixtures::SeededRng;

fn refuses<G: KxGroup<()>>() {
    let mut rng = SeededRng::new(1);
    assert!(matches!(
        G::generate(&mut (), &mut rng),
        Err(KxError::Machine)
    ));
}

#[test]
fn the_built_in_groups_refuse_to_generate() {
    refuses::<<RustCrypto as KxBackend<()>>::X25519>();
    refuses::<<RustCrypto as KxBackend<()>>::P256>();
}

#[test]
fn the_built_in_ecdsa_verifiers_refuse_a_key() {
    const { assert!(!<RustCrypto as SigVerifierProvider<EcdsaP256>>::SUPPORTED) };
    const { assert!(!<RustCrypto as SigVerifierProvider<EcdsaP384>>::SUPPORTED) };
    assert!(<RustCrypto as SigVerifierProvider<EcdsaP256>>::prepare(&[4; 65]).is_err());
    assert!(<RustCrypto as SigVerifierProvider<EcdsaP384>>::prepare(&[4; 97]).is_err());
}

/// `(rsa, ecdsa_p256, ecdsa_p384)` as `B`'s ClientHello offers them.
const fn offers<B: VerifierBackend>() -> (bool, bool, bool) {
    (B::OFFERS_RSA, B::OFFERS_ECDSA_P256, B::OFFERS_ECDSA_P384)
}

#[test]
fn a_backend_offers_only_the_schemes_it_verifies() {
    const { assert!(!<RustCrypto as VerifierBackend>::HAS_OFFERED_SCHEME) };
    assert_eq!(offers::<CryptoHalRsa<RustCrypto>>(), (true, false, false));
}
