//! Ed25519 verification on `ed25519_heapless`.

use crate::bigint::Curve25519VerifyBn as Bn;
use signature::Verifier;
use subtle::ConstantTimeEq;

/// `Ed25519` verifying key with the curve precompute bundled in. Construct
/// once per cert via `SigVerifierProvider::prepare`; subsequent
/// `signature::Verifier::verify` calls reuse the precompute (~100-150 k cycles
/// on M3 to build, amortized across the 2 verifies per TLS handshake).
pub struct PreparedEd25519 {
    pubkey: [u8; 32],
    // `Curve25519Field::curve25519()` is fallible since ed25519_heapless 0.2.1
    // (errors only when the bigint backend is < 256 bits — impossible for the
    // 512-bit `Bn` here). Stored as `Option` so `prepare_ed25519` stays
    // infallible and no setup panic is linked; the unreachable failure
    // fails the verify closed instead.
    field: Option<ed25519_heapless::Curve25519Field<Bn>>,
}

impl PreparedEd25519 {
    // Outlined so the curve precompute stays one shared symbol across the leaf-
    // prep and self-sig-verify call sites rather than duplicating when `prepare`
    // inlines.
    #[inline(never)]
    pub(crate) fn build(pubkey: &[u8; 32]) -> Self {
        PreparedEd25519 {
            pubkey: *pubkey,
            field: ed25519_heapless::Curve25519Field::<Bn>::curve25519().ok(),
        }
    }
}

impl Verifier<[u8; 64]> for PreparedEd25519 {
    fn verify(&self, msg: &[u8], signature: &[u8; 64]) -> Result<(), signature::Error> {
        let Some(field) = self.field.as_ref() else {
            return Err(signature::Error::new());
        };
        if ed25519_heapless::hazmat::verify_with_field(field, self.pubkey, msg, *signature) {
            Ok(())
        } else {
            Err(signature::Error::new())
        }
    }
}

impl crate::traits::verify_strategy::VerifierKeyMaterial<[u8; 32]> for PreparedEd25519 {
    fn matches(&self, candidate: [u8; 32]) -> subtle::Choice {
        self.pubkey.ct_eq(&candidate)
    }
}
