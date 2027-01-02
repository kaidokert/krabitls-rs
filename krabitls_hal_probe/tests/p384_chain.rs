//! A P-384 certificate accepted with its signature verified on a
//! `krabi-crypto-hal` board, in a build whose built-in backend refuses P-384.

use krabitls::backends::{CryptoHalEcdsaP384, DerCert, PinOrSelfSignedError, RustCrypto};
use krabitls::client::{CertParser, PinOrSelfSigned, TrustRootDecision, VerifiesOn};

#[path = "../../krabitls/tests/common/board.rs"]
#[allow(dead_code)]
mod board;
#[path = "../../krabitls/tests/common/mod.rs"]
mod common;
use board::Board;
use common::parse_hex;

fn self_signed<B: VerifiesOn<Board>>(board: &mut Board) -> Result<(), PinOrSelfSignedError> {
    let der = parse_hex(include_str!(
        "../../testdata/certs_ecdsa/p384_self_signed.hex"
    ));
    let chain = [DerCert::parse(&der).expect("fixture parses")];
    <PinOrSelfSigned as TrustRootDecision<B>>::accept_chain(
        &PinOrSelfSigned::self_signed(),
        board,
        &chain,
    )
}

#[test]
fn a_p384_self_signature_is_verified_on_the_board() {
    let mut board = Board::default();
    assert_eq!(self_signed::<CryptoHalEcdsaP384>(&mut board), Ok(()));
    assert_eq!(board.verifications, 1);
    assert_eq!(board.opened, board.released);

    let mut board = Board::default();
    assert_eq!(
        self_signed::<RustCrypto>(&mut board),
        Err(PinOrSelfSignedError::SelfSignatureInvalid)
    );
    assert_eq!(board.verifications, 0);
}
