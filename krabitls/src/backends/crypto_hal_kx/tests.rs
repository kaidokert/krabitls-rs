//! Which secrets `KeyShares` agrees and which it gives back, with both
//! groups on the machine.

#![cfg(all(feature = "x25519-kx", feature = "p256-kx", not(feature = "mlkem")))]

use krabitls_fixtures::SeededRng;

use crate::backends::{
    CryptoHalP256, CryptoHalP256Group, CryptoHalX25519, CryptoHalX25519Group, P256Group,
};
use crate::connection::{ConnectionError, KeyShares};
use crate::errors::ParseError;
use crate::test_machine::OneHashAtATime;
use crate::traits::KxGroup;

type Both = CryptoHalP256<CryptoHalX25519>;

// RFC 7748 §6.1: Bob's public key.
const X25519_PEER: [u8; 32] = [
    0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
    0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
];

fn p256_peer() -> [u8; 65] {
    let (_, share) =
        <P256Group as KxGroup<()>>::generate(&mut (), &mut SeededRng::new(99)).unwrap();
    share.as_slice().try_into().unwrap()
}

fn offered(machine: &mut OneHashAtATime) -> KeyShares<Both, OneHashAtATime> {
    let mut rng = SeededRng::new(0);
    let (x25519, _) = CryptoHalX25519Group::generate(machine, &mut rng).unwrap();
    let (p256, _) = CryptoHalP256Group::generate(machine, &mut rng).unwrap();
    KeyShares::new(x25519, p256)
}

fn server_hello<'a>(
    selected_group: u16,
    x25519_share: Option<&'a [u8; 32]>,
    p256_share: Option<&'a [u8; 65]>,
) -> crate::ServerHelloView<'a> {
    crate::ServerHelloView {
        random: &[0; 32],
        session_id_echo: &[],
        cipher_suite: crate::CIPHER_AES_128_GCM_SHA256,
        selected_version: 0x0304,
        selected_group,
        x25519_share,
        p256_share,
    }
}

#[test]
fn x25519_is_agreed_and_p256_given_back() {
    let mut machine = OneHashAtATime::default();
    let shares = offered(&mut machine);
    let sh = server_hello(crate::NAMED_GROUP_X25519, Some(&X25519_PEER), None);
    assert!(shares.agree(&mut machine, &sh).is_ok());
    assert_eq!((machine.secrets_agreed, machine.secrets_discarded), (1, 1));
    assert!(machine.holds_no_secret());
}

#[test]
fn p256_is_agreed_and_x25519_given_back() {
    let mut machine = OneHashAtATime::default();
    let shares = offered(&mut machine);
    let peer = p256_peer();
    let sh = server_hello(crate::NAMED_GROUP_SECP256R1, None, Some(&peer));
    assert!(shares.agree(&mut machine, &sh).is_ok());
    assert_eq!((machine.secrets_agreed, machine.secrets_discarded), (1, 1));
    assert!(machine.holds_no_secret());
}

#[test]
fn a_selected_group_without_its_share_gives_both_back() {
    for selected in [crate::NAMED_GROUP_X25519, crate::NAMED_GROUP_SECP256R1] {
        let mut machine = OneHashAtATime::default();
        let shares = offered(&mut machine);
        let sh = server_hello(selected, None, None);
        assert_eq!(
            shares.agree(&mut machine, &sh).err(),
            Some(ConnectionError::Parse(ParseError::BadKeyShare)),
            "group {selected:#06x}"
        );
        assert_eq!(machine.secrets_discarded, 2, "group {selected:#06x}");
    }
}

#[test]
fn a_failing_agreement_is_a_machine_failure() {
    let mut machine = OneHashAtATime {
        fail_key_exchange_at: 3,
        ..OneHashAtATime::default()
    };
    let shares = offered(&mut machine);
    let sh = server_hello(crate::NAMED_GROUP_X25519, Some(&X25519_PEER), None);
    assert_eq!(
        shares.agree(&mut machine, &sh).err(),
        Some(ConnectionError::KeyExchangeMachine)
    );
    assert!(machine.holds_no_secret());
}
