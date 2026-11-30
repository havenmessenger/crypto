//! A binding verifies only under the device that made it, for the leaf, member and fleet it was made for.

use super::*;

fn device(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

const FLEET: &[u8] = b"fleet-a";
const SCID: &str = "QmMember1";

fn leaf(seed: u8) -> [u8; 32] {
    device(seed).verifying_key().to_bytes()
}

#[test]
fn a_binding_verifies_under_its_carrier_for_its_leaf() {
    let binding = CarrierBinding::sign(&device(1), FLEET, SCID, &leaf(9));
    assert!(binding.verifies(&device(1).verifying_key(), FLEET, SCID, &leaf(9)));
}

#[test]
fn a_binding_made_by_another_device_is_not_this_carriers() {
    let binding = CarrierBinding::sign(&device(2), FLEET, SCID, &leaf(9));
    assert!(
        !binding.verifies(&device(1).verifying_key(), FLEET, SCID, &leaf(9)),
        "PLANT-CARRIER-OTHER-DEVICE: a binding another device made verified for this carrier"
    );
}

#[test]
fn a_binding_copied_to_another_leaf_member_or_fleet_does_not_verify() {
    let binding = CarrierBinding::sign(&device(1), FLEET, SCID, &leaf(9));
    let carrier = device(1).verifying_key();
    assert!(
        !binding.verifies(&carrier, FLEET, SCID, &leaf(10)),
        "PLANT-CARRIER-COPIED: a binding copied to another leaf verified"
    );
    assert!(!binding.verifies(&carrier, FLEET, "QmMember2", &leaf(9)));
    assert!(!binding.verifies(&carrier, b"fleet-b", SCID, &leaf(9)));
}

/// Each field is behind its length, so moving bytes from one field to the next is another statement.
#[test]
fn fields_cannot_shift_into_one_another() {
    let binding = CarrierBinding::sign(&device(1), b"ab", "c", &leaf(9));
    assert!(!binding.verifies(&device(1).verifying_key(), b"a", "bc", &leaf(9)));
}

#[test]
fn bindings_encode_as_whole_64_byte_signatures() {
    let one = CarrierBinding::sign(&device(1), FLEET, SCID, &leaf(9));
    let two = CarrierBinding::sign(&device(2), FLEET, SCID, &leaf(9));
    let encoded = encode_bindings(&[one, two]);
    assert_eq!(encoded.len(), 128);
    assert_eq!(decode_bindings(&encoded), Some(vec![one, two]));
    assert_eq!(decode_bindings(&[]), None);
    assert_eq!(decode_bindings(&encoded[..100]), None);
    assert_eq!(CarrierBinding::from_bytes(&[0; 63]), None);
    let json = serde_json::to_string(&one).unwrap();
    assert_eq!(serde_json::from_str::<CarrierBinding>(&json).unwrap(), one);
}

/// A small-order device key with a signature of identity `R` and zero `S` satisfies the plain Ed25519 equation for any
/// message, so a binding "made" by it would verify for every leaf. A strict check refuses the key.
#[test]
fn a_small_order_device_key_never_verifies_a_binding() {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let weak = VerifyingKey::from_bytes(&identity).unwrap();
    let mut forged = [0u8; 64];
    forged[0] = 1;
    let binding = CarrierBinding::from_bytes(&forged).unwrap();
    assert!(
        !binding.verifies(&weak, FLEET, SCID, &leaf(9)),
        "PLANT-CARRIER-STRICT: a small-order key verified a binding"
    );
}

/// A binding whose scalar is not reduced (S + L for a valid S) is another encoding of a valid signature, and is
/// refused: the leaf carries exactly one encoding of each binding.
#[test]
fn a_binding_with_a_scalar_that_is_not_reduced_never_verifies() {
    // The order L of the prime-order subgroup, little-endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let binding = CarrierBinding::sign(&device(1), FLEET, SCID, &leaf(9));
    let mut bytes = binding.to_bytes();
    let mut carry = 0u16;
    for (s, l) in bytes[32..].iter_mut().zip(L) {
        let sum = u16::from(*s) + u16::from(l) + carry;
        *s = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L fits in 32 bytes for a reduced S");
    let unreduced = CarrierBinding::from_bytes(&bytes).unwrap();
    assert!(!unreduced.verifies(&device(1).verifying_key(), FLEET, SCID, &leaf(9)));
}
