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
