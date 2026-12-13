//! A frank made by another implementation's hub verifies here. `tests/vectors/franking/mimihubd_frank.json` is a frank
//! the interop repository's hub (mimihubd) made with its own code for a message of known content, sender, room and
//! acceptance time, under fixed keys; its PROVENANCE names the test that writes it and checks it. Here the same message
//! is sent through this crate's franked send in a room naming that hub's agent, and the receiver's check takes the hub's
//! frank: the two implementations agree on the franking tag, the server frank's context and the integrity signature.

use super::*;
use crate::mimi::app_components::{encode_component_ids, APP_COMPONENTS, SAFE_AAD};
use crate::mimi::franking::mimi_encrypt_message_franked;
use crate::mimi::franking::tests::room_with_bob;

const VECTOR: &str = include_str!("../../tests/vectors/franking/mimihubd_frank.json");

/// The vector's fields.
struct Vector {
    agent: Vec<u8>,
    sender_uri: String,
    room_uri: String,
    accepted_timestamp: u64,
    salt: [u8; SALT_BYTES],
    application_data: Vec<u8>,
    frank_aad: Vec<u8>,
    frank: Vec<u8>,
}

fn vector() -> Vector {
    let value: serde_json::Value = serde_json::from_str(VECTOR).expect("the vector is JSON");
    let text = |field: &str| {
        value[field]
            .as_str()
            .unwrap_or_else(|| panic!("the vector has no {field}"))
            .to_owned()
    };
    let bytes = |field: &str| hex::decode(text(field)).expect("hex");
    Vector {
        agent: bytes("agent"),
        sender_uri: text("sender_uri"),
        room_uri: text("room_uri"),
        accepted_timestamp: value["accepted_timestamp"].as_u64().expect("a timestamp"),
        salt: bytes("salt").try_into().expect("a 16-byte salt"),
        application_data: bytes("application_data"),
        frank_aad: bytes("frank_aad"),
        frank: bytes("frank"),
    }
}

/// The vector's message as Bob reads it, in Alice's room naming the vector's agent, sent through this crate's franked
/// send under the vector's salt, and the fields the hub's fan-out and the content give him.
fn delivered(vector: &Vector) -> (MimiReceived, ReceivedFrank) {
    let (alice_state, alice, bob_state, _) = room_with_bob(vec![
        (
            APP_COMPONENTS,
            encode_component_ids(&[FRANK_AAD, FRANKING_AGENT]).unwrap(),
        ),
        (SAFE_AAD, encode_component_ids(&[FRANK_AAD]).unwrap()),
        (FRANKING_AGENT, vector.agent.clone()),
    ]);
    let (_, ciphertext) = mimi_encrypt_message_franked(
        alice_state,
        alice,
        vector.application_data.clone(),
        vector.salt,
    )
    .unwrap();
    let received = mimi_decrypt_message(bob_state, ciphertext).expect("Bob decrypts it");
    let frank = ReceivedFrank {
        frank_aad: received.frank_aad.clone(),
        application_data: received.application_data.clone(),
        salt: vector.salt,
        content_sender_uri: Some(vector.sender_uri.clone()),
        content_room_uri: Some(vector.room_uri.clone()),
        frank: Some(vector.frank.clone()),
        accepted_timestamp: vector.accepted_timestamp,
        room_uri: vector.room_uri.clone(),
    };
    (received, frank)
}

fn outcome(received: &MimiReceived, frank: &ReceivedFrank) -> FrankOutcome {
    check_frank(&received.group_state, &received.sender, frank).expect("the group state loads")
}

/// The sender's tag is the one the hub franked, and the hub's frank verifies. Revert check: change the tag's
/// construction or the integrity TBS here, and the hub's frank no longer verifies.
#[test]
fn a_frank_mimihubd_made_verifies_here() {
    let vector = vector();
    let (received, frank) = delivered(&vector);
    assert_eq!(
        received.frank_aad.as_deref(),
        Some(vector.frank_aad.as_slice()),
        "this crate's sender tags the message as the hub's vector has it"
    );
    match outcome(&received, &frank) {
        FrankOutcome::Verified(verified) => {
            assert_eq!(verified.sender_uri, vector.sender_uri);
            assert_eq!(verified.room_uri, vector.room_uri);
            assert_eq!(verified.accepted_timestamp, vector.accepted_timestamp);
        }
        other => panic!("the hub's frank does not verify: {other:?}"),
    }
}

/// The hub's frank is bound to what it franked: one byte of the frank changed, another acceptance time, or another
/// message under the same salt, and it does not verify.
#[test]
fn the_hubs_frank_does_not_verify_for_anything_else() {
    let vector = vector();
    let (received, frank) = delivered(&vector);

    let mut flipped = frank.clone();
    let mut bytes = vector.frank.clone();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    flipped.frank = Some(bytes);
    assert!(
        matches!(outcome(&received, &flipped), FrankOutcome::Unverified(_)),
        "a changed frank verified"
    );

    let mut later = frank.clone();
    later.accepted_timestamp += 1;
    assert!(
        matches!(outcome(&received, &later), FrankOutcome::Unverified(_)),
        "the frank verified at another acceptance time"
    );

    let mut other = frank;
    other.application_data = [vector.application_data.as_slice(), b"!"].concat();
    assert!(
        matches!(outcome(&received, &other), FrankOutcome::Unverified(_)),
        "the frank verified for another message"
    );
}
