use super::*;
use crate::mimi::app_components::{encode_component_ids, APP_COMPONENTS, SAFE_AAD};
use crate::mimi::franking::tests::{
    franking_room, hex, hub_agent, room_with_bob, CONTENT, HUB_FRANKING_SEED,
};
use crate::mimi::franking::{mimi_encrypt_message_franked, new_salt};
use crate::mls::groups::encrypt_message;
use ed25519_dalek::{Signer as _, SigningKey};
use openmls::ciphersuite::signature::SignContent;

const ALICE: &str = "mimi://hub.example/u/alice";
const BOB: &str = "mimi://hub.example/u/bob";
const ROOM: &str = "mimi://hub.example/r/room";
const ACCEPTED: u64 = 1_700_000_000_000;
const SERVER_FRANK: [u8; 32] = [7; 32];

/// The hub's `SignWithLabel` over `tbs`, under the franking key of the oracle vectors.
fn hub_sign(tbs: &[u8]) -> Vec<u8> {
    let labelled = SignContent::new(INTEGRITY_TBS_LABEL, tbs.to_vec().into())
        .tls_serialize_detached()
        .unwrap();
    SigningKey::from_bytes(&HUB_FRANKING_SEED)
        .sign(&labelled)
        .to_bytes()
        .to_vec()
}

/// A frank as a hub makes it for the context of `sender`, `room` and `accepted`, signed under `suite`, TLS-encoded.
fn frank(suite: u16, sender: &str, room: &str, accepted: u64) -> Vec<u8> {
    let tbs = integrity_tbs(SERVER_FRANK, suite, sender, room, accepted).unwrap();
    Frank {
        server_frank: SERVER_FRANK,
        franking_signature_ciphersuite: suite,
        franking_integrity_signature: hub_sign(&tbs).into(),
    }
    .tls_serialize_detached()
    .unwrap()
}

/// A franked message from Alice in a room of `components`, as Bob decrypts it, and the fields an honest hub's fan-out
/// and the content would give him.
fn delivered(components: Vec<(u16, Vec<u8>)>) -> (MimiReceived, ReceivedFrank) {
    let (alice_state, alice, bob_state, _) = room_with_bob(components);
    let salt = new_salt();
    let (_, ciphertext) =
        mimi_encrypt_message_franked(alice_state, alice, CONTENT.to_vec(), salt).unwrap();
    let received = mimi_decrypt_message(bob_state, ciphertext).expect("bob decrypts it");
    let frank = ReceivedFrank {
        frank_aad: received.frank_aad.clone(),
        application_data: received.application_data.clone(),
        salt,
        content_sender_uri: Some(ALICE.into()),
        content_room_uri: Some(ROOM.into()),
        frank: Some(frank(0x0001, ALICE, ROOM, ACCEPTED)),
        accepted_timestamp: ACCEPTED,
        room_uri: ROOM.into(),
    };
    (received, frank)
}

fn outcome(received: &MimiReceived, frank: &ReceivedFrank) -> FrankOutcome {
    check_frank(&received.group_state, &received.sender, frank).expect("the group state loads")
}

#[track_caller]
fn unverified(outcome: FrankOutcome, plant: &str, reason: &str) {
    match outcome {
        FrankOutcome::Unverified(found) => assert!(found.contains(reason), "{plant}: {found}"),
        other => panic!("{plant}: expected unverified ({reason}), got {other:?}"),
    }
}

/// `FrankingIntegrityTBS` and its signature are the draft's construction. The vectors are computed from the text of
/// draft-ietf-mimi-protocol by an independent oracle, never from an implementation: mimid's
/// `mimi-protocol/tests/fixtures/franking/franking_gen.out` (its PROVENANCE says how), cases `franking_key` and
/// `franking_integrity` `basic`, `empty_uris_zero_timestamp`, `max_timestamp` and `suite_3`. Ed25519 is deterministic,
/// so signing the same TBS under the same key gives the oracle's signature byte for byte. Revert check: encode the
/// context in any other order or width and the TBS fails; sign under another label and the signature fails.
#[test]
fn the_integrity_signature_is_the_drafts_construction() {
    assert_eq!(
        SigningKey::from_bytes(&HUB_FRANKING_SEED)
            .verifying_key()
            .to_bytes()
            .to_vec(),
        hex("c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242"),
        "the oracle's franking key"
    );
    let alice = "mimi://b.example/u/alice";
    let room = "mimi://hub.example/r/Rl33FWLCYWOwxHrYnpWDQg";
    let context = "186d696d693a2f2f622e6578616d706c652f752f616c6963652b6d696d693a2f2f6875622e6578616d706c652f722f526c333346574c4359574f77784872596e7057445167";
    let basic_frank = "35386d8e36ca923f13ba4f4f1c10141e5c469129758363b6d6a59b840584aa66";
    let cases = [
        (
            basic_frank,
            0x0001,
            alice,
            room,
            1_700_000_000_000,
            format!("{basic_frank}0001{context}0000018bcfe56800"),
            "46ec6635d8ba0166ecfe29bcba1dd66c8009963f00d148125eb81b737c8fdcbc089976daff007642e1e66d484b86eb8fa66a2305a7cb121413a9ff7552130203",
        ),
        (
            "38acec8a45fbe8d80b0596f37a3ef55746026106a9a92d6e6f7500a78755a7f0",
            0x0001,
            "",
            "",
            0,
            "38acec8a45fbe8d80b0596f37a3ef55746026106a9a92d6e6f7500a78755a7f0000100000000000000000000"
                .to_owned(),
            "503bda9e05610a22fa71e791821a1827bfda74497cbb912788ef23b1e576f057b7e7e9c422632bb23f3a7ac675dd23f89fa775519dc2667d99122db764e65901",
        ),
        (
            "ae0ed3e76df99062397b2bd328111b717cb55f7b05c32a8b16d35c7d5bba41e8",
            0x0001,
            alice,
            room,
            u64::MAX,
            format!("ae0ed3e76df99062397b2bd328111b717cb55f7b05c32a8b16d35c7d5bba41e80001{context}ffffffffffffffff"),
            "f6a80787776afdfbb9e2b784092dac7539214a9141cb5b8b59315663ed506b38b388248c85f8d6f012ef5952416ec70b23d6d0ec711ed31cd7f1d52917fb9c05",
        ),
        (
            basic_frank,
            0x0003,
            alice,
            room,
            1_700_000_000_000,
            format!("{basic_frank}0003{context}0000018bcfe56800"),
            "875bceb552a26c8105d9db02f9535d2e75bf2fbeb3f73bf76c22175abcc44a74890d9f277172c031cdff42dd7b68dde1cabb6ee3eefd0bcee1f29341f0c92800",
        ),
    ];
    for (server_frank, suite, sender, room, accepted, tbs, signature) in cases {
        let server_frank = hex(server_frank).try_into().unwrap();
        let ours = integrity_tbs(server_frank, suite, sender, room, accepted).unwrap();
        assert_eq!(ours, hex(&tbs), "PLANT-VERIFY-TBS: FrankingIntegrityTBS");
        assert_eq!(hub_sign(&ours), hex(signature), "the oracle's signature");
        assert!(
            crate::mls::targeted::labels::verify_with_label(
                OpenMlsRustCrypto::default().crypto(),
                openmls::prelude::SignatureScheme::ED25519,
                &hex("c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242"),
                INTEGRITY_TBS_LABEL,
                &ours,
                &hex(signature),
            ),
            "the oracle's signature verifies under the label"
        );
    }
}

/// A frank the room's hub made for the message verifies, and the receiver gets what it stores with the message.
/// Revert check: read no `frank_aad` item at decrypt and the message reads as unfranked.
#[test]
fn a_frank_the_hub_signed_verifies() {
    let (received, frank) = delivered(franking_room());
    assert_eq!(received.application_data, CONTENT);
    assert_eq!(
        received.frank_aad.as_deref(),
        Some(&franking_tag(&frank.salt, CONTENT)[..]),
        "PLANT-VERIFY-TAG-READ: the decrypt returns the message's frank_aad item"
    );
    let verified = match outcome(&received, &frank) {
        FrankOutcome::Verified(verified) => verified,
        other => panic!("PLANT-VERIFY-TAG-READ: expected a verified frank, got {other:?}"),
    };
    assert_eq!(verified.server_frank, SERVER_FRANK);
    assert_eq!(verified.franking_signature_ciphersuite, 0x0001);
    assert_eq!(verified.sender_uri, ALICE);
    assert_eq!(verified.room_uri, ROOM);
    assert_eq!(verified.accepted_timestamp, ACCEPTED);
    let signed = integrity_tbs(SERVER_FRANK, 0x0001, ALICE, ROOM, ACCEPTED).unwrap();
    assert_eq!(verified.franking_integrity_signature, hub_sign(&signed));
}

/// A frank signed under a ciphersuite other than the group's does not verify, even where the signature is good over
/// what it names. Revert check: drop the ciphersuite check and the frank verifies.
#[test]
fn a_frank_under_another_ciphersuite_is_unverified() {
    let (received, mut frank) = delivered(franking_room());
    frank.frank = Some(self::frank(0x0003, ALICE, ROOM, ACCEPTED));
    unverified(
        outcome(&received, &frank),
        "PLANT-VERIFY-SUITE",
        "ciphersuite 0x0003",
    );
}

/// A frank whose signature does not verify under the room's franking key is unverified: one with a flipped bit, and one
/// signed over another acceptance time than the fan-out gives. Revert check: skip the signature and both verify.
#[test]
fn a_frank_whose_signature_fails_is_unverified() {
    let (received, mut frank) = delivered(franking_room());
    let mut flipped = Frank::tls_deserialize_exact(frank.frank.as_deref().unwrap()).unwrap();
    let mut signature = flipped.franking_integrity_signature.as_slice().to_vec();
    signature[0] ^= 1;
    flipped.franking_integrity_signature = signature.into();
    frank.frank = Some(flipped.tls_serialize_detached().unwrap());
    unverified(
        outcome(&received, &frank),
        "PLANT-VERIFY-SIGNATURE",
        "signature over the frank",
    );

    let (received, mut frank) = delivered(franking_room());
    frank.accepted_timestamp += 1;
    unverified(
        outcome(&received, &frank),
        "PLANT-VERIFY-SIGNATURE",
        "signature over the frank",
    );
}

/// A tag that is not the HMAC of the message under its content's salt does not verify. Revert check: skip the tag and
/// the frank verifies under another salt.
#[test]
fn a_tag_that_is_not_the_messages_is_unverified() {
    let (received, mut frank) = delivered(franking_room());
    frank.salt[0] ^= 1;
    unverified(
        outcome(&received, &frank),
        "PLANT-VERIFY-TAG",
        "franking tag",
    );
}

/// The hub signs the sender and room the content asserts. A content naming another sender than the member the message
/// is from does not verify, though the hub signed what it asserts; the same for another room than the one the message
/// came through. Revert check: skip either comparison and its frank verifies.
#[test]
fn a_content_naming_another_sender_or_room_is_unverified() {
    let (received, mut frank) = delivered(franking_room());
    frank.content_sender_uri = Some(BOB.into());
    frank.frank = Some(self::frank(0x0001, BOB, ROOM, ACCEPTED));
    unverified(
        outcome(&received, &frank),
        "PLANT-VERIFY-SENDER",
        "as its sender",
    );

    let other = "mimi://hub.example/r/other";
    let (received, mut frank) = delivered(franking_room());
    frank.content_room_uri = Some(other.into());
    frank.frank = Some(self::frank(0x0001, ALICE, other, ACCEPTED));
    unverified(
        outcome(&received, &frank),
        "PLANT-VERIFY-ROOM",
        "names the room",
    );
}

/// A room whose `franking_agent` names another domain than the room's hub gets no verified frank, whatever the agent's
/// key signed. Revert check: skip the domain and the frank verifies.
#[test]
fn a_franking_agent_of_another_domain_is_unverified() {
    let mut components = franking_room();
    components.retain(|(id, _)| *id != FRANKING_AGENT);
    components.push((FRANKING_AGENT, hub_agent("mimi://elsewhere.example")));
    let (received, frank) = delivered(components);
    unverified(
        outcome(&received, &frank),
        "PLANT-VERIFY-AGENT-DOMAIN",
        "does not name its hub",
    );
}

/// A frank, a tag or a content field missing where the hub franks makes the frank unverified, and the message is still
/// read. Revert check: let a message with neither tag nor frank through in a franking room and it reads as unfranked.
#[test]
fn a_missing_frank_or_tag_is_unverified_and_the_message_kept() {
    let (received, frank) = delivered(franking_room());
    assert_eq!(received.application_data, CONTENT, "the message is read");
    let cases: [(fn(&mut ReceivedFrank), &str, &str); 5] = [
        (
            |f| {
                f.frank = None;
                f.frank_aad = None;
            },
            "PLANT-VERIFY-REQUIRED",
            "this one has no frank",
        ),
        (
            |f| f.frank = None,
            "a tag the hub did not frank",
            "hub sent no frank",
        ),
        (
            |f| f.frank_aad = None,
            "a frank for no tag",
            "no franking tag",
        ),
        (
            |f| f.frank_aad = Some(vec![0; 31]),
            "a short frank_aad item",
            "not a 32-byte FrankAAD",
        ),
        (
            |f| f.content_sender_uri = None,
            "a content without senderUri",
            "no senderUri",
        ),
    ];
    for (change, plant, reason) in cases {
        let mut frank = frank.clone();
        change(&mut frank);
        unverified(outcome(&received, &frank), plant, reason);
    }
}

/// In a room whose hub does not frank, a message with neither tag nor frank reads as unfranked: a room founded with no
/// franking components, as a hub that franks nothing founds it. Revert check: require a frank everywhere and it reads
/// as unverified.
#[test]
fn a_room_whose_hub_does_not_frank_is_unfranked() {
    let components = vec![(APP_COMPONENTS, encode_component_ids(&[]).unwrap())];
    let (alice_state, alice, bob_state, _) = room_with_bob(components);
    let (_, ciphertext) = encrypt_message(alice_state, alice, CONTENT.to_vec()).unwrap();
    let received = mimi_decrypt_message(bob_state, ciphertext).unwrap();
    assert_eq!(received.frank_aad, None);
    let frank = ReceivedFrank {
        frank_aad: None,
        application_data: received.application_data.clone(),
        salt: [0; SALT_BYTES],
        content_sender_uri: None,
        content_room_uri: None,
        frank: None,
        accepted_timestamp: 0,
        room_uri: ROOM.into(),
    };
    assert_eq!(outcome(&received, &frank), FrankOutcome::Unfranked);
}

/// A room whose `safe_aad` lists `frank_aad` expects a tag on every message even when it names no franking agent, and a
/// receiver that keys "franked" off that list discards a message without one. Such a message is unverified here, never
/// shown as clean. Revert check: key "a frank is expected" off the franking agent alone and it reads as unfranked.
#[test]
fn a_room_whose_safe_aad_lists_frank_aad_finds_an_unfranked_message_unverified() {
    let components = vec![
        (APP_COMPONENTS, encode_component_ids(&[FRANK_AAD]).unwrap()),
        (SAFE_AAD, encode_component_ids(&[FRANK_AAD]).unwrap()),
    ];
    let (alice_state, alice, bob_state, _) = room_with_bob(components);
    let (_, ciphertext) = encrypt_message(alice_state, alice, CONTENT.to_vec()).unwrap();
    let received = mimi_decrypt_message(bob_state, ciphertext).unwrap();
    assert_eq!(received.frank_aad, None);
    let frank = ReceivedFrank {
        frank_aad: None,
        application_data: received.application_data.clone(),
        salt: [0; SALT_BYTES],
        content_sender_uri: None,
        content_room_uri: None,
        frank: None,
        accepted_timestamp: 0,
        room_uri: ROOM.into(),
    };
    unverified(
        outcome(&received, &frank),
        "PLANT-VERIFY-SAFE-AAD-LISTED",
        "safe_aad lists frank_aad",
    );
}
