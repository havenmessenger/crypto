use super::*;
use crate::mimi::app_components::{encode_component_ids, APP_COMPONENTS};
use crate::mimi::app_data::{
    mimi_commit_app_data_pending, mimi_create_group_app_data, mimi_generate_identity_app_data,
    Change,
};
use crate::mimi::{complete_welcome, prepare_welcome_retirement};
use crate::mls::authenticated_data::decrypt_message_with_authenticated_data;
use crate::mls::groups::encrypt_message;
use crate::mls::pending::PendingCommit;
use crate::mls::{CommitAcceptance, GroupState};
use openmls::prelude::{GroupId, MlsMessageIn, ProcessedMessageContent, ProtocolMessage};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use tls_codec::Deserialize as _;

const SUBMISSION: &[u8] = b"submission";
pub(crate) const CONTENT: &[u8] = b"an encoded MIMI content";

pub(crate) fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn hex32(text: &str) -> [u8; FRANKING_TAG_BYTES] {
    hex(text).try_into().unwrap()
}

fn now_secs() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

pub(crate) fn identity(name: &str) -> (Vec<u8>, Vec<u8>) {
    let (_, key_package, bundle) =
        mimi_generate_identity_app_data(format!("mimi://hub.example/u/{name}"), now_secs())
            .unwrap();
    (key_package, bundle)
}

fn no_updates(_: u16, _: Option<&[u8]>, _: &[Change<'_>]) -> anyhow::Result<Option<Vec<u8>>> {
    anyhow::bail!("this room's test commits carry no updates")
}

fn confirm(mut pending: PendingCommit, canonical: &[u8]) -> Vec<u8> {
    pending.bind_submission(SUBMISSION).unwrap();
    let acceptance = CommitAcceptance::new(
        pending.group_id(),
        pending.predecessor_epoch(),
        pending.commit(),
        SUBMISSION,
    );
    pending
        .confirm(canonical, &acceptance)
        .expect("the accepted commit installs")
        .into_bytes()
        .to_vec()
}

fn join(welcome: &[u8], bundle: Vec<u8>) -> Vec<u8> {
    let prepared = prepare_welcome_retirement(welcome.to_vec(), bundle, Vec::new(), String::new())
        .unwrap_or_else(|_| panic!("the Welcome opens"));
    complete_welcome(prepared)
        .unwrap_or_else(|_| panic!("the joiner gets in"))
        .0
}

/// The GroupContext components of a room as a MIMI hub that franks founds it: `frank_aad` and `franking_agent` in its
/// `app_components`, `frank_aad` in its `safe_aad`, and the hub's `franking_agent`.
pub(crate) fn franking_room() -> Vec<(u16, Vec<u8>)> {
    vec![
        (APP_COMPONENTS, encode_component_ids(&[FRANK_AAD]).unwrap()),
        (SAFE_AAD, encode_component_ids(&[FRANK_AAD]).unwrap()),
        (FRANKING_AGENT, hub_agent("mimi://hub.example")),
    ]
}

/// The franking key of the oracle vectors (`franking_gen.out`, `franking_key`): the Ed25519 key of the seed 0x55 * 32.
pub(crate) const HUB_FRANKING_SEED: [u8; 32] = [0x55; 32];

/// A `franking_agent` holding the hub's franking key and a Basic credential whose identity is `identity`.
pub(crate) fn hub_agent(identity: &str) -> Vec<u8> {
    use tls_codec::Serialize as _;
    let key = ed25519_dalek::SigningKey::from_bytes(&HUB_FRANKING_SEED).verifying_key();
    crate::mimi::frank_verify::FrankingAgentData {
        franking_signature_key: key.to_bytes().to_vec().into(),
        credential: openmls::prelude::BasicCredential::new(identity.as_bytes().to_vec()).into(),
    }
    .tls_serialize_detached()
    .unwrap()
}

/// Alice's room of `components` with Bob in it: Alice's state and bundle, Bob's state and bundle.
pub(crate) fn room_with_bob(
    components: Vec<(u16, Vec<u8>)>,
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let (_, alice) = identity("alice");
    let (bob_key_package, bob) = identity("bob");
    let room = mimi_create_group_app_data("room".into(), alice.clone(), components).unwrap();
    let pending = mimi_commit_app_data_pending(
        room.clone(),
        alice.clone(),
        vec![bob_key_package],
        Vec::new(),
        Vec::new(),
        &no_updates,
        Vec::new(),
    )
    .unwrap();
    let welcome = pending.welcome().expect("an add has a Welcome").to_vec();
    let alice_state = confirm(pending, &room);
    let bob_state = join(&welcome, bob.clone());
    (alice_state, alice, bob_state, bob)
}

/// The authenticated data a message from Alice carries, as Bob reads it.
fn received_authenticated_data(bob_state: Vec<u8>, bob: Vec<u8>, ciphertext: Vec<u8>) -> Vec<u8> {
    let (_, plaintext, _, authenticated_data) =
        decrypt_message_with_authenticated_data(bob_state, bob, ciphertext).expect("bob reads it");
    assert_eq!(plaintext, CONTENT);
    authenticated_data
}

/// The `frank_aad` item of a message, as openmls hands it to a receiving member.
fn received_frank_aad(bob_state: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let mut state: GroupState = serde_json::from_slice(bob_state).unwrap();
    let provider = OpenMlsRustCrypto::default();
    *provider.storage().values.write().unwrap() =
        std::mem::take(&mut state.storage_map).into_iter().collect();
    let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&state.group_id))
        .unwrap()
        .unwrap();
    let message =
        ProtocolMessage::try_from(MlsMessageIn::tls_deserialize_exact(ciphertext).unwrap())
            .unwrap();
    let processed = group.process_message(&provider, message).unwrap();
    let item = processed.safe_aad_item(FRANK_AAD).map(<[u8]>::to_vec);
    assert!(matches!(
        processed.into_content(),
        ProcessedMessageContent::ApplicationMessage(_)
    ));
    item
}

/// The tag is `HMAC_SHA256(salt, application_data)` over the whole application data. The vectors are computed from
/// the text of draft-ietf-mimi-protocol by an independent oracle, never from an implementation: mimid's
/// `mimi-protocol/tests/fixtures/franking/franking_gen.out` (its PROVENANCE says how), cases `spec_example`,
/// `empty_application_data` and `salt_ff_one_zero_byte`. Revert check: compute the tag over any other input, or with
/// any other key, and the vectors fail.
#[test]
fn the_franking_tag_matches_the_drafts_construction() {
    let salt = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let spec_example = hex(concat!(
        "a20178186d696d693a2f2f622e6578616d706c652f752f616c69636502782b6d696d693a2f2f",
        "6875622e6578616d706c652f722f526c333346574c4359574f77784872596e7057445167",
    ));
    assert_eq!(
        franking_tag(&salt, &spec_example),
        hex32("079e83ae657d6516c1fe85dda2af283ffbdf171f851be568703f4f883e73694a"),
        "PLANT-FRANK-WRONG-INPUT: the tag of the draft's example content"
    );
    assert_eq!(
        franking_tag(&salt, &[]),
        hex32("07eff8b326b7798c9ccfcbdbe579489ac785a7995a04618b1a2813c26744777d"),
        "PLANT-FRANK-WRONG-INPUT: the tag of empty application data"
    );
    assert_eq!(
        franking_tag(&[0xff; SALT_BYTES], &[0x00]),
        hex32("9588551aeb3ec8dc2f646dd0f1669523b6b7ecef284c39aac07add138bf8f0e9"),
        "PLANT-FRANK-WRONG-INPUT: the tag under an all-ones salt"
    );
}

/// In a room whose hub franks, a franked message carries exactly one Safe AAD item: `frank_aad`, the 32 raw bytes of
/// the tag over the content it encrypts. A receiver finds it under `frank_aad`. Revert check: stage no item and both
/// the bytes and the receiver's lookup fail; tag anything but the bytes encrypted and the tag fails.
#[test]
fn a_franked_message_carries_its_tag_in_the_safe_aad() {
    let (alice_state, alice, bob_state, bob) = room_with_bob(franking_room());
    let salt = new_salt();
    let tag = franking_tag(&salt, CONTENT);
    let (_, ciphertext) =
        mimi_encrypt_message_franked(alice_state, alice, CONTENT.to_vec(), salt).expect("send");

    // SafeAAD { SafeAADItem aad_items<V> }, each item a uint16 component and opaque aad_item_data<V>: one item of 2 + 1
    // + 32 bytes, behind a one-byte length.
    let mut expected = vec![35, 0x00, 0x20, 32];
    expected.extend_from_slice(&tag);
    assert_eq!(
        received_authenticated_data(bob_state.clone(), bob, ciphertext.clone()),
        expected,
        "PLANT-FRANK-ITEM-OMITTED: the message's authenticated data is the one frank_aad item"
    );
    assert_eq!(
        received_frank_aad(&bob_state, &ciphertext).as_deref(),
        Some(&tag[..]),
        "PLANT-FRANK-ITEM-OMITTED: the receiver reads the tag under frank_aad"
    );
}

/// In a room whose hub does not frank, a franked send carries what a plain send carries. That holds even where the
/// room lists `frank_aad` in its `safe_aad`: only a `franking_agent` makes the hub frank, and a tag no frank answers
/// gets a message discarded. Revert check: frank on the `safe_aad` list alone and the message carries a tag.
#[test]
fn a_room_whose_hub_does_not_frank_gets_no_tag() {
    let mut components = franking_room();
    components.retain(|(id, _)| *id != FRANKING_AGENT);
    let (alice_state, alice, bob_state, bob) = room_with_bob(components);
    let (alice_state, plain) =
        encrypt_message(alice_state, alice.clone(), CONTENT.to_vec()).expect("plain send");
    let (_, franked) =
        mimi_encrypt_message_franked(alice_state, alice, CONTENT.to_vec(), new_salt())
            .expect("franked send");
    let (bob_state, _, _, plain_data) =
        decrypt_message_with_authenticated_data(bob_state, bob.clone(), plain).unwrap();
    assert_eq!(plain_data, [0], "an empty SafeAAD");
    assert_eq!(
        received_authenticated_data(bob_state, bob, franked),
        plain_data,
        "PLANT-FRANK-NO-AGENT: a room without a franking_agent gets the plain framing"
    );
}

/// A message without a tag is refused in a room whose hub franks, whose receivers would discard it. Revert check: let
/// the plain path through and the send succeeds.
#[test]
fn a_plain_send_is_refused_in_a_room_whose_hub_franks() {
    let (alice_state, alice, _, _) = room_with_bob(franking_room());
    let refused = encrypt_message(alice_state.clone(), alice.clone(), CONTENT.to_vec())
        .expect_err("PLANT-FRANK-PLAIN-ALLOWED: a plain send in a franking room");
    assert!(
        refused.to_string().contains("franks its messages"),
        "{refused}"
    );
    crate::mls::authenticated_data::encrypt_message_with_authenticated_data(
        alice_state,
        alice,
        CONTENT.to_vec(),
        b"data",
    )
    .expect_err("PLANT-FRANK-PLAIN-ALLOWED: a send with authenticated data in a franking room");
}

/// A room naming a `franking_agent` without `frank_aad` in its `safe_aad` cannot carry a tag: openmls would drop the
/// item and send the message without it. Such a send is refused. Revert check: stage the item anyway and the send
/// succeeds untagged.
#[test]
fn a_franking_room_that_cannot_carry_the_tag_is_refused() {
    for unlisted in [
        vec![(SAFE_AAD, encode_component_ids(&[]).unwrap())],
        Vec::new(),
    ] {
        let mut components = franking_room();
        components.retain(|(id, _)| *id != SAFE_AAD && *id != APP_COMPONENTS);
        components.extend(unlisted);
        let (alice_state, alice, _, _) = room_with_bob(components);
        let refused =
            mimi_encrypt_message_franked(alice_state, alice, CONTENT.to_vec(), new_salt())
                .expect_err("PLANT-FRANK-UNLISTED: a franked send that cannot carry its tag");
        assert!(
            refused.to_string().contains("does not list frank_aad"),
            "{refused}"
        );
    }
}

/// Each message draws its own salt, so two sends of the same content carry different tags.
#[test]
fn each_salt_is_fresh() {
    let (first, second) = (new_salt(), new_salt());
    assert_ne!(first, second);
    assert_ne!(
        franking_tag(&first, CONTENT),
        franking_tag(&second, CONTENT)
    );

    let (alice_state, alice, bob_state, bob) = room_with_bob(franking_room());
    let (alice_state, one) =
        mimi_encrypt_message_franked(alice_state, alice.clone(), CONTENT.to_vec(), first).unwrap();
    let (_, two) =
        mimi_encrypt_message_franked(alice_state, alice, CONTENT.to_vec(), second).unwrap();
    let (bob_state, _, _, one) =
        decrypt_message_with_authenticated_data(bob_state, bob.clone(), one).unwrap();
    let two = received_authenticated_data(bob_state, bob, two);
    assert_ne!(one, two, "two sends of one content carry different tags");
}
