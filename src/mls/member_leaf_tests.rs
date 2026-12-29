//! A member leaf's KeyPackages and group carry its `did_webvh` credential and carrier bindings; a bundle without one
//! builds exactly what it built before; and every path that builds only Basic leaves refuses a member leaf's bundle.

use ed25519_dalek::SigningKey;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;

use super::*;
use crate::credential::did_webvh_log::create_member_log;
use crate::credential::didwebvh_controller::DidLog;
use crate::credential::DidWebvhType;
use crate::mimi::app_data::{
    mimi_add_key_packages, mimi_add_member_key_packages, mimi_create_group_app_data,
    mimi_generate_identity_app_data,
};
use crate::mls::carrier_binding::{CarrierBinding, CARRIER_BINDING_COMPONENT};
use crate::reader_seal::derive_reader_keypair;

/// Now, as KeyPackage validation reads its lifetime against the system clock.
pub(crate) fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}
const FLEET: &[u8] = b"lab-fleet";
const DOMAIN: &str = "lab.fleets.example";

fn key_package(bytes: &[u8]) -> KeyPackage {
    let provider = OpenMlsRustCrypto::default();
    KeyPackageIn::tls_deserialize_exact(bytes)
        .unwrap()
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .unwrap()
}

fn public_key(bundle: &[u8]) -> Vec<u8> {
    serde_json::from_slice::<IdentityBundle>(bundle)
        .unwrap()
        .public_key_bytes
        .clone()
}

/// A Basic app data identity, and the same identity made a member leaf carried by `device`.
fn member(device: &SigningKey) -> (Vec<u8>, Vec<u8>, DidLog, CarrierBinding) {
    member_named("dev1", device)
}

/// [`member`], under `label`.
pub(crate) fn member_named(
    label: &str,
    device: &SigningKey,
) -> (Vec<u8>, Vec<u8>, DidLog, CarrierBinding) {
    let (_, _, bundle) = mimi_generate_identity_app_data(label.to_owned(), now()).unwrap();
    let leaf_key: [u8; 32] = public_key(&bundle).try_into().unwrap();
    let holder = derive_reader_keypair(&[5; 32], b"member leaf test holder").unwrap();
    let (log, _) = create_member_log(
        DOMAIN,
        label,
        "2026-11-29T10:00:00Z",
        &[leaf_key],
        &format!("mimi://{DOMAIN}/u/{label}"),
        &[holder.public],
        &[],
    )
    .unwrap();
    let binding = CarrierBinding::sign(device, FLEET, log.verified().scid(), &leaf_key);
    let credential = log.credential().unwrap().encode().unwrap();
    let member = set_member_leaf(bundle.clone(), credential, vec![binding]).unwrap();
    (bundle, member, log, binding)
}

/// A room founded by the member leaf `bundle` holds with `components` and nothing beside them, as no function outside the
/// tests founds one: without the heads record, unless `components` brings it.
pub(crate) fn founded_by_member(
    group_id: &str,
    bundle: &[u8],
    components: Vec<(u16, Vec<u8>)>,
) -> anyhow::Result<Vec<u8>> {
    let identity: IdentityBundle = serde_json::from_slice(bundle).unwrap();
    let leaf = member_leaf_as(&identity, DidWebvhType::Suggested)?;
    crate::mimi::app_data::create_group_with_leaf(group_id.as_bytes(), identity, leaf, &components)
}

/// A bundle without a member leaf writes no member, and its KeyPackages carry no member's extension: their app data
/// dictionary holds the `app_components` and `safe_aad` lists alone, no carrier binding. Its credential is Basic, and
/// it advertises what a member leaf does, the `did_webvh` credential type included, so it can be in a member's room.
#[test]
fn a_basic_bundle_builds_a_basic_leaf() {
    let (_, _, bundle) = mimi_generate_identity_app_data("dev1".to_owned(), now()).unwrap();
    assert!(!String::from_utf8_lossy(&bundle).contains("\"member\""));
    let (_, added) = mimi_add_key_packages(bundle, 1, false, now()).unwrap();
    let leaf = key_package(&added[0]).leaf_node().clone();
    let held: Vec<u16> = leaf
        .extensions()
        .app_data_dictionary()
        .map(|dictionary| {
            dictionary
                .dictionary()
                .entries()
                .map(|entry| entry.id())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        held,
        [
            crate::mimi::app_components::APP_COMPONENTS,
            crate::mimi::app_components::SAFE_AAD
        ],
        "PLANT-MEMBER-LEAF-BASIC: a Basic leaf carries more than its app_components and safe_aad lists"
    );
    assert_eq!(leaf.capabilities(), &member_capabilities());
    assert_eq!(leaf.credential().credential_type(), CredentialType::Basic);
}

/// A member leaf's KeyPackage carries its `did_webvh` credential and its carrier bindings, lists the dictionary and
/// the credential type in its own capabilities, and validates.
#[test]
fn a_member_leafs_key_package_carries_its_credential_and_bindings() {
    let device = SigningKey::from_bytes(&[3; 32]);
    let (_, member, log, binding) = member(&device);
    let scid = log.verified().scid().to_owned();
    let (_, added) =
        mimi_add_member_key_packages(member, 1, false, now(), DidWebvhType::Suggested).unwrap();
    let leaf = key_package(&added[0]).leaf_node().clone();
    let did_webvh = CredentialType::from(DidWebvhType::Suggested);
    assert_eq!(leaf.credential().credential_type(), did_webvh);
    assert!(leaf.capabilities().credentials().contains(&did_webvh));
    assert!(leaf
        .capabilities()
        .extensions()
        .contains(&ExtensionType::AppDataDictionary));
    let bindings = carrier_bindings(&leaf).unwrap();
    assert_eq!(bindings, vec![binding]);
    assert!(bindings[0].verifies(
        &device.verifying_key(),
        FLEET,
        &scid,
        leaf.signature_key().as_slice()
    ));
}

/// A group a member leaf creates holds its leaf with the bindings, and the room requires nothing of the binding: its
/// component is in no member's way.
#[test]
fn a_member_leafs_group_holds_its_bindings_and_requires_nothing_of_them() {
    let device = SigningKey::from_bytes(&[3; 32]);
    let (_, member, _, binding) = member(&device);
    let state = founded_by_member("room", &member, Vec::new()).unwrap();
    let opened = crate::mls::pending::open_group(state, member).unwrap();
    let own = opened.group.own_leaf_node().unwrap();
    assert_eq!(carrier_bindings(own).unwrap(), vec![binding]);
    let context = opened.group.extensions();
    assert!(context
        .app_data_dictionary()
        .is_none_or(|dictionary| dictionary
            .dictionary()
            .get(&CARRIER_BINDING_COMPONENT)
            .is_none()));
    let required = context.required_capabilities().unwrap();
    assert!(
        !required
            .extension_types()
            .iter()
            .any(|ext| *ext == ExtensionType::Unknown(CARRIER_BINDING_COMPONENT)),
        "PLANT-MEMBER-LEAF-REQUIRED: the binding is required of the room's members"
    );
}

#[test]
fn a_credential_that_does_not_authorize_the_bundles_key_or_no_binding_is_refused() {
    let device = SigningKey::from_bytes(&[3; 32]);
    let (_, _, bundle) = mimi_generate_identity_app_data("dev1".to_owned(), now()).unwrap();
    let holder = derive_reader_keypair(&[5; 32], b"member leaf test holder").unwrap();
    let other_key = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
    let (log, _) = create_member_log(
        DOMAIN,
        "dev1",
        "2026-11-29T10:00:00Z",
        &[other_key],
        &format!("mimi://{DOMAIN}/u/dev1"),
        &[holder.public],
        &[],
    )
    .unwrap();
    let credential = log.credential().unwrap().encode().unwrap();
    let binding = CarrierBinding::sign(&device, FLEET, log.verified().scid(), &other_key);
    assert!(set_member_leaf(bundle.clone(), credential.clone(), vec![binding]).is_err());
    assert!(set_member_leaf(bundle, credential, Vec::new()).is_err());
}

/// A path that builds only Basic leaves never builds one for a member leaf's bundle.
#[test]
fn a_plain_room_or_a_plain_key_package_refuses_a_member_leaf() {
    let device = SigningKey::from_bytes(&[3; 32]);
    let (_, member, _, _) = member(&device);
    assert!(
        crate::mls::groups::create_group("plain".to_owned(), member.clone()).is_err(),
        "PLANT-MEMBER-LEAF-PLAIN: a plain room built a member leaf's group"
    );
    assert!(crate::mls::groups::regenerate_key_package(member, now()).is_err());
}

/// A member's own update keeps its credential and its bindings: openmls keeps a leaf's extensions when the update's
/// parameters name none, so a renewed leaf is still carried by the same devices.
#[cfg(not(feature = "virtual-clients"))]
#[test]
fn a_member_leafs_own_update_keeps_its_bindings() {
    let device = SigningKey::from_bytes(&[3; 32]);
    let (_, member, _, binding) = member(&device);
    let state = founded_by_member("room", &member, Vec::new()).unwrap();
    let mut opened = crate::mls::pending::open_group(state, member).unwrap();
    let before = opened.group.own_leaf_node().unwrap().clone();
    let _ = opened
        .group
        .self_update(
            &opened.provider,
            &opened.signer,
            LeafNodeParameters::default(),
        )
        .unwrap();
    opened.group.merge_pending_commit(&opened.provider).unwrap();
    let after = opened.group.own_leaf_node().unwrap();
    assert_ne!(
        after.encryption_key(),
        before.encryption_key(),
        "the leaf was renewed"
    );
    assert_eq!(after.credential(), before.credential());
    assert_eq!(
        carrier_bindings(after).unwrap(),
        vec![binding],
        "PLANT-MEMBER-LEAF-UPDATE: an own update dropped the carrier bindings"
    );
}

/// What another member reads of a message a member leaf sent: the sender's carrier bindings, from the sender's leaf in
/// the tree, each the binding its own carrier made. (Every member of a room holding a `did_webvh` leaf must support the
/// credential type, RFC 9420 §7.2, so both members here are member leaves.)
#[test]
fn a_receiver_reads_the_senders_carrier_bindings_from_its_leaf() {
    use crate::mimi::app_data::{mimi_commit_app_data_pending, Change};
    use crate::mimi::{complete_welcome, prepare_welcome_retirement};
    use crate::mls::groups::{decrypt_message, encrypt_message};
    use crate::mls::CommitAcceptance;

    let device = SigningKey::from_bytes(&[3; 32]);
    let (_, member, log, binding) = member(&device);
    let bob_device = SigningKey::from_bytes(&[4; 32]);
    let (_, bob, _, bob_binding) = member_named("bob", &bob_device);
    let (bob, added) =
        mimi_add_member_key_packages(bob, 1, false, now(), DidWebvhType::Suggested).unwrap();
    let bob_key_package = added[0].clone();
    // A room with did_webvh members keeps the record of their heads, named in its app components (step 3's rules).
    let heads = crate::mimi::didwebvh_rules::heads_component();
    let mut record = mls_didwebvh::DidWebvhHeads::new();
    record.insert(mls_didwebvh::DidWebvhHead::from_log(log.verified()));
    let mut named = vec![4u8];
    named.extend_from_slice(&crate::mimi::didwebvh_rules::APP_COMPONENTS.to_be_bytes());
    named.extend_from_slice(&heads.to_be_bytes());
    let room = founded_by_member(
        "room",
        &member,
        vec![
            (crate::mimi::didwebvh_rules::APP_COMPONENTS, named),
            (heads, record.encode().unwrap()),
        ],
    )
    .unwrap();
    let nothing = |_: u16, _: Option<&[u8]>, _: &[Change<'_>]| -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    };
    let mut pending = mimi_commit_app_data_pending(
        room.clone(),
        member.clone(),
        vec![bob_key_package],
        Vec::new(),
        Vec::new(),
        &nothing,
        Vec::new(),
    )
    .unwrap();
    let welcome = pending.welcome().unwrap().to_vec();
    pending.bind_submission(b"submission").unwrap();
    let acceptance = CommitAcceptance::new(
        pending.group_id(),
        pending.predecessor_epoch(),
        pending.commit(),
        b"submission",
    );
    let member_state = pending
        .confirm(&room, &acceptance)
        .unwrap()
        .into_bytes()
        .to_vec();
    let prepared =
        prepare_welcome_retirement(welcome, bob.clone(), Vec::new(), String::new()).unwrap();
    let (bob_state, _) = complete_welcome(prepared).unwrap();

    let (member_state, sent) =
        encrypt_message(member_state, member.clone(), b"hello".to_vec()).unwrap();
    let (bob_state, _, sender) = decrypt_message(bob_state, bob.clone(), sent).unwrap();
    assert_eq!(
        sender.carrier_bindings,
        vec![binding],
        "PLANT-SENDER-BINDINGS: the receiver did not read the sender leaf's bindings"
    );
    let (_, from_bob) = encrypt_message(bob_state, bob, b"hi".to_vec()).unwrap();
    let (_, _, from) = decrypt_message(member_state, member, from_bob).unwrap();
    assert_eq!(from.carrier_bindings, vec![bob_binding]);
}

/// A hub reads a published KeyPackage's bindings from its bytes: those its leaf carries, and none from a Basic leaf, a
/// package that does not parse, or one altered after it was signed.
#[test]
fn a_key_packages_bindings_are_read_from_its_bytes_and_only_when_it_verifies() {
    let device = SigningKey::from_bytes(&[7; 32]);
    let (basic, member, _, binding) = member(&device);
    let (_, added) =
        mimi_add_member_key_packages(member, 1, false, now(), DidWebvhType::Suggested).unwrap();
    assert_eq!(
        key_package_carrier_bindings(&added[0]),
        vec![binding],
        "PLANT-KP-BINDINGS: a member KeyPackage's bindings were not read"
    );
    let (_, plain) = mimi_add_key_packages(basic, 1, false, now()).unwrap();
    assert!(key_package_carrier_bindings(&plain[0]).is_empty());
    assert!(key_package_carrier_bindings(&[0, 1, 2]).is_empty());
    let mut altered = added[0].clone();
    let at = altered
        .windows(64)
        .position(|window| window == binding.to_bytes())
        .expect("the binding is in the package's bytes");
    altered[at] ^= 1;
    assert!(
        key_package_carrier_bindings(&altered).is_empty(),
        "PLANT-KP-BINDINGS-VERIFY: a binding altered after the package was signed was read"
    );
}

/// A member's group is founded by its member leaf with the heads record already named and holding the founder's log
/// head, so adding another member, that member joining, and the two exchanging messages all pass the credential's
/// group rules from the first epoch.
#[test]
fn a_member_founds_a_group_that_meets_the_credentials_rules_from_its_first_epoch() {
    use crate::mimi::app_data::{mimi_commit_app_data_pending, Change};
    use crate::mimi::{complete_welcome, prepare_welcome_retirement};
    use crate::mls::groups::{decrypt_message, encrypt_message};
    use crate::mls::CommitAcceptance;

    let device = SigningKey::from_bytes(&[8; 32]);
    let (_, founder, founder_log, _) = member(&device);
    let bob_device = SigningKey::from_bytes(&[9; 32]);
    let (_, bob, _, _) = member_named("bob", &bob_device);
    let (bob, added) =
        mimi_add_member_key_packages(bob, 1, false, now(), DidWebvhType::Suggested).unwrap();
    let room =
        mimi_create_member_group("room".to_owned(), founder.clone(), DidWebvhType::Suggested)
            .expect("a member leaf founds its group");
    let opened = crate::mls::pending::open_group(room.clone(), founder.clone()).unwrap();
    let context = opened.group.extensions();
    assert!(
        crate::mimi::didwebvh_rules::names_heads(context),
        "PLANT-MEMBER-GROUP-HEADS: the founded group's app components name the heads record"
    );
    let heads = crate::mimi::didwebvh_rules::heads_component();
    let record = mls_didwebvh::DidWebvhHeads::decode(
        context
            .app_data_dictionary()
            .and_then(|dictionary| dictionary.dictionary().get(&heads))
            .expect("PLANT-MEMBER-GROUP-HEADS: the founded group holds the heads record"),
    )
    .unwrap();
    assert!(
        record.get(founder_log.verified().scid()).is_some(),
        "PLANT-MEMBER-GROUP-HEADS: the record holds the founder's head"
    );
    drop(opened);
    let nothing = |_: u16, _: Option<&[u8]>, _: &[Change<'_>]| -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    };
    let mut pending = mimi_commit_app_data_pending(
        room.clone(),
        founder.clone(),
        vec![added[0].clone()],
        Vec::new(),
        Vec::new(),
        &nothing,
        Vec::new(),
    )
    .expect("PLANT-MEMBER-GROUP-HEADS: adding a member to a member's group passes the credential's rules");
    let welcome = pending.welcome().unwrap().to_vec();
    pending.bind_submission(b"submission").unwrap();
    let acceptance = CommitAcceptance::new(
        pending.group_id(),
        pending.predecessor_epoch(),
        pending.commit(),
        b"submission",
    );
    let founder_state = pending
        .confirm(&room, &acceptance)
        .unwrap()
        .into_bytes()
        .to_vec();
    let prepared =
        prepare_welcome_retirement(welcome, bob.clone(), Vec::new(), String::new()).unwrap();
    let (bob_state, _) =
        complete_welcome(prepared).expect("the added member joins the member's group");
    let (_, sent) = encrypt_message(founder_state, founder, b"hello".to_vec()).unwrap();
    let (_, plaintext, _) = decrypt_message(bob_state, bob, sent).unwrap();
    assert_eq!(plaintext, b"hello");
}

/// A member's group can be founded under an id that is not UTF-8, as another provider may choose one, and keeps that id
/// exactly: in the founder's state, through an Add, in the joiner's state, and while the two exchange messages.
#[test]
fn a_members_group_founded_under_an_id_that_is_not_utf8_keeps_it_through_a_join() {
    use crate::mimi::app_data::{mimi_commit_app_data_pending, Change};
    use crate::mimi::{complete_welcome, prepare_welcome_retirement};
    use crate::mls::groups::{decrypt_message, encrypt_message};
    use crate::mls::CommitAcceptance;

    let id = vec![
        0x9f, 0xff, 0x00, 0xfe, 0x80, 0xc3, 0x28, 0x01, 0xa0, 0xa1, 0xed, 0xa0, 0x80, 0xf8, 0x88,
        0x07,
    ];
    assert!(
        std::str::from_utf8(&id).is_err(),
        "the id must not be UTF-8"
    );
    let id_of = |state: &[u8], bundle: &[u8]| {
        crate::mls::pending::open_group(state.to_vec(), bundle.to_vec())
            .unwrap()
            .group
            .group_id()
            .to_vec()
    };

    let (_, founder, _, _) = member(&SigningKey::from_bytes(&[61; 32]));
    let (_, bob, _, _) = member_named("bob", &SigningKey::from_bytes(&[62; 32]));
    let (bob, added) =
        mimi_add_member_key_packages(bob, 1, false, now(), DidWebvhType::Suggested).unwrap();
    let room = mimi_create_member_group_with_id(
        id.clone(),
        founder.clone(),
        DidWebvhType::Suggested,
        Vec::new(),
    )
    .expect("a member founds a group under an id that is not UTF-8");
    assert_eq!(
        id_of(&room, &founder),
        id,
        "PLANT-GROUP-ID-BYTES: the founded group has the id given"
    );

    let nothing = |_: u16, _: Option<&[u8]>, _: &[Change<'_>]| -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    };
    let mut pending = mimi_commit_app_data_pending(
        room.clone(),
        founder.clone(),
        vec![added[0].clone()],
        Vec::new(),
        Vec::new(),
        &nothing,
        Vec::new(),
    )
    .unwrap();
    let welcome = pending.welcome().unwrap().to_vec();
    pending.bind_submission(b"submission").unwrap();
    let acceptance = CommitAcceptance::new(
        pending.group_id(),
        pending.predecessor_epoch(),
        pending.commit(),
        b"submission",
    );
    let founder_state = pending
        .confirm(&room, &acceptance)
        .unwrap()
        .into_bytes()
        .to_vec();
    let prepared =
        prepare_welcome_retirement(welcome, bob.clone(), Vec::new(), String::new()).unwrap();
    let (bob_state, _) = complete_welcome(prepared).expect("the added member joins");
    assert_eq!(id_of(&founder_state, &founder), id);
    assert_eq!(
        id_of(&bob_state, &bob),
        id,
        "the joiner holds the group under the same id"
    );

    let (_, sent) = encrypt_message(founder_state, founder, b"hello".to_vec()).unwrap();
    let (_, plaintext, _) = decrypt_message(bob_state, bob, sent).unwrap();
    assert_eq!(plaintext, b"hello");
}

/// A group is founded for a member only from a bundle that holds a member leaf: a plain bundle is refused by name.
#[test]
fn a_bundle_without_a_member_leaf_founds_no_members_group() {
    let device = SigningKey::from_bytes(&[10; 32]);
    let (plain, _, _, _) = member(&device);
    let refused = mimi_create_member_group("room".to_owned(), plain, DidWebvhType::Suggested)
        .err()
        .unwrap_or_else(|| {
            panic!("PLANT-MEMBER-GROUP-PLAIN: a plain bundle founded a member's group")
        })
        .to_string();
    assert_eq!(refused, NO_MEMBER_LEAF);
}

/// A member's group founded with the components a room's hub hands its creator holds them beside the member's own
/// founding components: `app_components` naming the heads record, and the record holding the founder's head.
#[test]
fn a_member_founds_a_group_with_the_components_given_beside_its_own() {
    let device = SigningKey::from_bytes(&[11; 32]);
    let (_, founder, founder_log, _) = member(&device);
    let given = vec![
        (0x8001_u16, b"roles".to_vec()),
        (0x8002_u16, b"policy".to_vec()),
    ];
    let room = mimi_create_member_group_with(
        "room".to_owned(),
        founder.clone(),
        DidWebvhType::Suggested,
        given.clone(),
    )
    .expect("a member founds its group with the components given");
    let opened = crate::mls::pending::open_group(room, founder).unwrap();
    let dictionary = opened
        .group
        .extensions()
        .app_data_dictionary()
        .expect("the group keeps its state in the app data dictionary")
        .dictionary();
    for (id, value) in &given {
        assert_eq!(
            dictionary.get(id),
            Some(value.as_slice()),
            "PLANT-MEMBER-GROUP-WITH: the group holds each component given"
        );
    }
    assert!(
        crate::mimi::didwebvh_rules::names_heads(opened.group.extensions()),
        "PLANT-MEMBER-GROUP-WITH: the founding components stay beside the given ones"
    );
    let heads = crate::mimi::didwebvh_rules::heads_component();
    let record = mls_didwebvh::DidWebvhHeads::decode(dictionary.get(&heads).unwrap()).unwrap();
    assert!(record.get(founder_log.verified().scid()).is_some());
}

/// A component given with the id of the heads record, or of one given before it, founds no group: each is refused by
/// name, so the member's own founding component is never replaced.
#[test]
fn a_component_given_with_a_taken_id_founds_no_group() {
    let device = SigningKey::from_bytes(&[12; 32]);
    let (_, founder, _, _) = member(&device);
    let heads = crate::mimi::didwebvh_rules::heads_component();
    let cases = [
        ("the heads record", vec![(heads, b"not a record".to_vec())]),
        (
            "a repeated id",
            vec![(0x8001, b"one".to_vec()), (0x8001, b"two".to_vec())],
        ),
    ];
    for (case, components) in cases {
        let refused = mimi_create_member_group_with(
            "room".to_owned(),
            founder.clone(),
            DidWebvhType::Suggested,
            components,
        )
        .err()
        .unwrap_or_else(|| {
            panic!("PLANT-MEMBER-GROUP-TAKEN-ID: a component with the id of {case} founded a group")
        })
        .to_string();
        assert_eq!(refused, COMPONENT_ID_TAKEN, "{case}");
    }
}

/// The `app_components` list a room's hub hands its creator founds a member's group too: the group names every component
/// the list names, every one given beside it, and the heads record. Revert check: refuse a given `app_components` as a
/// taken id, and a member cannot found a room from its hub's answer.
#[test]
fn a_member_founds_a_group_from_its_hubs_app_components() {
    use crate::mimi::app_components::{component_ids, encode_component_ids, APP_COMPONENTS};
    let device = SigningKey::from_bytes(&[13; 32]);
    let (_, founder, _, _) = member(&device);
    let given = vec![
        (
            APP_COMPONENTS,
            encode_component_ids(&[0x0024, 0x0025, 0x0027]).unwrap(),
        ),
        (0x0024, b"operational".to_vec()),
        (0x0025, b"roles".to_vec()),
        (0x0027, b"policy".to_vec()),
        (0x0022, b"founder".to_vec()),
    ];
    let room = mimi_create_member_group_with(
        "room".to_owned(),
        founder.clone(),
        DidWebvhType::Suggested,
        given,
    )
    .unwrap_or_else(|e| {
        panic!("PLANT-MEMBER-GIVEN-REFUSED: a member's group refused its hub's app_components: {e}")
    });
    let opened = crate::mls::pending::open_group(room, founder).unwrap();
    let named = opened
        .group
        .extensions()
        .app_data_dictionary()
        .and_then(|dictionary| dictionary.dictionary().get(&APP_COMPONENTS))
        .and_then(component_ids)
        .unwrap();
    let heads = crate::mimi::didwebvh_rules::heads_component();
    let mut expected = vec![0x0022, 0x0024, 0x0025, 0x0027, heads];
    expected.sort_unstable();
    assert_eq!(named, expected);
    let listed = opened
        .group
        .own_leaf_node()
        .unwrap()
        .extensions()
        .app_data_dictionary()
        .and_then(|dictionary| dictionary.dictionary().get(&APP_COMPONENTS))
        .and_then(component_ids)
        .unwrap();
    assert!(
        named.iter().all(|id| listed.contains(id)),
        "the founder's leaf lists every component its room names: {listed:04x?}"
    );
}

/// A member's group lists each leaf with its signature key and the bindings it carries, read without the member's
/// bundle: a reader verifies each binding under the device keys it knows, and a binding by a device it does not know
/// verifies under none of them.
#[test]
fn a_groups_member_leaves_carry_their_keys_and_bindings() {
    let device = SigningKey::from_bytes(&[6; 32]);
    let stranger = SigningKey::from_bytes(&[7; 32]);
    let (bundle, member, log, binding) = member(&device);
    let state =
        mimi_create_member_group("room".to_owned(), member, DidWebvhType::Suggested).unwrap();
    let leaves = group_member_leaves(&state).expect("a member reads its group's leaves");
    assert_eq!(leaves.len(), 1);
    let leaf = &leaves[0];
    assert_eq!(leaf.index, 0);
    assert_eq!(leaf.signature_key, public_key(&bundle));
    assert_eq!(
        leaf.carrier_bindings,
        vec![binding],
        "PLANT-LEAF-BINDINGS: the leaf's bindings are listed"
    );
    let scid = log.verified().scid();
    assert!(binding.verifies(&device.verifying_key(), FLEET, scid, &leaf.signature_key));
    assert!(
        !binding.verifies(&stranger.verifying_key(), FLEET, scid, &leaf.signature_key),
        "a binding verifies only under its carrier's key"
    );
}

/// A group of Basic leaves lists them with no bindings, and state that is no group is refused.
#[test]
fn a_basic_groups_leaves_carry_no_bindings_and_no_state_is_refused() {
    let (_, _, bundle) = mimi_generate_identity_app_data("plain".to_owned(), now()).unwrap();
    let state = mimi_create_group_app_data("room".to_owned(), bundle.clone(), Vec::new()).unwrap();
    let leaves = group_member_leaves(&state).unwrap();
    assert_eq!(leaves.len(), 1);
    assert_eq!(leaves[0].signature_key, public_key(&bundle));
    assert!(leaves[0].carrier_bindings.is_empty());
    assert!(group_member_leaves(b"not a group").is_err());
}

/// The heads record's component, as `crate::mimi::heads_component` names it to readers outside this crate, is the one a
/// member's group is founded with: listed in its app components, and the key the record is kept under.
#[test]
fn the_heads_component_named_publicly_is_the_one_a_member_group_is_founded_with() {
    let device = SigningKey::from_bytes(&[12; 32]);
    let (_, founder, _, _) = member(&device);
    let state =
        mimi_create_member_group("room".to_owned(), founder.clone(), DidWebvhType::Suggested)
            .unwrap();
    let heads = crate::mimi::heads_component();
    assert!(
        crate::mimi::app_data::mimi_app_data_value(&state, heads)
            .unwrap()
            .is_some(),
        "PLANT-HEADS-COMPONENT-PUBLIC: the founded group keeps the heads record under the id readers are given"
    );
    let opened = crate::mls::pending::open_group(state, founder).unwrap();
    assert!(crate::mimi::didwebvh_rules::names_heads(
        opened.group.extensions()
    ));
}

fn keep(
    _: u16,
    before: Option<&[u8]>,
    _: &[crate::mimi::app_data::Change<'_>],
) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(before.map(<[u8]>::to_vec))
}

/// Whether `package` advertises everything `required` (a TLS-encoded `RequiredCapabilities`) names.
fn meets(package: &[u8], required: &[u8]) -> bool {
    let required = RequiredCapabilitiesExtension::tls_deserialize_exact(required).unwrap();
    let package = key_package(package);
    let capabilities = package.leaf_node().capabilities();
    required
        .extension_types()
        .iter()
        .all(|t| capabilities.extensions().contains(t))
        && required
            .proposal_types()
            .iter()
            .all(|t| capabilities.proposals().contains(t))
        && required
            .credential_types()
            .iter()
            .all(|t| capabilities.credentials().contains(t))
}

/// A KeyPackage that meets the member group's required capabilities is one the group adds.
#[test]
fn a_key_package_meeting_the_required_capabilities_is_added_to_a_members_group() {
    let required = member_required_capabilities(DidWebvhType::Suggested).unwrap();
    let (_, founder, _, _) = member_named("ana", &SigningKey::from_bytes(&[8; 32]));
    let state =
        mimi_create_member_group("room".to_owned(), founder.clone(), DidWebvhType::Suggested)
            .unwrap();
    let (_, joiner, _, _) = member_named("ben", &SigningKey::from_bytes(&[9; 32]));
    let (_, packages) =
        mimi_add_member_key_packages(joiner, 1, false, now(), DidWebvhType::Suggested).unwrap();
    assert!(
        meets(&packages[0], &required),
        "PLANT-REQUIRED-CAPS-MET: a member's KeyPackage meets them"
    );
    crate::mimi::app_data::mimi_commit_app_data_bundle(
        state.clone(),
        founder.clone(),
        packages,
        Vec::new(),
        Vec::new(),
        &keep,
        Vec::new(),
    )
    .expect("the group adds a KeyPackage that meets its required capabilities");
}

/// A Basic member of a build that reads `did_webvh` credentials can be in a room a `did_webvh` member founded: its
/// KeyPackage meets the room's required capabilities, the founder adds it, and it joins and reads the founder's
/// messages. Revert check: advertise the Basic credential type alone and the room refuses the KeyPackage.
#[test]
fn a_basic_member_joins_a_room_a_did_webvh_member_founded_and_reads_it() {
    use crate::mimi::app_data::mimi_commit_app_data_pending;
    use crate::mimi::{complete_welcome, prepare_welcome_retirement};
    use crate::mls::groups::{decrypt_message, encrypt_message};
    use crate::mls::CommitAcceptance;

    let (_, founder, _, _) = member_named("ana", &SigningKey::from_bytes(&[8; 32]));
    let room =
        mimi_create_member_group("room".to_owned(), founder.clone(), DidWebvhType::Suggested)
            .unwrap();
    let (_, _, basic) = mimi_generate_identity_app_data("cal".to_owned(), now()).unwrap();
    let (basic, packages) = mimi_add_key_packages(basic, 1, false, now()).unwrap();
    assert!(
        meets(&packages[0], &member_required_capabilities(DidWebvhType::Suggested).unwrap()),
        "PLANT-BASIC-LEAF-DIDWEBVH-TYPE: a Basic KeyPackage meets a member room's required capabilities"
    );
    let mut pending = mimi_commit_app_data_pending(
        room.clone(),
        founder.clone(),
        packages,
        Vec::new(),
        Vec::new(),
        &keep,
        Vec::new(),
    )
    .expect("PLANT-BASIC-LEAF-DIDWEBVH-TYPE: the member's room adds a Basic member");
    let welcome = pending.welcome().unwrap().to_vec();
    pending.bind_submission(b"submission").unwrap();
    let acceptance = CommitAcceptance::new(
        pending.group_id(),
        pending.predecessor_epoch(),
        pending.commit(),
        b"submission",
    );
    let founder_state = pending
        .confirm(&room, &acceptance)
        .unwrap()
        .into_bytes()
        .to_vec();
    let prepared =
        prepare_welcome_retirement(welcome, basic.clone(), Vec::new(), String::new()).unwrap();
    let (basic_state, _) =
        complete_welcome(prepared).expect("the Basic member joins the member's room");
    let (_, sent) = encrypt_message(founder_state, founder, b"hello".to_vec()).unwrap();
    let (_, plaintext, _) = decrypt_message(basic_state, basic, sent).unwrap();
    assert_eq!(plaintext, b"hello");
}

/// The encoding asks for a superset of what mimid asks KeyPackages for when it requests key material for a did_webvh room
/// (the app data dictionary extension 0x0006, the AppDataUpdate proposal 0x0008 and the did_webvh credential type the
/// room uses, 0xF013 by its default): the Basic credential type (0x0001) as well, which a member group requires of
/// every joiner. It names the group's own did_webvh type and never both, or a provider that knows one would find no
/// KeyPackage to answer with. A change on either side shows here.
#[test]
fn the_required_capabilities_are_a_superset_of_mimids_ask_for_a_did_webvh_room() {
    assert_eq!(
        member_required_capabilities(DidWebvhType::Suggested).unwrap(),
        vec![0x02, 0x00, 0x06, 0x02, 0x00, 0x08, 0x04, 0x00, 0x01, 0x00, 0x08],
        "PLANT-REQUIRED-CAPS-BYTES"
    );
    assert_eq!(
        member_required_capabilities(DidWebvhType::PrivateUse).unwrap(),
        vec![0x02, 0x00, 0x06, 0x02, 0x00, 0x08, 0x04, 0x00, 0x01, 0xF0, 0x13],
        "PLANT-REQUIRED-CAPS-BYTES"
    );
}

/// A KeyPackage advertising exactly what `member_required_capabilities` asks (and openmls's defaults), as a far
/// provider may answer a request with: a member group adds it, so a package meeting the request is one the group takes.
#[test]
fn a_key_package_advertising_only_the_required_capabilities_is_added_to_a_members_group() {
    let required = RequiredCapabilitiesExtension::tls_deserialize_exact(
        member_required_capabilities(DidWebvhType::Suggested).unwrap(),
    )
    .unwrap();
    let (_, founder, _, _) = member_named("ana", &SigningKey::from_bytes(&[13; 32]));
    let state =
        mimi_create_member_group("room".to_owned(), founder.clone(), DidWebvhType::Suggested)
            .unwrap();
    let (_, joiner, _, _) = member_named("ben", &SigningKey::from_bytes(&[14; 32]));
    let identity: IdentityBundle = serde_json::from_slice(&joiner).unwrap();
    let member = identity.member.as_ref().unwrap();
    let signer = crate::mls::MlsSigner {
        key: zeroize::Zeroizing::new(identity.private_key.clone()),
        scheme: identity.signature_scheme,
    };
    let provider = OpenMlsRustCrypto::default();
    let package = KeyPackage::builder()
        .leaf_node_capabilities(Capabilities::new(
            None,
            Some(&[crate::suite_policy::mls_generation_suite()]),
            Some(required.extension_types()),
            Some(required.proposal_types()),
            Some(required.credential_types()),
        ))
        .build(
            crate::suite_policy::mls_generation_suite(),
            &provider,
            &signer,
            CredentialWithKey {
                credential: Credential::new(
                    CredentialType::from(DidWebvhType::Suggested),
                    member.credential.clone(),
                ),
                signature_key: identity.public_key_bytes.clone().into(),
            },
        )
        .unwrap();
    crate::mimi::app_data::mimi_commit_app_data_bundle(
        state,
        founder,
        vec![package.key_package().tls_serialize_detached().unwrap()],
        Vec::new(),
        Vec::new(),
        &keep,
        Vec::new(),
    )
    .expect("PLANT-REQUIRED-CAPS-SUFFICE: the group adds a package that advertises only what the request asks");
}

/// A member's bundle counts the packages it published carried by its device, and never the base package it was made
/// from, which carries no binding: with three published, it holds four and counts three.
#[test]
fn a_members_carried_packages_are_counted_and_its_base_package_is_not() {
    let device = SigningKey::from_bytes(&[11; 32]);
    let (_, member, log, _) = member(&device);
    let scid = log.verified().scid().to_owned();
    let carrier = device.verifying_key();
    assert_eq!(
        carried_key_package_count(&member, &carrier, FLEET, &scid).unwrap(),
        0,
        "PLANT-CARRIED-COUNT-BASE: the base package, which carries no binding, was counted"
    );
    let (published, added) =
        mimi_add_member_key_packages(member, 3, false, now(), DidWebvhType::Suggested).unwrap();
    assert_eq!(added.len(), 3);
    let held: IdentityBundle = serde_json::from_slice(&published).unwrap();
    assert_eq!(
        usize::from(held.key_package_bundle.is_some()) + held.key_package_bundles.len(),
        4,
        "the bundle holds its base package beside the three it published"
    );
    assert_eq!(
        carried_key_package_count(&published, &carrier, FLEET, &scid).unwrap(),
        3
    );
}

/// The components the leaf of `key_package` lists in its `app_components`.
fn listed_components(package: &[u8]) -> Vec<u16> {
    use crate::mimi::didwebvh_rules::{component_ids, APP_COMPONENTS};
    key_package(package)
        .leaf_node()
        .extensions()
        .app_data_dictionary()
        .and_then(|dictionary| {
            dictionary
                .dictionary()
                .get(&APP_COMPONENTS)
                .and_then(component_ids)
        })
        .unwrap_or_default()
}

fn listed_safe_aad(package: &[u8]) -> Vec<u16> {
    use crate::mimi::app_components::{component_ids, SAFE_AAD};
    key_package(package)
        .leaf_node()
        .extensions()
        .app_data_dictionary()
        .and_then(|dictionary| {
            dictionary
                .dictionary()
                .get(&SAFE_AAD)
                .and_then(component_ids)
        })
        .unwrap_or_default()
}

/// A member leaf lists what it supports: `app_components` itself, the `did_webvh_heads` record its credential type
/// requires, the carrier binding, and the components its application named, with one GREASE value; so a provider holding
/// a request that requires `did_webvh` to the heads record hands its packages out. A Basic leaf lists the MIMI room
/// components, the franking components and, as a build that reads `did_webvh` makes it, the heads record, so it can be
/// in a room that names the record; both list `frank_aad` in their `safe_aad`.
#[test]
fn a_member_leaf_lists_the_components_it_supports() {
    use crate::mimi::didwebvh_rules::{heads_component, APP_COMPONENTS};
    let device = SigningKey::from_bytes(&[14; 32]);
    let (_, member, _, _) = member(&device);
    let member = set_member_components(member, vec![0x0022, 0x0022, 0x0024]).unwrap();
    assert_eq!(
        member_components(&member).unwrap(),
        Some(vec![0x0022, 0x0024])
    );
    let (_, added) =
        mimi_add_member_key_packages(member, 1, false, now(), DidWebvhType::Suggested).unwrap();
    let listed = listed_components(&added[0]);
    assert_eq!(
        listed_safe_aad(&added[0]),
        vec![crate::mimi::app_components::FRANK_AAD],
        "PLANT-MEMBER-SAFE-AAD-UNLISTED: the member leaf does not list frank_aad in its safe_aad"
    );
    for id in [
        APP_COMPONENTS,
        heads_component(),
        CARRIER_BINDING_COMPONENT,
        crate::mimi::app_components::FRANK_AAD,
        crate::mimi::app_components::FRANKING_AGENT,
        0x0022,
        0x0024,
    ] {
        assert!(
            listed.contains(&id),
            "PLANT-LEAF-LISTS-NOTHING: the member leaf does not list {id:#06x}: {listed:04x?}"
        );
    }
    assert_eq!(
        listed.iter().filter(|id| *id & 0x0F0F == 0x0A0A).count(),
        1,
        "one GREASE value: {listed:04x?}"
    );
    assert!(key_package_names_heads(&added[0]));

    let (_, _, basic) = mimi_generate_identity_app_data("plain".to_owned(), now()).unwrap();
    let (_, plain) = mimi_add_key_packages(basic, 1, false, now()).unwrap();
    let plain_listed = listed_components(&plain[0]);
    assert!(
        crate::mimi::app_components::MIMI_ROOM_COMPONENTS
            .iter()
            .chain(&crate::mimi::app_components::FRANKING_COMPONENTS)
            .all(|id| plain_listed.contains(id)),
        "{plain_listed:04x?}"
    );
    assert_eq!(
        listed_safe_aad(&plain[0]),
        vec![crate::mimi::app_components::FRANK_AAD]
    );
    assert!(
        key_package_names_heads(&plain[0]),
        "PLANT-BASIC-LEAF-HEADS: a Basic leaf of a build that reads did_webvh lists the heads component"
    );
    assert!(set_member_components(
        mimi_generate_identity_app_data("plain".to_owned(), now())
            .unwrap()
            .2,
        vec![0x0022]
    )
    .is_err());
}

/// A package made before member leaves listed their components is held but not counted, so a pool holding it holds more
/// than its owner counts and is replaced; a Welcome made from it still joins, from the key the bundle kept.
#[test]
fn a_package_that_lists_no_components_is_held_and_joins_but_is_not_counted() {
    use crate::mimi::app_data::{mimi_commit_app_data_pending, Change};
    use crate::mimi::{complete_welcome, prepare_welcome_retirement};
    use crate::mls::CommitAcceptance;

    let device = SigningKey::from_bytes(&[15; 32]);
    let (_, member, log, _) = member(&device);
    let scid = log.verified().scid().to_owned();
    let carrier = device.verifying_key();
    app_data::LEAVES_LIST_NOTHING.with(|old| old.set(true));
    let (published, old_form) =
        mimi_add_member_key_packages(member, 2, false, now(), DidWebvhType::Suggested).unwrap();
    app_data::LEAVES_LIST_NOTHING.with(|old| old.set(false));
    assert!(!key_package_names_heads(&old_form[0]));
    assert_eq!(
        carried_key_package_count(&published, &carrier, FLEET, &scid).unwrap(),
        0,
        "PLANT-OLD-FORM-COUNTED: a package that lists no components was counted as one a provider hands out"
    );
    let (published, _) =
        mimi_add_member_key_packages(published, 1, false, now(), DidWebvhType::Suggested).unwrap();
    assert_eq!(
        carried_key_package_count(&published, &carrier, FLEET, &scid).unwrap(),
        1
    );

    // Another member adds the old-form package, fetched before its owner replaced it: the Welcome joins.
    let (_, founder, _, _) = member_named("founder", &SigningKey::from_bytes(&[16; 32]));
    let room =
        mimi_create_member_group("room".to_owned(), founder.clone(), DidWebvhType::Suggested)
            .unwrap();
    let nothing = |_: u16, _: Option<&[u8]>, _: &[Change<'_>]| -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    };
    let mut pending = mimi_commit_app_data_pending(
        room.clone(),
        founder,
        vec![old_form[0].clone()],
        Vec::new(),
        Vec::new(),
        &nothing,
        Vec::new(),
    )
    .unwrap();
    let welcome = pending.welcome().unwrap().to_vec();
    pending.bind_submission(b"submission").unwrap();
    let acceptance = CommitAcceptance::new(
        pending.group_id(),
        pending.predecessor_epoch(),
        pending.commit(),
        b"submission",
    );
    let _confirmed = pending.confirm(&room, &acceptance).unwrap();
    let prepared =
        prepare_welcome_retirement(welcome, published, Vec::new(), String::new()).unwrap();
    complete_welcome(prepared)
        .expect("a Welcome from a package made before the list was kept joins");
}

/// Only a binding by the carrier asked about, for this member of this fleet, counts a package.
#[test]
fn a_package_carried_by_another_device_or_for_another_member_or_fleet_is_not_counted() {
    let device = SigningKey::from_bytes(&[12; 32]);
    let (_, member, log, _) = member(&device);
    let scid = log.verified().scid().to_owned();
    let (published, _) =
        mimi_add_member_key_packages(member, 2, false, now(), DidWebvhType::Suggested).unwrap();
    let other = SigningKey::from_bytes(&[13; 32]).verifying_key();
    assert_eq!(
        carried_key_package_count(&published, &other, FLEET, &scid).unwrap(),
        0,
        "PLANT-CARRIED-COUNT-CARRIER: a package carried by another device was counted"
    );
    let carrier = device.verifying_key();
    assert_eq!(
        carried_key_package_count(&published, &carrier, b"another-fleet", &scid).unwrap(),
        0
    );
    let (_, _, other_log, _) = member_named("dev2", &device);
    assert_eq!(
        carried_key_package_count(&published, &carrier, FLEET, other_log.verified().scid())
            .unwrap(),
        0
    );
    assert!(carried_key_package_count(b"not a bundle", &carrier, FLEET, &scid).is_err());
}

/// A package whose binding component does not read counts as not carried, and the bundle's other packages are still
/// counted: one bad package makes the count low, so a top-up makes more, and never fails the count.
#[test]
fn a_package_whose_binding_component_does_not_read_is_not_counted_and_the_others_still_are() {
    let device = SigningKey::from_bytes(&[14; 32]);
    let (_, member, log, _) = member(&device);
    let scid = log.verified().scid().to_owned();
    let (published, _) =
        mimi_add_member_key_packages(member, 2, false, now(), DidWebvhType::Suggested).unwrap();
    // A bundle whose member names no binding builds leaves whose component is empty, which does not read as bindings.
    let mut unbound: IdentityBundle = serde_json::from_slice(&published).unwrap();
    unbound.member.as_mut().unwrap().bindings.clear();
    let (mixed, added) = mimi_add_member_key_packages(
        serde_json::to_vec(&unbound).unwrap(),
        1,
        false,
        now(),
        DidWebvhType::Suggested,
    )
    .unwrap();
    assert_eq!(
        carrier_bindings(key_package(&added[0]).leaf_node()),
        None,
        "the third package's component does not read as bindings"
    );
    assert_eq!(
        carried_key_package_count(&mixed, &device.verifying_key(), FLEET, &scid).unwrap(),
        2,
        "PLANT-CARRIED-COUNT-MALFORMED: one package that does not read failed or changed the count of the others"
    );
}
