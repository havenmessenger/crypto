//! A completed Welcome reports its sender: the member whose leaf signed the GroupInfo, which is the
//! member that committed the Add. The room has three members so the committer can sit at a leaf other
//! than the creator's.

#![allow(deprecated)] // mimi_process_welcome_non_atomic seats the existing members in one call

use super::*;
use crate::mls::groups::{list_members_with_indices, mls_extract_signature_key, IndexedMlsMember};
use crate::mls::JoinLifetimes;

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs() as i64
}

struct Member {
    name: String,
    key_package: Vec<u8>,
    bundle: Vec<u8>,
}

impl Member {
    fn new(name: &str) -> Self {
        let name = format!("{name}@sender.test");
        let (_, key_package, bundle) =
            mimi_generate_identity(name.clone(), now_secs()).expect("generate identity");
        Self {
            name,
            key_package,
            bundle,
        }
    }

    fn signature_key(&self) -> String {
        mls_extract_signature_key(self.key_package.clone())
    }
}

/// Opens `welcome` as `joiner`, returning the joined state and the reported sender.
fn join(welcome: Vec<u8>, joiner: &Member) -> (Vec<u8>, IndexedMlsMember) {
    let prepared = prepare_welcome_pinned(
        welcome,
        joiner.bundle.clone(),
        ExternalSendersPin::NoExternalSenders,
    )
    .expect("the Welcome targets the joiner's KeyPackage");
    let (state, _retired, sender) = complete_welcome_with_sender(prepared, JoinLifetimes::Verify)
        .expect("the joiner opens the Welcome");
    (state, sender)
}

fn leaf_of(state: Vec<u8>, member: &Member) -> IndexedMlsMember {
    list_members_with_indices(state)
        .expect("list members")
        .into_iter()
        .find(|leaf| leaf.credential_identity == member.name.as_bytes())
        .expect("the member has a leaf")
}

/// The leaf at `index` in the group `state` holds, read back from that group's own tree.
fn tree_leaf_at(state: Vec<u8>, index: u32) -> IndexedMlsMember {
    list_members_with_indices(state)
        .expect("list members")
        .into_iter()
        .find(|leaf| leaf.leaf_index == index)
        .expect("the joined tree has a leaf at the reported index")
}

/// `committer` adds `joiner`, returning the committer's state and the Welcome, which carries the tree.
fn add(state: Vec<u8>, committer: &Member, joiner: &Member) -> (Vec<u8>, Vec<u8>) {
    let (state, welcome, _commit) = mimi_add_member_commit_appsync(
        state,
        committer.bundle.clone(),
        joiner.key_package.clone(),
        vec![1],
    )
    .expect("the committer adds the joiner");
    (state, welcome)
}

/// alice founds the room and adds bob; bob, at leaf 1, then adds carol. Returns carol's joined state and
/// the sender her Welcome reported, plus alice's state after adding bob.
fn bob_adds_carol(
    alice: &Member,
    bob: &Member,
    carol: &Member,
) -> (Vec<u8>, IndexedMlsMember, Vec<u8>) {
    let room = mimi_create_group("welcome-sender".into(), alice.bundle.clone()).expect("create");
    let (alice_state, welcome_bob) = add(room, alice, bob);
    let (bob_state, _) =
        mimi_process_welcome_non_atomic(welcome_bob, bob.bundle.clone(), Vec::new(), String::new())
            .expect("bob joins");
    let (_bob_state, welcome_carol) = add(bob_state, bob, carol);
    let (carol_state, sender) = join(welcome_carol, carol);
    (carol_state, sender, alice_state)
}

#[test]
fn a_welcome_reports_the_committer_at_its_own_leaf_other_than_the_founders() {
    let (alice, bob, carol) = (
        Member::new("alice"),
        Member::new("bob"),
        Member::new("carol"),
    );
    let (carol_state, sender, _) = bob_adds_carol(&alice, &bob, &carol);
    let bob_leaf = leaf_of(carol_state.clone(), &bob);

    assert_ne!(
        bob_leaf.leaf_index, 0,
        "the committer must sit at a leaf other than the founder's"
    );
    assert_eq!(
        sender.leaf_index, bob_leaf.leaf_index,
        "PLANT-WELCOME-SENDER-INDEX: the reported sender is the committer's leaf"
    );
    assert_eq!(
        sender.signature_key,
        bob.signature_key(),
        "PLANT-WELCOME-SENDER-KEY: the reported key is the committer's"
    );
    assert_eq!(sender.credential_identity, bob.name.as_bytes());
    assert_eq!(
        sender, bob_leaf,
        "the sender reads as the roster lists the committer"
    );
    assert_eq!(
        tree_leaf_at(carol_state, sender.leaf_index),
        sender,
        "the reported credential and key are the joined tree's own at the reported leaf"
    );
}

#[test]
fn a_welcome_never_reports_the_joiner_as_its_sender() {
    let (alice, bob, carol) = (
        Member::new("alice"),
        Member::new("bob"),
        Member::new("carol"),
    );
    let (carol_state, sender, _) = bob_adds_carol(&alice, &bob, &carol);
    let carol_leaf = leaf_of(carol_state, &carol);

    assert_ne!(
        sender.leaf_index, carol_leaf.leaf_index,
        "PLANT-WELCOME-SENDER-NOT-JOINER: the joiner's own leaf is never the sender"
    );
    assert_ne!(sender.signature_key, carol.signature_key());
    assert_ne!(sender.credential_identity, carol.name.as_bytes());
}

#[test]
fn a_welcome_committed_by_another_member_reports_that_member() {
    let (alice, bob, carol) = (
        Member::new("alice"),
        Member::new("bob"),
        Member::new("carol"),
    );
    let dave = Member::new("dave");
    let (_, bob_sent, alice_state) = bob_adds_carol(&alice, &bob, &carol);

    let (_alice_state, welcome_dave) = add(alice_state, &alice, &dave);
    let (dave_state, sender) = join(welcome_dave, &dave);

    assert_eq!(
        tree_leaf_at(dave_state.clone(), sender.leaf_index),
        sender,
        "the reported credential and key are the joined tree's own at the reported leaf"
    );
    assert_eq!(
        sender,
        leaf_of(dave_state, &alice),
        "the member that committed this Add is the one reported"
    );
    assert_eq!(sender.signature_key, alice.signature_key());
    assert_ne!(
        sender.signature_key, bob_sent.signature_key,
        "each Welcome reports its own committer"
    );
}
