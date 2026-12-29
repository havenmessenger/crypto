//! A group's state holds what is the group's: no KeyPackage of the identity that joined it, and none of their private
//! keys.
//!
//! The keys are looked for by their bytes in every value, not only by the label of an entry, so these tests hold too if
//! openmls ever files a KeyPackage under another name.

use crate::identity::generate_identity;
use crate::mls::groups::{
    add_member, add_member_pending, create_group, decrypt_message, encrypt_message,
    mls_process_commit, process_welcome, self_update_pending,
};
use crate::mls::store::{MemoryMlsStore, MlsStore};
use crate::mls::tests::last_resort_identity;
use crate::mls::{stored, CommitAcceptance, GroupState, IdentityBundle, PendingCommit};
use openmls::prelude::KeyPackageBundle;

const SUBMISSION: &[u8] = b"submission";

fn now_secs() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn key_package_entries(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut found: Vec<_> = entries
        .iter()
        .filter(|(key, _)| key.starts_with(b"KeyPackage"))
        .cloned()
        .collect();
    found.sort();
    found
}

/// `key` as it lies in a stored value: decimal numbers with commas between them.
fn as_stored(key: &[u8]) -> Vec<u8> {
    let numbers: Vec<String> = key.iter().map(u8::to_string).collect();
    numbers.join(",").into_bytes()
}

fn is_in(entries: &[(Vec<u8>, Vec<u8>)], key: &[u8]) -> bool {
    entries
        .iter()
        .any(|(_, value)| value.windows(key.len()).any(|window| window == key))
}

/// The private init and encryption key of every KeyPackage `bundle` holds, as they lie in a stored value.
pub(crate) fn private_keys(bundle: &[u8]) -> Vec<Vec<u8>> {
    let identity: IdentityBundle = serde_json::from_slice(bundle).unwrap();
    let keys: Vec<Vec<u8>> = key_package_entries(&identity.storage_map)
        .iter()
        .flat_map(|(_, value)| {
            let held: KeyPackageBundle = serde_json::from_slice(value).unwrap();
            [
                as_stored(held.init_private_key()),
                as_stored(held.encryption_private_key()),
            ]
        })
        .collect();
    assert!(
        keys.iter().all(|key| is_in(&identity.storage_map, key)),
        "the bundle's own storage has the keys as they are looked for"
    );
    keys
}

/// How many of `keys` lie anywhere in `state`.
pub(crate) fn keys_in(state: &[u8], keys: &[Vec<u8>]) -> usize {
    let state: GroupState = serde_json::from_slice(state).unwrap();
    keys.iter()
        .filter(|key| is_in(&state.storage_map, key))
        .count()
}

/// The KeyPackage entries of `state`.
fn held(state: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let state: GroupState = serde_json::from_slice(state).unwrap();
    key_package_entries(&state.storage_map)
}

/// How many entries of `state` are KeyPackages.
pub(crate) fn key_packages_in(state: &[u8]) -> usize {
    held(state).len()
}

/// `state` with the KeyPackages of `bundle` in it, as a join that took over the identity's whole storage left it.
pub(crate) fn with_key_packages_of(state: &[u8], bundle: &[u8]) -> Vec<u8> {
    let mut state: GroupState = serde_json::from_slice(state).unwrap();
    let identity: IdentityBundle = serde_json::from_slice(bundle).unwrap();
    state
        .storage_map
        .extend(key_package_entries(&identity.storage_map));
    serde_json::to_vec(&state).unwrap()
}

/// An identity named `name` that holds its own KeyPackage, two more and a last-resort one: the KeyPackage of its own,
/// the last-resort one, and the bundle.
fn holder(name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (_, key_package, bundle) = generate_identity(name.to_owned(), now_secs()).unwrap();
    let mut identity: IdentityBundle = serde_json::from_slice(&bundle).unwrap();
    for _ in 0..2 {
        let (_, _, other) = generate_identity(name.to_owned(), now_secs()).unwrap();
        let other: IdentityBundle = serde_json::from_slice(&other).unwrap();
        identity
            .storage_map
            .extend(other.storage_map.iter().cloned());
    }
    let (last_resort, other) = last_resort_identity(name, now_secs());
    let other: IdentityBundle = serde_json::from_slice(&other).unwrap();
    identity
        .storage_map
        .extend(other.storage_map.iter().cloned());
    (
        key_package,
        last_resort,
        serde_json::to_vec(&identity).unwrap(),
    )
}

struct Joined {
    alice: Vec<u8>,
    alice_bundle: Vec<u8>,
    bob: Vec<u8>,
    /// Bob's bundle after the join.
    bob_bundle: Vec<u8>,
    last_resort: Vec<u8>,
}

/// Alice's group with Bob, who holds more KeyPackages than the one he joined with.
fn joined() -> Joined {
    let (_, _, alice_bundle) = generate_identity("alice".to_owned(), now_secs()).unwrap();
    let (key_package, last_resort, bob_bundle) = holder("bob");
    let group = create_group("group".to_owned(), alice_bundle.clone()).unwrap();
    let (alice, welcome, _) = add_member(group, alice_bundle.clone(), key_package).unwrap();
    let (bob, bob_bundle) = process_welcome(welcome, bob_bundle).unwrap();
    Joined {
        alice,
        alice_bundle,
        bob,
        bob_bundle,
        last_resort,
    }
}

/// Bind `pending` and accept it.
fn acceptance_of(pending: &mut PendingCommit) -> CommitAcceptance {
    pending.bind_submission(SUBMISSION).unwrap();
    CommitAcceptance::new(
        pending.group_id(),
        pending.predecessor_epoch(),
        pending.commit(),
        SUBMISSION,
    )
}

fn confirm(mut pending: PendingCommit, canonical: &[u8]) -> Vec<u8> {
    let acceptance = acceptance_of(&mut pending);
    pending
        .confirm(canonical, &acceptance)
        .expect("the accepted commit installs")
        .into_bytes()
        .to_vec()
}

/// A joiner's state holds no KeyPackage and no private key of one; the bundle still holds those not used, and the
/// last-resort one opens another Welcome.
///
/// Revert check: write the joined state from the whole storage (PLANT-GROUP-ENTRIES-JOIN), or keep the retirement from
/// seeing what the join deleted (PLANT-GROUP-ENTRIES-RETIRED).
#[test]
fn a_joined_state_holds_no_key_of_another_package() {
    let group = joined();
    let keys = private_keys(&group.bob_bundle);
    assert_eq!(
        keys.len(),
        6,
        "PLANT-GROUP-ENTRIES-RETIRED: the bundle holds the three KeyPackages the join did not use"
    );
    assert_eq!(
        keys_in(&group.bob, &keys),
        0,
        "PLANT-GROUP-ENTRIES-JOIN: no private key of another KeyPackage is in the group's state"
    );
    assert_eq!(key_packages_in(&group.bob), 0);

    let other = create_group("other".to_owned(), group.alice_bundle.clone()).unwrap();
    let (_, welcome, _) = add_member(other, group.alice_bundle, group.last_resort).unwrap();
    let (state, _) = process_welcome(welcome, group.bob_bundle)
        .expect("a KeyPackage the bundle still holds opens another Welcome");
    assert_eq!(key_packages_in(&state), 0);
}

/// The joined member goes on in the group: it reads, writes, renews its leaf, takes another's renewal and adds a member.
#[test]
fn a_joined_member_goes_on_without_them() {
    let Joined {
        mut alice,
        alice_bundle,
        mut bob,
        bob_bundle,
        ..
    } = joined();
    for round in 0..2 {
        let pending = self_update_pending(bob.clone(), bob_bundle.clone()).unwrap();
        let commit = pending.commit().to_vec();
        bob = confirm(pending, &bob);
        alice = mls_process_commit(alice, alice_bundle.clone(), commit)
            .unwrap()
            .0;

        let pending = self_update_pending(alice.clone(), alice_bundle.clone()).unwrap();
        let commit = pending.commit().to_vec();
        alice = confirm(pending, &alice);
        bob = mls_process_commit(bob, bob_bundle.clone(), commit)
            .unwrap()
            .0;

        let said = format!("round {round}").into_bytes();
        let (state, message) = encrypt_message(alice, alice_bundle.clone(), said.clone()).unwrap();
        alice = state;
        let (state, read, _) = decrypt_message(bob, bob_bundle.clone(), message).unwrap();
        assert_eq!(read, said);
        let (state, message) = encrypt_message(state, bob_bundle.clone(), said.clone()).unwrap();
        bob = state;
        let (state, read, _) = decrypt_message(alice, alice_bundle.clone(), message).unwrap();
        assert_eq!(read, said);
        alice = state;
    }
    let (_, carol_key_package, carol_bundle) =
        generate_identity("carol".to_owned(), now_secs()).unwrap();
    let (_, welcome, commit) = add_member(bob, bob_bundle, carol_key_package).unwrap();
    mls_process_commit(alice, alice_bundle, commit).expect("the group follows the joiner's Add");
    process_welcome(welcome, carol_bundle).expect("whom the joiner adds gets in");
}

/// A state that holds KeyPackages loses them at the next Commit of another member.
///
/// Revert check: write the state after another's Commit from the whole storage (PLANT-GROUP-ENTRIES-COMMIT).
#[test]
fn a_state_with_key_packages_loses_them_at_anothers_commit() {
    let group = joined();
    let keys = private_keys(&group.bob_bundle);
    let bob = with_key_packages_of(&group.bob, &group.bob_bundle);
    assert_eq!(keys_in(&bob, &keys), keys.len());
    let pending = self_update_pending(group.alice, group.alice_bundle).unwrap();
    let (bob, _) = mls_process_commit(bob, group.bob_bundle, pending.commit().to_vec()).unwrap();
    assert_eq!(
        (keys_in(&bob, &keys), key_packages_in(&bob)),
        (0, 0),
        "PLANT-GROUP-ENTRIES-COMMIT: the state of the new epoch holds none"
    );
}

/// ... and at the member's own Commit, once it is confirmed; also when the pending commit was saved in between.
///
/// Revert check: write a confirmed successor from the whole storage (PLANT-GROUP-ENTRIES-OWN).
#[test]
fn a_state_with_key_packages_loses_them_at_its_own_confirmed_commit() {
    let group = joined();
    let keys = private_keys(&group.bob_bundle);
    let before = with_key_packages_of(&group.bob, &group.bob_bundle);
    let pending = self_update_pending(before.clone(), group.bob_bundle.clone()).unwrap();
    let saved = pending.to_bytes().unwrap();
    for pending in [pending, PendingCommit::from_bytes(&saved).unwrap()] {
        let commit = pending.commit().to_vec();
        let bob = confirm(pending, &before);
        assert_eq!(
            (keys_in(&bob, &keys), key_packages_in(&bob)),
            (0, 0),
            "PLANT-GROUP-ENTRIES-OWN: the confirmed state holds none"
        );
        let (alice, _) =
            mls_process_commit(group.alice.clone(), group.alice_bundle.clone(), commit).unwrap();
        let (_, message) =
            encrypt_message(alice, group.alice_bundle.clone(), b"hello".to_vec()).unwrap();
        let (_, read, _) = decrypt_message(bob, group.bob_bundle.clone(), message).unwrap();
        assert_eq!(read, b"hello");
    }
}

/// Giving up a staged Commit begins no epoch: the state it gives back has the KeyPackages the one before had. (A Commit
/// sent encrypted, as here, leaves its spent message key behind; a MIMI room's gives back the exact bytes, which that
/// lane's tests hold.)
///
/// Revert check: leave the KeyPackages out of what a staged Commit keeps (PLANT-GROUP-ENTRIES-GIVEN-UP).
#[test]
fn giving_up_a_commit_leaves_the_key_packages_of_a_state_where_they_are() {
    let group = joined();
    let before = with_key_packages_of(&group.bob, &group.bob_bundle);
    let (_, key_package, _) = generate_identity("carol".to_owned(), now_secs()).unwrap();
    let pending = add_member_pending(before.clone(), group.bob_bundle, key_package).unwrap();
    let saved = pending.to_bytes().unwrap();
    for pending in [pending, PendingCommit::from_bytes(&saved).unwrap()] {
        let after = pending.abandon().unwrap().into_bytes().to_vec();
        assert_eq!(held(&before).len(), 3);
        assert!(
            held(&after) == held(&before),
            "PLANT-GROUP-ENTRIES-GIVEN-UP: every KeyPackage is as it was"
        );
    }
}

/// What moves no epoch leaves a state's KeyPackages as they are, so a caller that compares a state with an earlier copy
/// of it finds only what the operation changed.
///
/// Revert check: leave them out wherever a state is encoded (PLANT-GROUP-ENTRIES-READ).
#[test]
fn a_message_leaves_the_key_packages_of_a_state_where_they_are() {
    let group = joined();
    let bob = with_key_packages_of(&group.bob, &group.bob_bundle);
    assert_eq!(
        held(&bob).len(),
        3,
        "PLANT-GROUP-ENTRIES-READ: a state that has them is written with them"
    );
    let (_, message) = encrypt_message(group.alice, group.alice_bundle, b"hello".to_vec()).unwrap();
    let (read, _, _) = decrypt_message(bob.clone(), group.bob_bundle.clone(), message).unwrap();
    assert!(
        held(&read) == held(&bob),
        "PLANT-GROUP-ENTRIES-READ: opening a message leaves them"
    );
    let (wrote, _) = encrypt_message(read, group.bob_bundle, b"hello".to_vec()).unwrap();
    assert!(held(&wrote) == held(&bob));
}

/// Through a store, the entries are deleted from it at the Commit.
///
/// Revert check: compare the new state against the stored one with its KeyPackages already left out, and the rows stay
/// (PLANT-GROUP-ENTRIES-STORE).
#[test]
fn a_store_loses_the_key_packages_at_a_commit() {
    let group = joined();
    let bob = with_key_packages_of(&group.bob, &group.bob_bundle);
    let in_store = |store: &MemoryMlsStore| {
        store
            .keys(b"group")
            .unwrap()
            .iter()
            .filter(|key| key.starts_with(b"KeyPackage"))
            .count()
    };
    let renewal = self_update_pending(group.alice, group.alice_bundle).unwrap();
    let store = MemoryMlsStore::from_state(&bob).unwrap();
    assert_eq!(in_store(&store), 3);
    stored::mls_process_commit(&store, b"group", &group.bob_bundle, renewal.commit()).unwrap();
    assert_eq!(
        in_store(&store),
        0,
        "PLANT-GROUP-ENTRIES-STORE: another's Commit deletes them"
    );

    let store = MemoryMlsStore::from_state(&bob).unwrap();
    let mut pending = stored::self_update_pending(&store, b"group", &group.bob_bundle).unwrap();
    assert_eq!(in_store(&store), 3, "staging writes nothing");
    let acceptance = acceptance_of(&mut pending);
    stored::confirm_pending(&store, b"group", pending, &acceptance).unwrap();
    assert_eq!(in_store(&store), 0);
}
