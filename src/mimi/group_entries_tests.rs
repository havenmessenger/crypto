//! A room's state holds no KeyPackage of the identity that joined it, and none of their private keys
//! (`crate::mls::group_entries`).

use super::*;
use crate::credential::SuccessorRule;
use crate::mimi::mimi_process_commit_summarized;
use crate::mls::group_entries::tests::{
    key_packages_in, keys_in, private_keys, with_key_packages_of,
};
use crate::mls::JoinLifetimes;

struct Joined {
    alice: Vec<u8>,
    alice_bundle: Vec<u8>,
    bob: Vec<u8>,
    /// Bob's bundle after the join.
    bob_bundle: Vec<u8>,
    /// The KeyPackages the join did not use.
    others: Vec<Vec<u8>>,
}

/// Alice's room with Bob, who published three KeyPackages and a last-resort one and is added by the second.
fn joined() -> Joined {
    let (_, alice_bundle) = identity("alice");
    let (_, bob) = identity("bob");
    let (bob, mut key_packages) = mimi_add_key_packages(bob, 3, true, now_secs()).unwrap();
    let room = mimi_create_group_app_data(
        "room".into(),
        alice_bundle.clone(),
        vec![(LIST, b"alice".to_vec())],
    )
    .unwrap();
    let pending = mimi_commit_app_data_pending(
        room.clone(),
        alice_bundle.clone(),
        vec![key_packages.remove(1)],
        Vec::new(),
        vec![(LIST, b"bob".to_vec())],
        &append,
        Vec::new(),
    )
    .unwrap();
    let prepared = prepare_welcome_retirement(
        pending.welcome().unwrap().to_vec(),
        bob,
        Vec::new(),
        String::new(),
    )
    .unwrap();
    let (bob, bob_bundle) =
        complete_welcome(prepared).unwrap_or_else(|_| panic!("the joiner gets in"));
    Joined {
        alice: confirm(pending, &room),
        alice_bundle,
        bob,
        bob_bundle,
        others: key_packages,
    }
}

/// Alice's Commit that renews her leaf.
fn alices_renewal(room: &Joined) -> Vec<u8> {
    crate::mls::groups::self_update_pending(room.alice.clone(), room.alice_bundle.clone())
        .unwrap()
        .commit()
        .to_vec()
}

/// Revert check: write the joined state from the whole storage (PLANT-ROOM-ENTRIES-JOIN), or keep the retirement from
/// seeing what the join deleted (PLANT-ROOM-ENTRIES-RETIRED).
#[test]
fn a_joined_room_holds_no_key_of_another_package() {
    let room = joined();
    let keys = private_keys(&room.bob_bundle);
    assert_eq!(
        keys.len(),
        8,
        "PLANT-ROOM-ENTRIES-RETIRED: the bundle holds the four KeyPackages the join did not use"
    );
    assert_eq!(
        keys_in(&room.bob, &keys),
        0,
        "PLANT-ROOM-ENTRIES-JOIN: no private key of another KeyPackage is in the room's state"
    );
    assert_eq!(key_packages_in(&room.bob), 0);
    let mut bundle = room.bob_bundle;
    for key_package in room.others {
        let (after, joined) = join_with(&welcome_for(key_package), bundle);
        assert!(joined, "every KeyPackage not used still opens a Welcome");
        bundle = after;
    }
}

/// A state that holds KeyPackages loses them at another member's Commit, by either way of taking one.
///
/// Revert check: write the new state from the whole storage in one of the two (PLANT-ROOM-ENTRIES-COMMIT,
/// PLANT-ROOM-ENTRIES-APP-DATA).
#[test]
fn a_room_with_key_packages_loses_them_at_anothers_commit() {
    let room = joined();
    let keys = private_keys(&room.bob_bundle);
    let bob = with_key_packages_of(&room.bob, &room.bob_bundle);
    assert_eq!(keys_in(&bob, &keys), keys.len());
    let commit = alices_renewal(&room);
    let (after, ..) = mimi_process_commit_summarized(
        bob.clone(),
        room.bob_bundle.clone(),
        commit.clone(),
        JoinLifetimes::Verify,
        SuccessorRule::Mimi,
    )
    .unwrap();
    assert_eq!(
        (keys_in(&after, &keys), key_packages_in(&after)),
        (0, 0),
        "PLANT-ROOM-ENTRIES-COMMIT: the state of the new epoch holds none"
    );
    let (after, ..) = mimi_process_commit_app_data_summarized(
        bob,
        room.bob_bundle,
        commit,
        &append,
        SuccessorRule::Mimi,
    )
    .unwrap();
    assert_eq!(
        (keys_in(&after, &keys), key_packages_in(&after)),
        (0, 0),
        "PLANT-ROOM-ENTRIES-APP-DATA: the state of the new epoch holds none"
    );
}

/// ... and at the member's own Commit, once it is confirmed. The room goes on: Alice takes that Commit, and Bob takes
/// her next one.
///
/// Revert check: write a confirmed successor from the whole storage (PLANT-ROOM-ENTRIES-OWN).
#[test]
fn a_room_with_key_packages_loses_them_at_its_own_commit() {
    let room = joined();
    let keys = private_keys(&room.bob_bundle);
    let bob = with_key_packages_of(&room.bob, &room.bob_bundle);
    let pending = mimi_commit_app_data_pending(
        bob.clone(),
        room.bob_bundle.clone(),
        Vec::new(),
        Vec::new(),
        vec![(LIST, b"more".to_vec())],
        &append,
        Vec::new(),
    )
    .unwrap();
    let commit = pending.commit().to_vec();
    let bob = confirm(pending, &bob);
    assert_eq!(
        (keys_in(&bob, &keys), key_packages_in(&bob)),
        (0, 0),
        "PLANT-ROOM-ENTRIES-OWN: the confirmed state holds none"
    );
    let take = |state: Vec<u8>, bundle: Vec<u8>, commit: Vec<u8>| {
        mimi_process_commit_app_data_summarized(state, bundle, commit, &append, SuccessorRule::Mimi)
            .unwrap()
            .0
    };
    let alice = take(room.alice, room.alice_bundle.clone(), commit);
    let pending =
        crate::mls::groups::self_update_pending(alice.clone(), room.alice_bundle).unwrap();
    let commit = pending.commit().to_vec();
    let alice = confirm(pending, &alice);
    let bob = take(bob, room.bob_bundle, commit);
    assert_eq!(list(&alice), b"alice,bob,more");
    assert_eq!(list(&bob), list(&alice));
}

/// A Commit staged from a state that holds KeyPackages can be given up, and gives back exactly the bytes it began from.
///
/// Revert check: leave the KeyPackages out of what a staged Commit keeps, and it can't be staged
/// (PLANT-ROOM-ENTRIES-GIVEN-UP).
#[test]
fn giving_up_a_commit_returns_a_room_with_key_packages_to_the_byte() {
    let room = joined();
    let before = with_key_packages_of(&room.bob, &room.bob_bundle);
    assert_eq!(key_packages_in(&before), 4);
    let pending = mimi_commit_app_data_pending(
        before.clone(),
        room.bob_bundle,
        Vec::new(),
        Vec::new(),
        vec![(LIST, b"more".to_vec())],
        &append,
        Vec::new(),
    )
    .expect("PLANT-ROOM-ENTRIES-GIVEN-UP: a commit is staged from it");
    let saved = pending.to_bytes().unwrap();
    for pending in [pending, PendingCommit::from_bytes(&saved).unwrap()] {
        assert!(
            pending.abandon().unwrap().into_bytes().as_slice() == before,
            "PLANT-ROOM-ENTRIES-GIVEN-UP: every byte is as it was"
        );
    }
}
