//! A member's device renews its own leaf to the member's newer log and removes the member's leaf that log no longer
//! authorizes, in one Commit: a receiver takes it, the record rises to the newer log, and the removed device is not put
//! back. Without it the member's next device cannot join, since the newer log and the leaf it dropped never stand in one
//! tree.

use super::leaf_removal::{alice_commits, leaves_of, with_bobs_second_leaf};
use super::*;
use crate::mimi::app_data::mimi_commit_renewing_own_leaf_removing_leaves;

/// Bob's Commit from his first device (20) to `state`, renewing its leaf to `log` and removing `removed`: his state
/// after it and the Commit.
fn bob_renews(
    state: &[u8],
    log: &DidLog,
    removed: Vec<(u32, Vec<u8>)>,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let (next, _, commit) = mimi_commit_renewing_own_leaf_removing_leaves(
        state.to_vec(),
        bundle_of(20, None, None),
        of(log).serialized_content().to_vec(),
        removed,
        &keep,
        Vec::new(),
    )?
    .pending
    .into_merged()?;
    Ok((next.to_vec(), commit))
}

fn record_in(state: &[u8]) -> DidWebvhHeads {
    let record = crate::mimi::app_data::mimi_app_data_value(state, heads())
        .unwrap()
        .expect("the room holds its record");
    DidWebvhHeads::decode(&record).unwrap()
}

/// Bob's second device's leaf, as [`with_bobs_second_leaf`] places it.
fn second_leaf() -> Vec<(u32, Vec<u8>)> {
    vec![(2, device(21).to_vec())]
}

#[test]
fn a_member_renews_its_leaf_and_removes_its_dropped_device_in_one_commit() {
    let (alice, bob, alice_state, bob_state) = with_bobs_second_leaf();
    let newer = appended(&bob, 2, &[device(20)]);
    let (bob_next, commit) =
        bob_renews(&bob_state, &newer, second_leaf()).expect("PLANT-RENEWAL-NOT-MADE");
    let (alice_next, _) = mimi_process_commit_app_data(alice_state, Vec::new(), commit, &keep)
        .expect("PLANT-RENEWAL-NOT-TAKEN: Alice takes Bob's Commit");
    let expected = record_of(&[head(&alice), head(&newer)]);
    for (whose, state) in [("Bob", &bob_next), ("Alice", &alice_next)] {
        assert_eq!(
            leaves_of(state),
            [(0, device(10).to_vec()), (1, device(20).to_vec())],
            "{whose} sees the second device gone"
        );
        assert_eq!(
            record_in(state),
            expected,
            "PLANT-RENEWAL-RECORD: {whose}'s record holds the newer log's head"
        );
        let bobs = crate::mls::member_leaf::group_member_leaves(state)
            .unwrap()
            .remove(1);
        assert_eq!(
            bobs.credential,
            of(&newer).serialized_content(),
            "{whose} sees Bob's leaf carry the newer log"
        );
    }
}

#[test]
fn a_removed_device_is_not_put_back_and_the_next_one_joins() {
    let (_, bob, alice_state, bob_state) = with_bobs_second_leaf();
    let newer = appended(&bob, 2, &[device(20)]);
    let next_log = appended(&newer, 2, &[device(20), device(22)]);
    let (next_device, _) = key_package(of(&next_log), 22);
    assert!(
        alice_commits(&alice_state, &[&next_device], Vec::new()).is_err(),
        "while the dropped device's leaf is there, the member's next device cannot join"
    );
    let (_, commit) = bob_renews(&bob_state, &newer, second_leaf()).expect("Bob's Commit");
    let (alice_next, _) =
        mimi_process_commit_app_data(alice_state, Vec::new(), commit, &keep).unwrap();
    let (removed_device, _) = key_package(of(&bob), 21);
    assert!(
        alice_commits(&alice_next, &[&removed_device], Vec::new()).is_err(),
        "PLANT-REMOVED-DEVICE-BACK: the older log puts no removed device back"
    );
    let (with_next, _) = alice_commits(&alice_next, &[&next_device], Vec::new())
        .expect("the member's next device joins once the leaf is gone");
    assert_eq!(leaves_of(&with_next)[2], (2, device(22).to_vec()));
}

#[test]
fn a_renewal_the_room_would_refuse_is_not_made() {
    let (_, bob, _, bob_state) = with_bobs_second_leaf();
    let newer = appended(&bob, 2, &[device(20)]);
    let words =
        |log: &DidLog, removed: Vec<(u32, Vec<u8>)>| match bob_renews(&bob_state, log, removed) {
            Ok(_) => "made".to_owned(),
            Err(refused) => refused.to_string(),
        };
    let successor = "not a valid successor";
    let without_the_committer = appended(&bob, 2, &[device(21)]);
    assert!(words(&without_the_committer, second_leaf()).contains(successor));
    let of_someone_else = log("bob", 5, &[device(20)], &["mimi://example.com/u/bob"]);
    assert!(words(&of_someone_else, second_leaf()).contains(successor));
    let still_listing = appended(&bob, 2, &[device(20), device(21)]);
    assert!(
        words(&still_listing, second_leaf()).contains("still authorizes the key"),
        "PLANT-RENEWAL-REMOVES-LISTED: a device the newer log lists is not removed"
    );
    assert!(
        words(&newer, vec![(0, device(10).to_vec())]).contains("committer's own member"),
        "PLANT-RENEWAL-REMOVES-OTHERS: another member's leaf is not removed"
    );
    assert!(words(&newer, vec![(2, device(20).to_vec())]).contains("expected signature key"));
    assert!(words(&newer, Vec::new()).contains("names no leaf to remove"));
}

/// The newer log drops two of the member's devices, and both have a leaf in the room. A Commit that removes only one of
/// them would be refused by every receiver, so it is not made; one that removes both is made, and taken.
#[test]
fn a_renewal_that_leaves_another_dropped_leaf_behind_is_not_made() {
    let (_, bob, alice_state, bob_state) = with_bobs_second_leaf();
    let with_third = appended(&bob, 2, &[device(20), device(21), device(22)]);
    let (third, _) = key_package(of(&with_third), 22);
    let (alice_state, commit) =
        alice_commits(&alice_state, &[&third], Vec::new()).expect("Alice adds Bob's third device");
    let (bob_state, _) = mimi_process_commit_app_data(bob_state, Vec::new(), commit, &keep)
        .expect("Bob takes his third device's Add");
    let newer = appended(&with_third, 2, &[device(20)]);
    let third_leaf = (3, device(22).to_vec());

    let refused = bob_renews(&bob_state, &newer, second_leaf())
        .expect_err("PLANT-RENEWAL-LEAVES-ONE-BEHIND: a Commit every receiver refuses was made");
    assert!(
        refused.to_string().contains("not authorized"),
        "the refusal says a leaf's key is not authorized: {refused}"
    );

    let both = [second_leaf(), vec![third_leaf]].concat();
    let (_, commit) = bob_renews(&bob_state, &newer, both).expect("both leaves are named");
    let (alice_next, _) = mimi_process_commit_app_data(alice_state, Vec::new(), commit, &keep)
        .expect("Alice takes the Commit that removes both");
    assert_eq!(
        leaves_of(&alice_next),
        [(0, device(10).to_vec()), (1, device(20).to_vec())]
    );
}
