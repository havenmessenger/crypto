//! One leaf of a member that holds several leaves an app data room by its index, fenced by the signature key the
//! committer saw there; the record of heads follows the leaves left and a receiver takes the Commit; and a leaf added
//! after a removal takes the lowest index the removal freed, as the tree places it.

use super::*;
use crate::mimi::app_data::mimi_commit_app_data_bundle_removing_leaves;
use crate::mls::member_leaf::group_member_leaves;

/// Alice's room with Bob (device 20), after Alice added Bob's second device (21): the two logs, Alice's state and Bob's.
pub(super) fn with_bobs_second_leaf() -> (DidLog, DidLog, Vec<u8>, Vec<u8>) {
    let (alice, bob, alice_member, bob_member) = alice_and_bob();
    let (second, _) = key_package(of(&bob), 21);
    let (alice_state, _, commit) = mimi_commit_app_data_bundle(
        state_of(&alice_member),
        bundle_of(10, None, None),
        vec![key_package_bytes(&second)],
        Vec::new(),
        Vec::new(),
        &keep,
        Vec::new(),
    )
    .expect("Alice adds Bob's second device")
    .pending
    .into_merged()
    .unwrap();
    let (bob_state, _) =
        mimi_process_commit_app_data(state_of(&bob_member), Vec::new(), commit, &keep)
            .expect("Bob takes his second device's Add");
    (alice, bob, alice_state.to_vec(), bob_state)
}

/// Each leaf of `state`: its index and signature key.
pub(super) fn leaves_of(state: &[u8]) -> Vec<(u32, Vec<u8>)> {
    group_member_leaves(state)
        .unwrap()
        .into_iter()
        .map(|leaf| (leaf.index, leaf.signature_key))
        .collect()
}

/// Alice's Commit to `state` removing `removed` and adding `added`: her state after it and the Commit.
pub(super) fn alice_commits(
    state: &[u8],
    added: &[&KeyPackageBundle],
    removed: Vec<(u32, Vec<u8>)>,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let (next, _, commit) = mimi_commit_app_data_bundle_removing_leaves(
        state.to_vec(),
        bundle_of(10, None, None),
        added
            .iter()
            .map(|bundle| key_package_bytes(bundle))
            .collect(),
        removed,
        Vec::new(),
        &keep,
        Vec::new(),
    )?
    .pending
    .into_merged()?;
    Ok((next.to_vec(), commit))
}

#[test]
fn one_of_a_members_two_leaves_leaves_by_its_index_and_a_receiver_takes_it() {
    let (alice, bob, alice_state, bob_state) = with_bobs_second_leaf();
    assert_eq!(
        leaves_of(&alice_state),
        [
            (0, device(10).to_vec()),
            (1, device(20).to_vec()),
            (2, device(21).to_vec())
        ]
    );
    let (next, commit) = alice_commits(&alice_state, &[], vec![(2, device(21).to_vec())])
        .expect("Alice removes Bob's second device's leaf");
    assert_eq!(
        leaves_of(&next),
        [(0, device(10).to_vec()), (1, device(20).to_vec())],
        "PLANT-LEAF-NOT-REMOVED: Bob's second device's leaf is gone and his first stays"
    );
    let (bob_next, _) = mimi_process_commit_app_data(bob_state, Vec::new(), commit, &keep)
        .expect("Bob takes the removal of his second device's leaf");
    let record = crate::mimi::app_data::mimi_app_data_value(&bob_next, heads())
        .unwrap()
        .unwrap();
    assert_eq!(
        DidWebvhHeads::decode(&record).unwrap(),
        record_of(&[head(&alice), head(&bob)]),
        "the record still holds both members' heads"
    );
}

#[test]
fn a_leaf_is_removed_only_as_the_committer_saw_it() {
    let (_, _, alice_state, _) = with_bobs_second_leaf();
    let words = |removed: Vec<(u32, Vec<u8>)>| match alice_commits(&alice_state, &[], removed) {
        Ok(_) => "taken".to_owned(),
        Err(refused) => refused.to_string(),
    };
    assert!(
        words(vec![(2, device(20).to_vec())]).contains("does not carry the expected signature key"),
        "PLANT-REMOVAL-UNFENCED: another key at the index is refused"
    );
    assert!(words(vec![(7, device(21).to_vec())]).contains("is not occupied"));
    assert!(words(vec![(0, device(10).to_vec())]).contains("committer's own"));
    assert!(
        words(vec![(2, device(21).to_vec()), (2, device(21).to_vec())]).contains("named twice")
    );
}

#[test]
fn a_leaf_added_after_a_removal_takes_the_index_it_freed() {
    let (_, _, alice_state, _) = with_bobs_second_leaf();
    let carol = log("carol", 3, &[device(30)], &["mimi://example.com/u/carol"]);
    let (carol_package, _) = key_package(of(&carol), 30);
    let (after_end, _) = alice_commits(&alice_state, &[], vec![(2, device(21).to_vec())]).unwrap();
    let (re_added, _) = alice_commits(&after_end, &[&carol_package], Vec::new()).unwrap();
    assert_eq!(
        leaves_of(&re_added).last(),
        Some(&(2, device(30).to_vec())),
        "a leaf removed from the end frees its index for the next Add"
    );

    let dan = log("dan", 4, &[device(40)], &["mimi://example.com/u/dan"]);
    let (dan_package, _) = key_package(of(&dan), 40);
    let (middle_freed, _) =
        alice_commits(&alice_state, &[], vec![(1, device(20).to_vec())]).unwrap();
    let (two_added, _) =
        alice_commits(&middle_freed, &[&carol_package, &dan_package], Vec::new()).unwrap();
    assert_eq!(
        leaves_of(&two_added),
        [
            (0, device(10).to_vec()),
            (1, device(30).to_vec()),
            (2, device(21).to_vec()),
            (3, device(40).to_vec())
        ],
        "the first leaf added takes the freed middle index and the next one the end"
    );
}
