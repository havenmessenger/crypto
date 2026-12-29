//! A commit that takes in another member's Update raises the room's record of heads to the log that Update brings, as the
//! rules its receivers check want it.

use super::*;
use crate::mimi::app_data::mimi_process_proposal_app_data;

/// Bob's first log, as [`alice_and_bobs_two_devices`] gives it to both of his devices.
fn bobs_log() -> DidLog {
    log(
        "bob",
        2,
        &[device(20), device(21)],
        &["mimi://example.com/u/bob"],
    )
}

/// The Update by which `member` moves to the signing key of `seed` with the log `newer`.
fn moves_to(member: &mut Member, newer: &DidLog, seed: u8) -> Vec<u8> {
    let new_signer = signer(seed);
    let (update, _) = member
        .group
        .propose_self_update_with_new_signer(
            &member.provider,
            &member.signer,
            NewSignerBundle {
                signer: &new_signer,
                credential_with_key: with_key(of(newer), seed),
            },
            LeafNodeParameters::default(),
        )
        .unwrap();
    update.tls_serialize_detached().unwrap()
}

/// `state` of the member signing with `seed`, holding `updates` in the order they came.
fn holding(state: Vec<u8>, seed: u8, updates: &[Vec<u8>]) -> Vec<u8> {
    updates.iter().fold(state, |state, update| {
        mimi_process_proposal_app_data(state, bundle_of(seed, None, None), update.clone())
            .expect("a renewal to a newer log is held")
    })
}

/// Alice commits what she holds, and Bob's other device takes it: the head both then hold for Bob.
fn committed(alice: &Member, bob_second: &Member, updates: &[Vec<u8>], scid: &str) -> DidWebvhHead {
    let (alice_state, _, commit) = mimi_commit_app_data_bundle(
        holding(state_of(alice), 10, updates),
        bundle_of(10, None, None),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        &keep,
        Vec::new(),
    )
    .expect("PLANT-HEADS-WITHOUT-THE-UPDATE: Alice's commit keeps the rules")
    .pending
    .into_merged()
    .unwrap();
    let (second_state, _) = mimi_process_commit_app_data(
        holding(state_of(bob_second), 21, updates),
        bundle_of(21, None, None),
        commit,
        &keep,
    )
    .expect("Bob's other device takes it");
    let [alices, bobs] = [&alice_state[..], &second_state[..]].map(|state| {
        let record = crate::mimi::app_data::mimi_app_data_value(state, heads())
            .unwrap()
            .expect("the room holds its record");
        let record = DidWebvhHeads::decode(&record).unwrap();
        record.get(scid).expect("Bob is in it").clone()
    });
    assert_eq!(alices, bobs);
    alices
}

/// Bob's first device moves to a new signing key, which a newer log of Bob's authorizes, by an Update it sends alone. Alice
/// holds it and commits something else.
///
/// Revert check: read the leaves as they are before the commit, and Alice's own check refuses her commit before it is sent:
/// nobody commits, and the room stands still (PLANT-HEADS-WITHOUT-THE-UPDATE).
#[test]
fn a_commit_that_takes_in_an_update_raises_the_record_to_its_log() {
    let (alice, mut bob_first, bob_second) = alice_and_bobs_two_devices();
    let newer = appended(&bobs_log(), 2, &[device(21), device(22)]);
    let update = moves_to(&mut bob_first, &newer, 22);
    let recorded = committed(&alice, &bob_second, &[update], newer.verified().scid());
    assert_eq!(recorded, head(&newer), "the head of Bob's newer log");
}

/// The device sends two Updates before anybody commits: a commit applies one for each leaf, the later one, and the record
/// follows that one.
///
/// Revert check: raise the record to the first, and the commit is refused before it is sent.
#[test]
fn of_two_updates_of_one_leaf_the_record_follows_the_one_the_commit_applies() {
    let (alice, mut bob_first, bob_second) = alice_and_bobs_two_devices();
    let newer = appended(&bobs_log(), 2, &[device(21), device(22)]);
    let newest = appended(&newer, 2, &[device(21), device(23)]);
    let updates = [
        moves_to(&mut bob_first, &newer, 22),
        moves_to(&mut bob_first, &newest, 23),
    ];
    let recorded = committed(&alice, &bob_second, &updates, newest.verified().scid());
    assert_eq!(recorded, head(&newest));
}
