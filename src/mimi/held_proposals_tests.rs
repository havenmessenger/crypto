//! What another member may propose for the room's next commit on its own behalf: to leave with every device its user has
//! there, and to renew its own leaf. Whoever commits it, each change stays the proposer's.

use super::*;
use crate::credential::SuccessorRule;

fn state_of(opened: &crate::mls::pending::OpenedGroup) -> Vec<u8> {
    let storage_map = opened
        .provider
        .storage()
        .values
        .read()
        .unwrap()
        .clone()
        .into_iter()
        .collect();
    crate::mls::zeroizing_json(&GroupState {
        group_id: opened.group.group_id().to_vec(),
        storage_map,
    })
    .unwrap()
    .to_vec()
}

/// `member`'s proposal to remove the leaf at `leaf`; its state goes on holding it.
fn proposes_removal(member: &mut Member, leaf: u32) -> Vec<u8> {
    let mut opened = open_group(member.state.clone(), member.bundle.clone()).unwrap();
    let (proposal, _) = opened
        .group
        .propose_remove_member(&opened.provider, &opened.signer, LeafNodeIndex::new(leaf))
        .unwrap();
    member.state = state_of(&opened);
    proposal.tls_serialize_detached().unwrap()
}

/// `member`'s proposal to renew its own leaf, naming `identity` when it is given.
fn proposes_renewal(member: &Member, identity: Option<&str>) -> Vec<u8> {
    let mut opened = open_group(member.state.clone(), member.bundle.clone()).unwrap();
    let parameters = match identity {
        Some(identity) => {
            let signature_key = opened
                .group
                .own_leaf_node()
                .unwrap()
                .signature_key()
                .clone();
            LeafNodeParameters::builder()
                .with_credential_with_key(CredentialWithKey {
                    credential: BasicCredential::new(identity.as_bytes().to_vec()).into(),
                    signature_key,
                })
                .build()
        }
        None => LeafNodeParameters::default(),
    };
    let (proposal, _) = opened
        .group
        .propose_self_update(&opened.provider, &opened.signer, parameters)
        .unwrap();
    proposal.tls_serialize_detached().unwrap()
}

fn commits(member: &Member, updates: Vec<(u16, Vec<u8>)>) -> (Vec<u8>, Vec<u8>) {
    let pending = mimi_commit_app_data_pending(
        member.state.clone(),
        member.bundle.clone(),
        Vec::new(),
        Vec::new(),
        updates,
        &append,
        Vec::new(),
    )
    .expect("the commit takes in what is held");
    let commit = pending.commit().to_vec();
    (confirm(pending, &member.state), commit)
}

fn takes(member: Member, commit: Vec<u8>) -> (Vec<u8>, crate::mimi::view::MimiCommitSummary) {
    let (state, _, summary) = mimi_process_commit_app_data_summarized(
        member.state,
        member.bundle,
        commit,
        &append,
        SuccessorRule::Mimi,
    )
    .expect("the other member takes the commit");
    (state, summary)
}

fn leaves(state: &[u8]) -> Vec<u32> {
    let view = crate::mimi::view::mimi_group_view(state).unwrap();
    view.leaves.iter().map(|leaf| leaf.index).collect()
}

/// Bob has two devices in the room and leaves from the first: a Remove for each of them and the list's change.
///
/// Revert check: take a Remove for the sender's leaf alone, and a user with a second device can't leave
/// (PLANT-LEAVE-ONE-DEVICE).
#[test]
fn a_leave_takes_every_device_of_the_user_with_it() {
    let mut members = room(&["alice", "bob", "bob", "carol"]).into_iter();
    let mut next = || members.next().unwrap();
    let (mut alice, mut bob, _second, mut carol) = (next(), next(), next(), next());
    let second = proposes_removal(&mut bob, 2);
    let (_, mut leave) = mimi_leave_app_data(
        bob.state,
        bob.bundle,
        vec![(LIST, b"-bob".to_vec())],
        Vec::new(),
    )
    .unwrap();
    leave.push(second);
    for member in [&mut alice, &mut carol] {
        for proposal in &leave {
            member.state = mimi_process_proposal_app_data(
                member.state.clone(),
                member.bundle.clone(),
                proposal.clone(),
            )
            .expect("PLANT-LEAVE-ONE-DEVICE: every device of the one who leaves may go");
        }
    }
    let (alice_state, commit) = commits(&alice, Vec::new());
    let (carol_state, _) = takes(carol, commit);
    assert_eq!(leaves(&alice_state), [0, 3]);
    assert_eq!(leaves(&carol_state), [0, 3]);
    assert_eq!(list(&carol_state), b"alice,added,-bob");
}

/// Bob renews his leaf by an Update he sends alone; Alice commits it, and Carol follows.
///
/// Revert check: refuse an Update on arrival, and nobody who refused it can take the commit that names it
/// (PLANT-UPDATE-REFUSED).
#[test]
fn a_members_update_of_its_own_leaf_is_held_and_committed() {
    let (mut alice, bob, mut carol) = three_member_room();
    let renewal = proposes_renewal(&bob, None);
    for member in [&mut alice, &mut carol] {
        member.state = mimi_process_proposal_app_data(
            member.state.clone(),
            member.bundle.clone(),
            renewal.clone(),
        )
        .expect("PLANT-UPDATE-REFUSED: a member renews its own leaf by proposal");
    }
    let (alice_state, commit) = commits(&alice, Vec::new());
    let (carol_state, summary) = takes(carol, commit);
    assert_eq!(leaves(&alice_state), leaves(&carol_state));
    let update = &summary.proposals[0];
    assert_eq!(
        (
            update.proposal_type,
            update.proposer_leaf,
            update.by_reference
        ),
        (0x0002, Some(1), true)
    );
}

/// Revert check: hold every Update as it comes, and a member renames itself in the next commit, which every member then
/// refuses (PLANT-UPDATE-RENAMES).
#[test]
fn an_update_that_names_another_user_is_not_held() {
    let (alice, bob, _) = three_member_room();
    let renamed = proposes_renewal(&bob, Some("mimi://hub.example/u/mallory"));
    let refused = mimi_process_proposal_app_data(alice.state, alice.bundle, renamed)
        .expect_err("PLANT-UPDATE-RENAMES: the new leaf is another user's");
    assert_eq!(
        refused.to_string(),
        crate::mls::leaf_succession::LEAF_IDENTITY_CHANGED
    );
}

/// Bob leaves, Alice commits it together with a change of her own, and Carol reads whose is whose.
///
/// Revert check: name the committer for every change, and Bob's leave reads as Alice's (PLANT-COMMITTER-FOR-PROPOSER).
#[test]
fn a_commit_says_who_proposed_each_change_it_applies() {
    let (mut alice, bob, mut carol) = three_member_room();
    let (_, leave) = mimi_leave_app_data(
        bob.state,
        bob.bundle,
        vec![(LIST, b"-bob".to_vec())],
        Vec::new(),
    )
    .unwrap();
    store(&mut alice, &leave);
    store(&mut carol, &leave);
    let (_, commit) = commits(&alice, vec![(LIST, b"dan".to_vec())]);
    let (_, summary) = takes(carol, commit);
    let changes: Vec<_> = summary
        .proposals
        .iter()
        .filter_map(|proposal| {
            let change = proposal.component_change.clone()?;
            Some((
                change.component,
                change.update,
                proposal.proposer_leaf,
                proposal.by_reference,
            ))
        })
        .collect();
    assert_eq!(
        changes,
        [
            (LIST, Some(b"-bob".to_vec()), Some(1), true),
            (LIST, Some(b"dan".to_vec()), Some(0), false),
        ],
        "PLANT-COMMITTER-FOR-PROPOSER: each change is its proposer's"
    );
    let removal = summary
        .proposals
        .iter()
        .find(|proposal| proposal.proposal_type == 0x0003)
        .expect("the Remove");
    assert_eq!(
        (removal.proposer_leaf, removal.by_reference),
        (Some(1), true)
    );
    assert_eq!(
        summary.proposal_types,
        summary
            .proposals
            .iter()
            .map(|proposal| proposal.proposal_type)
            .collect::<Vec<_>>()
    );
}

/// Carol's commit takes the list out of the room, and Alice, whose rules allow it, reads which component went and by whom.
///
/// Revert check: name only the components that are updated, and a caller that looks at the changes sees none
/// (PLANT-REMOVED-COMPONENT-UNNAMED).
#[test]
fn a_commit_says_which_component_it_removes() {
    let (alice, _bob, carol) = three_member_room();
    let commit = commit_removing_the_list(carol);
    let (state, summary) = takes(alice, commit);
    assert_eq!(mimi_app_data_value(&state, LIST).unwrap(), None);
    let [removal] = summary.proposals.as_slice() else {
        panic!("one proposal: {summary:?}");
    };
    assert_eq!(
        removal.component_change,
        Some(crate::mimi::view::MimiComponentChange {
            component: LIST,
            update: None,
        }),
        "PLANT-REMOVED-COMPONENT-UNNAMED"
    );
    assert_eq!(
        (removal.proposer_leaf, removal.by_reference),
        (Some(2), false)
    );
}

/// The proposals the test helper makes are a member's own: taken where a client's would be, refused where it would be.
#[test]
fn the_test_helpers_proposals_are_judged_as_any_members() {
    use crate::mimi::test_proposals::{member_proposes, Proposes};
    let (alice, bob, _) = three_member_room();
    let taken = |proposes: Proposes| {
        let proposal = member_proposes(bob.state.clone(), bob.bundle.clone(), proposes).unwrap();
        mimi_process_proposal_app_data(alice.state.clone(), alice.bundle.clone(), proposal).is_ok()
    };
    assert!(taken(Proposes::RemovalOf(1)), "his own leaf");
    assert!(taken(Proposes::OwnRenewal));
    assert!(taken(Proposes::ComponentUpdate(LIST, b"-bob".to_vec())));
    assert!(!taken(Proposes::RemovalOf(0)), "Alice's leaf");
}

/// Carol proposes to remove Bob's leaf. It is taken where the caller's room lets her, and by nobody else's word.
///
/// Revert check: take it without asking (PLANT-REMOVE-NOT-VETTED); ask about the wrong one of the two
/// (PLANT-REMOVE-VETTED-THE-WRONG-WAY).
#[test]
fn a_remove_of_another_users_leaf_is_the_callers_to_vet() {
    use crate::mimi::test_proposals::{member_proposes, Proposes};
    let (alice, _bob, carol) = three_member_room();
    let removal = member_proposes(carol.state, carol.bundle, Proposes::RemovalOf(1)).unwrap();
    let process = |may_remove: &dyn Fn(u32, u32) -> bool| {
        mimi_process_proposal_app_data_vetting(
            alice.state.clone(),
            alice.bundle.clone(),
            removal.clone(),
            may_remove,
        )
    };
    assert!(process(&|_, _| false).is_err(), "PLANT-REMOVE-NOT-VETTED");
    process(&|proposer, removed| (proposer, removed) == (2, 1))
        .expect("PLANT-REMOVE-VETTED-THE-WRONG-WAY: Carol, of Bob's leaf");
}

/// Nobody sits at leaf 3 of a room of three, and leaf 9 lies outside its tree. No commit could be made with such a Remove
/// held, so it is refused before the caller is asked.
///
/// Revert check: take the caller's word for it (PLANT-REMOVE-OF-NOBODY-HELD).
#[test]
fn a_remove_of_a_leaf_where_nobody_is_is_refused_whatever_the_caller_says() {
    use crate::mimi::test_proposals::{member_proposes, Proposes};
    let (alice, _bob, carol) = three_member_room();
    for leaf in [3, 9] {
        let removal = member_proposes(
            carol.state.clone(),
            carol.bundle.clone(),
            Proposes::RemovalOf(leaf),
        )
        .unwrap();
        let refused = mimi_process_proposal_app_data_vetting(
            alice.state.clone(),
            alice.bundle.clone(),
            removal,
            &|_, _| true,
        )
        .expect_err("PLANT-REMOVE-OF-NOBODY-HELD");
        assert!(
            refused.to_string().contains("a leaf where nobody is"),
            "PLANT-REMOVE-OF-NOBODY-HELD: {refused}"
        );
    }
}
