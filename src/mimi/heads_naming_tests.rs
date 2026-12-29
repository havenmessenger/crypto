use super::*;
use crate::credential::DidWebvhType;
use crate::mimi::app_components::{component_ids, APP_COMPONENTS};
use crate::mimi::didwebvh_rules::heads_component;
use crate::mimi::{complete_welcome, prepare_welcome_retirement};
use crate::mls::member_leaf::tests::{member_named, now};
use crate::mls::CommitAcceptance;
use ed25519_dalek::SigningKey;

pub(super) fn keep(
    _: u16,
    before: Option<&[u8]>,
    _: &[Change<'_>],
) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(before.map(<[u8]>::to_vec))
}

/// A Basic identity: its bundle and one KeyPackage.
pub(super) fn basic(name: &str) -> (Vec<u8>, Vec<u8>) {
    let (_, key_package, bundle) =
        mimi_generate_identity_app_data(format!("mimi://hub.example/u/{name}"), now()).unwrap();
    (bundle, key_package)
}

/// A `did_webvh` member: its bundle and one KeyPackage.
fn member(name: &str, seed: u8) -> (Vec<u8>, Vec<u8>) {
    let (_, member, _, _) = member_named(name, &SigningKey::from_bytes(&[seed; 32]));
    let (member, mut packages) =
        mimi_add_member_key_packages(member, 1, false, now(), DidWebvhType::Suggested).unwrap();
    (member, packages.remove(0))
}

/// `pending` installed as the room's hub accepted it.
fn confirm(mut pending: PendingCommit, canonical: &[u8]) -> Vec<u8> {
    pending.bind_submission(b"submission").unwrap();
    let acceptance = CommitAcceptance::new(
        pending.group_id(),
        pending.predecessor_epoch(),
        pending.commit(),
        b"submission",
    );
    pending
        .confirm(canonical, &acceptance)
        .expect("the accepted commit installs")
        .into_bytes()
        .to_vec()
}

pub(super) fn join(welcome: &[u8], bundle: Vec<u8>) -> Vec<u8> {
    let prepared =
        prepare_welcome_retirement(welcome.to_vec(), bundle, Vec::new(), String::new()).unwrap();
    complete_welcome(prepared).expect("the joiner gets in").0
}

/// `state` after `committer` adds `key_package`: the committer's state, the commit and the Welcome.
pub(super) fn add(
    state: &[u8],
    committer: &[u8],
    key_package: Vec<u8>,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let pending = mimi_commit_app_data_pending(
        state.to_vec(),
        committer.to_vec(),
        vec![key_package],
        Vec::new(),
        Vec::new(),
        &keep,
        Vec::new(),
    )
    .expect("the add is made");
    let commit = pending.commit().to_vec();
    let welcome = pending.welcome().unwrap().to_vec();
    (confirm(pending, state), commit, welcome)
}

fn named(state: &[u8]) -> Vec<u16> {
    mimi_app_data_value(state, APP_COMPONENTS)
        .unwrap()
        .as_deref()
        .and_then(component_ids)
        .unwrap_or_default()
}

/// A room of Basic members, founded naming no heads record: Ana's and Ben's states and bundles.
fn basic_room() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let (ana, _) = basic("ana");
    let (ben, ben_package) = basic("ben");
    let room = mimi_create_group_app_data("room".into(), ana.clone(), Vec::new()).unwrap();
    let (ana_state, _, welcome) = add(&room, &ana, ben_package);
    let ben_state = join(&welcome, ben.clone());
    (ana_state, ana, ben_state, ben)
}

/// The Commit that adds the first `did_webvh` member to a room that does not name the heads record names it in the
/// room's `app_components`, the complete list with the record added, beside the record holding the member's head. The
/// committer, a member taking the Commit and the added member all hold the same room. A second `did_webvh` member's
/// add leaves `app_components` as it is. Revert check: leave out the `app_components` update and the Commit is refused
/// by the rules the room's hub also applies.
#[test]
fn the_first_did_webvh_add_names_the_heads_record_in_the_same_commit() {
    let heads = heads_component();
    let (ana_state, ana, ben_state, ben) = basic_room();
    let before = named(&ana_state);
    assert!(!before.contains(&heads));

    let (cal, cal_package) = member("cal", 21);
    let (ana_state, commit, welcome) = add(&ana_state, &ana, cal_package);
    let mut expected = before.clone();
    expected.push(heads);
    expected.sort_unstable();
    assert_eq!(
        named(&ana_state),
        expected,
        "PLANT-STEP7-NAMES-HEADS: the room's app_components is its list with the heads record added"
    );
    assert!(mimi_app_data_value(&ana_state, heads).unwrap().is_some());
    let (ben_state, _) = mimi_process_commit_app_data(ben_state, ben, commit, &keep)
        .expect("a Basic member takes the Commit");
    let cal_state = join(&welcome, cal);
    for state in [&ben_state, &cal_state] {
        assert_eq!(named(state), named(&ana_state));
        assert_eq!(
            mimi_app_data_value(state, heads).unwrap(),
            mimi_app_data_value(&ana_state, heads).unwrap()
        );
    }

    let (_, dee_package) = member("dee", 22);
    let (ana_after, _, _) = add(&ana_state, &ana, dee_package);
    assert_eq!(
        named(&ana_after),
        named(&ana_state),
        "a second did_webvh member's add leaves app_components as it is"
    );
    assert_ne!(
        mimi_app_data_value(&ana_after, heads).unwrap(),
        mimi_app_data_value(&ana_state, heads).unwrap(),
        "the record takes the second member's head"
    );
}

/// A Basic member's add in a room that names no heads record leaves its `app_components` as it is.
#[test]
fn a_basic_add_leaves_app_components_as_it_is() {
    let (ana_state, ana, _, _) = basic_room();
    let (_, eve_package) = basic("eve");
    let (after, _, _) = add(&ana_state, &ana, eve_package);
    assert_eq!(named(&after), named(&ana_state));
    assert!(!named(&after).contains(&heads_component()));
}

/// A room holding a leaf made before Basic leaves listed the heads record cannot name it, since every leaf must list
/// what the room names: the first `did_webvh` add is refused before it is sent, naming the leaf.
#[test]
fn a_leaf_that_does_not_list_the_heads_record_refuses_the_first_did_webvh_add() {
    BASIC_LEAVES_BEFORE_HEADS.with(|old| old.set(true));
    let (ana_state, ana, _, _) = basic_room();
    BASIC_LEAVES_BEFORE_HEADS.with(|old| old.set(false));
    let (_, cal_package) = member("cal", 23);
    let refused = mimi_commit_app_data_pending(
        ana_state,
        ana,
        vec![cal_package],
        Vec::new(),
        Vec::new(),
        &keep,
        Vec::new(),
    )
    .expect_err("the add is refused");
    assert!(
        refused
            .to_string()
            .contains("does not list the did_webvh_heads component"),
        "PLANT-STEP7-LEAF-LISTS: {refused}"
    );
}
