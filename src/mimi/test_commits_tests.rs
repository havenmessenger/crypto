//! What a member sees of a Commit that names an external sender: MLS takes it, and the group's view shows it.

use super::test_commits::commit_naming_an_external_sender;
use super::view::mimi_group_view;
use super::{
    mimi_add_member_commit, mimi_create_group, mls_process_commit_appsync,
    prepare_welcome_retirement,
};

/// The `external_senders` extension type (RFC 9420 §17.3).
const EXTERNAL_SENDERS: u16 = 5;

fn person(name: &str) -> (Vec<u8>, Vec<u8>) {
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let (_, package, bundle) =
        crate::identity::generate_identity(format!("{name}@outsider.test"), now).unwrap();
    (package, bundle)
}

/// A member takes a Commit that names an external sender: nothing in MLS refuses it, so a consumer whose rooms take none
/// compares the group's extensions before and after.
#[test]
fn a_commit_can_bring_an_external_sender_into_a_group() {
    let (_, alice) = person("alice");
    let (bob_package, bob) = person("bob");
    let group = mimi_create_group("outsider-room".into(), alice.clone()).unwrap();
    let (alice_state, welcome, _) =
        mimi_add_member_commit(group, alice.clone(), bob_package).unwrap();
    let prepared =
        prepare_welcome_retirement(welcome, bob.clone(), Vec::new(), String::new()).unwrap();
    let (bob_state, bob) = super::complete_welcome(prepared).unwrap();
    let names = |state: &[u8]| {
        mimi_group_view(state)
            .unwrap()
            .context_extension_types
            .contains(&EXTERNAL_SENDERS)
    };
    assert!(!names(&bob_state), "no external sender yet");
    let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key();
    let (alice_next, commit) = commit_naming_an_external_sender(
        alice_state,
        alice,
        key.to_bytes().to_vec(),
        "outsider@outsider.test".into(),
    )
    .unwrap();
    let (bob_next, _, _) =
        mls_process_commit_appsync(bob_state, bob, commit).expect("MLS takes the Commit");
    assert!(names(&alice_next) && names(&bob_next));
    assert_eq!(
        mimi_group_view(&bob_next).unwrap().epoch,
        mimi_group_view(&alice_next).unwrap().epoch
    );
}
