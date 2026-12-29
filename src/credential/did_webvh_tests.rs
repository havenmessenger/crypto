//! The `did_webvh` credential through the crate's reader and its three successor rules: a credential names its member
//! only for a key its log authorizes. Every rule refuses a different SCID, a fork, a step back, and a key the new log
//! does not authorize. On the `mimi:` URI, the credential rule compares nothing; the fleet rule takes a first name and
//! a kept one and refuses a changed or dropped one; the MIMI rule takes only a kept one.

use mls_didwebvh::CodePoints;
use openmls::prelude::{BasicCredential, Credential, CredentialType};

use super::fixtures::{append_naming, appended, device, log, of};
use crate::credential::{
    is_same_user, is_valid_fleet_successor, is_valid_mimi_successor, is_valid_successor, read,
    DidWebvhType, MemberCredential, SuccessorRule,
};

const ALICE: &str = "mimi://example.com/u/alice";

fn member(credential: &Credential, key: &[u8]) -> super::DidWebvhMember {
    match read(credential, key) {
        Some(MemberCredential::DidWebvh(member)) => member,
        other => panic!("not a did_webvh member: {other:?}"),
    }
}

#[test]
fn a_did_webvh_credential_names_its_scid_and_uri_for_an_authorized_key() {
    let alice = log("alice", 1, &[device(10), device(11)], &[ALICE]);
    let credential = of(&alice);
    for key in [device(10), device(11)] {
        let member = member(&credential, &key);
        assert_eq!(member.scid(), alice.verified().scid());
        assert_eq!(member.mimi_uri(), Some(ALICE));
        assert_eq!(member.head_version_number(), 1);
        assert_eq!(member.authorized_keys(), {
            let mut keys = vec![device(10), device(11)];
            keys.sort_unstable();
            keys
        });
    }
}

#[test]
fn a_did_webvh_credential_names_no_member_for_a_key_its_log_does_not_authorize() {
    let credential = of(&log("alice", 1, &[device(10)], &[ALICE]));
    assert_eq!(
        read(&credential, &device(12)),
        None,
        "PLANT-BINDING: an unauthorized key"
    );
    assert_eq!(read(&credential, &[]), None);
    assert_eq!(read(&credential, &device(10)[..31]), None);
}

#[test]
fn a_did_webvh_credential_whose_content_does_not_verify_names_no_member() {
    let alice = of(&log("alice", 1, &[device(10)], &[ALICE]));
    let mut broken = alice.serialized_content().to_vec();
    let last = broken.len() - 10;
    broken[last] ^= 1;
    let broken = Credential::new(alice.credential_type(), broken);
    assert_eq!(read(&broken, &device(10)), None);
    let empty = Credential::new(alice.credential_type(), Vec::new());
    assert_eq!(read(&empty, &device(10)), None);
}

/// The two numbers, as text: a leaf carries them on the wire, so neither may move with a dependency's default.
#[test]
fn a_did_webvh_credential_is_read_under_both_types_and_under_no_other() {
    assert_eq!(DidWebvhType::ALL.map(DidWebvhType::code), [0x0008, 0xF013]);
    let alice = of(&log("alice", 1, &[device(10)], &[ALICE]));
    let (content, key) = (alice.serialized_content(), device(10));
    for known in DidWebvhType::ALL {
        assert_eq!(DidWebvhType::of(known.code()), Some(known));
        let credential = Credential::new(known.into(), content.to_vec());
        assert!(
            matches!(read(&credential, &key), Some(MemberCredential::DidWebvh(_))),
            "PLANT-READ-BOTH-TYPES: {known:?}"
        );
    }
    for other in [0x0000, 0x0002, 0x0007, 0x0009, 0xF012, 0xF014] {
        assert_eq!(DidWebvhType::of(other), None);
        let credential = Credential::new(CredentialType::Other(other), content.to_vec());
        assert_eq!(read(&credential, &key), None, "{other:#06x}");
    }
}

#[test]
fn a_did_webvh_log_under_a_basic_type_is_read_as_basic_bytes_and_never_as_a_log() {
    let alice = of(&log("alice", 1, &[device(10)], &[ALICE]));
    let as_basic: Credential = BasicCredential::new(alice.serialized_content().to_vec()).into();
    assert!(matches!(
        read(&as_basic, &device(10)),
        Some(MemberCredential::Basic { .. })
    ));
    assert!(!is_valid_successor(
        &alice,
        &device(10),
        &as_basic,
        &device(10)
    ));
    assert!(!is_valid_successor(
        &as_basic,
        &device(10),
        &alice,
        &device(10)
    ));
}

#[test]
fn the_mimi_uri_is_the_one_mimi_entry_of_also_known_as() {
    let uri = |also_known_as: &[&str]| {
        let credential = of(&log("alice", 1, &[device(10)], also_known_as));
        member(&credential, &device(10))
            .mimi_uri()
            .map(str::to_owned)
    };
    assert_eq!(uri(&[]), None);
    assert_eq!(uri(&["https://example.com/alice"]), None);
    assert_eq!(
        uri(&["https://example.com/alice", ALICE]),
        Some(ALICE.to_owned())
    );
    assert_eq!(
        uri(&["MIMI://example.com/u/alice"]),
        Some("MIMI://example.com/u/alice".to_owned())
    );
    assert_eq!(
        uri(&[ALICE, "mimi://example.com/u/alice2"]),
        None,
        "two mimi: entries name no user"
    );
}

/// Under every rule, a leaf keeps the type of its credential: with the same log and with a longer one, in both directions.
#[test]
fn no_rule_lets_a_renewal_change_the_credentials_type() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let v2 = appended(&v1, 1, &[device(10)]);
    let under = |log: &mls_didwebvh::controller::DidLog, known: DidWebvhType| {
        Credential::new(known.into(), of(log).serialized_content().to_vec())
    };
    for before in DidWebvhType::ALL {
        for after in DidWebvhType::ALL {
            for newer in [&v1, &v2] {
                assert_eq!(
                    rules(
                        &under(&v1, before),
                        &device(10),
                        &under(newer, after),
                        &device(10)
                    ),
                    [before == after; 3],
                    "PLANT-SUCCESSOR-TYPE: {before:?} to {after:?}"
                );
            }
        }
    }
}

/// The three rules' answers for a renewal from `old` (with `old_key`) to `new` (with `new_key`): the credential rule,
/// the fleet rule, the MIMI rule.
fn rules(old: &Credential, old_key: &[u8], new: &Credential, new_key: &[u8]) -> [bool; 3] {
    let answers = [
        is_valid_successor(old, old_key, new, new_key),
        is_valid_fleet_successor(old, old_key, new, new_key),
        is_valid_mimi_successor(old, old_key, new, new_key),
    ];
    let parts = [
        SuccessorRule::Credential,
        SuccessorRule::Fleet,
        SuccessorRule::Mimi,
    ]
    .map(|rule| {
        crate::credential::is_valid_successor_under_parts(
            rule,
            u16::from(old.credential_type()),
            old.serialized_content(),
            old_key,
            u16::from(new.credential_type()),
            new.serialized_content(),
            new_key,
        )
    });
    assert_eq!(
        parts, answers,
        "PLANT-SUCCESSOR-PARTS: the rules given credentials as parts"
    );
    answers
}

const ALL: [bool; 3] = [true, true, true];
const NONE: [bool; 3] = [false, false, false];
/// The credential rule takes it; the fleet and MIMI rules refuse it.
const CREDENTIAL_ONLY: [bool; 3] = [true, false, false];
/// The credential and fleet rules take it; the MIMI rule refuses it.
const NOT_MIMI: [bool; 3] = [true, true, false];

#[test]
fn a_renewal_that_keeps_the_scid_extends_the_log_and_keeps_the_uri_succeeds_by_every_rule() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let v2 = appended(&v1, 1, &[device(10), device(11)]);
    assert_eq!(
        rules(&of(&v1), &device(10), &of(&v2), &device(11)),
        ALL,
        "a new key the new log authorizes"
    );
    assert_eq!(
        rules(&of(&v1), &device(10), &of(&v2), &device(10)),
        ALL,
        "the same key"
    );
    assert_eq!(
        rules(&of(&v1), &device(10), &of(&v1), &device(10)),
        ALL,
        "the same log"
    );
    let more = append_naming(&v1, 1, &[device(10)], &["https://example.com/alice", ALICE]);
    assert_eq!(
        rules(&of(&v1), &device(10), &more, &device(10)),
        ALL,
        "another alsoKnownAs entry, the same URI"
    );
}

#[test]
fn a_renewal_with_a_key_the_new_log_does_not_authorize_succeeds_by_no_rule() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let v2 = appended(&v1, 1, &[device(11)]);
    assert_eq!(
        rules(&of(&v1), &device(10), &of(&v2), &device(10)),
        NONE,
        "PLANT-BINDING: the new log no longer authorizes the old key"
    );
    assert_eq!(rules(&of(&v1), &device(10), &of(&v2), &device(12)), NONE);
}

#[test]
fn a_credential_of_another_scid_naming_the_same_uri_succeeds_by_no_rule() {
    let alice = log("alice", 1, &[device(10)], &[ALICE]);
    let impostor = log("alice", 2, &[device(10)], &[ALICE]);
    assert_ne!(alice.verified().scid(), impostor.verified().scid());
    assert_eq!(
        rules(&of(&alice), &device(10), &of(&impostor), &device(10)),
        NONE,
        "PLANT-SCID: another log naming the same user"
    );
}

#[test]
fn a_fork_or_a_step_back_succeeds_by_no_rule() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let v2 = appended(&v1, 1, &[device(10), device(11)]);
    let v2b = appended(&v1, 1, &[device(10), device(12)]);
    assert_eq!(v2.verified().scid(), v2b.verified().scid());
    assert_eq!(
        rules(&of(&v2), &device(10), &of(&v2b), &device(10)),
        NONE,
        "PLANT-SCID: a fork"
    );
    assert_eq!(
        rules(&of(&v2), &device(10), &of(&v1), &device(10)),
        NONE,
        "PLANT-SCID: a step back"
    );
}

#[test]
fn a_renewal_that_changes_or_drops_the_uri_succeeds_by_the_credential_rule_alone() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let renamed = append_naming(&v1, 1, &[device(10)], &["mimi://example.com/u/alice2"]);
    let draft = mls_didwebvh::rules::is_valid_successor(
        member(&of(&v1), &device(10)).log(),
        member(&renamed, &device(10)).log(),
    );
    assert!(draft, "the draft's own rule takes the renamed log");
    assert_eq!(
        rules(&of(&v1), &device(10), &renamed, &device(10)),
        CREDENTIAL_ONLY,
        "PLANT-URI-RENAME: a renamed user"
    );
    let dropped = append_naming(&v1, 1, &[device(10)], &[]);
    assert_eq!(
        rules(&of(&v1), &device(10), &dropped, &device(10)),
        CREDENTIAL_ONLY,
        "PLANT-URI-DROP: a URI dropped"
    );
}

#[test]
fn a_renewal_from_a_credential_that_names_no_uri_is_no_mimi_successor() {
    let v1 = log("alice", 1, &[device(10)], &[]);
    let v2 = appended(&v1, 1, &[device(10)]);
    assert_eq!(
        rules(&of(&v1), &device(10), &of(&v2), &device(10)),
        NOT_MIMI,
        "PLANT-URI-UNNAMED: a log naming no MIMI user, renewed"
    );
    let named = append_naming(&v1, 1, &[device(10)], &[ALICE]);
    assert_eq!(
        rules(&of(&v1), &device(10), &named, &device(10)),
        NOT_MIMI,
        "PLANT-URI-FIRST-NAME: a URI named for the first time"
    );
}

#[test]
fn a_did_webvh_credential_succeeds_no_basic_credential_and_none_succeeds_it() {
    let alice = of(&log("alice", 1, &[device(10)], &[ALICE]));
    let basic: Credential = BasicCredential::new(ALICE.as_bytes().to_vec()).into();
    assert_eq!(rules(&basic, &device(10), &alice, &device(10)), NONE);
    assert_eq!(rules(&alice, &device(10), &basic, &device(10)), NONE);
    let unread = Credential::new(
        CredentialType::Other(0xF0F0),
        alice.serialized_content().to_vec(),
    );
    assert_eq!(rules(&alice, &device(10), &unread, &device(10)), NONE);
}

/// A `did_webvh` credential given as its type code and content reads as the credential itself does.
#[test]
fn a_did_webvh_credential_given_as_its_parts_reads_as_the_credential() {
    let credential = of(&log("alice", 1, &[device(10)], &[ALICE]));
    let code = CodePoints::DEFAULT.credential_type();
    assert_eq!(
        crate::credential::read_parts(code, credential.serialized_content(), &device(10)),
        read(&credential, &device(10)),
        "PLANT-READ-PARTS-DIDWEBVH"
    );
    assert!(
        crate::credential::read_parts(code, credential.serialized_content(), &device(10)).is_some()
    );
    assert_eq!(
        crate::credential::read_parts(code, credential.serialized_content(), &device(12)),
        None
    );
}

/// Two devices of one user hold logs of different length, and either names the other; a renamed user, another SCID, a key
/// the log does not authorize and a Basic credential of the same name are somebody else's.
///
/// Revert check: ask whether one leaf may follow the other, and the device with the newer log can't take the older one out
/// (PLANT-SAME-USER-BY-SUCCESSION).
#[test]
fn two_devices_are_one_users_whichever_log_is_longer() {
    let older = log("alice", 1, &[device(10), device(11)], &[ALICE]);
    let newer = appended(&older, 1, &[device(10), device(11)]);
    let (older, newer) = (of(&older), of(&newer));
    assert!(is_same_user(&older, &device(10), &newer, &device(11)));
    assert!(
        is_same_user(&newer, &device(11), &older, &device(10)),
        "PLANT-SAME-USER-BY-SUCCESSION: the newer log does not have to lead to the older one"
    );
    let renamed = append_naming(
        &log("alice", 1, &[device(10), device(11)], &[ALICE]),
        1,
        &[device(10), device(11)],
        &["mimi://example.com/u/mallory"],
    );
    assert!(
        !is_same_user(&older, &device(10), &renamed, &device(11)),
        "another URI"
    );
    let bob = of(&log("bob", 2, &[device(20)], &[ALICE]));
    assert!(
        !is_same_user(&older, &device(10), &bob, &device(20)),
        "another SCID"
    );
    assert!(
        !is_same_user(&older, &device(10), &newer, &device(12)),
        "a key its log doesn't name"
    );
    let basic: Credential = BasicCredential::new(ALICE.as_bytes().to_vec()).into();
    assert!(
        !is_same_user(&older, &device(10), &basic, &device(10)),
        "one of each kind"
    );
}
