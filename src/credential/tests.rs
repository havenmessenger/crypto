//! The credential reader and successor rule for every build: a Basic credential names its identity bytes whatever key
//! it is read with, and succeeds exactly the Basic credentials with the same bytes; a credential of a type the crate
//! does not read names no member and succeeds nothing, not even a copy of itself.

use openmls::prelude::{BasicCredential, Credential, CredentialType};

use super::{
    is_same_user, is_valid_fleet_successor, is_valid_mimi_successor, is_valid_successor, read,
    MemberCredential,
};

/// Two leaves are one user's by the same identity bytes and type, whatever keys they sign with; a type the crate does not
/// read is nobody's, a copy of itself included.
#[test]
fn basic_leaves_are_one_users_by_their_identity_bytes() {
    let alice = basic(b"alice");
    assert!(is_same_user(&alice, &[1; 32], &basic(b"alice"), &[2; 32]));
    assert!(!is_same_user(&alice, &[1; 32], &basic(b"alicf"), &[1; 32]));
    let other = unread(b"alice");
    assert!(!is_same_user(&alice, &[1; 32], &other, &[1; 32]));
    assert!(!is_same_user(&other, &[1; 32], &other, &[1; 32]));
}

fn basic(identity: &[u8]) -> Credential {
    BasicCredential::new(identity.to_vec()).into()
}

/// A credential type no build of this crate reads.
fn unread(content: &[u8]) -> Credential {
    Credential::new(CredentialType::Other(0xF0F0), content.to_vec())
}

#[test]
fn a_basic_credential_names_its_identity_bytes_for_any_key() {
    for key in [&[][..], &[1; 32][..], &[2; 7][..]] {
        assert_eq!(
            read(&basic(b"alice"), key),
            Some(MemberCredential::Basic {
                identity: b"alice".to_vec()
            })
        );
    }
}

#[test]
fn a_basic_credential_succeeds_one_with_the_same_identity_bytes_whatever_the_keys() {
    assert!(is_valid_successor(
        &basic(b"alice"),
        &[1; 32],
        &basic(b"alice"),
        &[1; 32]
    ));
    assert!(
        is_valid_successor(&basic(b"alice"), &[1; 32], &basic(b"alice"), &[2; 32]),
        "a signing-key rotation keeps the member"
    );
    assert!(is_valid_successor(
        &basic(b""),
        &[1; 32],
        &basic(b""),
        &[2; 32]
    ));
}

#[test]
fn a_basic_credential_with_other_identity_bytes_is_no_successor() {
    assert!(!is_valid_successor(
        &basic(b"alice"),
        &[1; 32],
        &basic(b"mallory"),
        &[1; 32]
    ));
    assert!(!is_valid_successor(
        &basic(b"alice"),
        &[1; 32],
        &basic(b"alice "),
        &[1; 32]
    ));
    assert!(!is_valid_successor(
        &basic(b"alice"),
        &[1; 32],
        &basic(b"ALICE"),
        &[1; 32]
    ));
    assert!(!is_valid_successor(
        &basic(b"alice"),
        &[1; 32],
        &basic(b""),
        &[1; 32]
    ));
}

#[test]
fn a_credential_of_a_type_not_read_names_no_member_and_succeeds_nothing() {
    assert_eq!(read(&unread(b"alice"), &[1; 32]), None);
    assert!(!is_valid_successor(
        &unread(b"alice"),
        &[1; 32],
        &unread(b"alice"),
        &[1; 32]
    ));
    assert!(
        !is_valid_successor(&basic(b"alice"), &[1; 32], &unread(b"alice"), &[1; 32]),
        "the same bytes under another type are not the same member"
    );
    assert!(!is_valid_successor(
        &unread(b"alice"),
        &[1; 32],
        &basic(b"alice"),
        &[1; 32]
    ));
}

/// Without the `did-webvh` feature, the `did_webvh` credential type is a type the crate does not read.
#[cfg(not(feature = "did-webvh"))]
#[test]
fn without_the_feature_a_did_webvh_credential_names_no_member() {
    let credential = Credential::new(CredentialType::Other(0x0008), b"alice".to_vec());
    assert_eq!(read(&credential, &[1; 32]), None);
    assert!(!is_valid_successor(
        &credential,
        &[1; 32],
        &credential,
        &[1; 32]
    ));
}

/// For Basic credentials the three rules are one: the same identity bytes.
#[test]
fn the_fleet_and_mimi_rules_answer_as_the_credential_rule_for_basic_credentials() {
    let cases: [(&[u8], &[u8]); 5] = [
        (b"alice", b"alice"),
        (b"alice", b"mallory"),
        (b"alice", b"ALICE"),
        (b"", b""),
        (
            b"mimi://example.com/u/alice",
            b"mimi://example.com/u/alice2",
        ),
    ];
    for (before, after) in cases {
        let expected = before == after;
        let (old, new) = (basic(before), basic(after));
        assert_eq!(is_valid_successor(&old, &[1; 32], &new, &[2; 32]), expected);
        assert_eq!(
            is_valid_fleet_successor(&old, &[1; 32], &new, &[2; 32]),
            expected
        );
        assert_eq!(
            is_valid_mimi_successor(&old, &[1; 32], &new, &[2; 32]),
            expected
        );
    }
}

/// A credential given as its type code and content reads as the credential itself does.
#[test]
fn a_basic_successor_given_as_parts_is_the_same_rule() {
    use super::{is_valid_successor_under_parts as parts, SuccessorRule};
    for rule in [
        SuccessorRule::Credential,
        SuccessorRule::Fleet,
        SuccessorRule::Mimi,
    ] {
        assert!(
            parts(rule, 1, b"alice", &[1; 32], 1, b"alice", &[2; 32]),
            "a key rotation keeps the member"
        );
        assert!(
            !parts(rule, 1, b"alice", &[1; 32], 1, b"alicf", &[1; 32]),
            "PLANT-SUCCESSOR-PARTS-BASIC"
        );
        assert!(
            !parts(rule, 1, b"alice", &[1; 32], 0xF0F0, b"alice", &[1; 32]),
            "a type not read"
        );
    }
}

#[test]
fn a_credential_given_as_its_parts_reads_as_the_credential() {
    assert_eq!(
        super::read_parts(1, b"alice", &[1; 32]),
        read(&basic(b"alice"), &[1; 32]),
        "PLANT-READ-PARTS: Basic by its code"
    );
    assert_eq!(
        super::read_parts(0xF0F0, b"alice", &[1; 32]),
        None,
        "a type not read names no member"
    );
}
