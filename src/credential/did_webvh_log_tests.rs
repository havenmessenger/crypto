//! A member identity's DID log: portable from its first entry, naming its `mimi:` URI there, with pre-rotation from the
//! start; its next update key is kept only sealed to its holders, and a later entry is taken only from a holder of that
//! key, under the context of the entry that committed to it.

use serde_json::Value;

use super::*;
use crate::credential::fixtures::device;
use crate::credential::{read, MemberCredential};
use crate::reader_seal::derive_reader_keypair;

const T1: &str = "2026-11-28T10:00:00Z";
const T2: &str = "2026-11-28T10:00:01Z";
const T3: &str = "2026-11-28T10:00:02Z";
const ALICE: &str = "mimi://example.com/u/alice";

fn first_parameters(line: &[u8]) -> Value {
    let text = String::from_utf8(line.to_vec()).unwrap();
    let first: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    first["parameters"].clone()
}

fn holders() -> (ReaderKeyPair, ReaderKeyPair, ReaderKeyPair) {
    let pair = |n: u8| derive_reader_keypair(&[n; 32], b"holder test").unwrap();
    (pair(1), pair(2), pair(9))
}

#[test]
fn a_member_log_is_portable_names_its_uri_and_seals_its_next_key_to_its_holders() {
    let (seed, phone, console) = holders();
    let (log, sealed) = create_member_log(
        "fleet.example",
        "alice",
        T1,
        &[device(10)],
        ALICE,
        &[seed.public, phone.public],
        &[console.public],
    )
    .unwrap();
    assert_eq!(
        first_parameters(&log.did_log())["portable"],
        Value::Bool(true)
    );
    let credential = crate::credential::fixtures::mls_credential(&log.credential().unwrap());
    let Some(MemberCredential::DidWebvh(member)) = read(&credential, &device(10)) else {
        panic!("the member log names its member");
    };
    assert_eq!(
        member.mimi_uri(),
        Some(ALICE),
        "PLANT-MEMBER-URI: the mimi: URI from the first entry"
    );
    assert!(log.verified().head_did().contains(":fleet.example:alice"));
    assert!(
        !log.verified().head_next_key_hashes().is_empty(),
        "PLANT-MEMBER-PREROTATION: pre-rotation from the first entry"
    );
    assert_eq!(sealed.holders(), vec![seed.public, phone.public]);
    assert!(
        matches!(
            create_member_log(
                "fleet.example",
                "alice",
                T1,
                &[device(10)],
                ALICE,
                &[seed.public, console.public],
                &[console.public]
            ),
            Err(MemberLogError::Seal(HolderSealError::ExcludedHolder))
        ),
        "PLANT-MEMBER-EXCLUDED: the rotating console among the holders"
    );
}

#[test]
fn a_holder_appends_the_next_entry_and_seals_a_fresh_next_key() {
    let (seed, phone, console) = holders();
    let (log, sealed) = create_member_log(
        "fleet.example",
        "alice",
        T1,
        &[device(10)],
        ALICE,
        &[seed.public],
        &[console.public],
    )
    .unwrap();
    let (log2, sealed2) = append_member_entry(
        &log,
        &sealed,
        &seed,
        T2,
        &[device(10), device(11)],
        &[ALICE.to_owned()],
        &[seed.public, phone.public],
        &[console.public],
    )
    .expect("PLANT-MEMBER-PREROTATION: the holder of the committed key appends");
    assert_eq!(log2.verified().head_version_number(), 2);
    assert_eq!(log2.verified().scid(), log.verified().scid());
    assert!(log2.verified().authorizes(&device(11)));
    let (log3, _) = append_member_entry(
        &log2,
        &sealed2,
        &phone,
        T3,
        &[device(11)],
        &[ALICE.to_owned()],
        &[seed.public],
        &[console.public],
    )
    .unwrap();
    assert_eq!(log3.verified().head_version_number(), 3);
    assert!(
        matches!(
            append_member_entry(
                &log2,
                &sealed,
                &seed,
                T3,
                &[device(10)],
                &[ALICE.to_owned()],
                &[seed.public],
                &[]
            ),
            Err(MemberLogError::Seal(_))
        ),
        "PLANT-MEMBER-STALE: the first entry's sealed key does not open for the second entry"
    );
    assert!(matches!(
        append_member_entry(
            &log,
            &sealed,
            &console,
            T2,
            &[device(10)],
            &[ALICE.to_owned()],
            &[seed.public],
            &[]
        ),
        Err(MemberLogError::Seal(HolderSealError::NotAHolder))
    ));
}

#[test]
fn a_sealed_key_from_another_log_is_refused() {
    let (seed, _, console) = holders();
    let (alice, _) = create_member_log(
        "fleet.example",
        "alice",
        T1,
        &[device(10)],
        ALICE,
        &[seed.public],
        &[console.public],
    )
    .unwrap();
    let (_, bobs) = create_member_log(
        "fleet.example",
        "bob",
        T1,
        &[device(20)],
        "mimi://example.com/u/bob",
        &[seed.public],
        &[console.public],
    )
    .unwrap();
    assert!(
        matches!(
            append_member_entry(
                &alice,
                &bobs,
                &seed,
                T2,
                &[device(10)],
                &[ALICE.to_owned()],
                &[seed.public],
                &[]
            ),
            Err(MemberLogError::Seal(_))
        ),
        "PLANT-MEMBER-CONTEXT: another log's sealed key"
    );
}
