//! The controller: for every entry the `mls-didwebvh` controller can write, this one writes the same bytes; it also
//! writes a portable first entry, a later entry that moves a portable DID to another host, and a later entry that
//! changes `alsoKnownAs`, each of which the reader accepts; it refuses to move a DID that is not portable, to set
//! `portable` after the first entry, and an entry signed by an update key pre-rotation has used.

use ed25519_dalek::SigningKey;
use mls_didwebvh::controller as reference;
use serde_json::Value;

use super::*;

const T1: &str = "2026-11-28T10:00:00Z";
const T2: &str = "2026-11-28T10:00:01Z";
const T3: &str = "2026-11-28T10:00:02Z";
const ALICE: &str = "mimi://example.com/u/alice";

/// The Ed25519 public key whose RFC 8032 private key is `[seed; 32]`: a device key a log can authorize.
fn device(seed: u8) -> PublicKey {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn key(seed: u8) -> UpdateKey {
    UpdateKey::from_seed(&[seed; 32])
}

fn reference_key(seed: u8) -> reference::UpdateKey {
    reference::UpdateKey::from_seed(&[seed; 32])
}

fn reference_parameters(parameters: &Parameters) -> reference::Parameters {
    reference::Parameters {
        update_keys: parameters.update_keys.clone(),
        next_key_hashes: parameters.next_key_hashes.clone(),
    }
}

fn text(log: &[u8]) -> String {
    String::from_utf8(log.to_vec()).unwrap()
}

fn first_parameters(log: &DidLog) -> Value {
    let first: Value = serde_json::from_str(text(&log.did_log()).lines().next().unwrap()).unwrap();
    first["parameters"].clone()
}

#[test]
fn an_update_key_is_the_reference_controllers_update_key() {
    for seed in [1, 2, 200] {
        assert_eq!(key(seed).multikey(), reference_key(seed).multikey());
        assert_eq!(key(seed).key_hash(), reference_key(seed).key_hash());
    }
}

/// Inputs the reference controller can write: first entries with and without pre-rotation, with and without
/// `alsoKnownAs`, with one device or several.
fn first_entries() -> Vec<(Parameters, Vec<PublicKey>, Vec<String>)> {
    vec![
        (
            Parameters {
                update_keys: Some(vec![key(1).multikey()]),
                ..Parameters::default()
            },
            vec![device(10)],
            vec![],
        ),
        (
            Parameters {
                update_keys: Some(vec![key(1).multikey()]),
                next_key_hashes: Some(vec![key(2).key_hash()]),
                portable: false,
            },
            vec![device(10), device(11)],
            vec![ALICE.to_owned()],
        ),
        (
            Parameters {
                update_keys: Some(vec![key(1).multikey(), key(2).multikey()]),
                ..Parameters::default()
            },
            vec![device(10), device(11), device(12)],
            vec!["https://example.com/alice".to_owned(), ALICE.to_owned()],
        ),
    ]
}

#[test]
fn a_first_entry_the_reference_controller_can_write_is_written_byte_for_byte_as_it_writes_it() {
    for (i, (parameters, devices, also_known_as)) in first_entries().into_iter().enumerate() {
        let theirs = reference::DidLog::create_also_known_as(
            "example.com",
            "alice",
            T1,
            &reference_parameters(&parameters),
            &reference_key(1),
            &devices,
            &also_known_as,
        )
        .unwrap();
        let ours = DidLog::create_also_known_as(
            "example.com",
            "alice",
            T1,
            &parameters,
            &key(1),
            &devices,
            &also_known_as,
        )
        .ok()
        .map(|log| text(&log.did_log()));
        assert_eq!(
            ours,
            Some(text(&theirs.did_log())),
            "PLANT-CONTROLLER-DIFFERENTIAL: first entry {i}"
        );
    }
}

#[test]
fn later_entries_the_reference_controller_can_write_are_written_byte_for_byte_as_it_writes_them() {
    let first = Parameters {
        update_keys: Some(vec![key(1).multikey()]),
        next_key_hashes: Some(vec![key(2).key_hash()]),
        portable: false,
    };
    let second = Parameters {
        update_keys: Some(vec![key(2).multikey()]),
        next_key_hashes: Some(vec![key(3).key_hash()]),
        portable: false,
    };
    let third = Parameters {
        update_keys: Some(vec![key(3).multikey()]),
        next_key_hashes: Some(vec![]),
        portable: false,
    };
    let also_known_as = vec![ALICE.to_owned()];
    let mut theirs = reference::DidLog::create_also_known_as(
        "example.com",
        "alice",
        T1,
        &reference_parameters(&first),
        &reference_key(1),
        &[device(10)],
        &also_known_as,
    )
    .unwrap();
    theirs
        .append(
            T2,
            &reference_parameters(&second),
            &reference_key(2),
            &[device(10), device(11)],
        )
        .unwrap();
    theirs
        .append(
            T3,
            &reference_parameters(&third),
            &reference_key(3),
            &[device(11)],
        )
        .unwrap();
    let ours = DidLog::create_also_known_as(
        "example.com",
        "alice",
        T1,
        &first,
        &key(1),
        &[device(10)],
        &also_known_as,
    )
    .and_then(|mut log| {
        log.append(T2, &second, &key(2), &[device(10), device(11)])?;
        log.append(T3, &third, &key(3), &[device(11)])?;
        Ok(log)
    })
    .ok()
    .map(|log| text(&log.did_log()));
    assert_eq!(
        ours,
        Some(text(&theirs.did_log())),
        "PLANT-CONTROLLER-DIFFERENTIAL: a three-entry log"
    );
    let theirs_prefix = theirs.prefix(2).unwrap();
    let ours_prefix = DidLog::create_also_known_as(
        "example.com",
        "alice",
        T1,
        &first,
        &key(1),
        &[device(10)],
        &also_known_as,
    )
    .and_then(|mut log| {
        log.append(T2, &second, &key(2), &[device(10), device(11)])?;
        log.append(T3, &third, &key(3), &[device(11)])?;
        Ok(log)
    })
    .unwrap()
    .prefix(2)
    .unwrap();
    assert_eq!(text(&ours_prefix.did_log()), text(&theirs_prefix.did_log()));
}

fn portable_log() -> DidLog {
    DidLog::create_also_known_as(
        "example.com",
        "alice",
        T1,
        &Parameters {
            update_keys: Some(vec![key(1).multikey()]),
            portable: true,
            ..Parameters::default()
        },
        &key(1),
        &[device(10)],
        &[ALICE.to_owned()],
    )
    .expect("PLANT-CONTROLLER-PORTABLE: a portable first entry is written")
}

#[test]
fn a_portable_first_entry_is_written_and_only_a_first_entry_can_set_it() {
    let mut log = portable_log();
    assert_eq!(
        first_parameters(&log)["portable"],
        Value::Bool(true),
        "PLANT-CONTROLLER-PORTABLE"
    );
    let refused = log.append(
        T2,
        &Parameters {
            portable: true,
            ..Parameters::default()
        },
        &key(1),
        &[device(10)],
    );
    assert_eq!(refused, Err(ControllerError::Portable));
    assert_eq!(
        log.verified().head_version_number(),
        1,
        "a refused entry leaves the log as it was"
    );
}

#[test]
fn a_portable_did_moves_to_another_host_and_keeps_its_scid() {
    let mut log = portable_log();
    let scid = log.verified().scid().to_owned();
    log.append_with(
        T2,
        &Parameters::default(),
        &key(1),
        &[device(10)],
        Some("other.example"),
        None,
    )
    .expect("PLANT-CONTROLLER-MOVE: a portable DID moves");
    assert_eq!(
        log.verified().head_did(),
        format!("did:webvh:{scid}:other.example:alice")
    );
    assert_eq!(log.verified().scid(), scid);
    let previous = format!("did:webvh:{scid}:example.com:alice");
    assert_eq!(
        log.verified().head_also_known_as(),
        vec![ALICE, previous.as_str()],
        "PLANT-CONTROLLER-MOVE-AKA: the moved document lists the DID it moved from"
    );
}

#[test]
fn a_did_that_is_not_portable_does_not_move() {
    let mut log = DidLog::create(
        "example.com",
        "alice",
        T1,
        &Parameters {
            update_keys: Some(vec![key(1).multikey()]),
            ..Parameters::default()
        },
        &key(1),
        &[device(10)],
    )
    .unwrap();
    assert!(matches!(
        log.append_with(
            T2,
            &Parameters::default(),
            &key(1),
            &[device(10)],
            Some("other.example"),
            None
        ),
        Err(ControllerError::Invalid(_))
    ));
    assert!(matches!(
        log.append_with(
            T2,
            &Parameters::default(),
            &key(1),
            &[device(10)],
            Some("bad host"),
            None
        ),
        Err(ControllerError::InvalidDid)
    ));
    assert_eq!(log.verified().head_version_number(), 1);
}

#[test]
fn a_later_entry_changes_also_known_as() {
    let mut log = portable_log();
    let renamed = ["mimi://example.com/u/alice2".to_owned()];
    log.append_with(
        T2,
        &Parameters::default(),
        &key(1),
        &[device(10)],
        None,
        Some(&renamed),
    )
    .expect("PLANT-CONTROLLER-RENAME: a rename is written");
    assert_eq!(
        log.verified().head_also_known_as(),
        vec!["mimi://example.com/u/alice2"]
    );
    log.append(T3, &Parameters::default(), &key(1), &[device(10)])
        .unwrap();
    assert_eq!(
        log.verified().head_also_known_as(),
        vec!["mimi://example.com/u/alice2"],
        "append keeps it"
    );
}

#[test]
fn an_unusable_domain_or_path_is_refused() {
    let parameters = Parameters {
        update_keys: Some(vec![key(1).multikey()]),
        ..Parameters::default()
    };
    for (domain, path) in [
        ("", "alice"),
        ("example.com", ""),
        ("exa mple.com", "alice"),
        ("example.com", "a/b"),
    ] {
        assert_eq!(
            DidLog::create(domain, path, T1, &parameters, &key(1), &[device(10)]).err(),
            Some(ControllerError::InvalidDid)
        );
    }
}

/// Under pre-rotation, an entry signed by the key that signed the one before it is refused.
#[test]
fn an_entry_signed_by_a_key_pre_rotation_has_used_is_refused() {
    let mut log = DidLog::create(
        "example.com",
        "alice",
        T1,
        &Parameters {
            update_keys: Some(vec![key(1).multikey()]),
            next_key_hashes: Some(vec![key(2).key_hash()]),
            portable: true,
        },
        &key(1),
        &[device(10)],
    )
    .unwrap();
    let reused = Parameters {
        update_keys: Some(vec![key(1).multikey()]),
        next_key_hashes: Some(vec![key(3).key_hash()]),
        portable: false,
    };
    assert!(
        matches!(
            log.append(T2, &reused, &key(1), &[device(10)]),
            Err(ControllerError::Invalid(_))
        ),
        "PLANT-CONTROLLER-PREROTATION: a used update key signs again"
    );
}

#[test]
fn an_update_key_does_not_show_its_private_key() {
    assert!(!format!("{:?}", key(1)).contains("signing: SigningKey"));
}

/// A public key's Multikey and pre-rotation hash are the ones the reference controller gives the update key it belongs
/// to, so a caller holding only public keys can compare them with a log's `updateKeys` and `nextKeyHashes`.
#[test]
fn a_public_key_hashes_as_the_reference_controller_hashes_its_update_key() {
    for seed in [1u8, 2, 77, 255] {
        let public = device(seed);
        assert_eq!(multikey_of(&public), reference_key(seed).multikey());
        assert_eq!(
            key_hash_of(&public),
            reference_key(seed).key_hash(),
            "PLANT-CONTROLLER-KEY-HASH-OF: a public key's pre-rotation hash differs from the reference's"
        );
        assert_eq!(key_hash_of(&public), key(seed).key_hash());
    }
}

/// A log read back from its `did.jsonl` bytes is the log that wrote them, entry for entry; bytes that are not a log, or
/// a log whose entries do not verify, are refused.
#[test]
fn a_log_reads_back_from_its_did_jsonl_bytes() {
    let mut log = DidLog::create(
        "example.com",
        "alice",
        T1,
        &Parameters {
            update_keys: Some(vec![key(1).multikey()]),
            next_key_hashes: Some(vec![key(2).key_hash()]),
            portable: true,
        },
        &key(1),
        &[device(10)],
    )
    .unwrap();
    log.append(
        T2,
        &Parameters {
            update_keys: Some(vec![key(2).multikey()]),
            next_key_hashes: Some(vec![key(3).key_hash()]),
            portable: false,
        },
        &key(2),
        &[device(10), device(11)],
    )
    .unwrap();
    let read = DidLog::from_did_log(&log.did_log()).unwrap();
    assert_eq!(read.lines(), log.lines());
    assert_eq!(read.lines().len(), 2);
    assert_eq!(read.verified().scid(), log.verified().scid());
    assert_eq!(read.did_log(), log.did_log());

    for not_a_log in [&b""[..], b"\n", b"\xff\n", b"{\"no\": \"newline\"}"] {
        assert_eq!(
            DidLog::from_did_log(not_a_log).err(),
            Some(ControllerError::NotALog),
            "{not_a_log:?}"
        );
    }
    // The second entry is changed, so a reader keeping the entries that do verify would still answer.
    let mut tampered = log.did_log();
    let second = tampered.iter().position(|b| *b == b'\n').unwrap() + 1;
    let at = second + tampered[second..].iter().position(|b| *b == b'a').unwrap();
    tampered[at] = b'b';
    assert!(
        matches!(
            DidLog::from_did_log(&tampered),
            Err(ControllerError::Invalid(_) | ControllerError::TooLong(_))
        ),
        "PLANT-CONTROLLER-FROM-DID-LOG: a log that does not verify was read back"
    );
    let first_only = DidLog::from_did_log(&log.prefix(1).unwrap().did_log()).unwrap();
    assert_eq!(first_only.lines(), &log.lines()[..1]);
}
