//! The reference implementation's interop vectors and a DIF did:webvh test-suite subset (`tests/vectors/didwebvh/`, see
//! its PROVENANCE), read through this crate's own reader: a log through `verify_log`, a leaf's binding through `read`,
//! and a renewal through `is_valid_successor` (which must answer as the draft's rule) and
//! `is_valid_mimi_successor`. The vectors' expected outcomes are the generator's, written from the
//! draft's text; none is produced by this crate or by mls-didwebvh. A MIMI hub reading the same files through its own
//! reader must reach the same outcomes.

use mls_didwebvh::{CodePoints, DidWebvhCredential};
use openmls::prelude::{Credential, CredentialType};
use serde_json::Value;

use super::verify_log;
use crate::credential::{is_valid_mimi_successor, is_valid_successor, read, MemberCredential};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/didwebvh/vectors.json")).unwrap()
}

fn text<'a>(v: &'a Value, field: &str) -> &'a str {
    v[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} in {v}"))
}

fn did_webvh(content: Vec<u8>) -> Credential {
    Credential::new(
        CredentialType::Other(CodePoints::DEFAULT.credential_type()),
        content,
    )
}

/// The MLS credential carrying a vector log's `credential_tls`, under the `did_webvh` type read by default.
fn credential_of(vectors: &Value, log: &str) -> Credential {
    let entry = vectors["logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == log)
        .unwrap_or_else(|| panic!("no log {log}"));
    did_webvh(hex::decode(text(entry, "credential_tls")).unwrap())
}

/// Every log vector: a valid one verifies with its SCID, versions and authorized keys; an invalid one does not.
#[test]
fn the_log_vectors_verify_as_the_draft_says() {
    let vectors = vectors();
    let mut checked = 0;
    for entry in vectors["logs"].as_array().unwrap() {
        let name = text(entry, "name");
        let credential = did_webvh(hex::decode(text(entry, "credential_tls")).unwrap());
        let log = verify_log(&credential);
        if entry["valid"] == true {
            let log = log.unwrap_or_else(|| panic!("{name}: a valid log did not verify"));
            assert_eq!(log.scid(), text(entry, "scid"), "{name}");
            let versions: Vec<&str> = entry["version_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(log.version_ids(), versions.as_slice(), "{name}");
            let keys: Vec<Vec<u8>> = log.authorized_keys().iter().map(|k| k.to_vec()).collect();
            let expected: Vec<Vec<u8>> = entry["authorized_keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| hex::decode(k.as_str().unwrap()).unwrap())
                .collect();
            assert_eq!(keys, expected, "{name}");
        } else {
            assert!(log.is_none(), "{name}: an invalid log verified");
        }
        checked += 1;
    }
    assert!(checked >= 30, "only {checked} log vectors");
}

/// Every binding vector through `read`: a leaf names its member exactly when the vector says the binding holds.
#[test]
fn the_binding_vectors_hold() {
    let vectors = vectors();
    let mut checked = 0;
    for v in vectors["binding"].as_array().unwrap() {
        let leaf = &v["leaf"];
        let credential = credential_of(&vectors, text(leaf, "log"));
        let bound = matches!(
            read(
                &credential,
                &hex::decode(text(leaf, "signature_key")).unwrap()
            ),
            Some(MemberCredential::DidWebvh(_))
        );
        assert_eq!(
            bound,
            v["valid"] == true,
            "PLANT-VECTORS-BINDING: {}",
            v["note"]
        );
        checked += 1;
    }
    assert!(checked >= 4, "only {checked} binding vectors");
}

/// Every successor vector the crate refuses when the vector does; one it takes needs the same `mimi:` URI besides (the
/// crate's rule is stricter than the draft's, see `is_valid_successor`).
#[test]
fn the_successor_vectors_hold() {
    let vectors = vectors();
    let mut checked = 0;
    for v in vectors["successor"].as_array().unwrap() {
        let note = &v["note"];
        let (old, new) = (
            credential_of(&vectors, text(v, "old")),
            credential_of(&vectors, text(v, "new")),
        );
        let key = |credential: &Credential| {
            verify_log(credential)
                .and_then(|log| log.authorized_keys().iter().next().copied())
                .map(|key| key.to_vec())
                .unwrap_or_default()
        };
        let (old_log, new_log) = (verify_log(&old).unwrap(), verify_log(&new).unwrap());
        let draft = v["valid"] == true;
        assert_eq!(
            mls_didwebvh::rules::is_valid_successor(&old_log, &new_log),
            draft,
            "{note}: the draft's rule"
        );
        let (old_key, new_key) = (key(&old), key(&new));
        assert_eq!(
            is_valid_successor(&old, &old_key, &new, &new_key),
            draft,
            "PLANT-VECTORS-SUCCESSOR: {note}: the credential rule is the draft's"
        );
        let mimi = is_valid_mimi_successor(&old, &old_key, &new, &new_key);
        if mimi {
            assert!(draft, "{note}: a MIMI successor the draft's rule refuses");
        }
        if draft && !mimi {
            let uri = |credential: &Credential| match read(credential, &key(credential)) {
                Some(MemberCredential::DidWebvh(member)) => member.mimi_uri().map(str::to_owned),
                _ => None,
            };
            let (before, after) = (uri(&old), uri(&new));
            assert!(
                before.is_none() || before != after,
                "{note}: the MIMI rule refused a successor the draft takes, and not by the URI rule"
            );
        }
        checked += 1;
    }
    assert!(checked >= 5, "only {checked} successor vectors");
}

/// The DIF test-suite subset through `verify_log`. Every positive scenario verifies but `deactivate`, a valid did:webvh
/// v1.0 log that ends deactivated, which the draft refuses on purpose (§Log Verification: "After every entry has been
/// processed, the active value of the `deactivated` parameter MUST be false"). Every negative scenario is refused.
#[test]
fn the_dif_logs_verify_as_the_draft_says() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/didwebvh/dif");
    let mut positive = 0;
    let mut negative = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let scenario = entry.unwrap().path();
        let name = scenario.file_name().unwrap().to_string_lossy().into_owned();
        let log = std::fs::read(scenario.join("did.jsonl")).unwrap();
        let witness = std::fs::read(scenario.join("did-witness.json")).unwrap_or_default();
        let content = DidWebvhCredential::new(log, witness).unwrap();
        let verified = verify_log(&did_webvh(content.encode().unwrap())).is_some();
        let why = mls_didwebvh::verify_credential(&content).err();
        if name == "deactivate" {
            assert!(!verified, "deactivate: a deactivated log verified");
            assert_eq!(why, Some(mls_didwebvh::LogError::Deactivated), "deactivate");
        } else if name.starts_with("negative-") {
            assert!(!verified, "{name}: refused by the draft, verified here");
            negative += 1;
        } else {
            assert!(verified, "{name}: a valid log did not verify: {why:?}");
            positive += 1;
        }
    }
    assert!(
        positive >= 12 && negative >= 15,
        "{positive} positive, {negative} negative"
    );
}

/// Every log vector, under each binding vector's key and each log's own authorized keys, reads the same through
/// `read_parts` as through `read`.
#[test]
fn every_vector_reads_the_same_given_as_its_parts() {
    let vectors = vectors();
    let code = CodePoints::DEFAULT.credential_type();
    let mut checked = 0;
    let mut keys: Vec<Vec<u8>> = vectors["binding"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| hex::decode(text(&v["leaf"], "signature_key")).unwrap())
        .collect();
    keys.push(vec![0; 32]);
    for entry in vectors["logs"].as_array().unwrap() {
        let content = hex::decode(text(entry, "credential_tls")).unwrap();
        let credential = did_webvh(content.clone());
        let own: Vec<Vec<u8>> = verify_log(&credential)
            .map(|log| log.authorized_keys().iter().map(|k| k.to_vec()).collect())
            .unwrap_or_default();
        for key in keys.iter().chain(own.iter()) {
            assert_eq!(
                crate::credential::read_parts(code, &content, key),
                read(&credential, key),
                "PLANT-READ-PARTS-VECTORS: {}",
                text(entry, "name")
            );
            checked += 1;
        }
    }
    assert!(checked >= 100, "only {checked} reads compared");
}
