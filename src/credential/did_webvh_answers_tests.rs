//! The shared answers to the `did_webvh` vectors (`tests/vectors/didwebvh/answers.txt`): this crate's reader and group
//! rules must give exactly the answers the file records, the same file a MIMI hub's tests hold its own reader to. Two
//! readers that disagree on one credential split a room (draft-atwood-mls-didwebvh-credential §Deterministic
//! Validation), so any change in an answer, here or there, fails the reader that moved.
//!
//! The file has one line per case, tab-separated, `-` for none:
//!
//! - `log`/`dif` name, `verified` or `refused`, SCID, `mimi:` URI, authorized keys (hex, comma-separated, sorted);
//! - `binding` log, signature key, `bound` or `unbound`;
//! - `successor` old, new, the credential's own rule, the MIMI rule (`yes` or `no`);
//! - `successor-uri` the same, for the renewals in `uri_successors.json`, whose logs name a `mimi:` URI;
//! - `commit`/`join` name, `accepted` or `refused:` the rule broken.
//!
//! Regenerate it with `cargo test --features did-webvh -- --ignored regenerate_did_webvh_answers`, only when every
//! changed line is understood, and copy it to the other repository with its SHA-256.

use std::fmt::Write as _;

use mls_didwebvh::{CodePoints, DidWebvhCredential, DidWebvhHeads};
use openmls::prelude::{Credential, CredentialType};
use serde_json::Value;

use super::{verify_log, DidWebvhMember};
use crate::credential::{is_valid_mimi_successor, is_valid_successor, read, MemberCredential};
use crate::mimi::didwebvh_rules::{commit_on_records, did_webvh_leaves, join_on_records};

const ANSWERS: &str = "tests/vectors/didwebvh/answers.txt";
const URI_CASES: &str = "tests/vectors/didwebvh/uri_successors.json";

/// Renewals whose logs name a `mimi:` URI, which the vectors' logs never do: kept, renamed, named for the first time,
/// dropped. Written once by the crate's test fixtures (the `mls-didwebvh` controller, fixed seeds and times) and
/// committed, so every reader answers from the same bytes.
fn uri_cases() -> Vec<(&'static str, Credential, [u8; 32], Credential, [u8; 32])> {
    use crate::credential::fixtures::{append_naming, appended, device, log, of};
    const ALICE: &str = "mimi://example.com/u/alice";
    let named = log("alice", 1, &[device(10)], &[ALICE]);
    let unnamed = log("alice", 1, &[device(10)], &[]);
    vec![
        (
            "uri-kept",
            of(&named),
            device(10),
            of(&appended(&named, 1, &[device(10), device(11)])),
            device(11),
        ),
        (
            "uri-renamed",
            of(&named),
            device(10),
            append_naming(&named, 1, &[device(10)], &["mimi://example.com/u/alice2"]),
            device(10),
        ),
        (
            "uri-first-named",
            of(&unnamed),
            device(10),
            append_naming(&unnamed, 1, &[device(10)], &[ALICE]),
            device(10),
        ),
        (
            "uri-dropped",
            of(&named),
            device(10),
            append_naming(&named, 1, &[device(10)], &[]),
            device(10),
        ),
    ]
}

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

fn credential_of(vectors: &Value, log: &str) -> Credential {
    let entry = vectors["logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == log)
        .unwrap_or_else(|| panic!("no log {log}"));
    did_webvh(hex::decode(text(entry, "credential_tls")).unwrap())
}

fn yes(answer: bool) -> &'static str {
    if answer {
        "yes"
    } else {
        "no"
    }
}

/// A verified log's answer: SCID, `mimi:` URI and authorized keys.
fn log_answer(credential: &Credential) -> String {
    verify_log(credential).map_or_else(
        || "refused\t-\t-\t-".to_owned(),
        |log| {
            let keys: Vec<String> = log.authorized_keys().iter().map(hex::encode).collect();
            let member = DidWebvhMember { log };
            format!(
                "verified\t{}\t{}\t{}",
                member.scid(),
                member.mimi_uri().unwrap_or("-"),
                if keys.is_empty() {
                    "-".to_owned()
                } else {
                    keys.join(",")
                }
            )
        },
    )
}

/// The draft's name for the rule a refusal's words name: the vectors' own vocabulary.
fn rule_token(words: &str) -> &'static str {
    [
        ("authorize its key", "key-not-in-head"),
        ("Expected Heads", "newest-lacks-reference"),
        ("Record matches", "extension-mismatch"),
        ("Consistency", "consistency"),
        ("Authorization", "unauthorized"),
        ("has no entry", "missing-entry"),
        ("newer than", "newer-than-recorded"),
        ("authorized_keys do not match", "keys-mismatch"),
    ]
    .into_iter()
    .find(|(needle, _)| words.contains(needle))
    .map_or("other", |(_, token)| token)
}

fn verdict(answer: Result<(), &str>) -> String {
    answer.map_or_else(
        |words| format!("refused:{}", rule_token(words)),
        |()| "accepted".to_owned(),
    )
}

fn record(v: &Value) -> DidWebvhHeads {
    DidWebvhHeads::decode(&hex::decode(text(v, "tls")).unwrap()).unwrap()
}

fn leaves_of(vectors: &Value, v: &Value) -> Vec<(Credential, Vec<u8>)> {
    v["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|leaf| {
            (
                credential_of(vectors, text(leaf, "log")),
                hex::decode(text(leaf, "signature_key")).unwrap(),
            )
        })
        .collect()
}

/// This crate's answers to every case, in the file's form.
fn answers() -> String {
    let vectors = vectors();
    let mut out = String::from(
        "# Answers to tests/vectors/didwebvh, one line per case; see its PROVENANCE.\n",
    );
    for entry in vectors["logs"].as_array().unwrap() {
        let credential = did_webvh(hex::decode(text(entry, "credential_tls")).unwrap());
        writeln!(
            out,
            "log\t{}\t{}",
            text(entry, "name"),
            log_answer(&credential)
        )
        .unwrap();
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/didwebvh/dif");
    let mut scenarios: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    scenarios.sort();
    for scenario in scenarios {
        let name = scenario.file_name().unwrap().to_string_lossy().into_owned();
        let log = std::fs::read(scenario.join("did.jsonl")).unwrap();
        let witness = std::fs::read(scenario.join("did-witness.json")).unwrap_or_default();
        let credential = did_webvh(
            DidWebvhCredential::new(log, witness)
                .unwrap()
                .encode()
                .unwrap(),
        );
        writeln!(out, "dif\t{name}\t{}", log_answer(&credential)).unwrap();
    }
    for v in vectors["binding"].as_array().unwrap() {
        let leaf = &v["leaf"];
        let key = text(leaf, "signature_key");
        let bound = matches!(
            read(
                &credential_of(&vectors, text(leaf, "log")),
                &hex::decode(key).unwrap()
            ),
            Some(MemberCredential::DidWebvh(_))
        );
        writeln!(
            out,
            "binding\t{}\t{key}\t{}",
            text(leaf, "log"),
            if bound { "bound" } else { "unbound" }
        )
        .unwrap();
    }
    for v in vectors["successor"].as_array().unwrap() {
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
        let (old_key, new_key) = (key(&old), key(&new));
        writeln!(
            out,
            "successor\t{}\t{}\tcredential:{}\tmimi:{}",
            text(v, "old"),
            text(v, "new"),
            yes(is_valid_successor(&old, &old_key, &new, &new_key)),
            yes(is_valid_mimi_successor(&old, &old_key, &new, &new_key)),
        )
        .unwrap();
    }
    let cases: Value = serde_json::from_str(include_str!(
        "../../tests/vectors/didwebvh/uri_successors.json"
    ))
    .unwrap();
    for case in cases.as_array().unwrap() {
        let part = |field: &str| hex::decode(text(case, field)).unwrap();
        let (old, new) = (
            did_webvh(part("old_credential_tls")),
            did_webvh(part("new_credential_tls")),
        );
        let (old_key, new_key) = (part("old_signature_key"), part("new_signature_key"));
        writeln!(
            out,
            "successor-uri\t{}\tcredential:{}\tmimi:{}",
            text(case, "name"),
            yes(is_valid_successor(&old, &old_key, &new, &new_key)),
            yes(is_valid_mimi_successor(&old, &old_key, &new, &new_key)),
        )
        .unwrap();
    }
    for v in vectors["commits"].as_array().unwrap() {
        let leaves = leaves_of(&vectors, v);
        let answer =
            did_webvh_leaves(leaves.iter().map(|(c, k)| (c, k.as_slice()))).and_then(|leaves| {
                commit_on_records(
                    Some(&record(&v["previous"])),
                    Some(&record(&v["resulting"])),
                    &leaves,
                )
            });
        writeln!(out, "commit\t{}\t{}", text(v, "name"), verdict(answer)).unwrap();
    }
    for v in vectors["joins"].as_array().unwrap() {
        let leaves = leaves_of(&vectors, v);
        let answer = did_webvh_leaves(leaves.iter().map(|(c, k)| (c, k.as_slice())))
            .and_then(|leaves| join_on_records(Some(&record(&v["heads"])), &leaves));
        writeln!(out, "join\t{}\t{}", text(v, "name"), verdict(answer)).unwrap();
    }
    out
}

#[test]
fn this_crates_answers_are_the_shared_answers() {
    let ours = answers();
    let shared = include_str!("../../tests/vectors/didwebvh/answers.txt");
    if ours != shared {
        let first = ours
            .lines()
            .zip(shared.lines())
            .find(|(a, b)| a != b)
            .map_or_else(
                || "the files differ in length".to_owned(),
                |(a, b)| format!("ours: {a}\nshared: {b}"),
            );
        panic!("PLANT-ANSWERS: this crate's answers differ from the shared answers:\n{first}");
    }
}

#[test]
#[ignore = "writes the shared URI renewal cases"]
fn regenerate_did_webvh_uri_cases() {
    let cases: Vec<Value> = uri_cases()
        .into_iter()
        .map(|(name, old, old_key, new, new_key)| {
            serde_json::json!({
                "name": name,
                "old_credential_tls": hex::encode(old.serialized_content()),
                "old_signature_key": hex::encode(old_key),
                "new_credential_tls": hex::encode(new.serialized_content()),
                "new_signature_key": hex::encode(new_key),
            })
        })
        .collect();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(URI_CASES);
    std::fs::write(path, serde_json::to_string_pretty(&cases).unwrap() + "\n").unwrap();
}

#[test]
#[ignore = "writes the shared answers file"]
fn regenerate_did_webvh_answers() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(ANSWERS);
    std::fs::write(path, answers()).unwrap();
}
