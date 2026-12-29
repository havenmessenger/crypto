//! The `did_webvh` group rules, read through this crate's own code: the reference implementation's commit and join
//! vectors through the records-level rules; the record's resolution; and app data rooms whose members carry
//! `did_webvh` credentials, through the crate's receive, send and join functions. A Commit that adds a member without
//! the record's update, adds a device its SCID's recorded head no longer authorizes, or carries a fork of a recorded
//! log is refused by a receiver, and the crate does not send one; a join into a room whose record lacks a member's
//! SCID is refused.

use mls_didwebvh::controller::DidLog;
use mls_didwebvh::{CodePoints, DidWebvhHead, DidWebvhHeads};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde_json::Value;
use tls_codec::{Deserialize as _, Serialize as _};

use super::{
    check_joined, commit_on_records, component_ids, did_webvh_leaves, heads_component,
    heads_update_versions, join_on_records, resolve_heads, APP_COMPONENTS,
};
use crate::credential::fixtures::{appended, device, log, of};
use crate::mimi::app_data::{mimi_commit_app_data_bundle, mimi_process_commit_app_data, Change};
use crate::mls::commit_refusal::{CommitRefusal, CommitRefusalReason};
use crate::mls::{GroupState, IdentityBundle, MlsSigner};

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn text<'a>(v: &'a Value, field: &str) -> &'a str {
    v[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} in {v}"))
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors/didwebvh/vectors.json")).unwrap()
}

fn did_webvh_type() -> CredentialType {
    CredentialType::Other(CodePoints::DEFAULT.credential_type())
}

/// The MLS credential carrying a vector log's `credential_tls`.
fn vector_credential(vectors: &Value, log: &str) -> Credential {
    let entry = vectors["logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == log)
        .unwrap_or_else(|| panic!("no log {log}"));
    Credential::new(did_webvh_type(), hex(text(entry, "credential_tls")))
}

/// A vector's leaves: each `(credential, signature key)`.
fn vector_leaves(vectors: &Value, v: &Value) -> Vec<(Credential, Vec<u8>)> {
    v["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|leaf| {
            (
                vector_credential(vectors, text(leaf, "log")),
                hex(text(leaf, "signature_key")),
            )
        })
        .collect()
}

fn vector_record(v: &Value) -> DidWebvhHeads {
    DidWebvhHeads::decode(&hex(text(v, "tls"))).unwrap()
}

/// The words of the crate's refusal for a rule the vectors name.
fn says(reason: &str) -> &'static str {
    match reason {
        "key-not-in-head" => "authorize its key",
        "newest-lacks-reference" => "Expected Heads",
        "extension-mismatch" => "Record matches",
        "missing-reference" | "fork" => "Consistency",
        "unauthorized" => "Authorization",
        "missing-entry" => "has no entry",
        "newer-than-recorded" => "newer than",
        "keys-mismatch" => "authorized_keys do not match",
        other => panic!("a reason the vectors did not have: {other}"),
    }
}

/// Every Commit vector through the crate's leaves and rules: a valid one passes; an invalid one is refused for the rule
/// the vector names.
#[test]
fn the_commit_vectors_get_the_drafts_answers() {
    let vectors = vectors();
    let mut checked = 0;
    for v in vectors["commits"].as_array().unwrap() {
        let name = text(v, "name");
        let leaves = vector_leaves(&vectors, v);
        let answer =
            did_webvh_leaves(leaves.iter().map(|(c, k)| (c, k.as_slice()))).and_then(|leaves| {
                commit_on_records(
                    Some(&vector_record(&v["previous"])),
                    Some(&vector_record(&v["resulting"])),
                    &leaves,
                )
            });
        if v["valid"] == true {
            assert_eq!(answer, Ok(()), "{name}");
        } else {
            let reason = says(text(v, "reason"));
            assert!(
                answer.is_err_and(|why| why.contains(reason)),
                "PLANT-VECTORS-COMMIT: {name}: the vector says {}",
                text(v, "reason")
            );
        }
        checked += 1;
    }
    assert!(checked >= 15, "only {checked} commit vectors");
}

/// Every join vector through the crate's leaves and the rules a joiner checks.
#[test]
fn the_join_vectors_get_the_drafts_answers() {
    let vectors = vectors();
    let mut checked = 0;
    for v in vectors["joins"].as_array().unwrap() {
        let name = text(v, "name");
        let leaves = vector_leaves(&vectors, v);
        let answer = did_webvh_leaves(leaves.iter().map(|(c, k)| (c, k.as_slice())))
            .and_then(|leaves| join_on_records(Some(&vector_record(&v["heads"])), &leaves));
        if v["valid"] == true {
            assert_eq!(answer, Ok(()), "{name}");
        } else {
            let why = answer.expect_err(name);
            if let Some(reason) = v["reason"].as_str() {
                assert!(
                    why.contains(says(reason)),
                    "PLANT-VECTORS-JOIN: {name}: refused for {why:?}, the vector says {reason}"
                );
            }
        }
        checked += 1;
    }
    assert!(checked >= 8, "only {checked} join vectors");
}

fn head(log: &DidLog) -> DidWebvhHead {
    DidWebvhHead::from_log(log.verified())
}

fn record_of(heads: &[DidWebvhHead]) -> DidWebvhHeads {
    let mut record = DidWebvhHeads::new();
    for head in heads {
        record.insert(head.clone());
    }
    record
}

#[test]
fn the_record_takes_each_updates_entries_and_refuses_a_removal_or_an_unsorted_update() {
    let alice = log("alice", 1, &[device(10)], &["mimi://example.com/u/alice"]);
    let alice2 = appended(&alice, 1, &[device(10), device(11)]);
    let bob = log("bob", 2, &[device(20)], &["mimi://example.com/u/bob"]);
    let before = record_of(&[head(&alice)]).encode().unwrap();
    let update = record_of(&[head(&alice2), head(&bob)]).encode().unwrap();
    let after = resolve_heads(Some(&before), &[Change::Update(&update)]).unwrap();
    assert_eq!(
        DidWebvhHeads::decode(&after).unwrap(),
        record_of(&[head(&alice2), head(&bob)])
    );
    let from_none = resolve_heads(None, &[Change::Update(&update)]).unwrap();
    assert_eq!(from_none, after);
    assert!(
        resolve_heads(Some(&before), &[Change::Remove]).is_err(),
        "the record is never removed"
    );
    assert!(resolve_heads(Some(&before), &[Change::Update(b"\x01")]).is_err());
    assert!(resolve_heads(Some(b"\x05"), &[Change::Update(&update)]).is_err());
}

#[test]
fn app_components_reads_its_list_of_component_ids() {
    assert_eq!(
        component_ids(&[4, 0x00, 0x01, 0xf0, 0x13]),
        Some(vec![0x0001, 0xf013])
    );
    assert_eq!(component_ids(&[0]), Some(vec![]));
    assert_eq!(component_ids(&[3, 0, 1, 2]), None, "an odd length");
    assert_eq!(component_ids(&[4, 0, 1]), None, "short");
    assert_eq!(component_ids(&[]), None);
}

// An app data room of did_webvh members, built with the MLS implementation directly, then driven through the crate.

fn signer(seed: u8) -> MlsSigner {
    MlsSigner {
        key: zeroize::Zeroizing::new(vec![seed; 32]),
        scheme: SignatureScheme::ED25519,
    }
}

fn with_key(credential: Credential, seed: u8) -> CredentialWithKey {
    CredentialWithKey {
        credential,
        signature_key: device(seed).to_vec().into(),
    }
}

fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[SUITE]),
        Some(&[ExtensionType::AppDataDictionary]),
        Some(&[ProposalType::AppDataUpdate]),
        Some(&[CredentialType::Basic, did_webvh_type()]),
    )
}

fn heads() -> u16 {
    heads_component().unwrap()
}

/// An `app_components` value naming `ids`.
fn app_components(ids: &[u16]) -> Vec<u8> {
    let mut out = vec![u8::try_from(ids.len() * 2).unwrap()];
    for id in ids {
        out.extend_from_slice(&id.to_be_bytes());
    }
    out
}

struct Member {
    provider: OpenMlsRustCrypto,
    signer: MlsSigner,
    group: MlsGroup,
    seed: u8,
}

fn state_of(member: &Member) -> Vec<u8> {
    let storage_map = member
        .provider
        .storage()
        .values
        .read()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    serde_json::to_vec(&GroupState {
        group_id: member.group.group_id().as_slice().to_vec(),
        storage_map,
    })
    .unwrap()
}

/// The identity bundle of the member signing with `[seed; 32]`, for the crate's send functions.
fn bundle_of(
    seed: u8,
    key_package: Option<KeyPackageBundle>,
    provider: Option<&OpenMlsRustCrypto>,
) -> Vec<u8> {
    let storage_map = provider.map_or_else(Vec::new, |provider| {
        provider
            .storage()
            .values
            .read()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    });
    serde_json::to_vec(&IdentityBundle {
        key_package_bundle: key_package,
        key_package_bundles: Vec::new(),
        private_key: vec![seed; 32],
        signature_scheme: SignatureScheme::ED25519,
        public_key_bytes: device(seed).to_vec(),
        user_id: format!("seed-{seed}"),
        storage_map,
        member: None,
    })
    .unwrap()
}

/// A KeyPackage of the device `[seed; 32]` carrying `credential`, with its provider.
fn key_package(credential: Credential, seed: u8) -> (KeyPackageBundle, OpenMlsRustCrypto) {
    let provider = OpenMlsRustCrypto::default();
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(capabilities())
        .build(SUITE, &provider, &signer(seed), with_key(credential, seed))
        .unwrap();
    (bundle, provider)
}

fn key_package_bytes(bundle: &KeyPackageBundle) -> Vec<u8> {
    bundle.key_package().tls_serialize_detached().unwrap()
}

/// A room created by Alice (device 10, `alice_credential`) with `record` as its did_webvh_heads and app_components
/// naming it, which Bob (device 20, `bob_credential`) has joined: each one's view of it. Alice adds Bob directly, with
/// no update to the record, so `record` must already hold Bob's head for the room to keep the rules.
fn room(
    alice_credential: Credential,
    bob_credential: Credential,
    record: &DidWebvhHeads,
) -> (Member, Member) {
    room_naming(&[heads()], alice_credential, bob_credential, record)
}

/// [`room`], with `app_components` naming `components`.
fn room_naming(
    components: &[u16],
    alice_credential: Credential,
    bob_credential: Credential,
    record: &DidWebvhHeads,
) -> (Member, Member) {
    let alice_provider = OpenMlsRustCrypto::default();
    let alice_signer = signer(10);
    let mut dictionary = AppDataDictionary::new();
    dictionary.insert(APP_COMPONENTS, app_components(components));
    dictionary.insert(heads(), record.encode().unwrap());
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .capabilities(capabilities())
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .with_group_context_extensions(
            Extensions::from_vec(vec![
                Extension::AppDataDictionary(AppDataDictionaryExtension::new(dictionary)),
                Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                    &[ExtensionType::AppDataDictionary],
                    &[ProposalType::AppDataUpdate],
                    &[did_webvh_type()],
                )),
            ])
            .unwrap(),
        )
        .build();
    let mut alice_group = MlsGroup::new(
        &alice_provider,
        &alice_signer,
        &config,
        with_key(alice_credential, 10),
    )
    .unwrap();
    let (bob_package, bob_provider) = key_package(bob_credential, 20);
    let (_, welcome, _) = alice_group
        .add_members(
            &alice_provider,
            &alice_signer,
            &[bob_package.key_package().clone()],
        )
        .unwrap();
    alice_group.merge_pending_commit(&alice_provider).unwrap();
    let welcome =
        MlsMessageIn::tls_deserialize_exact(welcome.tls_serialize_detached().unwrap()).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = welcome.extract() else {
        panic!("a Welcome");
    };
    let join = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let bob_group = StagedWelcome::new_from_welcome(&bob_provider, &join, welcome, None)
        .unwrap()
        .into_group(&bob_provider)
        .unwrap();
    (
        Member {
            provider: alice_provider,
            signer: alice_signer,
            group: alice_group,
            seed: 10,
        },
        Member {
            provider: bob_provider,
            signer: signer(20),
            group: bob_group,
            seed: 20,
        },
    )
}

fn keep(_: u16, before: Option<&[u8]>, _: &[Change<'_>]) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(before.map(<[u8]>::to_vec))
}

fn reason(answer: &anyhow::Error) -> Option<CommitRefusalReason> {
    answer
        .downcast_ref::<CommitRefusal>()
        .map(CommitRefusal::reason)
}

/// Alice's Commit adding `added`, made with the MLS implementation directly, with no update to the record.
fn raw_add(alice: &mut Member, added: &KeyPackageBundle) -> Vec<u8> {
    let (commit, _, _) = alice
        .group
        .add_members(
            &alice.provider,
            &alice.signer,
            &[added.key_package().clone()],
        )
        .unwrap();
    commit.tls_serialize_detached().unwrap()
}

/// How Bob takes `commit`: `Ok` with the record after it, or the refusal.
fn bob_takes(bob: &Member, commit: Vec<u8>) -> anyhow::Result<DidWebvhHeads> {
    let (state, _) = mimi_process_commit_app_data(state_of(bob), Vec::new(), commit, &keep)?;
    let record = crate::mimi::app_data::mimi_app_data_value(&state, heads())?.unwrap();
    Ok(DidWebvhHeads::decode(&record).unwrap())
}

/// Alice adding `added` through the crate's send function.
fn crate_add(alice: &Member, added: &KeyPackageBundle) -> anyhow::Result<Vec<u8>> {
    mimi_commit_app_data_bundle(
        state_of(alice),
        bundle_of(alice.seed, None, None),
        vec![key_package_bytes(added)],
        Vec::new(),
        Vec::new(),
        &keep,
        Vec::new(),
    )
    .map(|bundle| bundle.pending.commit().to_vec())
}

fn alice_and_bob() -> (DidLog, DidLog, Member, Member) {
    let alice = log("alice", 1, &[device(10)], &["mimi://example.com/u/alice"]);
    let bob = log(
        "bob",
        2,
        &[device(20), device(21)],
        &["mimi://example.com/u/bob"],
    );
    let (a, b) = room(
        of(&alice),
        of(&bob),
        &record_of(&[head(&alice), head(&bob)]),
    );
    (alice, bob, a, b)
}

#[test]
fn the_crate_adds_a_did_webvh_member_with_the_records_update_and_a_receiver_takes_it() {
    let (alice, bob, alice_member, bob_member) = alice_and_bob();
    let carol = log("carol", 3, &[device(30)], &["mimi://example.com/u/carol"]);
    let (carol_package, _) = key_package(of(&carol), 30);
    let commit =
        crate_add(&alice_member, &carol_package).expect("PLANT-SEND-HEADS: the crate adds Carol");
    let record = bob_takes(&bob_member, commit).expect("Bob takes the commit");
    assert_eq!(
        record,
        record_of(&[head(&alice), head(&bob), head(&carol)]),
        "the record holds Carol's head"
    );
}

#[test]
fn a_callers_own_update_to_the_record_is_refused() {
    let (_, _, alice_member, _) = alice_and_bob();
    let carol = log("carol", 3, &[device(30)], &["mimi://example.com/u/carol"]);
    let (carol_package, _) = key_package(of(&carol), 30);
    let refused = mimi_commit_app_data_bundle(
        state_of(&alice_member),
        bundle_of(10, None, None),
        vec![key_package_bytes(&carol_package)],
        Vec::new(),
        vec![(heads(), record_of(&[head(&carol)]).encode().unwrap())],
        &keep,
        Vec::new(),
    );
    assert!(refused.is_err_and(|e| e.to_string().contains("set by the crate")));
}

#[test]
fn a_commit_adding_a_did_webvh_member_without_the_records_update_is_refused() {
    let (_, _, mut alice_member, bob_member) = alice_and_bob();
    let carol = log("carol", 3, &[device(30)], &["mimi://example.com/u/carol"]);
    let (carol_package, _) = key_package(of(&carol), 30);
    let commit = raw_add(&mut alice_member, &carol_package);
    let refused = bob_takes(&bob_member, commit).expect_err("PLANT-RECEIVE-RULES: Bob refuses");
    assert_eq!(
        reason(&refused),
        Some(CommitRefusalReason::Credential),
        "{refused:#}"
    );
    assert!(
        format!("{refused:#}").contains("Record matches"),
        "{refused:#}"
    );
}

/// A device its SCID's log has since removed, brought back with the old log, is refused by a receiver, and the crate
/// does not send it.
#[test]
fn a_device_the_recorded_head_no_longer_authorizes_is_neither_taken_nor_sent() {
    let alice = log("alice", 1, &[device(10)], &["mimi://example.com/u/alice"]);
    let bob_v1 = log(
        "bob",
        2,
        &[device(20), device(21)],
        &["mimi://example.com/u/bob"],
    );
    let bob_v2 = appended(&bob_v1, 2, &[device(20)]);
    let (mut alice_member, bob_member) = room(
        of(&alice),
        of(&bob_v2),
        &record_of(&[head(&alice), head(&bob_v2)]),
    );
    let (evicted, _) = key_package(of(&bob_v1), 21);
    let sent = crate_add(&alice_member, &evicted);
    assert!(
        sent.as_ref()
            .is_err_and(|e| format!("{e:#}").contains("Authorization")),
        "PLANT-SEND-CHECK: the crate sent it: {sent:?}"
    );
    let commit = raw_add(&mut alice_member, &evicted);
    let refused = bob_takes(&bob_member, commit)
        .expect_err("PLANT-RECEIVE-RULES: Bob refuses the evicted device");
    assert!(
        format!("{refused:#}").contains("Authorization"),
        "{refused:#}"
    );
}

/// A second device of an SCID carrying a fork of its recorded log is refused.
#[test]
fn a_device_carrying_a_fork_of_a_recorded_log_is_refused() {
    let alice_v1 = log("alice", 1, &[device(10)], &["mimi://example.com/u/alice"]);
    let alice_v2 = appended(&alice_v1, 1, &[device(10), device(11)]);
    let alice_v2b = appended(&alice_v1, 1, &[device(10), device(12)]);
    let bob = log("bob", 2, &[device(20)], &["mimi://example.com/u/bob"]);
    let (mut alice_member, bob_member) = room(
        of(&alice_v2),
        of(&bob),
        &record_of(&[head(&alice_v2), head(&bob)]),
    );
    let (forked, _) = key_package(of(&alice_v2b), 12);
    let commit = raw_add(&mut alice_member, &forked);
    let refused =
        bob_takes(&bob_member, commit).expect_err("PLANT-RECEIVE-RULES: Bob refuses the fork");
    assert!(
        format!("{refused:#}").contains("Consistency"),
        "{refused:#}"
    );
}

/// A room whose record lacks a member's SCID is refused by a joiner, directly and through the crate's join.
#[test]
fn a_join_into_a_room_whose_record_lacks_a_member_is_refused() {
    let alice = log("alice", 1, &[device(10)], &["mimi://example.com/u/alice"]);
    let bob = log("bob", 2, &[device(20)], &["mimi://example.com/u/bob"]);
    let (_, bob_member) = room(of(&alice), of(&bob), &record_of(&[head(&alice)]));
    let refused =
        check_joined(&bob_member.group).expect_err("PLANT-JOIN-RULES: Bob's join is refused");
    assert!(refused.contains("has no entry"), "{refused}");

    let (alice_member, _) = room(of(&alice), of(&bob), &record_of(&[head(&alice)]));
    let carol = log("carol", 3, &[device(30)], &["mimi://example.com/u/carol"]);
    let (carol_package, carol_provider) = key_package(of(&carol), 30);
    let mut alice_member = alice_member;
    let (_, welcome, _) = alice_member
        .group
        .add_members(
            &alice_member.provider,
            &alice_member.signer,
            &[carol_package.key_package().clone()],
        )
        .unwrap();
    let carol_bundle = bundle_of(30, Some(carol_package), Some(&carol_provider));
    let prepared = crate::mimi::prepare_welcome_retirement(
        welcome.tls_serialize_detached().unwrap(),
        carol_bundle,
        Vec::new(),
        String::new(),
    )
    .unwrap();
    let joined = crate::mimi::complete_welcome(prepared);
    assert!(
        matches!(&joined, Err(crate::mimi::MimiWelcomeError::Spent { reason, .. }) if reason.contains("has no entry")),
        "PLANT-JOIN-WIRED: Carol joined a room whose record lacks her and Bob"
    );
}

#[test]
fn a_join_into_a_room_that_keeps_the_rules_is_taken() {
    let (_, _, _, bob_member) = alice_and_bob();
    assert_eq!(check_joined(&bob_member.group), Ok(()));
}

#[test]
fn a_did_webvh_key_package_whose_log_does_not_authorize_its_key_is_not_added() {
    let (_, _, alice_member, _) = alice_and_bob();
    let carol = log("carol", 3, &[device(30)], &["mimi://example.com/u/carol"]);
    let (unbound, _) = key_package(of(&carol), 31);
    let refused = crate_add(&alice_member, &unbound);
    assert!(
        refused.is_err_and(
            |e| format!("{e:#}").contains("does not verify or authorize its leaf's key")
        ),
        "PLANT-KEYPACKAGE"
    );
}

#[test]
fn a_room_with_did_webvh_members_that_does_not_name_the_record_is_refused() {
    let alice = log("alice", 1, &[device(10)], &["mimi://example.com/u/alice"]);
    let bob = log("bob", 2, &[device(20)], &["mimi://example.com/u/bob"]);
    let (_, bob_member) = room_naming(
        &[],
        of(&alice),
        of(&bob),
        &record_of(&[head(&alice), head(&bob)]),
    );
    let refused =
        check_joined(&bob_member.group).expect_err("PLANT-CONTEXT: Bob's join is refused");
    assert!(refused.contains("app_components"), "{refused}");
}

// A group without an app data dictionary (the native lane's, or the MIMI lane's AppSync rooms) cannot name the
// did_webvh record, so it takes no did_webvh leaf: not by a Commit, not by a Welcome, and the crate adds none to it.

/// A group of Alice (device 10) and Bob (device 20), both Basic, with no app data dictionary, whose members' leaves
/// would support a did_webvh credential: each one's view of it.
fn appsync_room() -> (Member, Member) {
    let basic =
        |name: &str| -> Credential { BasicCredential::new(name.as_bytes().to_vec()).into() };
    let alice_provider = OpenMlsRustCrypto::default();
    let alice_signer = signer(10);
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .capabilities(capabilities())
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut alice_group = MlsGroup::new(
        &alice_provider,
        &alice_signer,
        &config,
        with_key(basic("alice"), 10),
    )
    .unwrap();
    let (bob_package, bob_provider) = key_package(basic("bob"), 20);
    let (_, welcome, _) = alice_group
        .add_members(
            &alice_provider,
            &alice_signer,
            &[bob_package.key_package().clone()],
        )
        .unwrap();
    alice_group.merge_pending_commit(&alice_provider).unwrap();
    let welcome =
        MlsMessageIn::tls_deserialize_exact(welcome.tls_serialize_detached().unwrap()).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = welcome.extract() else {
        panic!("a Welcome");
    };
    let join = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let bob_group = StagedWelcome::new_from_welcome(&bob_provider, &join, welcome, None)
        .unwrap()
        .into_group(&bob_provider)
        .unwrap();
    (
        Member {
            provider: alice_provider,
            signer: alice_signer,
            group: alice_group,
            seed: 10,
        },
        Member {
            provider: bob_provider,
            signer: signer(20),
            group: bob_group,
            seed: 20,
        },
    )
}

fn carol() -> (KeyPackageBundle, OpenMlsRustCrypto) {
    key_package(
        of(&log(
            "carol",
            3,
            &[device(30)],
            &["mimi://example.com/u/carol"],
        )),
        30,
    )
}

fn words<T>(answer: anyhow::Result<T>) -> String {
    answer.err().map_or_else(String::new, |e| format!("{e:#}"))
}

#[test]
fn a_group_without_app_data_takes_no_commit_adding_a_did_webvh_member() {
    let (mut alice, bob) = appsync_room();
    let (carol, _) = carol();
    let commit = raw_add(&mut alice, &carol);
    for (path, refused) in [
        (
            "appsync",
            words(crate::mimi::mls_process_commit_appsync(
                state_of(&bob),
                Vec::new(),
                commit.clone(),
            )),
        ),
        (
            "native",
            words(crate::mls::groups::mls_process_commit(
                state_of(&bob),
                Vec::new(),
                commit.clone(),
            )),
        ),
    ] {
        assert!(
            refused.contains(super::NOT_AN_APP_DATA_ROOM),
            "PLANT-APPSYNC-ADD: {path}: {refused:?}"
        );
    }
}

#[test]
fn a_welcome_into_a_group_without_app_data_holding_a_did_webvh_member_is_refused() {
    let (mut alice, _) = appsync_room();
    let (carol, carol_provider) = carol();
    let (_, welcome, _) = alice
        .group
        .add_members(
            &alice.provider,
            &alice.signer,
            &[carol.key_package().clone()],
        )
        .unwrap();
    alice.group.merge_pending_commit(&alice.provider).unwrap();
    let welcome = welcome.tls_serialize_detached().unwrap();
    let tree = alice
        .group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    let bundle = bundle_of(30, Some(carol), Some(&carol_provider));

    let prepared = crate::mimi::prepare_welcome_retirement(
        welcome.clone(),
        bundle.clone(),
        Vec::new(),
        String::new(),
    )
    .unwrap();
    assert!(
        matches!(crate::mimi::complete_welcome(prepared),
            Err(crate::mimi::MimiWelcomeError::Spent { reason, .. }) if reason.contains(super::NOT_AN_APP_DATA_ROOM)),
        "PLANT-APPSYNC-JOIN: the MIMI lane's join"
    );
    let native =
        crate::mls::groups::process_welcome(serde_json::to_vec(&(welcome, tree)).unwrap(), bundle);
    let refused = words(native);
    assert!(
        refused.contains(super::NOT_AN_APP_DATA_ROOM),
        "PLANT-NATIVE-JOIN: {refused:?}"
    );
}

#[test]
fn the_crate_adds_no_did_webvh_member_to_a_group_without_app_data() {
    let (alice, _) = appsync_room();
    let (carol, _) = carol();
    let bytes = key_package_bytes(&carol);
    for (path, refused) in [
        (
            "native",
            words(crate::mls::groups::add_member(
                state_of(&alice),
                bundle_of(10, None, None),
                bytes.clone(),
            )),
        ),
        (
            "appsync",
            words(crate::mimi::mimi_add_member_commit_appsync(
                state_of(&alice),
                bundle_of(10, None, None),
                bytes.clone(),
                Vec::new(),
            )),
        ),
    ] {
        assert!(
            refused.contains(super::NOT_AN_APP_DATA_ROOM),
            "PLANT-APPSYNC-SEND: {path}: {refused:?}"
        );
    }
}

#[test]
fn an_updates_entries_read_as_each_scid_and_its_head_version() {
    let alice = log("alice", 1, &[device(10)], &["mimi://example.com/u/alice"]);
    let alice2 = appended(&alice, 1, &[device(10), device(11)]);
    let bob = log("bob", 2, &[device(20)], &["mimi://example.com/u/bob"]);
    let update = record_of(&[head(&alice2), head(&bob)]).encode().unwrap();
    let mut read = heads_update_versions(&update).unwrap();
    read.sort();
    let mut expected = vec![
        (alice2.verified().scid().to_owned(), 2),
        (bob.verified().scid().to_owned(), 1),
    ];
    expected.sort();
    // PLANT-HEADS-UPDATE-VERSION: the version read as the update's position instead of the head's version number.
    assert_eq!(read, expected);
    assert!(heads_update_versions(b"\x01").is_err());
}

#[path = "app_data_leaf_removal_tests.rs"]
mod leaf_removal;

/// `member` takes `message`, a Commit, with the MLS implementation directly, and merges it.
fn merge_commit(member: &mut Member, message: &MlsMessageOut) {
    let message = MlsMessageIn::tls_deserialize_exact(message.tls_serialize_detached().unwrap())
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let processed = member
        .group
        .process_message(&member.provider, message)
        .unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("a Commit");
    };
    member
        .group
        .merge_staged_commit(&member.provider, *staged)
        .unwrap();
}

/// `member` takes `message`, a Proposal, with the MLS implementation directly, and keeps it for the Commit that follows.
fn keep_proposal(member: &mut Member, message: &MlsMessageOut) {
    let message = MlsMessageIn::tls_deserialize_exact(message.tls_serialize_detached().unwrap())
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let processed = member
        .group
        .process_message(&member.provider, message)
        .unwrap();
    let ProcessedMessageContent::ProposalMessage(proposal) = processed.into_content() else {
        panic!("a Proposal");
    };
    member
        .group
        .store_pending_proposal(member.provider.storage(), *proposal)
        .unwrap();
}

/// The room of [`alice_and_bob`] with Bob's second device (21) added by Alice: Alice, Bob's first device and Bob's
/// second, each with its view. The record holds Bob's head, so the Add needs no update to it.
fn alice_and_bobs_two_devices() -> (Member, Member, Member) {
    let (_, bob, mut alice, mut bob_first) = alice_and_bob();
    let (package, provider) = key_package(of(&bob), 21);
    let (commit, welcome, _) = alice
        .group
        .add_members(
            &alice.provider,
            &alice.signer,
            &[package.key_package().clone()],
        )
        .unwrap();
    alice.group.merge_pending_commit(&alice.provider).unwrap();
    merge_commit(&mut bob_first, &commit);
    let welcome =
        MlsMessageIn::tls_deserialize_exact(welcome.tls_serialize_detached().unwrap()).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = welcome.extract() else {
        panic!("a Welcome");
    };
    let join = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let group = StagedWelcome::new_from_welcome(&provider, &join, welcome, None)
        .unwrap()
        .into_group(&provider)
        .unwrap();
    let bob_second = Member {
        provider,
        signer: signer(21),
        group,
        seed: 21,
    };
    (alice, bob_first, bob_second)
}

/// A Commit that removes a member is taken by that member, which holds no tree after it to read; a member the same
/// Commit keeps reads the tree after it under the rules in full. Here Alice's Commit removes Bob's second device and adds
/// Carol with no update to the record: Bob's second device takes its removal, and Bob's first device refuses the Commit
/// for the record it breaks. Revert check: check the removed member's tree as any other's and it refuses its own
/// removal (PLANT-SELF-REMOVED-CHECKED).
#[test]
fn a_commit_removing_this_member_is_taken_and_a_kept_member_checks_it_in_full() {
    let (mut alice, mut bob_first, mut bob_second) = alice_and_bobs_two_devices();
    let carol = log("carol", 3, &[device(30)], &["mimi://example.com/u/carol"]);
    let (carol_package, _) = key_package(of(&carol), 30);
    let (proposal, _) = alice
        .group
        .propose_add_member(&alice.provider, &alice.signer, carol_package.key_package())
        .unwrap();
    keep_proposal(&mut bob_first, &proposal);
    keep_proposal(&mut bob_second, &proposal);
    let (commit, _, _) = alice
        .group
        .remove_members(
            &alice.provider,
            &alice.signer,
            &[bob_second.group.own_leaf_index()],
        )
        .unwrap();
    let commit = commit.tls_serialize_detached().unwrap();

    let (left, _) =
        mimi_process_commit_app_data(state_of(&bob_second), Vec::new(), commit.clone(), &keep)
            .expect("PLANT-SELF-REMOVED-CHECKED: the removed device takes its removal");
    let state: GroupState = serde_json::from_slice(&left).unwrap();
    assert_eq!(state.group_id, bob_second.group.group_id().as_slice());

    let refused = bob_takes(&bob_first, commit).expect_err("the device the Commit keeps checks it");
    assert_eq!(
        reason(&refused),
        Some(CommitRefusalReason::Credential),
        "{refused:#}"
    );
    assert!(
        format!("{refused:#}").contains("Record matches"),
        "{refused:#}"
    );
}

#[path = "app_data_leaf_renewal_tests.rs"]
mod leaf_renewal;

#[path = "held_update_heads_tests.rs"]
mod held_update_heads;
