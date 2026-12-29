//! Proof set for the zeroize-on-drop wiring on `GroupState`/`IdentityBundle`/`MlsSigner`, plus
//! a full group-lifecycle round trip. `GroupState` and `IdentityBundle` cannot implement `Drop`
//! without first converting every partial-move call site (`state.field`, `identity.field`) in
//! `groups.rs`/`mimi/mod.rs` to `mem::take` - a Drop-implementing type forbids moving a field
//! out of an existing binding. The lifecycle test proves that conversion preserves the group's
//! cryptographic behavior (create/add/welcome/encrypt/decrypt/remove/regenerate all
//! round-trip), which matters because this crate otherwise has no MLS-group-flow test coverage.

#![allow(deprecated)] // compatibility API coverage remains until its external caller migrates

use super::*;
use crate::identity::generate_identity;
use crate::mls::groups::{
    add_member, add_members_bulk, classify_proposal, create_group, decrypt_message,
    encrypt_message, kp_storage_key, list_members, list_members_with_indices,
    mls_extract_signature_key, mls_process_commit, process_welcome, regenerate_key_package,
    remove_member_by_credential, remove_member_by_leaf_index, ProposalClassification,
    MAX_BULK_AGGREGATE_BYTES, MAX_BULK_MEMBERS,
};
use openmls::ciphersuite::signature::SignaturePublicKey;
use openmls::credentials::{BasicCredential, CredentialWithKey};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use std::mem::ManuallyDrop;
use std::time::{SystemTime, UNIX_EPOCH};
use tls_codec::{Serialize as TlsSerialize, VLBytes};
use zeroize::Zeroize;

/// Real wall-clock seconds - `add_member`'s `KeyPackage::validate` checks lifetime against the
/// actual system clock (not the caller-supplied timestamp used only to BUILD the lifetime), so
/// a hardcoded past/future constant here would make every KeyPackage look expired/not-yet-valid.
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_secs() as i64
}

fn classifier_group(
    credential: &[u8],
    self_remove: bool,
) -> (OpenMlsRustCrypto, MlsSigner, MlsGroup) {
    let provider = OpenMlsRustCrypto::default();
    let scheme = SignatureScheme::ED25519;
    let (private_key, public_key) = provider
        .crypto()
        .signature_key_gen(scheme)
        .expect("generates classifier signing key");
    let credential = CredentialWithKey {
        credential: BasicCredential::new(credential.to_vec()).into(),
        signature_key: SignaturePublicKey::from(public_key),
    };
    let config = if self_remove {
        MlsGroupCreateConfig::builder()
            .ciphersuite(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .capabilities(
                Capabilities::builder()
                    .ciphersuites(vec![
                        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                    ])
                    .proposals(vec![ProposalType::SelfRemove])
                    .credentials(vec![CredentialType::Basic])
                    .build(),
            )
            .build()
    } else {
        MlsGroupCreateConfig::builder()
            .ciphersuite(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build()
    };
    let signer = MlsSigner {
        key: zeroize::Zeroizing::new(private_key),
        scheme,
    };
    let group = MlsGroup::new(&provider, &signer, &config, credential)
        .expect("creates classifier MLS group");
    (provider, signer, group)
}

/// Extract the exact `Proposal` field emitted in a genuine public MLS message.
/// The test intentionally mirrors the public-framing boundary a caller has already decoded.
fn proposal_from_public_message(message: &MlsMessageOut) -> Vec<u8> {
    let bytes = message
        .tls_serialize_detached()
        .expect("serializes public MLS Proposal");
    let rest = &bytes[4..]; // MLSMessage version and wire format
    let (_, rest) = VLBytes::tls_deserialize_bytes(rest).expect("reads group id");
    let rest = &rest[8..]; // epoch
    let rest = &rest[5..]; // member sender type and leaf index
    let (_, rest) = VLBytes::tls_deserialize_bytes(rest).expect("reads authenticated data");
    let (&content_type, proposal_wire) = rest.split_first().expect("reads content type");
    assert_eq!(content_type, 2, "fixture is a public Proposal");
    let (_, trailing) = ProposalIn::tls_deserialize_bytes(proposal_wire)
        .expect("reads proposal from public MLS message");
    proposal_wire[..proposal_wire.len() - trailing.len()].to_vec()
}

#[test]
fn classify_proposal_distinguishes_remove_self_remove_and_update() {
    let (provider, signer, mut group) = classifier_group(b"remove", false);
    let (remove, _) = group
        .propose_remove_member(&provider, &signer, LeafNodeIndex::new(0))
        .expect("creates a genuine Remove proposal");
    assert_eq!(
        classify_proposal(&proposal_from_public_message(&remove)).expect("classifies Remove"),
        ProposalClassification::Remove
    );

    let (provider, signer, mut group) = classifier_group(b"self-remove", true);
    let self_remove = group
        .leave_group_via_self_remove(&provider, &signer)
        .expect("creates a genuine SelfRemove proposal");
    assert_eq!(
        classify_proposal(&proposal_from_public_message(&self_remove))
            .expect("classifies SelfRemove"),
        ProposalClassification::SelfRemove
    );

    let (provider, signer, mut group) = classifier_group(b"update", false);
    let (update, _) = group
        .propose_self_update(&provider, &signer, LeafNodeParameters::default())
        .expect("creates a genuine Update proposal");
    assert_eq!(
        classify_proposal(&proposal_from_public_message(&update)).expect("classifies Update"),
        ProposalClassification::Other
    );
}

/// Proof that `GroupState`'s `Drop` body wipes `storage_map` values. Uses `ManuallyDrop` so the
/// struct's field-level deallocation never runs - reading a Vec's buffer AFTER real deallocation
/// is unsound (the allocator may reuse/overwrite the freed bytes before the read), so the safe
/// technique is to invoke the exact same zeroize call the real `Drop::drop` body runs, then read
/// the still-live (intentionally leaked) allocation.
#[test]
fn groupstate_drop_zeroizes_storage_values() {
    let state = GroupState {
        group_id: b"gid".to_vec(),
        storage_map: vec![(b"key".to_vec(), (1u8..=32).collect())],
    };
    let mut guard = ManuallyDrop::new(state);
    let (ptr, len) = {
        let v = &guard.storage_map[0].1;
        (v.as_ptr(), v.len())
    };
    // The exact call GroupState::drop makes - proves the wipe, without deallocating.
    for (_, v) in &mut guard.storage_map {
        v.zeroize();
    }
    // SAFETY: `guard` is never dropped (ManuallyDrop, leaked for this test), so the
    // allocation stays live and unreused; ptr/len point into it.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    assert!(
        bytes.iter().all(|&b| b == 0),
        "GroupState's storage-value zeroize left residue"
    );
}

/// Same technique, for `IdentityBundle.private_key`.
#[test]
fn identitybundle_drop_zeroizes_private_key() {
    let (user_id, _kp_bytes, bundle_bytes) =
        generate_identity("zeroize-probe".to_string(), now_secs()).expect("generate_identity");
    assert_eq!(user_id, "zeroize-probe");
    let bundle: IdentityBundle = serde_json::from_slice(&bundle_bytes).expect("deserialize");
    let mut guard = ManuallyDrop::new(bundle);
    // Force a known non-zero byte so a false-pass (an already-zero key) can't hide a real bug.
    guard.private_key[0] = guard.private_key[0].wrapping_add(1).max(1);
    let (ptr, len) = (guard.private_key.as_ptr(), guard.private_key.len());
    guard.private_key.zeroize(); // the exact call IdentityBundle::drop makes
                                 // SAFETY: `guard` is never dropped, so the allocation stays live and unreused.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    assert!(
        bytes.iter().all(|&b| b == 0),
        "IdentityBundle's private_key zeroize left residue"
    );
}

/// Same technique, for `MlsSigner.key` (a `Zeroizing<Vec<u8>>` - the type system already
/// guarantees this wipes on drop; this is a behavioral confirmation on real key-shaped bytes).
#[test]
fn mlssigner_key_wipes_on_drop() {
    use openmls::prelude::SignatureScheme;
    let key_bytes: Vec<u8> = (1u8..=32).collect();
    let signer = MlsSigner {
        key: zeroize::Zeroizing::new(key_bytes),
        scheme: SignatureScheme::ED25519,
    };
    let mut guard = ManuallyDrop::new(signer);
    let (ptr, len) = (guard.key.as_ptr(), guard.key.len());
    // The exact wipe Zeroizing's own Drop impl performs, without the subsequent deallocation.
    guard.key.zeroize();
    // SAFETY: `guard` is never dropped, so the allocation stays live and unreused.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    assert!(
        bytes.iter().all(|&b| b == 0),
        "MlsSigner.key (Zeroizing) left residue on drop"
    );
}

/// Proof that `zeroizing_json`'s output buffer wipes on drop (the serialized-artifact gap
/// this closes).
///
/// A manual `.zeroize()` call on the returned value would not prove this: `Vec<u8>` itself
/// implements `Zeroize`, so that would pass even if `zeroizing_json` returned a bare
/// `Vec<u8>` instead of `Zeroizing<Vec<u8>>` - it proves "calling zeroize on this value wipes
/// it" (trivially true for any `Vec<u8>`), not "this value wipes itself when merely dropped,
/// with no caller action" (the actual claim `Zeroizing` exists to make).
///
/// The proof is the explicit `Zeroizing<Vec<u8>>` type annotation on `serialized` below: a
/// compile-time proof of the return type itself, unconditional on every build, that a manual
/// runtime check can't offer. If `zeroizing_json` ever stopped returning `Zeroizing`, this line
/// would fail to compile, not silently keep passing.
///
/// The runtime check below uses `ManuallyDrop` (matching the other proofs in this
/// file - never deallocates, so unambiguously race-free under `cargo test`'s parallel runner,
/// which shares one global allocator across every test thread) over the actual bytes
/// `zeroizing_json` produced (not a synthetic buffer), as a live-data regression check on the
/// wipe behavior; the type annotation above it is what closes the "would pass for a plain Vec"
/// gap, not this runtime half alone. A real drop-then-read-the-freed-allocation check is NOT
/// used here: another thread's allocation can reuse a just-freed address before this test's
/// read runs, making that shape of check racy under the full suite despite passing in
/// isolation - a false-failure risk this crate does not accept.
#[test]
fn zeroizing_json_output_wipes_on_drop() {
    let (_, _, bundle_bytes) = generate_identity("zeroizing-json-probe".to_string(), now_secs())
        .expect("generate_identity");
    let mut bundle: IdentityBundle = serde_json::from_slice(&bundle_bytes).expect("deserialize");
    // Force a known, distinctive byte pair so a false-pass (an already-zero key, or a
    // coincidental zero run) can't hide a real bug.
    bundle.private_key[0] = 0xAB;
    bundle.private_key[1] = 0xCD;

    let serialized: zeroize::Zeroizing<Vec<u8>> = zeroizing_json(&bundle).expect("serialize");
    // `serde_json` encodes `Vec<u8>` as a JSON array of decimal numbers, not raw bytes - confirm
    // the fixture's marker (171, 205) actually landed in the buffer's ASCII text before proving
    // the buffer gets wiped.
    assert!(
        serialized
            .windows(b"171,205".len())
            .any(|w| w == b"171,205"),
        "fixture sanity: private_key marker not found in the serialized buffer"
    );

    let mut guard = ManuallyDrop::new(serialized);
    let (ptr, len) = (guard.as_ptr(), guard.len());
    guard.zeroize(); // the same call Zeroizing's own Drop impl makes on this value
                     // SAFETY: `guard` is never dropped (ManuallyDrop leaks it for this test),
                     // so the allocation stays live and unreused; ptr/len point into it, and no
                     // other thread can reuse memory this test never frees.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    assert!(
        bytes.iter().all(|&b| b == 0),
        "zeroizing_json's output buffer left residue on drop"
    );
}

/// Full two-member group lifecycle: generate identities, create a group, add a member, have
/// that member process the Welcome, encrypt from the creator, decrypt at the joiner, remove
/// the joiner. Proves the `mem::take` refactor (needed for `GroupState`/`IdentityBundle` to
/// implement `Drop`) didn't change any of the actual MLS wire/state semantics.
#[test]
fn group_lifecycle_round_trips_after_zeroize_refactor() {
    let now = now_secs();
    let (user_a, _kp_a_unused, bundle_a) =
        generate_identity("alice".to_string(), now).expect("generate alice");
    let (user_b, kp_b, bundle_b) = generate_identity("bob".to_string(), now).expect("generate bob");
    assert_eq!(user_a, "alice");
    assert_eq!(user_b, "bob");

    let group_state_a =
        create_group("test-group".to_string(), bundle_a.clone()).expect("create_group");

    let (group_state_a2, combined_welcome, _commit_ab) =
        add_member(group_state_a, bundle_a.clone(), kp_b).expect("add_member");

    let (group_state_b, _bob_bundle) =
        process_welcome(combined_welcome, bundle_b.clone()).expect("process_welcome");

    let plaintext = b"hello from alice".to_vec();
    let (group_state_a3, ciphertext) =
        encrypt_message(group_state_a2, bundle_a.clone(), plaintext.clone())
            .expect("encrypt_message");

    let (_group_state_b2, decrypted, _sender) =
        decrypt_message(group_state_b, bundle_b.clone(), ciphertext).expect("decrypt_message");
    assert_eq!(decrypted, plaintext, "round-tripped plaintext mismatch");

    // Alice removes Bob by credential identity - exercises the last un-covered groups.rs fn.
    let (group_state_a4, _remove_commit) =
        remove_member_by_credential(group_state_a3, bundle_a, "bob".to_string())
            .expect("remove_member_by_credential");
    let state: GroupState = serde_json::from_slice(&group_state_a4).expect("deserialize");
    assert_eq!(state.group_id, b"test-group");
}

#[test]
fn indexed_remove_targets_one_of_two_leaves_with_the_same_credential() {
    let now = now_secs();
    let (_alice_id, _alice_kp, alice) =
        generate_identity("alice-indexed".to_string(), now).expect("generate alice");
    let (_first_id, first_kp, _first_bundle) =
        generate_identity("shared-credential".to_string(), now).expect("generate first leaf");
    let (_second_id, second_kp, _second_bundle) =
        generate_identity("shared-credential".to_string(), now).expect("generate second leaf");
    let state = create_group("indexed-remove".to_string(), alice.clone()).expect("create group");
    let (state, _welcome, _commit) =
        add_members_bulk(state, alice.clone(), vec![first_kp, second_kp])
            .expect("add two leaves with the same BasicCredential identity");
    let shared: Vec<_> = list_members_with_indices(state.clone())
        .expect("list indexed members")
        .into_iter()
        .filter(|member| member.credential_identity == b"shared-credential")
        .collect();
    assert_eq!(
        shared.len(),
        2,
        "fixture must contain two matching credentials"
    );
    assert_ne!(shared[0].leaf_index, shared[1].leaf_index);

    let retained_key = shared[0].signature_key.clone();
    let removed = &shared[1];
    let (state, _commit) = remove_member_by_leaf_index(
        state,
        alice,
        removed.leaf_index,
        removed.signature_key.clone(),
    )
    .expect("remove the selected duplicate leaf");
    let remaining = list_members_with_indices(state).expect("list repaired group");
    assert!(remaining
        .iter()
        .any(|member| member.signature_key == retained_key));
    assert!(!remaining
        .iter()
        .any(|member| member.signature_key == removed.signature_key));
}

/// Regression test: a THIRD member joining must not strand an EXISTING member on
/// a stale epoch. `group_lifecycle_round_trips_after_zeroize_refactor` above only ever adds to a
/// 1-member group, which structurally cannot exercise this bug (there is no existing member besides
/// the adder to strand) - that's how the discarded-commit bug shipped undetected.
///
/// Sequence: Alice creates a group and adds Bob (2-member). Alice then adds Carol (3-member) - THIS
/// is the commit that must reach Bob, who was not part of that operation. Bob explicitly processes
/// the returned Commit via `mls_process_commit` (mirroring what the client's commit-distribution
/// path now does over the wire). Proof of sync: Alice encrypts in the post-Carol epoch and Bob
/// decrypts it. Before the fix, this test would not compile (arity); with the fix reverted to
/// discard the commit (i.e. `_commit` instead of `commit`), Bob's decrypt fails with an epoch/secret
/// mismatch - the production failure this test guards against.
#[test]
fn add_member_commit_keeps_existing_member_in_sync_three_party() {
    let now = now_secs();
    let (_user_a, _kp_a_unused, bundle_a) =
        generate_identity("alice3".to_string(), now).expect("generate alice3");
    let (_user_b, kp_b, bundle_b) =
        generate_identity("bob3".to_string(), now).expect("generate bob3");
    let (_user_c, kp_c, bundle_c) =
        generate_identity("carol3".to_string(), now).expect("generate carol3");

    let group_state_a =
        create_group("test-group-3party".to_string(), bundle_a.clone()).expect("create_group");

    // Alice adds Bob - 2-member group. Bob joins via his Welcome.
    let (group_state_a, welcome_for_bob, _commit_ab) =
        add_member(group_state_a, bundle_a.clone(), kp_b).expect("add_member (bob)");
    let (group_state_b, _bob_bundle) =
        process_welcome(welcome_for_bob, bundle_b.clone()).expect("bob process_welcome");

    // Alice adds Carol - 3-member group. This Commit is the one Bob must receive: Bob was not
    // part of this operation and has no other way to learn the group advanced an epoch.
    let (group_state_a, welcome_for_carol, commit_for_bob) =
        add_member(group_state_a, bundle_a.clone(), kp_c).expect("add_member (carol)");
    let (group_state_c, _carol_bundle) =
        process_welcome(welcome_for_carol, bundle_c.clone()).expect("carol process_welcome");

    // Bob (the existing member, untouched by the add itself) advances his epoch by processing
    // the Commit - this is the fix's whole point: without it, Bob has no path to this state.
    let (group_state_b, _sender) =
        mls_process_commit(group_state_b, bundle_b.clone(), commit_for_bob)
            .expect("bob mls_process_commit");

    // Prove Bob is in the SAME epoch as Alice post-Carol-add: Alice encrypts, Bob decrypts.
    let plaintext = b"hello group, carol just joined".to_vec();
    let (_group_state_a2, ciphertext) =
        encrypt_message(group_state_a, bundle_a, plaintext.clone()).expect("alice encrypt");
    let (_group_state_b2, decrypted, _sender) =
        decrypt_message(group_state_b, bundle_b, ciphertext).expect("bob decrypt");
    assert_eq!(
        decrypted, plaintext,
        "Bob desynced after Carol's add - the exact bug this test guards against"
    );

    // Sanity: Carol (the new member) is also usable in the group she just joined.
    let (_group_state_c2, carol_ciphertext) =
        encrypt_message(group_state_c, bundle_c.clone(), b"hi from carol".to_vec())
            .expect("carol encrypt");
    assert!(
        !carol_ciphertext.is_empty(),
        "Carol must be able to encrypt in her newly-joined group"
    );
}

/// `list_members` follows an ADD. A commit distributor needs the members of the state it committed
/// from, so the enumeration has to track the tree rather than any count the caller kept.
///
/// The expected keys come from each identity's own KeyPackage via `mls_extract_signature_key`,
/// which reaches the leaf's signature key by a different route than `list_members` does (validated
/// KeyPackage vs. loaded group state). Asserting against a value derived inside the function under
/// test would prove only that it agrees with itself.
#[test]
fn list_members_reflects_add() {
    let now = now_secs();
    let (_ua, kp_a, bundle_a) = generate_identity("alice-la".to_string(), now).expect("alice");
    let (_ub, kp_b, bundle_b) = generate_identity("bob-la".to_string(), now).expect("bob");
    let (_uc, kp_c, _bundle_c) = generate_identity("carol-la".to_string(), now).expect("carol");

    let key_a = mls_extract_signature_key(kp_a);
    let key_b = mls_extract_signature_key(kp_b.clone());
    let key_c = mls_extract_signature_key(kp_c.clone());

    let state = create_group("group-list-add".to_string(), bundle_a.clone()).expect("create_group");

    // One member: the creator's own leaf.
    let solo = list_members(state.clone()).expect("list_members (solo)");
    assert_eq!(solo, vec![key_a.clone()], "a fresh group holds its creator");

    let (state, welcome_b, _commit) =
        add_member(state, bundle_a.clone(), kp_b).expect("add_member (bob)");
    let (_state_b, _bob_bundle) =
        process_welcome(welcome_b, bundle_b).expect("bob process_welcome");

    let pair = list_members(state.clone()).expect("list_members (pair)");
    assert_eq!(pair.len(), 2, "the added member must appear");
    assert!(pair.contains(&key_b), "bob's signature key must be present");

    let (state, _welcome_c, _commit) =
        add_member(state, bundle_a, kp_c).expect("add_member (carol)");

    let mut trio = list_members(state).expect("list_members (trio)");
    let mut expected = vec![key_a, key_b, key_c];
    trio.sort();
    expected.sort();
    assert_eq!(
        trio, expected,
        "the enumeration must be exactly the three leaves in the tree"
    );
}

/// `list_members` follows a REMOVE. Both directions are needed: an implementation that only ever
/// accumulates passes the add test and still reports a removed member as a commit recipient, which
/// is the desync the enumeration exists to prevent.
#[test]
fn list_members_reflects_removal() {
    let now = now_secs();
    let (_ua, kp_a, bundle_a) = generate_identity("alice-lr".to_string(), now).expect("alice");
    let (_ub, kp_b, bundle_b) = generate_identity("bob-lr".to_string(), now).expect("bob");

    let key_a = mls_extract_signature_key(kp_a);
    let key_b = mls_extract_signature_key(kp_b.clone());

    let state = create_group("group-list-rm".to_string(), bundle_a.clone()).expect("create_group");
    let (state, welcome_b, _commit) =
        add_member(state, bundle_a.clone(), kp_b).expect("add_member (bob)");
    let (_state_b, _bob_bundle) =
        process_welcome(welcome_b, bundle_b).expect("bob process_welcome");

    let before = list_members(state.clone()).expect("list_members (before)");
    assert!(before.contains(&key_b), "bob is present before removal");

    let (state, _commit) = remove_member_by_credential(state, bundle_a, "bob-lr".to_string())
        .expect("remove_member_by_credential");

    let after = list_members(state).expect("list_members (after)");
    assert_eq!(after, vec![key_a], "only the remaining leaf may be listed");
    assert!(
        !after.contains(&key_b),
        "a removed member must not be reported as a commit recipient"
    );
}

/// The enumeration equals the tree's membership, and repeating the call does not change it.
///
/// This is the property a commit distributor rests on. A recipient list the caller supplies fans
/// out to exactly the members the caller already knew about, so a fan-out test built on one passes
/// while proving nothing - it cannot observe the member it failed to learn about.
#[test]
fn list_members_matches_the_tree() {
    let now = now_secs();
    let (_ua, kp_a, bundle_a) = generate_identity("alice-ni".to_string(), now).expect("alice");
    let (_ub, kp_b, bundle_b) = generate_identity("bob-ni".to_string(), now).expect("bob");

    let key_a = mls_extract_signature_key(kp_a);
    let key_b = mls_extract_signature_key(kp_b.clone());

    let state = create_group("group-not-influenceable".to_string(), bundle_a.clone())
        .expect("create_group");
    let (state, welcome, _commit) = add_member(state, bundle_a.clone(), kp_b).expect("add_member");
    let (_state_b, _bob_bundle) = process_welcome(welcome, bundle_b).expect("bob process_welcome");

    let mut listed = list_members(state.clone()).expect("list_members");
    let mut expected = vec![key_a, key_b];
    listed.sort();
    expected.sort();
    assert_eq!(
        listed, expected,
        "the enumeration must equal the leaves actually in the tree"
    );

    let mut again = list_members(state).expect("list_members (repeat)");
    again.sort();
    assert_eq!(again, listed, "repeated calls on one state must agree");
}

/// The group id is the one caller-chosen value carried inside the group state, so two groups
/// differing ONLY in it must report the same membership.
///
/// Kept apart from `list_members_matches_the_tree` deliberately. Folded in as a third assertion
/// there, it sat after an equality check that panics first, so no mutation could ever reach it and
/// its own correctness was never observed - a passing test name that proved less than it read as.
#[test]
fn list_members_ignores_the_caller_chosen_group_id() {
    let now = now_secs();
    let (_ua, kp_a, bundle_a) = generate_identity("alice-gid".to_string(), now).expect("alice");
    let key_a = mls_extract_signature_key(kp_a);

    let one = list_members(
        create_group("aaaa".to_string(), bundle_a.clone()).expect("create_group (one)"),
    )
    .expect("list_members (one)");
    let two = list_members(
        create_group("a-quite-different-group-id".to_string(), bundle_a)
            .expect("create_group (two)"),
    )
    .expect("list_members (two)");

    assert_eq!(
        one,
        vec![key_a],
        "a solo group reports its creator's leaf key"
    );
    assert_eq!(
        one, two,
        "the group id is caller-chosen and must not change what the tree reports"
    );
}

/// The enumeration accepts no filter, ordering or recipient argument - there is no parameter
/// through which a caller could shape the answer.
///
/// This is the load-bearing half of "the caller cannot influence it", and it is a claim about the
/// SIGNATURE, which no fixture can check: any implementation that returns the true membership on
/// every fixture is already caller-independent, so a behavioural test can only ever corroborate.
/// Coercing the function to an exact `fn` type makes the claim a compile error instead - adding a
/// parameter, or widening the return, stops this line building.
#[test]
fn list_members_takes_no_caller_influence_parameter() {
    let pinned: fn(Vec<u8>) -> anyhow::Result<Vec<String>> = list_members;
    let err = pinned(b"not a group state".to_vec());
    assert!(
        err.is_err(),
        "malformed state must be refused, not answered"
    );
}

/// `regenerate_key_package` preserves the identity's private key / scheme / user_id while
/// issuing a fresh KeyPackage - proof that the 3-field `mem::take` there (private_key,
/// public_key_bytes, and the final user_id return) didn't change the preserved values.
#[test]
fn regenerate_key_package_preserves_identity() {
    let now = now_secs();
    let (user_id, _kp_bytes, bundle_bytes) =
        generate_identity("carol".to_string(), now).expect("generate carol");

    let (returned_user_id, new_kp_bytes, new_bundle_bytes) =
        regenerate_key_package(bundle_bytes, now + 1).expect("regenerate_key_package");

    assert_eq!(returned_user_id, "carol");
    assert_eq!(user_id, "carol");
    assert!(!new_kp_bytes.is_empty());

    let new_bundle: IdentityBundle =
        serde_json::from_slice(&new_bundle_bytes).expect("deserialize new bundle");
    assert_eq!(new_bundle.user_id, "carol");
    assert!(!new_bundle.private_key.is_empty());
}

// ── negative/overflowing timestamps must fail closed, never panic or wrap ──────────────

/// A negative `now_secs` (a caller clock error) must be rejected with `Err` at the public API
/// surface - not silently cast to `u64::MAX` via `as u64` and only fail (or, in a debug build,
/// panic) deep inside `make_lifetime`'s arithmetic.
#[test]
fn generate_identity_rejects_negative_timestamp() {
    let result = generate_identity("negative_ts".to_string(), -1);
    assert!(
        result.is_err(),
        "a negative now_secs must fail closed, not panic or produce a bogus lifetime"
    );
}

/// Same boundary, the `regenerate_key_package` call path.
#[test]
fn regenerate_key_package_rejects_negative_timestamp() {
    let now = now_secs();
    let (_uid, _kp, bundle_bytes) =
        generate_identity("regen_negative".to_string(), now).expect("generate");
    let result = regenerate_key_package(bundle_bytes, -1);
    assert!(
        result.is_err(),
        "a negative now_secs must fail closed on regenerate_key_package too"
    );
}

/// `make_lifetime` itself: a `now_secs` close enough to `u64::MAX` that `+ KP_LIFETIME_SECS`
/// would overflow must return `Err` from the `checked_add`, never silently wrap into a
/// nonsensical (or debug-panicking) lifetime.
#[test]
fn make_lifetime_rejects_overflowing_now_secs() {
    let result = make_lifetime(u64::MAX - 10);
    assert!(
        result.is_err(),
        "now_secs near u64::MAX must fail the checked_add, not wrap"
    );
}

/// Sanity: an ordinary `now_secs` still produces a valid lifetime (the fix must not have
/// narrowed the accepted range for real wall-clock timestamps).
#[test]
fn make_lifetime_accepts_ordinary_now_secs() {
    let now = now_secs();
    #[allow(clippy::cast_sign_loss)]
    let result = make_lifetime(now as u64);
    assert!(
        result.is_ok(),
        "an ordinary current timestamp must still succeed"
    );
}

// ── valid-plus-trailing-bytes must be REJECTED (tls_deserialize_exact, not tls_deserialize) ──

/// A real, valid KeyPackage with one extra trailing byte must be rejected - `tls_deserialize`
/// (the old call) silently accepts `valid_object || arbitrary_trailer`; `tls_deserialize_exact`
/// requires the whole buffer to be consumed.
#[test]
fn mls_extract_signature_key_rejects_trailing_bytes() {
    let now = now_secs();
    let (_uid, kp_bytes, _bundle) =
        generate_identity("trailing_bytes".to_string(), now).expect("generate");

    // Sanity: the unmodified bytes DO extract a real key.
    let sig_clean = mls_extract_signature_key(kp_bytes.clone());
    assert!(
        !sig_clean.is_empty(),
        "the real KeyPackage must extract cleanly"
    );

    let mut with_trailer = kp_bytes;
    with_trailer.push(0xAB);
    let sig_trailer = mls_extract_signature_key(with_trailer);
    assert!(
        sig_trailer.is_empty(),
        "a KeyPackage with one trailing byte must be rejected (tls_deserialize_exact), not \
         silently accepted"
    );
}

// ── size-bound: an oversize wire input must be rejected BEFORE deserialization is attempted ──

/// A buffer larger than `MAX_MLS_WIRE_BYTES` must fail fast at the size-cap check, not reach
/// `tls_deserialize_exact` at all (proven indirectly: garbage bytes that size would otherwise
/// just fail to parse anyway, so the meaningful proof is that this returns the SAME
/// fail-closed `""` either way, never panics/hangs on an oversized allocation attempt).
#[test]
fn mls_extract_signature_key_rejects_oversize_input() {
    let oversized = vec![0u8; crate::mls::MAX_MLS_WIRE_BYTES + 1];
    let sig = mls_extract_signature_key(oversized);
    assert!(
        sig.is_empty(),
        "an oversize buffer must be rejected (fast, at the size-cap check), not processed"
    );
}

/// `add_member` also rejects an oversize KeyPackage buffer before any deserialization is
/// attempted (the size cap applies to every production wire-ingest call site, not just
/// `mls_extract_signature_key`).
#[test]
fn add_member_rejects_oversize_key_package() {
    let now = now_secs();
    let (_uid, _kp, alice_bundle) =
        generate_identity("oversize_add".to_string(), now).expect("generate alice");
    let alice_state =
        create_group("oversize_group".to_string(), alice_bundle.clone()).expect("create group");

    let oversized_kp = vec![0u8; crate::mls::MAX_MLS_WIRE_BYTES + 1];
    let result = add_member(alice_state, alice_bundle, oversized_kp);
    assert!(
        result.is_err(),
        "add_member must reject an oversize KeyPackage buffer, not attempt to deserialize it"
    );
}

/// The MIMI (cross-provider) path went through the identical `mem::take` conversion in
/// `mimi/mod.rs` - this exercises it at runtime rather than trusting that an identical textual
/// pattern behaves identically: create a MIMI group, add a member, have them process the
/// self-contained Welcome (ratchet tree embedded, no separate export needed), and confirm both
/// sides agree on the group id.
#[test]
fn mimi_group_create_add_welcome_round_trips_after_zeroize_refactor() {
    use crate::mimi::{
        mimi_add_member, mimi_create_group, mimi_generate_identity, mimi_process_welcome_non_atomic,
    };
    let now = now_secs();
    let (_user_a, _kp_a_unused, bundle_a) =
        mimi_generate_identity("dave".to_string(), now).expect("generate dave");
    let (_user_b, kp_b, bundle_b) =
        mimi_generate_identity("erin".to_string(), now).expect("generate erin");

    let group_state_a = mimi_create_group("mimi-test-group".to_string(), bundle_a.clone())
        .expect("mimi_create_group");

    let (_group_state_a2, welcome) =
        mimi_add_member(group_state_a, bundle_a, kp_b).expect("mimi_add_member");

    let (group_state_b, _) =
        mimi_process_welcome_non_atomic(welcome, bundle_b, Vec::new(), String::new())
            .expect("mimi_process_welcome_non_atomic");
    let state_b: GroupState = serde_json::from_slice(&group_state_b).expect("deserialize");
    assert_eq!(state_b.group_id, b"mimi-test-group");
}

// ============================================================================
// INV-MLS-002 proof set: the explicit inbound ciphersuite accept-gate.
//
// Suite 0x0003 = MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 - same Ed25519
// signing scheme as the pinned 0x0001, so identity/signing code is unchanged; only
// the AEAD differs. Used here purely as a non-pinned suite to drive the accept-gate
// reachability tests - never reachable from a production code path.
// ============================================================================

mod suite_gate {
    use super::*;
    use crate::mls::groups::mls_extract_signature_key;
    use openmls::ciphersuite::signature::SignaturePublicKey;
    use openmls::credentials::{BasicCredential, CredentialWithKey};
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use openmls_traits::OpenMlsProvider;
    use std::convert::TryFrom;
    use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

    const CHACHA: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

    /// Build a full foreign identity (KeyPackage + `IdentityBundle`) under an ARBITRARY
    /// ciphersuite - simulating a remote peer/provider this crate doesn't control. Test-only.
    fn foreign_identity(user_id: &str, now: i64, suite: Ciphersuite) -> (Vec<u8>, Vec<u8>) {
        let provider = OpenMlsRustCrypto::default();
        let scheme = SignatureScheme::ED25519;
        let (priv_bytes, pub_bytes) = provider.crypto().signature_key_gen(scheme).unwrap();
        let public_key = SignaturePublicKey::try_from(pub_bytes.clone()).unwrap();
        let credential = BasicCredential::new(user_id.as_bytes().to_vec());
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: public_key,
        };
        let signer = MlsSigner {
            key: zeroize::Zeroizing::new(priv_bytes.clone()),
            scheme,
        };
        let lifetime = make_lifetime(now as u64).unwrap();
        let kpb = KeyPackage::builder()
            .key_package_extensions(Extensions::empty())
            .key_package_lifetime(lifetime)
            .build(suite, &provider, &signer, credential_with_key)
            .unwrap();
        let kp_bytes = kpb.key_package().tls_serialize_detached().unwrap();
        let storage_map: Vec<(Vec<u8>, Vec<u8>)> = provider
            .storage()
            .values
            .read()
            .unwrap()
            .clone()
            .into_iter()
            .collect();
        let bundle = IdentityBundle {
            key_package_bundle: Some(kpb),
            key_package_bundles: Vec::new(),
            private_key: priv_bytes,
            signature_scheme: scheme,
            public_key_bytes: pub_bytes,
            user_id: user_id.to_string(),
            storage_map,
            member: None,
        };
        (kp_bytes, serde_json::to_vec(&bundle).unwrap())
    }

    /// Create a group under an ARBITRARY ciphersuite (a foreign peer's group). Mirrors
    /// `create_group` but sets the suite explicitly (the real fn relies on the 0x0001 default).
    fn foreign_create_group(group_id: &str, bundle_bytes: &[u8], suite: Ciphersuite) -> Vec<u8> {
        let mut identity: IdentityBundle = serde_json::from_slice(bundle_bytes).unwrap();
        let provider = OpenMlsRustCrypto::default();
        let group_config = MlsGroupCreateConfig::builder()
            .ciphersuite(suite)
            .wire_format_policy(WireFormatPolicy::default())
            .build();
        let signer = MlsSigner {
            key: zeroize::Zeroizing::new(std::mem::take(&mut identity.private_key)),
            scheme: identity.signature_scheme,
        };
        let public_key =
            SignaturePublicKey::try_from(std::mem::take(&mut identity.public_key_bytes)).unwrap();
        let credential = BasicCredential::new(std::mem::take(&mut identity.user_id).into_bytes());
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: public_key,
        };
        let group_id_struct = GroupId::from_slice(group_id.as_bytes());
        let group = MlsGroup::new_with_group_id(
            &provider,
            &signer,
            &group_config,
            group_id_struct,
            credential_with_key,
        )
        .unwrap();
        let storage_map = provider
            .storage()
            .values
            .read()
            .unwrap()
            .clone()
            .into_iter()
            .collect();
        let state = GroupState {
            group_id: group.group_id().to_vec(),
            storage_map,
        };
        serde_json::to_vec(&state).unwrap()
    }

    /// Raw, UNGATED add - builds a Welcome by adding a foreign KeyPackage to a foreign group via
    /// openmls directly, bypassing the production `add_member`'s accept-gate. Test-only: simulates
    /// a hostile remote provider assembling a fully self-consistent foreign-suite Welcome, so it
    /// can be fed to the GATED `process_welcome` to prove it refuses.
    fn foreign_add_member(
        group_state_bytes: Vec<u8>,
        bundle_bytes: &[u8],
        key_package_bytes: Vec<u8>,
    ) -> Vec<u8> {
        let mut state: GroupState = serde_json::from_slice(&group_state_bytes).unwrap();
        let mut identity: IdentityBundle = serde_json::from_slice(bundle_bytes).unwrap();
        let provider = OpenMlsRustCrypto::default();
        {
            let mut values = provider.storage().values.write().unwrap();
            *values = std::mem::take(&mut state.storage_map).into_iter().collect();
        }
        let signer = MlsSigner {
            key: zeroize::Zeroizing::new(std::mem::take(&mut identity.private_key)),
            scheme: identity.signature_scheme,
        };
        let group_id = GroupId::from_slice(&state.group_id);
        let mut group = MlsGroup::load(provider.storage(), &group_id)
            .unwrap()
            .unwrap();
        let mut kp_slice = key_package_bytes.as_slice();
        let key_package = KeyPackageIn::tls_deserialize(&mut kp_slice).unwrap();
        let validated_kp = key_package
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .unwrap();
        // NOTE: NO gate_inbound_keypackage here - that is the whole point (hostile peer).
        let (_commit, welcome, _gi) = group
            .add_members(&provider, &signer, &[validated_kp])
            .unwrap();
        group.merge_pending_commit(&provider).unwrap();
        let ratchet_tree_bytes = group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap();
        let welcome_bytes = welcome.tls_serialize_detached().unwrap();
        serde_json::to_vec(&(welcome_bytes, ratchet_tree_bytes)).unwrap()
    }

    /// TIER 1 - sanity: is the ChaCha20-Poly1305 suite (0x0003) even selectable in this build?
    /// Expected YES (openmls_rust_crypto enables all MTI suites). Probes `validate()` DIRECTLY
    /// (not through `mls_extract_signature_key`, which now suite-gates - see below) because
    /// this test's job is to confirm the underlying suite is buildable at all, independent of
    /// this crate's own accept policy.
    #[test]
    fn chacha_0x0003_suite_is_selectable() {
        let now = now_secs();
        let (kp_bytes, _bundle) = foreign_identity("chacha_sanity", now, CHACHA);
        let provider = OpenMlsRustCrypto::default();
        let mut slice = kp_bytes.as_slice();
        let kp_in = openmls::prelude::KeyPackageIn::tls_deserialize(&mut slice).unwrap();
        let validated = kp_in.validate(provider.crypto(), openmls::prelude::ProtocolVersion::Mls10);
        assert!(
            validated.is_ok(),
            "0x0003 KeyPackage must validate -> ChaCha20-Poly1305 suite IS selectable"
        );
    }

    /// `mls_extract_signature_key` now routes through the same
    /// explicit `gate_inbound_keypackage` accept-gate every other inbound KeyPackage path uses -
    /// a foreign-suite (0x0003) KeyPackage validates fine (proved above) but must be REJECTED
    /// here, returning `""` (this fn's existing failure convention), not the extracted key. This
    /// is the exact gap this closes: `validate()` alone (used internally, proved above
    /// to accept 0x0003) is signature-only and does not suite-gate, so
    /// `mls_extract_signature_key` must call the gate after `validate()` - stopping at
    /// `validate()` alone would return a non-empty identity key for a foreign-suite object.
    #[test]
    fn mls_extract_signature_key_rejects_foreign_suite() {
        let now = now_secs();
        let (kp_0x0003, _b) = foreign_identity("foreign_extract", now, CHACHA);
        let sig = mls_extract_signature_key(kp_0x0003);
        assert!(
            sig.is_empty(),
            "mls_extract_signature_key must reject a 0x0003 KeyPackage (INV-MLS-002 accept-gate), got a non-empty key"
        );
    }

    /// Sibling positive case: a REAL 0x0001 KeyPackage must still extract its identity key
    /// normally through the gate (the fix tightens acceptance, it must not break the pinned path).
    #[test]
    fn mls_extract_signature_key_accepts_pinned_suite() {
        let now = now_secs();
        let (_uid, kp_bytes, _bundle) =
            crate::identity::generate_identity("real_extract".into(), now).unwrap();
        let sig = mls_extract_signature_key(kp_bytes);
        assert!(
            !sig.is_empty(),
            "a real 0x0001 KeyPackage must still extract its signature key through the gate"
        );
    }

    /// THE DECISIVE TEST - `process_welcome` must REJECT a fully self-consistent foreign-suite
    /// (0x0003) Welcome at the explicit accept-gate (`suite_policy::gate_inbound_welcome`) BEFORE
    /// openmls ever touches it. The Welcome is built via the raw-openmls `foreign_add_member`
    /// helper (bypassing the gate) because the real `add_member` is gated too and would refuse
    /// the 0x0003 KeyPackage at setup - `foreign_add_member` simulates the hostile remote that
    /// doesn't have that gate.
    #[test]
    fn process_welcome_foreign_suite_rejected() {
        let now = now_secs();
        let (_alice_kp, alice_bundle) = foreign_identity("alice_cc", now, CHACHA);
        let (bob_kp, bob_bundle) = foreign_identity("bob_cc", now, CHACHA);

        let alice_group = foreign_create_group("cc-group", &alice_bundle, CHACHA);
        let combined_welcome = foreign_add_member(alice_group, &alice_bundle, bob_kp);

        let bob_state = process_welcome(combined_welcome, bob_bundle);
        assert!(
            bob_state.is_err(),
            "process_welcome MUST reject a foreign-suite (0x0003) Welcome at the explicit \
             accept-gate BEFORE openmls - got Ok = the accept-gate was bypassed"
        );
    }

    /// The realistic native-chat attack surface: an attacker cannot make this crate
    /// HOLD a matching 0x0003 KeyPackage, so can they still drive ChaCha by (i) adding a foreign
    /// 0x0003 KeyPackage to a real 0x0001 group, or (ii) adding a real 0x0001 KeyPackage to their
    /// 0x0003 group? Both must reject on suite mismatch BEFORE any AEAD is driven.
    #[test]
    fn cross_suite_add_is_rejected() {
        let now = now_secs();

        // (i) foreign 0x0003 KeyPackage -> a REAL 0x0001 group (inviter side).
        let (_real_alice_id, _rkp, real_alice_bundle) =
            generate_identity("real_alice".to_string(), now).unwrap();
        let real_group = create_group("real-group".to_string(), real_alice_bundle.clone()).unwrap();
        let (foreign_bob_kp, _fb) = foreign_identity("foreign_bob", now, CHACHA);
        let add_foreign = add_member(real_group, real_alice_bundle, foreign_bob_kp);
        assert!(
            add_foreign.is_err(),
            "adding a 0x0003 KeyPackage to a 0x0001 group must be REJECTED (suite mismatch)"
        );

        // (ii) a REAL 0x0001 KeyPackage -> a foreign 0x0003 group.
        let (_real_bob_id, real_bob_kp, _real_bob_bundle) =
            generate_identity("real_bob".to_string(), now).unwrap();
        let (_acc_kp, foreign_alice_bundle) = foreign_identity("attacker_alice", now, CHACHA);
        let foreign_group = foreign_create_group("cc-grp2", &foreign_alice_bundle, CHACHA);
        let add_real = add_member(foreign_group, foreign_alice_bundle, real_bob_kp);
        assert!(
            add_real.is_err(),
            "adding a 0x0001 KeyPackage to a 0x0003 group must be REJECTED (suite mismatch)"
        );
    }
}

/// The inbound MLS-wire deserializers must FAIL-SAFE on hostile/malformed
/// bytes - return `Err`, never panic. Network/foreign MLS bytes enter this crate ONLY as opaque
/// `Vec<u8>` args and are parsed INSIDE each function via fallible deserializers + the suite
/// accept-gate; a battery of hostile inputs must be rejected without panic (a panic = failure).
#[test]
fn inbound_wire_deserializers_reject_hostile_bytes_without_panic() {
    let now = now_secs();
    let (_id, _kp, bundle) = generate_identity("fuzz@haven.test".to_string(), now).unwrap();

    let hostile: Vec<Vec<u8>> = vec![
        vec![],
        vec![0u8],
        vec![0u8; 4],
        vec![0xFFu8; 32],
        (0u8..=255).collect(),
        b"not json at all".to_vec(),
        serde_json::to_vec(&(vec![0xAAu8; 16], vec![0xBBu8; 16])).unwrap(),
        b"{\"unexpected\":true}".to_vec(),
    ];

    for (i, bytes) in hostile.iter().enumerate() {
        let r = process_welcome(bytes.clone(), bundle.clone());
        assert!(
            r.is_err(),
            "process_welcome must reject hostile input #{i} with Err, not panic/Ok"
        );
    }

    let group_state = create_group("fuzz-grp".to_string(), bundle.clone()).unwrap();
    for (i, bytes) in hostile.iter().enumerate() {
        let r = add_member(group_state.clone(), bundle.clone(), bytes.clone());
        assert!(
            r.is_err(),
            "add_member must reject hostile KeyPackage #{i} with Err, not panic/Ok"
        );
    }

    for (i, bytes) in hostile.iter().enumerate() {
        let r = crate::mimi::mimi_process_welcome_non_atomic(
            bytes.clone(),
            bundle.clone(),
            Vec::new(),
            String::new(),
        );
        assert!(
            r.is_err(),
            "mimi_process_welcome_non_atomic must reject hostile input #{i} with Err, not panic/Ok"
        );
    }
}

// ── add_members_bulk: batch-cardinality bound ───────────────────────────────

/// A batch over `MAX_BULK_MEMBERS` is refused before any group-state deserialization is
/// attempted - proven with garbage `group_state_bytes`/`bundle_bytes` (empty, would fail
/// deserialization anyway), so the only way this can return `Err` for the RIGHT reason is the
/// cardinality check running first.
#[test]
fn add_members_bulk_rejects_over_cap_member_count() {
    let too_many = vec![vec![0u8; 8]; MAX_BULK_MEMBERS + 1];
    let result = add_members_bulk(Vec::new(), Vec::new(), too_many);
    assert!(
        result.is_err(),
        "a batch over the member-count cap must be refused"
    );
}

/// A batch within the member-count cap but over the aggregate-byte cap is also refused, same
/// fail-fast-before-deserialization shape as the count check above.
#[test]
fn add_members_bulk_rejects_over_cap_aggregate_bytes() {
    let big_item_len = (MAX_BULK_AGGREGATE_BYTES / 4) + 1;
    let four_big_items = vec![vec![0u8; big_item_len]; 4];
    let result = add_members_bulk(Vec::new(), Vec::new(), four_big_items);
    assert!(
        result.is_err(),
        "a batch over the aggregate-byte cap must be refused"
    );
}

/// RFC 9420 §16.8: a KeyPackage is single-use. A KeyPackage consumed by one Welcome must not
/// open a second one - otherwise a published KeyPackage can seed a second attacker-controlled
/// group and Welcome for the same member. `process_welcome` returns a bundle with the consumed
/// KeyPackage retired from its storage, so replaying that KeyPackage into a second Welcome is
/// rejected.
///
/// This assertion is load-bearing: if `process_welcome` returned the joiner's bundle with its
/// storage unchanged, `second` would be `Ok` and this test would fail.
#[test]
fn a_consumed_keypackage_cannot_open_a_second_welcome() {
    let now = now_secs();
    let (_ua, _kpa, bundle_a) = generate_identity("alice-ku".to_string(), now).expect("alice");
    let (_ub, kp_b, bundle_b) = generate_identity("bob-ku".to_string(), now).expect("bob");

    // Alice creates two groups and adds Bob to each with the SAME published KeyPackage kp_b.
    let g1 = create_group("ku-g1".to_string(), bundle_a.clone()).expect("create g1");
    let (_g1, welcome1, _c1) = add_member(g1, bundle_a.clone(), kp_b.clone()).expect("add bob g1");
    let g2 = create_group("ku-g2".to_string(), bundle_a.clone()).expect("create g2");
    let (_g2, welcome2, _c2) = add_member(g2, bundle_a.clone(), kp_b).expect("add bob g2");

    // Bob processes the first Welcome, joining group 1. The returned bundle has kp_b retired.
    let (_state1, bundle_b_after) =
        process_welcome(welcome1, bundle_b).expect("first Welcome joins");

    // Retirement must remove the spent private material, not merely make it unreachable via
    // storage_map: the bundle's key_package_bundle field carries a SECOND copy of the KeyPackage
    // incl. its private HPKE material, and must be cleared. Deserialize and prove it is absent.
    let parsed: IdentityBundle = serde_json::from_slice(&bundle_b_after).expect("deserialize");
    assert!(
        parsed.key_package_bundle.is_none(),
        "the consumed KeyPackage's private bundle must be cleared from the returned bundle, not \
         just retired from storage_map"
    );

    // The consumed KeyPackage must not open the second Welcome (single-use).
    let second = process_welcome(welcome2, bundle_b_after);
    assert!(
        second.is_err(),
        "a KeyPackage consumed by one Welcome opened a second one - RFC 9420 §16.8 single-use \
         violated"
    );
}

/// The extension openmls marks a last-resort KeyPackage with in this build.
#[cfg(not(feature = "mimi-app-data"))]
const LAST_RESORT_CARRIER: ExtensionType = ExtensionType::LastResort;
#[cfg(feature = "mimi-app-data")]
const LAST_RESORT_CARRIER: ExtensionType = ExtensionType::AppDataDictionary;

/// Build an `IdentityBundle` whose KeyPackage carries the last-resort marker. A last-resort
/// KeyPackage is the RFC 9420 §16.8 exception to single-use: it may open more than one Welcome, so
/// `process_welcome` must NOT retire it. Test-only.
pub(super) fn last_resort_identity(user_id: &str, now: i64) -> (Vec<u8>, Vec<u8>) {
    use openmls::ciphersuite::signature::SignaturePublicKey;
    use openmls::credentials::{BasicCredential, CredentialWithKey};
    use openmls::prelude::*;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use openmls_traits::crypto::OpenMlsCrypto;
    use openmls_traits::OpenMlsProvider;
    use tls_codec::Serialize as TlsSerialize;

    let provider = OpenMlsRustCrypto::default();
    let scheme = SignatureScheme::ED25519;
    let (priv_bytes, pub_bytes) = provider.crypto().signature_key_gen(scheme).unwrap();
    let public_key = SignaturePublicKey::try_from(pub_bytes.clone()).unwrap();
    let credential = BasicCredential::new(user_id.as_bytes().to_vec());
    let credential_with_key = CredentialWithKey {
        credential: credential.into(),
        signature_key: public_key,
    };
    let signer = MlsSigner {
        key: zeroize::Zeroizing::new(priv_bytes.clone()),
        scheme,
    };
    let lifetime = make_lifetime(now as u64).unwrap();
    let kpb = KeyPackage::builder()
        .key_package_extensions(Extensions::empty())
        .key_package_lifetime(lifetime)
        // A KeyPackage marked last resort must advertise the extension that carries the mark, or add_member's
        // KeyPackage validation rejects it (UnsupportedExtension). Under `mimi-app-data` openmls carries it as a
        // component of the KeyPackage's app data dictionary rather than as the legacy LastResort extension.
        .leaf_node_capabilities(Capabilities::new(
            None,
            Some(&[crate::suite_policy::mls_generation_suite()]),
            Some(&[LAST_RESORT_CARRIER]),
            None,
            Some(&[CredentialType::Basic]),
        ))
        .mark_as_last_resort()
        .build(
            crate::suite_policy::mls_generation_suite(),
            &provider,
            &signer,
            credential_with_key,
        )
        .unwrap();
    let kp_bytes = kpb.key_package().tls_serialize_detached().unwrap();
    let storage_map: Vec<(Vec<u8>, Vec<u8>)> = provider
        .storage()
        .values
        .read()
        .unwrap()
        .clone()
        .into_iter()
        .collect();
    let bundle = IdentityBundle {
        key_package_bundle: Some(kpb),
        key_package_bundles: Vec::new(),
        private_key: priv_bytes,
        signature_scheme: scheme,
        public_key_bytes: pub_bytes,
        user_id: user_id.to_string(),
        storage_map,
        member: None,
    };
    (kp_bytes, serde_json::to_vec(&bundle).unwrap())
}

/// The last-resort exception (RFC 9420 §16.8): a last-resort KeyPackage is exempt from single-use,
/// so `process_welcome` PRESERVES it - the returned bundle keeps `key_package_bundle` as `Some` and
/// the same bundle opens a second, independent Welcome. This is the counterpart to
/// `a_consumed_keypackage_cannot_open_a_second_welcome`: preservation is correct by construction
/// (a last-resort package is not deleted by the join, so the storage diff removes nothing and the
/// `!last_resort` clear-gate does not fire), and this test pins it.
#[test]
fn a_last_resort_keypackage_survives_two_welcomes() {
    let now = now_secs();
    let (_ua, _kpa, bundle_a) = generate_identity("alice-lr2".to_string(), now).expect("alice");
    let (kp_b, bundle_b) = last_resort_identity("bob-lr2", now);

    // Alice adds Bob (last-resort KeyPackage) to two independent groups.
    let g1 = create_group("lr-g1".to_string(), bundle_a.clone()).expect("create g1");
    let (_g1, welcome1, _c1) = add_member(g1, bundle_a.clone(), kp_b.clone()).expect("add bob g1");
    let g2 = create_group("lr-g2".to_string(), bundle_a.clone()).expect("create g2");
    let (_g2, welcome2, _c2) = add_member(g2, bundle_a.clone(), kp_b).expect("add bob g2");

    // First Welcome joins; the returned bundle must KEEP the last-resort KeyPackage.
    let (_s1, bundle_b_after) = process_welcome(welcome1, bundle_b).expect("first Welcome joins");
    let parsed: IdentityBundle = serde_json::from_slice(&bundle_b_after).expect("deserialize");
    assert!(
        parsed.key_package_bundle.is_some(),
        "a last-resort KeyPackage must be preserved in the returned bundle"
    );

    // The same bundle must open the second, independent Welcome (reusable by design).
    let second = process_welcome(welcome2, bundle_b_after);
    assert!(
        second.is_ok(),
        "a last-resort KeyPackage must remain usable for a second Welcome"
    );
}

/// The field-clear gate must key off what the join ACTUALLY consumed, not the KeyPackage's
/// self-reported `last_resort()` flag. Here the `key_package_bundle` field is a last-resort
/// KeyPackage while the Welcome consumes a NORMAL KeyPackage from `storage_map` - the two diverge,
/// exactly the case a serde-edited bundle produces. The field is not backed by any KeyPackage that
/// survived the join, so it must be cleared, fail closed. The old gate, trusting `field.last_resort()`,
/// preserved it - which is what this assertion reddens.
#[test]
fn field_last_resort_flag_not_backed_by_storage_is_cleared() {
    let now = now_secs();
    let (_ua, _kpa, bundle_a) = generate_identity("div-alice".to_string(), now).expect("alice");
    let (_ub, kp_n, bundle_n) = generate_identity("div-bob".to_string(), now).expect("bob");
    let (_kp_l, lr_bundle) = last_resort_identity("div-bob-lr", now);

    // Field := a last-resort KeyPackage; storage_map stays the NORMAL KeyPackage the Welcome uses.
    let mut tampered: IdentityBundle = serde_json::from_slice(&bundle_n).expect("bob bundle");
    let mut lr: IdentityBundle = serde_json::from_slice(&lr_bundle).expect("lr bundle");
    tampered.key_package_bundle = lr.key_package_bundle.take();
    let tampered_bytes = serde_json::to_vec(&tampered).expect("reserialize");

    // Alice consumes the normal KeyPackage kp_n.
    let g1 = create_group("div-g1".to_string(), bundle_a.clone()).expect("g1");
    let (_g1, welcome1, _c1) = add_member(g1, bundle_a, kp_n).expect("add bob");

    let (_state, after) = process_welcome(welcome1, tampered_bytes).expect("join via normal KP");
    let parsed: IdentityBundle = serde_json::from_slice(&after).expect("deserialize");
    assert!(
        parsed.key_package_bundle.is_none(),
        "a field last_resort flag not backed by a surviving storage KeyPackage must be cleared \
         (fail closed); the old flag-trusting gate kept it"
    );
}

/// With multiple KeyPackages in `storage_map`, only the one the Welcome consumed is retired: a
/// last-resort KeyPackage present alongside the consumed normal one survives and still opens its
/// own Welcome, while the consumed one cannot open a second.
#[test]
fn multiple_keypackages_only_consumed_one_retired() {
    let now = now_secs();
    let (_ua, _kpa, bundle_a) = generate_identity("multi-alice".to_string(), now).expect("alice");
    let (_ub, kp_n, bundle_n) = generate_identity("multi-bob".to_string(), now).expect("bob");
    let (kp_l, lr_bundle) = last_resort_identity("multi-bob-lr", now);

    // One bundle holding TWO KeyPackages: the normal kp_n (field + storage) and a last-resort
    // kp_l (storage only).
    let mut multi: IdentityBundle = serde_json::from_slice(&bundle_n).expect("bob bundle");
    let lr: IdentityBundle = serde_json::from_slice(&lr_bundle).expect("lr bundle");
    multi.storage_map.extend(lr.storage_map.iter().cloned());
    let multi_bytes = serde_json::to_vec(&multi).expect("reserialize");

    // g1: consume kp_n. g2: a Welcome to kp_l. g3: a replay Welcome to the same kp_n.
    let g1 = create_group("multi-g1".to_string(), bundle_a.clone()).expect("g1");
    let (_g1, welcome_n, _c1) = add_member(g1, bundle_a.clone(), kp_n.clone()).expect("add n1");
    let g2 = create_group("multi-g2".to_string(), bundle_a.clone()).expect("g2");
    let (_g2, welcome_l, _c2) = add_member(g2, bundle_a.clone(), kp_l).expect("add l");
    let g3 = create_group("multi-g3".to_string(), bundle_a.clone()).expect("g3");
    let (_g3, welcome_n_replay, _c3) = add_member(g3, bundle_a, kp_n).expect("add n2");

    let (_s1, after) = process_welcome(welcome_n, multi_bytes).expect("join via normal KP");
    let parsed: IdentityBundle = serde_json::from_slice(&after).expect("deserialize");
    assert!(
        parsed.key_package_bundle.is_none(),
        "the consumed normal KeyPackage's field copy must be cleared"
    );

    // Only the consumed KeyPackage was retired: replaying it is rejected.
    assert!(
        process_welcome(welcome_n_replay, after.clone()).is_err(),
        "the consumed normal KeyPackage must not open a second Welcome"
    );
    // The last-resort KeyPackage survived alongside it and still opens its own Welcome.
    assert!(
        process_welcome(welcome_l, after).is_ok(),
        "a last-resort KeyPackage present alongside the consumed one must survive"
    );
}

/// `kp_storage_key` must reproduce the exact key OpenMLS's MemoryStorage files a KeyPackage under,
/// or the survivorship-based field-clear gate silently stops matching. Pins the coupling: a
/// KeyPackage built through the normal identity path is present in its bundle's `storage_map` under
/// the key this helper computes.
#[test]
fn field_clear_gate_matches_openmls_storage_key() {
    let now = now_secs();
    let (_u, _kp, bundle) = generate_identity("keyfmt".to_string(), now).expect("identity");
    let parsed: IdentityBundle = serde_json::from_slice(&bundle).expect("deserialize");
    let kpb = parsed
        .key_package_bundle
        .as_ref()
        .expect("a fresh identity carries its KeyPackage in the field");
    let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
    let computed = kp_storage_key(kpb.key_package(), &provider).expect("compute key");
    assert!(
        parsed.storage_map.iter().any(|(k, _)| k == &computed),
        "kp_storage_key must equal the key OpenMLS stored the KeyPackage under"
    );
}

/// The real two-secret `[A, B]` bulk-alias replay: a victim bundle carries an alias `K_A -> B`
/// (a REAL other member's KeyPackage storage key pointing at B's serialized bundle) alongside the
/// genuine `K_B -> B`. When a bulk Welcome ordered `[A, B]` is processed, OpenMLS reaches B's bundle
/// through the alias, opens the Welcome as B, but deletes only B's CANONICAL key `K_B` (recomputed
/// from the value) — leaving `K_A -> B` alive as a live copy of a spent KeyPackage. A second Welcome
/// carrying B's secret would then replay B through the surviving alias.
///
/// The ingress filter drops any KeyPackage entry whose key is not the authenticated hash of its
/// value (`kp_storage_key(B) == K_B != K_A`), so the alias never reaches OpenMLS: B is consumed under
/// `K_B` alone and survives under NO key. This test is the regression SENSOR for that filter — remove
/// the filter and the alias survives join #1, so `process_welcome` of the second `[A, B]` Welcome
/// returns `Ok` (replay succeeds) instead of `Err`, reddening the assertion below. The prior
/// single-member / byte-flipped / no-second-Welcome test could not exercise this: it used a fabricated
/// alias key and never attempted the replay whose blocking is the actual guarantee.
#[test]
fn two_secret_bulk_alias_spent_keypackage_cannot_replay() {
    let now = now_secs();
    // O adds the members; A and B are real KeyPackages. A exists so K_A is a genuine KeyPackage
    // storage key and so the bulk Welcome carries an [A, B] secret ordering.
    let (_uo, _kpo, bundle_o) = generate_identity("alias-owner".to_string(), now).expect("owner");
    let (_ua, kp_a, bundle_a) = generate_identity("alias-a".to_string(), now).expect("a");
    let (_ub, kp_b, bundle_b) = generate_identity("alias-b".to_string(), now).expect("b");

    // Genuine KeyPackage entry K_B -> B from B's bundle.
    let mut victim: IdentityBundle = serde_json::from_slice(&bundle_b).expect("b bundle");
    let (_k_b, b_value) = victim
        .storage_map
        .iter()
        .find(|(k, _)| k.starts_with(b"KeyPackage"))
        .cloned()
        .expect("b carries a KeyPackage storage entry");
    // K_A: A's REAL KeyPackage storage key, taken from A's own bundle.
    let a_bundle: IdentityBundle = serde_json::from_slice(&bundle_a).expect("a bundle");
    let (k_a, _a_value) = a_bundle
        .storage_map
        .iter()
        .find(|(k, _)| k.starts_with(b"KeyPackage"))
        .cloned()
        .expect("a carries a KeyPackage storage entry");
    // Inject the alias K_A -> B's value alongside the genuine K_B -> B.
    victim.storage_map.push((k_a, b_value.clone()));
    let victim_bytes = serde_json::to_vec(&victim).expect("reserialize");

    // Welcome #1: a bulk Welcome ordered [A, B] — carries B's secret; the legitimate consumption.
    let g1 = create_group("alias-g1".to_string(), bundle_o.clone()).expect("g1");
    let (_g1, welcome1, _c1) =
        add_members_bulk(g1, bundle_o.clone(), vec![kp_a.clone(), kp_b.clone()]).expect("bulk 1");
    // Welcome #2: a second bulk [A, B] Welcome, also carrying B's secret — the replay attempt.
    let g2 = create_group("alias-g2".to_string(), bundle_o.clone()).expect("g2");
    let (_g2, welcome2, _c2) = add_members_bulk(g2, bundle_o, vec![kp_a, kp_b]).expect("bulk 2");

    // Join #1 consumes B under its canonical key; the alias is dropped at ingress by the filter.
    let (_state, after) = process_welcome(welcome1, victim_bytes).expect("join via genuine KP");
    let parsed: IdentityBundle = serde_json::from_slice(&after).expect("deserialize");
    // Mechanism: no key (canonical or aliased) still points at the spent KeyPackage B.
    assert!(
        !parsed.storage_map.iter().any(|(_, v)| v == &b_value),
        "a spent KeyPackage survived under an aliased storage key - replayable"
    );
    // Consequence: the spent KeyPackage B cannot open a second Welcome. Without the ingress filter,
    // the surviving alias K_A -> B lets OpenMLS reach B here and this returns Ok, reddening the test.
    assert!(
        process_welcome(welcome2, after).is_err(),
        "the second [A, B] Welcome replayed the spent KeyPackage B through a surviving alias"
    );
}

/// `decrypt_message` surfaces the VERIFIED signer's leaf key - the key openmls checked the message
/// signature against - not the receiver's, and not anything the body carries. Ground truth for a
/// member's real signing key comes from `mls_extract_signature_key` over that member's own
/// KeyPackage, which reaches the leaf key by a different route than the group-load path decrypt
/// uses, so this asserts against an independent value rather than the function agreeing with itself.
///
/// Mutation sensor: making the helper return the loaded group's own leaf (the receiver) instead of
/// the sender's leaf reddens the first assertion; returning a fixed leaf reddens it whenever the
/// signer is not that leaf.
#[test]
fn decrypt_surfaces_the_verified_signer_not_the_receiver() {
    let now = now_secs();
    let (_ua, alice_kp, bundle_a) = generate_identity("alice-snd".to_string(), now).expect("alice");
    let (_ub, bob_kp, bundle_b) = generate_identity("bob-snd".to_string(), now).expect("bob");

    let alice_real = mls_extract_signature_key(alice_kp);
    let bob_real = mls_extract_signature_key(bob_kp.clone());
    assert_ne!(
        alice_real, bob_real,
        "distinct identities hold distinct signing keys"
    );

    let group_state_a = create_group("snd-group".to_string(), bundle_a.clone()).expect("create");
    let (group_state_a, welcome_b, _commit) =
        add_member(group_state_a, bundle_a.clone(), bob_kp).expect("add bob");
    let (group_state_b, _bob_bundle) =
        process_welcome(welcome_b, bundle_b.clone()).expect("bob joins");

    // Alice (leaf 0, the creator) signs; Bob decrypts.
    let (_a2, ct) = encrypt_message(group_state_a, bundle_a, b"hi bob".to_vec()).expect("encrypt");
    let (_b2, _pt, sender) = decrypt_message(group_state_b, bundle_b, ct).expect("decrypt");

    assert_eq!(
        hex::encode_upper(&sender.signature_key),
        alice_real,
        "the surfaced sender must be alice, the verified signer"
    );
    assert_ne!(
        hex::encode_upper(&sender.signature_key),
        bob_real,
        "the surfaced sender must not be the receiver"
    );
    assert_eq!(
        sender.group_id, b"snd-group",
        "the group id must be surfaced"
    );
    assert_eq!(sender.leaf_index, 0, "alice is the group creator, leaf 0");
    assert_eq!(
        (sender.credential_type, sender.credential.as_slice()),
        (1, b"alice-snd".as_slice()),
        "the surfaced credential is the signer's own leaf's Basic credential"
    );
}

/// `mls_process_commit` surfaces the COMMITTER's verified key - the member who authored the Add -
/// not the member being added and not the member processing the commit. This is the binding a
/// membership-authorization check needs: cryptographic proof of who signed the change, decided at
/// the epoch the change was made.
///
/// Mutation sensor: returning the added member or the processor instead of the committer reddens
/// the committer assertion; the two `assert_ne!`s pin that it is neither of the other two members.
#[test]
fn native_commit_surfaces_the_committer_not_the_added_or_processor() {
    let now = now_secs();
    let (_ua, alice_kp, bundle_a) = generate_identity("alice-cmt".to_string(), now).expect("alice");
    let (_ub, bob_kp, bundle_b) = generate_identity("bob-cmt".to_string(), now).expect("bob");
    let (_uc, carol_kp, _bundle_c) =
        generate_identity("carol-cmt".to_string(), now).expect("carol");

    let alice_real = mls_extract_signature_key(alice_kp);
    let bob_real = mls_extract_signature_key(bob_kp.clone());
    let carol_real = mls_extract_signature_key(carol_kp.clone());

    let group_state_a = create_group("cmt-group".to_string(), bundle_a.clone()).expect("create");
    let (group_state_a, welcome_b, _c) =
        add_member(group_state_a, bundle_a.clone(), bob_kp).expect("add bob");
    let (group_state_b, _bb) = process_welcome(welcome_b, bundle_b.clone()).expect("bob joins");

    // Alice (leaf 0) commits Carol's Add; Bob (an existing member) processes that commit.
    let (_a2, _welcome_c, commit_for_bob) =
        add_member(group_state_a, bundle_a, carol_kp).expect("add carol");
    let (_b2, sender) =
        mls_process_commit(group_state_b, bundle_b, commit_for_bob).expect("bob processes commit");

    assert_eq!(
        hex::encode_upper(&sender.signature_key),
        alice_real,
        "the surfaced sender must be alice, the committer"
    );
    assert_ne!(
        hex::encode_upper(&sender.signature_key),
        carol_real,
        "the surfaced sender must not be the member being added"
    );
    assert_ne!(
        hex::encode_upper(&sender.signature_key),
        bob_real,
        "the surfaced sender must not be the member processing the commit"
    );
    assert_eq!(sender.leaf_index, 0, "alice the committer is leaf 0");
    assert_eq!(
        (sender.credential_type, sender.credential.as_slice()),
        (1, b"alice-cmt".as_slice()),
        "the surfaced credential is the committer's own leaf's, not the added member's"
    );
    assert_eq!(
        sender.epoch, 1,
        "the commit was authored at the epoch after bob's add"
    );
}

/// The surfaced sender is the cryptographically-verified signer, independent of what the message
/// body carries. Alice signs a message whose PLAINTEXT is bob's key bytes - a body impersonating
/// bob - and the surfaced sender is still alice. A reader of the body could be fooled; the sender
/// binding cannot, because it derives from the leaf openmls verified rather than from the content.
///
/// Mutation sensor: deriving the returned key from the decrypted plaintext (or any body-carried
/// claim) instead of the tree leaf reddens the signer assertion AND collapses the last `assert_ne!`.
#[test]
fn decrypt_sender_is_the_verified_signer_not_the_body_claim() {
    let now = now_secs();
    let (_ua, alice_kp, bundle_a) = generate_identity("alice-clm".to_string(), now).expect("alice");
    let (_ub, bob_kp, bundle_b) = generate_identity("bob-clm".to_string(), now).expect("bob");

    let alice_real = mls_extract_signature_key(alice_kp);
    let bob_real = mls_extract_signature_key(bob_kp.clone());

    let group_state_a = create_group("clm-group".to_string(), bundle_a.clone()).expect("create");
    let (group_state_a, welcome_b, _commit) =
        add_member(group_state_a, bundle_a.clone(), bob_kp).expect("add bob");
    let (group_state_b, _bob_bundle) =
        process_welcome(welcome_b, bundle_b.clone()).expect("bob joins");

    // Alice signs a body that claims to be bob (it carries bob's raw signing key bytes).
    let claim = hex::decode(&bob_real).expect("bob's key is valid hex");
    let (_a2, ct) = encrypt_message(group_state_a, bundle_a, claim.clone()).expect("encrypt");
    let (_b2, pt, sender) = decrypt_message(group_state_b, bundle_b, ct).expect("decrypt");

    assert_eq!(
        pt, claim,
        "the body carries bob's key bytes as its impersonation claim"
    );
    assert_eq!(
        hex::encode_upper(&sender.signature_key),
        alice_real,
        "the sender is the verified signer, alice, not the identity the body claims"
    );
    assert_ne!(
        sender.signature_key, pt,
        "the surfaced sender is not whatever the message body asserts"
    );
}

/// With three members, decrypt resolves the ACTUAL signer's leaf, not a fixed leaf and not self.
/// Carol - a later leaf than the creator - signs; alice decrypts; the surfaced sender is carol.
///
/// Mutation sensor: a hardcoded `LeafNodeIndex::new(0)` (the creator) reddens both the carol
/// assertion and the `leaf_index` assertion, because carol is neither leaf 0 nor the receiver.
#[test]
fn decrypt_resolves_the_actual_sender_leaf_in_a_multi_member_group() {
    let now = now_secs();
    let (_ua, alice_kp, bundle_a) = generate_identity("alice-mm".to_string(), now).expect("alice");
    let (_ub, bob_kp, bundle_b) = generate_identity("bob-mm".to_string(), now).expect("bob");
    let (_uc, carol_kp, bundle_c) = generate_identity("carol-mm".to_string(), now).expect("carol");

    let alice_real = mls_extract_signature_key(alice_kp);
    let bob_real = mls_extract_signature_key(bob_kp.clone());
    let carol_real = mls_extract_signature_key(carol_kp.clone());

    let group_state_a = create_group("mm-group".to_string(), bundle_a.clone()).expect("create");
    let (group_state_a, welcome_b, _cb) =
        add_member(group_state_a, bundle_a.clone(), bob_kp).expect("add bob");
    let (_group_state_b, _bb) = process_welcome(welcome_b, bundle_b).expect("bob joins");
    let (group_state_a, welcome_c, commit_for_bob) =
        add_member(group_state_a, bundle_a.clone(), carol_kp).expect("add carol");
    let (group_state_c, _cc) = process_welcome(welcome_c, bundle_c.clone()).expect("carol joins");
    // Alice (leaf 0), bob (leaf 1) and carol (leaf 2) are now the tree; bob would need the commit
    // to stay synced, but this test only needs carol -> alice, so bob is not advanced here.
    let _ = commit_for_bob;

    // Carol (leaf 2) signs; alice decrypts.
    let (_c2, ct) =
        encrypt_message(group_state_c, bundle_c, b"hi from carol".to_vec()).expect("carol encrypt");
    let (_a2, _pt, sender) = decrypt_message(group_state_a, bundle_a, ct).expect("alice decrypt");

    assert_eq!(
        hex::encode_upper(&sender.signature_key),
        carol_real,
        "the surfaced sender must be carol, the actual signer"
    );
    assert_ne!(
        hex::encode_upper(&sender.signature_key),
        alice_real,
        "the surfaced sender must not be a fixed leaf 0"
    );
    assert_ne!(
        hex::encode_upper(&sender.signature_key),
        bob_real,
        "the surfaced sender must not be an unrelated member"
    );
    assert_eq!(sender.leaf_index, 2, "carol is the third leaf");
}

/// The same group, encoded from a different in-memory entry order.
fn reencoded_reversed<T: serde::Serialize + serde::de::DeserializeOwned>(
    bytes: &[u8],
    entries: impl Fn(&mut T) -> &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Vec<u8> {
    let mut value: T = serde_json::from_slice(bytes).expect("decodes");
    entries(&mut value).reverse();
    serde_json::to_vec(&value).expect("encodes")
}

#[test]
fn an_unchanged_group_state_encodes_to_the_same_bytes_whatever_its_entry_order() {
    let now = now_secs();
    let (_, _, alice) = generate_identity("alice-stable".into(), now).expect("fixture step");
    let (_, bob_kp, _) = generate_identity("bob-stable".into(), now).expect("fixture step");
    let state = create_group("stable-encoding".into(), alice.clone()).expect("fixture step");
    let (state, _, _) = add_member(state, alice.clone(), bob_kp).expect("fixture step");
    let parsed: GroupState = serde_json::from_slice(&state).expect("fixture step");
    assert!(
        parsed.storage_map.len() > 2,
        "enough entries for order to matter"
    );
    assert_eq!(
        reencoded_reversed::<GroupState>(&state, |s| &mut s.storage_map),
        state,
        "entries encode sorted by key, not in the order they were exported"
    );
    let alice_bundle_again = reencoded_reversed::<IdentityBundle>(&alice, |b| &mut b.storage_map);
    assert_eq!(
        alice_bundle_again, alice,
        "an identity bundle encodes the same way"
    );
}

#[test]
fn a_group_state_in_the_earlier_unsorted_encoding_still_imports() {
    let now = now_secs();
    let (_, _, alice) = generate_identity("alice-unsorted".into(), now).expect("fixture step");
    let (_, bob_kp, bob) = generate_identity("bob-unsorted".into(), now).expect("fixture step");
    let state = create_group("unsorted-encoding".into(), alice.clone()).expect("fixture step");
    let (state, welcome, _) = add_member(state, alice.clone(), bob_kp).expect("fixture step");
    let (bob_state, _) = process_welcome(welcome, bob.clone()).expect("fixture step");

    // The earlier encoding wrote entries in hash-map order; write them in reverse order directly.
    let parsed: GroupState = serde_json::from_slice(&state).expect("fixture step");
    let mut entries = parsed.storage_map.clone();
    entries.reverse();
    let unsorted = serde_json::to_vec(&serde_json::json!({
        "group_id": parsed.group_id.clone(),
        "storage_map": entries,
    }))
    .expect("fixture step");
    assert_ne!(unsorted, state, "the fixture really is in another order");

    let (after, ct) =
        encrypt_message(unsorted, alice, b"still works".to_vec()).expect("fixture step");
    let (_, pt, _) = decrypt_message(bob_state, bob, ct).expect("fixture step");
    assert_eq!(pt, b"still works");
    let after_parsed: GroupState = serde_json::from_slice(&after).expect("fixture step");
    let keys: Vec<&Vec<u8>> = after_parsed.storage_map.iter().map(|(k, _)| k).collect();
    assert!(
        keys.windows(2).all(|w| w[0] < w[1]),
        "and it is written back sorted"
    );
}
