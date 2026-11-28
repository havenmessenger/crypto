//! A member's renewed `did_webvh` leaf keeps its member, in a group: a Commit that renews the committer's leaf with a
//! longer log of the same DID, under a new signing key that log authorizes, is taken, and so is one that names the
//! member's MIMI URI for the first time; one whose leaf carries a log of another SCID naming the same user, a log that
//! renames the user or drops the URI, or a key the new log does not authorize is refused, each with the refusal's
//! `Credential` reason. The rule itself is `crate::credential::is_valid_fleet_successor`; these tests show the receive
//! path applies it, reading each leaf with its own signature key.

use mls_didwebvh::controller::DidLog;
use mls_didwebvh::CodePoints;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tls_codec::{Deserialize as _, Serialize as _};

use crate::credential::fixtures::{append_naming, appended, device, log, of};
use crate::mls::commit_refusal::{CommitRefusal, CommitRefusalReason};
use crate::mls::MlsSigner;

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const ALICE: &str = "mimi://example.com/u/alice";
const BOB: &str = "mimi://example.com/u/bob";

fn did_webvh() -> CredentialType {
    CredentialType::Other(CodePoints::DEFAULT.credential_type())
}

fn capabilities() -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![SUITE])
        .credentials(vec![CredentialType::Basic, did_webvh()])
        .build()
}

/// The signer whose Ed25519 private key is `[seed; 32]`, and so whose public key is `device(seed)`.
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

struct Member {
    provider: OpenMlsRustCrypto,
    signer: MlsSigner,
    group: MlsGroup,
}

/// Alice (leaf 0, `alice` under device key 10) and Bob (leaf 1, `bob` under device key 20), both with `did_webvh`
/// leaves, each with its own state of the group.
fn alice_and_bob(alice_log: &DidLog) -> (Member, Member) {
    let alice_provider = OpenMlsRustCrypto::default();
    let alice_signer = signer(10);
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .capabilities(capabilities())
        .use_ratchet_tree_extension(true)
        .build();
    let mut alice_group = MlsGroup::new(
        &alice_provider,
        &alice_signer,
        &config,
        with_key(of(alice_log), 10),
    )
    .unwrap();

    let bob_provider = OpenMlsRustCrypto::default();
    let bob_signer = signer(20);
    let bob_log = log("bob", 2, &[device(20)], &[BOB]);
    let key_package = KeyPackage::builder()
        .leaf_node_capabilities(capabilities())
        .build(
            SUITE,
            &bob_provider,
            &bob_signer,
            with_key(of(&bob_log), 20),
        )
        .unwrap();
    let (_, welcome, _) = alice_group
        .add_members(
            &alice_provider,
            &alice_signer,
            &[key_package.key_package().clone()],
        )
        .unwrap();
    alice_group.merge_pending_commit(&alice_provider).unwrap();
    let welcome =
        MlsMessageIn::tls_deserialize_exact(welcome.tls_serialize_detached().unwrap()).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = welcome.extract() else {
        panic!("a Welcome");
    };
    let bob_group = StagedWelcome::new_from_welcome(
        &bob_provider,
        &MlsGroupJoinConfig::default(),
        welcome,
        None,
    )
    .unwrap()
    .into_group(&bob_provider)
    .unwrap();
    (
        Member {
            provider: alice_provider,
            signer: alice_signer,
            group: alice_group,
        },
        Member {
            provider: bob_provider,
            signer: bob_signer,
            group: bob_group,
        },
    )
}

/// Alice's Commit renewing her leaf with `credential` under the signer `[new_seed; 32]` (her own key when `new_seed`
/// is 10), as Bob stages it, and the answer of the leaf-identity check on Bob's side.
fn bob_checks_alices_renewal(
    alice_log: &DidLog,
    credential: Credential,
    new_seed: u8,
) -> Result<(), CommitRefusal> {
    let (mut alice, mut bob) = alice_and_bob(alice_log);
    let new_signer = signer(new_seed);
    let bundle = alice
        .group
        .commit_builder()
        .leaf_node_parameters(LeafNodeParameters::default())
        .load_psks(alice.provider.storage())
        .unwrap()
        .build_with_new_signer(
            alice.provider.rand(),
            alice.provider.crypto(),
            &alice.signer,
            NewSignerBundle {
                signer: &new_signer,
                credential_with_key: with_key(credential, new_seed),
            },
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice.provider)
        .unwrap();
    let (commit, _, _) = bundle.into_messages();
    let commit =
        MlsMessageIn::tls_deserialize_exact(commit.tls_serialize_detached().unwrap()).unwrap();
    let processed = bob
        .group
        .process_message(&bob.provider, commit.try_into_protocol_message().unwrap())
        .unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("Alice's Commit stages");
    };
    assert!(
        staged.update_path_leaf_node().is_some(),
        "the Commit renews Alice's leaf"
    );
    super::require_leaf_identity_kept(&bob.group, &staged, LeafNodeIndex::new(0))
}

fn reason(answer: &Result<(), CommitRefusal>) -> Option<CommitRefusalReason> {
    answer.as_ref().err().map(CommitRefusal::reason)
}

#[test]
fn a_renewal_with_a_longer_log_under_a_key_it_authorizes_is_taken() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let v2 = appended(&v1, 1, &[device(10), device(11)]);
    assert_eq!(
        bob_checks_alices_renewal(&v1, of(&v2), 11).map_err(|e| e.reason()),
        Ok(())
    );
    assert_eq!(
        bob_checks_alices_renewal(&v1, of(&v1), 10).map_err(|e| e.reason()),
        Ok(()),
        "the same leaf"
    );
}

#[test]
fn a_renewal_under_a_key_the_new_log_does_not_authorize_is_refused() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let v2 = appended(&v1, 1, &[device(10)]);
    assert_eq!(
        reason(&bob_checks_alices_renewal(&v1, of(&v2), 11)),
        Some(CommitRefusalReason::Credential),
        "PLANT-LEAF-DIDWEBVH-KEY: a new key read with the old leaf's"
    );
}

#[test]
fn a_renewal_with_another_scid_naming_the_same_user_is_refused() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let impostor = log("alice", 3, &[device(10)], &[ALICE]);
    assert_eq!(
        reason(&bob_checks_alices_renewal(&v1, of(&impostor), 10)),
        Some(CommitRefusalReason::Credential),
        "PLANT-LEAF-DIDWEBVH-SCID"
    );
}

#[test]
fn a_renewal_that_renames_the_user_is_refused() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let renamed = append_naming(&v1, 1, &[device(10)], &["mimi://example.com/u/alice2"]);
    assert_eq!(
        reason(&bob_checks_alices_renewal(&v1, renamed, 10)),
        Some(CommitRefusalReason::Credential),
        "PLANT-LEAF-DIDWEBVH-URI"
    );
}

#[test]
fn a_renewal_from_a_did_webvh_leaf_to_a_basic_one_is_refused() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let basic: Credential = BasicCredential::new(ALICE.as_bytes().to_vec()).into();
    assert_eq!(
        reason(&bob_checks_alices_renewal(&v1, basic, 10)),
        Some(CommitRefusalReason::Credential)
    );
}

#[test]
fn a_renewal_that_names_the_user_for_the_first_time_is_taken() {
    let v1 = log("alice", 1, &[device(10)], &[]);
    let named = append_naming(&v1, 1, &[device(10)], &[ALICE]);
    assert_eq!(
        bob_checks_alices_renewal(&v1, named, 10).map_err(|e| e.reason()),
        Ok(()),
        "PLANT-LEAF-DIDWEBVH-FIRST-NAME"
    );
}

#[test]
fn a_renewal_that_drops_the_uri_is_refused() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let dropped = append_naming(&v1, 1, &[device(10)], &[]);
    assert_eq!(
        reason(&bob_checks_alices_renewal(&v1, dropped, 10)),
        Some(CommitRefusalReason::Credential),
        "PLANT-LEAF-DIDWEBVH-DROP"
    );
}
