//! A member's renewed `did_webvh` leaf keeps its member, in a group: a Commit that renews the committer's leaf with a
//! longer log of the same DID, under a new signing key that log authorizes, is taken, and so is one that names the
//! member's MIMI URI for the first time; one whose leaf carries a log of another SCID naming the same user, a log that
//! renames the user or drops the URI, or a key the new log does not authorize is refused, each with the refusal's
//! `Credential` reason. The rule itself is `crate::credential::is_valid_fleet_successor`; these tests show the receive
//! path applies it, reading each leaf with its own signature key, and that an app data room's receive function holds a
//! renewal to its caller's rule. A group without an app data dictionary takes no did_webvh leaf at all.

use mls_didwebvh::controller::DidLog;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tls_codec::{Deserialize as _, Serialize as _};

use crate::credential::fixtures::{append_naming, appended, device, log, of};
use crate::credential::{DidWebvhType, SuccessorRule};
use crate::mls::commit_refusal::{CommitRefusal, CommitRefusalReason};
use crate::mls::{GroupState, MlsSigner};

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const ALICE: &str = "mimi://example.com/u/alice";
const BOB: &str = "mimi://example.com/u/bob";

fn did_webvh() -> CredentialType {
    DidWebvhType::Suggested.into()
}

/// The credential types a leaf of this crate lists: Basic, and `did_webvh` under both.
fn listed() -> Vec<CredentialType> {
    let both = DidWebvhType::ALL.map(CredentialType::from);
    [CredentialType::Basic].into_iter().chain(both).collect()
}

/// A group of the native or MIMI lane, or a MIMI room keeping its state in the app data dictionary.
#[derive(Clone, Copy)]
enum Room {
    Plain,
    AppData,
}

/// [`capabilities`] and the app data dictionary with its AppDataUpdate proposals.
fn app_data_capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[SUITE]),
        Some(&[ExtensionType::AppDataDictionary]),
        Some(&[ProposalType::AppDataUpdate]),
        Some(&listed()),
    )
}

fn capabilities() -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![SUITE])
        .credentials(listed())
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
fn alice_and_bob(alice_log: &DidLog, room: Room) -> (Member, Member) {
    let alice_provider = OpenMlsRustCrypto::default();
    let alice_signer = signer(10);
    let bob_log = log("bob", 2, &[device(20)], &[BOB]);
    let config = match room {
        Room::Plain => MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .capabilities(capabilities())
            .use_ratchet_tree_extension(true)
            .build(),
        Room::AppData => MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .capabilities(app_data_capabilities())
            .use_ratchet_tree_extension(true)
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .with_group_context_extensions(
                Extensions::from_vec(vec![
                    Extension::AppDataDictionary(AppDataDictionaryExtension::new(
                        app_data_room_dictionary(&[alice_log, &bob_log]),
                    )),
                    Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                        &[ExtensionType::AppDataDictionary],
                        &[ProposalType::AppDataUpdate],
                        &[did_webvh()],
                    )),
                ])
                .unwrap(),
            )
            .build(),
    };
    let mut alice_group = MlsGroup::new(
        &alice_provider,
        &alice_signer,
        &config,
        with_key(of(alice_log), 10),
    )
    .unwrap();

    let bob_provider = OpenMlsRustCrypto::default();
    let bob_signer = signer(20);
    let key_package = KeyPackage::builder()
        .leaf_node_capabilities(match room {
            Room::Plain => capabilities(),
            Room::AppData => app_data_capabilities(),
        })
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
        &match room {
            Room::Plain => MlsGroupJoinConfig::default(),
            Room::AppData => MlsGroupJoinConfig::builder()
                .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
                .build(),
        },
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

/// An app data room's dictionary for a room of `logs`' members: `app_components` naming the did_webvh_heads record,
/// and the record holding each log's head, as the did_webvh group rules require.
fn app_data_room_dictionary(logs: &[&DidLog]) -> AppDataDictionary {
    let heads = crate::mimi::didwebvh_rules::heads_component();
    let mut record = mls_didwebvh::DidWebvhHeads::new();
    for log in logs {
        record.insert(mls_didwebvh::DidWebvhHead::from_log(log.verified()));
    }
    let mut dictionary = AppDataDictionary::new();
    let mut ids = vec![2];
    ids.extend_from_slice(&heads.to_be_bytes());
    dictionary.insert(crate::mimi::didwebvh_rules::APP_COMPONENTS, ids);
    dictionary.insert(heads, record.encode().unwrap());
    dictionary
}

/// Alice's Commit renewing her leaf with `credential` under the signer `[new_seed; 32]` (her own key when `new_seed`
/// is 10), TLS-encoded, and Bob, who has not processed it yet. In an app data room the Commit carries the update to
/// the did_webvh_heads record its new leaf calls for, when the new leaf's credential reads, so that the record's rules
/// hold and the successor rule alone decides.
fn alices_renewal(
    alice_log: &DidLog,
    credential: Credential,
    new_seed: u8,
    room: Room,
) -> (Member, Vec<u8>) {
    let (mut alice, bob) = alice_and_bob(alice_log, room);
    let new_signer = signer(new_seed);
    let heads = crate::mimi::didwebvh_rules::heads_component();
    let update = match room {
        Room::Plain => None,
        Room::AppData => {
            let bob_leaf = bob.group.own_leaf_node().unwrap().clone();
            let new_key = device(new_seed);
            crate::mimi::didwebvh_rules::heads_update(
                alice.group.extensions(),
                [
                    (bob_leaf.credential(), bob_leaf.signature_key().as_slice()),
                    (&credential, new_key.as_slice()),
                ]
                .into_iter(),
            )
            .unwrap_or(None)
        }
    };
    let proposals = update.iter().map(|update| {
        Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
            heads,
            update.clone(),
        )))
    });
    let mut stage = alice
        .group
        .commit_builder()
        .add_proposals(proposals)
        .leaf_node_parameters(LeafNodeParameters::default())
        .load_psks(alice.provider.storage())
        .unwrap();
    if let Some(update) = &update {
        let mut updater = stage.app_data_dictionary_updater();
        let after = crate::mimi::didwebvh_rules::resolve_heads(
            updater.old_value(heads),
            &[crate::mimi::app_data::Change::Update(update)],
        )
        .unwrap();
        updater.set(openmls::component::ComponentData::from_parts(
            heads,
            after.into(),
        ));
        let changes = updater.changes();
        stage.with_app_data_dictionary_updates(changes);
    }
    let bundle = stage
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
    (bob, commit.tls_serialize_detached().unwrap())
}

/// Alice's renewal as Bob stages it, and the answer of the leaf-identity check on Bob's side under the fleet rule.
fn bob_checks_alices_renewal(
    alice_log: &DidLog,
    credential: Credential,
    new_seed: u8,
) -> Result<(), CommitRefusal> {
    let (mut bob, commit) = alices_renewal(alice_log, credential, new_seed, Room::Plain);
    let commit = MlsMessageIn::tls_deserialize_exact(commit).unwrap();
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
    super::require_leaf_identity_kept(
        &bob.group,
        &staged,
        LeafNodeIndex::new(0),
        SuccessorRule::Fleet,
    )
}

/// Bob's group state as the crate's receive functions take it.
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

/// How one of the crate's receive functions answers Alice's renewal: `Ok` when it took the Commit, else the reason of
/// its refusal (`None` when it refused for something other than a [`CommitRefusal`]).
type PathAnswer = Result<(), Option<CommitRefusalReason>>;

fn path_answer<T>(answer: anyhow::Result<T>) -> PathAnswer {
    answer.map(|_| ()).map_err(|error| {
        error
            .downcast_ref::<CommitRefusal>()
            .map(CommitRefusal::reason)
    })
}

/// Alice's renewal in an app data room through the room's receive function: by default, and with each rule.
struct Paths {
    app_data: PathAnswer,
    app_data_fleet: PathAnswer,
    app_data_mimi: PathAnswer,
}

fn keep(
    _: u16,
    before: Option<&[u8]>,
    _: &[crate::mimi::app_data::Change<'_>],
) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(before.map(<[u8]>::to_vec))
}

fn through_every_path(alice_log: &DidLog, credential: &Credential, new_seed: u8) -> Paths {
    let (bob, commit) = alices_renewal(alice_log, credential.clone(), new_seed, Room::AppData);
    let state = state_of(&bob);
    let with = |rule| {
        path_answer(crate::mimi::app_data::mimi_process_commit_app_data_with(
            state.clone(),
            Vec::new(),
            commit.clone(),
            &keep,
            rule,
        ))
    };
    Paths {
        app_data: path_answer(crate::mimi::app_data::mimi_process_commit_app_data(
            state.clone(),
            Vec::new(),
            commit.clone(),
            &keep,
        )),
        app_data_fleet: with(SuccessorRule::Fleet),
        app_data_mimi: with(SuccessorRule::Mimi),
    }
}

/// Alice's renewal in a group that keeps no app data dictionary, through the native lane's receive function and the
/// MIMI lane's, by default and with the fleet rule: each one's refusal words.
fn outside_app_data(alice_log: &DidLog, credential: &Credential, new_seed: u8) -> Vec<String> {
    let (bob, commit) = alices_renewal(alice_log, credential.clone(), new_seed, Room::Plain);
    let state = state_of(&bob);
    let words =
        |answer: anyhow::Result<()>| answer.err().map_or_else(String::new, |e| format!("{e:#}"));
    vec![
        words(
            crate::mls::groups::mls_process_commit(state.clone(), Vec::new(), commit.clone())
                .map(|_| ()),
        ),
        words(
            crate::mimi::mls_process_commit_appsync(state.clone(), Vec::new(), commit.clone())
                .map(|_| ()),
        ),
        words(
            crate::mimi::mls_process_commit_appsync_with(
                state,
                Vec::new(),
                commit,
                crate::mls::JoinLifetimes::Verify,
                SuccessorRule::Fleet,
            )
            .map(|_| ()),
        ),
    ]
}

const REFUSED: PathAnswer = Err(Some(CommitRefusalReason::Credential));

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

#[test]
fn a_first_naming_is_taken_where_members_order_commits_and_refused_where_a_hub_does() {
    let v1 = log("alice", 1, &[device(10)], &[]);
    let named = append_naming(&v1, 1, &[device(10)], &[ALICE]);
    let paths = through_every_path(&v1, &named, 10);
    assert_eq!(
        paths.app_data, REFUSED,
        "PLANT-PATH-APP-DATA: the app data room's default, a hub's rule, refuses it"
    );
    assert_eq!(
        paths.app_data_fleet,
        Ok(()),
        "PLANT-PATH-WITH: the caller's fleet rule takes it"
    );
    assert_eq!(
        paths.app_data_mimi, REFUSED,
        "PLANT-PATH-WITH: the caller's MIMI rule refuses it"
    );
}

#[test]
fn a_rename_or_another_scid_is_refused_on_every_path() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let renamed = append_naming(&v1, 1, &[device(10)], &["mimi://example.com/u/alice2"]);
    let impostor = of(&log("alice", 3, &[device(10)], &[ALICE]));
    for (what, credential) in [("a rename", renamed), ("another SCID", impostor)] {
        let paths = through_every_path(&v1, &credential, 10);
        for (path, answer) in [
            ("app data", paths.app_data),
            ("app data with fleet", paths.app_data_fleet),
            ("app data with mimi", paths.app_data_mimi),
        ] {
            assert_eq!(answer, REFUSED, "{what} through {path}");
        }
    }
}

#[test]
fn a_kept_uri_renewal_is_taken_on_every_path() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let v2 = of(&appended(&v1, 1, &[device(10), device(11)]));
    let paths = through_every_path(&v1, &v2, 11);
    assert_eq!(paths.app_data, Ok(()));
    assert_eq!(paths.app_data_fleet, Ok(()));
    assert_eq!(paths.app_data_mimi, Ok(()));
}

/// A group that keeps no app data dictionary cannot name the did_webvh record, so a renewal bringing a did_webvh leaf
/// into it is refused on every path, whatever the successor rule.
#[test]
fn a_did_webvh_renewal_outside_an_app_data_room_is_refused_on_every_path() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let v2 = of(&appended(&v1, 1, &[device(10), device(11)]));
    for words in outside_app_data(&v1, &v2, 11) {
        assert!(
            words.contains(crate::mimi::didwebvh_rules::NOT_AN_APP_DATA_ROOM),
            "PLANT-OUTSIDE-APP-DATA: {words:?}"
        );
    }
}

/// `credential` with the same content under the other `did_webvh` type.
fn under_the_other_type(credential: &Credential) -> Credential {
    Credential::new(
        DidWebvhType::PrivateUse.into(),
        credential.serialized_content().to_vec(),
    )
}

/// Every leaf lists both types, so MLS itself would take a leaf that comes back under the other one: the successor rule
/// alone refuses it, in a Commit on every path and in an Update proposal, which another member's Commit would take in.
#[test]
fn a_renewal_that_changes_the_did_webvh_type_is_refused_by_commit_and_by_proposal() {
    let v1 = log("alice", 1, &[device(10)], &[ALICE]);
    let v2 = appended(&v1, 1, &[device(10)]);
    for newer in [&v1, &v2] {
        let other = under_the_other_type(&of(newer));
        let paths = through_every_path(&v1, &other, 10);
        assert_eq!(paths.app_data, REFUSED, "PLANT-SUCCESSOR-TYPE");
        assert_eq!(paths.app_data_fleet, REFUSED, "PLANT-SUCCESSOR-TYPE");
        assert_eq!(paths.app_data_mimi, REFUSED, "PLANT-SUCCESSOR-TYPE");

        for (credential, taken) in [(of(newer), true), (other, false)] {
            let (mut alice, bob) = alice_and_bob(&v1, Room::AppData);
            let (update, _) = alice
                .group
                .propose_self_update(
                    &alice.provider,
                    &alice.signer,
                    LeafNodeParameters::builder()
                        .with_credential_with_key(with_key(credential, 10))
                        .build(),
                )
                .unwrap();
            let held = crate::mimi::app_data::mimi_process_proposal_app_data(
                state_of(&bob),
                Vec::new(),
                update.tls_serialize_detached().unwrap(),
            );
            assert_eq!(held.is_ok(), taken, "PLANT-SUCCESSOR-TYPE: by proposal");
        }
    }
}
