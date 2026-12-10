//! Native MLS group operations - the Haven-to-Haven messaging path. The Dart-exposed entry
//! points a consuming application defines are thin delegators over the functions here.
//!
//! The MLS wire format and the INV-MLS-002 / INV-CRYPTO-AGILITY-001 inbound
//! accept-gate calls (`suite_policy::gate_inbound_*`) are proven by a client/server conformance
//! test suite plus this crate's own KATs.
//!
//! Lint posture: this module allows several pedantic/style lints with justification rather than
//! fixing them, because fixing some of them would be a logic edit on a KAT-pinned crypto path
//! (see per-lint comments below). `unwrap_used` is allowed module-wide ONLY because every
//! `.unwrap()` here is the SAME pattern - acquiring an in-memory `RwLock` guard on a
//! freshly-created, single-threaded `OpenMlsRustCrypto` provider's storage, where
//! lock poisoning is unreachable (no panic is ever held across these guards). This
//! does not relax the gate on any fallible operation (those all use
//! `?`/`map_err`).
#![allow(
    clippy::unwrap_used, // in-memory provider RwLock guards only (see module doc)
    clippy::uninlined_format_args, // format-arg style only, not a correctness concern
    clippy::missing_panics_doc, // no panic-doc convention adopted in this crate
    clippy::needless_pass_by_value, // owned params so zeroize can wipe the caller's buffer on drop
    clippy::doc_markdown, // doc comments cite OpenMLS/KeyPackage/etc. type names verbatim
    clippy::unnecessary_fallible_conversions, // try_from kept - it is the error-handling path
    // The two below are genuine idiom-cleanup candidates, allowed rather than fixed here because
    // fixing them is a logic edit on a KAT-pinned crypto path, deferred to a later pass:
    clippy::manual_let_else, // remove_member_by_credential closure
    clippy::useless_conversion // process_welcome `ratchet_tree.into()`
)]

use openmls::ciphersuite::signature::SignaturePublicKey;
use openmls::credentials::{BasicCredential, CredentialWithKey};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use std::convert::TryFrom;
use std::mem;
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use zeroize::{Zeroize, Zeroizing};

use crate::mls::pending::{open_group, staged, PendingCommit, WelcomeForm};
use crate::mls::{make_lifetime, GroupState, IdentityBundle, MlsSigner};

/// The removal semantics of a complete MLS `Proposal` wire value.
///
/// This classifies the proposal itself, not an enclosing MLS message. Callers
/// that receive a public MLS message must first extract its complete proposal
/// field and then pass that field here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalClassification {
    Remove,
    SelfRemove,
    Other,
}

/// One concrete MLS tree leaf.
///
/// Higher-level identity types remain outside crypto-core.  Callers that use a
/// self-certifying identity derive it from `signature_key`, while
/// `credential_identity` exposes the BasicCredential bytes for diagnostics and
/// migration audits.  `leaf_index` is the only unambiguous removal address when
/// two leaves carry the same identity material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedMlsMember {
    pub leaf_index: u32,
    pub credential_identity: Vec<u8>,
    pub signature_key: String,
}

/// Classify a complete MLS `Proposal` wire value.
///
/// The input is bounded before TLS decoding and must contain exactly one
/// proposal. A malformed or trailing-byte value is refused rather than being
/// classified as an ordinary proposal.
pub fn classify_proposal(proposal_bytes: &[u8]) -> anyhow::Result<ProposalClassification> {
    crate::mls::check_wire_size(proposal_bytes, "classify_proposal proposal")?;
    let (proposal, trailing) = ProposalIn::tls_deserialize_bytes(proposal_bytes)
        .map_err(|error| anyhow::anyhow!("Invalid MLS Proposal: {error}"))?;
    if !trailing.is_empty() {
        anyhow::bail!("MLS Proposal has trailing bytes");
    }

    Ok(match proposal {
        ProposalIn::Remove(_) => ProposalClassification::Remove,
        ProposalIn::SelfRemove => ProposalClassification::SelfRemove,
        _ => ProposalClassification::Other,
    })
}

pub fn regenerate_key_package(
    bundle_bytes: Vec<u8>,
    now_secs: i64,
) -> anyhow::Result<(String, Vec<u8>, Vec<u8>)> {
    regenerate_key_package_with_capabilities(bundle_bytes, now_secs, None, None)
}

pub(crate) fn regenerate_key_package_with_capabilities(
    bundle_bytes: Vec<u8>,
    now_secs: i64,
    required_capabilities: Option<Capabilities>,
    leaf_extensions: Option<Extensions<LeafNode>>,
) -> anyhow::Result<(String, Vec<u8>, Vec<u8>)> {
    // The owned JSON-serialized bundle bytes carry the same plaintext private
    // key the deserialized IdentityBundle wipes on drop - wrap on entry so the raw input
    // buffer is wiped too, not just the typed struct it decodes into.
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    // 1. Deserialize the existing bundle. All five private fields
    //    (key_package_bundle, private_key, signature_scheme,
    //    public_key_bytes, user_id) are preserved.
    let mut old: IdentityBundle = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid bundle: {:?}", e))?;

    // 2. Reconstruct the signer + credential from the existing
    //    bytes - same private key, same scheme, same user_id.
    let provider = OpenMlsRustCrypto::default();

    #[cfg(not(feature = "did-webvh"))]
    let public_key = SignaturePublicKey::try_from(old.public_key_bytes.clone())
        .map_err(|_| anyhow::anyhow!("Invalid public key bytes in stored bundle"))?;

    // A member leaf's KeyPackage is an app data room's: it is refused here unless the caller asks for that room's
    // capabilities, and then built with the member's credential, capabilities and carrier bindings.
    if required_capabilities.is_none() {
        crate::mls::member_leaf::refuse_member_leaf(&old, "a plain room's KeyPackage")?;
    }
    #[cfg(feature = "did-webvh")]
    let member = match &old.member {
        Some(member) => Some((
            crate::mls::member_leaf::member_capabilities()?,
            crate::mls::member_leaf::member_leaf_extensions(member)?,
        )),
        None => None,
    };
    #[cfg(not(feature = "did-webvh"))]
    let member: Option<(Capabilities, Extensions<LeafNode>)> = {
        crate::mls::member_leaf::refuse_member_leaf(&old, "a build without did-webvh")?;
        None
    };
    #[cfg(feature = "did-webvh")]
    let credential_with_key = crate::mls::member_leaf::app_data_credential(&old)?;
    #[cfg(not(feature = "did-webvh"))]
    let credential_with_key = CredentialWithKey {
        credential: BasicCredential::new(old.user_id.clone().into_bytes()).into(),
        signature_key: public_key,
    };

    let signer = MlsSigner {
        key: Zeroizing::new(old.private_key.clone()),
        scheme: old.signature_scheme,
    };

    // 3. Build a fresh KeyPackage. Same scheme + same credential +
    //    same signing key → identical authenticated identity from
    //    OpenMLS's perspective. Only the lifetime + the per-package
    //    encryption key (which OpenMLS auto-generates inside build)
    //    are fresh.
    // Checked conversion, not `as u64` - a negative `now_secs` must fail closed, not
    // silently become `u64::MAX` and panic/wrap inside `make_lifetime`'s arithmetic.
    let now_secs_u64 = u64::try_from(now_secs)
        .map_err(|_| anyhow::anyhow!("now_secs must be non-negative, got {now_secs}"))?;
    let lifetime = make_lifetime(now_secs_u64)?;

    // A refreshed package must advertise the same proposal capabilities as
    // the package it replaces. In particular, a MIMI member that drops its
    // AppSync capability would prevent the next participant-list Add commit.
    let capabilities = old
        .key_package_bundle
        .as_ref()
        .map(|bundle| bundle.key_package().leaf_node().capabilities().clone());
    let builder = KeyPackage::builder()
        .key_package_extensions(Extensions::empty())
        .key_package_lifetime(lifetime);
    let builder = match (member, required_capabilities.or(capabilities)) {
        (Some((capabilities, extensions)), _) => builder
            .leaf_node_capabilities(capabilities)
            .leaf_node_extensions(extensions),
        (None, Some(capabilities)) => match leaf_extensions {
            Some(extensions) => builder
                .leaf_node_capabilities(capabilities)
                .leaf_node_extensions(extensions),
            None => builder.leaf_node_capabilities(capabilities),
        },
        (None, None) => {
            builder.leaf_node_capabilities(crate::mls::capabilities::plain_leaf_capabilities())
        }
    };
    let new_key_package_bundle = builder.build(
        crate::suite_policy::mls_generation_suite(),
        &provider,
        &signer,
        credential_with_key,
    )?;

    let new_key_package = new_key_package_bundle.key_package();
    let new_key_package_bytes = new_key_package.tls_serialize_detached()?;

    // 4. Storage map - the fresh provider used to build the new
    //    KeyPackage has its own storage map. Per generate_identity's
    //    contract, this is exported so process_welcome on receivers
    //    can find the KeyPackage.
    let storage_map: Vec<(Vec<u8>, Vec<u8>)> = {
        let values = provider.storage().values.read().unwrap();
        values.clone().into_iter().collect()
    };

    // 5. Rebuild the IdentityBundle with the new KeyPackage portion
    //    + new storage_map, but PRESERVING private_key,
    //    signature_scheme, public_key_bytes, and user_id.
    let new_bundle = IdentityBundle {
        key_package_bundle: Some(new_key_package_bundle),
        // The storage map is replaced with the new KeyPackage's alone, so no other KeyPackage stays live.
        key_package_bundles: Vec::new(),
        private_key: mem::take(&mut old.private_key),
        signature_scheme: old.signature_scheme,
        public_key_bytes: mem::take(&mut old.public_key_bytes),
        user_id: old.user_id.clone(),
        storage_map,
        member: old.member.take(),
    };

    let new_bundle_bytes = crate::mls::zeroizing_json(&new_bundle)?;

    // `old` drops here (its private_key/public_key_bytes were taken above, leaving empty
    // placeholders; Drop still zeroizes whatever remains, e.g. old.storage_map, harmlessly).
    Ok((
        mem::take(&mut old.user_id),
        new_key_package_bytes,
        new_bundle_bytes.to_vec(),
    ))
}

pub fn create_group(group_id: String, bundle_bytes: Vec<u8>) -> anyhow::Result<Vec<u8>> {
    // Wrap the owned input on entry (see regenerate_key_package's comment).
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    let mut identity: IdentityBundle = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid bundle: {:?}", e))?;

    let provider = OpenMlsRustCrypto::default();

    // Explicit generation-suite call, not openmls's default.
    // Today's default already resolves to 0x0001 (this is a strengthening, not a behavior
    // change) - see suite_policy.rs's module doc for WHY the seam exists.
    let group_config = MlsGroupCreateConfig::builder()
        .ciphersuite(crate::suite_policy::mls_generation_suite())
        .wire_format_policy(WireFormatPolicy::default())
        .capabilities(crate::mls::capabilities::plain_leaf_capabilities())
        .build();

    let signer = MlsSigner {
        key: Zeroizing::new(mem::take(&mut identity.private_key)),
        scheme: identity.signature_scheme,
    };

    crate::mls::member_leaf::refuse_member_leaf(&identity, "a plain room")?;
    let public_key = SignaturePublicKey::try_from(mem::take(&mut identity.public_key_bytes))
        .map_err(|_| anyhow::anyhow!("Invalid public key bytes"))?;

    let credential = BasicCredential::new(mem::take(&mut identity.user_id).into_bytes());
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
    .map_err(|e| anyhow::anyhow!("Error creating group: {:?}", e))?;

    // Export storage
    // provider.storage() returns &MemoryStorage
    // MemoryStorage has pub values: RwLock<HashMap<...>>
    let storage_map = {
        let values = provider.storage().values.read().unwrap();
        values.clone().into_iter().collect()
    };

    let state = GroupState {
        group_id: group.group_id().to_vec(),
        storage_map,
    };

    let state_bytes = crate::mls::zeroizing_json(&state)?;

    Ok(state_bytes.to_vec())
}

pub fn encrypt_message(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    message_bytes: Vec<u8>,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    encrypt_with(group_state_bytes, bundle_bytes, message_bytes, &[])
}

/// [`encrypt_message`], carrying `authenticated_data` in the message's framing (empty for none).
pub(crate) fn encrypt_with(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    message_bytes: Vec<u8>,
    authenticated_data: &[u8],
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    encrypt_staged(
        group_state_bytes,
        bundle_bytes,
        message_bytes,
        |group, _| stage_authenticated_data(group, authenticated_data),
    )
}

/// [`encrypt_message`], with `prepare` given the loaded group and the message before it is encrypted, to set what the
/// message's framing carries.
pub(crate) fn encrypt_staged(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    message_bytes: Vec<u8>,
    prepare: impl FnOnce(&mut MlsGroup, &[u8]) -> anyhow::Result<()>,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    // Wrap both owned secret-bearing inputs on entry (see
    // regenerate_key_package's comment). message_bytes is the application plaintext being
    // encrypted, not MLS key material.
    let group_state_bytes = Zeroizing::new(group_state_bytes);
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    let mut state: GroupState = serde_json::from_slice(&group_state_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid group state: {:?}", e))?;

    let provider = OpenMlsRustCrypto::default();

    // Inject storage
    {
        let mut values = provider.storage().values.write().unwrap();
        *values = mem::take(&mut state.storage_map).into_iter().collect();
    }

    let ciphertext = encrypt_in_staged(
        &provider,
        &state.group_id,
        &bundle_bytes,
        &message_bytes,
        prepare,
    )?;

    // Export updated storage
    let new_storage_map = {
        let values = provider.storage().values.read().unwrap();
        values.clone().into_iter().collect()
    };

    let new_state = GroupState {
        group_id: mem::take(&mut state.group_id),
        storage_map: new_storage_map,
    };
    let new_group_state = crate::mls::zeroizing_json(&new_state)?;

    Ok((new_group_state.to_vec(), ciphertext))
}

/// Encrypt `message` to the group whose storage `provider` holds. Returns the ciphertext; the group's
/// new secrets are in `provider`'s storage afterwards.
pub(crate) fn encrypt_in(
    provider: &OpenMlsRustCrypto,
    group_id: &[u8],
    bundle_bytes: &[u8],
    message: &[u8],
) -> anyhow::Result<Vec<u8>> {
    encrypt_in_with(provider, group_id, bundle_bytes, message, &[])
}

/// [`encrypt_in`], carrying `authenticated_data` in the message's framing. Empty data sets nothing, so such a message
/// is framed exactly as one made without it.
pub(crate) fn encrypt_in_with(
    provider: &OpenMlsRustCrypto,
    group_id: &[u8],
    bundle_bytes: &[u8],
    message: &[u8],
    authenticated_data: &[u8],
) -> anyhow::Result<Vec<u8>> {
    encrypt_in_staged(provider, group_id, bundle_bytes, message, |group, _| {
        stage_authenticated_data(group, authenticated_data)
    })
}

/// What a message sent without a franking tag carries: `authenticated_data`, if any. Refused in a room whose hub
/// franks, where receivers discard a message without the tag.
fn stage_authenticated_data(group: &mut MlsGroup, authenticated_data: &[u8]) -> anyhow::Result<()> {
    #[cfg(feature = "mimi-app-data")]
    crate::mimi::franking::refuse_unfranked(group)?;
    if !authenticated_data.is_empty() {
        crate::mls::authenticated_data::check_outgoing(group, authenticated_data)?;
        group.set_aad(authenticated_data.to_vec());
    }
    Ok(())
}

/// [`encrypt_in`], with `prepare` given the loaded group and the message before it is encrypted, to set what the
/// message's framing carries. What it sets is cleared after the message.
pub(crate) fn encrypt_in_staged(
    provider: &OpenMlsRustCrypto,
    group_id: &[u8],
    bundle_bytes: &[u8],
    message: &[u8],
    prepare: impl FnOnce(&mut MlsGroup, &[u8]) -> anyhow::Result<()>,
) -> anyhow::Result<Vec<u8>> {
    let mut identity: IdentityBundle = serde_json::from_slice(bundle_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid bundle: {:?}", e))?;

    let signer = MlsSigner {
        key: Zeroizing::new(mem::take(&mut identity.private_key)),
        scheme: identity.signature_scheme,
    };

    let group_id = GroupId::from_slice(group_id);
    let mut group = MlsGroup::load(provider.storage(), &group_id)
        .map_err(|e| anyhow::anyhow!("Error loading group: {:?}", e))?
        .ok_or_else(|| anyhow::anyhow!("Group not found in storage"))?;

    prepare(&mut group, message)?;
    #[cfg(not(feature = "virtual-clients"))]
    let message = group
        .create_message(provider, &signer, message)
        .map_err(|e| anyhow::anyhow!("Encryption error: {:?}", e));
    #[cfg(feature = "virtual-clients")]
    let message = crate::mls::single_sender::create_message(&mut group, provider, &signer, message)
        .map_err(|e| anyhow::anyhow!("Encryption error: {:?}", e));
    group.set_aad(Vec::new());
    #[cfg(feature = "mimi-app-data")]
    group
        .set_safe_aad(Vec::new())
        .map_err(|e| anyhow::anyhow!("clearing the Safe AAD: {e:?}"))?;

    Ok(message?.tls_serialize_detached()?)
}

/// Why the native receive paths refuse a commit covering AppDataUpdate proposals, which only the MIMI lane resolves
/// (INV-MIMI-003).
pub const NATIVE_REFUSES_APP_DATA_COMMIT: &str =
    "a native group refuses an app data commit: resolving AppDataUpdate is the MIMI lane's";

pub fn decrypt_message(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    ciphertext_bytes: Vec<u8>,
) -> anyhow::Result<(Vec<u8>, Vec<u8>, crate::mls::AuthenticatedSender)> {
    // Wrap on entry (see regenerate_key_package's comment). bundle_bytes carries no
    // information this function's body reads - a caller may still pass the real bundle bytes,
    // so it's wrapped and held (never read) purely for its wipe-on-drop side effect.
    let group_state_bytes = Zeroizing::new(group_state_bytes);
    let _bundle_bytes = Zeroizing::new(bundle_bytes);
    let mut state: GroupState = serde_json::from_slice(&group_state_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid group state: {:?}", e))?;

    let provider = OpenMlsRustCrypto::default();

    // Inject storage
    {
        let mut values = provider.storage().values.write().unwrap();
        *values = mem::take(&mut state.storage_map).into_iter().collect();
    }

    let (content, sender, _) = decrypt_in_with_data(&provider, &state.group_id, &ciphertext_bytes)?;

    // Export updated storage
    let new_storage_map = {
        let values = provider.storage().values.read().unwrap();
        values.clone().into_iter().collect()
    };

    let new_state = GroupState {
        group_id: mem::take(&mut state.group_id),
        storage_map: new_storage_map,
    };
    let new_group_state = crate::mls::zeroizing_json(&new_state)?;

    Ok((new_group_state.to_vec(), content, sender))
}

/// [`decrypt_message`], also returning the authenticated data the message's framing carries.
pub(crate) fn decrypt_with_data(
    group_state_bytes: Vec<u8>,
    ciphertext_bytes: Vec<u8>,
) -> anyhow::Result<crate::mls::authenticated_data::DecryptedWithAuthenticatedData> {
    let (state, content, sender, authenticated_data, ()) =
        decrypt_inspected(group_state_bytes, ciphertext_bytes, |_| ())?;
    Ok((state, content, sender, authenticated_data))
}

/// (newGroupState, plaintext, sender, authenticatedData, inspected), as [`decrypt_inspected`] returns them.
pub(crate) type DecryptedInspected<T> = (
    Vec<u8>,
    Vec<u8>,
    crate::mls::AuthenticatedSender,
    Vec<u8>,
    T,
);

/// [`decrypt_with_data`], also returning what `inspect` reads from the processed message before its content is taken:
/// (newGroupState, plaintext, sender, authenticatedData, inspected).
pub(crate) fn decrypt_inspected<T>(
    group_state_bytes: Vec<u8>,
    ciphertext_bytes: Vec<u8>,
    inspect: impl FnOnce(&ProcessedMessage) -> T,
) -> anyhow::Result<DecryptedInspected<T>> {
    let group_state_bytes = Zeroizing::new(group_state_bytes);
    let mut state: GroupState = serde_json::from_slice(&group_state_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid group state: {:?}", e))?;
    let provider = OpenMlsRustCrypto::default();
    {
        let mut values = provider.storage().values.write().unwrap();
        *values = mem::take(&mut state.storage_map).into_iter().collect();
    }
    let (content, sender, authenticated_data, inspected) =
        decrypt_in_inspected(&provider, &state.group_id, &ciphertext_bytes, inspect)?;
    let new_storage_map = {
        let values = provider.storage().values.read().unwrap();
        values.clone().into_iter().collect()
    };
    let new_state = GroupState {
        group_id: mem::take(&mut state.group_id),
        storage_map: new_storage_map,
    };
    let new_group_state = crate::mls::zeroizing_json(&new_state)?;
    Ok((
        new_group_state.to_vec(),
        content,
        sender,
        authenticated_data,
        inspected,
    ))
}

/// Decrypt `ciphertext` for the group whose storage `provider` holds. Returns the plaintext and the
/// member the group authenticated as its sender; the group's new secrets are in `provider`'s storage
/// afterwards.
pub(crate) fn decrypt_in(
    provider: &OpenMlsRustCrypto,
    group_id: &[u8],
    ciphertext: &[u8],
) -> anyhow::Result<(Vec<u8>, crate::mls::AuthenticatedSender)> {
    decrypt_in_with_data(provider, group_id, ciphertext)
        .map(|(content, sender, _)| (content, sender))
}

/// [`decrypt_in`], also returning the authenticated data the message's framing carries, refused past
/// [`crate::mls::authenticated_data::MAX_APPLICATION_AUTHENTICATED_DATA_BYTES`].
pub(crate) fn decrypt_in_with_data(
    provider: &OpenMlsRustCrypto,
    group_id: &[u8],
    ciphertext: &[u8],
) -> anyhow::Result<(Vec<u8>, crate::mls::AuthenticatedSender, Vec<u8>)> {
    decrypt_in_inspected(provider, group_id, ciphertext, |_| ())
        .map(|(content, sender, authenticated_data, ())| (content, sender, authenticated_data))
}

/// [`decrypt_in_with_data`], also returning what `inspect` reads from the processed message before its content is
/// taken.
pub(crate) fn decrypt_in_inspected<T>(
    provider: &OpenMlsRustCrypto,
    group_id: &[u8],
    ciphertext: &[u8],
    inspect: impl FnOnce(&ProcessedMessage) -> T,
) -> anyhow::Result<(Vec<u8>, crate::mls::AuthenticatedSender, Vec<u8>, T)> {
    let group_id = GroupId::from_slice(group_id);
    let mut group = MlsGroup::load(provider.storage(), &group_id)
        .map_err(|e| anyhow::anyhow!("Error loading group: {:?}", e))?
        .ok_or_else(|| anyhow::anyhow!("Group not found in storage"))?;

    crate::mls::check_wire_size(ciphertext, "decrypt_message ciphertext")?;
    let message_in = MlsMessageIn::tls_deserialize_exact(ciphertext)?;
    let message = ProtocolMessage::try_from(message_in)
        .map_err(|e| anyhow::anyhow!("Invalid protocol message: {:?}", e))?;
    crate::mls::own_message::refuse_own_sender(&group, &message)?;

    let processed_message = group
        .process_message(provider, message)
        .map_err(|e| anyhow::Error::new(crate::mls::ProcessingError::new(e)))?;
    crate::mls::own_message::refuse_own_content(&processed_message)?;

    // Surface the sender openmls just authenticated, before into_content() consumes the
    // processed message. An application message does not change membership, so the sender's
    // leaf is present in the loaded group either side of this call.
    let sender = crate::mls::authenticated_sender(&group, &processed_message)?;
    let authenticated_data = processed_message.aad().to_vec();
    crate::mls::authenticated_data::check_incoming(&authenticated_data)?;
    let inspected = inspect(&processed_message);

    let content = match processed_message.into_content() {
        ProcessedMessageContent::ApplicationMessage(app_msg) => app_msg.into_bytes(),
        // Never resolved on this native path; see mls_process_commit.
        #[cfg(feature = "mimi-app-data")]
        ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
            return Err(anyhow::anyhow!(NATIVE_REFUSES_APP_DATA_COMMIT))
        }
        _ => return Err(anyhow::anyhow!("Not an application message")),
    };

    Ok((content, sender, authenticated_data, inspected))
}

/// Add a member to the MLS group using their KeyPackage.
/// Returns (newGroupState, welcomeBytes, commitBytes). The Commit is additive: a caller adding
/// to a 2-member group may ignore it (there is no third existing member to notify), but a caller
/// adding to a group with other existing members MUST distribute commitBytes to every one of
/// them (excluding the member just added) via `mls_process_commit`, or those members permanently
/// desync onto a stale epoch.
///
/// **Deprecated for new callers:** this installs the successor before the group has accepted the
/// commit. Use [`add_member_pending`], which returns a [`PendingCommit`] to confirm on acceptance.
pub fn add_member(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    key_package_bytes: Vec<u8>,
) -> anyhow::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let (state, welcome, commit) =
        add_member_pending(group_state_bytes, bundle_bytes, key_package_bytes)?.into_merged()?;
    let welcome = welcome.ok_or_else(|| anyhow::anyhow!("Add commit produced no Welcome"))?;
    Ok((state.to_vec(), welcome, commit))
}

/// Stage the Add of one member. The Welcome is JSON `(welcome, ratchet_tree)`, as [`add_member`]
/// returns it; the commit goes to every existing member once the group has accepted it.
pub fn add_member_pending(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    key_package_bytes: Vec<u8>,
) -> anyhow::Result<PendingCommit> {
    let mut opened = open_group(group_state_bytes, bundle_bytes)?;
    crate::mls::check_wire_size(&key_package_bytes, "add_member KeyPackage")?;
    let key_package = KeyPackageIn::tls_deserialize_exact(key_package_bytes.as_slice())
        .map_err(|e| anyhow::anyhow!("Invalid KeyPackage: {:?}", e))?;
    let validated_kp = key_package
        .validate(opened.provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|e| anyhow::anyhow!("KeyPackage validation failed: {:?}", e))?;
    // INV-MLS-002 explicit accept-gate: refuse a foreign-suite KeyPackage before openmls HPKE-seals
    // the Welcome to it. validate() above is signature-only (no AEAD); this gates the suite.
    crate::suite_policy::gate_inbound_keypackage(&validated_kp)?;
    #[cfg(feature = "did-webvh")]
    crate::mimi::didwebvh_rules::check_key_package(opened.group.extensions(), &validated_kp)?;
    #[cfg(not(feature = "virtual-clients"))]
    let (commit, welcome, _group_info) = opened
        .group
        .add_members(&opened.provider, &opened.signer, &[validated_kp])
        .map_err(|e| anyhow::anyhow!("Error adding member: {:?}", e))?;
    #[cfg(feature = "virtual-clients")]
    let (commit, welcome, _group_info) = crate::mls::single_sender::add_members(
        &mut opened.group,
        &opened.provider,
        &opened.signer,
        &[validated_kp],
    )
    .map_err(|e| anyhow::anyhow!("Error adding member: {:?}", e))?;
    staged(
        opened,
        &commit,
        Some(WelcomeForm::WithRatchetTree(welcome)),
        &[],
    )
}

/// Stage a commit that replaces this member's own leaf keys and so moves the group to a new epoch the
/// member alone holds the secrets of. A device that restored from a saved copy of its group state
/// commits one before it sends, so nothing it sends reuses a position in a key ratchet that another copy
/// of the same state may already have used. The commit goes to every other member once the group has
/// accepted it.
pub fn self_update_pending(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
) -> anyhow::Result<PendingCommit> {
    let mut opened = open_group(group_state_bytes, bundle_bytes)?;
    #[cfg(not(feature = "virtual-clients"))]
    let (commit, _welcome, _group_info) = opened
        .group
        .self_update(
            &opened.provider,
            &opened.signer,
            LeafNodeParameters::default(),
        )
        .map_err(|e| anyhow::anyhow!("Error updating own leaf: {:?}", e))?
        .into_messages();
    #[cfg(feature = "virtual-clients")]
    let (commit, _welcome, _group_info) = crate::mls::single_sender::self_update(
        &mut opened.group,
        &opened.provider,
        &opened.signer,
        LeafNodeParameters::default(),
    )
    .map_err(|e| anyhow::anyhow!("Error updating own leaf: {:?}", e))?
    .into_messages();
    staged(opened, &commit, None, &[])
}

/// Upper bounds on `add_members_bulk`'s batch, generous for any real single-commit add and small
/// enough to bound the aggregate KeyPackage-validation + HPKE-seal work one call can force.
/// `check_wire_size` already caps each individual KeyPackage (`MAX_MLS_WIRE_BYTES`); that per-item
/// check does not bound the batch as a whole, which is what these two constants are for.
pub(crate) const MAX_BULK_MEMBERS: usize = 256;
pub(crate) const MAX_BULK_AGGREGATE_BYTES: usize = 4 * 1024 * 1024;

/// Add multiple members to the MLS group in a single commit using their KeyPackages.
/// Returns (newGroupState, combinedWelcomeBytes, commitBytes) - same Welcome is valid for all
/// added members. The Commit is additive (see `add_member`'s doc for the distribution
/// obligation to any OTHER existing member of the group).
///
/// **Deprecated for new callers:** this installs the successor before the group has accepted the
/// commit. Use [`add_members_bulk_pending`], which returns a [`PendingCommit`] to confirm on acceptance.
pub fn add_members_bulk(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    key_packages_bytes: Vec<Vec<u8>>,
) -> anyhow::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let (state, welcome, commit) =
        add_members_bulk_pending(group_state_bytes, bundle_bytes, key_packages_bytes)?
            .into_merged()?;
    let welcome = welcome.ok_or_else(|| anyhow::anyhow!("Add commit produced no Welcome"))?;
    Ok((state.to_vec(), welcome, commit))
}

/// Stage the Add of several members in one commit; one Welcome, JSON `(welcome, ratchet_tree)`,
/// serves them all.
pub fn add_members_bulk_pending(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    key_packages_bytes: Vec<Vec<u8>>,
) -> anyhow::Result<PendingCommit> {
    if key_packages_bytes.len() > MAX_BULK_MEMBERS {
        anyhow::bail!(
            "add_members_bulk: {} KeyPackages exceeds the {MAX_BULK_MEMBERS}-member batch cap",
            key_packages_bytes.len()
        );
    }
    let aggregate_bytes: usize = key_packages_bytes.iter().map(Vec::len).sum();
    if aggregate_bytes > MAX_BULK_AGGREGATE_BYTES {
        anyhow::bail!(
            "add_members_bulk: {aggregate_bytes} aggregate bytes exceeds the \
             {MAX_BULK_AGGREGATE_BYTES}-byte batch cap"
        );
    }
    let mut opened = open_group(group_state_bytes, bundle_bytes)?;
    let mut validated_kps = Vec::with_capacity(key_packages_bytes.len());
    for kp_bytes in &key_packages_bytes {
        crate::mls::check_wire_size(kp_bytes, "add_members_bulk KeyPackage")?;
        let key_package = KeyPackageIn::tls_deserialize_exact(kp_bytes.as_slice())
            .map_err(|e| anyhow::anyhow!("Invalid KeyPackage: {:?}", e))?;
        let validated_kp = key_package
            .validate(opened.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| anyhow::anyhow!("KeyPackage validation failed: {:?}", e))?;
        // INV-MLS-002 explicit accept-gate: refuse any foreign-suite KeyPackage in the batch
        // before openmls HPKE-seals to it.
        crate::suite_policy::gate_inbound_keypackage(&validated_kp)?;
        #[cfg(feature = "did-webvh")]
        crate::mimi::didwebvh_rules::check_key_package(opened.group.extensions(), &validated_kp)?;
        validated_kps.push(validated_kp);
    }
    #[cfg(not(feature = "virtual-clients"))]
    let (commit, welcome, _group_info) = opened
        .group
        .add_members(&opened.provider, &opened.signer, &validated_kps)
        .map_err(|e| anyhow::anyhow!("Error adding members: {:?}", e))?;
    #[cfg(feature = "virtual-clients")]
    let (commit, welcome, _group_info) = crate::mls::single_sender::add_members(
        &mut opened.group,
        &opened.provider,
        &opened.signer,
        &validated_kps,
    )
    .map_err(|e| anyhow::anyhow!("Error adding members: {:?}", e))?;
    staged(
        opened,
        &commit,
        Some(WelcomeForm::WithRatchetTree(welcome)),
        &[],
    )
}

/// Remove a member from the MLS group by their credential identity (user_id string).
/// Used when re-enrolling a member whose credential is already in the group (DuplicateSignatureKey),
/// and by the admin "Remove Person" flow.
/// Returns (newGroupState, commitBytes). The Commit MUST be distributed to every remaining member
/// (the removed member cannot process it, by construction) via `mls_process_commit`, or they
/// permanently desync onto a stale epoch.
///
/// **Deprecated for new callers:** this installs the successor before the group has accepted the
/// commit. Use [`remove_member_by_credential_pending`], which returns a [`PendingCommit`] to confirm on acceptance.
pub fn remove_member_by_credential(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    credential_identity: String,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let (state, _, commit) =
        remove_member_by_credential_pending(group_state_bytes, bundle_bytes, credential_identity)?
            .into_merged()?;
    Ok((state.to_vec(), commit))
}

/// Stage the Remove of the member whose credential identity is `credential_identity`.
pub fn remove_member_by_credential_pending(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    credential_identity: String,
) -> anyhow::Result<PendingCommit> {
    let mut opened = open_group(group_state_bytes, bundle_bytes)?;
    // Find the leaf index of the member with matching credential identity
    let target_index = opened
        .group
        .members()
        .find(|m| {
            BasicCredential::try_from(m.credential.clone())
                .is_ok_and(|basic| basic.identity() == credential_identity.as_bytes())
        })
        .map(|m| m.index)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Member with credential '{}' not found in group",
                credential_identity
            )
        })?;
    #[cfg(not(feature = "virtual-clients"))]
    let (commit, _welcome, _group_info) = opened
        .group
        .remove_members(&opened.provider, &opened.signer, &[target_index])
        .map_err(|e| anyhow::anyhow!("Error removing member: {:?}", e))?;
    #[cfg(feature = "virtual-clients")]
    let (commit, _welcome, _group_info) = crate::mls::single_sender::remove_members(
        &mut opened.group,
        &opened.provider,
        &opened.signer,
        &[target_index],
    )
    .map_err(|e| anyhow::anyhow!("Error removing member: {:?}", e))?;
    staged(opened, &commit, None, &[])
}

/// Remove exactly one MLS leaf, refusing if the leaf no longer carries the
/// expected signature key.
///
/// The expected key binds an operator's earlier indexed-tree selection to the
/// state used to mint the Commit.  A changed or compacted tree therefore fails
/// closed instead of removing whichever member later occupies that index.
///
/// **Deprecated for new callers:** this installs the successor before the group has accepted the
/// commit. Use [`remove_member_by_leaf_index_pending`], which returns a [`PendingCommit`] to confirm on acceptance.
pub fn remove_member_by_leaf_index(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    leaf_index: u32,
    expected_signature_key: String,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let (state, _, commit) = remove_member_by_leaf_index_pending(
        group_state_bytes,
        bundle_bytes,
        leaf_index,
        expected_signature_key,
    )?
    .into_merged()?;
    Ok((state.to_vec(), commit))
}

/// Stage the Remove of exactly one leaf, refusing if it no longer carries the expected signature key.
pub fn remove_member_by_leaf_index_pending(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    leaf_index: u32,
    expected_signature_key: String,
) -> anyhow::Result<PendingCommit> {
    let mut opened = open_group(group_state_bytes, bundle_bytes)?;
    let target_index = LeafNodeIndex::new(leaf_index);
    let target = opened
        .group
        .members()
        .find(|member| member.index == target_index)
        .ok_or_else(|| anyhow::anyhow!("MLS leaf index {leaf_index} is not occupied"))?;
    anyhow::ensure!(
        hex::encode_upper(&target.signature_key) == expected_signature_key.to_ascii_uppercase(),
        "MLS leaf index {leaf_index} does not carry the expected signature key"
    );
    #[cfg(not(feature = "virtual-clients"))]
    let (commit, _welcome, _group_info) = opened
        .group
        .remove_members(&opened.provider, &opened.signer, &[target_index])
        .map_err(|e| anyhow::anyhow!("Error removing member: {:?}", e))?;
    #[cfg(feature = "virtual-clients")]
    let (commit, _welcome, _group_info) = crate::mls::single_sender::remove_members(
        &mut opened.group,
        &opened.provider,
        &opened.signer,
        &[target_index],
    )
    .map_err(|e| anyhow::anyhow!("Error removing member: {:?}", e))?;
    staged(opened, &commit, None, &[])
}

/// List the current members of the group, one uppercase-hex signature key per leaf.
///
/// Answers *who is in this group*, never *who may do what*. Membership is not an authority input:
/// a caller that derives permissions from this list is reading a fact about the MLS tree as
/// though it were a grant, and the two are unrelated.
///
/// The result is a function of `group_state_bytes` alone, so it describes the membership of
/// **that** state. A caller distributing a Commit enumerates the state it committed *from*, which
/// yields exactly the members that must receive it; enumerating the state `add_member` returns
/// instead also counts the member who arrived with that Commit.
///
/// Order is the leaf order OpenMLS yields, stable for a given state.
///
/// Membership here is authenticated only as far as the group state is. A caller holding that
/// state already holds the group's secrets, so this reveals nothing to a party that could not
/// already read it - and correspondingly it is not a defence against a caller that edits its own
/// state.
///
/// No `suite_policy::gate_inbound_*` call appears here, unlike every path that takes a wire
/// object: this one accepts no foreign KeyPackage, Welcome or Commit. It reads leaves that a
/// gated path already admitted, so there is nothing arriving for an accept-gate to judge.
///
/// The signature key is returned rather than any higher-level identifier, in the same form
/// `mls_extract_signature_key` returns it, so the mapping from key to an identity type stays in
/// the application that defines that type.
pub fn list_members(group_state_bytes: Vec<u8>) -> anyhow::Result<Vec<String>> {
    Ok(list_members_with_indices(group_state_bytes)?
        .into_iter()
        .map(|member| member.signature_key)
        .collect())
}

/// List every occupied MLS leaf with its stable tree index and identity
/// material.  Unlike [`list_members`], this surface preserves duplicate leaves
/// and gives an operator an exact address for a later guarded removal.
pub fn list_members_with_indices(
    group_state_bytes: Vec<u8>,
) -> anyhow::Result<Vec<IndexedMlsMember>> {
    // Wrap the owned input on entry (see regenerate_key_package's comment). No IdentityBundle and
    // no signer: this path cannot produce a Commit, so it cannot mutate the group.
    let group_state_bytes = Zeroizing::new(group_state_bytes);
    let mut state: GroupState = serde_json::from_slice(&group_state_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid group state: {:?}", e))?;

    let provider = OpenMlsRustCrypto::default();

    {
        let mut values = provider.storage().values.write().unwrap();
        *values = mem::take(&mut state.storage_map).into_iter().collect();
    }

    let group_id = GroupId::from_slice(&state.group_id);
    let group = MlsGroup::load(provider.storage(), &group_id)
        .map_err(|e| anyhow::anyhow!("Error loading group: {:?}", e))?
        .ok_or_else(|| anyhow::anyhow!("Group not found in storage"))?;

    group
        .members()
        .map(|member| {
            let identity =
                crate::credential::identity_bytes(&member.credential, &member.signature_key)
                    .ok_or_else(|| {
                        anyhow::anyhow!("MLS leaf carries a credential that names no member")
                    })?;
            Ok(IndexedMlsMember {
                leaf_index: member.index.u32(),
                credential_identity: identity,
                signature_key: hex::encode_upper(member.signature_key),
            })
        })
        .collect()
}

/// The OpenMLS `MemoryStorage` key under which a KeyPackage is stored: the `KeyPackage` label, the
/// serialized authenticated hash reference, and the storage version. Lets `process_welcome` decide,
/// from the post-join storage diff, whether a bundle's KeyPackage was consumed by the join - the
/// authenticated signal, in place of the KeyPackage's self-reported `last_resort()` flag, which a
/// serde-edited bundle can forge. The layout matches `openmls_memory_storage`'s `build_key`; a
/// change there is caught by `field_clear_gate_matches_openmls_storage_key`.
pub(crate) fn kp_storage_key(
    kp: &KeyPackage,
    provider: &impl OpenMlsProvider,
) -> anyhow::Result<Vec<u8>> {
    let hash_ref = kp.hash_ref(provider.crypto())?;
    let mut key = b"KeyPackage".to_vec();
    key.extend_from_slice(&serde_json::to_vec(&hash_ref)?);
    key.extend_from_slice(&openmls_traits::storage::CURRENT_VERSION.to_be_bytes());
    Ok(key)
}

/// True unless `(key, value)` is an aliased KeyPackage storage entry: a `KeyPackage`-labelled key
/// that is not the authenticated hash of its own stored KeyPackageBundle. Non-KeyPackage entries
/// pass through unchecked - they are not a Welcome-lookup replay vector. Fail closed: an undecodable
/// value, or a key that does not equal the recomputed hash, is treated as an alias and rejected.
fn kp_entry_key_matches_value(key: &[u8], value: &[u8], provider: &impl OpenMlsProvider) -> bool {
    if !key.starts_with(b"KeyPackage") {
        return true;
    }
    let Ok(bundle) = serde_json::from_slice::<KeyPackageBundle>(value) else {
        return false;
    };
    kp_storage_key(bundle.key_package(), provider).is_ok_and(|k| k.as_slice() == key)
}

/// Drop aliased or undecodable KeyPackage entries from a pre-join storage snapshot, zeroizing every
/// REJECTED value before it frees. A rejected value is a serialized `KeyPackageBundle` carrying HPKE
/// private material that has already been moved out of `IdentityBundle::storage_map`, so the bundle's
/// own `Drop` can no longer wipe it, and `Vec::retain` would free the allocation un-zeroized. Kept
/// entries (matching KeyPackage keys, and all non-KeyPackage entries) are returned unchanged. See
/// `kp_entry_key_matches_value` for the accept/reject predicate.
pub(crate) fn reject_aliased_kp_entries(
    storage: Vec<(Vec<u8>, Vec<u8>)>,
    provider: &impl OpenMlsProvider,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut kept = Vec::with_capacity(storage.len());
    for (k, mut v) in storage {
        if kp_entry_key_matches_value(&k, &v, provider) {
            kept.push((k, v));
        } else {
            v.zeroize();
        }
    }
    kept
}

/// Retire the KeyPackage a join consumed from a caller's bundle, returning the bundle to persist.
///
/// A KeyPackage is single-use (RFC 9420 §16.8): once it has opened a Welcome it must not open a second
/// one. OpenMLS deletes the consumed KeyPackage from provider storage during the join, so the set of
/// storage keys that survived the join is the one authenticated fact both halves of the retirement
/// derive from:
///
///  (a) `storage_map` — keep exactly the entries that survived, dropping the ones OpenMLS deleted (the
///      spent KeyPackage and its private init/encryption material). Dropped values are secret, so they
///      are zeroized rather than freed unwiped.
///  (b) `key_package_bundle` — this field holds a SECOND copy of the KeyPackage including its private
///      HPKE material. Retiring (a) alone leaves that copy recoverable and reconstructable into storage,
///      so single-use requires clearing it. The clear is bound to whether the field's OWN KeyPackage
///      survived the join, NOT to its self-reported `last_resort()` flag: the field and the storage
///      KeyPackage OpenMLS consumed can diverge, so trusting the flag could keep a spent KeyPackage or
///      drop a live one. A last-resort KeyPackage is reusable by design — OpenMLS does not delete it —
///      so its key survives, (a) removes nothing, and (b) keeps the field. A consumed, forged, or
///      unbacked field KeyPackage is absent from the survivors and is cleared, fail closed.
pub(crate) fn retire_consumed_key_package(
    mut identity: IdentityBundle,
    original_storage: Vec<(Vec<u8>, Vec<u8>)>,
    post_join_storage: &[(Vec<u8>, Vec<u8>)],
    provider: &impl OpenMlsProvider,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let surviving_keys: std::collections::HashSet<Vec<u8>> =
        post_join_storage.iter().map(|(k, _)| k.clone()).collect();

    let field_kp_survives = identity
        .key_package_bundle
        .as_ref()
        .and_then(|kpb| kp_storage_key(kpb.key_package(), provider).ok())
        .is_some_and(|storage_key| surviving_keys.contains(&storage_key));

    // (a): keep the entries that survived the join; zeroize the retired (secret) values rather than
    // dropping them unwiped.
    let mut kept: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(original_storage.len());
    for (k, mut v) in original_storage {
        if surviving_keys.contains(&k) {
            kept.push((k, v));
        } else {
            v.zeroize();
        }
    }
    identity.storage_map = kept;
    // (b): clear the second copy unless the field's own KeyPackage survived the join (last-resort), and keep of the
    // further KeyPackages only those whose own storage entry survived.
    if !field_kp_survives {
        identity.key_package_bundle = None;
    }
    identity.key_package_bundles.retain(|kpb| {
        kp_storage_key(kpb.key_package(), provider)
            .is_ok_and(|storage_key| surviving_keys.contains(&storage_key))
    });
    crate::mls::zeroizing_json(&identity)
}

/// A fail-closed retirement computed WITHOUT the post-join storage.
///
/// `retire_consumed_key_package` needs the post-join storage to know which KeyPackage the join spent.
/// A caller that has already crossed the spend boundary but cannot obtain that precise answer — a caught
/// post-deletion panic, or `retire_consumed_key_package` itself erroring — still owes the caller a
/// retirement, or the spent KeyPackage stays live and opens a second Welcome. This is that fallback: it
/// assumes every KeyPackage the caller holds was the consumable one and removes it, so it can only ever
/// over-retire, never leave a spent KeyPackage live.
///
///  - `storage_map` — keep only the entries whose key is not `KeyPackage`-labelled. A second Welcome
///    looks the KeyPackage up by its storage key; dropping every such entry makes that lookup miss, which
///    is what blocks replay. The caller's own init/encryption private keys and identity entries are kept.
///  - `key_package_bundle` — always cleared (the second private copy).
///
/// It deliberately over-retires: a last-resort KeyPackage (reusable by RFC 9420 §16.8) is dropped here
/// too. That is an availability cost on an abnormal fallback path, never a single-use hole — the precise
/// `retire_consumed_key_package` honors the last-resort exception on every normal path. Dropped values
/// carry private HPKE material; `original_storage` is borrowed, so the caller's originals (which it drops
/// and zeroizes) are the wiping owner, and this function clones only the kept, surviving entries.
pub(crate) fn conservative_retirement(
    identity: &IdentityBundle,
    original_storage: &[(Vec<u8>, Vec<u8>)],
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let kept: Vec<(Vec<u8>, Vec<u8>)> = original_storage
        .iter()
        .filter(|(k, _)| !k.starts_with(b"KeyPackage"))
        .cloned()
        .collect();
    let retired = IdentityBundle {
        key_package_bundle: None,
        key_package_bundles: Vec::new(),
        private_key: identity.private_key.clone(),
        signature_scheme: identity.signature_scheme,
        public_key_bytes: identity.public_key_bytes.clone(),
        user_id: identity.user_id.clone(),
        storage_map: kept,
        member: identity.member.clone(),
    };
    crate::mls::zeroizing_json(&retired)
}

/// Process a Welcome message to join a group.
///
/// Returns `(new_group_state, updated_bundle)`. The updated bundle is the caller's bundle with
/// the **consumed KeyPackage retired** from its `storage_map`: a KeyPackage is single-use (RFC
/// 9420 §16.8), so once it has opened a Welcome it must not open a second one. OpenMLS deletes
/// the used KeyPackage from the provider during the join (`keys_for_welcome`, for non-last-resort
/// packages); this function reflects that deletion back into the bundle the caller persists, so a
/// replayed second Welcome for the same KeyPackage is rejected. A last-resort KeyPackage is not
/// deleted and therefore survives in the returned bundle, by design. The caller MUST persist the
/// returned bundle in place of the input bundle.
pub fn process_welcome(
    welcome_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    process_welcome_with(
        welcome_bytes,
        bundle_bytes,
        crate::mls::JoinLifetimes::Verify,
    )
}

/// [`process_welcome`], with the join's treatment of leaf lifetimes chosen by the caller.
pub fn process_welcome_with(
    welcome_bytes: Vec<u8>, // This is actually combined (welcome_bytes, ratchet_tree_bytes)
    bundle_bytes: Vec<u8>,
    lifetimes: crate::mls::JoinLifetimes,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    // Wrap the owned bundle input on entry (see regenerate_key_package's
    // comment). welcome_bytes is an MLS Welcome (HPKE-sealed wire form), not the plaintext
    // key bundle.
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    // Parse combined payload: (welcome_bytes, ratchet_tree_bytes)
    let (raw_welcome_bytes, ratchet_tree_bytes): (Vec<u8>, Vec<u8>) =
        serde_json::from_slice(&welcome_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid combined welcome payload: {:?}", e))?;

    let mut identity: IdentityBundle = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid bundle: {:?}", e))?;

    let provider = OpenMlsRustCrypto::default();

    #[cfg(test)]
    eprintln!(
        "DEBUG process_welcome: identity.storage_map has {} entries",
        identity.storage_map.len()
    );

    // Snapshot the caller's KeyPackage storage before the join, then inject a copy. OpenMLS
    // retires the consumed KeyPackage from the provider during new_from_welcome (single-use, RFC
    // 9420 §16.8); we diff the post-join storage against this snapshot to rebuild a bundle whose
    // spent KeyPackage material is removed.
    let original_storage: Vec<(Vec<u8>, Vec<u8>)> = mem::take(&mut identity.storage_map);

    // Reject aliased KeyPackage entries before OpenMLS sees them. A caller-supplied bundle can carry
    // an alias K_A -> serialized_bundle(B) alongside the genuine K_B -> B; OpenMLS would look up
    // K_A, open the Welcome with B, then delete only B's canonical key K_B, leaving K_A -> B alive
    // as a live copy of a spent KeyPackage a later Welcome can replay. Every KeyPackage entry's key
    // MUST be the authenticated hash of its own value; drop any that is not (an alias, or an
    // undecodable value), fail closed. Non-KeyPackage entries are not a Welcome-lookup vector.
    // reject_aliased_kp_entries zeroizes each rejected value before dropping it (freed HPKE material).
    let original_storage = reject_aliased_kp_entries(original_storage, &provider);

    {
        let mut values = provider.storage().values.write().unwrap();
        *values = original_storage.iter().cloned().collect();

        #[cfg(test)]
        for (k, _v) in values.iter() {
            eprintln!(
                "DEBUG: storage key (len={}): {:?}",
                k.len(),
                &k[..k.len().min(30)]
            );
        }
    }

    // Deserialize Welcome (wrapped in MlsMessageIn)
    crate::mls::check_wire_size(&raw_welcome_bytes, "process_welcome Welcome")?;
    let mls_message = MlsMessageIn::tls_deserialize_exact(raw_welcome_bytes.as_slice())
        .map_err(|e| anyhow::anyhow!("Invalid MlsMessage: {:?}", e))?;

    // Extract Welcome from the wrapper using extract() and matching
    let welcome = match mls_message.extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => return Err(anyhow::anyhow!("Message is not a Welcome")),
    };

    // INV-MLS-002 explicit accept-gate: refuse a foreign-suite Welcome BEFORE StagedWelcome
    // drives the HPKE-open. Without this gate, receive-side (attacker-influenced) input can
    // reach OpenMlsRustCrypto's ChaCha implementation on an unvalidated suite.
    crate::suite_policy::gate_inbound_welcome(&welcome)?;

    // Deserialize ratchet tree
    crate::mls::check_wire_size(&ratchet_tree_bytes, "process_welcome ratchet tree")?;
    let ratchet_tree = RatchetTreeIn::tls_deserialize_exact(ratchet_tree_bytes.as_slice())
        .map_err(|e| anyhow::anyhow!("Invalid ratchet tree: {:?}", e))?;

    #[cfg(test)]
    {
        // Debug: Print what hash_refs the Welcome is looking for
        eprintln!("DEBUG: About to iterate welcome.secrets()");
        let secrets = welcome.secrets();
        eprintln!("DEBUG: Welcome has {} secrets", secrets.len());
        for egs in secrets.iter() {
            let hash_ref = egs.new_member().clone();
            let key = serde_json::to_vec(&hash_ref).unwrap();
            let label = b"KeyPackage";
            let mut storage_key = label.to_vec();
            storage_key.extend_from_slice(&key);
            storage_key.extend_from_slice(&1u16.to_be_bytes()); // VERSION = 1
            eprintln!(
                "DEBUG: Welcome looking for key (len={}): {:?}",
                storage_key.len(),
                &storage_key[..storage_key.len().min(50)]
            );
        }
    }

    let mls_group_config = MlsGroupJoinConfig::builder()
        .wire_format_policy(WireFormatPolicy::default())
        .build();

    // Create staged join from Welcome with ratchet tree
    let staged_join = crate::mls::staged_welcome(
        &provider,
        &mls_group_config,
        welcome,
        Some(ratchet_tree.into()),
        lifetimes,
    )
    .map_err(|e| anyhow::anyhow!("Error processing Welcome: {:?}", e))?;

    // Complete the join
    let group = staged_join
        .into_group(&provider)
        .map_err(|e| anyhow::anyhow!("Error joining group: {:?}", e))?;
    // A native group holds no did_webvh leaf (`crate::mimi::didwebvh_rules`).
    #[cfg(feature = "did-webvh")]
    crate::mimi::didwebvh_rules::check_joined(&group).map_err(|why| anyhow::anyhow!(why))?;

    // Export the post-join storage: the group secrets the caller persists to operate the group.
    // The consumed KeyPackage is already absent here - OpenMLS deleted it during the join.
    let post_join_storage: Vec<(Vec<u8>, Vec<u8>)> = {
        let values = provider.storage().values.read().unwrap();
        values.clone().into_iter().collect()
    };

    // Retire the KeyPackage the join consumed from the caller's bundle so it cannot open a second
    // Welcome (RFC 9420 §16.8 single-use). See `retire_consumed_key_package`.
    let updated_bundle_bytes =
        retire_consumed_key_package(identity, original_storage, &post_join_storage, &provider)?;

    let state = GroupState {
        group_id: group.group_id().to_vec(),
        storage_map: post_join_storage,
    };

    let state_bytes = crate::mls::zeroizing_json(&state)?;

    Ok((state_bytes.to_vec(), updated_bundle_bytes.to_vec()))
}

/// Process an incoming Commit: an existing member advances its epoch after another member
/// committed an Add/Remove. `process_message` → `StagedCommitMessage` → `merge_staged_commit`.
pub fn mls_process_commit(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    commit_bytes: Vec<u8>,
) -> anyhow::Result<(Vec<u8>, crate::mls::AuthenticatedSender)> {
    // Wrap on entry (see decrypt_message's comment on the unused-but-still-owned
    // bundle_bytes pattern).
    let group_state_bytes = Zeroizing::new(group_state_bytes);
    let _bundle_bytes = Zeroizing::new(bundle_bytes);
    let mut state: GroupState = serde_json::from_slice(&group_state_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid group state: {:?}", e))?;
    let provider = OpenMlsRustCrypto::default();
    {
        let mut values = provider.storage().values.write().unwrap();
        *values = mem::take(&mut state.storage_map).into_iter().collect();
    }
    let group_id = GroupId::from_slice(&state.group_id);
    let mut group = MlsGroup::load(provider.storage(), &group_id)
        .map_err(|e| anyhow::anyhow!("Error loading group: {:?}", e))?
        .ok_or_else(|| anyhow::anyhow!("Group not found in storage"))?;

    crate::mls::check_wire_size(&commit_bytes, "mls_process_commit Commit")?;
    let message_in = MlsMessageIn::tls_deserialize_exact(commit_bytes.as_slice())?;
    let message = ProtocolMessage::try_from(message_in)
        .map_err(|e| anyhow::anyhow!("Invalid protocol message: {:?}", e))?;
    crate::mls::own_message::refuse_own_sender(&group, &message)?;
    let processed = group
        .process_message(&provider, message)
        .map_err(|e| anyhow::anyhow!("Processing error: {:?}", e))?;
    crate::mls::own_message::refuse_own_content(&processed)?;
    // Read the committer openmls authenticated from the PRE-merge tree, before into_content()
    // consumes the processed message and before the commit changes membership - the committer is a
    // current member now and its leaf may move or be removed once the commit applies.
    let sender = crate::mls::authenticated_sender(&group, &processed)?;
    match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            // A native group holds no did_webvh leaf (`crate::mimi::didwebvh_rules`).
            #[cfg(feature = "did-webvh")]
            crate::mimi::didwebvh_rules::check_staged_commit(&group, &staged, provider.crypto())
                .map_err(anyhow::Error::new)?;
            // A member's renewed leaf keeps its credential identity (`leaf_succession`).
            // The native lane's members order its commits among themselves.
            crate::mls::leaf_succession::require_leaf_identity_kept(
                &group,
                &staged,
                openmls::prelude::LeafNodeIndex::new(sender.leaf_index),
                crate::credential::SuccessorRule::Fleet,
            )
            .map_err(anyhow::Error::new)?;
            group
                .merge_staged_commit(&provider, *staged)
                .map_err(|e| anyhow::anyhow!("Error merging staged commit: {:?}", e))?;
        }
        // With the `mimi-app-data` feature, openmls returns a commit covering AppDataUpdate proposals without
        // validating it, for the application to resolve. Resolving one is the MIMI lane's job and never a native
        // group's. In that build this arm is the only thing that keeps a native group from taking an app data change
        // (INV-MIMI-003), so it stays an explicit refusal rather than falling to the arm below.
        #[cfg(feature = "mimi-app-data")]
        ProcessedMessageContent::UnresolvedAppDataCommit(_) => {
            return Err(anyhow::anyhow!(NATIVE_REFUSES_APP_DATA_COMMIT))
        }
        _ => {
            return Err(anyhow::anyhow!(
                "Expected a Commit, got a different message type"
            ))
        }
    }

    let new_storage_map = {
        let values = provider.storage().values.read().unwrap();
        values.clone().into_iter().collect()
    };
    let new_state = GroupState {
        group_id: mem::take(&mut state.group_id),
        storage_map: new_storage_map,
    };
    Ok((crate::mls::zeroizing_json(&new_state)?.to_vec(), sender))
}

/// Extract a peer's MLS signature public key from their KeyPackage bytes, as
/// uppercase hex. This is the MLS analogue of a PGP key fingerprint: the stable,
/// per-USER identity anchor - a user's client identifier and signing keys are
/// immutable for the account's lifetime. Pinning it lets the client detect when
/// a peer's MLS identity key changes (the chat-side tripwire).
///
/// The KeyPackage is VALIDATED first, so the returned key is the one that
/// actually signed the leaf (a tampered signature key fails validation). Returns
/// "" on any parse/validation failure - never panics.
#[must_use]
pub fn mls_extract_signature_key(key_package_bytes: Vec<u8>) -> String {
    if crate::mls::check_wire_size(&key_package_bytes, "mls_extract_signature_key KeyPackage")
        .is_err()
    {
        return String::new();
    }
    let provider = OpenMlsRustCrypto::default();
    let kp_in = match KeyPackageIn::tls_deserialize_exact(key_package_bytes.as_slice()) {
        Ok(kp) => kp,
        Err(_) => return String::new(),
    };
    let validated = match kp_in.validate(provider.crypto(), ProtocolVersion::Mls10) {
        Ok(kp) => kp,
        Err(_) => return String::new(),
    };
    // `validate()` above is signature-only, not a suite check - a
    // foreign-suite KeyPackage validates fine and, before this gate, would have its identity key
    // extracted and returned same as a real 0x0001 one. Route through the same explicit
    // INV-MLS-002 accept-gate every other inbound KeyPackage path already uses.
    if crate::suite_policy::gate_inbound_keypackage(&validated).is_err() {
        return String::new();
    }
    let sig_key = validated.leaf_node().signature_key().as_slice();
    hex::encode_upper(sig_key)
}
