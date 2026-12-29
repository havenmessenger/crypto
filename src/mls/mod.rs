//! Shared MLS primitive types + helpers. Used by the native domain modules in this crate
//! (`crate::mls::groups`, `crate::mimi`, `crate::identity`).
//!
//! These types are `pub` (not `pub(crate)`) because a consuming application reuses them
//! directly - they are serde-serialized opaque value types, not app-binding types, so exposing
//! them here does not require this crate to depend on any binding layer.

pub mod authenticated_data;
pub(crate) mod capabilities;
pub mod carrier_binding;
pub mod commit_refusal;
pub mod compact_bundle;
pub mod entry_codec;
pub(crate) mod group_entries;
pub mod groups;
pub mod inspection;
pub(crate) mod leaf_succession;
pub mod member_leaf;
#[cfg(feature = "did-webvh")]
pub mod member_signature;
pub mod own_message;
pub mod pending;
pub mod processing_error;
pub mod rotation;
#[cfg(feature = "virtual-clients")]
pub(crate) mod single_sender;
pub mod store;
pub mod stored;
pub mod targeted;

/// Whether a join validates the lifetimes of the key-package-sourced leaves in the tree a Welcome carries.
///
/// A leaf keeps its key package's lifetime until its member commits a path, so a member that never commits ages past
/// it and every later join to that group fails. RFC 9420 section 7.3 requires the check when a key package is added and
/// only recommends it when a tree is received. `Verify` is the default; an application whose members may stay
/// quiet for longer than a key package's lifetime takes `Skip`. Every other check on a leaf applies either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum JoinLifetimes {
    #[default]
    Verify,
    Skip,
}

impl JoinLifetimes {
    /// The same choice, for a Commit's Adds: a member that reads an Add after its `KeyPackage` lapsed reads it under `Skip`.
    pub(crate) const fn leaf_policy(self) -> openmls::group::LeafNodeLifetimePolicy {
        match self {
            Self::Verify => openmls::group::LeafNodeLifetimePolicy::Verify,
            Self::Skip => openmls::group::LeafNodeLifetimePolicy::Skip,
        }
    }
}

/// Stage a join from `welcome` under `lifetimes`.
pub(crate) fn staged_welcome<Provider: openmls::storage::OpenMlsProvider>(
    provider: &Provider,
    config: &MlsGroupJoinConfig,
    welcome: Welcome,
    ratchet_tree: Option<RatchetTreeIn>,
    lifetimes: JoinLifetimes,
) -> Result<StagedWelcome, WelcomeError<Provider::StorageError>> {
    match lifetimes {
        JoinLifetimes::Verify => {
            StagedWelcome::new_from_welcome(provider, config, welcome, ratchet_tree)
        }
        JoinLifetimes::Skip => {
            let mut builder = StagedWelcome::build_from_welcome(provider, config, welcome)?;
            if let Some(ratchet_tree) = ratchet_tree {
                builder = builder.with_ratchet_tree(ratchet_tree);
            }
            builder.skip_lifetime_validation().build()
        }
    }
}

pub use commit_refusal::{CommitRefusal, CommitRefusalReason};
pub use own_message::OwnMessage;
pub use processing_error::ProcessingError;

pub use pending::{
    AbandonedGroupState, CommitAcceptance, ConfirmRefused, ConfirmedGroupState, PendingCommit,
    PendingCommitError, PendingCommitSummary,
};

use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// The group's ratchet-tree secrets, as exported from openmls's in-memory storage. This
/// crate's own copy is wiped on drop (`storage_map` values); the copy openmls itself holds
/// inside the per-op `OpenMlsRustCrypto` provider is out of this crate's control - it is a
/// fresh, single-op provider (see groups.rs/mimi/mod.rs module docs), not a long-lived
/// process, but openmls does not zeroize its own `MemoryStorage` internally.
///
/// `storage_map` always encodes sorted by key, whatever order it holds in memory, so one group
/// state always encodes to the same bytes. Any order decodes.
#[derive(Serialize, Deserialize)]
pub struct GroupState {
    pub group_id: Vec<u8>,
    #[serde(serialize_with = "sorted_entries")]
    pub storage_map: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Drop for GroupState {
    fn drop(&mut self) {
        for (_, v) in &mut self.storage_map {
            v.zeroize();
        }
    }
}

/// Serde-only internal value type (never a Dart type). Carries opaque openmls
/// fields (`KeyPackageBundle`, `SignatureScheme`) - FRB would auto-opaque these
/// into unresolved bare type refs, which is why it never crosses the boundary.
///
/// `private_key` is the Ed25519 MLS signing key; `storage_map` may carry the same
/// ratchet-tree secrets as `GroupState` (populated on `process_welcome`). Both are
/// wiped on drop - the same openmls-internal-copy bound noted on `GroupState` applies.
///
/// `key_package_bundle` is `Option` for `KeyPackage` single-use (RFC 9420 §16.8): it carries the
/// full published `KeyPackage` incl. its private `HPKE` material, and `process_welcome` sets it to
/// `None` once that `KeyPackage` has opened a Welcome (unless it is a last-resort package, which is
/// reusable and kept as `Some`). Retiring only `storage_map` would leave the spent private
/// material recoverable here and reconstructable back into provider storage, so single-use
/// requires clearing this field too. `#[serde(default)]` keeps old bundles (which always carry a
/// present `KeyPackage`, read as `Some`) deserializable.
#[derive(Serialize, Deserialize)]
pub struct IdentityBundle {
    #[serde(default)]
    pub key_package_bundle: Option<KeyPackageBundle>,
    /// Further published `KeyPackage`s with their private material, beside `key_package_bundle`: an identity that
    /// publishes several, so that several members can add it before it publishes again, holds them here, one of them
    /// at most a last-resort `KeyPackage`. Each is retired as `key_package_bundle` is, once it has opened a Welcome.
    /// Empty, it is not written, so a bundle that never holds more than one serializes as it always did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_package_bundles: Vec<KeyPackageBundle>,
    pub private_key: Vec<u8>,
    pub signature_scheme: SignatureScheme,
    pub public_key_bytes: Vec<u8>,
    pub user_id: String,
    // Storage map from provider - needed for process_welcome to find KeyPackage. Encodes sorted by
    // key, like `GroupState::storage_map`.
    #[serde(serialize_with = "sorted_entries")]
    pub storage_map: Vec<(Vec<u8>, Vec<u8>)>,
    /// The member this identity's leaves are, when they carry a `did_webvh` credential and carrier bindings
    /// ([`member_leaf`]). Absent, it is not written, so a bundle with Basic leaves serializes as it always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<member_leaf::MemberLeaf>,
}

impl Drop for IdentityBundle {
    fn drop(&mut self) {
        self.private_key.zeroize();
        for (_, v) in &mut self.storage_map {
            v.zeroize();
        }
    }
}

/// Serde-only internal value type (never a Dart type) - carries an opaque openmls
/// `SignatureScheme`. `key` is the Ed25519 MLS signing key, held for the duration of
/// a group operation (sign/add/remove/commit) - `Zeroizing` wipes it on drop,
/// covering every exit path (including an early `?`-return or a panic unwind).
pub struct MlsSigner {
    pub key: Zeroizing<Vec<u8>>,
    pub scheme: SignatureScheme,
}

impl Signer for MlsSigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        let provider = OpenMlsRustCrypto::default();
        let crypto = provider.crypto();
        crypto
            .sign(self.scheme, payload, &self.key)
            .map_err(|_| SignerError::SigningError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

// OpenMLS default KeyPackage lifetime: 84 days validity + 1h not_before margin.
// These match MAX_LEAF_NODE_LIFETIME_RANGE_SECONDS in OpenMLS so validation passes.
pub const KP_LIFETIME_SECS: u64 = 60 * 60 * 24 * 84; // 84 days
pub const KP_NOT_BEFORE_MARGIN_SECS: u64 = 60 * 60; // 1 hour back

/// Size-bound: a hard cap on the size of any single network-derived
/// MLS/MIMI wire object (`KeyPackage`, `Welcome`, ratchet tree, application ciphertext, Commit,
/// external proposal) BEFORE it reaches `tls_codec`'s length-prefixed deserializer. `tls_codec`
/// allocates based on the length prefix it reads, ahead of `read_exact` - a crafted length prefix
/// on a short buffer can therefore request a disproportionate allocation. This crate cannot patch
/// `tls_codec`'s internal allocator behavior without violating INV-CRYPTO-001 (never hand-roll/
/// patch vetted crypto/wire-format deps); the practical, in-scope mitigation is bounding the
/// TOP-LEVEL input size this crate actually owns, checked before every production
/// `tls_deserialize_exact` call. 1 MiB is generous for any real KeyPackage/Welcome/Commit/
/// application-ciphertext Haven produces (MLS objects are small relative to MIME).
pub const MAX_MLS_WIRE_BYTES: usize = 1024 * 1024;

/// Encode storage entries sorted by key. Entries come from a hash map whose iteration order changes
/// between exports; sorting makes the encoding a function of the entries alone.
fn sorted_entries<S: serde::Serializer>(
    entries: &[(Vec<u8>, Vec<u8>)],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut sorted: Vec<&(Vec<u8>, Vec<u8>)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    sorted.serialize(serializer)
}

/// Serialize a key-bearing value (`GroupState`, `IdentityBundle`) into a self-wiping buffer.
/// `serde_json::to_vec` alone returns a bare `Vec<u8>` holding the plaintext MLS ratchet
/// secrets or Ed25519 private key. Wrapping the returned buffer in `Zeroizing` protects it: it
/// wipes on drop along every exit path after this function returns, including a fallible step a
/// caller adds later between this call and the point it takes ownership of the bytes.
///
/// Residual (`docs/THREAT_MODEL.md` has the full treatment): this wraps only the last buffer
/// `serde_json::to_vec` hands back. Building that buffer reallocates as it grows, freeing each
/// earlier, smaller backing buffer unwiped, and a serialization error drops the partially-
/// written internal buffer before it ever reaches `Zeroizing::new`. Both happen inside
/// `serde_json::to_vec`'s own call frame, outside this function's reach to close.
pub fn zeroizing_json<T: Serialize>(value: &T) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(serde_json::to_vec(value)?))
}

/// Shared pre-deserialize guard: `bytes.len() <= MAX_MLS_WIRE_BYTES`, checked BEFORE any
/// `tls_deserialize_exact` call on network-derived MLS/MIMI wire input.
pub fn check_wire_size(bytes: &[u8], what: &str) -> anyhow::Result<()> {
    if bytes.len() > MAX_MLS_WIRE_BYTES {
        anyhow::bail!(
            "{what}: {} bytes exceeds the {MAX_MLS_WIRE_BYTES}-byte MLS wire-input cap",
            bytes.len()
        );
    }
    Ok(())
}

/// Build a `Lifetime` from an explicit Unix timestamp (seconds).
/// Bypasses `SystemTime::now()` in Rust - avoids any platform-specific
/// timer dependency. Caller supplies Dart's `DateTime.now()` converted to seconds.
pub fn make_lifetime(now_secs: u64) -> anyhow::Result<Lifetime> {
    let not_before = now_secs.saturating_sub(KP_NOT_BEFORE_MARGIN_SECS);
    // Checked, not a bare `+` - an attacker/caller-supplied `now_secs` near `u64::MAX`
    // (e.g. from an upstream unchecked cast of a negative timestamp) must fail closed, not
    // silently wrap into a nonsensical (or, in debug builds, panicking) lifetime.
    let not_after = now_secs
        .checked_add(KP_LIFETIME_SECS)
        .ok_or_else(|| anyhow::anyhow!("now_secs {now_secs} + KP_LIFETIME_SECS overflows u64"))?;
    // Construct via serde to avoid SystemTime::now() inside Lifetime::new().
    serde_json::from_value(serde_json::json!({
        "not_before": not_before,
        "not_after": not_after,
    }))
    .map_err(|e| anyhow::anyhow!("Failed to construct Lifetime: {e}"))
}

/// The cryptographically-authenticated sender of a processed MLS message or commit.
///
/// Every field is derived from what openmls VERIFIED while processing the message, never from the
/// decrypted body or an unverified framing claim. `signature_key` is the signing public key of the
/// sender's ratchet-tree leaf - the leaf openmls checked the message signature against - held as raw
/// bytes so a consumer derives whatever identity anchor it needs. `credential_type` and `credential`
/// are that same leaf's credential (RFC 9420 §5.3: its type code and its content), so a consumer can
/// read who the leaf says it is with the key it was read with (`credential::read_parts`). `leaf_index` is the sender's
/// position in the tree; `group_id` and `epoch` name the group and the epoch the message was
/// processed at (for a commit, the epoch the committer belonged to before the commit applies).
/// `carrier_bindings` are the carrier bindings the same leaf carries ([`carrier_binding`]): empty when it carries none,
/// or none this build can read, so a receiver that requires one refuses the sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedSender {
    pub signature_key: Vec<u8>,
    pub credential_type: u16,
    pub credential: Vec<u8>,
    pub carrier_bindings: Vec<carrier_binding::CarrierBinding>,
    pub leaf_index: u32,
    pub group_id: Vec<u8>,
    pub epoch: u64,
}

/// Surface the authenticated sender of a processed MLS message or commit: read the sender leaf
/// openmls authenticated, look its signing key up in the ratchet tree, and return that verified
/// key. The result is a fact openmls proved by verifying the signature at that leaf, not a claim
/// the message carries. A sender that is not an in-group member (an external sender or an external
/// commit) is refused, which keeps a non-member off any path that would surface it as authenticated
/// and holds the no-external-commit boundary here as well.
///
/// For a commit this MUST run on the pre-merge group: the committer is a current member before the
/// commit applies, and reading the tree after a membership-changing merge would resolve a different
/// leaf.
pub(crate) fn authenticated_sender(
    group: &MlsGroup,
    processed: &ProcessedMessage,
) -> anyhow::Result<AuthenticatedSender> {
    let leaf_index = match processed.sender() {
        Sender::Member(index) => *index,
        other => {
            return Err(anyhow::anyhow!(
                "MLS sender is not an in-group member: {other:?}"
            ))
        }
    };
    let member = group.member_at(leaf_index).ok_or_else(|| {
        anyhow::anyhow!("Authenticated sender leaf {leaf_index:?} is not in the tree")
    })?;
    #[cfg(feature = "did-webvh")]
    let carrier_bindings = group
        .public_group()
        .leaf(leaf_index)
        .and_then(member_leaf::carrier_bindings)
        .unwrap_or_default();
    #[cfg(not(feature = "did-webvh"))]
    let carrier_bindings = Vec::new();
    Ok(AuthenticatedSender {
        credential_type: u16::from(member.credential.credential_type()),
        credential: member.credential.serialized_content().to_vec(),
        carrier_bindings,
        signature_key: member.signature_key,
        leaf_index: leaf_index.u32(),
        group_id: processed.group_id().as_slice().to_vec(),
        epoch: processed.epoch().as_u64(),
    })
}

#[cfg(test)]
mod tests;
