//! Read-only MLS framing and local group metadata, without decrypting or advancing state.

use openmls::messages::ConfirmationTag;
use openmls::prelude::{
    ContentType, GroupContext, GroupId, MlsGroupJoinConfig, MlsMessageIn, ProtocolMessage,
    WireFormat,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::{storage::StorageProvider, OpenMlsProvider};
use tls_codec::Deserialize as _;
use zeroize::Zeroize;

/// The clear content type of a private MLS message, before authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateContentType {
    Application,
    Proposal,
    Commit,
}

/// Clear routing metadata only: these fields prove neither a sender nor a plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateMessageMetadata {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub content_type: PrivateContentType,
    /// The message's authenticated data, from its clear header (empty for none). MLS binds it into the message's AEAD
    /// and signature, so a reader of the header can read it but not alter it: a changed byte makes the message fail to
    /// decrypt. Read here, it is not yet authenticated; a member that decrypts the message is the one that knows it is
    /// what was sent. Bounded by [`crate::mls::authenticated_data::MAX_APPLICATION_AUTHENTICATED_DATA_BYTES`].
    pub authenticated_data: Vec<u8>,
}

/// Inspect one complete, size-bounded MLS message using the library's TLS decoder.
/// Public messages and non-protocol objects return `None`; malformed input is refused.
/// No state, keys, plaintext or sender identity are read or returned.
pub fn inspect_private_message(bytes: &[u8]) -> anyhow::Result<Option<PrivateMessageMetadata>> {
    super::check_wire_size(bytes, "inspect_private_message")?;
    let message = std::panic::catch_unwind(|| MlsMessageIn::tls_deserialize_exact(bytes))
        .map_err(|_| anyhow::anyhow!("Invalid MLS message framing"))?
        .map_err(|_| anyhow::anyhow!("Invalid MLS message framing"))?;
    let Ok(protocol) = ProtocolMessage::try_from(message) else {
        return Ok(None);
    };
    if protocol.wire_format() != WireFormat::PrivateMessage {
        return Ok(None);
    }
    let content_type = match protocol.content_type() {
        ContentType::Application => PrivateContentType::Application,
        ContentType::Proposal => PrivateContentType::Proposal,
        ContentType::Commit => PrivateContentType::Commit,
    };
    let authenticated_data = match &protocol {
        ProtocolMessage::PrivateMessage(message) => message.aad().to_vec(),
        ProtocolMessage::PublicMessage(_) => return Ok(None),
    };
    super::authenticated_data::check_incoming(&authenticated_data)?;
    Ok(Some(PrivateMessageMetadata {
        group_id: protocol.group_id().to_vec(),
        epoch: protocol.epoch().as_u64(),
        content_type,
        authenticated_data,
    }))
}

/// The clear header of a Commit, public or private, before authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitMetadata {
    pub group_id: Vec<u8>,
    /// The epoch the Commit is made for, which the group has to be at to apply it.
    pub epoch: u64,
}

/// Inspect one complete, size-bounded MLS message and report its header when it is a Commit.
/// Anything else (an application message, a proposal, a non-protocol object) returns `None`; malformed
/// input is refused. Nothing here proves a sender: the fields are clear routing metadata only.
pub fn inspect_commit_message(bytes: &[u8]) -> anyhow::Result<Option<CommitMetadata>> {
    super::check_wire_size(bytes, "inspect_commit_message")?;
    let message = std::panic::catch_unwind(|| MlsMessageIn::tls_deserialize_exact(bytes))
        .map_err(|_| anyhow::anyhow!("Invalid MLS message framing"))?
        .map_err(|_| anyhow::anyhow!("Invalid MLS message framing"))?;
    let Ok(protocol) = ProtocolMessage::try_from(message) else {
        return Ok(None);
    };
    if protocol.content_type() != ContentType::Commit {
        return Ok(None);
    }
    Ok(Some(CommitMetadata {
        group_id: protocol.group_id().to_vec(),
        epoch: protocol.epoch().as_u64(),
    }))
}

/// Public local group metadata and the receive-secret retention configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupStateMetadata {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub max_past_epochs: usize,
}

// The provider configuration is serializable but has no public retention getter. The setting is
// stored as `past_epoch_deletion_policy` and was stored as `max_past_epochs` before; both are a count,
// with "keep all" written as `usize::MAX`.
#[derive(serde::Deserialize)]
struct RetentionConfig {
    #[serde(alias = "past_epoch_deletion_policy")]
    max_past_epochs: usize,
}

/// A scratch provider whose storage is wiped when dropped, for reading a group without keeping a copy of its state.
pub(crate) struct InspectionProvider(pub(crate) OpenMlsRustCrypto);

impl Drop for InspectionProvider {
    fn drop(&mut self) {
        let mut values = self
            .0
            .storage()
            .values
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for value in values.values_mut() {
            value.zeroize();
        }
    }
}

/// The group a serialized state holds, its storage in a scratch provider that is wiped when dropped.
fn stored_group(bytes: &[u8]) -> anyhow::Result<(GroupId, InspectionProvider)> {
    let mut state: super::GroupState = serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("Invalid local MLS group state"))?;
    let group_id = GroupId::from_slice(&state.group_id);
    let provider = InspectionProvider(OpenMlsRustCrypto::default());
    *provider
        .0
        .storage()
        .values
        .write()
        .map_err(|_| anyhow::anyhow!("Local MLS inspection storage is unavailable"))? =
        std::mem::take(&mut state.storage_map).into_iter().collect();
    Ok((group_id, provider))
}

/// Whether `commit` is the public Commit that made the epoch the serialized group is at: it names this group, starts the
/// epoch before the group's, and carries the confirmation tag the group holds for its own epoch. The tag is a MAC under
/// that epoch's key over the transcript that ends with the Commit, so another Commit for the same epoch carries another.
///
/// A member that is given a Commit again learns from this that it already holds the result, without a record of its own:
/// MLS cannot process a Commit twice. `false` proves nothing: a private Commit's tag is encrypted, and a group keeps no
/// tag of an epoch it has left. Nothing is processed and the caller's bytes are unchanged. Malformed input is an error.
pub fn commit_made_group_state(bytes: &[u8], commit: &[u8]) -> anyhow::Result<bool> {
    super::check_wire_size(commit, "commit_made_group_state")?;
    let message = std::panic::catch_unwind(|| MlsMessageIn::tls_deserialize_exact(commit))
        .map_err(|_| anyhow::anyhow!("Invalid MLS message framing"))?
        .map_err(|_| anyhow::anyhow!("Invalid MLS message framing"))?;
    let Ok(ProtocolMessage::PublicMessage(message)) = ProtocolMessage::try_from(message) else {
        return Ok(false);
    };
    let Some(carried) = message.confirmation_tag() else {
        return Ok(false);
    };
    let (group_id, provider) = stored_group(bytes)?;
    // Provider deserialization can panic on corrupt local metadata.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let context: GroupContext = provider
            .0
            .storage()
            .group_context(&group_id)?
            .ok_or_else(|| anyhow::anyhow!("Local MLS group context is missing"))?;
        let held: ConfirmationTag = provider
            .0
            .storage()
            .confirmation_tag(&group_id)?
            .ok_or_else(|| anyhow::anyhow!("Local MLS confirmation tag is missing"))?;
        Ok(message.group_id() == context.group_id()
            && message.epoch().as_u64().checked_add(1) == Some(context.epoch().as_u64())
            && carried == &held)
    }))
    .map_err(|_| anyhow::anyhow!("Invalid local MLS group metadata"))?
}

/// Read metadata from an existing serialized group without processing any message.
/// The caller's bytes are borrowed unchanged; copied provider storage is wiped on drop.
/// Missing or corrupt context/configuration and inconsistent group identities are errors.
pub fn inspect_group_state(bytes: &[u8]) -> anyhow::Result<GroupStateMetadata> {
    let (group_id, provider) = stored_group(bytes)?;
    // Provider deserialization can panic on corrupt local metadata. Inspection is read-only,
    // so reject that snapshot without exposing an unwind to the caller's receive loop.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let context: GroupContext = provider
            .0
            .storage()
            .group_context(&group_id)?
            .ok_or_else(|| anyhow::anyhow!("Local MLS group context is missing"))?;
        if context.group_id() != &group_id {
            anyhow::bail!("Local MLS group context belongs to another group");
        }
        let config: MlsGroupJoinConfig = provider
            .0
            .storage()
            .mls_group_join_config(&group_id)?
            .ok_or_else(|| anyhow::anyhow!("Local MLS group configuration is missing"))?;
        Ok(GroupStateMetadata {
            group_id: group_id.to_vec(),
            epoch: context.epoch().as_u64(),
            max_past_epochs: serde_json::from_value::<RetentionConfig>(serde_json::to_value(
                config,
            )?)?
            .max_past_epochs,
        })
    }))
    .map_err(|_| anyhow::anyhow!("Invalid local MLS group metadata"))?
}

#[cfg(test)]
mod tests;
