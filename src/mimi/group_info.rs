//! A group's `GroupInfo` and ratchet tree, as one of its members exports them and as a party that is not a member
//! (a room's hub) reads them: the standard way for a non-member to learn a group's state, holding its tree and context
//! and none of its secrets.
//!
//! The reader builds an openmls public group from the two, so the tree hash, the parent hashes and every leaf node's
//! signature are validated as openmls validates them for any group it tracks, and the `GroupInfo`'s signature is checked
//! against its signer's leaf in that tree. Only then does it read the group's leaves. A room whose members hold
//! `did_webvh` credentials must also meet the rules a joiner checks (`didwebvh_rules::check_join`).

use openmls::group::{ProposalStore, PublicGroup};
use openmls::messages::group_info::VerifiableGroupInfo;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::signatures::Signer;
use openmls_traits::OpenMlsProvider;
use tls_codec::{Deserialize as _, Serialize as _};

use crate::mls::pending::open_group;

/// A group's `GroupInfo` and ratchet tree, as a member exports them for a party that does not hold the group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MimiGroupInfo {
    /// The `GroupInfo` for the group's current epoch, signed by the exporting member's leaf, TLS-encoded and not wrapped
    /// in an `MLSMessage`. It carries no ratchet tree extension; the tree travels beside it.
    pub group_info: Vec<u8>,
    /// The group's ratchet tree, TLS-encoded (`optional<Node> ratchet_tree<V>`).
    pub ratchet_tree: Vec<u8>,
}

/// One leaf of a group, as a party that does not hold the group reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupInfoLeaf {
    pub index: u32,
    pub credential_type: u16,
    /// The credential's content (RFC 9420 §5.3: the bytes after the credential type).
    pub credential: Vec<u8>,
    pub signature_key: Vec<u8>,
}

/// What a party that does not hold a group learns of it from its `GroupInfo` and ratchet tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedGroupInfo {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub leaves: Vec<GroupInfoLeaf>,
}

/// The `GroupInfo` and ratchet tree of the group `group_state_bytes` holds, signed by this member (`bundle_bytes`).
pub fn mimi_export_group_info(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
) -> anyhow::Result<MimiGroupInfo> {
    let opened = open_group(group_state_bytes, bundle_bytes)?;
    export_for_hub(&opened.group, opened.provider.crypto(), &opened.signer)
}

/// The `GroupInfo` and ratchet tree of `group` at its current epoch, as a hub tracking the group's tree takes them: the
/// `GroupInfo` signed by `signer`'s leaf and carrying no ratchet tree extension, since a hub that takes the tree beside
/// it, as the MIMI protocol's `HandshakeBundle` sends it, refuses a `GroupInfo` that carries it as well.
///
/// The only place this crate exports a `GroupInfo`. A `GroupInfo`'s external public key is what lets a party join the
/// group by external commit, which the MIMI lane's drafts allow and the native lane never does, so every export is the
/// MIMI lane's and lives here.
pub(crate) fn export_for_hub(
    group: &MlsGroup,
    crypto: &impl OpenMlsCrypto,
    signer: &impl Signer,
) -> anyhow::Result<MimiGroupInfo> {
    let message = group
        .export_group_info(crypto, signer, false)
        .map_err(|e| anyhow::anyhow!("the group's GroupInfo was not exported: {e:?}"))?;
    let MlsMessageBodyOut::GroupInfo(group_info) = message.body() else {
        anyhow::bail!("the exported message is not a GroupInfo");
    };
    Ok(MimiGroupInfo {
        group_info: group_info.tls_serialize_detached()?,
        ratchet_tree: group.export_ratchet_tree().tls_serialize_detached()?,
    })
}

/// The group `group_info` and `ratchet_tree` describe, read by a party that does not hold it. Refused when either is
/// oversized or does not decode, when the group's ciphersuite is not the accepted one, when the two do not make a valid
/// public group (a tree hash, a parent hash or a leaf signature that does not verify, or a `GroupInfo` its signer's leaf
/// did not sign), and, for a room whose members hold `did_webvh` credentials, when the group does not meet the rules a
/// joiner checks.
pub fn inspect_group_info(
    group_info: &[u8],
    ratchet_tree: &[u8],
) -> anyhow::Result<InspectedGroupInfo> {
    crate::mls::check_wire_size(group_info, "GroupInfo")?;
    crate::mls::check_wire_size(ratchet_tree, "ratchet tree")?;
    let info = VerifiableGroupInfo::tls_deserialize_exact(group_info)
        .map_err(|_| anyhow::anyhow!("the GroupInfo does not decode"))?;
    crate::suite_policy::gate_inbound_group_info(&info)?;
    let tree = RatchetTreeIn::tls_deserialize_exact(ratchet_tree)
        .map_err(|_| anyhow::anyhow!("the ratchet tree does not decode"))?;
    let scratch = OpenMlsRustCrypto::default();
    let (group, _) = PublicGroup::from_external(
        scratch.crypto(),
        scratch.storage(),
        tree,
        info,
        ProposalStore::new(),
    )
    .map_err(|e| anyhow::anyhow!("the GroupInfo and the tree make no valid group: {e:?}"))?;
    #[cfg(feature = "did-webvh")]
    {
        let members: Vec<_> = group.members().collect();
        crate::mimi::didwebvh_rules::check_join(
            group.group_context().extensions(),
            members
                .iter()
                .map(|member| (&member.credential, member.signature_key.as_slice())),
        )
        .map_err(|refused| anyhow::anyhow!("{refused}"))?;
    }
    Ok(InspectedGroupInfo {
        group_id: group.group_id().as_slice().to_vec(),
        epoch: group.group_context().epoch().as_u64(),
        leaves: group
            .members()
            .map(|member| GroupInfoLeaf {
                index: member.index.u32(),
                credential_type: u16::from(member.credential.credential_type()),
                credential: member.credential.serialized_content().to_vec(),
                signature_key: member.signature_key,
            })
            .collect(),
    })
}

#[cfg(test)]
#[path = "group_info_tests.rs"]
mod tests;
