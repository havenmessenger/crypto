//! Proposals a member of a MIMI room may send that no client of this library sends, for the tests of a consumer that has to
//! follow, or refuse, the Commit that takes them in.
//!
//! Compiled only for tests and under the `test-helpers` feature, which no shipped build turns on.

use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;

use crate::mls::pending::open_group;
use crate::mls::GroupState;

/// What a member proposes for the room's next commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proposes {
    /// That the leaf at this index goes: its own, another of its user's, anybody's, or one where nobody is.
    RemovalOf(u32),
    /// A new key in its own leaf (RFC 9420 §12.1.2).
    OwnRenewal,
    /// This update of this component of the group's app data (draft-ietf-mls-extensions §4.7).
    #[cfg(feature = "mimi-app-data")]
    ComponentUpdate(u16, Vec<u8>),
}

/// The proposal of the member that holds `bundle_bytes`, as an MLSMessage. The member's own group is not kept: it holds
/// nothing of the proposal.
///
/// # Errors
/// When the group state or the bundle does not read, or the MLS implementation does not make the proposal.
pub fn member_proposes(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    proposes: Proposes,
) -> anyhow::Result<Vec<u8>> {
    let group_state_bytes = match proposes {
        Proposes::RemovalOf(leaf) => with_somebody_at(&group_state_bytes, leaf)?,
        _ => group_state_bytes,
    };
    let mut opened = open_group(group_state_bytes, bundle_bytes)?;
    let (group, provider, signer) = (&mut opened.group, &opened.provider, &opened.signer);
    let refused = |error: &dyn std::fmt::Debug| anyhow::anyhow!("Error proposing: {error:?}");
    let (message, _) = match proposes {
        Proposes::RemovalOf(leaf) => group
            .propose_remove_member(provider, signer, LeafNodeIndex::new(leaf))
            .map_err(|error| refused(&error))?,
        Proposes::OwnRenewal => group
            .propose_self_update(provider, signer, LeafNodeParameters::default())
            .map_err(|error| refused(&error))?,
        #[cfg(feature = "mimi-app-data")]
        Proposes::ComponentUpdate(component, update) => group
            .propose_app_data_update(
                provider,
                signer,
                component,
                openmls::messages::proposals::AppDataUpdateOperation::Update(update.into()),
            )
            .map_err(|error| refused(&error))?,
    };
    message
        .tls_serialize_detached()
        .map_err(|error| refused(&error))
}

/// The group state with a member at `leaf` of its tree, the first one's double, where there is none. The MLS implementation
/// proposes to remove nobody else, and what it signs names the leaf alone: the tree is no part of it.
fn with_somebody_at(group_state_bytes: &[u8], leaf: u32) -> anyhow::Result<Vec<u8>> {
    use serde_json::Value;

    let mut state: GroupState = serde_json::from_slice(group_state_bytes)?;
    let stored = state
        .storage_map
        .iter_mut()
        .find(|(key, _)| key.starts_with(b"Tree"))
        .map(|(_, tree)| tree)
        .ok_or_else(|| anyhow::anyhow!("the group state holds no tree"))?;
    let mut tree: Value = serde_json::from_slice(stored)?;
    let mut nodes = |of: &str| -> anyhow::Result<Vec<Value>> {
        let nodes = tree["tree"][of].take();
        serde_json::from_value(nodes).map_err(|_| anyhow::anyhow!("the tree has no {of}"))
    };
    let (mut leaves, mut parents) = (nodes("leaf_nodes")?, nodes("parent_nodes")?);
    let at = usize::try_from(leaf)?;
    // A full tree: a power of two of leaves, and one parent fewer.
    let blank = || serde_json::json!({ "node": null });
    let size = leaves.len().max((at + 1).next_power_of_two());
    leaves.resize_with(size, blank);
    parents.resize_with(size - 1, blank);
    if leaves[at]["node"].is_null() {
        leaves[at] = leaves[0].clone();
    }
    tree["tree"]["leaf_nodes"] = Value::Array(leaves);
    tree["tree"]["parent_nodes"] = Value::Array(parents);
    *stored = serde_json::to_vec(&tree)?;
    Ok(serde_json::to_vec(&state)?)
}
