//! The `did_webvh` credential's group rules in a MIMI room whose state lives in the app data dictionary
//! (draft-atwood-mls-didwebvh-credential §The Heads Component and §Group Consistency Rules), so a member takes no Commit
//! and joins no group its `did_webvh` members would refuse, and sends no Commit they would refuse.
//!
//! The record of the newest head the group has accepted for each SCID is the `did_webvh_heads` component of the
//! GroupContext's `app_data_dictionary`. A Commit's AppDataUpdates set it ([`resolve_heads`], which the crate applies
//! itself, never the caller's resolver); every Commit where the record exists or the tree after it holds a `did_webvh`
//! leaf is checked against the draft's rules ([`check_staged_commit`]), and a joined group against the rules a joiner
//! checks ([`check_joined`]). The rules themselves (Expected Heads, Record matches, Consistency with the reference entry,
//! Authorization) are the `mls-didwebvh` crate's, over the tree's leaves as [`crate::credential`] reads them: each
//! leaf's own `signature_key`, from the tree after the Commit as the MLS implementation computes it. The draft's other
//! requirements on the GroupContext are checked here too: a group whose tree holds a `did_webvh` credential names the
//! record in its `app_components`, and no `did_webvh` credential is an external sender. A MIMI hub reading the same
//! credential applies the same rules, from the same crate at the same revision.

use mls_didwebvh::rules::{self, Leaf, RuleError};
use mls_didwebvh::{DidWebvhHeads, VerifiedLog};
use openmls::prelude::{
    Credential, Extensions, ExternalSender, GroupContext, KeyPackage, LeafNode, MlsGroup,
    StagedCommit,
};
use openmls_traits::crypto::OpenMlsCrypto;

use super::app_data::Change;
use crate::credential::{self, MemberCredential};
use crate::mls::commit_refusal::CommitRefusal;

/// The `app_components` component of mls-extensions (its §7.5: 0x0001), the list of components a group's members
/// implement.
pub const APP_COMPONENTS: u16 = 0x0001;

/// The record's component ID, `None` when this process reads no `did_webvh` credential (then the record is a component
/// the crate has no rule for, and the caller's resolver decides it as any other).
pub fn heads_component() -> Option<u16> {
    credential::did_webvh_points().map(|points| points.heads_component())
}

/// The entries a `did_webvh_heads` update carries, each as its SCID and its head's version number: what a reader that
/// keeps no group state, a hub judging a Commit, reads from the Commit's AppDataUpdate to the record.
///
/// # Errors
/// An update that does not decode, or whose entries are not sorted, as [`resolve_heads`] refuses one.
pub fn heads_update_versions(update: &[u8]) -> anyhow::Result<Vec<(String, u64)>> {
    let update = DidWebvhHeads::decode(update).map_err(|_| {
        anyhow::anyhow!("a did_webvh_heads update does not decode, or is not sorted")
    })?;
    Ok(update
        .heads()
        .iter()
        .map(|head| (head.scid().to_owned(), head.version_number()))
        .collect())
}

/// The record's value after a Commit's AppDataUpdates to it, in the Commit's order, given its value before: "each entry
/// replaces the entry with the same `scid`, or is inserted at its place in the sort order. An update that does not
/// decode, or whose entries are not sorted, is invalid", and "an AppDataUpdate proposal for `did_webvh_heads` whose
/// `op` is `remove` is invalid".
pub fn resolve_heads(before: Option<&[u8]>, changes: &[Change<'_>]) -> anyhow::Result<Vec<u8>> {
    let mut record = match before {
        Some(bytes) => DidWebvhHeads::decode(bytes)
            .map_err(|_| anyhow::anyhow!("the room's did_webvh_heads record does not decode"))?,
        None => DidWebvhHeads::new(),
    };
    for change in changes {
        match change {
            Change::Remove => anyhow::bail!("the did_webvh_heads record is never removed"),
            Change::Update(update) => {
                let update = DidWebvhHeads::decode(update).map_err(|_| {
                    anyhow::anyhow!("a did_webvh_heads update does not decode, or is not sorted")
                })?;
                for head in update.heads() {
                    record.insert(head.clone());
                }
            }
        }
    }
    record
        .encode()
        .map_err(|_| anyhow::anyhow!("the did_webvh_heads record does not encode"))
}

/// A `did_webvh` leaf as the rules read it: its signature key and its verified log.
pub struct VerifiedLeaf {
    signature_key: Vec<u8>,
    log: VerifiedLog,
}

fn as_leaves(leaves: &[VerifiedLeaf]) -> Vec<Leaf<'_>> {
    leaves
        .iter()
        .map(|leaf| Leaf {
            signature_key: &leaf.signature_key,
            log: &leaf.log,
        })
        .collect()
}

/// The `did_webvh` leaves among `leaves` (each a credential with its leaf's signature key), each with its verified log;
/// a `did_webvh` leaf whose log does not verify or does not authorize its key fails the whole set.
pub fn did_webvh_leaves<'a>(
    leaves: impl Iterator<Item = (&'a Credential, &'a [u8])>,
) -> Result<Vec<VerifiedLeaf>, &'static str> {
    leaves
        .filter(|(credential, _)| credential::is_did_webvh(credential))
        .map(
            |(credential, key)| match credential::read(credential, key) {
                Some(MemberCredential::DidWebvh(member)) => Ok(VerifiedLeaf {
                    signature_key: key.to_vec(),
                    log: member.into_log(),
                }),
                _ => Err("a did_webvh leaf's log does not verify or authorize its key"),
            },
        )
        .collect()
}

fn leaf_parts(leaf: &LeafNode) -> (&Credential, &[u8]) {
    (leaf.credential(), leaf.signature_key().as_slice())
}

/// A component's value in `context`'s app data dictionary.
fn app_data(context: &Extensions<GroupContext>, component: u16) -> Option<&[u8]> {
    context
        .app_data_dictionary()
        .and_then(|dictionary| dictionary.dictionary().get(&component))
}

/// Whether `context` is a room whose state lives in the app data dictionary, the rooms these rules apply in.
pub fn is_app_data_room(context: &Extensions<GroupContext>) -> bool {
    context.app_data_dictionary().is_some()
}

/// The record in `context`, if it carries one.
fn record(context: &Extensions<GroupContext>) -> Result<Option<DidWebvhHeads>, &'static str> {
    heads_component()
        .and_then(|heads| app_data(context, heads))
        .map(DidWebvhHeads::decode)
        .transpose()
        .map_err(|_| "the did_webvh_heads record does not decode")
}

/// The draft's requirements on a GroupContext the rules apply to: with a `did_webvh` leaf in the tree, "its GroupContext
/// `app_components` list MUST name" the record; and no `did_webvh` credential among the external senders.
fn check_context(
    context: &Extensions<GroupContext>,
    has_did_webvh_leaf: bool,
) -> Result<(), &'static str> {
    if has_did_webvh_leaf && !names_heads(context) {
        return Err(
            "a group with did_webvh members does not name did_webvh_heads in its app_components",
        );
    }
    check_external_senders(context)
}

/// Whether `context`'s `app_components` names the record.
pub fn names_heads(context: &Extensions<GroupContext>) -> bool {
    app_data(context, APP_COMPONENTS)
        .and_then(component_ids)
        .is_some_and(|ids| heads_component().is_some_and(|heads| ids.contains(&heads)))
}

/// "A `did_webvh` credential MUST NOT appear in the `external_senders` GroupContext extension."
pub fn check_external_senders(context: &Extensions<GroupContext>) -> Result<(), &'static str> {
    let senders = context.external_senders();
    if senders.into_iter().flatten().any(|sender| {
        external_sender_credential(sender).is_some_and(|c| credential::is_did_webvh(&c))
    }) {
        return Err("a did_webvh credential is an external sender");
    }
    Ok(())
}

/// The credential of an `external_senders` entry (RFC 9420 §12.1.8.1: `SignaturePublicKey signature_key; Credential
/// credential;`), read from its encoding, since the MLS implementation does not expose it.
fn external_sender_credential(sender: &ExternalSender) -> Option<Credential> {
    use tls_codec::{Deserialize as _, Serialize as _, VLBytes};
    let bytes = sender.tls_serialize_detached().ok()?;
    let mut rest = bytes.as_slice();
    VLBytes::tls_deserialize(&mut rest).ok()?;
    Credential::tls_deserialize_exact(rest).ok()
}

/// A Commit's checks, given the GroupContext before it and after it and the leaves of the tree after it (each leaf's
/// credential and signature key). Nothing but the external senders is checked in a room with no record before the
/// Commit, no `did_webvh` leaf after it and no record given.
pub fn check_commit<'a>(
    before: &Extensions<GroupContext>,
    after: &Extensions<GroupContext>,
    leaves_after: impl Iterator<Item = (&'a Credential, &'a [u8])>,
) -> Result<(), &'static str> {
    let leaves = did_webvh_leaves(leaves_after)?;
    let previous = record(before)?;
    let resulting = record(after)?;
    if previous.is_none() && leaves.is_empty() && resulting.is_none() {
        return check_external_senders(after);
    }
    check_context(after, !leaves.is_empty())?;
    commit_on_records(previous.as_ref(), resulting.as_ref(), &leaves)
}

/// The rules for a Commit over the records before and after it (absent: empty) and the tree's `did_webvh` leaves after
/// it: Expected Heads, Record matches, Consistency, Authorization.
pub fn commit_on_records(
    previous: Option<&DidWebvhHeads>,
    resulting: Option<&DidWebvhHeads>,
    leaves: &[VerifiedLeaf],
) -> Result<(), &'static str> {
    let empty = DidWebvhHeads::new();
    rules::check_commit(
        previous.unwrap_or(&empty),
        resulting.unwrap_or(&empty),
        &as_leaves(leaves),
    )
    .map_err(rule)
}

/// The rules a joiner checks over the GroupContext it receives and the tree's leaves ("A member joining by Welcome has
/// no previous epoch ... It instead checks that `did_webvh_heads` has an entry for each SCID in the tree ... and the
/// consistency and authorization rules, taking R for each SCID from the GroupContext it receives").
pub fn check_join<'a>(
    context: &Extensions<GroupContext>,
    leaves: impl Iterator<Item = (&'a Credential, &'a [u8])>,
) -> Result<(), &'static str> {
    let leaves = did_webvh_leaves(leaves)?;
    let heads = record(context)?;
    if heads.is_none() && leaves.is_empty() {
        return check_external_senders(context);
    }
    check_context(context, !leaves.is_empty())?;
    join_on_records(heads.as_ref(), &leaves)
}

/// The rules a joiner checks over the record it receives (absent: empty) and the tree's `did_webvh` leaves.
pub fn join_on_records(
    heads: Option<&DidWebvhHeads>,
    leaves: &[VerifiedLeaf],
) -> Result<(), &'static str> {
    let empty = DidWebvhHeads::new();
    rules::check_join(heads.unwrap_or(&empty), &as_leaves(leaves)).map_err(rule)
}

/// The app data components a room founded by the `did_webvh` member `log` starts with: `app_components` naming the
/// record, and the record holding `log`'s head, so the room's first epoch already meets the draft's GroupContext
/// requirements and every Commit after it is checked against the record. Refused when this process reads no `did_webvh`
/// credential.
pub fn founding_components(log: &VerifiedLog) -> anyhow::Result<Vec<(u16, Vec<u8>)>> {
    let heads = heads_component()
        .ok_or_else(|| anyhow::anyhow!("did_webvh credentials are not read in this deployment"))?;
    let mut record = mls_didwebvh::DidWebvhHeads::new();
    record.insert(mls_didwebvh::DidWebvhHead::from_log(log));
    let record = record
        .encode()
        .map_err(|_| anyhow::anyhow!("the did_webvh_heads record does not encode"))?;
    // `ComponentID component_ids<V>`: two IDs, four bytes, behind a one-byte RFC 9420 length.
    let mut named = vec![4u8];
    named.extend_from_slice(&APP_COMPONENTS.to_be_bytes());
    named.extend_from_slice(&heads.to_be_bytes());
    Ok(vec![(APP_COMPONENTS, named), (heads, record)])
}

/// Why a `did_webvh` member is refused in a room whose state does not live in the app data dictionary: such a room
/// cannot name the record in its `app_components`, so the draft makes any group holding a `did_webvh` leaf there
/// invalid.
pub const NOT_AN_APP_DATA_ROOM: &str =
    "a did_webvh member is admitted only to a room whose state lives in the app data dictionary";

/// Whether `staged` brings a `did_webvh` leaf into the group: an Add's KeyPackage, an Update proposal's leaf, or the
/// committer's `UpdatePath` leaf.
fn brings_did_webvh(staged: &StagedCommit) -> bool {
    staged.add_proposals().any(|add| {
        credential::is_did_webvh(add.add_proposal().key_package().leaf_node().credential())
    }) || staged
        .update_proposals()
        .any(|update| credential::is_did_webvh(update.update_proposal().leaf_node().credential()))
        || staged
            .update_path_leaf_node()
            .is_some_and(|leaf| credential::is_did_webvh(leaf.credential()))
}

/// `staged`, a Commit processed on `group` (the group before it is merged), checked against the rules over the tree
/// after it, as the MLS implementation computes that tree. In a room whose state does not live in the app data
/// dictionary, only the leaves the Commit brings are read: one that is a `did_webvh` leaf refuses it. The room's
/// existing leaves cannot be, as each was refused on its way in.
pub fn check_staged_commit(
    group: &MlsGroup,
    staged: &StagedCommit,
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CommitRefusal> {
    let before = group.extensions();
    let after = staged.group_context().extensions();
    if !is_app_data_room(before) && !is_app_data_room(after) {
        if brings_did_webvh(staged) {
            return Err(CommitRefusal::did_webvh_rule(NOT_AN_APP_DATA_ROOM));
        }
        return Ok(());
    }
    let tree = staged
        .export_ratchet_tree(crypto, group.export_ratchet_tree())
        .map_err(|_| CommitRefusal::did_webvh_rule("the tree after the Commit cannot be built"))?
        .ok_or_else(|| {
            CommitRefusal::did_webvh_rule("the tree after the Commit is not a member's")
        })?;
    check_commit(before, after, tree.leaves().map(leaf_parts))
        .map_err(CommitRefusal::did_webvh_rule)
}

/// A group this member has just joined, checked against the rules a joiner checks. A room whose state does not live in
/// the app data dictionary is refused when its tree holds a `did_webvh` leaf.
pub fn check_joined(group: &MlsGroup) -> Result<(), &'static str> {
    let context = group.extensions();
    let tree = group.export_ratchet_tree();
    if !is_app_data_room(context) {
        if tree
            .leaves()
            .any(|leaf| credential::is_did_webvh(leaf.credential()))
        {
            return Err(NOT_AN_APP_DATA_ROOM);
        }
        return Ok(());
    }
    check_join(context, tree.leaves().map(leaf_parts))
}

/// A KeyPackage this member is about to add to the room whose GroupContext extensions are `room`: a `did_webvh` one only
/// to a room whose state lives in the app data dictionary, and only when its log verifies and authorizes its leaf key.
pub fn check_key_package(
    room: &Extensions<GroupContext>,
    key_package: &KeyPackage,
) -> anyhow::Result<()> {
    let leaf = key_package.leaf_node();
    if !credential::is_did_webvh(leaf.credential()) {
        return Ok(());
    }
    anyhow::ensure!(is_app_data_room(room), NOT_AN_APP_DATA_ROOM);
    anyhow::ensure!(
        credential::read(leaf.credential(), leaf.signature_key().as_slice()).is_some(),
        "a did_webvh KeyPackage's log does not verify or authorize its leaf's key"
    );
    Ok(())
}

/// The update to the record a Commit from `before` must carry so that the record after it is the expected one for
/// `leaves_after`, the leaves of the tree after it; `None` when the expected record is the one `before` holds. The
/// update holds the entries that change, sorted, which [`resolve_heads`] inserts into the record.
pub fn heads_update<'a>(
    before: &Extensions<GroupContext>,
    leaves_after: impl Iterator<Item = (&'a Credential, &'a [u8])>,
) -> Result<Option<Vec<u8>>, &'static str> {
    let leaves = did_webvh_leaves(leaves_after)?;
    let previous = record(before)?.unwrap_or_default();
    let expected = rules::expected_heads(&previous, &as_leaves(&leaves)).map_err(rule)?;
    if expected == previous {
        return Ok(None);
    }
    let mut update = DidWebvhHeads::new();
    for head in expected.heads() {
        if previous.get(head.scid()) != Some(head) {
            update.insert(head.clone());
        }
    }
    update
        .encode()
        .map(Some)
        .map_err(|_| "the did_webvh_heads update does not encode")
}

/// An `app_components` value naming `ids`, as [`component_ids`] reads one: the IDs, two bytes each, behind an RFC 9420
/// §2.1.2 length. A list too long for a two-byte length is refused.
pub fn encode_component_ids(ids: &[u16]) -> anyhow::Result<Vec<u8>> {
    let length = ids.len() * 2;
    let mut value = Vec::with_capacity(length + 2);
    if length < 0x40 {
        value.push(u8::try_from(length)?);
    } else {
        anyhow::ensure!(
            length < 0x4000,
            "an app_components list this long does not encode"
        );
        value.extend_from_slice(&(0x4000 | u16::try_from(length)?).to_be_bytes());
    }
    for id in ids {
        value.extend_from_slice(&id.to_be_bytes());
    }
    Ok(value)
}

/// The component IDs of an `app_components` value: `ComponentID component_ids<V>` (mls-extensions §5), a vector of
/// two-byte IDs behind an RFC 9420 §2.1.2 length.
pub fn component_ids(value: &[u8]) -> Option<Vec<u16>> {
    let (&first, rest) = value.split_first()?;
    let (length, rest) = match first >> 6 {
        0 => (usize::from(first), rest),
        1 => {
            let (&second, rest) = rest.split_first()?;
            (usize::from(first & 0x3f) << 8 | usize::from(second), rest)
        }
        2 => {
            let (bytes, rest) = rest.split_at_checked(3)?;
            let mut length = usize::from(first & 0x3f);
            for &byte in bytes {
                length = length << 8 | usize::from(byte);
            }
            (length, rest)
        }
        _ => return None,
    };
    if rest.len() != length || length % 2 != 0 {
        return None;
    }
    Some(
        rest.chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect(),
    )
}

/// What a broken rule is answered with, by the draft's name for it.
fn rule(error: RuleError) -> &'static str {
    match error {
        RuleError::KeyNotInHead => "a did_webvh leaf's key is not authorized by its own log (§Binding to the LeafNode)",
        RuleError::NewestLogLacksReference { .. } => {
            "the newest did_webvh log for an SCID does not contain the recorded head (§Expected Heads)"
        }
        RuleError::ExtensionMismatch { .. } => {
            "did_webvh_heads does not hold exactly the expected entries (§Rules, Record matches)"
        }
        RuleError::MissingReference { .. } | RuleError::Fork { .. } => {
            "a did_webvh credential is not consistent with the recorded head (§Rules, Consistency)"
        }
        RuleError::Unauthorized { .. } => {
            "a did_webvh leaf's key is not authorized by its SCID's recorded head (§Rules, Authorization)"
        }
        RuleError::MissingEntry { .. } => "did_webvh_heads has no entry for an SCID in the tree",
        RuleError::NewerThanRecorded { .. } => "a did_webvh leaf carries a log newer than its SCID's recorded head",
        RuleError::KeysMismatch { .. } => {
            "a recorded head's authorized_keys do not match the DID document a leaf carries"
        }
        _ => "the Commit breaks a did_webvh group rule",
    }
}

#[cfg(test)]
#[path = "didwebvh_rules_tests.rs"]
mod tests;
