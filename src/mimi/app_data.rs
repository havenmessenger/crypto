//! MIMI rooms whose state lives in the GroupContext's app data dictionary (draft-ietf-mls-extensions §4.6, §4.7), such
//! as the participant list (draft-ietf-mimi-room-policy), and changes by AppDataUpdate proposals.
//!
//! What a component's value means is the caller's. A commit carries each change as an update payload or a removal;
//! every member, the committer included, computes the component's value after it with the same [`Resolve`] function
//! the caller gives, so all of them arrive at the same dictionary. A member whose computation differs gets a different
//! GroupContext, and openmls refuses the commit on its confirmation tag.

use std::collections::BTreeMap;
use std::mem;

use openmls::component::ComponentData;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::OpenMlsProvider;
use tls_codec::{Deserialize as _, Serialize as _};
use zeroize::{Zeroize as _, Zeroizing};

use super::{member_index, validated_key_package};
use crate::mls::pending::{open_group, staged_for_hub, PendingCommit, WelcomeForm};
use crate::mls::{GroupState, IdentityBundle, MlsSigner};

/// One change to a component that a commit carries.
#[derive(Clone, Copy, Debug)]
pub enum Change<'a> {
    /// An update, with its payload.
    Update(&'a [u8]),
    /// The component's removal.
    Remove,
}

/// The value a component has after a commit's changes to it: given the component, its value before the commit (none
/// when absent) and every change the commit makes to it, in the commit's order. Updates give a value; a removal, which
/// is a component's only change when it has one, gives none. An error refuses the commit. This is the hand-off
/// draft-ietf-mls-extensions §4.7 describes: what a component's updates mean together is the component's to define.
///
/// It is not told who proposed a change. The room's hub is where a room's policy on who may change what is enforced
/// (draft-ietf-mimi-protocol); these rules say what the changes do to the value, and whether they can apply at all.
pub type Resolve<'a> =
    &'a dyn Fn(u16, Option<&[u8]>, &[Change<'_>]) -> anyhow::Result<Option<Vec<u8>>>;

/// The dictionary changes `operations` make: each component's changes, in the commit's order, resolved together from
/// its value before the commit.
fn resolve_changes(
    mut updater: AppDataDictionaryUpdater<'_>,
    operations: &[(u16, AppDataUpdateOperation)],
    resolve: Resolve<'_>,
) -> anyhow::Result<Option<AppDataUpdates>> {
    let mut by_component: BTreeMap<u16, Vec<Change<'_>>> = BTreeMap::new();
    for (component, operation) in operations {
        by_component
            .entry(*component)
            .or_default()
            .push(match operation {
                AppDataUpdateOperation::Update(update) => Change::Update(update.as_slice()),
                AppDataUpdateOperation::Remove => Change::Remove,
            });
    }
    let mut values = Vec::with_capacity(by_component.len());
    for (component, changes) in &by_component {
        let removal = changes
            .iter()
            .any(|change| matches!(change, Change::Remove));
        anyhow::ensure!(
            !removal || changes.len() == 1,
            "component {component} is both removed and changed in one commit"
        );
        let after = resolve_component(*component, updater.old_value(*component), changes, resolve)?;
        anyhow::ensure!(
            removal == after.is_none(),
            "component {component} resolved to {} after {}",
            if after.is_some() {
                "a value"
            } else {
                "no value"
            },
            if removal { "its removal" } else { "an update" }
        );
        values.push((*component, after));
    }
    for (component, value) in values {
        match value {
            Some(value) => updater.set(ComponentData::from_parts(component, value.into())),
            None => updater.remove(&component),
        }
    }
    Ok(updater.changes())
}

/// The value `component` has after a Commit's `changes` to it, given its value `before`. `app_components` and, with
/// `did-webvh`, the `did_webvh_heads` record are resolved by their own rules, which every member and the room's hub
/// apply alike; every other component by the caller's `resolve`.
fn resolve_component(
    component: u16,
    before: Option<&[u8]>,
    changes: &[Change<'_>],
    resolve: Resolve<'_>,
) -> anyhow::Result<Option<Vec<u8>>> {
    if component == super::app_components::APP_COMPONENTS {
        return resolve_app_components(changes);
    }
    #[cfg(feature = "did-webvh")]
    if component == super::didwebvh_rules::heads_component() {
        return Ok(Some(super::didwebvh_rules::resolve_heads(before, changes)?));
    }
    resolve(component, before, changes)
}

/// `app_components` after a Commit's `changes` to it (mls-extensions-11 §5.1): an update carries the complete new list
/// and the last one in the Commit wins, a remove deletes the entry, and an update that does not decode as a list of
/// component IDs is refused. A removal that is not the component's only change is refused before this is reached.
fn resolve_app_components(changes: &[Change<'_>]) -> anyhow::Result<Option<Vec<u8>>> {
    anyhow::ensure!(!changes.is_empty(), "app_components has no change");
    for change in changes {
        if let Change::Update(value) = change {
            anyhow::ensure!(
                super::app_components::component_ids(value).is_some(),
                "an app_components update does not decode as a list of component IDs"
            );
        }
    }
    Ok(match changes.last() {
        Some(Change::Update(value)) => Some(value.to_vec()),
        _ => None,
    })
}

/// What a leaf of a MIMI room advertises: the generation suite only (INV-MLS-002), the app data dictionary, the
/// AppDataUpdate proposal and basic credentials.
pub fn mimi_app_data_capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[crate::suite_policy::mls_generation_suite()]),
        Some(&ROOM_EXTENSIONS),
        Some(&ROOM_PROPOSALS),
        Some(&ROOM_CREDENTIALS),
    )
}

/// The extensions an app data room keeps its state in: the app data dictionary.
pub(crate) const ROOM_EXTENSIONS: [ExtensionType; 1] = [ExtensionType::AppDataDictionary];
/// The proposals an app data room changes its state with: `AppDataUpdate`.
pub(crate) const ROOM_PROPOSALS: [ProposalType; 1] = [ProposalType::AppDataUpdate];
/// The credential types an app data room requires every member to support: Basic.
pub(crate) const ROOM_CREDENTIALS: [CredentialType; 1] = [CredentialType::Basic];

/// An app data room leaf's capabilities and leaf extensions.
pub(crate) type LeafParts = (Capabilities, Extensions<LeafNode>);

/// A Basic app data room leaf for `identity`: the credential `user_id` names, with the leaf's capabilities and leaf
/// extensions ([`basic_leaf_parts`]). Refused for a bundle that holds a member leaf, whose `did_webvh` credential type
/// the caller has to name; the refusal names `path`, the function that was asked.
fn basic_leaf(
    identity: &IdentityBundle,
    path: &str,
) -> anyhow::Result<(CredentialWithKey, LeafParts)> {
    crate::mls::member_leaf::refuse_member_leaf(identity, path)?;
    let credential = CredentialWithKey {
        credential: BasicCredential::new(identity.user_id.clone().into_bytes()).into(),
        signature_key: SignaturePublicKey::from(identity.public_key_bytes.clone()),
    };
    Ok((credential, basic_leaf_parts()?))
}

#[cfg(all(test, feature = "did-webvh"))]
thread_local! {
    /// Set by a test to build Basic leaves as they were built before they listed the `did_webvh_heads` component.
    pub(crate) static BASIC_LEAVES_BEFORE_HEADS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A Basic app data room leaf's capabilities ([`mimi_app_data_capabilities`]) and leaf extensions: its `app_components`
/// list ([`super::app_components::basic_leaf_extensions`]).
///
/// A build that reads `did_webvh` credentials makes a Basic leaf that can sit in a room whose members hold them: it
/// supports their credential under either type, as every leaf must once one is added (RFC 9420 §7.2), and lists the
/// room's `did_webvh_heads` component, as every leaf of a room naming it must (mls-extensions §5).
pub(crate) fn basic_leaf_parts() -> anyhow::Result<LeafParts> {
    #[cfg(all(test, feature = "did-webvh"))]
    let before_heads = BASIC_LEAVES_BEFORE_HEADS.with(std::cell::Cell::get);
    #[cfg(all(not(test), feature = "did-webvh"))]
    let before_heads = false;
    #[cfg(feature = "did-webvh")]
    if !before_heads {
        return Ok((
            crate::mls::member_leaf::member_capabilities(),
            super::app_components::basic_leaf_extensions_listing([
                super::didwebvh_rules::heads_component(),
            ])?,
        ));
    }
    Ok((
        mimi_app_data_capabilities(),
        super::app_components::basic_leaf_extensions()?,
    ))
}

/// A new MIMI identity whose KeyPackage advertises [`mimi_app_data_capabilities`], credentialed as `user_id`.
pub fn mimi_generate_identity_app_data(
    user_id: String,
    now_secs: i64,
) -> anyhow::Result<(String, Vec<u8>, Vec<u8>)> {
    let provider = OpenMlsRustCrypto::default();
    let (priv_bytes, pub_bytes) = provider
        .crypto()
        .signature_key_gen(SignatureScheme::ED25519)
        .map_err(|e| anyhow::anyhow!("Crypto error: {:?}", e))?;
    let (capabilities, leaf_extensions) = basic_leaf_parts()?;
    crate::identity::build_identity_with_capabilities(
        user_id,
        now_secs,
        priv_bytes,
        pub_bytes,
        capabilities,
        Some(leaf_extensions),
    )
}

/// A fresh KeyPackage for an identity made by [`mimi_generate_identity_app_data`], once its last one opened a Welcome or
/// nears its lifetime's end: the same credential and signing key, and a leaf that again advertises
/// [`mimi_app_data_capabilities`], so a room that requires them can still add it.
///
/// It replaces the bundle's storage with the new KeyPackage's alone, so it refuses a bundle holding KeyPackages added
/// by [`mimi_add_key_packages`]: their provider may still hand them out, and a Welcome naming one would then find
/// nothing to open. Such an identity adds more instead. A bundle that holds a member leaf is refused too: its
/// `KeyPackage`s are made by `mimi_add_member_key_packages`.
pub fn mimi_regenerate_key_package_app_data(
    bundle_bytes: Vec<u8>,
    now_secs: i64,
) -> anyhow::Result<(String, Vec<u8>, Vec<u8>)> {
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    let identity: IdentityBundle = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid bundle: {:?}", e))?;
    anyhow::ensure!(
        identity.key_package_bundles.is_empty(),
        "the bundle holds KeyPackages its provider may still hand out; add more instead of replacing them"
    );
    drop(identity);
    let (capabilities, leaf_extensions) = basic_leaf_parts()?;
    crate::mls::groups::regenerate_key_package_with_capabilities(
        bundle_bytes.to_vec(),
        now_secs,
        Some(capabilities),
        Some(leaf_extensions),
    )
}

/// The most `KeyPackage`s one call adds: what a provider's hub takes in one publish.
// LIMIT-REASON: wire-cost: a publish of more is refused by the hub (mimi-hubd MAX_PUBLISH)
pub const MAX_KEY_PACKAGES_ADDED: usize = 32;

/// The most `KeyPackage`s an identity holds at once: what a provider's hub keeps for one user. Past it, the oldest
/// one-time `KeyPackage`s are dropped, as the hub drops them.
// LIMIT-REASON: wire-cost: the hub keeps at most this many per user (mimi-hubd MAX_KEYPACKAGES_PER_USER)
pub const MAX_KEY_PACKAGES_HELD: usize = 64;

/// `count` new one-time `KeyPackage`s for an identity made by [`mimi_generate_identity_app_data`], and a new
/// last-resort one when `last_resort` (draft-ietf-mls-extensions, marked by its app data dictionary component), each
/// advertising [`mimi_app_data_capabilities`]: the bundle that now holds them and their private keys, and the new
/// `KeyPackage`s to publish.
///
/// The `KeyPackage`s the identity already holds stay, since its provider may still hand them out, except those whose
/// lifetime has ended at `now_secs`, the previous last-resort one of the same credential type when a new one is made,
/// and, past [`MAX_KEY_PACKAGES_HELD`], the oldest one-time ones. A dropped `KeyPackage` leaves the bundle's storage, so
/// it can open no Welcome.
///
/// For a Basic identity. A bundle that holds a member leaf is refused: `mimi_add_member_key_packages` makes its
/// `KeyPackage`s, told which `did_webvh` credential type they carry.
pub fn mimi_add_key_packages(
    bundle_bytes: Vec<u8>,
    count: usize,
    last_resort: bool,
    now_secs: i64,
) -> anyhow::Result<(Vec<u8>, Vec<Vec<u8>>)> {
    add_key_packages(bundle_bytes, count, last_resort, now_secs, |identity| {
        basic_leaf(identity, "mimi_add_key_packages")
    })
}

/// [`mimi_add_key_packages`] for a bundle that holds a member leaf: each new `KeyPackage`'s leaf is the member's, with
/// its `did_webvh` credential under type `carried`, which every leaf of the group it is meant for has to list. A bundle
/// may hold `KeyPackage`s of both types, each for groups of its own, and a last-resort one of each: a new one replaces
/// the previous one of its own type and leaves the other's.
#[cfg(feature = "did-webvh")]
pub fn mimi_add_member_key_packages(
    bundle_bytes: Vec<u8>,
    count: usize,
    last_resort: bool,
    now_secs: i64,
    carried: crate::credential::DidWebvhType,
) -> anyhow::Result<(Vec<u8>, Vec<Vec<u8>>)> {
    add_key_packages(bundle_bytes, count, last_resort, now_secs, |identity| {
        crate::mls::member_leaf::member_leaf_as(identity, carried)
    })
}

/// The body of [`mimi_add_key_packages`] and `mimi_add_member_key_packages`, which differ in the leaf `leaf_of` gives.
fn add_key_packages(
    bundle_bytes: Vec<u8>,
    count: usize,
    last_resort: bool,
    now_secs: i64,
    leaf_of: impl Fn(&IdentityBundle) -> anyhow::Result<(CredentialWithKey, LeafParts)>,
) -> anyhow::Result<(Vec<u8>, Vec<Vec<u8>>)> {
    anyhow::ensure!(
        count + usize::from(last_resort) <= MAX_KEY_PACKAGES_ADDED,
        "at most {MAX_KEY_PACKAGES_ADDED} KeyPackages are added at once"
    );
    anyhow::ensure!(count > 0 || last_resort, "no KeyPackage to add");
    let now = u64::try_from(now_secs)
        .map_err(|_| anyhow::anyhow!("now_secs must be non-negative, got {now_secs}"))?;
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    let mut identity: IdentityBundle = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid bundle: {:?}", e))?;
    let (credential_with_key, leaf) = leaf_of(&identity)?;
    let provider = OpenMlsRustCrypto::default();
    *provider.storage().values.write().unwrap() =
        mem::take(&mut identity.storage_map).into_iter().collect();

    let held: Vec<KeyPackageBundle> = identity
        .key_package_bundle
        .take()
        .into_iter()
        .chain(mem::take(&mut identity.key_package_bundles))
        .collect();
    let drop_held = |kpb: &KeyPackageBundle| -> anyhow::Result<()> {
        let key = crate::mls::groups::kp_storage_key(kpb.key_package(), &provider)?;
        let removed = provider.storage().values.write().unwrap().remove(&key);
        if let Some(mut value) = removed {
            value.zeroize();
        }
        Ok(())
    };
    let carried = credential_with_key.credential.credential_type();
    let mut kept = Vec::with_capacity(held.len());
    for kpb in held {
        let package = kpb.key_package();
        let ended = package.life_time().not_after() <= now;
        let replaced = last_resort
            && package.last_resort()
            && package.leaf_node().credential().credential_type() == carried;
        if ended || replaced {
            drop_held(&kpb)?;
        } else {
            kept.push(kpb);
        }
    }

    let signer = MlsSigner {
        key: Zeroizing::new(identity.private_key.clone()),
        scheme: identity.signature_scheme,
    };
    let mut added = Vec::with_capacity(count + usize::from(last_resort));
    for marked in std::iter::repeat_n(false, count).chain(last_resort.then_some(true)) {
        let builder = KeyPackage::builder()
            .key_package_extensions(Extensions::empty())
            .key_package_lifetime(crate::mls::make_lifetime(now)?);
        let builder = builder
            .leaf_node_capabilities(leaf.0.clone())
            .leaf_node_extensions(leaf.1.clone());
        let builder = if marked {
            builder.mark_as_last_resort()
        } else {
            builder
        };
        let kpb = builder.build(
            crate::suite_policy::mls_generation_suite(),
            &provider,
            &signer,
            credential_with_key.clone(),
        )?;
        added.push(kpb.key_package().tls_serialize_detached()?);
        kept.push(kpb);
    }

    // Past the cap, the oldest one-time KeyPackages go first; a last-resort one is never among them.
    while kept.len() > MAX_KEY_PACKAGES_HELD {
        let Some(oldest) = kept.iter().position(|kpb| !kpb.key_package().last_resort()) else {
            break;
        };
        drop_held(&kept.remove(oldest))?;
    }
    identity.key_package_bundles = kept;
    identity.storage_map = provider
        .storage()
        .values
        .read()
        .unwrap()
        .clone()
        .into_iter()
        .collect();
    Ok((crate::mls::zeroizing_json(&identity)?.to_vec(), added))
}

/// A new MIMI room's group, with `components` (id, value) as its app data dictionary. Every member must support the
/// dictionary and AppDataUpdate (the group requires them), and handshake messages are PublicMessage-framed so the room's
/// hub, never a member, can read them (draft-ietf-mimi-protocol §5.3).
pub fn mimi_create_group_app_data(
    group_id: String,
    bundle_bytes: Vec<u8>,
    components: Vec<(u16, Vec<u8>)>,
) -> anyhow::Result<Vec<u8>> {
    mimi_create_group_app_data_with_id(group_id.into_bytes(), bundle_bytes, components)
}

/// [`mimi_create_group_app_data`], with the group id given as bytes. An MLS group id is opaque (RFC 9420 §8.1), and
/// another provider may choose one that is not UTF-8; this creates such a group as given.
///
/// For a Basic identity. A bundle that holds a member leaf is refused: `mimi_create_member_group` founds its group,
/// told which `did_webvh` credential type the founder's leaf carries, and with the record the credential's rules need.
pub fn mimi_create_group_app_data_with_id(
    group_id: Vec<u8>,
    bundle_bytes: Vec<u8>,
    components: Vec<(u16, Vec<u8>)>,
) -> anyhow::Result<Vec<u8>> {
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    let identity: IdentityBundle = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid bundle: {:?}", e))?;
    let leaf = basic_leaf(&identity, "mimi_create_group_app_data")?;
    create_group_with_leaf(&group_id, identity, leaf, &components)
}

/// The body of [`mimi_create_group_app_data_with_id`] and `mimi_create_member_group_with_id`: a new app data room whose
/// first leaf is `leaf`, signed with `identity`'s key.
pub(crate) fn create_group_with_leaf(
    group_id: &[u8],
    mut identity: IdentityBundle,
    leaf: (CredentialWithKey, LeafParts),
    components: &[(u16, Vec<u8>)],
) -> anyhow::Result<Vec<u8>> {
    let provider = OpenMlsRustCrypto::default();
    let mut dictionary = AppDataDictionary::new();
    for (component, value) in components {
        anyhow::ensure!(
            dictionary.insert(*component, value.clone()).is_none(),
            "component {component} is given twice"
        );
    }
    dictionary.insert(
        super::app_components::APP_COMPONENTS,
        super::app_components::room_components(components)?,
    );
    let extensions = Extensions::from_vec(vec![
        Extension::AppDataDictionary(AppDataDictionaryExtension::new(dictionary)),
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &ROOM_EXTENSIONS,
            &ROOM_PROPOSALS,
            &ROOM_CREDENTIALS,
        )),
    ])
    .map_err(|e| anyhow::anyhow!("Invalid group extensions: {:?}", e))?;
    let (credential_with_key, leaf) = leaf;
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(crate::suite_policy::mls_generation_suite())
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .with_group_context_extensions(extensions);
    let (capabilities, leaf_extensions) = leaf;
    let config = config
        .capabilities(capabilities)
        .with_leaf_node_extensions(leaf_extensions)
        .map_err(|e| anyhow::anyhow!("Invalid leaf extensions: {e:?}"))?
        .build();
    let signer = MlsSigner {
        key: Zeroizing::new(mem::take(&mut identity.private_key)),
        scheme: identity.signature_scheme,
    };
    let group = MlsGroup::new_with_group_id(
        &provider,
        &signer,
        &config,
        GroupId::from_slice(group_id),
        credential_with_key,
    )
    .map_err(|e| anyhow::anyhow!("Error creating group: {:?}", e))?;
    let state = GroupState {
        group_id: group.group_id().to_vec(),
        storage_map: provider
            .storage()
            .values
            .read()
            .unwrap()
            .clone()
            .into_iter()
            .collect(),
    };
    Ok(crate::mls::zeroizing_json(&state)?.to_vec())
}

/// A commit, staged and not yet installed, that adds the members of `key_packages`, removes the members whose
/// credentials name `removals`, and carries an AppDataUpdate for each `(component, update)` in `updates`, with
/// `authenticated_data` in its framing. Each component's value after it is `resolve`d from its value before, as every
/// receiver will compute it. Install the result only once the room's hub accepted the commit.
pub fn mimi_commit_app_data_pending(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    key_packages: Vec<Vec<u8>>,
    removals: Vec<String>,
    updates: Vec<(u16, Vec<u8>)>,
    resolve: Resolve<'_>,
    authenticated_data: Vec<u8>,
) -> anyhow::Result<PendingCommit> {
    mimi_commit_app_data_bundle(
        group_state_bytes,
        bundle_bytes,
        key_packages,
        removals,
        updates,
        resolve,
        authenticated_data,
    )
    .map(|bundle| bundle.pending)
}

/// A MIMI commit with what the room's hub takes beside it (draft-ietf-mimi-protocol §5.3 `HandshakeBundle`).
#[derive(Debug)]
pub struct MimiCommitBundle {
    /// The commit, staged and not yet installed, as [`mimi_commit_app_data_pending`] makes it.
    pub pending: PendingCommit,
    /// The Welcome for added members, as the bare RFC 9420 `Welcome`, not wrapped in an `MLSMessage`.
    pub welcome: Option<Vec<u8>>,
    /// The `GroupInfo` for the epoch after the commit, signed by the committer, TLS-encoded and not wrapped in an
    /// `MLSMessage`. It carries no ratchet tree extension: the tree travels beside it, in [`Self::ratchet_tree`], as the
    /// MIMI protocol's `HandshakeBundle` sends it. As openmls puts in every `GroupInfo` it exports, it carries the
    /// group's external public key; the room's operational policy decides whether an external commit is accepted.
    pub group_info: Vec<u8>,
    /// The group's ratchet tree after the commit, TLS-encoded (`optional<Node> ratchet_tree<V>`).
    pub ratchet_tree: Vec<u8>,
}

/// [`mimi_commit_app_data_pending`]'s commit, with the Welcome, `GroupInfo` and ratchet tree after it that the room's
/// hub takes with it, from which a hub that does not yet track the room's tree starts tracking it.
pub fn mimi_commit_app_data_bundle(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    key_packages: Vec<Vec<u8>>,
    removals: Vec<String>,
    updates: Vec<(u16, Vec<u8>)>,
    resolve: Resolve<'_>,
    authenticated_data: Vec<u8>,
) -> anyhow::Result<MimiCommitBundle> {
    let opened = open_group(group_state_bytes, bundle_bytes)?;
    let leaves = removals
        .iter()
        .map(|identity| member_index(&opened, identity))
        .collect::<anyhow::Result<Vec<_>>>()?;
    commit_app_data_bundle(
        opened,
        key_packages,
        leaves,
        None,
        updates,
        resolve,
        authenticated_data,
    )
}

/// As [`mimi_commit_app_data_bundle`], removing the exact leaves `removed_leaves` names: each a leaf index and the
/// signature key the caller saw there, which fences the caller's reading of the tree against a changed group. Removing
/// by leaf is how one leaf of a member that holds several is removed, since its leaves share the member's identity.
///
/// # Errors
/// When a removed index holds no leaf, holds another signature key, is named twice or is the committer's own; and as
/// [`mimi_commit_app_data_bundle`].
pub fn mimi_commit_app_data_bundle_removing_leaves(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    key_packages: Vec<Vec<u8>>,
    removed_leaves: Vec<(u32, Vec<u8>)>,
    updates: Vec<(u16, Vec<u8>)>,
    resolve: Resolve<'_>,
    authenticated_data: Vec<u8>,
) -> anyhow::Result<MimiCommitBundle> {
    let opened = open_group(group_state_bytes, bundle_bytes)?;
    let leaves = exact_leaves(&opened, &removed_leaves)?;
    commit_app_data_bundle(
        opened,
        key_packages,
        leaves,
        None,
        updates,
        resolve,
        authenticated_data,
    )
}

/// A commit in which a `did_webvh` member's device renews its own leaf's credential to `credential`, the member's newer
/// log, and removes the leaves of the member's own devices that log no longer authorizes, `removed_leaves`, each named as
/// [`mimi_commit_app_data_bundle_removing_leaves`] names one. The two go in one commit because neither can go alone: the
/// room's record of heads rises to the newer log only with a leaf that carries it, and then no leaf that log does not
/// authorize may stay (draft-atwood-mls-didwebvh-credential §Group Consistency Rules). After it the room's record holds
/// the newer log's head, so no leaf with the older log can put a removed device back. The committer keeps its signature
/// key; the bundle it holds is not changed.
///
/// # Errors
/// When the committer's leaf is not a `did_webvh` member's; when `credential` is not a valid successor of its credential
/// for the same key ([`crate::credential::is_valid_mimi_successor`]); when a removed leaf is another member's, or its key
/// is one the newer log still authorizes; when nothing is removed; when another leaf of the member that the newer log
/// does not authorize would stay, since every receiver refuses such a commit, so `removed_leaves` names all of them; and
/// as [`mimi_commit_app_data_bundle_removing_leaves`].
#[cfg(feature = "did-webvh")]
pub fn mimi_commit_renewing_own_leaf_removing_leaves(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    credential: Vec<u8>,
    removed_leaves: Vec<(u32, Vec<u8>)>,
    resolve: Resolve<'_>,
    authenticated_data: Vec<u8>,
) -> anyhow::Result<MimiCommitBundle> {
    let opened = open_group(group_state_bytes, bundle_bytes)?;
    anyhow::ensure!(
        !removed_leaves.is_empty(),
        "the commit names no leaf to remove"
    );
    renewing_own_leaf(
        opened,
        credential,
        removed_leaves,
        Renewal::Any,
        resolve,
        authenticated_data,
    )
}

/// A commit in which a `did_webvh` member's device renews its own leaf's credential to `credential`, the member's newer
/// log, and changes nothing else. The room's record of heads rises to the newer log with it, so after it no leaf whose
/// credential branches off an older entry of the log comes in (draft-atwood-mls-didwebvh-credential §Group Consistency
/// Rules). It is for a newer log that still authorizes every leaf the member holds in the room; one that drops a leaf the
/// room holds is renewed by [`mimi_commit_renewing_own_leaf_removing_leaves`], with that leaf's removal. The committer
/// keeps its signature key; the bundle it holds is not changed. The Commit carries an `UpdatePath`, which is what renews
/// the leaf.
///
/// # Errors
/// When `credential` carries no newer log than the committer's leaf, since the commit would then renew only its keys; when
/// another leaf of the member that the newer log does not authorize would stay; and otherwise as
/// [`mimi_commit_renewing_own_leaf_removing_leaves`], apart from naming no leaf to remove.
#[cfg(feature = "did-webvh")]
pub fn mimi_commit_renewing_own_leaf(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    credential: Vec<u8>,
    resolve: Resolve<'_>,
    authenticated_data: Vec<u8>,
) -> anyhow::Result<MimiCommitBundle> {
    renewing_own_leaf(
        open_group(group_state_bytes, bundle_bytes)?,
        credential,
        Vec::new(),
        Renewal::NewerLog,
        resolve,
        authenticated_data,
    )
}

/// Which credentials a renewal of the committer's own leaf takes.
#[cfg(feature = "did-webvh")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Renewal {
    /// Any valid successor of the leaf's own.
    Any,
    /// Only one whose log is longer than the leaf's own.
    NewerLog,
}

/// The body of [`mimi_commit_renewing_own_leaf`] and [`mimi_commit_renewing_own_leaf_removing_leaves`].
#[cfg(feature = "did-webvh")]
fn renewing_own_leaf(
    opened: crate::mls::pending::OpenedGroup,
    credential: Vec<u8>,
    removed_leaves: Vec<(u32, Vec<u8>)>,
    renewal: Renewal,
    resolve: Resolve<'_>,
    authenticated_data: Vec<u8>,
) -> anyhow::Result<MimiCommitBundle> {
    use crate::credential::{is_valid_mimi_successor, read, MemberCredential};
    let leaves = exact_leaves(&opened, &removed_leaves)?;
    let own = opened
        .group
        .own_leaf_node()
        .ok_or_else(|| anyhow::anyhow!("the committer holds no leaf of the group"))?;
    let key = own.signature_key().as_slice();
    let renewed = Credential::new(own.credential().credential_type(), credential);
    anyhow::ensure!(
        is_valid_mimi_successor(own.credential(), key, &renewed, key),
        "the credential is not a valid successor of the committer's own"
    );
    let Some(MemberCredential::DidWebvh(member)) = read(&renewed, key) else {
        anyhow::bail!("the committer's leaf is not a did_webvh member's");
    };
    let log = member.into_log();
    if renewal == Renewal::NewerLog {
        let held = match read(own.credential(), key) {
            Some(MemberCredential::DidWebvh(held)) => held.into_log().version_ids().len(),
            _ => anyhow::bail!("the committer's leaf is not a did_webvh member's"),
        };
        anyhow::ensure!(
            log.version_ids().len() > held,
            "the credential carries no newer log than the committer's own"
        );
    }
    for (leaf_index, removed_key) in &removed_leaves {
        let same_member = opened
            .group
            .members()
            .find(|member| member.index.u32() == *leaf_index)
            .and_then(|member| read(&member.credential, &member.signature_key))
            .is_some_and(
                |read| matches!(read, MemberCredential::DidWebvh(leaf) if leaf.scid() == log.scid()),
            );
        anyhow::ensure!(
            same_member,
            "MLS leaf index {leaf_index} is not a leaf of the committer's own member"
        );
        anyhow::ensure!(
            !log.authorizes(removed_key),
            "the newer log still authorizes the key of MLS leaf index {leaf_index}"
        );
    }
    commit_app_data_bundle(
        opened,
        Vec::new(),
        leaves,
        Some(renewed),
        Vec::new(),
        resolve,
        authenticated_data,
    )
}

/// The leaves `removed_leaves` names, each a leaf index and the signature key the caller saw there. Refused when an index
/// holds no leaf, holds another signature key, is named twice or is the committer's own.
fn exact_leaves(
    opened: &crate::mls::pending::OpenedGroup,
    removed_leaves: &[(u32, Vec<u8>)],
) -> anyhow::Result<Vec<LeafNodeIndex>> {
    let own = opened.group.own_leaf_index();
    let mut leaves: Vec<LeafNodeIndex> = Vec::with_capacity(removed_leaves.len());
    for (leaf_index, expected_signature_key) in removed_leaves {
        let index = LeafNodeIndex::new(*leaf_index);
        anyhow::ensure!(
            index != own,
            "MLS leaf index {leaf_index} is the committer's own"
        );
        anyhow::ensure!(
            !leaves.contains(&index),
            "MLS leaf index {leaf_index} is named twice"
        );
        let member = opened
            .group
            .members()
            .find(|member| member.index == index)
            .ok_or_else(|| anyhow::anyhow!("MLS leaf index {leaf_index} is not occupied"))?;
        anyhow::ensure!(
            member.signature_key == *expected_signature_key,
            "MLS leaf index {leaf_index} does not carry the expected signature key"
        );
        leaves.push(index);
    }
    Ok(leaves)
}

/// A commit that renews the committer's own leaf in the MIMI room `group_state_bytes` holds, and changes nothing else,
/// with the `GroupInfo` and ratchet tree after it that the room's hub takes beside it (draft-ietf-mimi-protocol §5.3
/// `HandshakeBundle`): what a member sends to put fresh key material in its leaf, as any other commit to the room, so a
/// hub that tracks the room's tree follows it. It covers no proposal, so it carries an `UpdatePath` (RFC 9420 §12.4:
/// the path is required unless a Commit covers at least one proposal), which is what renews the leaf. It carries no
/// Welcome. Install it only once the room's hub accepted it.
///
/// # Errors
/// As [`mimi_commit_app_data_bundle`].
pub fn mimi_self_update_bundle(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
) -> anyhow::Result<MimiCommitBundle> {
    let opened = open_group(group_state_bytes, bundle_bytes)?;
    let nothing = |component: u16,
                   _: Option<&[u8]>,
                   _: &[Change<'_>]|
     -> anyhow::Result<Option<Vec<u8>>> {
        anyhow::bail!("a self-update changes no component, and component {component} was changed")
    };
    commit_app_data_bundle(
        opened,
        Vec::new(),
        Vec::new(),
        None,
        Vec::new(),
        &nothing,
        Vec::new(),
    )
}

/// The commit [`mimi_commit_app_data_bundle`], [`mimi_commit_app_data_bundle_removing_leaves`] and
/// [`mimi_self_update_bundle`] make, on the opened group, once the leaves it removes are known. With `renewed`, the
/// committer's leaf carries that credential from this commit on, under the key it has.
fn commit_app_data_bundle(
    mut opened: crate::mls::pending::OpenedGroup,
    key_packages: Vec<Vec<u8>>,
    leaves: Vec<LeafNodeIndex>,
    renewed: Option<Credential>,
    updates: Vec<(u16, Vec<u8>)>,
    resolve: Resolve<'_>,
    authenticated_data: Vec<u8>,
) -> anyhow::Result<MimiCommitBundle> {
    anyhow::ensure!(
        key_packages.len() <= crate::mls::groups::MAX_BULK_MEMBERS,
        "the commit adds more members than one commit may"
    );
    let adds = key_packages
        .iter()
        .map(|key_package| validated_key_package(&opened, key_package))
        .collect::<anyhow::Result<Vec<_>>>()?;
    #[cfg(feature = "did-webvh")]
    let updates = with_heads_update(&opened, &adds, &leaves, renewed.as_ref(), updates)?;
    let own_leaf = match renewed {
        Some(credential) => {
            let signature_key = opened
                .group
                .own_leaf_node()
                .ok_or_else(|| anyhow::anyhow!("the committer holds no leaf of the group"))?
                .signature_key()
                .clone();
            LeafNodeParameters::builder()
                .with_credential_with_key(CredentialWithKey {
                    credential,
                    signature_key,
                })
                .build()
        }
        None => LeafNodeParameters::default(),
    };
    let proposals = updates.iter().map(|(component, update)| {
        Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
            *component,
            update.clone(),
        )))
    });
    opened.group.set_aad(authenticated_data);
    let mut stage = opened
        .group
        .commit_builder()
        .add_proposals(proposals)
        .propose_adds(adds)
        .propose_removals(leaves)
        .leaf_node_parameters(own_leaf)
        .load_psks(opened.provider.storage())
        .map_err(|e| anyhow::anyhow!("Error loading psks: {:?}", e))?
        // See MIMI_WELCOME_RATCHET_TREE. The GroupInfo the hub takes is exported from the group after the commit.
        .use_ratchet_tree_extension(super::MIMI_WELCOME_RATCHET_TREE)
        .create_group_info(false);
    // Every AppDataUpdate the commit covers: those other members proposed (a leave), included by reference, then this
    // commit's own, sorted by component and otherwise in the commit's order, the order receivers resolve them in.
    let operations: Vec<(u16, AppDataUpdateOperation)> = stage
        .app_data_update_proposals()
        .map(|proposal| (proposal.component_id(), proposal.operation().clone()))
        .collect();
    let changes = resolve_changes(stage.app_data_dictionary_updater(), &operations, resolve)?;
    stage.with_app_data_dictionary_updates(changes);
    let messages = stage
        .build(
            opened.provider.rand(),
            opened.provider.crypto(),
            &opened.signer,
            |_| true,
        )
        .map_err(|e| anyhow::anyhow!("Error building commit: {:?}", e))?
        .stage_commit(&opened.provider)
        .map_err(|e| anyhow::anyhow!("Error staging commit: {:?}", e))?;
    // The commit this member is about to send keeps the did_webvh rules its receivers check, or it is not sent.
    #[cfg(feature = "did-webvh")]
    {
        let staged = opened
            .group
            .pending_commit()
            .ok_or_else(|| anyhow::anyhow!("the commit was not staged"))?;
        super::didwebvh_rules::check_staged_commit(&opened.group, staged, opened.provider.crypto())
            .map_err(anyhow::Error::new)?;
    }
    #[cfg(feature = "virtual-clients")]
    crate::mls::single_sender::confirm_commit(&mut opened.group, &opened.provider, &messages)?;
    let bare_welcome = messages
        .welcome()
        .map(tls_codec::Serialize::tls_serialize_detached)
        .transpose()?;
    let (commit, welcome, _) = messages.into_messages();
    let (pending, successor) = staged_for_hub(
        opened,
        &commit,
        welcome.map(WelcomeForm::WithRatchetTree),
        &[],
    )?;
    Ok(MimiCommitBundle {
        pending,
        welcome: bare_welcome,
        group_info: successor.group_info,
        ratchet_tree: successor.ratchet_tree,
    })
}

/// `updates` with the AppDataUpdate to the did_webvh_heads record that a commit adding `adds` and removing `removed`
/// must carry, so that the record after it is the expected one for the tree after it (the draft's §Expected Heads),
/// when it changes. The tree after it: the group's leaves, without those `removed` or removed by a stored proposal the
/// commit includes, each leaf a stored Update replaces as that Update has it, with the leaves `adds` brings; the
/// committer's own leaf keeps its credential, or carries `renewed` when the commit renews it. A caller's own update to the
/// record is refused: the record follows the tree, never a caller.
#[cfg(feature = "did-webvh")]
fn with_heads_update(
    opened: &crate::mls::pending::OpenedGroup,
    adds: &[KeyPackage],
    removed: &[LeafNodeIndex],
    renewed: Option<&Credential>,
    mut updates: Vec<(u16, Vec<u8>)>,
) -> anyhow::Result<Vec<(u16, Vec<u8>)>> {
    let heads = super::didwebvh_rules::heads_component();
    anyhow::ensure!(
        updates.iter().all(|(component, _)| *component != heads),
        "the did_webvh_heads record is set by the crate, from the tree"
    );
    let mut gone: Vec<LeafNodeIndex> = removed.to_vec();
    gone.extend(
        opened
            .group
            .pending_proposals()
            .filter_map(|queued| match queued.proposal() {
                Proposal::Remove(remove) => Some(remove.removed()),
                _ => None,
            }),
    );
    let members: Vec<Member> = opened
        .group
        .members()
        .filter(|member| !gone.contains(&member.index))
        .collect();
    let own = opened.group.own_leaf_index();
    let replaced = replaced_leaves(&opened.group);
    let leaves = members
        .iter()
        .map(|member| {
            replaced.get(&member.index.u32()).map_or_else(
                || {
                    let credential = renewed
                        .filter(|_| member.index == own)
                        .unwrap_or(&member.credential);
                    (credential, member.signature_key.as_slice())
                },
                |leaf| (leaf.credential(), leaf.signature_key().as_slice()),
            )
        })
        .chain(adds.iter().map(|key_package| {
            let leaf = key_package.leaf_node();
            (leaf.credential(), leaf.signature_key().as_slice())
        }));
    if let Some(update) = super::didwebvh_rules::heads_update(opened.group.extensions(), leaves)
        .map_err(|why| anyhow::anyhow!(why))?
    {
        if !super::didwebvh_rules::names_heads(opened.group.extensions()) {
            updates.push(naming_heads(opened, &members, adds, heads)?);
        }
        updates.push((heads, update));
    }
    Ok(updates)
}

/// The leaves the stored Updates of other members put in place of theirs, which the next commit applies: of several for one
/// leaf the last one stored, as the MLS implementation picks it.
#[cfg(feature = "did-webvh")]
fn replaced_leaves(group: &MlsGroup) -> BTreeMap<u32, &LeafNode> {
    let own = group.own_leaf_index();
    group
        .pending_proposals()
        .filter_map(|queued| match (queued.sender(), queued.proposal()) {
            (Sender::Member(leaf), Proposal::Update(update)) if *leaf != own => {
                Some((leaf.u32(), update.leaf_node()))
            }
            _ => None,
        })
        .collect()
}

/// The AppDataUpdate that names the `did_webvh_heads` record in the `app_components` of a room that does not name it
/// yet, which the Commit that first holds a record carries beside it: the complete new list, the room's list with the
/// record added (mls-extensions-11 §5.1). Every leaf of the tree after the Commit must list the record (mls-extensions
/// §5); a leaf made before Basic leaves listed it refuses the Commit here, naming the leaf, before the room's hub would.
#[cfg(feature = "did-webvh")]
fn naming_heads(
    opened: &crate::mls::pending::OpenedGroup,
    members: &[Member],
    adds: &[KeyPackage],
    heads: u16,
) -> anyhow::Result<(u16, Vec<u8>)> {
    use crate::mls::member_leaf::leaf_names_heads;
    let replaced = replaced_leaves(&opened.group);
    for member in members {
        let listed = replaced
            .get(&member.index.u32())
            .copied()
            .or_else(|| opened.group.public_group().leaf(member.index))
            .is_some_and(leaf_names_heads);
        anyhow::ensure!(
            listed,
            "the leaf at index {} does not list the did_webvh_heads component {heads:#06x}; its member must renew it \
             before the room can name the record",
            member.index.u32()
        );
    }
    anyhow::ensure!(
        adds.iter()
            .all(|key_package| leaf_names_heads(key_package.leaf_node())),
        "an added KeyPackage does not list the did_webvh_heads component {heads:#06x}"
    );
    let mut ids = opened
        .group
        .extensions()
        .app_data_dictionary()
        .and_then(|dictionary| {
            dictionary
                .dictionary()
                .get(&super::app_components::APP_COMPONENTS)
                .and_then(super::app_components::component_ids)
        })
        .unwrap_or_default();
    ids.push(heads);
    ids.sort_unstable();
    ids.dedup();
    Ok((
        super::app_components::APP_COMPONENTS,
        super::app_components::encode_component_ids(&ids)?,
    ))
}

/// Leave a MIMI room: a Remove of this member's own leaf and an AppDataUpdate for each `(component, update)`, the
/// proposals the room's next commit includes by reference (draft-ietf-mimi-protocol §5.3). The group state with them
/// queued, and the proposals as MLSMessage bytes in the order to send them.
pub fn mimi_leave_app_data(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    updates: Vec<(u16, Vec<u8>)>,
    authenticated_data: Vec<u8>,
) -> anyhow::Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut opened = open_group(group_state_bytes, bundle_bytes)?;
    let mut proposals = Vec::with_capacity(updates.len() + 1);
    opened.group.set_aad(authenticated_data.clone());
    #[cfg(not(feature = "virtual-clients"))]
    let remove = opened
        .group
        .leave_group(&opened.provider, &opened.signer)
        .map_err(|e| anyhow::anyhow!("Error proposing the leave: {:?}", e))?;
    #[cfg(feature = "virtual-clients")]
    let remove =
        crate::mls::single_sender::leave_group(&mut opened.group, &opened.provider, &opened.signer)
            .map_err(|e| anyhow::anyhow!("Error proposing the leave: {:?}", e))?;
    proposals.push(remove.tls_serialize_detached()?);
    for (component, update) in updates {
        opened.group.set_aad(authenticated_data.clone());
        #[cfg(not(feature = "virtual-clients"))]
        let (proposal, _) = opened
            .group
            .propose_app_data_update(
                &opened.provider,
                &opened.signer,
                component,
                AppDataUpdateOperation::Update(update.into()),
            )
            .map_err(|e| anyhow::anyhow!("Error proposing the app data update: {:?}", e))?;
        #[cfg(feature = "virtual-clients")]
        let (proposal, _) = crate::mls::single_sender::propose_app_data_update(
            &mut opened.group,
            &opened.provider,
            &opened.signer,
            component,
            AppDataUpdateOperation::Update(update.into()),
        )
        .map_err(|e| anyhow::anyhow!("Error proposing the app data update: {:?}", e))?;
        proposals.push(proposal.tls_serialize_detached()?);
    }
    let state = GroupState {
        group_id: opened.group.group_id().to_vec(),
        storage_map: opened
            .provider
            .storage()
            .values
            .read()
            .unwrap()
            .clone()
            .into_iter()
            .collect(),
    };
    Ok((crate::mls::zeroizing_json(&state)?.to_vec(), proposals))
}

/// Take another member's proposal to a MIMI room for the room's next commit: the group state holding it. Taken are what
/// a member may ask for on its own behalf:
///
/// - a leave (draft-ietf-mimi-protocol §3.5): a Remove of the sender's leaf, or of another leaf of the same user
///   ([`crate::credential::is_same_user`]), and an AppDataUpdate that updates a component;
/// - an Update of the sender's own leaf, when the new leaf may replace the one it has under
///   [`crate::credential::SuccessorRule::Mimi`], the rule its Commit is held to.
///
/// Anything else is refused, a Remove of another user's leaf and a component's removal included, so a commit that includes
/// the stored proposals carries nothing this member did not vet.
///
/// The state returned sends no application message until a commit takes the proposal in, and has no way to let go of it. A
/// caller that may have to can keep the proposal's bytes instead and call this in memory, right before it takes or makes
/// the commit.
pub fn mimi_process_proposal_app_data(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    proposal_bytes: Vec<u8>,
) -> anyhow::Result<Vec<u8>> {
    mimi_process_proposal_app_data_vetting(
        group_state_bytes,
        bundle_bytes,
        proposal_bytes,
        &|_, _| false,
    )
}

/// [`mimi_process_proposal_app_data`], where a Remove of another user's leaf is the caller's to vet: `may_remove`, given
/// the leaf that proposes it and the leaf it names, says whether the room's policy lets the one remove the other
/// (draft-ietf-mimi-room-policy §8.1.2, `canKick`). This library holds no room policy, so it takes none of them itself.
///
/// # Errors
/// As [`mimi_process_proposal_app_data`], and when `may_remove` answers no. It is not asked about a leaf where nobody is:
/// a Remove of one is refused.
pub fn mimi_process_proposal_app_data_vetting(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    proposal_bytes: Vec<u8>,
    may_remove: &dyn Fn(u32, u32) -> bool,
) -> anyhow::Result<Vec<u8>> {
    let group_state_bytes = Zeroizing::new(group_state_bytes);
    let _bundle_bytes = Zeroizing::new(bundle_bytes);
    let mut state: GroupState = serde_json::from_slice(&group_state_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid group state: {:?}", e))?;
    let provider = OpenMlsRustCrypto::default();
    *provider.storage().values.write().unwrap() =
        mem::take(&mut state.storage_map).into_iter().collect();
    let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&state.group_id))
        .map_err(|e| anyhow::anyhow!("Error loading group: {:?}", e))?
        .ok_or_else(|| anyhow::anyhow!("Group not found in storage"))?;
    crate::mls::check_wire_size(&proposal_bytes, "mimi_process_proposal_app_data proposal")?;
    let message = ProtocolMessage::try_from(MlsMessageIn::tls_deserialize_exact(
        proposal_bytes.as_slice(),
    )?)
    .map_err(|e| anyhow::anyhow!("Invalid protocol message: {:?}", e))?;
    crate::mls::own_message::refuse_own_sender(&group, &message)?;
    let processed = group
        .process_message(&provider, message)
        .map_err(|e| anyhow::anyhow!("Error processing the proposal: {:?}", e))?;
    let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
        anyhow::bail!("Expected a proposal");
    };
    let Sender::Member(sender) = *queued.sender() else {
        anyhow::bail!("a room's proposals are taken only from its members");
    };
    match queued.proposal() {
        Proposal::Remove(remove) => {
            // Held, it would have every commit made from this group refused, whatever the caller lets go.
            anyhow::ensure!(
                group.member_at(remove.removed()).is_some(),
                "a Remove names a leaf where nobody is"
            );
            anyhow::ensure!(
                remove.removed() == sender
                    || is_same_user(&group, sender, remove.removed())
                    || may_remove(sender.u32(), remove.removed().u32()),
                "a member's Remove is taken only for its own user's leaves"
            );
        }
        Proposal::Update(update) => anyhow::ensure!(
            crate::mls::leaf_succession::is_successor(
                &group,
                sender,
                update.leaf_node(),
                crate::credential::SuccessorRule::Mimi,
            ),
            crate::mls::leaf_succession::LEAF_IDENTITY_CHANGED
        ),
        Proposal::AppDataUpdate(update) => anyhow::ensure!(
            matches!(update.operation(), AppDataUpdateOperation::Update(_)),
            "a member's AppDataUpdate is taken only when it updates a component"
        ),
        _ => anyhow::bail!(
            "only a member's Remove, Update or AppDataUpdate is taken for the next commit"
        ),
    }
    group
        .store_pending_proposal(provider.storage(), *queued)
        .map_err(|e| anyhow::anyhow!("Error storing the proposal: {:?}", e))?;
    let new_state = GroupState {
        group_id: mem::take(&mut state.group_id),
        storage_map: provider
            .storage()
            .values
            .read()
            .unwrap()
            .clone()
            .into_iter()
            .collect(),
    };
    Ok(crate::mls::zeroizing_json(&new_state)?.to_vec())
}

/// Whether the leaves at `one` and `other` are both in `group` and the same user's.
fn is_same_user(group: &MlsGroup, one: LeafNodeIndex, other: LeafNodeIndex) -> bool {
    match (group.member_at(one), group.member_at(other)) {
        (Some(one), Some(other)) => crate::credential::is_same_user(
            &one.credential,
            &one.signature_key,
            &other.credential,
            &other.signature_key,
        ),
        _ => false,
    }
}

/// Take another member's commit to a MIMI room: the group state after it, and the member openmls authenticated as its
/// sender. Each AppDataUpdate it carries, an update or a removal, sets its component to what `resolve` computes; a
/// commit whose values differ from that is refused, and so is one `resolve` refuses. On a refusal the given state stays the current one.
pub fn mimi_process_commit_app_data(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    commit_bytes: Vec<u8>,
    resolve: Resolve<'_>,
) -> anyhow::Result<(Vec<u8>, crate::mls::AuthenticatedSender)> {
    mimi_process_commit_app_data_with(
        group_state_bytes,
        bundle_bytes,
        commit_bytes,
        resolve,
        crate::credential::SuccessorRule::Mimi,
    )
}

/// [`mimi_process_commit_app_data`], holding each renewed leaf to `successor`: a room whose hub orders its commits takes
/// [`SuccessorRule::Mimi`], as [`mimi_process_commit_app_data`] does; a room whose members order them takes
/// [`SuccessorRule::Fleet`].
///
/// [`SuccessorRule::Mimi`]: crate::credential::SuccessorRule::Mimi
/// [`SuccessorRule::Fleet`]: crate::credential::SuccessorRule::Fleet
pub fn mimi_process_commit_app_data_with(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    commit_bytes: Vec<u8>,
    resolve: Resolve<'_>,
    successor: crate::credential::SuccessorRule,
) -> anyhow::Result<(Vec<u8>, crate::mls::AuthenticatedSender)> {
    let (state, sender, _) = mimi_process_commit_app_data_summarized(
        group_state_bytes,
        bundle_bytes,
        commit_bytes,
        resolve,
        successor,
    )?;
    Ok((state, sender))
}

/// [`mimi_process_commit_app_data_with`], also returning what the commit did ([`super::view::MimiCommitSummary`]): the
/// epoch it moved the group to, its committer, its proposals by type and whether it carried a path.
pub fn mimi_process_commit_app_data_summarized(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    commit_bytes: Vec<u8>,
    resolve: Resolve<'_>,
    successor: crate::credential::SuccessorRule,
) -> anyhow::Result<(
    Vec<u8>,
    crate::mls::AuthenticatedSender,
    super::view::MimiCommitSummary,
)> {
    let group_state_bytes = Zeroizing::new(group_state_bytes);
    let _bundle_bytes = Zeroizing::new(bundle_bytes);
    let mut state: GroupState = serde_json::from_slice(&group_state_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid group state: {:?}", e))?;
    let provider = OpenMlsRustCrypto::default();
    *provider.storage().values.write().unwrap() =
        mem::take(&mut state.storage_map).into_iter().collect();
    let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&state.group_id))
        .map_err(|e| anyhow::anyhow!("Error loading group: {:?}", e))?
        .ok_or_else(|| anyhow::anyhow!("Group not found in storage"))?;
    crate::mls::check_wire_size(&commit_bytes, "mimi_process_commit_app_data Commit")?;
    let message = ProtocolMessage::try_from(MlsMessageIn::tls_deserialize_exact(
        commit_bytes.as_slice(),
    )?)
    .map_err(|e| anyhow::anyhow!("Invalid protocol message: {:?}", e))?;
    crate::mls::own_message::refuse_own_sender(&group, &message)?;
    let processed = group
        .process_message(&provider, message)
        .map_err(|e| anyhow::Error::new(crate::mls::CommitRefusal::processing(&e)))?;
    crate::mls::own_message::refuse_own_content(&processed)?;
    let sender = crate::mls::authenticated_sender(&group, &processed)?;
    let staged_commit = match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged_commit) => *staged_commit,
        ProcessedMessageContent::UnresolvedAppDataCommit(unresolved) => {
            // Sorted by component and otherwise in the commit's order.
            let operations: Vec<(u16, AppDataUpdateOperation)> = unresolved
                .app_data_update_proposals()
                .map(|proposal| (proposal.component_id(), proposal.operation().clone()))
                .collect();
            let changes =
                resolve_changes(group.app_data_dictionary_updater(), &operations, resolve)?;
            group
                .stage_app_data_commit(&provider, *unresolved, changes)
                .map_err(|e| anyhow::anyhow!("the commit's app data does not apply: {:?}", e))?
        }
        _ => anyhow::bail!("Expected a Commit, got a different message type"),
    };
    // The did_webvh group rules over the tree after the commit.
    #[cfg(feature = "did-webvh")]
    super::didwebvh_rules::check_staged_commit(&group, &staged_commit, provider.crypto())
        .map_err(anyhow::Error::new)?;
    // A member's renewed leaf keeps its credential identity (`leaf_succession`), under the caller's rule.
    crate::mls::leaf_succession::require_leaf_identity_kept(
        &group,
        &staged_commit,
        openmls::prelude::LeafNodeIndex::new(sender.leaf_index),
        successor,
    )
    .map_err(anyhow::Error::new)?;
    let summary = super::view::commit_summary(&staged_commit, sender.leaf_index);
    group
        .merge_staged_commit(&provider, staged_commit)
        .map_err(|e| anyhow::Error::new(crate::mls::CommitRefusal::merging(&e)))?;
    let new_state = GroupState {
        group_id: mem::take(&mut state.group_id),
        storage_map: provider
            .storage()
            .values
            .read()
            .unwrap()
            .clone()
            .into_iter()
            .collect(),
    };
    Ok((
        crate::mls::zeroizing_json(&new_state)?.to_vec(),
        sender,
        summary,
    ))
}

/// A component's value in the group `group_state_bytes` holds, read from its GroupContext; none when absent.
pub fn mimi_app_data_value(
    group_state_bytes: &[u8],
    component: u16,
) -> anyhow::Result<Option<Vec<u8>>> {
    let state: GroupState = serde_json::from_slice(group_state_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid group state: {:?}", e))?;
    let provider = OpenMlsRustCrypto::default();
    *provider.storage().values.write().unwrap() = state.storage_map.iter().cloned().collect();
    let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&state.group_id))
        .map_err(|e| anyhow::anyhow!("Error loading group: {:?}", e))?
        .ok_or_else(|| anyhow::anyhow!("Group not found in storage"))?;
    let value = group
        .extensions()
        .iter()
        .find_map(|extension| match extension {
            Extension::AppDataDictionary(dictionary) => {
                dictionary.dictionary().get(&component).map(<[u8]>::to_vec)
            }
            _ => None,
        });
    Ok(value)
}

#[cfg(test)]
#[path = "app_data_tests.rs"]
mod tests;

#[cfg(all(test, feature = "did-webvh"))]
#[path = "heads_naming_tests.rs"]
mod heads_naming_tests;

#[cfg(all(test, feature = "did-webvh"))]
#[path = "did_webvh_types_tests.rs"]
mod did_webvh_types_tests;
