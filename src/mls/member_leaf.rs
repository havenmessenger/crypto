//! A member leaf: an identity whose MLS leaves carry its `did_webvh` credential (draft-atwood-mls-didwebvh-credential)
//! and the carrier bindings of the devices that carry them ([`super::carrier_binding`]), in place of a Basic credential
//! named by the bundle's `user_id`.
//!
//! An [`IdentityBundle`] holds one when [`set_member_leaf`] gave it one; without it, a bundle serializes and builds its
//! leaves exactly as before. A member leaf lives only in rooms whose state is kept in the `GroupContext`'s app data
//! dictionary (`mimi-app-data`, which `did-webvh` turns on): the bindings are a component of the leaf's own app data
//! dictionary. Every
//! other path that builds a leaf refuses a bundle holding one ([`refuse_member_leaf`]), so a member's leaf is never
//! built with a Basic credential by mistake.

use serde::{Deserialize, Serialize};

use super::carrier_binding::CarrierBinding;
use super::IdentityBundle;

/// The member a bundle's leaves are, and who carries them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberLeaf {
    /// The `did_webvh` credential's content (RFC 9420 §5.3: the bytes after the credential type).
    pub credential: Vec<u8>,
    /// One binding per device that carries the leaf. A leaf names at least one.
    pub bindings: Vec<CarrierBinding>,
    /// The app data components the member's client implements beyond this crate's own (the application's, such as a
    /// MIMI room's participant list), which its leaves list among the components they support. Empty for a bundle
    /// made before the list was kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<u16>,
}

/// Refuse to build a leaf for `identity` on a path that builds only Basic leaves, when the bundle holds a member leaf.
pub(crate) fn refuse_member_leaf(identity: &IdentityBundle, path: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        identity.member.is_none(),
        "{path} builds Basic leaves only, and this bundle is a member leaf's"
    );
    Ok(())
}

#[cfg(feature = "did-webvh")]
pub(crate) mod app_data {
    use openmls::prelude::*;
    use zeroize::Zeroizing;

    use super::super::carrier_binding::{encode_bindings, CARRIER_BINDING_COMPONENT};
    use super::super::IdentityBundle;
    use super::{CarrierBinding, MemberLeaf};
    use crate::credential::{did_webvh_points, read, MemberCredential};

    /// The `did_webvh` credential type this build reads, or a refusal when the code points are turned off.
    pub fn did_webvh_type() -> anyhow::Result<CredentialType> {
        let points = did_webvh_points().ok_or_else(|| {
            anyhow::anyhow!("did_webvh credentials are not read in this deployment")
        })?;
        Ok(CredentialType::Other(points.credential_type()))
    }

    use crate::mimi::app_data::{ROOM_CREDENTIALS, ROOM_EXTENSIONS, ROOM_PROPOSALS};

    /// The credential types a member's group needs a joiner to support: those every app data room requires, and the
    /// `did_webvh` type this build reads, which its members' leaves carry.
    fn member_credentials() -> anyhow::Result<Vec<CredentialType>> {
        let mut credentials = ROOM_CREDENTIALS.to_vec();
        credentials.push(did_webvh_type()?);
        Ok(credentials)
    }

    /// What a member leaf advertises: the app data room's capabilities, and the `did_webvh` credential type.
    pub fn member_capabilities() -> anyhow::Result<Capabilities> {
        Ok(Capabilities::new(
            None,
            Some(&[crate::suite_policy::mls_generation_suite()]),
            Some(&ROOM_EXTENSIONS),
            Some(&ROOM_PROPOSALS),
            Some(&member_credentials()?),
        ))
    }

    /// What a `KeyPackage` must support to join a member's group, as a TLS-encoded `RequiredCapabilities` extension:
    /// what the group requires of every member (the app data dictionary, `AppDataUpdate` and the Basic credential type),
    /// and the `did_webvh` credential type its members' leaves carry (the type this build reads). A request for another
    /// user's `KeyPackage` names it, so the user's provider answers with one the group can add. Refused when `did_webvh`
    /// credentials are not read in this deployment.
    pub fn member_required_capabilities() -> anyhow::Result<Vec<u8>> {
        use openmls::prelude::tls_codec::Serialize as _;
        RequiredCapabilitiesExtension::new(
            &ROOM_EXTENSIONS,
            &ROOM_PROPOSALS,
            &member_credentials()?,
        )
        .tls_serialize_detached()
        .map_err(|e| anyhow::anyhow!("the required capabilities do not encode: {e:?}"))
    }

    /// The credential an app data room's leaf for `identity` carries: its member credential when it has one, otherwise
    /// the Basic credential `user_id` names.
    pub fn app_data_credential(identity: &IdentityBundle) -> anyhow::Result<CredentialWithKey> {
        let signature_key = SignaturePublicKey::from(identity.public_key_bytes.clone());
        let credential = match &identity.member {
            Some(member) => Credential::new(did_webvh_type()?, member.credential.clone()),
            None => BasicCredential::new(identity.user_id.clone().into_bytes()).into(),
        };
        Ok(CredentialWithKey {
            credential,
            signature_key,
        })
    }

    #[cfg(test)]
    thread_local! {
        /// Set by a test to build member leaves as they were built before they listed their components.
        pub(crate) static LEAVES_LIST_NOTHING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The GREASE values (RFC 9420 §13.5) a leaf's `app_components` list may carry, which every reader ignores
    /// (mls-extensions §5.1).
    const GREASE: [u16; 15] = [
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA,
        0xBABA, 0xCACA, 0xDADA, 0xEAEA,
    ];

    /// The components a member leaf supports, as its `app_components` lists them (mls-extensions §5, a `LeafNode`'s list
    /// being the components it supports): `app_components` itself (§4.6), the `did_webvh_heads` record, which a client
    /// that lists the `did_webvh` credential type MUST list (draft-atwood-mls-didwebvh-credential §The Heads
    /// Component), the carrier binding, and the components `member` names for its application; with one GREASE value.
    fn supported_components(member: &MemberLeaf) -> anyhow::Result<Vec<u16>> {
        use crate::mimi::didwebvh_rules::{heads_component, APP_COMPONENTS};
        let heads = heads_component().ok_or_else(|| {
            anyhow::anyhow!("did_webvh credentials are not read in this deployment")
        })?;
        let mut ids = vec![APP_COMPONENTS, heads, CARRIER_BINDING_COMPONENT];
        ids.extend(&member.components);
        ids.sort_unstable();
        ids.dedup();
        ids.push(GREASE[usize::from(rand::random::<u8>()) % GREASE.len()]);
        Ok(ids)
    }

    /// The leaf extensions an app data room's leaf for `identity` carries, for a member leaf: the carrier bindings, and
    /// the `app_components` list of what the leaf supports ([`supported_components`]), in its app data dictionary.
    pub fn member_leaf_extensions(member: &MemberLeaf) -> anyhow::Result<Extensions<LeafNode>> {
        use crate::mimi::didwebvh_rules::{encode_component_ids, APP_COMPONENTS};
        let mut dictionary = AppDataDictionary::new();
        dictionary.insert(CARRIER_BINDING_COMPONENT, encode_bindings(&member.bindings));
        #[cfg(test)]
        let listed = !LEAVES_LIST_NOTHING.with(std::cell::Cell::get);
        #[cfg(not(test))]
        let listed = true;
        if listed {
            dictionary.insert(
                APP_COMPONENTS,
                encode_component_ids(&supported_components(member)?)?,
            );
        }
        Extensions::from_vec(vec![Extension::AppDataDictionary(
            AppDataDictionaryExtension::new(dictionary),
        )])
        .map_err(|e| anyhow::anyhow!("Invalid leaf extensions: {e:?}"))
    }

    /// Whether `leaf` lists the `did_webvh_heads` record among the components it supports: what a provider answering a
    /// request that requires the `did_webvh` credential type SHOULD hold a `KeyPackage`'s leaf to, so the requester can
    /// add it. A leaf made before member leaves listed their components does not.
    #[must_use]
    pub fn leaf_names_heads(leaf: &LeafNode) -> bool {
        use crate::mimi::didwebvh_rules::{component_ids, heads_component, APP_COMPONENTS};
        let Some(heads) = heads_component() else {
            return false;
        };
        leaf.extensions()
            .app_data_dictionary()
            .and_then(|dictionary| {
                dictionary
                    .dictionary()
                    .get(&APP_COMPONENTS)
                    .and_then(component_ids)
            })
            .is_some_and(|ids| ids.contains(&heads))
    }

    /// [`leaf_names_heads`] for the leaf of the `KeyPackage` `key_package`, read from its bytes: false when it does not
    /// parse or verify.
    #[must_use]
    pub fn key_package_names_heads(key_package: &[u8]) -> bool {
        use openmls::prelude::tls_codec::Deserialize as _;
        use openmls_rust_crypto::OpenMlsRustCrypto;
        if crate::mls::check_wire_size(key_package, "KeyPackage").is_err() {
            return false;
        }
        KeyPackageIn::tls_deserialize_exact(key_package)
            .ok()
            .and_then(|package| {
                package
                    .validate(
                        OpenMlsRustCrypto::default().crypto(),
                        ProtocolVersion::Mls10,
                    )
                    .ok()
            })
            .is_some_and(|package| leaf_names_heads(package.leaf_node()))
    }

    /// The carrier bindings `leaf` carries: empty when it carries none, `None` when its component is malformed.
    #[must_use]
    pub fn carrier_bindings(leaf: &LeafNode) -> Option<Vec<CarrierBinding>> {
        let Some(dictionary) = leaf.extensions().app_data_dictionary() else {
            return Some(Vec::new());
        };
        dictionary
            .dictionary()
            .get(&CARRIER_BINDING_COMPONENT)
            .map_or_else(
                || Some(Vec::new()),
                super::super::carrier_binding::decode_bindings,
            )
    }

    /// The carrier bindings the leaf of the `KeyPackage` `key_package` carries, read from its bytes as a hub receives them.
    /// The package must parse whole and verify, since its leaf's signature covers the bindings. Empty when the leaf
    /// carries none, and also when the package does not parse or verify or its component is malformed: a reader that
    /// requires a binding refuses an empty list, so an unreadable package proves nothing.
    #[must_use]
    pub fn key_package_carrier_bindings(key_package: &[u8]) -> Vec<CarrierBinding> {
        use openmls::prelude::tls_codec::Deserialize as _;
        use openmls_rust_crypto::OpenMlsRustCrypto;
        if crate::mls::check_wire_size(key_package, "KeyPackage").is_err() {
            return Vec::new();
        }
        KeyPackageIn::tls_deserialize_exact(key_package)
            .ok()
            .and_then(|package| {
                package
                    .validate(
                        OpenMlsRustCrypto::default().crypto(),
                        ProtocolVersion::Mls10,
                    )
                    .ok()
            })
            .and_then(|package| carrier_bindings(package.leaf_node()))
            .unwrap_or_default()
    }

    /// How many of the `KeyPackage`s `bundle_bytes` holds carry a binding by the device `carrier` that verifies for the
    /// member `scid` of `fleet`, and list the `did_webvh_heads` record among their components ([`leaf_names_heads`]):
    /// the packages a member's device published for itself that a provider's pool can hand to a requester. The base
    /// package a member's bundle was made from carries no binding, so it is never counted, and a leaf whose binding
    /// component is malformed counts as carrying none. A package made before member leaves listed their components is
    /// held, so a Welcome made from it still joins, but not counted: a pool that holds such packages holds more than
    /// this counts, and its owner replaces them.
    pub fn carried_key_package_count(
        bundle_bytes: &[u8],
        carrier: &ed25519_dalek::VerifyingKey,
        fleet: &[u8],
        scid: &str,
    ) -> anyhow::Result<usize> {
        let identity: IdentityBundle = serde_json::from_slice(bundle_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid bundle: {e:?}"))?;
        Ok(identity
            .key_package_bundle
            .iter()
            .chain(&identity.key_package_bundles)
            .filter(|bundle| leaf_names_heads(bundle.key_package().leaf_node()))
            .filter(|bundle| {
                let leaf = bundle.key_package().leaf_node();
                carrier_bindings(leaf)
                    .unwrap_or_default()
                    .iter()
                    .any(|binding| {
                        binding.verifies(carrier, fleet, scid, leaf.signature_key().as_slice())
                    })
            })
            .count())
    }

    /// `bundle_bytes` as a member leaf's bundle: its leaves carry `credential` (a `did_webvh` credential's content) and
    /// `bindings`. Refused unless the credential's log verifies and authorizes the bundle's signature key, and at least
    /// one binding is given. The bundle's `KeyPackage`s are unchanged: a member publishes new ones with
    /// `mimi_add_key_packages`, which builds them as member leaves.
    pub fn set_member_leaf(
        bundle_bytes: Vec<u8>,
        credential: Vec<u8>,
        bindings: Vec<CarrierBinding>,
    ) -> anyhow::Result<Vec<u8>> {
        let bundle_bytes = Zeroizing::new(bundle_bytes);
        let mut identity: IdentityBundle = serde_json::from_slice(&bundle_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid bundle: {e:?}"))?;
        anyhow::ensure!(
            !bindings.is_empty(),
            "a member leaf is carried by at least one device"
        );
        let read_as = Credential::new(did_webvh_type()?, credential.clone());
        anyhow::ensure!(
            matches!(
                read(&read_as, &identity.public_key_bytes),
                Some(MemberCredential::DidWebvh(_))
            ),
            "the credential's log does not verify or does not authorize this bundle's signature key"
        );
        identity.member = Some(MemberLeaf {
            credential,
            bindings,
            components: Vec::new(),
        });
        Ok(crate::mls::zeroizing_json(&identity)?.to_vec())
    }

    /// `bundle_bytes`, a member leaf's bundle, with `components` named as the app data components its application
    /// implements beyond this crate's own ([`MemberLeaf::components`]), replacing any named before: its leaves list
    /// them from then on. Refused for a bundle that holds no member leaf.
    pub fn set_member_components(
        bundle_bytes: Vec<u8>,
        mut components: Vec<u16>,
    ) -> anyhow::Result<Vec<u8>> {
        let bundle_bytes = Zeroizing::new(bundle_bytes);
        let mut identity: IdentityBundle = serde_json::from_slice(&bundle_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid bundle: {e:?}"))?;
        let member = identity
            .member
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!(NO_MEMBER_LEAF))?;
        components.sort_unstable();
        components.dedup();
        member.components = components;
        Ok(crate::mls::zeroizing_json(&identity)?.to_vec())
    }

    /// The app data components a member leaf's bundle names for its application ([`MemberLeaf::components`]); `None`
    /// for a bundle that holds no member leaf.
    pub fn member_components(bundle_bytes: &[u8]) -> anyhow::Result<Option<Vec<u16>>> {
        let identity: IdentityBundle = serde_json::from_slice(bundle_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid bundle: {e:?}"))?;
        Ok(identity
            .member
            .as_ref()
            .map(|member| member.components.clone()))
    }

    /// Why a group is not created for a member: the bundle given holds no member leaf ([`set_member_leaf`]).
    pub const NO_MEMBER_LEAF: &str =
        "the bundle holds no member leaf, so no member's group is created from it";

    /// A new MIMI room's group, created by the member leaf `bundle_bytes` holds: an app data room
    /// (`mimi_create_group_app_data`) whose `app_components` name the `did_webvh_heads` record and whose record holds the
    /// creator's log head ([`crate::mimi::didwebvh_rules::founding_components`]), so the group meets the credential's
    /// group rules from its first epoch. Refused with [`NO_MEMBER_LEAF`] for a bundle without a member leaf, and when
    /// the member's credential does not verify or authorize the bundle's signature key.
    pub fn mimi_create_member_group(
        group_id: String,
        bundle_bytes: Vec<u8>,
    ) -> anyhow::Result<Vec<u8>> {
        mimi_create_member_group_with(group_id, bundle_bytes, Vec::new())
    }

    /// Why a group is not created with the components given: one of them has the id of `app_components`, of the
    /// `did_webvh_heads` record, or of a component given before it. The first two are the member's own founding
    /// components, which are never replaced or merged.
    pub const COMPONENT_ID_TAKEN: &str =
        "a component given for the member's group has an id that is already taken";

    /// [`mimi_create_member_group`], with `components` (id, value) in the group's app data dictionary beside the
    /// member's own founding components: the state a room's hub hands its creator (its roles list, base room policy and
    /// operational policy) and the room's participant list, as the caller encodes them. Refused with
    /// [`COMPONENT_ID_TAKEN`], before any group is made, when a given component's id is that of `app_components`, of
    /// the heads record, or of one given before it.
    pub fn mimi_create_member_group_with(
        group_id: String,
        bundle_bytes: Vec<u8>,
        components: Vec<(u16, Vec<u8>)>,
    ) -> anyhow::Result<Vec<u8>> {
        mimi_create_member_group_with_id(group_id.into_bytes(), bundle_bytes, components)
    }

    /// [`mimi_create_member_group_with`], with the group id given as bytes, for a group whose id another provider
    /// chose: an MLS group id is opaque (RFC 9420 §8.1) and need not be UTF-8.
    pub fn mimi_create_member_group_with_id(
        group_id: Vec<u8>,
        bundle_bytes: Vec<u8>,
        components: Vec<(u16, Vec<u8>)>,
    ) -> anyhow::Result<Vec<u8>> {
        let bundle_bytes = Zeroizing::new(bundle_bytes);
        let identity: IdentityBundle = serde_json::from_slice(&bundle_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid bundle: {e:?}"))?;
        let member = identity
            .member
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!(NO_MEMBER_LEAF))?;
        let read_as = Credential::new(did_webvh_type()?, member.credential.clone());
        let Some(MemberCredential::DidWebvh(credential)) =
            read(&read_as, &identity.public_key_bytes)
        else {
            anyhow::bail!(
                "the member's credential does not verify or does not authorize this bundle's signature key"
            );
        };
        let mut all = crate::mimi::didwebvh_rules::founding_components(&credential.into_log())?;
        for (id, value) in components {
            anyhow::ensure!(
                all.iter().all(|(taken, _)| *taken != id),
                COMPONENT_ID_TAKEN
            );
            all.push((id, value));
        }
        crate::mimi::app_data::mimi_create_group_app_data_with_id(
            group_id,
            bundle_bytes.to_vec(),
            all,
        )
    }
}

/// One leaf of a group a member holds, with what a reader needs to tell which device carries it: the leaf's signature
/// key and the carrier bindings it holds. Unlike a view ([`crate::mimi::view`]), this carries a public key, the one the
/// bindings are made over.
#[cfg(feature = "did-webvh")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMemberLeaf {
    pub index: u32,
    pub credential_type: u16,
    /// The credential's content (RFC 9420 §5.3: the bytes after the credential type).
    pub credential: Vec<u8>,
    pub signature_key: Vec<u8>,
    /// Empty when the leaf carries none or they do not read, so a reader that requires a binding refuses the leaf.
    pub carrier_bindings: Vec<CarrierBinding>,
}

/// Every leaf of the group `group_state_bytes` holds, in leaf order, with its signature key and carrier bindings. Reading
/// changes no state.
#[cfg(feature = "did-webvh")]
pub fn group_member_leaves(group_state_bytes: &[u8]) -> anyhow::Result<Vec<GroupMemberLeaf>> {
    crate::mimi::view::with_loaded_group(group_state_bytes, |group| {
        let public = group.public_group();
        Ok(group
            .members()
            .map(|member| GroupMemberLeaf {
                index: member.index.u32(),
                credential_type: member.credential.credential_type().into(),
                credential: member.credential.serialized_content().to_vec(),
                carrier_bindings: public
                    .leaf(member.index)
                    .and_then(carrier_bindings)
                    .unwrap_or_default(),
                signature_key: member.signature_key,
            })
            .collect())
    })
}

#[cfg(feature = "did-webvh")]
pub(crate) use app_data::{app_data_credential, member_capabilities, member_leaf_extensions};
#[cfg(feature = "did-webvh")]
pub use app_data::{
    carried_key_package_count, carrier_bindings, key_package_carrier_bindings,
    key_package_names_heads, leaf_names_heads, member_components, member_required_capabilities,
    mimi_create_member_group, mimi_create_member_group_with, mimi_create_member_group_with_id,
    set_member_components, set_member_leaf, COMPONENT_ID_TAKEN, NO_MEMBER_LEAF,
};

#[cfg(all(test, feature = "did-webvh"))]
#[path = "member_leaf_tests.rs"]
mod tests;
