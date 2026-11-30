//! A member leaf's KeyPackages and group carry its `did_webvh` credential and carrier bindings; a bundle without one
//! builds exactly what it built before; and every path that builds only Basic leaves refuses a member leaf's bundle.

use ed25519_dalek::SigningKey;
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;

use super::*;
use crate::credential::did_webvh_log::create_member_log;
use crate::credential::did_webvh_points;
use crate::mimi::app_data::{
    mimi_add_key_packages, mimi_app_data_capabilities, mimi_create_group_app_data,
    mimi_generate_identity_app_data,
};
use crate::mls::carrier_binding::{CarrierBinding, CARRIER_BINDING_COMPONENT};
use crate::reader_seal::derive_reader_keypair;

/// Now, as KeyPackage validation reads its lifetime against the system clock.
fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}
const FLEET: &[u8] = b"lab-fleet";
const DOMAIN: &str = "lab.fleets.example";

fn key_package(bytes: &[u8]) -> KeyPackage {
    let provider = OpenMlsRustCrypto::default();
    KeyPackageIn::tls_deserialize_exact(bytes)
        .unwrap()
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .unwrap()
}

fn public_key(bundle: &[u8]) -> Vec<u8> {
    serde_json::from_slice::<IdentityBundle>(bundle)
        .unwrap()
        .public_key_bytes
        .clone()
}

/// A Basic app data identity, and the same identity made a member leaf carried by `device`.
fn member(device: &SigningKey) -> (Vec<u8>, Vec<u8>, String, CarrierBinding) {
    let (_, _, bundle) = mimi_generate_identity_app_data("dev1".to_owned(), now()).unwrap();
    let leaf_key: [u8; 32] = public_key(&bundle).try_into().unwrap();
    let holder = derive_reader_keypair(&[5; 32], b"member leaf test holder").unwrap();
    let (log, _) = create_member_log(
        DOMAIN,
        "dev1",
        "2026-11-29T10:00:00Z",
        &[leaf_key],
        &format!("mimi://{DOMAIN}/u/dev1"),
        &[holder.public],
        &[],
    )
    .unwrap();
    let scid = log.verified().scid().to_owned();
    let binding = CarrierBinding::sign(device, FLEET, &scid, &leaf_key);
    let credential = log.credential().unwrap().encode().unwrap();
    let member = set_member_leaf(bundle.clone(), credential, vec![binding]).unwrap();
    (bundle, member, scid, binding)
}

/// A bundle without a member leaf writes no member, and its KeyPackages carry no leaf extension and advertise what
/// they always have.
#[test]
fn a_basic_bundle_builds_what_it_always_built() {
    let (_, _, bundle) = mimi_generate_identity_app_data("dev1".to_owned(), now()).unwrap();
    assert!(!String::from_utf8_lossy(&bundle).contains("\"member\""));
    let (_, added) = mimi_add_key_packages(bundle, 1, false, now()).unwrap();
    let leaf = key_package(&added[0]).leaf_node().clone();
    assert!(
        leaf.extensions().app_data_dictionary().is_none(),
        "PLANT-MEMBER-LEAF-BASIC: a Basic leaf carries an app data dictionary"
    );
    assert_eq!(leaf.capabilities(), &mimi_app_data_capabilities());
    assert_eq!(leaf.credential().credential_type(), CredentialType::Basic);
}

/// A member leaf's KeyPackage carries its `did_webvh` credential and its carrier bindings, lists the dictionary and
/// the credential type in its own capabilities, and validates.
#[test]
fn a_member_leafs_key_package_carries_its_credential_and_bindings() {
    let device = SigningKey::from_bytes(&[3; 32]);
    let (_, member, scid, binding) = member(&device);
    let (_, added) = mimi_add_key_packages(member, 1, false, now()).unwrap();
    let leaf = key_package(&added[0]).leaf_node().clone();
    let did_webvh = CredentialType::Other(did_webvh_points().unwrap().credential_type());
    assert_eq!(leaf.credential().credential_type(), did_webvh);
    assert!(leaf.capabilities().credentials().contains(&did_webvh));
    assert!(leaf
        .capabilities()
        .extensions()
        .contains(&ExtensionType::AppDataDictionary));
    let bindings = carrier_bindings(&leaf).unwrap();
    assert_eq!(bindings, vec![binding]);
    assert!(bindings[0].verifies(
        &device.verifying_key(),
        FLEET,
        &scid,
        leaf.signature_key().as_slice()
    ));
}

/// A group a member leaf creates holds its leaf with the bindings, and the room requires nothing of the binding: its
/// component is in no member's way.
#[test]
fn a_member_leafs_group_holds_its_bindings_and_requires_nothing_of_them() {
    let device = SigningKey::from_bytes(&[3; 32]);
    let (_, member, _, binding) = member(&device);
    let state = mimi_create_group_app_data("room".to_owned(), member.clone(), Vec::new()).unwrap();
    let opened = crate::mls::pending::open_group(state, member).unwrap();
    let own = opened.group.own_leaf_node().unwrap();
    assert_eq!(carrier_bindings(own).unwrap(), vec![binding]);
    let context = opened.group.extensions();
    assert!(context
        .app_data_dictionary()
        .is_none_or(|dictionary| dictionary
            .dictionary()
            .get(&CARRIER_BINDING_COMPONENT)
            .is_none()));
    let required = context.required_capabilities().unwrap();
    assert!(
        !required
            .extension_types()
            .iter()
            .any(|ext| *ext == ExtensionType::Unknown(CARRIER_BINDING_COMPONENT)),
        "PLANT-MEMBER-LEAF-REQUIRED: the binding is required of the room's members"
    );
}

#[test]
fn a_credential_that_does_not_authorize_the_bundles_key_or_no_binding_is_refused() {
    let device = SigningKey::from_bytes(&[3; 32]);
    let (_, _, bundle) = mimi_generate_identity_app_data("dev1".to_owned(), now()).unwrap();
    let holder = derive_reader_keypair(&[5; 32], b"member leaf test holder").unwrap();
    let other_key = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
    let (log, _) = create_member_log(
        DOMAIN,
        "dev1",
        "2026-11-29T10:00:00Z",
        &[other_key],
        &format!("mimi://{DOMAIN}/u/dev1"),
        &[holder.public],
        &[],
    )
    .unwrap();
    let credential = log.credential().unwrap().encode().unwrap();
    let binding = CarrierBinding::sign(&device, FLEET, log.verified().scid(), &other_key);
    assert!(set_member_leaf(bundle.clone(), credential.clone(), vec![binding]).is_err());
    assert!(set_member_leaf(bundle, credential, Vec::new()).is_err());
}

/// A path that builds only Basic leaves never builds one for a member leaf's bundle.
#[test]
fn a_plain_room_or_a_plain_key_package_refuses_a_member_leaf() {
    let device = SigningKey::from_bytes(&[3; 32]);
    let (_, member, _, _) = member(&device);
    assert!(
        crate::mls::groups::create_group("plain".to_owned(), member.clone()).is_err(),
        "PLANT-MEMBER-LEAF-PLAIN: a plain room built a member leaf's group"
    );
    assert!(crate::mls::groups::regenerate_key_package(member, now()).is_err());
}

/// A member's own update keeps its credential and its bindings: openmls keeps a leaf's extensions when the update's
/// parameters name none, so a renewed leaf is still carried by the same devices.
#[cfg(not(feature = "virtual-clients"))]
#[test]
fn a_member_leafs_own_update_keeps_its_bindings() {
    let device = SigningKey::from_bytes(&[3; 32]);
    let (_, member, _, binding) = member(&device);
    let state = mimi_create_group_app_data("room".to_owned(), member.clone(), Vec::new()).unwrap();
    let mut opened = crate::mls::pending::open_group(state, member).unwrap();
    let before = opened.group.own_leaf_node().unwrap().clone();
    let _ = opened
        .group
        .self_update(
            &opened.provider,
            &opened.signer,
            LeafNodeParameters::default(),
        )
        .unwrap();
    opened.group.merge_pending_commit(&opened.provider).unwrap();
    let after = opened.group.own_leaf_node().unwrap();
    assert_ne!(
        after.encryption_key(),
        before.encryption_key(),
        "the leaf was renewed"
    );
    assert_eq!(after.credential(), before.credential());
    assert_eq!(
        carrier_bindings(after).unwrap(),
        vec![binding],
        "PLANT-MEMBER-LEAF-UPDATE: an own update dropped the carrier bindings"
    );
}
