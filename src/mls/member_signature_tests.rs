//! A member leaf signs a MIMI object under a label from the closed set, verifiable under the leaf's key and credential,
//! and under no label MLS signs with.

use ed25519_dalek::SigningKey;
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tls_codec::{Serialize as _, VLBytes};

use super::*;
use crate::credential::did_webvh_log::create_member_log;
use crate::mimi::app_data::mimi_generate_identity_app_data;
use crate::mls::carrier_binding::CarrierBinding;
use crate::mls::member_leaf::set_member_leaf;
use crate::reader_seal::derive_reader_keypair;

const DOMAIN: &str = "lab.fleets.example";

/// Every label RFC 9420 signs under (§5.1.2 `SignWithLabel` call sites), each as `SignWithLabel` writes it.
const MLS_LABELS: [&[u8]; 4] = [
    b"MLS 1.0 FramedContentTBS",
    b"MLS 1.0 LeafNodeTBS",
    b"MLS 1.0 KeyPackageTBS",
    b"MLS 1.0 GroupInfoTBS",
];

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// A Basic app data bundle, and the same bundle made the member leaf of `label`'s log, carried by one device.
fn member(label: &str) -> (Vec<u8>, Vec<u8>) {
    let (_, _, bundle) = mimi_generate_identity_app_data(label.to_owned(), now()).unwrap();
    let leaf_key: [u8; 32] = serde_json::from_slice::<IdentityBundle>(&bundle)
        .unwrap()
        .public_key_bytes
        .clone()
        .try_into()
        .unwrap();
    let holder = derive_reader_keypair(&[6; 32], b"member signature test holder").unwrap();
    let (log, _) = create_member_log(
        DOMAIN,
        label,
        "2026-12-02T08:00:00Z",
        &[leaf_key],
        &format!("mimi://{DOMAIN}/u/{label}"),
        &[holder.public],
        &[],
    )
    .unwrap();
    let device = SigningKey::from_bytes(&[13; 32]);
    let binding = CarrierBinding::sign(&device, b"lab-fleet", log.verified().scid(), &leaf_key);
    let credential = log.credential().unwrap().encode().unwrap();
    let member = set_member_leaf(bundle.clone(), credential, vec![binding]).unwrap();
    (bundle, member)
}

/// `SignContent { label<V>, content<V> }`, built here apart from the code under test.
fn content_signed(label: &[u8], content: &[u8]) -> Vec<u8> {
    let mut out = VLBytes::new(label.to_vec())
        .tls_serialize_detached()
        .unwrap();
    out.extend(
        VLBytes::new(content.to_vec())
            .tls_serialize_detached()
            .unwrap(),
    );
    out
}

fn verifies(signed: &MemberSignature, label: &[u8], content: &[u8]) -> bool {
    OpenMlsRustCrypto::default()
        .crypto()
        .verify_signature(
            SignatureScheme::ED25519,
            &content_signed(label, content),
            &signed.signature_key,
            &signed.signature,
        )
        .is_ok()
}

#[test]
fn a_member_signs_a_key_material_request_under_its_leaf_key_and_credential() {
    let (_, member) = member("alice");
    let content = b"KeyMaterialRequestTBS bytes";
    let signed = mimi_sign_as_member(member.clone(), MimiSignLabel::KeyMaterialRequest, content)
        .expect("a member leaf signs");
    assert!(
        verifies(&signed, b"MLS 1.0 KeyMaterialRequestTBS", content),
        "PLANT-MEMBER-SIGN-LABEL: the signature verifies over SignContent under KeyMaterialRequestTBS"
    );
    let leaf = serde_json::from_slice::<IdentityBundle>(&member).unwrap();
    assert_eq!(signed.signature_key, leaf.public_key_bytes);
    let credential = Credential::tls_deserialize_exact(&signed.credential).unwrap();
    assert_eq!(
        credential.serialized_content(),
        leaf.member.as_ref().unwrap().credential.as_slice(),
        "the credential is the member leaf's did_webvh credential"
    );
    assert_ne!(credential.credential_type(), CredentialType::Basic);
}

/// ∀ over the closed set: no label it can name is one MLS signs under, and a member's signature never verifies under an
/// MLS label. Adding a variant does not compile until [`MimiSignLabel::ALL`] and this match carry it.
#[test]
fn no_label_a_member_can_sign_under_is_one_mls_signs_under() {
    for label in MimiSignLabel::ALL {
        match label {
            MimiSignLabel::KeyMaterialRequest => {}
        }
        assert!(
            !MLS_LABELS.contains(&label.label()),
            "PLANT-MEMBER-SIGN-MLS-LABEL: {label:?} is a label MLS signs under"
        );
        assert!(label.label().starts_with(b"MLS 1.0 "));
    }
    let (_, member) = member("bob");
    let content = b"a leaf node's bytes";
    let signed = mimi_sign_as_member(member, MimiSignLabel::KeyMaterialRequest, content).unwrap();
    for mls in MLS_LABELS {
        assert!(
            !verifies(&signed, mls, content),
            "a member's MIMI signature verifies under {}",
            String::from_utf8_lossy(mls)
        );
    }
}

#[test]
fn a_bundle_without_a_member_leaf_signs_nothing() {
    let (plain, _) = member("carol");
    let refused = mimi_sign_as_member(plain, MimiSignLabel::KeyMaterialRequest, b"x")
        .err()
        .unwrap_or_else(|| panic!("PLANT-MEMBER-SIGN-PLAIN: a plain bundle signed as a member"))
        .to_string();
    assert_eq!(refused, NO_MEMBER_LEAF);
}

/// What an object needs before it is signed, the leaf's key and credential, is what the signature is then made under: a
/// request that names them and is signed afterwards verifies.
#[test]
fn a_members_public_values_are_the_ones_its_signature_is_made_under() {
    let (plain, member) = member("dana");
    let public = mimi_member_credential(member.clone()).expect("a member leaf's public values");
    let content = b"a request naming the key and credential";
    let signed = mimi_sign_as_member(member, MimiSignLabel::KeyMaterialRequest, content).unwrap();
    assert_eq!(
        (
            public.signature_key.as_slice(),
            public.credential.as_slice()
        ),
        (
            signed.signature_key.as_slice(),
            signed.credential.as_slice()
        ),
        "PLANT-MEMBER-CREDENTIAL-SAME: the public values are the signer's"
    );
    let as_named = MemberSignature {
        signature: signed.signature,
        signature_key: public.signature_key,
        credential: public.credential,
    };
    assert!(verifies(
        &as_named,
        b"MLS 1.0 KeyMaterialRequestTBS",
        content
    ));
    let refused = mimi_member_credential(plain)
        .err()
        .unwrap_or_else(|| {
            panic!("PLANT-MEMBER-CREDENTIAL-PLAIN: a plain bundle gave a member's values")
        })
        .to_string();
    assert_eq!(refused, NO_MEMBER_LEAF);
}
