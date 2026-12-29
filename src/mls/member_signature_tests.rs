//! A member leaf signs a MIMI object under a label from the closed set, verifiable under the leaf's key and credential,
//! and under no label MLS signs with.

use ed25519_dalek::SigningKey;
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tls_codec::{Serialize as _, VLBytes};

use super::*;
use crate::credential::did_webvh_log::create_member_log;
use crate::credential::DidWebvhType;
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
    let signed = mimi_sign_as_member(
        member.clone(),
        DidWebvhType::Suggested,
        MimiSignLabel::KeyMaterialRequest,
        content,
    )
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
            MimiSignLabel::KeyMaterialRequest | MimiSignLabel::MemberSuccession => {}
        }
        assert!(
            !MLS_LABELS.contains(&label.label()),
            "PLANT-MEMBER-SIGN-MLS-LABEL: {label:?} is a label MLS signs under"
        );
        assert!(label.label().starts_with(b"MLS 1.0 "));
    }
    let (_, member) = member("bob");
    let content = b"a leaf node's bytes";
    for label in MimiSignLabel::ALL {
        let signed =
            mimi_sign_as_member(member.clone(), DidWebvhType::Suggested, label, content).unwrap();
        for mls in MLS_LABELS {
            assert!(
                !verifies(&signed, mls, content),
                "a member's {label:?} signature verifies under {}",
                String::from_utf8_lossy(mls)
            );
        }
    }
}

/// A known answer made apart from this crate, as RFC 8032 Ed25519 over RFC 9420 `SignContent`: the seed of 32 bytes of
/// 0x07, signing [`SUCCESSION_CONTENT`] under `havenmessenger.com/member-succession/v1`.
const SUCCESSION_CONTENT: &[u8] = b"a member carried on by another leaf";
const SUCCESSION_SIGN_CONTENT: &str = "2f4d4c5320312e3020686176656e6d657373656e6765722e636f6d2f6d656d6265722d73756363657373696f6e2f76312361206d656d6265722063617272696564206f6e20627920616e6f74686572206c656166";
const SUCCESSION_KEY: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
const SUCCESSION_SIGNATURE: &str = "4056cdf0e2baa61db8b24c59e319b4c524d45a6179c9d46a14dd2f2d8cf1326cdad38cadd09dcc83357d0ecfd03d6f58b4b7762de4e5690b585e4bba8239570d";

fn succession_key() -> [u8; 32] {
    hex::decode(SUCCESSION_KEY).unwrap().try_into().unwrap()
}

#[test]
fn a_succession_claim_signs_and_verifies_as_its_known_answer_says() {
    let signed_bytes = sign_content(MimiSignLabel::MemberSuccession, SUCCESSION_CONTENT).unwrap();
    assert_eq!(
        hex::encode(&signed_bytes),
        SUCCESSION_SIGN_CONTENT,
        "PLANT-SUCCESSION-LABEL-BYTES: the label and SignContent are the ones the vector was made with"
    );
    let signer = MlsSigner {
        key: Zeroizing::new(vec![7; 32]),
        scheme: SignatureScheme::ED25519,
    };
    let signature = openmls_traits::signatures::Signer::sign(&signer, &signed_bytes).unwrap();
    assert_eq!(hex::encode(&signature), SUCCESSION_SIGNATURE);
    mimi_verify_member_signature(
        MimiSignLabel::MemberSuccession,
        SUCCESSION_CONTENT,
        &signature,
        &succession_key(),
    )
    .expect("the known signature verifies under its label and key");
}

/// A signature made under one label verifies under that label alone, both ways round, for a member's real leaf.
#[test]
fn a_member_signature_verifies_under_its_own_label_and_never_the_other() {
    let (_, member) = member("erin");
    let key: [u8; 32] = mimi_member_credential(member.clone(), DidWebvhType::Suggested)
        .unwrap()
        .signature_key
        .try_into()
        .unwrap();
    let content = b"the same bytes under each label";
    for (signed_as, read_as) in [
        (
            MimiSignLabel::MemberSuccession,
            MimiSignLabel::KeyMaterialRequest,
        ),
        (
            MimiSignLabel::KeyMaterialRequest,
            MimiSignLabel::MemberSuccession,
        ),
    ] {
        let signed =
            mimi_sign_as_member(member.clone(), DidWebvhType::Suggested, signed_as, content)
                .unwrap();
        mimi_verify_member_signature(signed_as, content, &signed.signature, &key)
            .expect("a signature verifies under the label it was made under");
        assert!(
            mimi_verify_member_signature(read_as, content, &signed.signature, &key).is_err(),
            "PLANT-SUCCESSION-CROSS-LABEL: a {signed_as:?} signature verifies as {read_as:?}"
        );
    }
}

/// The check refuses the signature under another key, over other content, changed by one bit, or cut short.
#[test]
fn a_succession_check_refuses_another_key_other_content_and_a_changed_signature() {
    let signature = hex::decode(SUCCESSION_SIGNATURE).unwrap();
    let check = |content: &[u8], signature: &[u8], key: &[u8; 32]| {
        mimi_verify_member_signature(MimiSignLabel::MemberSuccession, content, signature, key)
    };
    assert!(check(SUCCESSION_CONTENT, &signature, &succession_key()).is_ok());
    let other_key = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
    assert!(check(SUCCESSION_CONTENT, &signature, &other_key).is_err());
    assert!(check(
        b"a member carried on by another leaf.",
        &signature,
        &succession_key()
    )
    .is_err());
    let mut changed = signature.clone();
    changed[40] ^= 1;
    assert!(check(SUCCESSION_CONTENT, &changed, &succession_key()).is_err());
    assert!(check(SUCCESSION_CONTENT, &signature[..63], &succession_key()).is_err());
}

/// A small-order key, the identity point, takes a signature of the identity point and zero for any content under a
/// check that is not strict. This one refuses it.
#[test]
fn a_succession_check_refuses_a_small_order_key() {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut forged = identity.to_vec();
    forged.extend([0u8; 32]);
    assert!(
        mimi_verify_member_signature(
            MimiSignLabel::MemberSuccession,
            SUCCESSION_CONTENT,
            &forged,
            &identity
        )
        .is_err(),
        "PLANT-SUCCESSION-NOT-STRICT: a small-order key's forged signature verifies"
    );
}

#[test]
fn a_bundle_without_a_member_leaf_signs_nothing() {
    let (plain, _) = member("carol");
    let refused = mimi_sign_as_member(
        plain,
        DidWebvhType::Suggested,
        MimiSignLabel::KeyMaterialRequest,
        b"x",
    )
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
    let public = mimi_member_credential(member.clone(), DidWebvhType::Suggested)
        .expect("a member leaf's public values");
    let content = b"a request naming the key and credential";
    let signed = mimi_sign_as_member(
        member,
        DidWebvhType::Suggested,
        MimiSignLabel::KeyMaterialRequest,
        content,
    )
    .unwrap();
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
    let refused = mimi_member_credential(plain, DidWebvhType::Suggested)
        .err()
        .unwrap_or_else(|| {
            panic!("PLANT-MEMBER-CREDENTIAL-PLAIN: a plain bundle gave a member's values")
        })
        .to_string();
    assert_eq!(refused, NO_MEMBER_LEAF);
}
