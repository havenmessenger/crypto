//! A member exports its group's `GroupInfo` and ratchet tree, and a party that does not hold the group reads them: the
//! group's id, epoch and leaves, once openmls has validated the tree and the signatures, and nothing from a tampered
//! `GroupInfo`, a tampered leaf inside a correctly signed one, or a group of another ciphersuite.

use super::*;
use crate::mimi::{mimi_create_group, mimi_generate_identity};

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn public_key(bundle: &[u8]) -> Vec<u8> {
    serde_json::from_slice::<crate::mls::IdentityBundle>(bundle)
        .unwrap()
        .public_key_bytes
        .clone()
}

/// A founder-only group of a Basic identity, exported.
fn exported() -> (Vec<u8>, MimiGroupInfo) {
    let (_, _, bundle) = mimi_generate_identity("alice".to_owned(), now()).unwrap();
    let state = mimi_create_group("room".to_owned(), bundle.clone()).unwrap();
    let exported = mimi_export_group_info(state, bundle.clone()).unwrap();
    (bundle, exported)
}

#[test]
fn a_party_that_does_not_hold_a_group_reads_its_leaves_from_its_group_info() {
    let (bundle, exported) = exported();
    let read = inspect_group_info(&exported.group_info, &exported.ratchet_tree)
        .expect("a member's export makes a valid group");
    assert_eq!(read.group_id, b"room");
    assert_eq!(read.epoch, 0);
    assert_eq!(read.leaves.len(), 1);
    assert_eq!(read.leaves[0].index, 0);
    assert_eq!(read.leaves[0].signature_key, public_key(&bundle));
}

#[test]
fn a_tampered_group_info_is_refused() {
    let (_, exported) = exported();
    let mut info = exported.group_info.clone();
    let last = info.len() - 1;
    info[last] ^= 1;
    assert!(
        inspect_group_info(&info, &exported.ratchet_tree).is_err(),
        "PLANT-GROUP-INFO-SIGNATURE: a GroupInfo whose signature does not verify was read"
    );
}

/// A tree whose leaf signature was changed after the `GroupInfo` was signed: the `GroupInfo` itself is untouched, and
/// the group is refused because openmls validates the tree, not only the `GroupInfo`'s signature.
#[test]
fn a_tampered_leaf_inside_a_correctly_signed_group_info_is_refused() {
    let (_, exported) = exported();
    let mut tree = exported.ratchet_tree.clone();
    // The one leaf is the tree's last node, and its signature the leaf's last bytes.
    let last = tree.len() - 1;
    tree[last] ^= 1;
    assert!(
        inspect_group_info(&exported.group_info, &tree).is_err(),
        "PLANT-GROUP-INFO-LEAF: a leaf whose signature does not verify was read"
    );
}

/// A `GroupInfo` naming another ciphersuite is refused before any group is built from it.
#[test]
fn a_group_of_another_ciphersuite_is_refused() {
    let (_, exported) = exported();
    let mut info = exported.group_info.clone();
    // GroupContext opens the GroupInfo: its protocol version (two bytes), then its ciphersuite (two bytes).
    assert_eq!(&info[2..4], &[0x00, 0x01]);
    info[2..4].copy_from_slice(&[0x00, 0x03]);
    let refused = inspect_group_info(&info, &exported.ratchet_tree)
        .err()
        .unwrap_or_else(|| {
            panic!("PLANT-GROUP-INFO-SUITE: a group of another ciphersuite was read")
        })
        .to_string();
    assert!(
        refused.contains("INV-MLS-002"),
        "PLANT-GROUP-INFO-SUITE: the accept gate refuses it, by INV-MLS-002: {refused}"
    );
}

#[cfg(feature = "did-webvh")]
mod members {
    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::credential::did_webvh_log::create_member_log;
    use crate::credential::DidWebvhType;
    use crate::mimi::app_data::mimi_generate_identity_app_data;
    use crate::mls::carrier_binding::CarrierBinding;
    use crate::mls::member_leaf::tests::founded_by_member;
    use crate::mls::member_leaf::{mimi_create_member_group, set_member_leaf};
    use crate::reader_seal::derive_reader_keypair;

    const DOMAIN: &str = "lab.fleets.example";

    /// A member leaf `label`, carried by one device.
    fn member(label: &str) -> Vec<u8> {
        let (_, _, bundle) = mimi_generate_identity_app_data(label.to_owned(), now()).unwrap();
        let leaf_key: [u8; 32] = public_key(&bundle).try_into().unwrap();
        let holder = derive_reader_keypair(&[5; 32], b"group info test holder").unwrap();
        let (log, _) = create_member_log(
            DOMAIN,
            label,
            "2026-11-29T10:00:00Z",
            &[leaf_key],
            &format!("mimi://{DOMAIN}/u/{label}"),
            &[holder.public],
            &[],
        )
        .unwrap();
        let device = SigningKey::from_bytes(&[11; 32]);
        let binding = CarrierBinding::sign(&device, b"lab-fleet", log.verified().scid(), &leaf_key);
        let credential = log.credential().unwrap().encode().unwrap();
        set_member_leaf(bundle, credential, vec![binding]).unwrap()
    }

    /// A member's group, founded with its heads record, reads with the member's leaf, which carries its `did_webvh`
    /// credential.
    #[test]
    fn a_members_group_reads_with_its_member_leaf() {
        let founder = member("founder");
        let state =
            mimi_create_member_group("room".to_owned(), founder.clone(), DidWebvhType::Suggested)
                .unwrap();
        let exported = mimi_export_group_info(state, founder.clone()).unwrap();
        let read = inspect_group_info(&exported.group_info, &exported.ratchet_tree)
            .expect("a member's group meets the rules a joiner checks");
        assert_eq!(read.leaves.len(), 1);
        assert_eq!(read.leaves[0].signature_key, public_key(&founder));
        assert_ne!(
            read.leaves[0].credential_type,
            u16::from(CredentialType::Basic),
            "the leaf carries the member's credential, not a Basic one"
        );
    }

    /// A group holding a `did_webvh` leaf whose context names no heads record fails the rules a joiner checks, and is
    /// refused.
    #[test]
    fn a_members_group_without_its_heads_record_is_refused() {
        let founder = member("founder");
        let state = founded_by_member("room", &founder, Vec::new()).unwrap();
        let exported = mimi_export_group_info(state, founder).unwrap();
        assert!(
            inspect_group_info(&exported.group_info, &exported.ratchet_tree).is_err(),
            "PLANT-GROUP-INFO-HEADS: a member's group without its heads record was read"
        );
    }
}
