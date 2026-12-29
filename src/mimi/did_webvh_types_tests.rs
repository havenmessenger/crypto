//! A member's leaf carries the `did_webvh` credential type it is built with, and lists both: a room of either type takes
//! members, messages and renewals; a leaf of another provider that lists one type stands only where that type is used; a
//! Basic leaf stands in both; and no function builds a member's leaf without being told the type.

use super::heads_naming_tests::{add, basic, join, keep};
use super::*;
use crate::credential::did_webvh_log::{append_member_entry, create_member_log};
use crate::credential::DidWebvhType;
use crate::mimi::{complete_welcome, prepare_welcome_retirement};
use crate::mls::carrier_binding::CarrierBinding;
use crate::mls::groups::{decrypt_message, encrypt_message};
use crate::mls::member_leaf::tests::{member_named, now};
use crate::mls::member_leaf::{
    group_member_leaves, member_required_capabilities, mimi_create_member_group, set_member_leaf,
    NO_MEMBER_LEAF,
};
use crate::reader_seal::derive_reader_keypair;
use ed25519_dalek::SigningKey;

/// A `did_webvh` member's bundle.
fn member(name: &str, seed: u8) -> Vec<u8> {
    member_named(name, &SigningKey::from_bytes(&[seed; 32])).1
}

/// `bundle` with one more KeyPackage, whose leaf carries `carried`: the bundle and the KeyPackage.
fn package(bundle: Vec<u8>, carried: DidWebvhType) -> (Vec<u8>, Vec<u8>) {
    let (bundle, mut added) =
        mimi_add_member_key_packages(bundle, 1, false, now(), carried).unwrap();
    (bundle, added.remove(0))
}

/// The room Ana founds with a leaf of type `carried`, and her bundle.
fn founded(carried: DidWebvhType) -> (Vec<u8>, Vec<u8>) {
    let ana = member("ana", 31);
    let room = mimi_create_member_group("room".to_owned(), ana.clone(), carried).unwrap();
    (room, ana)
}

/// The credential types of the leaves in `state`, in leaf order.
fn types_in(state: &[u8]) -> Vec<u16> {
    let leaves = group_member_leaves(state).unwrap();
    leaves.iter().map(|leaf| leaf.credential_type).collect()
}

/// Whether what `from` sends, `to` reads.
fn is_heard(from: (&[u8], &[u8]), to: (&[u8], &[u8])) -> bool {
    let (_, sent) = encrypt_message(from.0.to_vec(), from.1.to_vec(), b"hello".to_vec()).unwrap();
    decrypt_message(to.0.to_vec(), to.1.to_vec(), sent).is_ok_and(|(_, read, _)| read == b"hello")
}

/// Why `committer` cannot add `key_package` to `state`.
fn refusal(state: &[u8], committer: &[u8], key_package: Vec<u8>) -> String {
    mimi_commit_app_data_pending(
        state.to_vec(),
        committer.to_vec(),
        vec![key_package],
        Vec::new(),
        Vec::new(),
        &keep,
        Vec::new(),
    )
    .err()
    .map_or_else(|| "added".to_owned(), |refused| format!("{refused:?}"))
}

/// Another provider's KeyPackage of `member`, whose leaf carries `listed` and lists it alone beside Basic.
fn far_package(member: &[u8], listed: DidWebvhType) -> Vec<u8> {
    let identity: IdentityBundle = serde_json::from_slice(member).unwrap();
    let asked = RequiredCapabilitiesExtension::tls_deserialize_exact(
        member_required_capabilities(listed).unwrap(),
    )
    .unwrap();
    let signer = MlsSigner {
        key: Zeroizing::new(identity.private_key.clone()),
        scheme: identity.signature_scheme,
    };
    KeyPackage::builder()
        .leaf_node_capabilities(Capabilities::new(
            None,
            Some(&[crate::suite_policy::mls_generation_suite()]),
            Some(asked.extension_types()),
            Some(asked.proposal_types()),
            Some(asked.credential_types()),
        ))
        .build(
            crate::suite_policy::mls_generation_suite(),
            &OpenMlsRustCrypto::default(),
            &signer,
            CredentialWithKey {
                credential: Credential::new(
                    listed.into(),
                    identity.member.as_ref().unwrap().credential.clone(),
                ),
                signature_key: identity.public_key_bytes.clone().into(),
            },
        )
        .unwrap()
        .key_package()
        .tls_serialize_detached()
        .unwrap()
}

#[test]
fn a_room_of_either_type_takes_a_member_and_a_basic_leaf_and_all_hear_each_other() {
    for carried in DidWebvhType::ALL {
        let (room, ana) = founded(carried);
        let (ben, ben_package) = package(member("ben", 32), carried);
        let (ana_state, _, welcome) = add(&room, &ana, ben_package);
        let ben_state = join(&welcome, ben.clone());
        assert_eq!(
            types_in(&ben_state),
            [carried.code(); 2],
            "PLANT-CARRIED-TYPE: every leaf carries the type it was built with"
        );
        assert!(is_heard((&ben_state, &ben), (&ana_state, &ana)));

        let (hal, hal_package) = basic("hal");
        assert_eq!(
            refusal(&ana_state, &ana, hal_package.clone()),
            "added",
            "PLANT-BASIC-LISTS-BOTH: {carried:?}"
        );
        let (ana_state, _, welcome) = add(&ana_state, &ana, hal_package);
        let hal_state = join(&welcome, hal.clone());
        assert!(is_heard((&hal_state, &hal), (&ana_state, &ana)));
    }
}

#[test]
fn a_leaf_that_lists_one_type_stands_only_in_a_room_of_that_type() {
    let far = member("far", 33);
    for listed in DidWebvhType::ALL {
        for carried in DidWebvhType::ALL {
            let (room, ana) = founded(carried);
            let answer = refusal(&room, &ana, far_package(&far, listed));
            if listed == carried {
                assert_eq!(answer, "added", "a leaf of {listed:?}");
            } else {
                assert!(answer.contains("UnsupportedCredentials"), "{answer}");
            }
        }
    }
}

/// Beside a leaf that lists one type, a member's own next device has to come with a KeyPackage of that type.
#[test]
fn beside_a_leaf_that_lists_one_type_only_a_package_of_that_type_is_added() {
    let (room, ana) = founded(DidWebvhType::PrivateUse);
    let far = far_package(&member("far", 33), DidWebvhType::PrivateUse);
    let (state, _, _) = add(&room, &ana, far);
    let ben = member("ben", 32);
    let (ben, other) = package(ben, DidWebvhType::Suggested);
    let (_, fitting) = package(ben, DidWebvhType::PrivateUse);
    let answer = refusal(&state, &ana, other);
    assert!(answer.contains("UnsupportedCredentials"), "{answer}");
    assert_eq!(refusal(&state, &ana, fitting), "added");
}

/// The credential types the leaf of `key_package` lists.
fn listed_by(key_package: &[u8]) -> Vec<u16> {
    let provider = OpenMlsRustCrypto::default();
    KeyPackageIn::tls_deserialize_exact(key_package)
        .unwrap()
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .unwrap()
        .leaf_node()
        .capabilities()
        .credentials()
        .iter()
        .map(|listed| u16::from(*listed))
        .collect()
}

/// Whichever type a leaf carries, it lists both.
#[test]
fn one_bundle_holds_packages_of_both_types_and_each_opens_its_welcome() {
    let mut ben = member("ben", 32);
    let mut packages = Vec::new();
    for carried in DidWebvhType::ALL {
        let (bundle, key_package) = package(ben, carried);
        ben = bundle;
        assert_eq!(
            listed_by(&key_package),
            [0x0001, 0x0008, 0xF013],
            "PLANT-LISTS-BOTH: a leaf that carries {carried:?}"
        );
        packages.push((carried, key_package));
    }
    for (carried, key_package) in packages {
        let (room, ana) = founded(carried);
        let (_, _, welcome) = add(&room, &ana, key_package);
        assert_eq!(types_in(&join(&welcome, ben.clone())), [carried.code(); 2]);
    }
}

/// A last-resort KeyPackage of each type stands in one bundle and opens its Welcomes; a new one of a type takes the place
/// of that type's own and of no other's.
///
/// Revert check: drop every last-resort KeyPackage when a new one is made, and the other type's opens nothing.
#[test]
fn a_new_last_resort_package_replaces_the_one_of_its_own_type_alone() {
    let last_resort = |bundle: Vec<u8>, carried| {
        let (bundle, mut added) =
            mimi_add_member_key_packages(bundle, 0, true, now(), carried).unwrap();
        (bundle, added.remove(0))
    };
    let opens = |key_package: &[u8], bundle: &[u8], carried| {
        let (room, ana) = founded(carried);
        let (_, _, welcome) = add(&room, &ana, key_package.to_vec());
        prepare_welcome_retirement(welcome, bundle.to_vec(), Vec::new(), String::new())
            .is_ok_and(|prepared| complete_welcome(prepared).is_ok())
    };
    for (first, second) in [
        (DidWebvhType::Suggested, DidWebvhType::PrivateUse),
        (DidWebvhType::PrivateUse, DidWebvhType::Suggested),
    ] {
        let (ben, of_first) = last_resort(member("ben", 32), first);
        let (ben, of_second) = last_resort(ben, second);
        assert!(
            opens(&of_first, &ben, first),
            "PLANT-LAST-RESORT-OF-EACH-TYPE: {second:?} took the place of {first:?}"
        );
        assert!(opens(&of_second, &ben, second));

        let (ben, newer) = last_resort(ben, second);
        assert!(
            !opens(&of_second, &ben, second),
            "PLANT-LAST-RESORT-OF-ITS-TYPE: the one before is still there"
        );
        assert!(opens(&newer, &ben, second));
        assert!(
            opens(&of_first, &ben, first),
            "PLANT-LAST-RESORT-OF-EACH-TYPE"
        );
    }
}

/// A renewal keeps the type the leaf has in that room, whichever it is, for the member that renews and for another.
#[test]
fn a_renewed_leaf_keeps_the_type_it_has_in_the_room() {
    let holder = derive_reader_keypair(&[6; 32], b"did_webvh types test holder").unwrap();
    let uri = "mimi://lab.fleets.example/u/ben".to_owned();
    let device = SigningKey::from_bytes(&[34; 32]);
    let (_, _, bundle) = mimi_generate_identity_app_data("ben".to_owned(), now()).unwrap();
    let key: [u8; 32] = serde_json::from_slice::<IdentityBundle>(&bundle)
        .unwrap()
        .public_key_bytes
        .clone()
        .try_into()
        .unwrap();
    let (log, sealed) = create_member_log(
        "lab.fleets.example",
        "ben",
        "2026-11-29T10:00:00Z",
        &[key],
        &uri,
        &[holder.public],
        &[],
    )
    .unwrap();
    let (newer, _) = append_member_entry(
        &log,
        &sealed,
        &holder,
        "2026-11-29T10:01:00Z",
        &[key, device.verifying_key().to_bytes()],
        std::slice::from_ref(&uri),
        &[holder.public],
        &[],
    )
    .unwrap();
    let binding = CarrierBinding::sign(&device, b"lab", log.verified().scid(), &key);
    let credential = |log: &crate::credential::didwebvh_controller::DidLog| {
        log.credential().unwrap().encode().unwrap()
    };
    let ben = set_member_leaf(bundle, credential(&log), vec![binding]).unwrap();
    for carried in DidWebvhType::ALL {
        let (room, ana) = founded(carried);
        let (ben, ben_package) = package(ben.clone(), carried);
        let (ana_state, _, welcome) = add(&room, &ana, ben_package);
        let ben_state = join(&welcome, ben.clone());
        let (ben_state, _, commit) =
            mimi_commit_renewing_own_leaf(ben_state, ben, credential(&newer), &keep, Vec::new())
                .expect("PLANT-RENEWAL-TYPE: the renewal is made")
                .pending
                .into_merged()
                .unwrap();
        let (ana_state, _) = mimi_process_commit_app_data(ana_state, ana, commit, &keep)
            .expect("PLANT-RENEWAL-TYPE: another member takes the renewal");
        for state in [&ben_state.to_vec(), &ana_state] {
            assert_eq!(types_in(state), [carried.code(); 2]);
            assert_eq!(
                group_member_leaves(state).unwrap()[1].credential,
                credential(&newer)
            );
        }
    }
}

/// A function that builds Basic leaves refuses a member's bundle, and one that builds a member's refuses a Basic one.
#[test]
fn no_member_leaf_is_built_without_its_type_named() {
    let ana = member("ana", 31);
    assert!(
        mimi_add_key_packages(ana.clone(), 1, false, now()).is_err(),
        "PLANT-UNTOLD-TYPE: a KeyPackage"
    );
    assert!(
        mimi_create_group_app_data("room".into(), ana.clone(), Vec::new()).is_err(),
        "PLANT-UNTOLD-TYPE: a room"
    );
    assert!(
        mimi_regenerate_key_package_app_data(ana, now()).is_err(),
        "PLANT-UNTOLD-TYPE: a replaced KeyPackage"
    );
    let (hal, _) = basic("hal");
    let refused = mimi_add_member_key_packages(hal, 1, false, now(), DidWebvhType::Suggested);
    assert_eq!(refused.unwrap_err().to_string(), NO_MEMBER_LEAF);
}
