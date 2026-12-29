//! A bundle's small form gives exactly that bundle back, and nothing else reads as one.

use super::*;

/// A bundle with one `KeyPackage` and a Basic credential.
fn basic() -> Vec<u8> {
    crate::identity::generate_identity("ana".to_owned(), 1_700_000_000)
        .unwrap()
        .2
}

/// Change what `compacted` holds with `change`, and write it again under the same version and digest.
fn rewritten(compacted: &[u8], change: impl FnOnce(&mut Small<'_>)) -> Vec<u8> {
    let mut small: Small<'_> = postcard::from_bytes(&compacted[1 + DIGEST..]).unwrap();
    change(&mut small);
    [
        &compacted[..=DIGEST],
        &postcard::to_allocvec(&small).unwrap(),
    ]
    .concat()
}

fn refusal(compacted: &[u8]) -> String {
    expand(compacted)
        .expect_err("the small form is refused")
        .to_string()
}

#[test]
fn a_basic_bundle_comes_back_exactly_and_smaller() {
    let bundle = basic();
    let compacted = compact(&bundle).unwrap();
    assert_eq!(expand(&compacted).unwrap(), bundle);
    assert!(
        compacted.len() * 5 < bundle.len(),
        "{} of {} bytes",
        compacted.len(),
        bundle.len()
    );
}

/// A bundle whose bytes are not what this crate writes for it could not be given back byte for byte.
///
/// Revert check: return the small form without reading it back, and the bundle with a space in it is taken.
#[test]
fn a_bundle_that_would_come_back_different_is_refused() {
    let spaced = [b" ".as_slice(), &basic()].concat();
    assert!(compact(&spaced).is_err());
    assert!(compact(b"").is_err());
    assert!(compact(b"{}").is_err());
}

#[test]
fn another_version_bytes_left_over_and_nothing_at_all_are_refused() {
    let compacted = compact(&basic()).unwrap();
    let mut later = compacted.clone();
    later[0] = VERSION + 1;
    assert!(refusal(&later).contains("version 2"));
    let longer = [compacted.as_slice(), &[0]].concat();
    assert!(refusal(&longer).contains("bytes follow"));
    assert!(refusal(&[]).contains("empty"));
}

/// Each way the parts can disagree is refused by name, before the bundle is put together from them.
#[test]
fn parts_that_do_not_fit_together_are_refused() {
    let compacted = compact(&basic()).unwrap();
    let twice = rewritten(&compacted, |small| {
        let again = {
            let first = &small.packages[0];
            Package {
                before: first.before,
                credential: first.credential,
                after: first.after,
                init_key: first.init_key,
                encryption_key: first.encryption_key,
                stored: first.stored,
            }
        };
        small.packages.push(again);
    });
    assert!(refusal(&twice).contains("one reference"));

    for (at, len) in [
        (0, u32::MAX),
        (u32::MAX, 1),
        (u32::MAX, u32::MAX),
        (1, 1 << 20),
    ] {
        let past = rewritten(&compacted, |small| {
            small.others.push(Other {
                head: &[],
                at,
                len,
                tail: &[],
            });
            small.packages[0].credential = 1;
        });
        assert!(refusal(&past).contains("shares more"), "{at} {len}");
    }

    let uncarried = rewritten(&compacted, |small| {
        for _ in 0..2 {
            small.others.push(Other {
                head: &[],
                at: 0,
                len: 1,
                tail: &[],
            });
        }
    });
    assert!(refusal(&uncarried).contains("more credentials than"));
    let unnamed = rewritten(&compacted, |small| small.packages[0].credential = 7);
    assert!(refusal(&unnamed).contains("does not hold"));
    let no_first = rewritten(&compacted, |small| small.packages.clear());
    assert!(refusal(&no_first).contains("holds none"));
    let a_member = rewritten(&compacted, |small| small.member = Some(0));
    assert!(refusal(&a_member).contains("disagree"));
    let full: &'static [u8] = basic().leak();
    let packages_in_the_rest = rewritten(&compacted, |small| small.rest = full);
    assert!(refusal(&packages_in_the_rest).contains("holds KeyPackages"));
}

/// A key changed in the small form is refused, though every part of it still reads.
///
/// Revert check: leave out the digest, and a bundle with a private key that opens nothing comes back.
#[test]
fn a_changed_private_key_is_refused() {
    let compacted = compact(&basic()).unwrap();
    let changed = rewritten(&compacted, |small| {
        let mut key = small.packages[0].init_key.to_vec();
        key[0] ^= 1;
        small.packages[0].init_key = key.leak();
    });
    assert!(refusal(&changed).contains("not the one written"));
}

/// Cut anywhere, or with any one bit changed, a small form is refused, and reading it never panics.
#[test]
fn a_cut_or_changed_small_form_is_refused() {
    const CASES: usize = 1500;
    let compacted = compact(&basic()).unwrap();
    for cut in (0..compacted.len()).step_by((compacted.len() / CASES).max(1)) {
        assert!(expand(&compacted[..cut]).is_err(), "cut at {cut}");
    }
    let bits = compacted.len() * 8;
    for bit in (0..bits).step_by((bits / CASES).max(1)) {
        let mut changed = compacted.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(expand(&changed).is_err(), "bit {bit} changed");
    }
}

#[cfg(feature = "did-webvh")]
mod member {
    use ed25519_dalek::SigningKey;

    use super::super::*;
    use crate::credential::did_webvh_log::{append_member_entry, create_member_log};
    use crate::credential::DidWebvhType;
    use crate::mimi::app_data::{
        mimi_add_member_key_packages, mimi_commit_app_data_pending,
        mimi_generate_identity_app_data, Change, MAX_KEY_PACKAGES_HELD,
    };
    use crate::mimi::{complete_welcome, prepare_welcome_retirement};
    use crate::mls::carrier_binding::CarrierBinding;
    use crate::mls::groups::{decrypt_message, encrypt_message};
    use crate::mls::member_leaf::tests::{member_named, now};
    use crate::mls::member_leaf::{mimi_create_member_group, set_member_leaf};
    use crate::mls::CommitAcceptance;
    use crate::reader_seal::derive_reader_keypair;

    /// What 64 `KeyPackage`s over a log of many entries may take.
    const MOST_BYTES: usize = 100 * 1024;

    fn packages(bundle: &[u8]) -> usize {
        let identity: IdentityBundle = serde_json::from_slice(bundle).unwrap();
        identity.key_package_bundles.len() + usize::from(identity.key_package_bundle.is_some())
    }

    /// A member leaf's bundle after `rounds` log entries, each authorizing one more device, with 14 `KeyPackage`s added
    /// under each, and the length of its credential.
    fn grown(rounds: u8) -> (Vec<u8>, usize) {
        let (_, _, mut bundle) = mimi_generate_identity_app_data("dev1".to_owned(), now()).unwrap();
        let leaf: [u8; 32] = serde_json::from_slice::<IdentityBundle>(&bundle)
            .unwrap()
            .public_key_bytes
            .clone()
            .try_into()
            .unwrap();
        let holder = derive_reader_keypair(&[5; 32], b"compact bundle test holder").unwrap();
        let uri = "mimi://lab.example/u/dev1".to_owned();
        let mut devices = vec![leaf];
        let (mut log, mut sealed) = create_member_log(
            "lab.example",
            "dev1",
            "2026-11-29T10:00:00Z",
            &devices,
            &uri,
            &[holder.public],
            &[],
        )
        .unwrap();
        let carrier = SigningKey::from_bytes(&[8; 32]);
        let mut credential = Vec::new();
        for round in 1..=rounds {
            devices.push(
                SigningKey::from_bytes(&[100 + round; 32])
                    .verifying_key()
                    .to_bytes(),
            );
            (log, sealed) = append_member_entry(
                &log,
                &sealed,
                &holder,
                &format!("2026-11-29T10:{round:02}:00Z"),
                &devices,
                std::slice::from_ref(&uri),
                &[holder.public],
                &[],
            )
            .unwrap();
            credential = log.credential().unwrap().encode().unwrap();
            let binding = CarrierBinding::sign(&carrier, b"lab", log.verified().scid(), &leaf);
            bundle = set_member_leaf(bundle, credential.clone(), vec![binding]).unwrap();
            (bundle, _) = mimi_add_member_key_packages(
                bundle,
                14,
                round == 1,
                now(),
                DidWebvhType::Suggested,
            )
            .unwrap();
        }
        (bundle, credential.len())
    }

    /// The most `KeyPackage`s a bundle holds, over a log that grew with them, stay under [`MOST_BYTES`].
    ///
    /// Revert check: keep each `KeyPackage` with its own credential, and the small form is many times larger.
    #[test]
    fn the_most_key_packages_over_a_growing_log_stay_small() {
        let (bundle, credential) = grown(11);
        assert_eq!(packages(&bundle), MAX_KEY_PACKAGES_HELD);
        let compacted = compact(&bundle).unwrap();
        assert_eq!(expand(&compacted).unwrap(), bundle);
        assert!(
            compacted.len() < MOST_BYTES,
            "{} bytes for a bundle of {} and a credential of {credential}",
            compacted.len(),
            bundle.len()
        );
    }

    /// Two versions of one log differ in their first bytes, the length of what follows, and share the rest.
    #[test]
    fn an_earlier_credential_is_kept_by_what_it_shares_with_the_newest() {
        let (bundle, credential) = grown(3);
        let compacted = compact(&bundle).unwrap();
        let small: Small<'_> = postcard::from_bytes(&compacted[1 + DIGEST..]).unwrap();
        assert_eq!(small.newest.len(), credential);
        let logs: Vec<_> = small
            .others
            .iter()
            .filter(|other| other.len > 1000)
            .collect();
        assert_eq!(logs.len(), 2, "the two earlier versions of the log");
        for other in logs {
            assert!(other.head.len() + other.tail.len() <= 2 * HEAD);
        }
    }

    /// A bundle keeps its small form's promise through its life: with a last-resort `KeyPackage`, and after a join used
    /// one of its `KeyPackage`s. In the bundle that came back, the one a join uses opens its Welcome, and the member
    /// reads.
    #[test]
    fn a_key_package_that_came_back_opens_its_welcome() {
        fn keep(
            _: u16,
            before: Option<&[u8]>,
            _: &[Change<'_>],
        ) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(before.map(<[u8]>::to_vec))
        }
        let (_, founder, _, _) = member_named("ana", &SigningKey::from_bytes(&[8; 32]));
        let room =
            mimi_create_member_group("room".to_owned(), founder.clone(), DidWebvhType::Suggested)
                .unwrap();
        let (_, joiner, _, _) = member_named("ben", &SigningKey::from_bytes(&[9; 32]));
        let (joiner, added) =
            mimi_add_member_key_packages(joiner, 3, true, now(), DidWebvhType::Suggested).unwrap();
        let mut pending = mimi_commit_app_data_pending(
            room.clone(),
            founder.clone(),
            vec![added[1].clone()],
            Vec::new(),
            Vec::new(),
            &keep,
            Vec::new(),
        )
        .unwrap();
        let welcome = pending.welcome().unwrap().to_vec();
        pending.bind_submission(b"submission").unwrap();
        let acceptance = CommitAcceptance::new(
            pending.group_id(),
            pending.predecessor_epoch(),
            pending.commit(),
            b"submission",
        );
        let founder_state = pending
            .confirm(&room, &acceptance)
            .unwrap()
            .into_bytes()
            .to_vec();

        let back = expand(&compact(&joiner).unwrap()).unwrap();
        let prepared =
            prepare_welcome_retirement(welcome, back.clone(), Vec::new(), String::new()).unwrap();
        let (state, after) = complete_welcome(prepared).expect("the KeyPackage opens its Welcome");
        let (_, sent) = encrypt_message(founder_state, founder, b"hello".to_vec()).unwrap();
        let (_, read, _) = decrypt_message(state, back.clone(), sent).unwrap();
        assert_eq!(read, b"hello");

        assert_eq!(packages(&after), packages(&back) - 1, "the join used one");
        assert_eq!(expand(&compact(&after).unwrap()).unwrap(), after);
    }
}
