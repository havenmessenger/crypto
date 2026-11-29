//! A secret sealed to several holders: each holder opens it alone, under the context it was sealed for; a key that is
//! not a holder, another context, or one holder's copy presented as another's does not open it; an empty list, a
//! duplicate and an excluded key are refused before anything is sealed; and the encoding round-trips and refuses what
//! is malformed.

use super::*;
use crate::reader_seal::derive_reader_keypair;

fn holder(n: u8) -> ReaderKeyPair {
    derive_reader_keypair(&[n; KEY_LEN], b"holder test").unwrap()
}

const CONTEXT: &[u8] = b"next update key: scid-1, version 2";

#[test]
fn every_holder_opens_the_secret_alone() {
    let (a, b, c) = (holder(1), holder(2), holder(3));
    let sealed = seal_to_holders(
        b"the next key",
        &[a.public, b.public, c.public],
        &[],
        CONTEXT,
    )
    .unwrap();
    for h in [&a, &b, &c] {
        assert_eq!(sealed.open(h, CONTEXT).unwrap().as_slice(), b"the next key");
    }
    assert_eq!(sealed.holders(), vec![a.public, b.public, c.public]);
}

#[test]
fn a_key_that_is_not_a_holder_does_not_open_it() {
    let sealed = seal_to_holders(b"the next key", &[holder(1).public], &[], CONTEXT).unwrap();
    assert_eq!(
        sealed.open(&holder(2), CONTEXT),
        Err(HolderSealError::NotAHolder)
    );
}

#[test]
fn a_seal_opens_only_under_its_own_context() {
    let a = holder(1);
    let sealed = seal_to_holders(b"the next key", &[a.public], &[], CONTEXT).unwrap();
    assert_eq!(
        sealed.open(&a, b"next update key: scid-2, version 2"),
        Err(HolderSealError::Reader(ReaderSealError::Open)),
        "PLANT-HOLDER-CONTEXT: another log's context"
    );
}

#[test]
fn one_holders_copy_presented_as_anothers_does_not_open() {
    let (a, b) = (holder(1), holder(2));
    let sealed = seal_to_holders(b"the next key", &[a.public, b.public], &[], CONTEXT).unwrap();
    let mut bytes = sealed.to_bytes().unwrap();
    // Swap the two holders' public keys, leaving each copy where it was: b's key now heads a's copy.
    let (first, second) = (
        3,
        3 + KEY_LEN + KEY_LEN + 2 + sealed.copies[0].ciphertext.len(),
    );
    let a_key: Vec<u8> = bytes[first..first + KEY_LEN].to_vec();
    let b_key: Vec<u8> = bytes[second..second + KEY_LEN].to_vec();
    bytes[first..first + KEY_LEN].copy_from_slice(&b_key);
    bytes[second..second + KEY_LEN].copy_from_slice(&a_key);
    let swapped = SealedToHolders::from_bytes(&bytes).unwrap();
    assert_eq!(
        swapped.open(&b, CONTEXT),
        Err(HolderSealError::Reader(ReaderSealError::Open)),
        "PLANT-HOLDER-BINDING: a's copy under b's key"
    );
}

#[test]
fn an_excluded_key_is_never_a_holder() {
    let (seed, console) = (holder(1), holder(9));
    assert_eq!(
        seal_to_holders(
            b"the next key",
            &[seed.public, console.public],
            &[console.public],
            CONTEXT
        ),
        Err(HolderSealError::ExcludedHolder),
        "PLANT-HOLDER-EXCLUDED: the rotating console among the holders"
    );
    assert!(seal_to_holders(b"the next key", &[seed.public], &[console.public], CONTEXT).is_ok());
}

#[test]
fn an_empty_list_a_duplicate_or_a_bad_secret_is_refused() {
    let a = holder(1);
    assert_eq!(
        seal_to_holders(b"k", &[], &[], CONTEXT),
        Err(HolderSealError::Holders)
    );
    assert_eq!(
        seal_to_holders(b"k", &[a.public, a.public], &[], CONTEXT),
        Err(HolderSealError::DuplicateHolder)
    );
    assert_eq!(
        seal_to_holders(b"", &[a.public], &[], CONTEXT),
        Err(HolderSealError::Secret)
    );
    assert_eq!(
        seal_to_holders(&[0; MAX_SECRET_LEN + 1], &[a.public], &[], CONTEXT),
        Err(HolderSealError::Secret)
    );
    let many: Vec<ReaderPublicKey> = (0..=u8::try_from(MAX_HOLDERS).unwrap())
        .map(|n| holder(n).public)
        .collect();
    assert_eq!(
        seal_to_holders(b"k", &many, &[], CONTEXT),
        Err(HolderSealError::Holders)
    );
}

#[test]
fn the_encoding_round_trips_and_refuses_what_is_malformed() {
    let (a, b) = (holder(1), holder(2));
    let sealed = seal_to_holders(b"the next key", &[a.public, b.public], &[], CONTEXT).unwrap();
    let bytes = sealed.to_bytes().unwrap();
    let back = SealedToHolders::from_bytes(&bytes).unwrap();
    assert_eq!(back, sealed);
    assert_eq!(back.open(&b, CONTEXT).unwrap().as_slice(), b"the next key");

    let mut other_version = bytes.clone();
    other_version[0] = 2;
    assert_eq!(
        SealedToHolders::from_bytes(&other_version),
        Err(HolderSealError::Encoding)
    );
    assert_eq!(
        SealedToHolders::from_bytes(&bytes[..bytes.len() - 1]),
        Err(HolderSealError::Encoding)
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        SealedToHolders::from_bytes(&trailing),
        Err(HolderSealError::Encoding)
    );
    assert_eq!(
        SealedToHolders::from_bytes(&[VERSION, 0, 0]),
        Err(HolderSealError::Encoding),
        "no holder"
    );

    let mut duplicate = bytes;
    let second = 3 + KEY_LEN + KEY_LEN + 2 + sealed.copies[0].ciphertext.len();
    let first_key: Vec<u8> = duplicate[3..3 + KEY_LEN].to_vec();
    duplicate[second..second + KEY_LEN].copy_from_slice(&first_key);
    assert_eq!(
        SealedToHolders::from_bytes(&duplicate),
        Err(HolderSealError::DuplicateHolder)
    );
}

#[test]
fn two_seals_of_one_secret_differ() {
    let a = holder(1);
    let one = seal_to_holders(b"the next key", &[a.public], &[], CONTEXT).unwrap();
    let two = seal_to_holders(b"the next key", &[a.public], &[], CONTEXT).unwrap();
    assert_ne!(one.to_bytes().unwrap(), two.to_bytes().unwrap());
}
