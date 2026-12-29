//! One file sealed as MIMI content carries it: opened from bytes another library sealed, and refused when anything about
//! it is not as its part says.

use super::{open, seal, Opening, Refusal, Sealed, OVERHEAD, SHA_256};

const FILE: &[u8] = b"the plan, as another provider sealed it";
/// The key and nonce of the draft's own example of an attachment (draft-ietf-mimi-content §5.9).
const KEY: &str = "21399320958a6f4c745dde670d95e0d8";
const NONCE: &str = "c86cf2c33f21527d1dd76f5b";
/// [`FILE`] sealed with them by Python's `cryptography` (OpenSSL), and the SHA-256 of that.
const STORED: &str = "8ea589710463f31fa63ee5792f31bf0e5f8072903f73ebc2e474c34d7ecc497b02c4c5440d8e28ec22c689d4837ddeef506a6023e73588";
const HASH: &str = "37d83ebee452698cef40acd9d6d3fa529a24a715430fdf25387d1154103ca180";
/// The same with the associated data `room`.
const STORED_WITH_AAD: &str = "8ea589710463f31fa63ee5792f31bf0e5f8072903f73ebc2e474c34d7ecc497b02c4c5440d8e28978b35f25952b29ef38225d4738b8e42";

fn bytes(hex: &str) -> Vec<u8> {
    hex::decode(hex).unwrap()
}

fn opening(sealed: &Sealed) -> Opening<'_> {
    Opening {
        enc_alg: sealed.enc_alg,
        key: &sealed.key,
        nonce: &sealed.nonce,
        aad: &[],
        hash_alg: sealed.hash_alg,
        content_hash: &sealed.content_hash,
    }
}

/// Revert check: seal under another algorithm than the draft makes every client implement, or hash the file instead of
/// what is stored, and no other provider opens it (PLANT-NOT-THE-DRAFTS-SEAL).
#[test]
fn what_another_library_sealed_opens_and_seals_to_the_same_bytes() {
    let (key, nonce, hash) = (bytes(KEY), bytes(NONCE), bytes(HASH));
    let theirs = Opening {
        enc_alg: 1,
        key: &key,
        nonce: &nonce,
        aad: &[],
        hash_alg: SHA_256,
        content_hash: &hash,
    };
    assert_eq!(open(&theirs, bytes(STORED)).as_deref(), Ok(FILE));
    let ours = super::seal_with(
        crate::suite_policy::external_part_suite(),
        FILE.to_vec(),
        zeroize::Zeroizing::new(key.clone()),
        nonce.clone(),
    )
    .unwrap();
    assert_eq!(
        (
            ours.enc_alg,
            hex::encode(&ours.stored),
            hex::encode(&ours.content_hash)
        ),
        (1, STORED.to_owned(), HASH.to_owned()),
        "PLANT-NOT-THE-DRAFTS-SEAL"
    );
    let bound = Opening {
        aad: b"room",
        hash_alg: 0,
        content_hash: &[],
        ..theirs
    };
    assert_eq!(
        open(&bound, bytes(STORED_WITH_AAD)).as_deref(),
        Ok(FILE),
        "PLANT-AAD-IGNORED: what the sender bound it to counts"
    );
    assert_eq!(open(&bound, bytes(STORED)), Err(Refusal::DoesNotOpen));
}

/// Revert check: seal two files under one key and nonce, and AES-GCM no longer keeps either
/// (PLANT-ONE-KEY-FOR-TWO-FILES).
#[test]
fn every_file_has_a_key_and_a_nonce_of_its_own() {
    let (one, two) = (seal(FILE.to_vec()).unwrap(), seal(FILE.to_vec()).unwrap());
    assert!(
        one.key != two.key && one.nonce != two.nonce && one.stored != two.stored,
        "PLANT-ONE-KEY-FOR-TWO-FILES"
    );
    assert_eq!((one.key.len(), one.nonce.len()), (16, 12));
    assert_eq!(one.stored.len(), FILE.len() + OVERHEAD);
    assert_eq!(
        open(&opening(&one), one.stored.clone()).as_deref(),
        Ok(FILE)
    );
    let empty = seal(Vec::new()).unwrap();
    assert_eq!(
        open(&opening(&empty), empty.stored.clone()).as_deref(),
        Ok(&[][..])
    );
    assert!(
        !format!("{one:?}").contains(&hex::encode(&*one.key)),
        "no key is printed"
    );
}

/// Revert check: open without looking at the hash, and other bytes read as a wrong key (PLANT-HASH-UNCHECKED).
#[test]
fn bytes_or_a_part_that_are_not_as_sent_are_refused_by_what_is_wrong() {
    let sealed = seal(FILE.to_vec()).unwrap();
    let part = opening(&sealed);
    let mut changed = sealed.stored.clone();
    changed[0] ^= 1;
    assert_eq!(
        open(&part, changed.clone()),
        Err(Refusal::OtherBytes),
        "PLANT-HASH-UNCHECKED"
    );
    let unhashed = Opening {
        hash_alg: 0,
        content_hash: &[],
        ..part
    };
    assert_eq!(
        open(&unhashed, changed),
        Err(Refusal::DoesNotOpen),
        "the seal holds by itself"
    );
    let cut = sealed.stored[..sealed.stored.len() - 1].to_vec();
    assert_eq!(open(&unhashed, cut), Err(Refusal::DoesNotOpen));
    assert_eq!(open(&unhashed, Vec::new()), Err(Refusal::DoesNotOpen));
    let stored = || sealed.stored.clone();
    assert_eq!(
        open(
            &Opening {
                key: &[0; 16],
                ..part
            },
            stored()
        ),
        Err(Refusal::DoesNotOpen)
    );
    assert_eq!(
        open(
            &Opening {
                key: &[0; 32],
                ..part
            },
            stored()
        ),
        Err(Refusal::WrongLength)
    );
    assert_eq!(
        open(
            &Opening {
                nonce: &[0; 8],
                ..part
            },
            stored()
        ),
        Err(Refusal::WrongLength)
    );
    assert_eq!(
        open(&Opening { enc_alg: 2, ..part }, stored()),
        Err(Refusal::UnknownAlgorithm(2))
    );
    assert_eq!(
        open(
            &Opening {
                hash_alg: 7,
                ..part
            },
            stored()
        ),
        Err(Refusal::UnknownHash(7))
    );
    assert_eq!(
        open(
            &Opening {
                enc_alg: 0,
                key: &[],
                nonce: &[],
                ..part
            },
            stored()
        ),
        Err(Refusal::NotSealed),
        "PLANT-PUBLIC-AS-PRIVATE: what is not sealed is never handed on as a private file"
    );
}
