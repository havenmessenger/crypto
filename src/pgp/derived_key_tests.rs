//! `pgp_derive_deterministic` against fixed values. The seed is all a person keeps of a lost key, so the key it gives is
//! part of the format: a build that draws its random bytes in another order gives another key, and two derivations by
//! that build would still agree with each other.
//!
//! The fingerprints were computed without this crate and without an OpenPGP library, from the definitions: the ChaCha20
//! key stream of the seed; 24 bytes for the lock of the primary key, 32 for its Ed25519 secret, 24 and 32 again for the
//! X25519 subkey; and the version 4 fingerprint of RFC 4880 section 12.2, which covers the algorithm, the creation time
//! and the public key. The kept files are described in `tests/vectors/derived_pgp/PROVENANCE`.

use super::*;

struct DerivedKey {
    seed_hex: &'static str,
    name: &'static str,
    email: &'static str,
    created_at: i64,
    /// Of the primary key, then of the subkey.
    fingerprints: [&'static str; 2],
    /// The secret key as it was once derived and locked, a message once encrypted to it, and one it once signed.
    kept_secret: &'static str,
    kept_mail: &'static str,
    kept_signed: &'static str,
}

const KEPT_PASSPHRASE: &str = "a passphrase for this test";

const VECTORS: [DerivedKey; 2] = [
    DerivedKey {
        seed_hex: "cc12ef450abb5ee78c952c384d35ccd3a60d1f03186bcd52ed135e01a8601612",
        name: "alice",
        email: "alice@example.org",
        created_at: 1_700_000_000,
        fingerprints: [
            "704f5f17ab63ee41ebc2d255b315e6ceea44d1e3",
            "7ffcbdd8f10d3da5dd042ac79724f5b9c428116c",
        ],
        kept_secret: include_str!("../../tests/vectors/derived_pgp/alice.secret.asc"),
        kept_mail: include_str!("../../tests/vectors/derived_pgp/alice.mail.asc"),
        kept_signed: include_str!("../../tests/vectors/derived_pgp/alice.signed.asc"),
    },
    DerivedKey {
        seed_hex: "573dd0a43bf7cb895c8f9f686742e45c0751a8989a54a0699b93e941abddfb78",
        name: "bob",
        email: "bob@example.org",
        created_at: 1_767_225_600,
        fingerprints: [
            "5dab85ceb981d4e99b93f9c80e50ee2a0a84ad70",
            "85c61bde14e7867bdb36807a8f3067219e39ef46",
        ],
        kept_secret: include_str!("../../tests/vectors/derived_pgp/bob.secret.asc"),
        kept_mail: include_str!("../../tests/vectors/derived_pgp/bob.mail.asc"),
        kept_signed: include_str!("../../tests/vectors/derived_pgp/bob.signed.asc"),
    },
];

impl DerivedKey {
    fn derive(&self, passphrase: &str) -> (String, String) {
        pgp_derive_deterministic(
            self.name.into(),
            self.email.into(),
            passphrase.into(),
            "ecc".into(),
            self.seed_hex.into(),
            self.created_at,
        )
        .unwrap()
    }
}

fn assert_fingerprints(public_armored: &str, vector: &DerivedKey) {
    let keys = parse_public_keys(public_armored);
    assert_eq!(keys.len(), 1);
    assert_eq!(
        hex::encode(keys[0].fingerprint().as_bytes()),
        vector.fingerprints[0]
    );
    assert_eq!(keys[0].public_subkeys.len(), 1);
    assert_eq!(
        hex::encode(keys[0].public_subkeys[0].fingerprint().as_bytes()),
        vector.fingerprints[1]
    );
}

/// The passphrase locks the secret half and has no part in the key.
#[test]
fn a_seed_derives_the_fixed_primary_key_and_subkey() {
    for vector in &VECTORS {
        for passphrase in [KEPT_PASSPHRASE, "another passphrase"] {
            let (public, _) = vector.derive(passphrase);
            assert_fingerprints(&public, vector);
        }
    }
}

/// A key derived now is the one derived before in its secret half too.
#[test]
fn a_key_derived_again_opens_a_message_kept_from_before() {
    for vector in &VECTORS {
        let (_, secret) = vector.derive("another passphrase");
        assert_eq!(
            pgp_decrypt_unauthenticated_impl(
                vector.kept_mail.into(),
                secret,
                "another passphrase".into()
            )
            .unwrap(),
            "Written before."
        );
    }
}

#[test]
fn a_kept_secret_key_opens_with_its_passphrase() {
    for vector in &VECTORS {
        assert_eq!(
            pgp_decrypt_unauthenticated_impl(
                vector.kept_mail.into(),
                vector.kept_secret.into(),
                KEPT_PASSPHRASE.into()
            )
            .unwrap(),
            "Written before."
        );
    }
}

#[test]
fn a_kept_signature_is_the_derived_keys() {
    let (alice, _) = VECTORS[0].derive(KEPT_PASSPHRASE);
    let (bob, _) = VECTORS[1].derive(KEPT_PASSPHRASE);
    assert!(pgp_verify(VECTORS[0].kept_signed.into(), alice.clone()).unwrap());
    assert!(pgp_verify(VECTORS[1].kept_signed.into(), bob).unwrap());
    assert!(!pgp_verify(VECTORS[1].kept_signed.into(), alice).unwrap());
}

#[test]
fn only_an_ecc_key_is_derived_from_a_seed() {
    let vector = &VECTORS[0];
    for algorithm in ["rsa2048", "rsa4096", "ECC", ""] {
        let refused = pgp_derive_deterministic(
            vector.name.into(),
            vector.email.into(),
            KEPT_PASSPHRASE.into(),
            algorithm.into(),
            vector.seed_hex.into(),
            vector.created_at,
        );
        assert!(refused.is_err(), "PLANT-DERIVE-ECC-ONLY: {algorithm:?}");
    }
}
