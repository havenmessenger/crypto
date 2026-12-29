//! Sealing one file as MIMI content carries it: an external part (draft-ietf-mimi-content §4.5), whose bytes are stored
//! somewhere anybody may fetch them from, and whose key travels in the message alone.
//!
//! The whole file is one AEAD message under a key made for it, and the part's `contentHash` is taken over the bytes as
//! they are stored, the sealed ones. A reader checks that hash first and opens after. [`crate::sealed_parts`] is another
//! construction for the same purpose, for a store whose readers know it; no field of an external part can describe it.
//!
//! What the caller owes:
//! - It bounds a file's length before it seals or opens one: a file is held whole in memory, and nothing of it is known
//!   to be right before all of it is there.
//! - What a part says beside its key (its URL, type, name and size) is its sender's word, and nothing here looks at it.
//! - A part that is not sealed at all ([`Refusal::NotSealed`]) is a link to something public, not a private file.

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::Aes128Gcm;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::suite_policy::{external_part_suite, external_part_suite_from_iana, ExternalPartSuite};

/// Bytes a sealed file is longer than the file: the AEAD's tag.
pub const OVERHEAD: usize = 16;
/// The number of SHA-256 in the IANA Named Information Hash Algorithm Registry, which `hashAlg` is read from.
pub const SHA_256: u8 = 1;
/// The `hashAlg` of a part that gives no hash.
const NO_HASH: u8 = 0;

/// A sealed file: the bytes to store, and what the external part that names them carries.
pub struct Sealed {
    pub stored: Vec<u8>,
    /// `encAlg`: the number of the AEAD in the IANA registry.
    pub enc_alg: u16,
    pub key: Zeroizing<Vec<u8>>,
    pub nonce: Vec<u8>,
    /// `hashAlg`, always [`SHA_256`].
    pub hash_alg: u8,
    /// The hash of `stored`.
    pub content_hash: Vec<u8>,
}

impl std::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealed")
            .field("stored", &self.stored.len())
            .field("enc_alg", &self.enc_alg)
            .finish_non_exhaustive()
    }
}

/// What a received external part says about opening the bytes it names, as its fields carry it.
#[derive(Clone, Copy)]
pub struct Opening<'a> {
    pub enc_alg: u16,
    pub key: &'a [u8],
    pub nonce: &'a [u8],
    pub aad: &'a [u8],
    pub hash_alg: u8,
    pub content_hash: &'a [u8],
}

/// Why the bytes a part names were not opened. None of them says anything of the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Refusal {
    #[error("the part is not sealed: its content is public")]
    NotSealed,
    #[error("the part is sealed under algorithm {0}, which this build does not open")]
    UnknownAlgorithm(u16),
    #[error("the part's hash is of algorithm {0}, which this build does not compute")]
    UnknownHash(u8),
    #[error("the part's key or nonce is not as long as its algorithm's")]
    WrongLength,
    #[error("the stored bytes are not the ones the part names")]
    OtherBytes,
    #[error("the stored bytes do not open with the part's key")]
    DoesNotOpen,
}

/// Seal `file` under a fresh key and nonce, with the algorithm new parts are sealed under
/// ([`crate::suite_policy::external_part_suite`]) and no associated data, the draft's default.
///
/// # Errors
/// When the file is longer than the algorithm can seal.
pub fn seal(file: Vec<u8>) -> anyhow::Result<Sealed> {
    let suite = external_part_suite();
    let mut key = Zeroizing::new(vec![0; suite.key_len()]);
    let mut nonce = vec![0; suite.nonce_len()];
    rand::rngs::OsRng.fill_bytes(&mut key);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    seal_with(suite, file, key, nonce)
}

fn seal_with(
    suite: ExternalPartSuite,
    file: Vec<u8>,
    key: Zeroizing<Vec<u8>>,
    nonce: Vec<u8>,
) -> anyhow::Result<Sealed> {
    let mut stored = file;
    match suite {
        ExternalPartSuite::Aes128Gcm => Aes128Gcm::new_from_slice(&key)
            .map_err(|_| anyhow::anyhow!("external_part: the key has the wrong length"))?
            .encrypt_in_place(GenericArray::from_slice(&nonce), &[], &mut stored)
            .map_err(|_| anyhow::anyhow!("external_part: the file is too long to seal"))?,
    }
    let content_hash = Sha256::digest(&stored).to_vec();
    Ok(Sealed {
        stored,
        enc_alg: suite.iana(),
        key,
        nonce,
        hash_alg: SHA_256,
        content_hash,
    })
}

/// Open `stored`, the bytes fetched for the part `opening` is read from: its hash first, when it gives one, then the seal.
///
/// # Errors
/// A [`Refusal`]; no byte of the file is returned then.
pub fn open(opening: &Opening<'_>, stored: Vec<u8>) -> Result<Vec<u8>, Refusal> {
    if opening.enc_alg == 0 {
        return Err(Refusal::NotSealed);
    }
    let suite = external_part_suite_from_iana(opening.enc_alg)
        .ok_or(Refusal::UnknownAlgorithm(opening.enc_alg))?;
    if opening.key.len() != suite.key_len() || opening.nonce.len() != suite.nonce_len() {
        return Err(Refusal::WrongLength);
    }
    match opening.hash_alg {
        NO_HASH => {}
        SHA_256 => {
            if Sha256::digest(&stored).as_slice() != opening.content_hash {
                return Err(Refusal::OtherBytes);
            }
        }
        other => return Err(Refusal::UnknownHash(other)),
    }
    let mut file = Zeroizing::new(stored);
    match suite {
        ExternalPartSuite::Aes128Gcm => Aes128Gcm::new_from_slice(opening.key)
            .map_err(|_| Refusal::WrongLength)?
            .decrypt_in_place(
                GenericArray::from_slice(opening.nonce),
                opening.aad,
                &mut *file,
            )
            .map_err(|_| Refusal::DoesNotOpen)?,
    }
    Ok(std::mem::take(&mut *file))
}

#[cfg(test)]
#[path = "external_part_tests.rs"]
mod tests;
