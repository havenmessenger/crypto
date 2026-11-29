//! A member identity's did:webvh log, written through [`super::didwebvh_controller`]: portable from its first entry,
//! naming the member's one `mimi:` URI in `alsoKnownAs`, with pre-rotation from the start, and its next update key kept
//! only sealed to its holders ([`crate::holder_seal`]), never in the clear.
//!
//! [`create_member_log`] writes the first entry: the update key that signs it is drawn fresh and dropped, and the one
//! that may sign the next entry is drawn fresh, committed to by its hash, and sealed to the holders. [`append_member_entry`]
//! has a holder open that key, sign the next entry with it, and seal a fresh one in turn. A sealed key is bound to its
//! log's SCID and to the entry that commits to it, so it opens for no other log and no later entry.

use mls_didwebvh::PublicKey;
use zeroize::Zeroizing;

use super::didwebvh_controller::{ControllerError, DidLog, Parameters, UpdateKey};
use crate::holder_seal::{self, HolderSealError, SealedToHolders};
use crate::reader_seal::{ReaderKeyPair, ReaderPublicKey};

/// Why a member log entry was not written.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MemberLogError {
    /// The log's controller refused the entry.
    #[error(transparent)]
    Controller(#[from] ControllerError),
    /// The next update key could not be sealed to, or opened by, its holders.
    #[error(transparent)]
    Seal(#[from] HolderSealError),
    /// The sealed update key is not the one the log's head commits to.
    #[error("the sealed update key is not the one the log's head commits to")]
    WrongUpdateKey,
    /// Fresh randomness could not be drawn.
    #[error("randomness is not available")]
    Randomness,
}

/// The context a member log's next update key is sealed under: the SCID and the `versionId` of the entry that commits
/// to it.
fn next_key_context(scid: &str, version_id: &str) -> Vec<u8> {
    let mut context = b"did_webvh next update key\0".to_vec();
    context.extend_from_slice(scid.as_bytes());
    context.push(0);
    context.extend_from_slice(version_id.as_bytes());
    context
}

fn fresh_seed() -> Result<Zeroizing<[u8; 32]>, MemberLogError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(seed.as_mut_slice()).map_err(|_| MemberLogError::Randomness)?;
    Ok(seed)
}

/// The next key sealed to `holders` (none of them in `excluded`) under the context of `log`'s head.
fn seal_next(
    log: &DidLog,
    next: &[u8; 32],
    holders: &[ReaderPublicKey],
    excluded: &[ReaderPublicKey],
) -> Result<SealedToHolders, MemberLogError> {
    let context = next_key_context(log.verified().scid(), log.verified().head_version_id());
    Ok(holder_seal::seal_to_holders(
        next, holders, excluded, &context,
    )?)
}

/// A member's DID log: `did:webvh:<scid>:<domain>:<path>`, portable, its first DID document listing `devices` and
/// naming `mimi_uri` as its one `alsoKnownAs` entry, with pre-rotation from the first entry. The update key that signs
/// it is drawn fresh and not kept; the next one is drawn fresh, committed to by hash, and returned only sealed to
/// `holders`, none of which may be in `excluded`.
pub fn create_member_log(
    domain: &str,
    path: &str,
    version_time: &str,
    devices: &[PublicKey],
    mimi_uri: &str,
    holders: &[ReaderPublicKey],
    excluded: &[ReaderPublicKey],
) -> Result<(DidLog, SealedToHolders), MemberLogError> {
    let current = UpdateKey::from_seed(&*fresh_seed()?);
    let next = fresh_seed()?;
    let log = DidLog::create_also_known_as(
        domain,
        path,
        version_time,
        &Parameters {
            update_keys: Some(vec![current.multikey()]),
            next_key_hashes: Some(vec![UpdateKey::from_seed(&next).key_hash()]),
            portable: true,
        },
        &current,
        devices,
        &[mimi_uri.to_owned()],
    )?;
    let sealed = seal_next(&log, &next, holders, excluded)?;
    Ok((log, sealed))
}

/// `log` with one more entry listing `devices` and naming `also_known_as`, signed by the update key the head committed
/// to, which `holder` opens from `sealed`. The entry commits to a fresh next key, returned only sealed to `holders`,
/// none of which may be in `excluded`. Refused when the opened key is not the one the head commits to.
#[allow(clippy::too_many_arguments)]
pub fn append_member_entry(
    log: &DidLog,
    sealed: &SealedToHolders,
    holder: &ReaderKeyPair,
    version_time: &str,
    devices: &[PublicKey],
    also_known_as: &[String],
    holders: &[ReaderPublicKey],
    excluded: &[ReaderPublicKey],
) -> Result<(DidLog, SealedToHolders), MemberLogError> {
    let head = log.verified();
    let opened = sealed.open(
        holder,
        &next_key_context(head.scid(), head.head_version_id()),
    )?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        opened
            .as_slice()
            .try_into()
            .map_err(|_| MemberLogError::WrongUpdateKey)?,
    );
    let current = UpdateKey::from_seed(&seed);
    if !head.head_next_key_hashes().contains(&current.key_hash()) {
        return Err(MemberLogError::WrongUpdateKey);
    }
    let next = fresh_seed()?;
    let mut appended = log.clone();
    appended.append_with(
        version_time,
        &Parameters {
            update_keys: Some(vec![current.multikey()]),
            next_key_hashes: Some(vec![UpdateKey::from_seed(&next).key_hash()]),
            portable: false,
        },
        &current,
        devices,
        None,
        Some(also_known_as),
    )?;
    let sealed = seal_next(&appended, &next, holders, excluded)?;
    Ok((appended, sealed))
}

#[cfg(test)]
#[path = "did_webvh_log_tests.rs"]
mod tests;
