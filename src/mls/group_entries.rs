//! Which storage entries belong to a group.
//!
//! openmls keeps a member's `KeyPackage`s, with their private keys, in the same storage as its groups. It looks a
//! `KeyPackage` up only to open a Welcome, and an operation on a group that exists never reads one. A `KeyPackage` is
//! the identity's, so it lives in the identity bundle, and a group's state holds what is the group's.
//!
//! [`group_entries`] is applied where the state of a new epoch is written: by a join, by another member's Commit and by
//! this member's own Commit once it is confirmed. An operation that moves no epoch leaves those entries as it read
//! them, and so does giving up a staged Commit: a caller that compares a state with an earlier copy of it finds only
//! what the operation changed.
//!
//! openmls's virtual clients keep the seed of a `KeyPackage` under a label of its own, `RetainedKeyPackageMaterial`, and
//! its private keys can be made again from that seed. Nothing here makes a virtual client's `KeyPackage`, so no state
//! holds such an entry; code that comes to make one has to leave that label out here too.

use zeroize::Zeroize;

/// The label openmls's storage puts before the key of a `KeyPackage` entry. No other label begins with it.
pub const KEY_PACKAGE_LABEL: &[u8] = b"KeyPackage";

/// Whether the entry under `key` is a `KeyPackage` with its private keys.
pub fn is_key_package_entry(key: &[u8]) -> bool {
    key.starts_with(KEY_PACKAGE_LABEL)
}

/// The entries of `storage` a group's state holds: all but the `KeyPackage`s. The values left out are wiped.
pub fn group_entries(
    storage: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    storage
        .into_iter()
        .filter_map(|(key, mut value)| {
            if is_key_package_entry(&key) {
                value.zeroize();
                return None;
            }
            Some((key, value))
        })
        .collect()
}

#[cfg(test)]
#[path = "group_entries_tests.rs"]
pub mod tests;
