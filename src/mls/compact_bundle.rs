//! A small form of an identity bundle, for a caller that keeps it somewhere size matters.
//!
//! An [`IdentityBundle`] can hold many published `KeyPackage`s. Its JSON writes each byte as a number, keeps each
//! `KeyPackage` a second time in the storage map, and repeats the leaf's credential in every one of them. A `did_webvh`
//! credential carries its whole log, so the bundle grows with the log times the number of `KeyPackage`s. The small form
//! keeps each `KeyPackage` once, as its MLS bytes, and each different credential once.
//!
//! [`compact`] reads its own result back and compares it with the bundle byte for byte, so what it returns is known to
//! give the same bundle again; a bundle it cannot write that way is refused, and the caller keeps the form it has. The
//! small form names the SHA-256 of itself and the bundle, and [`expand`] refuses one changed anywhere. It holds the
//! same private keys as the bundle and needs the same protection.

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{KeyPackage, KeyPackageBundle, KeyPackageIn, ProtocolVersion};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::HpkePrivateKey;
use openmls_traits::OpenMlsProvider as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::{zeroizing_json, IdentityBundle};

/// The first byte of the small form: which layout follows.
const VERSION: u8 = 1;

/// How far into a credential the bytes it shares with the newest one may begin, in either of them: a credential opens
/// with the length of what follows, which differs between two versions of one log, and takes up to this many bytes.
const HEAD: usize = 8;

/// The length of the digest after the version byte: the SHA-256 of what follows it and of the bundle.
const DIGEST: usize = 32;

/// What follows the digest, in postcard. Every byte string is borrowed from the input, so no length in it sizes
/// an allocation.
#[derive(Serialize, Deserialize)]
struct Small<'a> {
    /// The longest credential in the bundle; empty when none holds one.
    #[serde(borrow)]
    newest: &'a [u8],
    /// The other credentials, each by what it shares with `newest`.
    #[serde(borrow)]
    others: Vec<Other<'a>>,
    /// The bundle's `KeyPackage`s in their order.
    #[serde(borrow)]
    packages: Vec<Package<'a>>,
    /// Whether the first of `packages` is the bundle's `key_package_bundle` and not one of its `key_package_bundles`.
    first_is_single: bool,
    /// The credential of the bundle's member leaf, when it has one.
    member: Option<u32>,
    /// The bundle's JSON without its `KeyPackage`s, their copies in the storage map, and its member's credential.
    #[serde(borrow)]
    rest: &'a [u8],
}

/// A credential written as `head`, then `len` bytes of the newest one from `at`, then `tail`.
#[derive(Serialize, Deserialize)]
struct Other<'a> {
    #[serde(borrow)]
    head: &'a [u8],
    at: u32,
    len: u32,
    #[serde(borrow)]
    tail: &'a [u8],
}

/// A `KeyPackage` and its private keys: its MLS bytes are `before`, the credential, `after`.
#[derive(Serialize, Deserialize)]
struct Package<'a> {
    #[serde(borrow)]
    before: &'a [u8],
    /// The credential by number: 0 the newest, then `others` in their order.
    credential: u32,
    #[serde(borrow)]
    after: &'a [u8],
    #[serde(borrow)]
    init_key: &'a [u8],
    #[serde(borrow)]
    encryption_key: &'a [u8],
    /// Whether the storage map holds its copy.
    stored: bool,
}

/// A [`KeyPackageBundle`] as its own serialization lays it out, to reach its private keys.
#[derive(Serialize, Deserialize)]
struct Parts {
    key_package: KeyPackage,
    private_init_key: HpkePrivateKey,
    private_encryption_key: EncryptionKey,
}

#[derive(Serialize, Deserialize)]
struct EncryptionKey {
    key: HpkePrivateKey,
}

/// A bundle's `KeyPackage` taken apart, before it is written.
struct Taken {
    bytes: Vec<u8>,
    /// Where its credential begins in `bytes`, and how long it is.
    at: usize,
    len: usize,
    parts: Parts,
    stored: bool,
}

/// The `KeyPackage`'s entry in the provider's storage: the key it is found under by its reference, and its value.
fn storage_entry(
    bundle: &KeyPackageBundle,
    provider: &OpenMlsRustCrypto,
) -> anyhow::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    Ok((
        super::groups::kp_storage_key(bundle.key_package(), provider)?,
        zeroizing_json(bundle)?,
    ))
}

/// `credential` by what it shares with `newest`: the longest run that begins within [`HEAD`] bytes of both.
fn shared_with<'a>(newest: &[u8], credential: &'a [u8]) -> anyhow::Result<Other<'a>> {
    let mut best = (0, 0, 0);
    for head in 0..=HEAD.min(credential.len()) {
        for at in 0..=HEAD.min(newest.len()) {
            let len = credential[head..]
                .iter()
                .zip(&newest[at..])
                .take_while(|(a, b)| a == b)
                .count();
            if len > best.2 {
                best = (head, at, len);
            }
        }
    }
    let (head, at, len) = best;
    Ok(Other {
        head: &credential[..head],
        at: u32::try_from(at)?,
        len: u32::try_from(len)?,
        tail: &credential[head + len..],
    })
}

/// Take the `KeyPackage`s out of `identity`, the single one first, and their copies out of its storage map.
fn take_apart(
    identity: &mut IdentityBundle,
    provider: &OpenMlsRustCrypto,
) -> anyhow::Result<Vec<Taken>> {
    let held: Vec<KeyPackageBundle> = identity
        .key_package_bundle
        .take()
        .into_iter()
        .chain(std::mem::take(&mut identity.key_package_bundles))
        .collect();
    let mut taken = Vec::with_capacity(held.len());
    for bundle in &held {
        let (key, value) = storage_entry(bundle, provider)?;
        let copy = identity
            .storage_map
            .iter()
            .position(|(k, v)| *k == key && *v == *value);
        if let Some(copy) = copy {
            let (_, mut copied) = identity.storage_map.swap_remove(copy);
            zeroize::Zeroize::zeroize(&mut copied);
        }
        let bytes = bundle.key_package().tls_serialize_detached()?;
        let credential = bundle
            .key_package()
            .leaf_node()
            .credential()
            .serialized_content();
        let at = bytes
            .windows(credential.len().max(1))
            .position(|window| window == credential)
            .unwrap_or(0);
        let len = if at == 0 { 0 } else { credential.len() };
        taken.push(Taken {
            bytes,
            at,
            len,
            parts: serde_json::from_slice(&value)?,
            stored: copy.is_some(),
        });
    }
    Ok(taken)
}

/// The small form of `bundle_bytes`, an identity bundle. It holds the bundle's private keys.
///
/// Refused when the bundle does not read, and when the small form read back is not exactly `bundle_bytes`: the caller
/// then keeps the bundle as it is.
pub fn compact(bundle_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut identity: IdentityBundle = serde_json::from_slice(bundle_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid bundle: {e:?}"))?;
    let provider = OpenMlsRustCrypto::default();
    let first_is_single = identity.key_package_bundle.is_some();
    let taken = take_apart(&mut identity, &provider)?;
    let member = identity
        .member
        .as_mut()
        .map(|member| std::mem::take(&mut member.credential));

    // Each different credential once, the longest first: a later version of one log holds the earlier ones' bytes.
    let mut credentials: Vec<&[u8]> = taken
        .iter()
        .map(|package| &package.bytes[package.at..package.at + package.len])
        .chain(member.as_deref())
        .collect();
    credentials.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    credentials.dedup();
    let number = |credential: &[u8]| -> anyhow::Result<u32> {
        let at = credentials
            .iter()
            .position(|known| *known == credential)
            .ok_or_else(|| anyhow::anyhow!("a credential of the bundle was not collected"))?;
        Ok(u32::try_from(at)?)
    };
    let newest = credentials.first().copied().unwrap_or_default();
    let rest = zeroizing_json(&identity)?;
    let small = Small {
        newest,
        others: credentials
            .iter()
            .skip(1)
            .map(|credential| shared_with(newest, credential))
            .collect::<anyhow::Result<_>>()?,
        packages: taken
            .iter()
            .map(|package| {
                let end = package.at + package.len;
                Ok(Package {
                    before: &package.bytes[..package.at],
                    credential: number(&package.bytes[package.at..end])?,
                    after: &package.bytes[end..],
                    init_key: &package.parts.private_init_key,
                    encryption_key: &package.parts.private_encryption_key.key,
                    stored: package.stored,
                })
            })
            .collect::<anyhow::Result<_>>()?,
        first_is_single,
        member: member.as_deref().map(number).transpose()?,
        rest: &rest,
    };

    // Written into one buffer that is wiped, never grown: the small form is no longer than the bundle, or is refused.
    let mut buffer = Zeroizing::new(vec![0; bundle_bytes.len()]);
    let body = buffer
        .get_mut(1 + DIGEST..)
        .ok_or_else(|| anyhow::anyhow!("a bundle this short has no small form"))?;
    let written = postcard::to_slice(&small, body)
        .map_err(|e| anyhow::anyhow!("the small form is not smaller than the bundle: {e}"))?
        .len();
    let digest = digest_of(&buffer[1 + DIGEST..][..written], bundle_bytes);
    buffer[0] = VERSION;
    buffer[1..=DIGEST].copy_from_slice(&digest);
    let compacted = &buffer[..1 + DIGEST + written];
    anyhow::ensure!(
        *expand_wiped(compacted)? == *bundle_bytes,
        "the small form does not give the same bundle back"
    );
    Ok(compacted.to_vec())
}

/// The digest a small form names: of its `body`, which is everything after the digest, and of the bundle it gives.
fn digest_of(body: &[u8], bundle: &[u8]) -> [u8; DIGEST] {
    Sha256::new()
        .chain_update(Sha256::digest(body))
        .chain_update(Sha256::digest(bundle))
        .finalize()
        .into()
}

/// The identity bundle `compacted`, a small form [`compact`] wrote, holds.
///
/// Refused, with nothing returned, for another version, bytes that do not read or are left over, a credential or a
/// shared run that is not there, a `KeyPackage` whose own signature does not verify, two `KeyPackage`s with one
/// reference, and any other change to what [`compact`] wrote. The lifetime of a `KeyPackage` is not judged: a bundle
/// holds one until it is dropped.
pub fn expand(compacted: &[u8]) -> anyhow::Result<Vec<u8>> {
    Ok(expand_wiped(compacted)?.to_vec())
}

fn expand_wiped(compacted: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let (version, body) = compacted
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("an empty small form"))?;
    anyhow::ensure!(
        *version == VERSION,
        "a small form of version {version}, which this build does not read"
    );
    let (digest, body) = body
        .split_at_checked(DIGEST)
        .ok_or_else(|| anyhow::anyhow!("a small form that ends in its digest"))?;
    let (small, left): (Small<'_>, &[u8]) = postcard::take_from_bytes(body)
        .map_err(|e| anyhow::anyhow!("the small form does not read: {e}"))?;
    anyhow::ensure!(left.is_empty(), "bytes follow the small form");

    // Every credential but the newest is a KeyPackage's or the member's. Each is put together only when one asks for
    // it, so what is held at once is never more than one credential beside the input.
    anyhow::ensure!(
        small.others.len() <= small.packages.len(),
        "the small form holds more credentials than KeyPackages to carry them"
    );
    let credential = |number: u32| -> anyhow::Result<Vec<u8>> {
        let Some(before) = usize::try_from(number)?.checked_sub(1) else {
            return Ok(small.newest.to_vec());
        };
        let other = small
            .others
            .get(before)
            .ok_or_else(|| anyhow::anyhow!("a credential the small form does not hold"))?;
        let at = usize::try_from(other.at)?;
        let shared = at
            .checked_add(usize::try_from(other.len)?)
            .and_then(|end| small.newest.get(at..end))
            .ok_or_else(|| anyhow::anyhow!("a credential shares more than the newest one holds"))?;
        Ok([other.head, shared, other.tail].concat())
    };

    let mut identity: IdentityBundle = serde_json::from_slice(small.rest)
        .map_err(|e| anyhow::anyhow!("the rest of the bundle does not read: {e}"))?;
    anyhow::ensure!(
        identity.key_package_bundle.is_none() && identity.key_package_bundles.is_empty(),
        "the rest of the bundle holds KeyPackages"
    );
    match (&mut identity.member, small.member) {
        (Some(member), Some(number)) if member.credential.is_empty() => {
            member.credential = credential(number)?;
        }
        (None, None) => {}
        _ => anyhow::bail!("the member's credential and the rest of the bundle disagree"),
    }

    let provider = OpenMlsRustCrypto::default();
    let mut seen = std::collections::BTreeSet::new();
    let mut bundles = Vec::new();
    for package in &small.packages {
        let bytes = [
            package.before,
            &credential(package.credential)?,
            package.after,
        ]
        .concat();
        super::check_wire_size(&bytes, "KeyPackage")?;
        let key_package = KeyPackageIn::tls_deserialize_exact(&bytes)?
            .validate_with_lifetime_policy(
                provider.crypto(),
                ProtocolVersion::Mls10,
                openmls::group::LeafNodeLifetimePolicy::Skip,
            )?;
        let bundle: KeyPackageBundle = serde_json::from_slice(&zeroizing_json(&Parts {
            key_package,
            private_init_key: package.init_key.into(),
            private_encryption_key: EncryptionKey {
                key: package.encryption_key.into(),
            },
        })?)?;
        let (key, value) = storage_entry(&bundle, &provider)?;
        anyhow::ensure!(
            seen.insert(key.clone()),
            "two KeyPackages of the small form have one reference"
        );
        if package.stored {
            identity.storage_map.push((key, value.to_vec()));
        }
        bundles.push(bundle);
    }
    if small.first_is_single {
        anyhow::ensure!(
            !bundles.is_empty(),
            "the small form names a first KeyPackage and holds none"
        );
        identity.key_package_bundle = Some(bundles.remove(0));
    }
    identity.key_package_bundles = bundles;
    let bundle = zeroizing_json(&identity)?;
    anyhow::ensure!(
        digest_of(body, &bundle) == *digest,
        "the small form is not the one written for this bundle"
    );
    Ok(bundle)
}

#[cfg(test)]
#[path = "compact_bundle_tests.rs"]
mod tests;
