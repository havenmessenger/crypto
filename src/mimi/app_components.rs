//! The `app_components` component of draft-ietf-mls-extensions §5: in a GroupContext's app data dictionary, the list of
//! components every member must support; in a LeafNode's, the components that leaf supports.
//!
//! A GroupContext whose dictionary holds state for a component its `app_components` does not name is invalid, and so is
//! the GroupContext a new member receives in a Welcome; a leaf that does not list every component the group requires
//! cannot be in it. So a room founded here names every component it holds ([`room_components`]), and a leaf made for
//! an app data room lists the components of a MIMI room ([`MIMI_ROOM_COMPONENTS`]).

use openmls::prelude::{
    AppDataDictionary, AppDataDictionaryExtension, Extension, Extensions, LeafNode,
};

/// The `app_components` component (mls-extensions §7.5).
pub const APP_COMPONENTS: u16 = 0x0001;

/// The `safe_aad` component (mls-extensions §7.5), which an `app_components` list need not name.
pub const SAFE_AAD: u16 = 0x0002;

/// The components a leaf made for a MIMI room supports beside any its application names: `app_components` itself, the
/// participant list (0x0022), the room metadata (0x0023, draft-ietf-mimi-protocol §10), the operational policy
/// (0x0024), the roles list (0x0025) and the base room policy (0x0027): the state a MIMI hub founds a room with
/// (draft-ietf-mimi-room-policy) and the metadata a room may carry.
pub const MIMI_ROOM_COMPONENTS: [u16; 6] = [APP_COMPONENTS, 0x0022, 0x0023, 0x0024, 0x0025, 0x0027];

/// The `frank_aad` Safe AAD component (draft-ietf-mimi-protocol §5.4.1, §10.1): the franking tag a sender puts in the
/// authenticated data of a message in a room whose hub franks.
pub const FRANK_AAD: u16 = 0x0020;

/// The `franking_agent` GroupContext component (draft-ietf-mimi-protocol §5.4.1, §10.2): the key a room's hub franks
/// with.
pub const FRANKING_AGENT: u16 = 0x0021;

/// The franking components a leaf made for a MIMI room supports beside [`MIMI_ROOM_COMPONENTS`]. A room whose hub franks
/// requires both in its `app_components` and `frank_aad` in its `safe_aad`, and a leaf that does not list them cannot be
/// in it (mls-extensions §5). Rooms founded here name neither, since they hold no `franking_agent`.
pub const FRANKING_COMPONENTS: [u16; 2] = [FRANK_AAD, FRANKING_AGENT];

/// The GREASE values (RFC 9420 §13.5) a leaf's `app_components` list may carry, which every reader ignores
/// (mls-extensions §5.1).
const GREASE: [u16; 15] = [
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA,
];

/// `ids` as a leaf lists them: [`MIMI_ROOM_COMPONENTS`], [`FRANKING_COMPONENTS`] and `ids`, sorted, each once, then one
/// GREASE value.
pub fn leaf_components(ids: impl IntoIterator<Item = u16>) -> Vec<u16> {
    let mut listed: Vec<u16> = MIMI_ROOM_COMPONENTS
        .into_iter()
        .chain(FRANKING_COMPONENTS)
        .chain(ids)
        .collect();
    listed.sort_unstable();
    listed.dedup();
    listed.push(GREASE[usize::from(rand::random::<u8>()) % GREASE.len()]);
    listed
}

/// The `safe_aad` value a leaf made for a MIMI room carries: the Safe AAD components it supports, `frank_aad` alone.
pub fn leaf_safe_aad() -> anyhow::Result<Vec<u8>> {
    encode_component_ids(&[FRANK_AAD])
}

/// The leaf extensions a Basic leaf made for an app data room carries: its `app_components` list
/// ([`leaf_components`] of the MIMI room and franking components alone) and its `safe_aad` list ([`leaf_safe_aad`]), in
/// its app data dictionary.
pub fn basic_leaf_extensions() -> anyhow::Result<Extensions<LeafNode>> {
    basic_leaf_extensions_listing([])
}

/// [`basic_leaf_extensions`], with `ids` listed too.
pub(crate) fn basic_leaf_extensions_listing(
    ids: impl IntoIterator<Item = u16>,
) -> anyhow::Result<Extensions<LeafNode>> {
    let mut dictionary = AppDataDictionary::new();
    dictionary.insert(APP_COMPONENTS, encode_component_ids(&leaf_components(ids))?);
    dictionary.insert(SAFE_AAD, leaf_safe_aad()?);
    Extensions::from_vec(vec![Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(dictionary),
    )])
    .map_err(|e| anyhow::anyhow!("Invalid leaf extensions: {e:?}"))
}

/// The `app_components` value a room founded with `components` (id, value) holds: every component it holds except
/// `app_components` and `safe_aad`, together with every one the list it was given names, sorted, each once. The list
/// given, when one is, is the room's hub's; a component the founder adds beside the hub's (its participant list, a
/// record its credential calls for) is named too, so the founded GroupContext is valid whatever was given. A given
/// list that does not decode is refused.
pub fn room_components(components: &[(u16, Vec<u8>)]) -> anyhow::Result<Vec<u8>> {
    let mut named = Vec::new();
    for (id, value) in components {
        if *id == APP_COMPONENTS {
            named.extend(component_ids(value).ok_or_else(|| {
                anyhow::anyhow!("the app_components list given for the room does not decode")
            })?);
        } else if *id != SAFE_AAD {
            named.push(*id);
        }
    }
    named.retain(|id| *id != APP_COMPONENTS && *id != SAFE_AAD);
    named.sort_unstable();
    named.dedup();
    encode_component_ids(&named)
}

/// An `app_components` value naming `ids`, as [`component_ids`] reads one: the IDs, two bytes each, behind an RFC 9420
/// §2.1.2 length. A list too long for a two-byte length is refused.
pub fn encode_component_ids(ids: &[u16]) -> anyhow::Result<Vec<u8>> {
    let length = ids.len() * 2;
    let mut value = Vec::with_capacity(length + 2);
    if length < 0x40 {
        value.push(u8::try_from(length)?);
    } else {
        anyhow::ensure!(
            length < 0x4000,
            "an app_components list this long does not encode"
        );
        value.extend_from_slice(&(0x4000 | u16::try_from(length)?).to_be_bytes());
    }
    for id in ids {
        value.extend_from_slice(&id.to_be_bytes());
    }
    Ok(value)
}

/// The component IDs of an `app_components` value: `ComponentID component_ids<V>` (mls-extensions §5), a vector of
/// two-byte IDs behind an RFC 9420 §2.1.2 length.
pub fn component_ids(value: &[u8]) -> Option<Vec<u16>> {
    let (&first, rest) = value.split_first()?;
    let (length, rest) = match first >> 6 {
        0 => (usize::from(first), rest),
        1 => {
            let (&second, rest) = rest.split_first()?;
            (usize::from(first & 0x3f) << 8 | usize::from(second), rest)
        }
        2 => {
            let (bytes, rest) = rest.split_at_checked(3)?;
            let mut length = usize::from(first & 0x3f);
            for &byte in bytes {
                length = length << 8 | usize::from(byte);
            }
            (length, rest)
        }
        _ => return None,
    };
    if rest.len() != length || length % 2 != 0 {
        return None;
    }
    Some(
        rest.chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect(),
    )
}

#[cfg(test)]
#[path = "app_components_tests.rs"]
mod tests;
