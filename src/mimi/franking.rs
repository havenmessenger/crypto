//! Message franking, the sender's half (draft-ietf-mimi-protocol §5.4.1, §5.4.1.1).
//!
//! In a room whose GroupContext names a `franking_agent`, the hub franks every application message it accepts, and a
//! receiver discards a message from such a room that carries no franking tag. The sender's part is the tag: an
//! HMAC-SHA256 over the message's whole MLS application data, keyed with the 16-byte salt of its MIMI content,
//! carried in the message's Safe AAD under the `frank_aad` component as the 32 raw bytes of `FrankAAD`.
//!
//! The salt travels inside the encrypted content, where a receiver and an abuse report find it again, so the order is
//! fixed: draw a salt with [`new_salt`], encode the content with it, then send the encoded bytes and the same salt with
//! [`mimi_encrypt_message_franked`]. A salt other than the content's makes a tag every receiver refuses.
//!
//! A plain send in a room that franks is refused ([`refuse_unfranked`]), so a message is never lost to a receiver's
//! discard without an error at the sender.

use hmac::{Hmac, Mac};
use openmls::prelude::{MlsGroup, SafeAadItem};
use rand::RngCore;
use sha2::Sha256;

use super::app_components::{component_ids, FRANKING_AGENT, FRANK_AAD, SAFE_AAD};

/// The length of a MIMI content salt (draft-ietf-mimi-content `salt: bstr .size 16`).
pub const SALT_BYTES: usize = 16;

/// The length of a franking tag, the HMAC-SHA256 output.
pub const FRANKING_TAG_BYTES: usize = 32;

/// A salt for one message's MIMI content, from the operating system's random number generator. Each message draws its
/// own; a salt is never reused, since a repeated salt and content give a repeated tag.
pub fn new_salt() -> [u8; SALT_BYTES] {
    let mut salt = [0u8; SALT_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
}

/// `franking_tag = HMAC_SHA256(salt, application_data)` (draft-ietf-mimi-protocol §5.4.1.1), where `application_data`
/// is the whole MLS application data: the encoded MIMI content, the ApplicationFraming included when one is used.
pub fn franking_tag(salt: &[u8; SALT_BYTES], application_data: &[u8]) -> [u8; FRANKING_TAG_BYTES] {
    // A key shorter than the hash's block is zero-padded to it (RFC 2104 §2), so the padded salt is the same key, and
    // the fixed-size form takes the infallible constructor.
    let mut key = hmac::digest::Key::<Hmac<Sha256>>::default();
    key[..SALT_BYTES].copy_from_slice(salt);
    let mut mac = <Hmac<Sha256> as Mac>::new(&key);
    mac.update(application_data);
    mac.finalize().into_bytes().into()
}

/// Whether `group`'s hub franks the room's messages: its GroupContext names a `franking_agent`.
pub(crate) fn room_franks(group: &MlsGroup) -> bool {
    group
        .extensions()
        .app_data_dictionary()
        .is_some_and(|extension| extension.dictionary().contains(&FRANKING_AGENT))
}

/// Whether `group`'s `safe_aad` list names `frank_aad`. openmls frames a message's Safe AAD only in a group whose
/// GroupContext holds `safe_aad`, and drops staged items otherwise, so a tag is sent only where this holds.
pub(crate) fn frank_aad_listed(group: &MlsGroup) -> bool {
    group
        .extensions()
        .app_data_dictionary()
        .and_then(|extension| extension.dictionary().get(&SAFE_AAD))
        .and_then(component_ids)
        .is_some_and(|ids| ids.contains(&FRANK_AAD))
}

/// Stage the franking tag of `application_data` under `salt` for `group`'s next message, when its hub franks. A room
/// that names a `franking_agent` but does not list `frank_aad` in its `safe_aad` cannot carry the tag, and is refused.
pub(crate) fn stage_frank(
    group: &mut MlsGroup,
    salt: &[u8; SALT_BYTES],
    application_data: &[u8],
) -> anyhow::Result<()> {
    if !room_franks(group) {
        return Ok(());
    }
    anyhow::ensure!(
        frank_aad_listed(group),
        "this room names a franking agent but its safe_aad does not list frank_aad, so a message here cannot carry a franking tag"
    );
    let tag = franking_tag(salt, application_data);
    group
        .set_safe_aad(vec![SafeAadItem::new(FRANK_AAD, tag.to_vec())])
        .map_err(|e| anyhow::anyhow!("staging the franking tag: {e:?}"))
}

/// Refuse a message without a franking tag in a room whose hub franks: its receivers would discard it.
pub(crate) fn refuse_unfranked(group: &MlsGroup) -> anyhow::Result<()> {
    anyhow::ensure!(
        !room_franks(group),
        "this room's hub franks its messages; send with mimi_encrypt_message_franked and the content's salt"
    );
    Ok(())
}

/// [`crate::mls::groups::encrypt_message`] for a MIMI room: `application_data` is the encoded MIMI content and `salt`
/// the salt inside it. In a room whose hub franks, the message carries the franking tag in its Safe AAD; in any other
/// room it is sent as `encrypt_message` sends it. Returns (newGroupState, ciphertext).
///
/// Draw the salt with [`new_salt`] before encoding the content, put it in the content, and pass the same salt here. A
/// salt is never reused.
pub fn mimi_encrypt_message_franked(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    application_data: Vec<u8>,
    salt: [u8; SALT_BYTES],
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    crate::mls::groups::encrypt_staged(
        group_state_bytes,
        bundle_bytes,
        application_data,
        |group, message| stage_frank(group, &salt, message),
    )
}

#[cfg(test)]
#[path = "franking_tests.rs"]
pub(crate) mod tests;
