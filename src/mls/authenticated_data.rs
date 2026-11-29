//! Authenticated data on an application message (RFC 9420 §6.3.1, `PrivateMessage.authenticated_data`).
//!
//! An application message may carry bytes beside its encrypted content that are sent in the clear and bound into the
//! message's AEAD and signature. Anyone relaying the message can read them, and no one can change them without the
//! message failing to decrypt. They suit what the delivery service has to check before it orders a message, and
//! nothing secret belongs in them.
//!
//! The data is bounded on both sides: a sender cannot make a message carrying more than
//! [`MAX_APPLICATION_AUTHENTICATED_DATA_BYTES`], and a reader refuses a message carrying more, whether it decrypts the
//! message or only inspects its header ([`crate::mls::inspection::inspect_private_message`]). A message made with no
//! data is framed exactly as one made by [`crate::mls::groups::encrypt_message`].

use openmls::prelude::MlsGroup;

/// (newGroupState, plaintext, sender, authenticatedData), as [`decrypt_message_with_authenticated_data`] returns them.
pub type DecryptedWithAuthenticatedData =
    (Vec<u8>, Vec<u8>, crate::mls::AuthenticatedSender, Vec<u8>);

/// The most authenticated data an application message may carry.
// LIMIT-REASON: protocol: a relay reads this before any other check, so it is bounded well under the wire cap
pub const MAX_APPLICATION_AUTHENTICATED_DATA_BYTES: usize = 16 * 1024;

/// Refuse authenticated data past the bound.
pub(crate) fn check_incoming(authenticated_data: &[u8]) -> anyhow::Result<()> {
    if authenticated_data.len() > MAX_APPLICATION_AUTHENTICATED_DATA_BYTES {
        anyhow::bail!(
            "an application message's authenticated data of {} bytes exceeds the {MAX_APPLICATION_AUTHENTICATED_DATA_BYTES}-byte cap",
            authenticated_data.len()
        );
    }
    Ok(())
}

/// Refuse authenticated data a message from `group` cannot carry as given: past the bound, or in a group whose context
/// requires Safe AAD framing, where the library would put its own items ahead of the data.
pub(crate) fn check_outgoing(group: &MlsGroup, authenticated_data: &[u8]) -> anyhow::Result<()> {
    check_incoming(authenticated_data)?;
    // Safe AAD exists only in the extensions draft; a build without it frames no group that way.
    #[cfg(feature = "mimi-app-data")]
    {
        let safe_aad =
            openmls::component::ComponentId::from(openmls::component::ComponentType::SafeAad);
        if group
            .extensions()
            .app_data_dictionary()
            .is_some_and(|extension| extension.dictionary().contains(&safe_aad))
        {
            anyhow::bail!(
                "this group frames authenticated data as Safe AAD; an application message carries none of its own here"
            );
        }
    }
    #[cfg(not(feature = "mimi-app-data"))]
    let _ = group;
    Ok(())
}

/// [`crate::mls::groups::encrypt_message`], with the message carrying `authenticated_data` in its framing. Returns
/// (newGroupState, ciphertext). Refused past [`MAX_APPLICATION_AUTHENTICATED_DATA_BYTES`].
pub fn encrypt_message_with_authenticated_data(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    message_bytes: Vec<u8>,
    authenticated_data: &[u8],
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    check_incoming(authenticated_data)?;
    crate::mls::groups::encrypt_with(
        group_state_bytes,
        bundle_bytes,
        message_bytes,
        authenticated_data,
    )
}

/// [`crate::mls::groups::decrypt_message`], also returning the authenticated data the message carries (empty for
/// none). Returns (newGroupState, plaintext, sender, authenticatedData). Refused past
/// [`MAX_APPLICATION_AUTHENTICATED_DATA_BYTES`].
pub fn decrypt_message_with_authenticated_data(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    ciphertext_bytes: Vec<u8>,
) -> anyhow::Result<DecryptedWithAuthenticatedData> {
    // Held, never read, for its wipe on drop, as decrypt_message does.
    let _bundle_bytes = zeroize::Zeroizing::new(bundle_bytes);
    crate::mls::groups::decrypt_with_data(group_state_bytes, ciphertext_bytes)
}

#[cfg(test)]
#[path = "authenticated_data_tests.rs"]
mod tests;
