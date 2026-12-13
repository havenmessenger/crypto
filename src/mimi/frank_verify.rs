//! Message franking, the receiver's half (draft-ietf-mimi-protocol §5.4.1.3).
//!
//! A member reading an application message in a MIMI room takes the sender's franking tag from the message's Safe AAD
//! ([`mimi_decrypt_message`]), decodes the MIMI content it decrypted, and then checks the hub's frank
//! ([`check_frank`]) against what the content and the hub's fan-out carry: the content's salt, `senderUri` and
//! `roomUri`, and the fan-out's `Frank` and acceptance time. The content codec stays with the caller, which hands over
//! the fields it decoded.
//!
//! The checks run in the draft's order: the room's `franking_agent` names the room's hub, the frank's ciphersuite is
//! the group's, the hub's signature over `FrankingIntegrityTBS` verifies under the agent's key, the tag is the HMAC of
//! the message under the content's salt, and the sender and room the content names are the member the message came
//! from and the room it came through. A receiver cannot check `server_frank` itself: that needs the hub's secret key,
//! which only the hub holds, when it validates an abuse report.
//!
//! A room expects a frank when its GroupContext names a `franking_agent` or its `safe_aad` lists `frank_aad`: a receiver
//! that keys "franked" off either finds a message without one in such a room unverified, never unfranked.
//!
//! A frank that fails a check, or a frank missing where the room expects one, does not lose the message. The result
//! is [`FrankOutcome::Unverified`] with the reason, and the application keeps the message, shows it as unverified, and
//! logs the reason. The draft has a receiver discard such a message; keeping it is a deliberate difference, so a hub
//! fault or a misbehaving peer costs a mark on a message rather than the message.

use openmls::prelude::{Credential, CredentialType, MlsGroup};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider as _;
use tls_codec::{Deserialize as _, Serialize as _, TlsDeserialize, TlsSerialize, TlsSize, VLBytes};

use super::app_components::{FRANKING_AGENT, FRANK_AAD};
use super::franking::{
    frank_aad_listed, franking_tag, room_franks, FRANKING_TAG_BYTES, SALT_BYTES,
};
use crate::mls::{AuthenticatedSender, GroupState};

/// The label the hub signs `FrankingIntegrityTBS` under (§5.4.1.2), `SignWithLabel` adding its `"MLS 1.0 "` prefix.
const INTEGRITY_TBS_LABEL: &str = "FrankingIntegrityTBS";

/// What a member decrypted from a MIMI room's application message.
#[derive(Debug, Clone)]
pub struct MimiReceived {
    /// The group's new state.
    pub group_state: Vec<u8>,
    /// The whole MLS application data: the encoded MIMI content, which the franking tag covers.
    pub application_data: Vec<u8>,
    /// The member the group authenticated as the message's sender.
    pub sender: AuthenticatedSender,
    /// The message's `frank_aad` Safe AAD item, as carried, or `None` when it carries none.
    pub frank_aad: Option<Vec<u8>>,
}

/// [`crate::mls::groups::decrypt_message`] for a MIMI room, also returning the message's `frank_aad` item for
/// [`check_frank`].
pub fn mimi_decrypt_message(
    group_state_bytes: Vec<u8>,
    ciphertext_bytes: Vec<u8>,
) -> anyhow::Result<MimiReceived> {
    let (group_state, application_data, sender, _, frank_aad) =
        crate::mls::groups::decrypt_inspected(group_state_bytes, ciphertext_bytes, |message| {
            message.safe_aad_item(FRANK_AAD).map(<[u8]>::to_vec)
        })?;
    Ok(MimiReceived {
        group_state,
        application_data,
        sender,
        frank_aad,
    })
}

/// What [`check_frank`] checks a message's frank against: the message as [`mimi_decrypt_message`] returned it, the
/// fields of its MIMI content, and what the hub's fan-out carried.
#[derive(Debug, Clone)]
pub struct ReceivedFrank {
    /// The message's `frank_aad` item ([`MimiReceived::frank_aad`]).
    pub frank_aad: Option<Vec<u8>>,
    /// The whole MLS application data ([`MimiReceived::application_data`]).
    pub application_data: Vec<u8>,
    /// The content's `salt`.
    pub salt: [u8; SALT_BYTES],
    /// The content's `senderUri` extension (key 1), or `None` when it has none.
    pub content_sender_uri: Option<String>,
    /// The content's `roomUri` extension (key 2), or `None` when it has none.
    pub content_room_uri: Option<String>,
    /// The fan-out's `Frank`, TLS-encoded as it arrived, or `None` when it carried none.
    pub frank: Option<Vec<u8>>,
    /// The fan-out's acceptance time, in milliseconds since the UNIX epoch.
    pub accepted_timestamp: u64,
    /// The room's URI, as the hub's fan-out names the room.
    pub room_uri: String,
}

/// A frank that verified: what the receiver stores with the message (§5.4.1.3), and what an abuse report later
/// carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFrank {
    /// The hub's `server_frank`, which only the hub can check.
    pub server_frank: [u8; 32],
    /// The ciphersuite the hub signed under.
    pub franking_signature_ciphersuite: u16,
    /// The hub's `franking_integrity_signature`.
    pub franking_integrity_signature: Vec<u8>,
    /// The sender URI of the context the hub signed.
    pub sender_uri: String,
    /// The room URI of the context the hub signed.
    pub room_uri: String,
    /// The hub's acceptance time the context holds.
    pub accepted_timestamp: u64,
}

/// What [`check_frank`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrankOutcome {
    /// The frank verified.
    Verified(VerifiedFrank),
    /// The room's hub does not frank, and the message carries neither a tag nor a frank.
    Unfranked,
    /// The frank does not verify, or a frank or tag is missing or unanswered: the reason. The message is kept, shown
    /// as unverified, and the reason logged.
    Unverified(String),
}

/// `struct { SignaturePublicKey franking_signature_key; Credential credential; } FrankingAgentData;` (§5.4.1): the
/// room's `franking_agent` component.
#[derive(Debug, Clone, PartialEq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct FrankingAgentData {
    /// The key the hub's integrity signature verifies under.
    pub(crate) franking_signature_key: VLBytes,
    /// The hub's credential, whose identity names the hub's domain.
    pub(crate) credential: Credential,
}

/// `struct { uint8 server_frank[32]; CipherSuite franking_signature_ciphersuite; opaque
/// franking_integrity_signature<V>; } Frank;` (§5.4), as a hub's fan-out carries it.
// The fields keep the draft's names, `server_frank` among them.
#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub(crate) struct Frank {
    pub(crate) server_frank: [u8; 32],
    pub(crate) franking_signature_ciphersuite: u16,
    pub(crate) franking_integrity_signature: VLBytes,
}

/// `struct { IdentifierUri sender_uri; IdentifierUri room_uri; uint64 accepted_timestamp; } ServerFrankingContext;`
/// (§5.4.1.2), each `IdentifierUri` an `opaque uri<V>`.
#[derive(Debug, Clone, TlsSerialize, TlsSize)]
struct ServerFrankingContext {
    sender_uri: VLBytes,
    room_uri: VLBytes,
    accepted_timestamp: u64,
}

/// `struct { opaque server_frank[32]; CipherSuite franking_signature_ciphersuite; ServerFrankingContext context; }
/// FrankingIntegrityTBS;` (§5.4.1.2).
#[derive(Debug, Clone, TlsSerialize, TlsSize)]
struct FrankingIntegrityTbs {
    server_frank: [u8; 32],
    franking_signature_ciphersuite: u16,
    context: ServerFrankingContext,
}

/// The bytes the hub signs for `frank` under the context of `sender_uri`, `room_uri` and `accepted_timestamp`.
pub(crate) fn integrity_tbs(
    server_frank: [u8; 32],
    franking_signature_ciphersuite: u16,
    sender_uri: &str,
    room_uri: &str,
    accepted_timestamp: u64,
) -> anyhow::Result<Vec<u8>> {
    FrankingIntegrityTbs {
        server_frank,
        franking_signature_ciphersuite,
        context: ServerFrankingContext {
            sender_uri: VLBytes::new(sender_uri.as_bytes().to_vec()),
            room_uri: VLBytes::new(room_uri.as_bytes().to_vec()),
            accepted_timestamp,
        },
    }
    .tls_serialize_detached()
    .map_err(|e| anyhow::anyhow!("FrankingIntegrityTBS does not encode: {e:?}"))
}

/// Check the hub's frank on a message `sender` sent in the room `group_state_bytes` holds (§5.4.1.3). Refused only
/// for a group state that does not load; every way a frank can fail is an [`FrankOutcome::Unverified`].
pub fn check_frank(
    group_state_bytes: &[u8],
    sender: &AuthenticatedSender,
    received: &ReceivedFrank,
) -> anyhow::Result<FrankOutcome> {
    let state: GroupState = serde_json::from_slice(group_state_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid group state: {e:?}"))?;
    let (_, group) =
        crate::mls::pending::load_group(&state).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    Ok(match verify(&group, sender, received) {
        Ok(Some(frank)) => FrankOutcome::Verified(frank),
        Ok(None) => FrankOutcome::Unfranked,
        Err(reason) => FrankOutcome::Unverified(reason),
    })
}

/// Why `group` expects a frank on every message, or `None` when it lets a message go unfranked. A room whose hub
/// franks names a `franking_agent`; a room whose `safe_aad` lists `frank_aad` expects a tag on every message even when
/// it names none, and a receiver that keys "franked" off that list discards a message without one, so such a message is
/// not shown as clean here either.
fn expected_frank(group: &MlsGroup) -> Option<&'static str> {
    if room_franks(group) {
        Some("the room's hub franks its messages and this one has no frank")
    } else if frank_aad_listed(group) {
        Some("the room's safe_aad lists frank_aad and this message has no frank")
    } else {
        None
    }
}

/// The checks of §5.4.1.3, in order: `Ok(None)` for a message the room lets go unfranked, `Ok(Some(_))` for a frank
/// that verified, `Err` with the reason otherwise.
fn verify(
    group: &MlsGroup,
    sender: &AuthenticatedSender,
    received: &ReceivedFrank,
) -> Result<Option<VerifiedFrank>, String> {
    let tag = received
        .frank_aad
        .as_deref()
        .map(|item| {
            <[u8; FRANKING_TAG_BYTES]>::try_from(item).map_err(|_| {
                format!(
                    "the frank_aad item is {} bytes, not a {FRANKING_TAG_BYTES}-byte FrankAAD",
                    item.len()
                )
            })
        })
        .transpose()?;
    let (tag, frank) = match (tag, received.frank.as_deref()) {
        (None, None) => return expected_frank(group).map_or(Ok(None), |why| Err(why.into())),
        (Some(_), None) => {
            return Err("the message has a franking tag but the hub sent no frank".into());
        }
        (None, Some(_)) => {
            return Err("the hub sent a frank for a message with no franking tag".into());
        }
        (Some(tag), Some(frank)) => (tag, frank),
    };

    let agent = group
        .extensions()
        .app_data_dictionary()
        .and_then(|extension| extension.dictionary().get(&FRANKING_AGENT))
        .ok_or("the message is franked but the room names no franking agent")?;
    let agent = FrankingAgentData::tls_deserialize_exact(agent)
        .map_err(|e| format!("the room's franking agent does not decode: {e:?}"))?;
    let hub = room_domain(&received.room_uri).ok_or("the room's URI names no domain")?;
    if !names_domain(&agent.credential, hub) {
        return Err(format!(
            "the room's franking agent does not name its hub {hub}"
        ));
    }
    let content_sender = received
        .content_sender_uri
        .as_deref()
        .ok_or("the franked message's content has no senderUri")?;
    let content_room = received
        .content_room_uri
        .as_deref()
        .ok_or("the franked message's content has no roomUri")?;
    let frank = Frank::tls_deserialize_exact(frank)
        .map_err(|e| format!("the hub's frank does not decode: {e:?}"))?;

    let suite = group.ciphersuite();
    if frank.franking_signature_ciphersuite != u16::from(suite) {
        return Err(format!(
            "the frank is signed under ciphersuite {:#06x}, and the group's is {:#06x}",
            frank.franking_signature_ciphersuite,
            u16::from(suite)
        ));
    }
    let tbs = integrity_tbs(
        frank.server_frank,
        frank.franking_signature_ciphersuite,
        content_sender,
        content_room,
        received.accepted_timestamp,
    )
    .map_err(|e| e.to_string())?;
    if !crate::mls::targeted::labels::verify_with_label(
        OpenMlsRustCrypto::default().crypto(),
        suite.signature_algorithm(),
        agent.franking_signature_key.as_slice(),
        INTEGRITY_TBS_LABEL,
        &tbs,
        frank.franking_integrity_signature.as_slice(),
    ) {
        return Err("the hub's signature over the frank does not verify".into());
    }
    if franking_tag(&received.salt, &received.application_data) != tag {
        return Err(
            "the franking tag is not the tag of the message under its content's salt".into(),
        );
    }
    let sender_uri = sender_uri(sender).ok_or("the sender's credential names no MIMI URI")?;
    if content_sender != sender_uri {
        return Err(format!(
            "the content names {content_sender} as its sender, and the message is from {sender_uri}"
        ));
    }
    if content_room != received.room_uri {
        return Err(format!(
            "the content names the room {content_room}, and the message came through {}",
            received.room_uri
        ));
    }
    Ok(Some(VerifiedFrank {
        server_frank: frank.server_frank,
        franking_signature_ciphersuite: frank.franking_signature_ciphersuite,
        franking_integrity_signature: frank.franking_integrity_signature.as_slice().to_vec(),
        sender_uri: content_sender.to_owned(),
        room_uri: content_room.to_owned(),
        accepted_timestamp: received.accepted_timestamp,
    }))
}

/// The domain of a `mimi://<domain>/r/<id>` room URI.
fn room_domain(room: &str) -> Option<&str> {
    let rest = room.strip_prefix("mimi://")?;
    let domain = rest.split('/').next()?;
    (!domain.is_empty()).then_some(domain)
}

/// Whether `credential` is a Basic credential whose identity names `domain`: `mimi://<domain>` or `<domain>`, compared
/// without regard to ASCII case.
fn names_domain(credential: &Credential, domain: &str) -> bool {
    if credential.credential_type() != CredentialType::Basic {
        return false;
    }
    let Ok(identity) = std::str::from_utf8(credential.serialized_content()) else {
        return false;
    };
    identity
        .strip_prefix("mimi://")
        .unwrap_or(identity)
        .eq_ignore_ascii_case(domain)
}

/// The MIMI URI `sender`'s credential names: a Basic credential's identity, or the `mimi` entry of a `did_webvh`
/// credential's log.
fn sender_uri(sender: &AuthenticatedSender) -> Option<String> {
    let credential = Credential::new(
        CredentialType::from(sender.credential_type),
        sender.credential.clone(),
    );
    match crate::credential::read(&credential, &sender.signature_key)? {
        crate::credential::MemberCredential::Basic { identity } => String::from_utf8(identity).ok(),
        #[cfg(feature = "did-webvh")]
        crate::credential::MemberCredential::DidWebvh(member) => {
            member.mimi_uri().map(str::to_owned)
        }
    }
}

#[cfg(test)]
#[path = "frank_verify_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "frank_vector_tests.rs"]
mod vector_tests;
