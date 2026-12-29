//! What an MLS credential says about the member whose leaf carries it, and when one credential may replace another in
//! that member's leaf.
//!
//! RFC 9420 leaves both to the application: how a credential names its holder (§5.3), and when a replacing credential
//! is "valid as a successor" to the one it replaces (§5.3.1). This module decides them for the crate, credential type
//! by credential type, and no other module reads a credential's content to name a member. A credential of a type it
//! does not read names no member and succeeds no credential, and its bytes are never read as another type's.
//!
//! Read in every build:
//!
//! - a Basic credential, whose identity is its content bytes.
//!
//! Read with the `did-webvh` feature:
//!
//! - a `did_webvh` credential (draft-atwood-mls-didwebvh-credential), only when its log verifies and its head authorizes
//!   the signature key of the leaf that carries it (§Binding to the `LeafNode`), both checked by the `mls-didwebvh`
//!   crate. Its identity is the log's SCID; the MIMI user it names, when it names one, is the one `mimi:` entry of its
//!   head DID document's `alsoKnownAs`, read as the reference implementation reads it ([`DidWebvhMember::mimi_uri`]).
//!
//! A credential is read together with its leaf's signature key, because a `did_webvh` credential names its holder only
//! for a key its log authorizes. A Basic credential is not bound to its leaf's key, and its reading ignores the key.

use openmls::prelude::{Credential, CredentialType};

#[cfg(feature = "did-webvh")]
mod did_webvh;
#[cfg(feature = "did-webvh")]
pub mod did_webvh_log;
#[cfg(feature = "did-webvh")]
pub mod didwebvh_controller;
#[cfg(all(test, feature = "did-webvh"))]
pub(crate) use did_webvh::fixtures;
#[cfg(feature = "did-webvh")]
pub(crate) use did_webvh::{is_did_webvh, HEADS_COMPONENT};
#[cfg(feature = "did-webvh")]
pub use did_webvh::{DidWebvhMember, DidWebvhType};

/// A credential as this crate reads it, for the leaf whose signature key it was read with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemberCredential {
    /// A Basic credential: its identity, the credential's content bytes as they are.
    Basic {
        /// The identity bytes.
        identity: Vec<u8>,
    },
    /// A `did_webvh` credential whose log verified and authorizes the leaf's signature key.
    #[cfg(feature = "did-webvh")]
    DidWebvh(DidWebvhMember),
}

/// The credential types this crate reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Basic,
    #[cfg(feature = "did-webvh")]
    DidWebvh,
}

fn kind(credential: &Credential) -> Option<Kind> {
    match credential.credential_type() {
        CredentialType::Basic => Some(Kind::Basic),
        #[cfg(feature = "did-webvh")]
        CredentialType::Other(code) if DidWebvhType::of(code).is_some() => Some(Kind::DidWebvh),
        _ => None,
    }
}

/// What `credential` says about the member whose leaf carries it with `signature_key`: `None` for a credential type
/// this crate does not read, and for a `did_webvh` credential whose log does not verify or does not authorize
/// `signature_key`.
#[must_use]
pub fn read(credential: &Credential, signature_key: &[u8]) -> Option<MemberCredential> {
    #[cfg(not(feature = "did-webvh"))]
    let _ = signature_key;
    match kind(credential)? {
        Kind::Basic => Some(MemberCredential::Basic {
            identity: credential.serialized_content().to_vec(),
        }),
        #[cfg(feature = "did-webvh")]
        Kind::DidWebvh => {
            did_webvh::read(credential, signature_key).map(MemberCredential::DidWebvh)
        }
    }
}

/// [`read`] for a credential given as its RFC 9420 credential type code and its content (the bytes after the type in
/// the credential's encoding), as a caller that keeps credentials as bytes holds them. The type code is read exactly as
/// the MLS implementation reads it, so `1` is Basic and the `did_webvh` code is the configured one.
#[must_use]
pub fn read_parts(
    credential_type: u16,
    content: &[u8],
    signature_key: &[u8],
) -> Option<MemberCredential> {
    read(
        &Credential::new(CredentialType::from(credential_type), content.to_vec()),
        signature_key,
    )
}

/// The identity bytes a member listing shows for the leaf carrying `credential` with `signature_key`: a Basic
/// credential's identity, or, with `did-webvh`, a `did_webvh` credential's SCID, its identity under the draft. `None` for
/// a credential [`read`] names no member for.
#[must_use]
pub fn identity_bytes(credential: &Credential, signature_key: &[u8]) -> Option<Vec<u8>> {
    match read(credential, signature_key)? {
        MemberCredential::Basic { identity } => Some(identity),
        #[cfg(feature = "did-webvh")]
        MemberCredential::DidWebvh(member) => Some(member.scid().as_bytes().to_vec()),
    }
}

/// Which successor rule a renewed leaf is held to: how its MIMI user URI may change, on top of the credential's own
/// rule. Basic credentials name no URI apart from their identity bytes, which every rule keeps, so the rules differ only
/// for `did_webvh`. The caller that knows who orders a group's commits chooses the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuccessorRule {
    /// The credential's own rule only: [`is_valid_successor`].
    Credential,
    /// A URI may be named for the first time, or kept: [`is_valid_fleet_successor`]. For a group whose members order
    /// its commits among themselves.
    Fleet,
    /// The old credential names a URI, and the new one keeps it: [`is_valid_mimi_successor`]. For a MIMI room whose
    /// hub orders its commits.
    Mimi,
}

/// Whether a member's leaf may carry `new`, with `new_key`, in place of `old`, with `old_key`, under `rule`. Under every
/// rule the credential's type stays: the group's other leaves list the type the leaf came in with, and need not list
/// another.
#[must_use]
pub fn is_valid_successor_under(
    rule: SuccessorRule,
    old: &Credential,
    old_key: &[u8],
    new: &Credential,
    new_key: &[u8],
) -> bool {
    #[cfg(not(feature = "did-webvh"))]
    let _ = rule;
    if old.credential_type() != new.credential_type() {
        return false;
    }
    match (read(old, old_key), read(new, new_key)) {
        (
            Some(MemberCredential::Basic { identity: before }),
            Some(MemberCredential::Basic { identity: after }),
        ) => before == after,
        #[cfg(feature = "did-webvh")]
        (Some(MemberCredential::DidWebvh(before)), Some(MemberCredential::DidWebvh(after))) => {
            did_webvh::is_valid_successor(&before, &after, rule)
        }
        _ => false,
    }
}

/// [`is_valid_successor_under`] for credentials given as their RFC 9420 type codes and contents, as [`read_parts`]
/// takes one, for a caller that keeps credentials as bytes.
#[must_use]
pub fn is_valid_successor_under_parts(
    rule: SuccessorRule,
    old_type: u16,
    old: &[u8],
    old_key: &[u8],
    new_type: u16,
    new: &[u8],
    new_key: &[u8],
) -> bool {
    is_valid_successor_under(
        rule,
        &Credential::new(CredentialType::from(old_type), old.to_vec()),
        old_key,
        &Credential::new(CredentialType::from(new_type), new.to_vec()),
        new_key,
    )
}

/// Whether a member's leaf may carry `new`, with signature key `new_key`, in place of `old`, with `old_key`, by the
/// credential's own rule (RFC 9420 §5.3.1): both are of one type this crate reads, and they name the same member.
///
/// - Basic: the same identity bytes, exactly. The keys are not compared, so a signing-key rotation keeps the member.
/// - `did_webvh`: the draft's rule (§Successor Credentials: the same SCID, the old log a prefix of the new one), each
///   log authorizing its own leaf's key. The `mimi:` URI is not compared: a credential rule names the member, and the
///   member is its SCID.
///
/// A group whose members are also MIMI users adds a rule on the URI: [`is_valid_fleet_successor`] or
/// [`is_valid_mimi_successor`].
#[must_use]
pub fn is_valid_successor(
    old: &Credential,
    old_key: &[u8],
    new: &Credential,
    new_key: &[u8],
) -> bool {
    is_valid_successor_under(SuccessorRule::Credential, old, old_key, new, new_key)
}

/// [`is_valid_successor`], and the `mimi:` URI is either named for the first time (the old credential names none) or
/// kept. A URI that changes, or one that is dropped, is refused.
///
/// This is the rule for a group whose members order its commits among themselves, keyed on each member's SCID: a
/// member that had no MIMI name yet takes its first one without leaving the group, since nothing in the group was keyed
/// on a URI it did not have. A rename after that is no successor here either: a renamed member leaves and joins again.
#[must_use]
pub fn is_valid_fleet_successor(
    old: &Credential,
    old_key: &[u8],
    new: &Credential,
    new_key: &[u8],
) -> bool {
    is_valid_successor_under(SuccessorRule::Fleet, old, old_key, new, new_key)
}

/// [`is_valid_successor`], and the old credential names a `mimi:` URI that the new one keeps: the rule of a MIMI room
/// whose hub orders its commits, kept exactly as a MIMI hub reading the same credential applies it, so the hub and the
/// room's members take and refuse the same renewals.
///
/// The URI condition is stricter than the credential's own successor rule, on purpose, and it is a MIMI rule, not a
/// credential rule. A room's participant list is keyed by user URI, and every client of a user carries that user's
/// identifier (draft-ietf-mimi-protocol §7.5: "the identifier for each user in participants.user is the same across
/// all that user's clients in the room"). A leaf whose URI changed while its list entry stayed would break that for
/// every member of the room. So a renamed user (the same SCID, a new URI) is no successor here: it leaves the room and
/// joins again under its new URI. Do not relax this to the credential's rule alone.
#[must_use]
pub fn is_valid_mimi_successor(
    old: &Credential,
    old_key: &[u8],
    new: &Credential,
    new_key: &[u8],
) -> bool {
    is_valid_successor_under(SuccessorRule::Mimi, old, old_key, new, new_key)
}

/// Whether the leaves carrying `one`, with `one_key`, and `other`, with `other_key`, are the same user's: two clients of
/// one member, neither of which has to follow the other.
///
/// - Basic: the same identity bytes. That proves no more than the room's own list does, which names its members by them.
/// - `did_webvh`: both logs verify and authorize their own leaf's key, and they name the same SCID and the same `mimi:`
///   URI. Neither log has to continue the other, since two clients of one user can hold logs of different length.
///
/// Credentials of two types are never one user's, and one [`read`] names no member for is nobody's.
#[must_use]
pub fn is_same_user(
    one: &Credential,
    one_key: &[u8],
    other: &Credential,
    other_key: &[u8],
) -> bool {
    match (read(one, one_key), read(other, other_key)) {
        (
            Some(MemberCredential::Basic { identity: one }),
            Some(MemberCredential::Basic { identity: other }),
        ) => one == other,
        #[cfg(feature = "did-webvh")]
        (Some(MemberCredential::DidWebvh(one)), Some(MemberCredential::DidWebvh(other))) => {
            one.scid() == other.scid() && one.mimi_uri() == other.mimi_uri()
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
