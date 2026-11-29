//! The `did_webvh` credential (draft-atwood-mls-didwebvh-credential), read through its reference crate, `mls-didwebvh`,
//! taken at the revision a MIMI hub reading the same credential uses, so the hub and the members validate a credential
//! the same way.

use std::sync::OnceLock;

use mls_didwebvh::{CodePoints, DidWebvhCredential, VerifiedLog};
use openmls::prelude::Credential;

use super::SuccessorRule;

/// The `did_webvh` code points this process reads, as [`configure_did_webvh`] set them, or `None` when it reads no
/// `did_webvh` credential. Unset, the `mls-didwebvh` crate's defaults are read.
static CONFIGURED: OnceLock<Option<CodePoints>> = OnceLock::new();

/// Set the `did_webvh` code points this process reads (`None`: it reads no `did_webvh` credential). Every member of a
/// group must read the same values. Called once, before any credential is read; a second call is refused, so the
/// reading never changes while the process runs. Without a call the crate's defaults are read.
pub fn configure_did_webvh(points: Option<CodePoints>) -> anyhow::Result<()> {
    CONFIGURED.set(points).map_err(|_| {
        anyhow::anyhow!("the did_webvh code points are set once, before any credential is read")
    })
}

/// The `did_webvh` code points this process reads: as configured, else the crate's defaults.
pub fn points() -> Option<CodePoints> {
    *CONFIGURED.get().unwrap_or(&Some(CodePoints::DEFAULT))
}

/// Whether `credential` is of the type this process reads as `did_webvh`, whatever it carries.
pub fn is_did_webvh(credential: &Credential) -> bool {
    matches!(credential.credential_type(), openmls::prelude::CredentialType::Other(code) if is_read_type(code))
}

/// Whether `code` is the credential type this process reads as `did_webvh`.
pub(super) fn is_read_type(code: u16) -> bool {
    is_read_type_under(code, points())
}

/// [`is_read_type`] under `points` (`None`: no type is read as `did_webvh`).
pub(super) fn is_read_type_under(code: u16, points: Option<CodePoints>) -> bool {
    points.is_some_and(|points| code == points.credential_type())
}

/// A `did_webvh` credential whose log verified (§Log Verification) and whose head authorizes the signature key of the
/// leaf it was read for (§Binding to the `LeafNode`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidWebvhMember {
    log: VerifiedLog,
}

impl DidWebvhMember {
    /// The SCID: the credential's identity, which a moved or renamed DID keeps.
    #[must_use]
    pub fn scid(&self) -> &str {
        self.log.scid()
    }

    /// The MIMI user URI the credential names: the one entry of its head DID document's `alsoKnownAs` whose scheme is
    /// `mimi` (ASCII case-insensitive), or `None` if there is none or more than one. This is the reading of the
    /// reference implementation and of a MIMI hub reading the same credential, kept exactly, so every party binds a
    /// leaf to the same user. The DID's domain is not compared with the URI's, since the draft lets a DID move to
    /// another domain while its SCID stays.
    #[must_use]
    pub fn mimi_uri(&self) -> Option<&str> {
        let is_mimi = |entry: &str| {
            entry
                .get(..5)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("mimi:"))
        };
        let mut entries = self.log.head_also_known_as().into_iter();
        let first = entries.by_ref().find(|entry| is_mimi(entry))?;
        (!entries.any(is_mimi)).then_some(first)
    }

    /// The `id` of the head's DID document: the DID string, to display.
    #[must_use]
    pub fn did(&self) -> &str {
        self.log.head_did()
    }

    /// The head's `versionId`.
    #[must_use]
    pub fn head_version_id(&self) -> &str {
        self.log.head_version_id()
    }

    /// The head's version number: the number of entries in the log.
    #[must_use]
    pub fn head_version_number(&self) -> u64 {
        self.log.head_version_number()
    }

    /// The Ed25519 keys the head authorizes for MLS leaves, sorted and without duplicates.
    #[must_use]
    pub fn authorized_keys(&self) -> Vec<[u8; 32]> {
        self.log.authorized_keys().iter().copied().collect()
    }

    /// The verified log.
    pub(crate) const fn log(&self) -> &VerifiedLog {
        &self.log
    }

    /// The verified log, taken.
    pub(crate) fn into_log(self) -> VerifiedLog {
        self.log
    }
}

/// A `did_webvh` credential's log as §Log Verification checks it, whatever leaf carries it: `None` when its content
/// does not decode or its log does not verify.
fn verify_log(credential: &Credential) -> Option<VerifiedLog> {
    let content = DidWebvhCredential::decode(credential.serialized_content()).ok()?;
    mls_didwebvh::verify_credential(&content).ok()
}

/// A `did_webvh` credential read for the leaf whose signature key is `signature_key`: its log verifies and authorizes
/// that key. The caller has checked the credential's type.
pub(super) fn read(credential: &Credential, signature_key: &[u8]) -> Option<DidWebvhMember> {
    let log = verify_log(credential)?;
    mls_didwebvh::rules::check_binding(signature_key, &log).ok()?;
    Some(DidWebvhMember { log })
}

/// Whether `after` may replace `before` in a member's leaf: the draft's successor rule, and the `mimi:` URI as `rule`
/// says (see [`super::is_valid_successor`] and its two stricter forms).
pub(super) fn is_valid_successor(
    before: &DidWebvhMember,
    after: &DidWebvhMember,
    rule: SuccessorRule,
) -> bool {
    let (named, kept) = (
        before.mimi_uri().is_some(),
        before.mimi_uri() == after.mimi_uri(),
    );
    mls_didwebvh::rules::is_valid_successor(before.log(), after.log())
        && match rule {
            SuccessorRule::Credential => true,
            SuccessorRule::Fleet => !named || kept,
            SuccessorRule::Mimi => named && kept,
        }
}

#[cfg(test)]
#[path = "did_webvh_fixtures.rs"]
pub(crate) mod fixtures;

#[cfg(test)]
#[path = "did_webvh_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "did_webvh_vectors_tests.rs"]
mod vectors_tests;

#[cfg(test)]
#[path = "did_webvh_answers_tests.rs"]
mod answers_tests;
