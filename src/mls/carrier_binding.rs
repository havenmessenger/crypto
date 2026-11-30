//! A carrier binding: the proof, in a member's leaf, that a device of the member's own provider carries that leaf.
//!
//! A member identified by its DID log signs its MLS leaves with a member leaf key, which is no device's key. A device
//! of the member's provider carries the leaf: it holds the leaf key and delivers what the leaf sends. The binding is
//! that device's Ed25519 signature over a domain label, the provider's fleet, the member's SCID and the leaf's signature
//! key. It goes in the leaf as a component of the leaf's app data dictionary, so the leaf's own signature covers it
//! too, and a receiver that holds the carrier's device key checks it from the tree alone.
//!
//! **What it shows to others.** The binding names no device and no device key. A reader without the carrier's public
//! key, such as a member of another provider, sees 64 bytes it cannot check and cannot link to another leaf, since each
//! signature covers a different leaf key. Every leaf that has a binding has one, so its presence says nothing either.
//!
//! **Interop.** The component is never required: it is never named in a group's `required_capabilities`, and a member
//! that does not know it accepts the leaf as RFC 9420 requires. Only the provider's own receivers look for it, and only
//! on their own members' leaves.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};

/// The component id the binding is kept under in a leaf's app data dictionary, from the private range
/// (draft-ietf-mls-extensions, Component Types: 0x8000 to 0xFFFF).
pub const CARRIER_BINDING_COMPONENT: u16 = 0xDE7E;

/// The label every binding signature starts with, so it is never a signature over anything else.
const LABEL: &[u8] = b"detente carrier binding v1";

/// One carrier's binding of a member leaf: an Ed25519 signature by the carrier's device key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CarrierBinding(#[serde(with = "signature_bytes")] [u8; 64]);

/// What a binding signs: the label, then the fleet, the SCID and the leaf key, each behind its length.
fn signed_bytes(fleet: &[u8], scid: &str, leaf_key: &[u8]) -> Vec<u8> {
    let mut bytes =
        Vec::with_capacity(LABEL.len() + fleet.len() + scid.len() + leaf_key.len() + 32);
    for field in [LABEL, fleet, scid.as_bytes(), leaf_key] {
        bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes
}

impl CarrierBinding {
    /// The binding the device whose signing key is `device` makes of the leaf with signature key `leaf_key`, which
    /// belongs to the member `scid` of the provider's `fleet`.
    #[must_use]
    pub fn sign(device: &SigningKey, fleet: &[u8], scid: &str, leaf_key: &[u8]) -> Self {
        Self(device.sign(&signed_bytes(fleet, scid, leaf_key)).to_bytes())
    }

    /// Whether the device whose key is `device` made this binding of the leaf with signature key `leaf_key`, for the
    /// member `scid` of `fleet`. Checked strictly (RFC 8032 §5.1.7 with the small-order checks): a signature whose
    /// scalar is not reduced, and a small-order key or `R`, never verify.
    #[must_use]
    pub fn verifies(
        &self,
        device: &VerifyingKey,
        fleet: &[u8],
        scid: &str,
        leaf_key: &[u8],
    ) -> bool {
        device
            .verify_strict(
                &signed_bytes(fleet, scid, leaf_key),
                &Signature::from_bytes(&self.0),
            )
            .is_ok()
    }

    /// The binding's 64 bytes, as the leaf carries them.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; 64] {
        self.0
    }

    /// The binding `bytes` hold: `None` unless they are exactly 64 bytes. Whether they verify is [`Self::verifies`]'s.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }
}

/// The bindings of one leaf, one per carrier, as the leaf's app data component holds them: each 64 bytes, in order.
#[must_use]
pub fn encode_bindings(bindings: &[CarrierBinding]) -> Vec<u8> {
    bindings.iter().flat_map(CarrierBinding::to_bytes).collect()
}

/// The bindings a leaf's component holds: `None` unless it is a non-empty whole number of 64-byte bindings.
#[must_use]
pub fn decode_bindings(component: &[u8]) -> Option<Vec<CarrierBinding>> {
    if component.is_empty() || !component.len().is_multiple_of(64) {
        return None;
    }
    component
        .chunks(64)
        .map(CarrierBinding::from_bytes)
        .collect()
}

mod signature_bytes {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        bytes: &[u8; 64],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; 64], D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("a carrier binding is 64 bytes"))
    }
}

#[cfg(test)]
#[path = "carrier_binding_tests.rs"]
mod tests;
