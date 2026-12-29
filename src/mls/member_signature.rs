//! A member leaf's signature over an object that is not an MLS one, under a label from a closed set, and its check.
//!
//! RFC 9420 §5.1.2 `SignWithLabel` separates what a key signs only by its label. A function that signed under any label
//! a caller named would sign `LeafNodeTBS`, `FramedContentTBS` or `KeyPackageTBS` content with the member's leaf key, and
//! so stand in for the member in its groups. So the label here is [`MimiSignLabel`], whose every value is a label that no
//! MLS structure uses, and no other label can be named. The leaf's private key is read inside the call and never
//! returned.

use openmls::prelude::*;
use openmls_traits::signatures::Signer as _;
use tls_codec::{Serialize as _, VLBytes};
use zeroize::Zeroizing;

use super::member_leaf::NO_MEMBER_LEAF;
use super::{IdentityBundle, MlsSigner};
use crate::credential::{read, DidWebvhType, MemberCredential as ReadCredential};

/// What a member leaf may sign outside MLS: one value per signature this crate makes. No label can be named any other
/// way:
///
/// ```compile_fail
/// use crypto_core::{credential::DidWebvhType, mls::member_signature::mimi_sign_as_member};
/// let _ = mimi_sign_as_member(Vec::new(), DidWebvhType::Suggested, "LeafNodeTBS", b"");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MimiSignLabel {
    /// protocol-07 §5.2: `key_material_request_signature`, over `KeyMaterialRequestTBS`.
    KeyMaterialRequest,
    /// A member's claim that another leaf carries it on: the claim's bytes, signed by a leaf the member's log authorized
    /// before it. Neither MIMI nor MLS defines this structure, so its label is named under this project's domain, a name
    /// no IETF document will take, and no other signature is made under it.
    MemberSuccession,
}

impl MimiSignLabel {
    /// Every label, for the check that none is a label MLS signs under.
    pub const ALL: [Self; 2] = [Self::KeyMaterialRequest, Self::MemberSuccession];

    /// The label as `SignWithLabel` writes it (RFC 9420 §5.1.2): `"MLS 1.0 "` and the structure's name.
    const fn label(self) -> &'static [u8] {
        match self {
            Self::KeyMaterialRequest => b"MLS 1.0 KeyMaterialRequestTBS",
            Self::MemberSuccession => b"MLS 1.0 havenmessenger.com/member-succession/v1",
        }
    }
}

/// A member leaf's signature, with what a verifier reads it under: the leaf's signature public key and its credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberSignature {
    /// `SignWithLabel(leaf key, label, content)`.
    pub signature: Vec<u8>,
    /// The leaf's signature public key.
    pub signature_key: Vec<u8>,
    /// The leaf's `did_webvh` credential, TLS-encoded as an MLS `Credential`.
    pub credential: Vec<u8>,
}

/// The bytes `SignWithLabel` signs: `SignContent { opaque label<V>; opaque content<V>; }`.
pub(crate) fn sign_content(label: MimiSignLabel, content: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    for field in [label.label(), content] {
        VLBytes::new(field.to_vec())
            .tls_serialize(&mut out)
            .map_err(|e| anyhow::anyhow!("SignContent does not encode: {e:?}"))?;
    }
    Ok(out)
}

/// A member leaf's public values: the key a verifier reads its signatures under, and the credential a request it signs
/// names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberCredential {
    /// The leaf's signature public key.
    pub signature_key: Vec<u8>,
    /// The leaf's `did_webvh` credential, TLS-encoded as an MLS `Credential`.
    pub credential: Vec<u8>,
}

/// The member leaf `identity` holds, as an MLS `Credential`, once its log verifies and authorizes the bundle's signature
/// key. Refused with [`NO_MEMBER_LEAF`] for a bundle without a member leaf, and when the credential does not verify or
/// does not authorize the key. Every function here that reads a member leaf reads it through this.
fn verified_member_credential(
    identity: &IdentityBundle,
    carried: DidWebvhType,
) -> anyhow::Result<Credential> {
    let member = identity
        .member
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!(NO_MEMBER_LEAF))?;
    let credential = Credential::new(carried.into(), member.credential.clone());
    anyhow::ensure!(
        matches!(
            read(&credential, &identity.public_key_bytes),
            Some(ReadCredential::DidWebvh(_))
        ),
        "the member's credential does not verify or does not authorize this bundle's signature key"
    );
    Ok(credential)
}

fn encoded(credential: &Credential) -> anyhow::Result<Vec<u8>> {
    credential
        .tls_serialize_detached()
        .map_err(|e| anyhow::anyhow!("the member's credential does not encode: {e:?}"))
}

/// The public values of the member leaf `bundle_bytes` holds, its signature key and its credential, for an object that
/// names them and is signed after: it signs nothing and reads no private key. The credential is of type `carried`, one
/// the reader of the object reads. Refused as [`mimi_sign_as_member`]
/// refuses.
pub fn mimi_member_credential(
    bundle_bytes: Vec<u8>,
    carried: DidWebvhType,
) -> anyhow::Result<MemberCredential> {
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    let identity: IdentityBundle = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid bundle: {e:?}"))?;
    let credential = verified_member_credential(&identity, carried)?;
    Ok(MemberCredential {
        signature_key: identity.public_key_bytes.clone(),
        credential: encoded(&credential)?,
    })
}

/// Sign `content` under `label` with the member leaf `bundle_bytes` holds. Refused with [`NO_MEMBER_LEAF`] for a bundle
/// without a member leaf, and when the member's credential does not verify or does not authorize the bundle's signature
/// key, so a signature is only ever made by a key the member's log authorizes. The credential given back is of type
/// `carried`; the signature does not cover it.
pub fn mimi_sign_as_member(
    bundle_bytes: Vec<u8>,
    carried: DidWebvhType,
    label: MimiSignLabel,
    content: &[u8],
) -> anyhow::Result<MemberSignature> {
    let bundle_bytes = Zeroizing::new(bundle_bytes);
    let mut identity: IdentityBundle = serde_json::from_slice(&bundle_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid bundle: {e:?}"))?;
    let credential = verified_member_credential(&identity, carried)?;
    let signer = MlsSigner {
        key: Zeroizing::new(std::mem::take(&mut identity.private_key)),
        scheme: identity.signature_scheme,
    };
    let signature = signer
        .sign(&sign_content(label, content)?)
        .map_err(|e| anyhow::anyhow!("the member leaf's key did not sign: {e:?}"))?;
    Ok(MemberSignature {
        signature,
        signature_key: identity.public_key_bytes.clone(),
        credential: encoded(&credential)?,
    })
}

/// Check that `signature` is the signature [`mimi_sign_as_member`] makes over `content` under `label` with the leaf
/// whose Ed25519 public key is `signature_key`. The key is the one the verifier already holds for the member, such as
/// a key its log authorizes, never one taken from what is being checked. The check is strict: a non-canonical signature
/// or a small-order key is refused. It reads Ed25519 only, because the MLS ciphersuite is pinned to one whose signatures
/// are Ed25519; a leaf of any other scheme is refused here rather than read some other way.
pub fn mimi_verify_member_signature(
    label: MimiSignLabel,
    content: &[u8],
    signature: &[u8],
    signature_key: &[u8; 32],
) -> anyhow::Result<()> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(signature_key)
        .map_err(|_| anyhow::anyhow!("the member's key is not an Ed25519 public key"))?;
    let signature = ed25519_dalek::Signature::from_slice(signature)
        .map_err(|_| anyhow::anyhow!("the member's signature is not an Ed25519 signature"))?;
    key.verify_strict(&sign_content(label, content)?, &signature)
        .map_err(|_| {
            anyhow::anyhow!("the member's signature does not verify under this label and key")
        })
}

#[cfg(test)]
#[path = "member_signature_tests.rs"]
mod tests;
