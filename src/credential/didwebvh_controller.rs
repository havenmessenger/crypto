//! The controller side of a did:webvh v1.0 log whose DID documents list a user's MLS device keys
//! (draft-atwood-mls-didwebvh-credential §Adding a Device, §Revoking a Device, §Custody of Update Keys).
//!
//! [`DidLog::create`] writes the first entry and [`DidLog::append`] each later one, each signed with an
//! `eddsa-jcs-2022` proof by an update key. Pre-rotation is supported: each entry can commit, through `nextKeyHashes`,
//! to the update keys allowed to sign the next one.
//!
//! This is the `mls-didwebvh` crate's controller with two additions, and it writes the same entries as that controller,
//! byte for byte, wherever both can write them:
//!
//! - [`Parameters::portable`]: a first entry can set `portable`, so that the DID may later move to another domain;
//! - [`DidLog::append_with`]: a later entry can move the DID to another host, when its first entry made it portable,
//!   and can change the DID document's `alsoKnownAs`, for example a user's MIMI user URI after a rename.
//!
//! It uses only that crate's public items, so it can replace that crate's controller with only its paths changing.
//! Until it does, it stands in for that controller where those two additions are needed.
//!
//! Every entry is checked by `mls_didwebvh::verify_credential` before it is kept, so a [`DidLog`] only ever holds a log
//! members will accept. Randomness and the clock are the caller's: update keys come from 32-byte seeds, and each
//! entry's `versionTime` is passed in.

use std::fmt;

use ed25519_dalek::{Signer as _, SigningKey};
use mls_didwebvh::{
    ed25519_multikey, verify_credential, CredentialError, DidWebvhCredential, LogError, PublicKey,
    VerifiedLog,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// A did:webvh update key: an Ed25519 key that signs log entries.
pub struct UpdateKey {
    signing: SigningKey,
}

impl UpdateKey {
    /// The update key whose RFC 8032 private key is `seed`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// The public key as a Multikey (`z6Mk...`), as `updateKeys` lists it.
    #[must_use]
    pub fn multikey(&self) -> String {
        multikey_of(&self.signing.verifying_key().to_bytes())
    }

    /// The pre-rotation hash of this key, as `nextKeyHashes` lists it (see [`key_hash_of`]).
    #[must_use]
    pub fn key_hash(&self) -> String {
        key_hash_of(&self.signing.verifying_key().to_bytes())
    }
}

/// The Ed25519 public key `key` as a Multikey (`z6Mk...`), the form in which `updateKeys` lists an update key. A
/// caller that holds only public keys compares them with a log's update keys in this form.
#[must_use]
pub fn multikey_of(key: &PublicKey) -> String {
    ed25519_multikey(key)
}

/// The pre-rotation hash of the Ed25519 public key `key`, as `nextKeyHashes` lists it: `base58btc(multihash(multikey))`
/// with SHA-256 (did:webvh v1.0 §Pre-Rotation Key Hash Generation and Verification). A caller that holds only public
/// keys compares them with a log's committed next keys in this form.
#[must_use]
pub fn key_hash_of(key: &PublicKey) -> String {
    multihash(multikey_of(key).as_bytes())
}

impl fmt::Debug for UpdateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateKey")
            .field("multikey", &self.multikey())
            .field("signing", &"<redacted>")
            .finish()
    }
}

/// Why a log entry cannot be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ControllerError {
    /// A value cannot be canonicalized: JCS here handles only integers within ±(2^53 - 1), which is all a did:webvh
    /// log needs.
    #[error("the entry holds a number JCS cannot write here")]
    Canonicalize,
    /// The path is empty or holds a character other than ASCII letters, digits, hyphens and dots, or the domain fails
    /// the profile.
    #[error("the DID's domain or path is not usable")]
    InvalidDid,
    /// The new log is over a size limit.
    #[error(transparent)]
    TooLong(#[from] CredentialError),
    /// The entry does not verify: for example a signer that is not an active update key, a `versionTime` that does not
    /// increase, an update key the previous entry did not commit to, or a move of a DID that is not portable.
    #[error("the new entry does not verify")]
    Invalid(#[source] LogError),
    /// A later entry sets `portable`, which only a first entry can.
    #[error("only a first entry can make a DID portable")]
    Portable,
    /// The bytes are not a `did.jsonl` log: not UTF-8, empty, or not ending in a newline.
    #[error("the bytes are not a did.jsonl log")]
    NotALog,
}

/// The parameters of a log entry this module writes.
#[derive(Debug, Clone, Default)]
pub struct Parameters {
    /// `updateKeys`: the Multikeys that may sign. Required in the first entry, and in every entry while pre-rotation is
    /// active.
    pub update_keys: Option<Vec<String>>,
    /// `nextKeyHashes`: the pre-rotation commitments for the next entry. Required while pre-rotation is active;
    /// `Some(vec![])` turns it off.
    pub next_key_hashes: Option<Vec<String>>,
    /// `portable`: the DID may later move to another domain, keeping its SCID. Only a first entry can set it.
    pub portable: bool,
}

impl Parameters {
    fn to_json(&self) -> Map<String, Value> {
        let mut map = Map::new();
        if self.portable {
            map.insert("portable".to_owned(), Value::Bool(true));
        }
        if let Some(keys) = &self.update_keys {
            map.insert("updateKeys".to_owned(), json!(keys));
        }
        if let Some(hashes) = &self.next_key_hashes {
            map.insert("nextKeyHashes".to_owned(), json!(hashes));
        }
        map
    }
}

/// A did:webvh log being written by its controller. It only ever holds a log that `mls_didwebvh::verify_credential`
/// accepts.
#[derive(Debug, Clone)]
pub struct DidLog {
    lines: Vec<String>,
    verified: VerifiedLog,
}

/// Whether `s` is a usable domain or path: non-empty ASCII letters, digits, hyphens and dots.
fn usable(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

impl DidLog {
    /// Creates a DID `did:webvh:<scid>:<domain>:<path>` whose first DID document lists `devices`, signed by `signer`,
    /// which must be among `parameters.update_keys`.
    pub fn create(
        domain: &str,
        path: &str,
        version_time: &str,
        parameters: &Parameters,
        signer: &UpdateKey,
        devices: &[PublicKey],
    ) -> Result<Self, ControllerError> {
        Self::create_also_known_as(domain, path, version_time, parameters, signer, devices, &[])
    }

    /// As [`DidLog::create`], with `also_known_as` as the DID document's `alsoKnownAs` (DID Core §5.1.3). Later
    /// entries written by [`DidLog::append`] keep it.
    pub fn create_also_known_as(
        domain: &str,
        path: &str,
        version_time: &str,
        parameters: &Parameters,
        signer: &UpdateKey,
        devices: &[PublicKey],
        also_known_as: &[String],
    ) -> Result<Self, ControllerError> {
        if !usable(domain) || !usable(path) {
            return Err(ControllerError::InvalidDid);
        }
        let placeholder_did = format!("did:webvh:{{SCID}}:{domain}:{path}");
        let mut params = Map::new();
        params.insert("method".to_owned(), json!("did:webvh:1.0"));
        params.insert("scid".to_owned(), json!("{SCID}"));
        params.extend(parameters.to_json());
        let preliminary = json!({
            "versionId": "{SCID}",
            "versionTime": version_time,
            "parameters": params,
            "state": document(&placeholder_did, devices, also_known_as),
        });
        // did:webvh v1.0 §Generate SCID, then the placeholder replaced everywhere.
        let scid = multihash(jcs(&preliminary)?.as_bytes());
        let text =
            serde_json::to_string(&preliminary).map_err(|_| ControllerError::Canonicalize)?;
        let mut entry: Value = serde_json::from_str(&text.replace("{SCID}", &scid))
            .map_err(|_| ControllerError::Canonicalize)?;
        // §Generate Entry Hash: the first entry's predecessor is the SCID.
        entry["versionId"] = Value::String(scid);
        let hash = multihash(jcs(&entry)?.as_bytes());
        entry["versionId"] = Value::String(format!("1-{hash}"));
        let proof = proof(signer, &entry, version_time)?;
        entry["proof"] = Value::Array(vec![proof]);
        let line = serde_json::to_string(&entry).map_err(|_| ControllerError::Canonicalize)?;
        Self::checked(vec![line])
    }

    /// Appends an entry whose DID document lists `devices`, signed by `signer`: an active update key (the previous
    /// entry's, or under pre-rotation one of this entry's `update_keys` that the previous entry committed to). The
    /// head's `alsoKnownAs` string entries are kept.
    pub fn append(
        &mut self,
        version_time: &str,
        parameters: &Parameters,
        signer: &UpdateKey,
        devices: &[PublicKey],
    ) -> Result<(), ControllerError> {
        self.append_with(version_time, parameters, signer, devices, None, None)
    }

    /// As [`DidLog::append`], and the entry moves the DID to `host` in place of its domain when one is given (the
    /// first entry must have made it portable, or the entry does not verify), and sets the DID document's `alsoKnownAs`
    /// to `also_known_as` when one is given, in place of the head's. A moved DID's document also lists the DID it moved
    /// from in `alsoKnownAs`, as did:webvh v1.0 requires. On a refusal the log is unchanged.
    pub fn append_with(
        &mut self,
        version_time: &str,
        parameters: &Parameters,
        signer: &UpdateKey,
        devices: &[PublicKey],
        host: Option<&str>,
        also_known_as: Option<&[String]>,
    ) -> Result<(), ControllerError> {
        if parameters.portable {
            return Err(ControllerError::Portable);
        }
        let did = match host {
            None => self.verified.head_did().to_owned(),
            Some(host) => {
                if !usable(host) {
                    return Err(ControllerError::InvalidDid);
                }
                let rest = self
                    .verified
                    .head_did()
                    .strip_prefix("did:webvh:")
                    .and_then(|rest| rest.split_once(':'))
                    .and_then(|(_, rest)| rest.split_once(':'))
                    .map(|(_, path)| path)
                    .ok_or(ControllerError::InvalidDid)?;
                format!("did:webvh:{}:{host}:{rest}", self.verified.scid())
            }
        };
        let mut also_known_as: Vec<String> = also_known_as.map_or_else(
            || {
                self.verified
                    .head_also_known_as()
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            },
            <[String]>::to_vec,
        );
        // did:webvh v1.0 §Moving a DID: the moved DID's document lists the DID it moved from in `alsoKnownAs`.
        let previous = self.verified.head_did();
        if did != previous && !also_known_as.iter().any(|entry| entry == previous) {
            also_known_as.push(previous.to_owned());
        }
        let n = self.lines.len() + 1;
        let mut entry = json!({
            "versionId": self.verified.head_version_id(),
            "versionTime": version_time,
            "parameters": parameters.to_json(),
            "state": document(&did, devices, &also_known_as),
        });
        let hash = multihash(jcs(&entry)?.as_bytes());
        entry["versionId"] = Value::String(format!("{n}-{hash}"));
        let proof = proof(signer, &entry, version_time)?;
        entry["proof"] = Value::Array(vec![proof]);
        let line = serde_json::to_string(&entry).map_err(|_| ControllerError::Canonicalize)?;
        let mut lines = self.lines.clone();
        lines.push(line);
        *self = Self::checked(lines)?;
        Ok(())
    }

    fn checked(lines: Vec<String>) -> Result<Self, ControllerError> {
        let credential = credential_of(&lines)?;
        let verified = verify_credential(&credential).map_err(ControllerError::Invalid)?;
        Ok(Self { lines, verified })
    }

    /// The `did.jsonl` bytes, to publish (§Adding a Device, step 3).
    #[must_use]
    pub fn did_log(&self) -> Vec<u8> {
        self.lines
            .iter()
            .flat_map(|l| [l.as_bytes(), b"\n"].concat())
            .collect()
    }

    /// The verified log.
    #[must_use]
    pub const fn verified(&self) -> &VerifiedLog {
        &self.verified
    }

    /// A `did_webvh` credential carrying the whole log and no witness file, for a device's `KeyPackage`s and leaves
    /// (§Adding a Device, step 4).
    pub fn credential(&self) -> Result<DidWebvhCredential, ControllerError> {
        credential_of(&self.lines)
    }

    /// The log `did_log` holds: `did.jsonl` bytes as [`Self::did_log`] writes them, one entry per line, each line
    /// ending in a newline. Refused when the bytes are not such a log, and when the log does not verify, so a [`DidLog`]
    /// read back is one members will accept, as a written one is.
    pub fn from_did_log(did_log: &[u8]) -> Result<Self, ControllerError> {
        let text = std::str::from_utf8(did_log).map_err(|_| ControllerError::NotALog)?;
        let body = text
            .strip_suffix('\n')
            .filter(|body| !body.is_empty())
            .ok_or(ControllerError::NotALog)?;
        Self::checked(body.split('\n').map(str::to_owned).collect())
    }

    /// The log's entries, in order: one `did.jsonl` line each, without its newline.
    #[must_use]
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// The log as it was at version `version_number` (1 is the first entry): what a device that has not updated its
    /// credential carries.
    #[must_use]
    pub fn prefix(&self, version_number: usize) -> Option<Self> {
        if version_number == 0 || version_number > self.lines.len() {
            return None;
        }
        Self::checked(self.lines[..version_number].to_vec()).ok()
    }
}

fn credential_of(lines: &[String]) -> Result<DidWebvhCredential, ControllerError> {
    let log: Vec<u8> = lines
        .iter()
        .flat_map(|l| [l.as_bytes(), b"\n"].concat())
        .collect();
    Ok(DidWebvhCredential::new(log, Vec::new())?)
}

/// The eddsa-jcs-2022 Data Integrity proof of `document` by `key`.
fn proof(key: &UpdateKey, document: &Value, created: &str) -> Result<Value, ControllerError> {
    let multikey = key.multikey();
    let mut proof = json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": format!("did:key:{multikey}#{multikey}"),
        "created": created,
        "proofPurpose": "assertionMethod",
    });
    let mut hash_data = Sha256::digest(jcs(&proof)?.as_bytes()).to_vec();
    hash_data.extend_from_slice(&Sha256::digest(jcs(document)?.as_bytes()));
    let signature = key.signing.sign(&hash_data);
    if let Value::Object(fields) = &mut proof {
        fields.insert(
            "proofValue".to_owned(),
            Value::String(format!("z{}", encode_base58(&signature.to_bytes()))),
        );
    }
    Ok(proof)
}

/// A DID document listing `devices` as authorized keys: one `Multikey` verification method each, `#device-<n>`,
/// referenced from `authentication` (§Conventions, "Authorized key"), and `also_known_as` as its `alsoKnownAs` when
/// there is any.
fn document(did: &str, devices: &[PublicKey], also_known_as: &[String]) -> Value {
    let methods: Vec<Value> = devices
        .iter()
        .enumerate()
        .map(|(i, key)| {
            json!({
                "id": format!("{did}#device-{}", i + 1),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": ed25519_multikey(key),
            })
        })
        .collect();
    let authentication: Vec<Value> = (1..=devices.len())
        .map(|i| Value::String(format!("#device-{i}")))
        .collect();
    let mut document = json!({
        "@context": ["https://www.w3.org/ns/did/v1.1"],
        "id": did,
        "verificationMethod": methods,
        "authentication": authentication,
    });
    if !also_known_as.is_empty() {
        if let Value::Object(fields) = &mut document {
            fields.insert("alsoKnownAs".to_owned(), json!(also_known_as));
        }
    }
    document
}

/// `base58btc(multihash(SHA-256(data)))`.
fn multihash(data: &[u8]) -> String {
    let mut bytes = vec![0x12, 0x20];
    bytes.extend_from_slice(&Sha256::digest(data));
    encode_base58(&bytes)
}

/// The base58btc alphabet.
const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn encode_base58(bytes: &[u8]) -> String {
    let mut little_endian: Vec<u8> = Vec::new();
    for &byte in bytes {
        let mut carry = u32::from(byte);
        for digit in &mut little_endian {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58).to_le_bytes()[0];
            carry /= 58;
        }
        while carry > 0 {
            little_endian.push((carry % 58).to_le_bytes()[0]);
            carry /= 58;
        }
    }
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    std::iter::repeat_n('1', zeros)
        .chain(
            little_endian
                .iter()
                .rev()
                .map(|&d| char::from(BASE58_ALPHABET[usize::from(d)])),
        )
        .collect()
}

/// The largest integer JCS writes exactly: 2^53 - 1.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// RFC 8785 JSON Canonicalization of `value`, for the values a did:webvh log holds: no non-integer numbers.
fn jcs(value: &Value) -> Result<String, ControllerError> {
    let mut out = String::new();
    write_jcs(value, &mut out)?;
    Ok(out)
}

fn write_jcs(value: &Value, out: &mut String) -> Result<(), ControllerError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let ok = n
                .as_i64()
                .is_some_and(|i| i.unsigned_abs() <= MAX_SAFE_INTEGER)
                || n.as_u64().is_some_and(|u| u <= MAX_SAFE_INTEGER);
            if !ok {
                return Err(ControllerError::Canonicalize);
            }
            out.push_str(&n.to_string());
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 §3.2.3: members sorted by their names' UTF-16 code units.
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, (name, item)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(name, out);
                out.push(':');
                write_jcs(item, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// RFC 8785 §3.2.2.2: ECMAScript `JSON.stringify` string escaping.
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
#[path = "didwebvh_controller_tests.rs"]
mod tests;
