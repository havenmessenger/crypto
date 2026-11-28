//! did:webvh logs for the crate's tests: created by the `mls-didwebvh` crate's controller, and extended either by it or,
//! for what it does not write (an entry that changes the DID document's `alsoKnownAs`), by [`append_naming`] here,
//! following did:webvh v1.0's entry construction as that controller does. Every log is checked by
//! `mls_didwebvh::verify_credential` before it is handed out, so a test never runs on a log the crate would refuse.

use ed25519_dalek::{Signer as _, SigningKey};
use mls_didwebvh::controller::{DidLog, Parameters, UpdateKey};
use mls_didwebvh::{CodePoints, DidWebvhCredential, PublicKey};
use openmls::prelude::{Credential, CredentialType};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The Ed25519 public key whose RFC 8032 private key is `[seed; 32]`: a device key a log can authorize.
pub(crate) fn device(seed: u8) -> PublicKey {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

/// An MLS credential of the `did_webvh` type read by default, carrying `credential`.
pub(crate) fn mls_credential(credential: &DidWebvhCredential) -> Credential {
    Credential::new(
        CredentialType::Other(CodePoints::DEFAULT.credential_type()),
        credential.encode().unwrap(),
    )
}

/// The MLS credential carrying the whole of `log`.
pub(crate) fn of(log: &DidLog) -> Credential {
    mls_credential(&log.credential().unwrap())
}

/// A one-entry log at `example.com/<path>` authorizing `devices` and naming `also_known_as`, written by the crate's
/// controller under the update key `[seed; 32]`, without pre-rotation.
pub(crate) fn log(path: &str, seed: u8, devices: &[PublicKey], also_known_as: &[&str]) -> DidLog {
    let key = UpdateKey::from_seed(&[seed; 32]);
    DidLog::create_also_known_as(
        "example.com",
        path,
        "2026-11-26T10:00:00Z",
        &Parameters {
            update_keys: Some(vec![key.multikey()]),
            next_key_hashes: None,
        },
        &key,
        devices,
        &also_known_as
            .iter()
            .map(|uri| (*uri).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

/// `log` with one more entry by the crate's controller, under the same update key `[seed; 32]`, authorizing `devices`
/// and keeping the head's `alsoKnownAs`.
pub(crate) fn appended(log: &DidLog, seed: u8, devices: &[PublicKey]) -> DidLog {
    let mut log = log.clone();
    let n = log.verified().version_ids().len() + 1;
    log.append(
        &format!("2026-11-26T10:00:{n:02}Z"),
        &Parameters::default(),
        &UpdateKey::from_seed(&[seed; 32]),
        devices,
    )
    .unwrap();
    log
}

/// The MLS credential of `log` with one more entry, under its update key `[seed; 32]`, authorizing `devices` and naming
/// `also_known_as` in place of the head's `alsoKnownAs`, which the crate's controller never changes.
pub(crate) fn append_naming(
    log: &DidLog,
    seed: u8,
    devices: &[PublicKey],
    also_known_as: &[&str],
) -> Credential {
    let head = log.verified();
    let n = head.version_ids().len() + 1;
    let time = format!("2026-11-26T10:00:{n:02}Z");
    let also_known_as: Vec<String> = also_known_as.iter().map(|uri| (*uri).to_owned()).collect();
    let mut entry = json!({
        "versionId": head.head_version_id(),
        "versionTime": time,
        "parameters": {},
        "state": document(head.head_did(), devices, &also_known_as),
    });
    // did:webvh v1.0 §Generate Entry Hash: the hash of the entry with its predecessor's versionId, then the number.
    let hash = multihash(jcs(&entry).as_bytes());
    entry["versionId"] = Value::String(format!("{n}-{hash}"));
    let key = SigningKey::from_bytes(&[seed; 32]);
    let multikey = mls_didwebvh::ed25519_multikey(&key.verifying_key().to_bytes());
    let mut proof = json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": format!("did:key:{multikey}#{multikey}"),
        "created": time,
        "proofPurpose": "assertionMethod",
    });
    let mut hash_data = Sha256::digest(jcs(&proof).as_bytes()).to_vec();
    hash_data.extend_from_slice(&Sha256::digest(jcs(&entry).as_bytes()));
    proof["proofValue"] = Value::String(format!("z{}", base58(&key.sign(&hash_data).to_bytes())));
    entry["proof"] = json!([proof]);
    let mut lines = log.did_log();
    lines.extend_from_slice(serde_json::to_string(&entry).unwrap().as_bytes());
    lines.push(b'\n');
    let credential = DidWebvhCredential::new(lines, Vec::new()).unwrap();
    mls_didwebvh::verify_credential(&credential).expect("the appended log verifies");
    mls_credential(&credential)
}

/// A DID document listing `devices`, each a `Multikey` verification method referenced from `authentication`, as the
/// crate's controller writes one.
fn document(did: &str, devices: &[PublicKey], also_known_as: &[String]) -> Value {
    let methods: Vec<Value> = devices
        .iter()
        .enumerate()
        .map(|(i, key)| {
            json!({
                "id": format!("{did}#device-{}", i + 1),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": mls_didwebvh::ed25519_multikey(key),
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
        document["alsoKnownAs"] = json!(also_known_as);
    }
    document
}

/// `base58btc(multihash(SHA-256(data)))`.
fn multihash(data: &[u8]) -> String {
    let mut bytes = vec![0x12, 0x20];
    bytes.extend_from_slice(&Sha256::digest(data));
    base58(&bytes)
}

fn base58(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u8> = Vec::new();
    for &byte in bytes {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = u8::try_from(carry % 58).unwrap();
            carry /= 58;
        }
        while carry > 0 {
            digits.push(u8::try_from(carry % 58).unwrap());
            carry /= 58;
        }
    }
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    std::iter::repeat_n('1', zeros)
        .chain(
            digits
                .iter()
                .rev()
                .map(|&d| char::from(ALPHABET[usize::from(d)])),
        )
        .collect()
}

/// RFC 8785 canonical JSON for the values a log holds: strings, booleans, arrays and objects, members sorted by their
/// UTF-16 code units.
fn jcs(value: &Value) -> String {
    match value {
        Value::Object(members) => {
            let mut members: Vec<(&String, &Value)> = members.iter().collect();
            members.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            let body: Vec<String> = members
                .into_iter()
                .map(|(name, item)| {
                    format!("{}:{}", serde_json::to_string(name).unwrap(), jcs(item))
                })
                .collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(items) => {
            let body: Vec<String> = items.iter().map(jcs).collect();
            format!("[{}]", body.join(","))
        }
        other => serde_json::to_string(other).unwrap(),
    }
}
