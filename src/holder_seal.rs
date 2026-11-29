//! A small secret sealed to several holders, each able to open it alone (RFC 9180 Base mode, through
//! [`crate::reader_seal`]).
//!
//! The secret is sealed to each holder's reader key separately, so every holder opens its own copy and no holder's
//! seal reveals anything about another's. A seal is bound, through `info`, to the caller's `context` and to the
//! holder's public key: a copy moved to another context, or presented as another holder's, does not open.
//!
//! The holders are given as a list, and the list is refused when it is empty, names a holder twice, or names a key the
//! caller has `excluded`. The exclusion is for a key that must never hold the secret, such as the key of the device
//! that is about to hand it over.
//!
//! Encoding (`to_bytes`): the version byte 1; the holder count as a big-endian `u16`; then, per holder, its 32-byte
//! public key, its 32-byte encapsulated key, and its ciphertext behind a big-endian `u16` length. `from_bytes` refuses
//! any other version, a short or trailing input, a duplicate holder, and a malformed key.

use zeroize::Zeroizing;

use crate::reader_seal::{self, ReaderKeyPair, ReaderPublicKey, ReaderSealError, KEY_LEN};

/// The format version `to_bytes` writes and `from_bytes` reads.
const VERSION: u8 = 1;

/// The label every seal's `info` starts with.
const INFO_LABEL: &[u8] = b"sealed to holders v1";

/// The most holders one seal names.
// LIMIT-REASON: encoding: the holder count is a u16, and a recipient list is a handful of devices
pub const MAX_HOLDERS: usize = 64;

/// The longest secret sealed.
// LIMIT-REASON: encoding: each ciphertext length is a u16; the secrets sealed here are keys
pub const MAX_SECRET_LEN: usize = 1024;

/// Why a seal or an open was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HolderSealError {
    /// The list of holders is empty, or longer than [`MAX_HOLDERS`].
    #[error("a secret is sealed to between one and {MAX_HOLDERS} holders")]
    Holders,
    /// A holder is named twice.
    #[error("a holder is named twice")]
    DuplicateHolder,
    /// A holder is a key the caller excluded.
    #[error("a holder is a key that must not hold this secret")]
    ExcludedHolder,
    /// The secret is empty or longer than [`MAX_SECRET_LEN`].
    #[error("the secret is empty or too long")]
    Secret,
    /// The key opening it is not one of the holders.
    #[error("the key is not one of the holders")]
    NotAHolder,
    /// The encoding is malformed.
    #[error("the sealed secret is malformed")]
    Encoding,
    /// A seal or an open failed in the reader seal.
    #[error(transparent)]
    Reader(#[from] ReaderSealError),
}

/// One holder's copy of the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HolderCopy {
    holder: ReaderPublicKey,
    enc: [u8; KEY_LEN],
    ciphertext: Vec<u8>,
}

/// A secret sealed to its holders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedToHolders {
    copies: Vec<HolderCopy>,
}

/// The `info` a holder's copy is sealed under: the label, the context behind its length, and the holder's key.
fn info(context: &[u8], holder: &ReaderPublicKey) -> Result<Vec<u8>, HolderSealError> {
    let length = u16::try_from(context.len()).map_err(|_| HolderSealError::Encoding)?;
    let mut info = Vec::with_capacity(INFO_LABEL.len() + 2 + context.len() + KEY_LEN);
    info.extend_from_slice(INFO_LABEL);
    info.extend_from_slice(&length.to_be_bytes());
    info.extend_from_slice(context);
    // Defence in depth: HPKE already binds each copy to its recipient's key, so a copy opened under another holder's
    // key fails whether or not the key is named here. Naming it in `info` as well keeps that binding explicit and
    // independent of the KEM. No test can tell the two apart.
    info.extend_from_slice(holder.as_bytes());
    Ok(info)
}

/// Seal `secret` to each of `holders`, bound to `context`. Refused when `holders` is empty or too long, names a key
/// twice, or names any key in `excluded`, and when `secret` is empty or too long.
pub fn seal_to_holders(
    secret: &[u8],
    holders: &[ReaderPublicKey],
    excluded: &[ReaderPublicKey],
    context: &[u8],
) -> Result<SealedToHolders, HolderSealError> {
    if holders.is_empty() || holders.len() > MAX_HOLDERS {
        return Err(HolderSealError::Holders);
    }
    if secret.is_empty() || secret.len() > MAX_SECRET_LEN {
        return Err(HolderSealError::Secret);
    }
    for (i, holder) in holders.iter().enumerate() {
        if holders[..i].contains(holder) {
            return Err(HolderSealError::DuplicateHolder);
        }
        if excluded.contains(holder) {
            return Err(HolderSealError::ExcludedHolder);
        }
    }
    let copies = holders
        .iter()
        .map(|holder| {
            let (enc, ciphertext) = reader_seal::seal(holder, &info(context, holder)?, secret)?;
            Ok(HolderCopy {
                holder: *holder,
                enc,
                ciphertext,
            })
        })
        .collect::<Result<_, HolderSealError>>()?;
    Ok(SealedToHolders { copies })
}

impl SealedToHolders {
    /// The holders' public keys, in the order they were given.
    #[must_use]
    pub fn holders(&self) -> Vec<ReaderPublicKey> {
        self.copies.iter().map(|copy| copy.holder).collect()
    }

    /// The secret, opened by `holder` under `context`. Refused when `holder` is not one of the holders, and when its
    /// copy does not open under `context`.
    pub fn open(
        &self,
        holder: &ReaderKeyPair,
        context: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, HolderSealError> {
        let copy = self
            .copies
            .iter()
            .find(|copy| copy.holder == holder.public)
            .ok_or(HolderSealError::NotAHolder)?;
        Ok(reader_seal::open(
            &holder.secret,
            &copy.enc,
            &info(context, &copy.holder)?,
            &copy.ciphertext,
        )?)
    }

    /// The encoding described in the module documentation.
    pub fn to_bytes(&self) -> Result<Vec<u8>, HolderSealError> {
        let count = u16::try_from(self.copies.len()).map_err(|_| HolderSealError::Encoding)?;
        let mut out = vec![VERSION];
        out.extend_from_slice(&count.to_be_bytes());
        for copy in &self.copies {
            let length =
                u16::try_from(copy.ciphertext.len()).map_err(|_| HolderSealError::Encoding)?;
            out.extend_from_slice(copy.holder.as_bytes());
            out.extend_from_slice(&copy.enc);
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(&copy.ciphertext);
        }
        Ok(out)
    }

    /// A sealed secret from its encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HolderSealError> {
        fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], HolderSealError> {
            let (head, tail) = rest.split_at_checked(n).ok_or(HolderSealError::Encoding)?;
            *rest = tail;
            Ok(head)
        }
        let mut rest = bytes;
        if take(&mut rest, 1)? != [VERSION] {
            return Err(HolderSealError::Encoding);
        }
        let count = usize::from(u16::from_be_bytes(
            take(&mut rest, 2)?
                .try_into()
                .map_err(|_| HolderSealError::Encoding)?,
        ));
        if count == 0 || count > MAX_HOLDERS {
            return Err(HolderSealError::Encoding);
        }
        let mut copies: Vec<HolderCopy> = Vec::with_capacity(count);
        for _ in 0..count {
            let holder = ReaderPublicKey::from_bytes(take(&mut rest, KEY_LEN)?)?;
            if copies.iter().any(|copy| copy.holder == holder) {
                return Err(HolderSealError::DuplicateHolder);
            }
            let enc: [u8; KEY_LEN] = take(&mut rest, KEY_LEN)?
                .try_into()
                .map_err(|_| HolderSealError::Encoding)?;
            let length = usize::from(u16::from_be_bytes(
                take(&mut rest, 2)?
                    .try_into()
                    .map_err(|_| HolderSealError::Encoding)?,
            ));
            let ciphertext = take(&mut rest, length)?.to_vec();
            copies.push(HolderCopy {
                holder,
                enc,
                ciphertext,
            });
        }
        if !rest.is_empty() {
            return Err(HolderSealError::Encoding);
        }
        Ok(Self { copies })
    }
}

#[cfg(test)]
#[path = "holder_seal_tests.rs"]
mod tests;
