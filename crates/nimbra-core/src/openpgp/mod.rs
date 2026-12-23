//! OpenPGP: mail signed and encrypted with the user's own key, and other people's checked
//! and opened, as PGP/MIME (RFC 3156) on OpenPGP (RFC 9580). The S/MIME module's sibling,
//! file for file; both are reached through `protection`.
//!
//! - `identity`: the account's secret key, imported (armored or binary, its passphrase
//!   asked once and taken off) or generated, kept in the system keychain
//!   (`openpgp-{account}`), never in a file.
//! - `book`: other people's public keys, by address, in an app-wide encrypted store, with
//!   where each came from (`KeyOrigin`) and how far it is trusted (`Trust`).
//! - `autocrypt`, `wkd`: keys found without asking: the Autocrypt header, and the Web Key
//!   Directory of the address's own domain.
//! - `open`: a message read: its signature checked, its encryption undone, the message
//!   inside handed on to `mime` with the outer headers.
//! - `seal`: a message written: its body signed and/or encrypted.
//! - `engine_read`, `engine_write`, `engine_keys`: the only files that use rPGP (`pgp`),
//!   which is pinned exactly: its API changes with every minor release.
//!
//! Nothing here runs for a message that is not PGP/MIME, nor writes anything for an
//! account without a key: their bytes go through untouched.
//!
//! Security notes:
//! - A signature is only shown for the whole message (the outermost layers), and is
//!   "signed" only when a User ID of its key is the sender's address (else `Mismatch`).
//! - No plaintext without a valid integrity check (MDC or AEAD); never "show anyway".
//! - Keys and plaintext are never logged; a secret key's `Debug` shows its fingerprint
//!   alone.

pub mod autocrypt;
pub mod book;
mod engine_keys;
mod engine_read;
mod engine_write;
mod identity;
mod open;
mod seal;
pub mod wkd;

use std::sync::Arc;

use anyhow::Result;
use serde::{Deserialize, Serialize};

pub use book::{KnownKey, missing_keys};
pub(crate) use engine_keys::{PublicKey, SecretKey};
pub use identity::{export_backup, export_public, generate, import, info, refresh, remove};
pub(crate) use open::open;
pub(crate) use seal::seal;

use crate::protection::Keys;

/// The most bytes of key material taken at once (a file or paste of keys, an Autocrypt
/// header, a WKD answer): a few keys with their signatures fit with room to spare.
pub const MAX_KEY_BYTES: usize = 256 * 1024;

/// A key's fingerprint: its bytes (20 for a v4 key, 32 for a v6 one).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint(Vec<u8>);

impl Fingerprint {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// From hex, any case, with or without spaces or colons.
    pub fn from_hex(hex: &str) -> Option<Self> {
        let digits: Vec<u8> = hex
            .bytes()
            .filter(|b| !matches!(b, b' ' | b':' | b'\t'))
            .collect();
        if digits.is_empty() || !digits.len().is_multiple_of(2) {
            return None;
        }
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect::<Option<Vec<u8>>>()
            .map(Self)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Uppercase hex, without spaces: how it is stored and looked up.
    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02X}")).collect()
    }
}

/// Uppercase hex in groups of four, as GnuPG and Thunderbird show it
/// (`ABCD 1234 …`), with two spaces in the middle of a v4 one.
impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hex = self.hex();
        let groups: Vec<&str> = hex
            .as_bytes()
            .chunks(4)
            .map(|group| std::str::from_utf8(group).unwrap_or_default())
            .collect();
        let middle = (groups.len() == 10).then_some(5);
        for (at, group) in groups.iter().enumerate() {
            if at > 0 {
                f.write_str(if Some(at) == middle { "  " } else { " " })?;
            }
            f.write_str(group)?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Fingerprint({})", self.hex())
    }
}

impl Serialize for Fingerprint {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.hex())
    }
}

impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let hex = String::deserialize(deserializer)?;
        Fingerprint::from_hex(&hex).ok_or_else(|| serde::de::Error::custom("not a fingerprint"))
    }
}

/// A key, as the user is shown it (theirs or someone else's).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInfo {
    /// The primary key's fingerprint.
    pub fingerprint: Fingerprint,
    /// The User IDs, as written ("Ana Lima <ana@example.com>"), primary first.
    pub user_ids: Vec<String>,
    /// The addresses in them, lowercase.
    pub addresses: Vec<String>,
    /// When it was made, in milliseconds since the epoch.
    pub created_ms: i64,
    /// When it expires, in milliseconds since the epoch; `None` when it never does.
    pub expires_ms: Option<i64>,
    /// Its primary key's algorithm, as shown ("Ed25519", "RSA 4096").
    pub algorithm: String,
    /// It (or a subkey) can sign now.
    pub can_sign: bool,
    /// It (or a subkey) can be encrypted to now.
    pub can_encrypt: bool,
    /// The secret key is here (only the account's own).
    pub has_secret: bool,
}

impl KeyInfo {
    /// Whether one of its User IDs is for `address` (any case).
    pub fn is_for(&self, address: &str) -> bool {
        let address = address.trim().to_lowercase();
        self.addresses.contains(&address)
    }

    /// As a message's signer is shown (`protection::Certificate`).
    pub fn certificate(&self) -> crate::protection::Certificate {
        crate::protection::Certificate {
            name: self
                .user_ids
                .first()
                .map(|id| name_of(id))
                .unwrap_or_default(),
            addresses: self.addresses.clone(),
            issuer: String::new(),
            expires_ms: self.expires_ms.unwrap_or(0),
            fingerprint: self.fingerprint.to_string(),
        }
    }
}

/// The name in a User ID ("Ana Lima" of "Ana Lima <ana@example.com>"), else all of it.
fn name_of(user_id: &str) -> String {
    match user_id.split_once('<') {
        Some((name, _)) if !name.trim().is_empty() => name.trim().trim_matches('"').to_string(),
        _ => user_id.trim().to_string(),
    }
}

/// Where a public key in the book came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyOrigin {
    /// From a file or paste the user imported.
    Imported,
    /// From an Autocrypt header in mail.
    Autocrypt,
    /// From the address's own domain (Web Key Directory).
    Wkd,
    /// From a key server, on the user's request.
    Keyserver,
    /// Attached to a message (`application/pgp-keys`), added by the user.
    Attached,
    /// Typed or chosen by hand some other way.
    Manual,
}

/// How far a public key in the book is trusted for its addresses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    /// Trusted on first use: the key seen first for the address, not checked by the user.
    #[default]
    Unverified,
    /// The user compared its fingerprint, or imported it themselves.
    Verified,
    /// Another key came for an address that already had one the user verified or
    /// encrypted to: shown as a change, never swapped in silently.
    Changed,
}

/// Encrypting needs a public key for these recipients, which the book does not have yet.
/// Nothing was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingKeys(pub Vec<String>);

impl std::fmt::Display for MissingKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "No OpenPGP key to encrypt to {}.", self.0.join(", "))
    }
}

impl std::error::Error for MissingKeys {}

/// Signing or encrypting needs the account's secret key, and it has none (or it is no
/// longer in the keychain), or the one it has is not for the sender's address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoKey {
    /// The account has no OpenPGP key on this device.
    Missing,
    /// The key has no User ID for this address (an alias, say).
    NotFor(String),
    /// The key has expired, or been revoked.
    Expired,
}

impl std::fmt::Display for NoKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoKey::Missing => f.write_str("This account has no OpenPGP key."),
            NoKey::NotFor(address) => write!(f, "The OpenPGP key is not for {address}."),
            NoKey::Expired => f.write_str("The OpenPGP key has expired."),
        }
    }
}

impl std::error::Error for NoKey {}

/// Why a key was not imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportError {
    /// The key is protected with a passphrase and none was given: ask for it, once.
    NeedsPassphrase,
    /// The passphrase does not unlock it.
    WrongPassphrase,
    /// It is not an OpenPGP key (or is damaged, or too large: `MAX_KEY_BYTES`).
    Unreadable,
    /// It is a public key where a secret key was asked for.
    NoSecretKey,
    /// It has no User ID for the account's address.
    NotForAddress,
    /// It can neither sign nor be encrypted to (expired, revoked, or an unsupported
    /// algorithm).
    Unusable,
    /// The keychain or the store refused it.
    Keychain,
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ImportError::NeedsPassphrase => "This key is protected with a passphrase.",
            ImportError::WrongPassphrase => "The passphrase does not unlock this key.",
            ImportError::Unreadable => "This is not an OpenPGP key.",
            ImportError::NoSecretKey => "This is a public key; a secret key is needed.",
            ImportError::NotForAddress => "This key is not for this account's address.",
            ImportError::Unusable => "This key has expired, was revoked, or cannot be used.",
            ImportError::Keychain => "The system keychain did not take the key.",
        })
    }
}

impl std::error::Error for ImportError {}

impl Keys {
    /// The account's OpenPGP secret key, if it has one. Blocking: may wait on the keychain
    /// the first time.
    pub(crate) fn openpgp(&self) -> Result<Option<Arc<SecretKey>>> {
        #[cfg(test)]
        if let Some(held) = &self.held_openpgp {
            return Ok(Some(held.clone()));
        }
        match self.account() {
            Some(account) => identity::loaded(account),
            None => Ok(None),
        }
    }

    /// Keys holding `secret` for `address`, in place of the keychain's (tests).
    #[cfg(test)]
    pub(crate) fn holding_openpgp(secret: SecretKey, address: &str) -> Self {
        Self {
            address: address.to_string(),
            held_openpgp: Some(Arc::new(secret)),
            ..Self::default()
        }
    }
}

/// rPGP reads bytes from strangers: mail, the keys it carries, keys found on the web and
/// files picked to import. Should it panic on any of them, that must not end the app, for
/// anyone, key or not: each entry point in `engine_read` and `engine_keys` that reads such
/// bytes runs through here, and a panic becomes `fallback`, its answer for bytes it can't
/// read (no signature checked, not decrypted, not a key). Nothing of the bytes is logged.
pub(super) fn guarded<T>(fallback: impl FnOnce() -> T, read: impl FnOnce() -> T) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(read)).unwrap_or_else(|_| {
        eprintln!("nimbra: OpenPGP could not read a message or key, and left it unread");
        fallback()
    })
}

#[cfg(test)]
mod tests;
