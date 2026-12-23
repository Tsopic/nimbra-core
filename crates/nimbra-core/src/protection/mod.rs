//! Signed and encrypted mail, whichever standard it is in: the types a message read and a
//! message written carry, the account's keys, and the one place that sends a message to
//! S/MIME (`smime`) or OpenPGP (`openpgp`).
//!
//! - Reading: `open` looks at the message's own `Content-Type` and its `protocol`
//!   (RFC 1847) and hands it to `smime::open` or `openpgp::open`, which take their layers
//!   off; anything else goes through untouched (`openpgp::open` looks at its bytes alone).
//!   `application/(x-)pkcs7-*` and `multipart/signed` with `protocol` `application/(x-)
//!   pkcs7-signature`, or with none, are S/MIME; `multipart/signed` with `application/pgp-signature` and
//!   `multipart/encrypted` with `application/pgp-encrypted` are OpenPGP (RFC 3156). One
//!   standard's layer nested inside the other's is not opened.
//! - Writing: `seal` hands the built entity to `smime::seal` or `openpgp::seal` by
//!   `Protection::scheme`. Nothing asked: the entity as it is, byte for byte.
//!
//! Stored shapes, kept readable both ways:
//! - `Security`, on `mail::Message` and `listing::Header` (JSON), and `Protection`, on
//!   `mail::Outgoing`, `mail::Draft` and in `settings`, carry `scheme`. Its serde names are
//!   `"smime"` (the default, never written) and `"openpgp"`. A row or setting kept before
//!   reads as S/MIME, as it was. An older version reading a newer row ignores the field
//!   (serde ignores unknown fields; nothing here denies them), so it sees OpenPGP mail as
//!   S/MIME-shaped: verdicts and encryption states are the same variants for both, and no
//!   new variant is ever added to `Verdict` or `Encryption`, which an older version could
//!   not read.
//! - A draft notes what it asks for in `PROTECTION_HEADER`: `sign`, `encrypt` or both, by
//!   commas, as before for S/MIME, and with `openpgp` first for OpenPGP
//!   (`X-Nimbra-Protection: openpgp, sign, encrypt`). Tokens are matched in any case and
//!   unknown ones ignored, so an older version reads an OpenPGP draft as asking for
//!   S/MIME: sent from there it is sealed with S/MIME, which fails with `NoCertificate` for
//!   an account without a certificate rather than going out as the self-encrypted draft.
//!   (It cannot open the draft's OpenPGP encryption either way: such a draft is only
//!   editable where its key is.)

pub(crate) mod layers;

use std::borrow::Cow;

use anyhow::Result;
use mail_parser::MessageParser;
use serde::{Deserialize, Serialize};

/// What the user asked for a message they write.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Protection {
    /// Signed with the sender's certificate or key.
    pub sign: bool,
    /// Encrypted to every recipient's certificate or key and the sender's own.
    pub encrypt: bool,
    /// Which standard: S/MIME unless chosen. Not written for S/MIME, so what was kept
    /// before reads the same.
    #[serde(skip_serializing_if = "Scheme::is_smime")]
    pub scheme: Scheme,
}

impl Protection {
    pub fn any(self) -> bool {
        self.sign || self.encrypt
    }
}

/// The standard a message is signed or encrypted with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Scheme {
    /// S/MIME (RFC 8551): certificates from an authority.
    #[default]
    #[serde(rename = "smime")]
    Smime,
    /// OpenPGP (RFC 9580), as PGP/MIME (RFC 3156).
    #[serde(rename = "openpgp")]
    OpenPgp,
}

impl Scheme {
    pub fn is_smime(&self) -> bool {
        *self == Scheme::Smime
    }
}

/// What a message read was protected with.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Security {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
    #[serde(skip_serializing_if = "Encryption::is_none")]
    pub encryption: Encryption,
    /// Which standard the signature and encryption are in. Not written for S/MIME, so rows
    /// kept before OpenPGP read as S/MIME, as they are.
    #[serde(skip_serializing_if = "Scheme::is_smime")]
    pub scheme: Scheme,
}

impl Security {
    pub fn is_none(&self) -> bool {
        self.signature.is_none() && self.encryption.is_none()
    }
}

/// A message's signature, as checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub verdict: Verdict,
    /// The certificate or key it was signed with, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<Certificate>,
}

/// The same four verdicts for both standards. For OpenPGP: `Trusted` is a key the user
/// verified or imported themselves, `Untrusted` one learned on its own (Autocrypt, WKD, a
/// key server, an attached key) or not known, `Mismatch` a key with no User ID for the
/// sender's address, `Invalid` a bad or unusable signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Intact, by a certificate for the sender's address that a certificate authority the
    /// system trusts vouches for (S/MIME), or a key the user vouched for (OpenPGP).
    Trusted,
    /// Intact, but no trusted authority vouches for the certificate (self-signed, an
    /// unknown authority, expired), or the key was not vouched for.
    Untrusted,
    /// Intact, but the certificate or key is for another address than the sender's.
    Mismatch,
    /// Changed since it was signed, or not a signature that can be checked.
    Invalid,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Encryption {
    #[default]
    None,
    /// It was encrypted, and was opened with the account's certificate or key.
    Decrypted,
    /// It is encrypted to a certificate or key this device does not have (or cannot read).
    Locked,
}

impl Encryption {
    pub fn is_none(&self) -> bool {
        *self == Encryption::None
    }
}

/// A certificate or key, as the user is shown it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Certificate {
    /// Its subject's common name (S/MIME), or its primary User ID's name (OpenPGP).
    pub name: String,
    /// The addresses it is for, lowercase.
    pub addresses: Vec<String>,
    /// Who issued it: the issuer's organisation, else its common name. Empty for OpenPGP.
    pub issuer: String,
    /// When it expires, in milliseconds since the epoch; 0 for an OpenPGP key that never
    /// does.
    pub expires_ms: i64,
    /// S/MIME: its SHA-256 fingerprint, as uppercase hex pairs joined by colons. OpenPGP:
    /// the key's fingerprint as `openpgp::Fingerprint` shows it.
    pub fingerprint: String,
}

impl Certificate {
    /// Whether it is for `address` (any case).
    pub fn is_for(&self, address: &str) -> bool {
        let address = address.trim().to_lowercase();
        self.addresses.contains(&address)
    }
}

/// An account's certificates and keys, for reading and writing its mail: the account id
/// says which identities in the keychain (`smime-{account}`, `openpgp-{account}`), the
/// address is the sender's when a message names none. One handle for both standards, so
/// providers make it once (`Keys::of`).
#[derive(Clone, Debug, Default)]
pub struct Keys {
    pub(crate) account: Option<String>,
    pub(crate) address: String,
    /// An S/MIME identity a test holds, in place of the keychain's.
    #[cfg(test)]
    pub(crate) held: Option<std::sync::Arc<crate::smime::Identity>>,
    /// An OpenPGP secret key a test holds, in place of the keychain's.
    #[cfg(test)]
    pub(crate) held_openpgp: Option<std::sync::Arc<crate::openpgp::SecretKey>>,
}

impl Keys {
    // Tests' builds have more fields.
    #[allow(clippy::needless_update)]
    pub fn of(account: &str, address: &str) -> Self {
        Self {
            account: Some(account.to_string()),
            address: address.trim().to_lowercase(),
            ..Self::default()
        }
    }

    /// No account's: signatures are still checked, nothing is decrypted or signed (a
    /// message opened from a file).
    pub fn none() -> Self {
        Self::default()
    }

    /// The account's own address, lowercase.
    pub(crate) fn address(&self) -> &str {
        &self.address
    }

    /// The account's id, `None` for `Keys::none()`.
    pub(crate) fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }
}

/// A message with its signature and encryption layers taken off.
pub(crate) struct Opened<'a> {
    /// The message to read: `raw` itself when it was not signed or encrypted.
    pub raw: Cow<'a, [u8]>,
    pub security: Security,
}

impl<'a> Opened<'a> {
    /// `raw` as it is, with nothing to say.
    pub(crate) fn plain(raw: &'a [u8]) -> Self {
        Self {
            raw: Cow::Borrowed(raw),
            security: Security::default(),
        }
    }
}

/// Which standard a message (or part) of this `type/subtype` and `protocol` is signed or
/// encrypted with as a whole, if any. Both are matched in any case.
pub fn scheme_of(kind: &str, protocol: Option<&str>) -> Option<Scheme> {
    let kind = kind.trim().to_ascii_lowercase();
    let protocol = protocol.map(|protocol| protocol.trim().to_ascii_lowercase());
    match (kind.as_str(), protocol.as_deref()) {
        ("application/pkcs7-mime" | "application/x-pkcs7-mime", _) => Some(Scheme::Smime),
        // With no `protocol` at all, as old or broken S/MIME senders write it: S/MIME, as it
        // always was read. Only an OpenPGP protocol says otherwise.
        (
            "multipart/signed",
            Some("application/pkcs7-signature" | "application/x-pkcs7-signature") | None,
        ) => Some(Scheme::Smime),
        ("multipart/signed", Some("application/pgp-signature"))
        | ("multipart/encrypted", Some("application/pgp-encrypted")) => Some(Scheme::OpenPgp),
        _ => None,
    }
}

/// Takes `raw`'s signature and encryption off, by the standard its `Content-Type` says.
/// Ordinary mail is handed back as it is.
pub(crate) fn open<'a>(raw: &'a [u8], keys: &Keys) -> Opened<'a> {
    let scheme = MessageParser::default()
        .parse_headers(raw)
        .and_then(|head| {
            let kind = head.content_type()?;
            scheme_of(
                &format!("{}/{}", kind.ctype(), kind.subtype().unwrap_or_default()),
                kind.attribute("protocol"),
            )
        });
    match scheme {
        Some(Scheme::Smime) => crate::smime::open(raw, keys),
        // OpenPGP, or nothing: inline PGP and Exchange's rewritten PGP/MIME have no type of
        // their own; `openpgp::open` hands any other mail back as it is.
        Some(Scheme::OpenPgp) | None => crate::openpgp::open(raw, keys),
    }
}

/// The entity as it goes out: as it is when nothing is asked; else signed and/or
/// encrypted by the standard `protection.scheme` names (`smime::seal`, `openpgp::seal`,
/// which say how and what they fail with), to `recipients` (To and Cc) and `bcc`. OpenPGP
/// encrypts to Bcc recipients anonymously; S/MIME to them as to the others, as before.
pub(crate) fn seal(
    entity: Vec<u8>,
    protection: Protection,
    keys: &Keys,
    sender: &str,
    recipients: &[String],
    bcc: &[String],
    draft: bool,
) -> Result<Vec<u8>> {
    if !protection.any() {
        return Ok(entity);
    }
    match protection.scheme {
        Scheme::Smime => {
            let everyone = [recipients, bcc].concat();
            crate::smime::seal(entity, protection, keys, sender, &everyone, draft)
        }
        Scheme::OpenPgp => {
            crate::openpgp::seal(entity, protection, keys, sender, recipients, bcc, draft)
        }
    }
}

/// The header a draft notes its protection in (see the module's docs).
pub(crate) const PROTECTION_HEADER: &str = "X-Nimbra-Protection";

/// The token that marks a `PROTECTION_HEADER` value as OpenPGP's.
const OPENPGP_TOKEN: &str = "openpgp";

impl Protection {
    /// The value of `PROTECTION_HEADER` that asks for this.
    pub(crate) fn header_value(self) -> String {
        [
            (self.scheme == Scheme::OpenPgp, OPENPGP_TOKEN),
            (self.sign, "sign"),
            (self.encrypt, "encrypt"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(", ")
    }
}

/// What a `PROTECTION_HEADER` value asks for (nothing it does not know).
pub(crate) fn protection_of(value: &str) -> Protection {
    let asks = |name: &str| {
        value
            .split(',')
            .any(|word| word.trim().eq_ignore_ascii_case(name))
    };
    Protection {
        sign: asks("sign"),
        encrypt: asks("encrypt"),
        scheme: if asks(OPENPGP_TOKEN) {
            Scheme::OpenPgp
        } else {
            Scheme::Smime
        },
    }
}

#[cfg(test)]
mod tests;
