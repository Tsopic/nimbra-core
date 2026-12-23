//! S/MIME: messages signed and encrypted with the user's own certificate, and other
//! people's checked and opened.
//!
//! - `identity`: the user's certificate and private key for an account, imported from a
//!   PKCS#12 file and kept in the system keychain, never in a file.
//! - `book`: the certificates people sent in trusted signatures, to encrypt to them.
//! - `trust`: the system's certificate authorities, which decide whether a signature is
//!   trusted.
//! - `open`: a message read: its signature checked, its encryption undone, and the message
//!   inside handed on to `mime` with the outer headers.
//! - `seal`: a message written: its body signed and/or encrypted.
//! - `cms`: the only part that touches OpenSSL.
//!
//! Nothing here runs for a message that is not S/MIME, nor for an account without a
//! certificate: their bytes go through untouched.
//!
//! Security notes:
//! - A signature is only shown for the whole message (the outermost layers): a signed part
//!   nested inside an unsigned message says nothing about the rest.
//! - A signature whose certificate is for another address than the sender's is a
//!   `Mismatch`, never trusted.
//! - Only certificates from trusted signatures are collected to encrypt to: an untrusted
//!   one could be anyone's key under the sender's name.

mod book;
mod cms;
mod identity;
mod open;
mod seal;
mod trust;

#[cfg(test)]
pub(crate) mod tests;

use std::sync::Arc;

use anyhow::Result;

pub use book::missing_certificates;
pub use identity::{ImportError, certificate, import, remove};
pub(crate) use open::open;
pub(crate) use seal::seal;

/// The types both standards share, where they always were for S/MIME.
pub use crate::protection::{
    Certificate, Encryption, Keys, Protection, Scheme, Security, Signature, Verdict,
};
#[cfg(test)]
use crate::protection::{PROTECTION_HEADER, protection_of};
pub(crate) use identity::Identity;

impl Keys {
    /// The account's S/MIME identity, if it has one. Blocking: may wait on the keychain
    /// the first time.
    fn identity(&self) -> Result<Option<Arc<Identity>>> {
        #[cfg(test)]
        if let Some(held) = &self.held {
            return Ok(Some(held.clone()));
        }
        match &self.account {
            Some(account) => identity::loaded(account),
            None => Ok(None),
        }
    }

    #[cfg(test)]
    fn holding(identity: Identity, address: &str) -> Self {
        Self {
            address: address.to_string(),
            held: Some(Arc::new(identity)),
            ..Self::default()
        }
    }
}

/// Encrypting needs a certificate for these recipients, which no trusted signature from
/// them brought yet. Nothing was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingCertificates(pub Vec<String>);

impl std::fmt::Display for MissingCertificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "No certificate to encrypt to {}.", self.0.join(", "))
    }
}

impl std::error::Error for MissingCertificates {}

/// Signing or encrypting needs the account's certificate, and it has none (or its key is
/// no longer in the keychain), or the one it has is not for the sender's address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoCertificate {
    /// The account has no certificate on this device.
    Missing,
    /// The certificate is not for this address (an alias, say).
    NotFor(String),
    /// The certificate has expired.
    Expired,
}

impl std::fmt::Display for NoCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoCertificate::Missing => f.write_str("This account has no S/MIME certificate."),
            NoCertificate::NotFor(address) => {
                write!(f, "The S/MIME certificate is not for {address}.")
            }
            NoCertificate::Expired => f.write_str("The S/MIME certificate has expired."),
        }
    }
}

impl std::error::Error for NoCertificate {}
