//! A message written as PGP/MIME (RFC 3156): its MIME entity (the body with its own
//! `Content-*` headers) is wrapped, and the message's headers stay outside.
//!
//! - Signed: `multipart/signed; protocol="application/pgp-signature"; micalg=pgp-<hash>`,
//!   the entity byte for byte and a detached signature (`signature.asc`). The entity has
//!   CRLF lines and base64 parts (`Outgoing::build`), 7-bit as RFC 3156 asks, so servers on
//!   the way have nothing to rewrite.
//! - Encrypted: `multipart/encrypted; protocol="application/pgp-encrypted"`, a `Version: 1`
//!   part and `encrypted.asc` (inline, as Thunderbird writes it), to every recipient and
//!   the sender, so the Sent copy stays readable. Bcc recipients are encrypted to
//!   anonymously (a wildcard key ID), so the message names none of them. Signed inside the encryption (one
//!   OpenPGP message, RFC 3156 §6.2), never signed in the clear as well.
//! - A draft is only ever read by its writer: an encrypted one is encrypted to the sender
//!   alone, and none is signed (`protection::PROTECTION_HEADER` notes what it asks for, so
//!   it is sealed for real when it is sent).

use anyhow::Result;

use super::engine_write::{self, Unusable};
use super::{MissingKeys, NoKey, PublicKey};
use crate::mail::random_hex;
use crate::protection::{Keys, Protection};

/// The entity as it goes out: as it is when nothing is asked (or a draft asks only to be
/// signed); else signed and/or encrypted with `keys`' OpenPGP key when `sender` is one of
/// its addresses. Fails with `NoKey` without a key for `sender`, and with `MissingKeys`
/// when a recipient has none in the book.
pub(crate) fn seal(
    entity: Vec<u8>,
    protection: Protection,
    keys: &Keys,
    sender: &str,
    recipients: &[String],
    bcc: &[String],
    draft: bool,
) -> Result<Vec<u8>> {
    if !protection.any() || (draft && !protection.encrypt) {
        return Ok(entity);
    }
    let secret = keys.openpgp()?.ok_or(NoKey::Missing)?;
    if draft {
        if !engine_write::can_encrypt_to(&secret) {
            return Err(NoKey::Expired.into());
        }
        return encrypted(&engine_write::encrypt(
            &entity,
            &[secret.public()],
            &[],
            None,
        )?);
    }
    match engine_write::check_own(&secret, sender, protection.sign, protection.encrypt) {
        Ok(()) => {}
        Err(Unusable::NotFor) => return Err(NoKey::NotFor(sender.to_string()).into()),
        Err(Unusable::Expired) => return Err(NoKey::Expired.into()),
    }
    if protection.encrypt {
        // The sender's own copy is encrypted to their own key, never to the book's.
        let own = |address: &String| {
            let address = address.trim().to_lowercase();
            address == sender.trim().to_lowercase() || address == keys.address()
        };
        let seen = |list: &[String], address: &String| {
            let address = address.trim().to_lowercase();
            list.iter().any(|a| a.trim().to_lowercase() == address)
        };
        let others: Vec<String> = recipients.iter().filter(|a| !own(a)).cloned().collect();
        // Bcc recipients are encrypted to anonymously (a wildcard key ID), so no other
        // recipient learns from the message who else could read it. One also in To or Cc
        // is not hidden from anyone.
        let mut hidden: Vec<String> = Vec::new();
        for address in bcc {
            if !own(address) && !seen(&others, address) && !seen(&hidden, address) {
                hidden.push(address.clone());
            }
        }
        let wanted = [others.as_slice(), hidden.as_slice()].concat();
        let mut to = recipient_keys(&wanted)?;
        let hidden_keys = to.split_off(others.len());
        to.push(secret.public());
        let signer = protection.sign.then_some(&*secret);
        return encrypted(&engine_write::encrypt(&entity, &to, &hidden_keys, signer)?);
    }
    let signature = engine_write::sign_detached(&entity, &secret)?;
    signed(&entity, &signature)
}

/// `multipart/signed`: `entity` byte for byte, then its signature. The CRLF before each
/// boundary belongs to the boundary, so what was signed is exactly `entity`.
fn signed(entity: &[u8], signature: &engine_write::Detached) -> Result<Vec<u8>> {
    let boundary = format!("signed-{}", random_hex(12)?);
    let micalg = &signature.micalg;
    let mut out = format!(
        "Content-Type: multipart/signed; protocol=\"application/pgp-signature\";\r\n \
         micalg={micalg}; boundary=\"{boundary}\"\r\n\r\n\
         This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\r\n--{boundary}\r\n"
    )
    .into_bytes();
    out.extend_from_slice(entity);
    let mut tail = format!(
        "\r\n--{boundary}\r\n\
         Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n\
         Content-Description: OpenPGP digital signature\r\n\
         Content-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n"
    );
    tail.push_str(&crlf(&signature.armored));
    tail.push_str(&format!("--{boundary}--\r\n"));
    out.extend_from_slice(tail.as_bytes());
    Ok(out)
}

/// `multipart/encrypted`: the `Version: 1` control part, then the armored message.
fn encrypted(armored: &str) -> Result<Vec<u8>> {
    let boundary = format!("encrypted-{}", random_hex(12)?);
    let mut out = format!(
        "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\";\r\n \
         boundary=\"{boundary}\"\r\n\r\n\
         This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\r\n\
         --{boundary}\r\n\
         Content-Type: application/pgp-encrypted\r\n\
         Content-Description: PGP/MIME version identification\r\n\r\n\
         Version: 1\r\n\r\n\
         --{boundary}\r\n\
         Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
         Content-Description: OpenPGP encrypted message\r\n\
         Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n"
    );
    out.push_str(&crlf(armored));
    out.push_str(&format!("--{boundary}--\r\n"));
    Ok(out.into_bytes())
}

/// Armor with CRLF line breaks, ending with one.
fn crlf(armored: &str) -> String {
    let mut out = String::with_capacity(armored.len() + armored.len() / 32);
    for line in armored.lines() {
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

/// The key to encrypt to for each of `addresses`, from the book.
fn recipient_keys(addresses: &[String]) -> Result<Vec<PublicKey>, MissingKeys> {
    #[cfg(test)]
    if let Some(keys) = test_book::keys_for(addresses) {
        return keys;
    }
    super::book::keys_for(addresses)
}

/// A book a test fills, in place of the store (this thread only).
#[cfg(test)]
pub(crate) mod test_book {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use super::{MissingKeys, PublicKey};

    thread_local! {
        static BOOK: RefCell<Option<HashMap<String, PublicKey>>> = const { RefCell::new(None) };
    }

    /// Uses `keys` (address, key) as the book on this thread.
    pub(crate) fn hold(keys: &[(&str, PublicKey)]) {
        BOOK.with(|book| {
            *book.borrow_mut() = Some(
                keys.iter()
                    .map(|(address, key)| (address.to_lowercase(), key.clone()))
                    .collect(),
            )
        });
    }

    /// Goes back to the store's book on this thread.
    pub(crate) fn clear() {
        BOOK.with(|book| *book.borrow_mut() = None);
    }

    pub(super) fn keys_for(addresses: &[String]) -> Option<Result<Vec<PublicKey>, MissingKeys>> {
        BOOK.with(|book| {
            let book = book.borrow();
            let book = book.as_ref()?;
            let mut keys = Vec::new();
            let mut missing = Vec::new();
            for address in addresses {
                let address = address.trim().to_lowercase();
                match book.get(&address) {
                    Some(key) => keys.push(key.clone()),
                    None => missing.push(address),
                }
            }
            Some(if missing.is_empty() {
                Ok(keys)
            } else {
                Err(MissingKeys(missing))
            })
        })
    }
}

#[cfg(test)]
#[path = "tests_write.rs"]
mod tests_write;
