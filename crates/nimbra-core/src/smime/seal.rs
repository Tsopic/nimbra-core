//! A message written, signed and/or encrypted: its MIME entity (the body with its own
//! `Content-*` headers) is wrapped, and the message's headers stay outside, as RFC 8551
//! has it.
//!
//! - Signed: `multipart/signed`, the entity as it was and a detached signature
//!   (`smime.p7s`). The entity has CRLF lines and base64 parts (`Outgoing::build`), so
//!   servers on the way have nothing to rewrite; only a forwarded message goes as it is.
//! - Encrypted: `application/pkcs7-mime` enveloped data (`smime.p7m`), to every recipient
//!   and the sender, so the Sent copy stays readable. Signed first, then encrypted.
//! - A draft is only ever read by its writer: an encrypted one is encrypted to the sender
//!   alone, and none is signed. What it asks for is noted in `PROTECTION_HEADER`, so a
//!   saved draft is sealed for real when it is sent (`protection`).

use anyhow::Result;

use super::{Keys, NoCertificate, Protection, book, cms};
use crate::mail::{push_base64, random_hex};

/// The entity as it goes out: as it is when nothing is asked; signed and/or encrypted by
/// `keys`' identity when `sender` is its address; for a draft, encrypted to the sender
/// alone when asked. Fails with `NoCertificate` without an identity for `sender`, and with
/// `MissingCertificates` when a recipient has none to encrypt to.
pub(crate) fn seal(
    entity: Vec<u8>,
    protection: Protection,
    keys: &Keys,
    sender: &str,
    recipients: &[String],
    draft: bool,
) -> Result<Vec<u8>> {
    if !protection.any() || (draft && !protection.encrypt) {
        return Ok(entity);
    }
    let identity = keys.identity()?.ok_or(NoCertificate::Missing)?;
    if draft {
        return enveloped(&cms::encrypt(
            std::slice::from_ref(&identity.cert),
            &entity,
        )?);
    }
    if !identity.certificate().is_for(sender) {
        return Err(NoCertificate::NotFor(sender.to_string()).into());
    }
    if cms::expired(&identity.cert) {
        return Err(NoCertificate::Expired.into());
    }
    let mut entity = entity;
    if protection.sign {
        entity = signed(&entity, &cms::sign(&identity, &entity)?)?;
    }
    if protection.encrypt {
        let mut certs = book::certificates(recipients)?;
        certs.push(identity.cert.clone());
        entity = enveloped(&cms::encrypt(&certs, &entity)?)?;
    }
    Ok(entity)
}

/// `multipart/signed`: `entity` byte for byte, then its signature. The CRLF before each
/// boundary belongs to the boundary, so what was signed is exactly `entity`.
fn signed(entity: &[u8], signature: &[u8]) -> Result<Vec<u8>> {
    let boundary = format!("signed-{}", random_hex(12)?);
    let mut head = format!(
        "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; \
         micalg=sha-256;\r\n boundary=\"{boundary}\"\r\n\r\n\
         This is a cryptographically signed message in MIME format.\r\n\r\n--{boundary}\r\n"
    )
    .into_bytes();
    head.extend_from_slice(entity);
    let mut tail = format!("\r\n--{boundary}\r\n");
    tail.push_str(&part_head("application/pkcs7-signature", "smime.p7s"));
    push_base64(&mut tail, signature);
    // The base64 ends its last line: the closing boundary follows on its own.
    tail.push_str(&format!("--{boundary}--\r\n"));
    head.extend_from_slice(tail.as_bytes());
    Ok(head)
}

/// `application/pkcs7-mime` enveloped data.
fn enveloped(der: &[u8]) -> Result<Vec<u8>> {
    let mut entity = part_head(
        "application/pkcs7-mime; smime-type=enveloped-data",
        "smime.p7m",
    );
    push_base64(&mut entity, der);
    Ok(entity.into_bytes())
}

/// The headers of a base64 part named `name`, up to its blank line.
fn part_head(content_type: &str, name: &str) -> String {
    format!(
        "Content-Type: {content_type}; name=\"{name}\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\n\r\n"
    )
}
