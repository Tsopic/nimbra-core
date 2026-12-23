//! A message read: S/MIME layers taken off, outermost first, until what is left is the
//! message itself, which `mime` reads as it reads any. Each layer's verdict goes into the
//! message's `Security`.
//!
//! - `multipart/signed`: the first part is what was signed, byte for byte between the
//!   boundaries; the second its detached signature.
//! - `application/pkcs7-mime`: signed data holding what it signs, or enveloped data,
//!   decrypted with the account's key.
//!
//! What is left keeps the outer message's headers (From, Subject, Date) and takes the
//! inner entity's `Content-*` ones, and no other: whoever signed or encrypted it wrote
//! those, and nothing checked them. Anything that cannot be opened is left as it is, so a
//! message is always shown.

use std::borrow::Cow;

use mail_parser::MessageParser;

use super::cms::{self, Kind};
use super::{Certificate, Encryption, Keys, Signature, Verdict};
pub(super) use crate::protection::layers::parts;
use crate::protection::layers::{body_offset, canonical, spliced};
use crate::protection::{Opened, Scheme, scheme_of};

/// The most layers taken off one message: signed and encrypted, and signed again inside.
const MAX_LAYERS: usize = 3;

/// Takes `raw`'s S/MIME layers off. Ordinary mail is handed back as it is, after reading
/// its headers alone.
pub(crate) fn open<'a>(raw: &'a [u8], keys: &Keys) -> Opened<'a> {
    let mut opened = Opened::plain(raw);
    for _ in 0..MAX_LAYERS {
        match peel(&opened.raw, keys) {
            Peeled::Plain => break,
            Peeled::Locked => {
                opened.security.encryption = Encryption::Locked;
                break;
            }
            Peeled::Unopened(signature) => {
                opened.security.signature = opened.security.signature.or(Some(signature));
                break;
            }
            Peeled::Layer { inner, signature } => {
                if signature.is_some() {
                    // The outermost signature speaks for the message; one inside it signs
                    // nothing more.
                    opened.security.signature = opened.security.signature.or(signature);
                } else {
                    opened.security.encryption = Encryption::Decrypted;
                }
                opened.raw = Cow::Owned(inner);
            }
        }
    }
    // The signature was checked against the sender `raw` names. Should what is read name
    // another all the same (`spliced` keeps it from that), it does not speak for them.
    if let Some(signature) = &mut opened.security.signature
        && signature.verdict != Verdict::Invalid
        && sender(raw) != sender(&opened.raw)
    {
        signature.verdict = Verdict::Mismatch;
    }
    opened
}

/// The From address of a message, as the reader shows it.
fn sender(raw: &[u8]) -> String {
    crate::mime::headers(raw)
        .map(|headers| headers.from.address)
        .unwrap_or_default()
}

enum Peeled {
    /// Not S/MIME (any more): nothing to take off.
    Plain,
    /// Encrypted to a key this device does not have.
    Locked,
    /// Signed with what it signs inside the signature, which does not hold: what it says
    /// cannot be taken out, so the message stays as it came (its `smime.p7m` a file).
    Unopened(Signature),
    /// One layer taken off: the message inside, and the signature when it was signed.
    Layer {
        inner: Vec<u8>,
        signature: Option<Signature>,
    },
}

fn peel(raw: &[u8], keys: &Keys) -> Peeled {
    let Some(head) = MessageParser::default().parse_headers(raw) else {
        return Peeled::Plain;
    };
    let Some(kind) = head.content_type() else {
        return Peeled::Plain;
    };
    let subtype = kind.subtype().unwrap_or_default().to_ascii_lowercase();
    match (kind.ctype().to_ascii_lowercase().as_str(), subtype.as_str()) {
        // Only S/MIME's: an OpenPGP one, or one of a protocol not known, is not taken off
        // here (`protection::open`).
        ("multipart", "signed")
            if scheme_of("multipart/signed", kind.attribute("protocol")) == Some(Scheme::Smime) =>
        {
            match kind.attribute("boundary") {
                Some(boundary) => detached(raw, boundary),
                None => Peeled::Plain,
            }
        }
        ("application", "pkcs7-mime" | "x-pkcs7-mime") => opaque(raw, keys),
        _ => Peeled::Plain,
    }
}

/// `multipart/signed`: its first part checked against the signature in its second.
fn detached(raw: &[u8], boundary: &str) -> Peeled {
    let Some(body) = body_offset(raw) else {
        return Peeled::Plain;
    };
    let parts = parts(&raw[body..], boundary);
    let (Some(content), Some(signature)) = (parts.first(), parts.get(1)) else {
        return Peeled::Plain;
    };
    let Some(der) = MessageParser::default()
        .parse(*signature)
        .map(|part| part.root_part().decoded().into_owned())
    else {
        return Peeled::Plain;
    };
    let content = canonical(content);
    let checked = cms::verify(&der, Some(&content));
    Peeled::Layer {
        inner: spliced(raw, &content),
        signature: Some(signature_of(raw, checked.verdict, checked.signer)),
    }
}

/// `application/pkcs7-mime`: signed data, or enveloped data for this account.
fn opaque(raw: &[u8], keys: &Keys) -> Peeled {
    let Some(parsed) = MessageParser::default().parse(raw) else {
        return Peeled::Plain;
    };
    let decoded = parsed.root_part().decoded();
    let der: &[u8] = &decoded;
    match cms::kind(der) {
        Kind::Signed => {
            let checked = cms::verify(der, None);
            if checked.verdict == Verdict::Invalid {
                return Peeled::Unopened(signature_of(raw, checked.verdict, checked.signer));
            }
            Peeled::Layer {
                inner: spliced(raw, &checked.content),
                signature: Some(signature_of(raw, checked.verdict, checked.signer)),
            }
        }
        Kind::Enveloped => {
            let decrypted = keys
                .identity()
                .ok()
                .flatten()
                .and_then(|identity| cms::decrypt(&identity, der).ok());
            match decrypted {
                Some(entity) => Peeled::Layer {
                    inner: spliced(raw, &entity),
                    signature: None,
                },
                None => Peeled::Locked,
            }
        }
        Kind::Other => Peeled::Plain,
    }
}

/// The signature as the user is shown it: a `Mismatch` when its certificate is not for
/// the sender; a trusted one's certificate is kept to encrypt to them.
fn signature_of(raw: &[u8], verdict: Verdict, signer: Option<openssl::x509::X509>) -> Signature {
    let from = sender(raw);
    let certificate = signer.as_ref().map(|cert| Certificate::of(cert));
    let verdict = match (&certificate, verdict) {
        (_, Verdict::Invalid) => Verdict::Invalid,
        (Some(certificate), verdict) if certificate.is_for(&from) => verdict,
        _ => Verdict::Mismatch,
    };
    if verdict == Verdict::Trusted
        && let Some(cert) = &signer
    {
        super::book::learn(cert, &from);
    }
    Signature {
        verdict,
        signer: certificate,
    }
}
