//! An OpenPGP message read (owned by agent R): its layers taken off, outermost first, until
//! what is left is the message itself, which `mime` reads as it reads any.
//!
//! What is opened, only ever at the root of the message (or of what a layer held), never in
//! a part of a plain message ("Johnny, You Are Fired"; "Re: What's Up Johnny?"):
//!
//! - `multipart/signed` (`application/pgp-signature`, RFC 3156): the first part is what was
//!   signed, byte for byte between the boundaries (CRLF, as signed: nothing re-encoded);
//!   the second its detached signature.
//! - `multipart/encrypted` (`application/pgp-encrypted`): a `Version: 1` part, then the
//!   encrypted message, decrypted with the account's key; a signature inside it (signed and
//!   encrypted at once, RFC 3156 §6.2) is checked as it is read.
//! - Exchange's "mixed-up" PGP/MIME: a `multipart/mixed` of an empty text part (or none),
//!   the `application/pgp-encrypted` part and the encrypted message as a file, read as the
//!   `multipart/encrypted` it was (as Thunderbird and GpgOL repair it). Top level only.
//! - Inline PGP: a `text/plain` body that is, but for blank space around it, one whole
//!   cleartext-signed message (checked, shown without its armor) or one armored
//!   `PGP MESSAGE` (decrypted). A body with anything else around the block is plain text.
//!
//! At most `MAX_LAYERS` are taken off (signed and encrypted, and signed again inside).
//! What is left keeps the outer message's headers and takes the inner entity's `Content-*`
//! ones; an inner entity marked as carrying protected headers (Memory Hole's
//! `protected-headers="v1"`, RFC 9788's `hp="cipher"` or `hp="clear"`) also gives its own
//! Subject, To, Cc, Reply-To and Date in place of the outer ones, and RFC 9788's Legacy
//! Display Element is taken out of every text or HTML part marked `hp-legacy-display="1"`,
//! at any depth and in any transfer encoding. From stays the outer
//! one: it is what the provider's authentication results speak for.
//!
//! The one verdict, for the outermost signature found, maps onto `Verdict` so:
//!
//! | Signature | Verdict | Signer |
//! | --- | --- | --- |
//! | Holds, by a key with a User ID for From that the user verified (or the account's own) | `Trusted` | the key |
//! | Holds, by a key with a User ID for From the book has unverified (TOFU), as changed, or that came attached to the message | `Untrusted` | the key |
//! | Holds, by a key with no User ID for From | `Mismatch` | the key |
//! | Made by a key neither the book nor the message has | `Untrusted` | none |
//! | Holds, for From, but dated ahead of this device's clock by more than a few minutes | `Untrusted` | the key |
//! | Does not hold (changed since, forged), SHA-1, MD5 or RIPEMD-160, or no signature that can be read | `Invalid` | none |
//! | Holds, but made when its key (or signing subkey) was revoked, expired or not made yet | `Invalid` | none |
//!
//! A revocation as compromised (or for no reason) takes back every signature of the key; one
//! as superseded or retired only those made after it. A key that expired after it signed
//! leaves the signature standing (`engine_keys::standing`).
//!
//! With several signatures, any that does not hold (or is weak) makes the message
//! `Invalid`; else the first that holds speaks.
//!
//! Encryption: `Decrypted` when a layer was decrypted (only ever with a valid MDC or AEAD
//! tag, `engine_read`); `Locked` when it could not be (no key on this device, not encrypted
//! to it, no integrity protection, damaged), the message left as it came so its
//! `encrypted.asc` can be saved and opened elsewhere. Every `Security` said here is
//! `Scheme::OpenPgp`. A message that is none of the above is handed back as it is.
//!
//! Keys that come with a message (`application/pgp-keys`) are used to check its own
//! signature, never added to the book here; Autocrypt headers are not read here either.

use std::borrow::Cow;

use mail_parser::MessageParser;

use super::engine_read::{self, Checked, NotDecrypted, Outcome};
use super::{Fingerprint, PublicKey, Trust};
use crate::protection::layers::{body_offset, canonical, fields, parts, spliced, spliced_with};
use crate::protection::{
    Encryption, Keys, Opened, Scheme, Security, Signature, Verdict, scheme_of,
};

/// The most layers taken off one message: signed and encrypted, and signed again inside.
const MAX_LAYERS: usize = 3;

/// The most keys taken from the parts of one message.
const MAX_ATTACHED_KEYS: usize = 8;

/// Inner headers a protected-headers entity speaks for, lowercase.
const PROTECTED: [&str; 5] = ["subject", "to", "cc", "reply-to", "date"];

/// Takes `raw`'s OpenPGP layers off. Anything else is handed back as it is.
pub(crate) fn open<'a>(raw: &'a [u8], keys: &Keys) -> Opened<'a> {
    let mut opened = Opened::plain(raw);
    if !may_be_openpgp(raw) {
        // Ordinary mail (`protection::open` sends all of it here): as it came, unparsed.
        return opened;
    }
    let mut reader = Reader::new(raw, keys);
    for layer in 0..MAX_LAYERS {
        match peel(&opened.raw, &mut reader, layer == 0) {
            Peeled::Plain => break,
            Peeled::Locked => {
                opened.security.encryption = Encryption::Locked;
                opened.security.scheme = Scheme::OpenPgp;
                break;
            }
            Peeled::Layer {
                inner,
                checked,
                decrypted,
            } => {
                if decrypted {
                    opened.security.encryption = Encryption::Decrypted;
                    opened.security.scheme = Scheme::OpenPgp;
                }
                if let Some(checked) = checked
                    && opened.security.signature.is_none()
                {
                    // The outermost signature speaks for the message; one inside it signs
                    // nothing more.
                    opened.security.signature = Some(reader.signature(&checked));
                    opened.security.scheme = Scheme::OpenPgp;
                }
                opened.raw = Cow::Owned(inner);
            }
        }
    }
    if opened.security.is_none() {
        // A signed message without its signature part reads as ordinary mail.
        opened.security = Security::default();
    }
    opened
}

/// Whether `raw` can be OpenPGP at all, by its bytes alone (no parsing, no copy): a header
/// naming a `pgp-` protocol (PGP/MIME), a `text/plain` body that starts (after blank space)
/// with `-----BEGIN PGP` (inline), or a `multipart/mixed` body with an
/// `application/pgp-encrypted` part (Exchange). It costs a look at the header block, and a
/// scan of the body only for `multipart/mixed` mail.
pub(super) fn may_be_openpgp(raw: &[u8]) -> bool {
    let Some(body) = body_offset(raw) else {
        return false;
    };
    let (head, rest) = raw.split_at(body);
    contains_any_case(head, b"pgp-")
        || (contains_any_case(head, b"text/plain")
            && rest.trim_ascii_start().starts_with(b"-----BEGIN PGP "))
        || (contains_any_case(head, b"multipart/mixed")
            && contains_any_case(rest, b"application/pgp-encrypted"))
}

fn contains_any_case(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

enum Peeled {
    /// Not OpenPGP (any more): nothing to take off.
    Plain,
    /// Encrypted, and not to be opened here.
    Locked,
    /// One layer taken off: the message inside, its signatures when it was signed (none
    /// read is an empty list), and whether it was decrypted.
    Layer {
        inner: Vec<u8>,
        checked: Option<Vec<Checked>>,
        decrypted: bool,
    },
}

/// What reading one message needs, looked up once and only when needed.
struct Reader<'k> {
    keys: &'k Keys,
    /// The message, for its From.
    raw: &'k [u8],
    /// The sender's address (From), lowercase: `None` until asked.
    from: Option<String>,
    /// Keys the message carried (`application/pgp-keys`), to check its signature with.
    attached: Vec<PublicKey>,
    /// The account's secret key: `None` until asked, `Some(None)` when it has none.
    secret: Option<Option<std::sync::Arc<super::SecretKey>>>,
    /// The key book, taken once when a signature is first checked (`snapshot`).
    book: Option<std::sync::Arc<super::book::Snapshot>>,
}

impl<'k> Reader<'k> {
    fn new(raw: &'k [u8], keys: &'k Keys) -> Self {
        Self {
            keys,
            raw,
            from: None,
            attached: Vec::new(),
            secret: None,
            book: None,
        }
    }

    fn book(&mut self) -> &super::book::Snapshot {
        self.book.get_or_insert_with(snapshot)
    }

    /// The sender's address, read once (only mail with a signature needs it).
    fn from(&mut self) -> String {
        let raw = self.raw;
        self.from
            .get_or_insert_with(|| {
                crate::mime::headers(raw)
                    .map(|headers| headers.from.address.trim().to_lowercase())
                    .unwrap_or_default()
            })
            .clone()
    }

    fn secret(&mut self) -> Option<std::sync::Arc<super::SecretKey>> {
        self.secret
            .get_or_insert_with(|| self.keys.openpgp().ok().flatten())
            .clone()
    }

    /// The keys a signature in this message is checked against: the book's for From, the
    /// account's own when it is from the account, and those the message carries.
    fn verifying_keys(&mut self) -> Vec<PublicKey> {
        let from = self.from();
        let mut keys = self.book().keys_of(&from);
        if !from.is_empty()
            && from == self.keys.address()
            && let Some(secret) = self.secret()
        {
            keys.push(secret.public());
        }
        keys.extend(self.attached.iter().cloned());
        keys
    }

    /// Keys of the book for signers checked as unknown, by the issuer they name: a
    /// signature by someone known under another address is then a `Mismatch`, not an
    /// unknown signer.
    fn issuer_keys(&mut self, checked: &[Checked]) -> Vec<PublicKey> {
        let book = self.book();
        checked
            .iter()
            .filter(|check| check.outcome == Outcome::UnknownKey)
            .filter_map(|check| check.issuer.as_ref())
            .flat_map(|issuer| {
                book.keys()
                    .filter(|(key, ..)| is_issuer(&key.fingerprint(), issuer))
                    .map(|(key, ..)| key.clone())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Signatures checked with `verify` against the verifying keys, and once more with the
    /// book's keys for any issuer not among them.
    fn checked(&mut self, mut verify: impl FnMut(&[PublicKey]) -> Vec<Checked>) -> Vec<Checked> {
        let keys = self.verifying_keys();
        let checked = verify(&keys);
        let more = self.issuer_keys(&checked);
        if more.is_empty() {
            return checked;
        }
        let keys: Vec<PublicKey> = keys.into_iter().chain(more).collect();
        verify(&keys)
    }

    /// The signature as the user is shown it (the module's table).
    fn signature(&mut self, checked: &[Checked]) -> Signature {
        let invalid = Signature {
            verdict: Verdict::Invalid,
            signer: None,
        };
        if checked.is_empty()
            || checked
                .iter()
                .any(|check| matches!(check.outcome, Outcome::Bad | Outcome::Weak))
        {
            return invalid;
        }
        let Some((info, future)) = checked.iter().find_map(|check| match &check.outcome {
            Outcome::Good(info) => Some((info.clone(), false)),
            Outcome::Future(info) => Some((info.clone(), true)),
            _ => None,
        }) else {
            return Signature {
                verdict: Verdict::Untrusted,
                signer: None,
            };
        };
        let from = self.from();
        let verdict = if from.is_empty() || !info.is_for(&from) {
            Verdict::Mismatch
        } else if future {
            // Dated ahead: what the key vouches for is not when it says.
            Verdict::Untrusted
        } else if self.is_own(&info.fingerprint)
            || self.book().trust(&info.fingerprint) == Some(Trust::Verified)
        {
            Verdict::Trusted
        } else {
            Verdict::Untrusted
        };
        Signature {
            verdict,
            signer: Some(info.certificate()),
        }
    }

    fn is_own(&mut self, fingerprint: &Fingerprint) -> bool {
        self.from() == self.keys.address()
            && self
                .secret()
                .is_some_and(|secret| secret.fingerprint() == *fingerprint)
    }

    /// Notes the keys `entity` carries as parts of its own.
    fn note_attached(&mut self, entity: &[u8]) {
        if self.attached.len() >= MAX_ATTACHED_KEYS {
            return;
        }
        let Some(parsed) = MessageParser::default().parse(entity) else {
            return;
        };
        for part in parsed.parts() {
            if part.is_content_type("application", "pgp-keys") {
                let found = engine_read::attached_keys(&part.decoded());
                let room = MAX_ATTACHED_KEYS.saturating_sub(self.attached.len());
                self.attached.extend(found.into_iter().take(room));
            }
        }
    }
}

fn peel(raw: &[u8], reader: &mut Reader, top: bool) -> Peeled {
    let Some(head) = MessageParser::default().parse_headers(raw) else {
        return Peeled::Plain;
    };
    let Some(kind) = head.content_type() else {
        return Peeled::Plain;
    };
    let type_and_subtype =
        format!("{}/{}", kind.ctype(), kind.subtype().unwrap_or_default()).to_ascii_lowercase();
    let boundary = kind.attribute("boundary").map(str::to_string);
    let charset = kind.attribute("charset").map(str::to_string);
    let openpgp = scheme_of(&type_and_subtype, kind.attribute("protocol")) == Some(Scheme::OpenPgp);
    let Some(body) = body_offset(raw) else {
        return Peeled::Plain;
    };
    match type_and_subtype.as_str() {
        "multipart/signed" if openpgp => match boundary {
            Some(boundary) => detached(raw, body, &boundary, reader),
            None => Peeled::Plain,
        },
        "multipart/encrypted" if openpgp => {
            let Some(boundary) = boundary else {
                return Peeled::Locked;
            };
            let encrypted = parts(&raw[body..], &boundary)
                .get(1)
                .and_then(|part| decoded(part));
            match encrypted {
                Some(ciphertext) => decrypted(raw, &ciphertext, reader, None),
                None => Peeled::Locked,
            }
        }
        "multipart/mixed" if top => match boundary.and_then(|b| mixed_up(&raw[body..], &b)) {
            Some(ciphertext) => decrypted(raw, &ciphertext, reader, None),
            None => Peeled::Plain,
        },
        "text/plain" => inline(raw, body, charset.as_deref(), reader),
        _ => Peeled::Plain,
    }
}

/// `multipart/signed`: its first part checked against the signature in its second.
fn detached(raw: &[u8], body: usize, boundary: &str, reader: &mut Reader) -> Peeled {
    let parts = parts(&raw[body..], boundary);
    let Some(content) = parts.first() else {
        return Peeled::Plain;
    };
    let content = canonical(content);
    let inner = splice(raw, &content);
    let Some(signature) = parts.get(1) else {
        // No signature at all: what was meant to be signed, read as ordinary mail.
        return Peeled::Layer {
            inner,
            checked: None,
            decrypted: false,
        };
    };
    let signature = decoded(signature).unwrap_or_default();
    reader.note_attached(&content);
    let checked = reader.checked(|keys| engine_read::verify_detached(&content, &signature, keys));
    Peeled::Layer {
        inner,
        checked: Some(checked),
        decrypted: false,
    }
}

/// An encrypted message (`ciphertext`, armored or binary) decrypted with the account's
/// key: the entity it holds put under `raw`'s headers (or `text`, for inline PGP, as a
/// text body in that charset).
fn decrypted(raw: &[u8], ciphertext: &[u8], reader: &mut Reader, text: Option<&str>) -> Peeled {
    let Some(secret) = reader.secret() else {
        return Peeled::Locked;
    };
    let keys = reader.verifying_keys();
    let first = engine_read::decrypt(ciphertext, &secret, &keys);
    let opened = match first {
        Ok(opened) => {
            let more = reader.issuer_keys(&opened.signatures);
            if more.is_empty() {
                Ok(opened)
            } else {
                let keys: Vec<PublicKey> = keys.into_iter().chain(more).collect();
                engine_read::decrypt(ciphertext, &secret, &keys)
            }
        }
        Err(error) => Err(error),
    };
    let opened = match opened {
        Ok(opened) => opened,
        Err(NotDecrypted::NotForKey | NotDecrypted::Integrity | NotDecrypted::Malformed) => {
            return Peeled::Locked;
        }
    };
    let entity = match text {
        Some(charset) => text_entity(&opened.plaintext, charset),
        None => opened.plaintext,
    };
    // A key carried inside counts for a signature inside: note it, and check again.
    let checked = if opened.signatures.is_empty() {
        None
    } else if opened
        .signatures
        .iter()
        .any(|check| check.outcome == Outcome::UnknownKey)
        && text.is_none()
    {
        reader.note_attached(&entity);
        let keys = reader.verifying_keys();
        let again = engine_read::decrypt(ciphertext, &secret, &keys)
            .map(|again| again.signatures)
            .unwrap_or(opened.signatures);
        Some(again)
    } else {
        Some(opened.signatures)
    };
    Peeled::Layer {
        inner: splice(raw, &entity),
        checked,
        decrypted: true,
    }
}

/// Inline PGP: a text body that is one whole armored block.
fn inline(raw: &[u8], body: usize, charset: Option<&str>, reader: &mut Reader) -> Peeled {
    // Only a body that is the armored block, as written: not one encoded (base64) or with
    // anything before it.
    if !raw[body..]
        .trim_ascii_start()
        .starts_with(b"-----BEGIN PGP ")
    {
        return Peeled::Plain;
    }
    // Its transfer encoding undone, its charset not: the bytes as they were signed.
    let Some(text) = decoded(raw) else {
        return Peeled::Plain;
    };
    let text = text.trim_ascii();
    const SIGNED: &[u8] = b"-----BEGIN PGP SIGNED MESSAGE-----";
    const SIGNATURE_END: &[u8] = b"-----END PGP SIGNATURE-----";
    const MESSAGE: &[u8] = b"-----BEGIN PGP MESSAGE-----";
    const MESSAGE_END: &[u8] = b"-----END PGP MESSAGE-----";
    let charset = charset.unwrap_or("utf-8");
    if text.starts_with(SIGNED)
        && text.ends_with(SIGNATURE_END)
        && count(text, b"-----BEGIN PGP ") == 2
        && count(text, b"-----END PGP ") == 1
    {
        let mut signed_text = None;
        let checked = reader.checked(|keys| match engine_read::verify_cleartext(text, keys) {
            Ok((verified, checked)) => {
                signed_text.get_or_insert(verified);
                checked
            }
            Err(_) => Vec::new(),
        });
        let Some(signed_text) = signed_text else {
            return Peeled::Plain;
        };
        return Peeled::Layer {
            inner: splice(raw, &text_entity(signed_text.as_bytes(), "utf-8")),
            checked: Some(checked),
            decrypted: false,
        };
    }
    if text.starts_with(MESSAGE)
        && text.ends_with(MESSAGE_END)
        && count(text, b"-----BEGIN PGP ") == 1
        && count(text, b"-----END PGP ") == 1
    {
        return decrypted(raw, text, reader, Some(charset));
    }
    Peeled::Plain
}

/// Exchange's rewrite of PGP/MIME: the encrypted message it carries, when `body` (of a
/// `multipart/mixed`) is no more than an empty text part, the `application/pgp-encrypted`
/// part saying `Version: 1`, and the encrypted message.
fn mixed_up(body: &[u8], boundary: &str) -> Option<Vec<u8>> {
    let mut rest = parts(body, boundary).into_iter().filter_map(|part| {
        let parsed = MessageParser::default().parse(part)?;
        let root = parsed.root_part();
        let is_text = root.is_content_type("text", "plain") || root.content_type().is_none();
        if is_text && root.decoded().trim_ascii().is_empty() {
            return None;
        }
        Some(part)
    });
    let (control, message) = (rest.next()?, rest.next()?);
    if rest.next().is_some() {
        return None;
    }
    let control_part = MessageParser::default().parse(control)?;
    if !control_part
        .root_part()
        .is_content_type("application", "pgp-encrypted")
        || !contains(&control_part.root_part().decoded(), b"Version: 1")
    {
        return None;
    }
    let ciphertext = decoded(message)?;
    let armored = ciphertext.trim_ascii();
    (armored.starts_with(b"-----BEGIN PGP MESSAGE-----")
        && armored.ends_with(b"-----END PGP MESSAGE-----"))
    .then_some(ciphertext)
}

/// A part's content, its transfer encoding undone.
fn decoded(part: &[u8]) -> Option<Vec<u8>> {
    MessageParser::default()
        .parse(part)
        .map(|parsed| parsed.root_part().decoded().into_owned())
}

/// A plain text entity holding `text` in `charset`.
fn text_entity(text: &[u8], charset: &str) -> Vec<u8> {
    let charset: String = charset
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        .take(40)
        .collect();
    let charset = if charset.is_empty() {
        "utf-8".into()
    } else {
        charset
    };
    let mut entity = format!(
        "Content-Type: text/plain; charset=\"{charset}\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
    )
    .into_bytes();
    entity.extend_from_slice(text);
    entity
}

/// The message inside: `spliced` (the outer headers but their `Content-*` ones, then
/// `entity`'s and its body), save that an entity carrying protected headers gives its own.
fn splice(raw: &[u8], entity: &[u8]) -> Vec<u8> {
    let Some(protection) = protected(entity) else {
        return spliced(raw, entity);
    };
    // RFC 9788: the Legacy Display Element of each part marked with one goes.
    let stripped = match protection {
        Protected::Rfc9788 => without_legacy_displays(entity, 0),
        Protected::MemoryHole => None,
    };
    spliced_with(raw, stripped.as_deref().unwrap_or(entity), &PROTECTED)
}

/// Which protected headers an entity carries.
enum Protected {
    /// Memory Hole (`protected-headers="v1"`), as Thunderbird writes it.
    MemoryHole,
    /// RFC 9788 (`hp="cipher"` or `hp="clear"`), with Legacy Display Elements in the parts
    /// marked `hp-legacy-display="1"`.
    Rfc9788,
}

/// Whether `entity` carries protected headers, by its `Content-Type`.
fn protected(entity: &[u8]) -> Option<Protected> {
    let head = MessageParser::default().parse_headers(entity)?;
    let kind = head.content_type()?;
    let rfc9788 = kind.attribute("hp").is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "cipher" | "clear"
        )
    });
    let memory_hole = kind
        .attribute("protected-headers")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("v1"));
    if rfc9788 {
        Some(Protected::Rfc9788)
    } else if memory_hole {
        Some(Protected::MemoryHole)
    } else {
        None
    }
}

/// The deepest multipart nesting looked into for Legacy Display Elements.
const MAX_DISPLAY_DEPTH: usize = 8;

/// `entity` with the Legacy Display Element taken out of every `text/plain` or `text/html`
/// part marked `hp-legacy-display="1"` (RFC 9788 §4.5), at any depth of multiparts: the
/// part's text decoded (base64, quoted-printable), the element taken off, and the part
/// written again as 8bit. `None` when nothing was taken out.
fn without_legacy_displays(entity: &[u8], depth: usize) -> Option<Vec<u8>> {
    if depth > MAX_DISPLAY_DEPTH {
        return None;
    }
    let body = body_offset(entity)?;
    let head = MessageParser::default().parse_headers(entity)?;
    let kind = head.content_type()?;
    let ctype = kind.ctype().to_ascii_lowercase();
    let subtype = kind.subtype().unwrap_or_default().to_ascii_lowercase();
    if ctype == "multipart" {
        let boundary = kind.attribute("boundary")?.to_string();
        let parts = parts(&entity[body..], &boundary);
        let mut changed = false;
        let parts: Vec<Cow<[u8]>> = parts
            .into_iter()
            .map(|part| match without_legacy_displays(part, depth + 1) {
                Some(stripped) => {
                    changed = true;
                    Cow::Owned(stripped)
                }
                None => Cow::Borrowed(part),
            })
            .collect();
        if !changed {
            return None;
        }
        let mut out = entity[..body].to_vec();
        for part in &parts {
            out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            out.extend_from_slice(part);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        return Some(out);
    }
    let marked = kind
        .attribute("hp-legacy-display")
        .is_some_and(|value| value.trim() == "1");
    if ctype != "text" || !marked {
        return None;
    }
    let decoded = decoded(entity)?;
    let text = match subtype.as_str() {
        "plain" => without_legacy_display(&decoded).to_vec(),
        "html" => without_legacy_display_html(&decoded)?,
        _ => return None,
    };
    if text.len() == decoded.len() {
        return None;
    }
    let mut out = Vec::with_capacity(body + text.len());
    for field in fields(&entity[..body]) {
        if name_of(field) != b"content-transfer-encoding" {
            out.extend_from_slice(field);
        }
    }
    out.extend_from_slice(b"Content-Transfer-Encoding: 8bit\r\n\r\n");
    out.extend_from_slice(&text);
    Some(out)
}

/// An HTML body without its Legacy Display Element: the first `div` of class
/// `header-protection-legacy-display`, with all it holds. `None` when it has none.
fn without_legacy_display_html(html: &[u8]) -> Option<Vec<u8>> {
    const CLASS: &[u8] = b"header-protection-legacy-display";
    let lower = html.to_ascii_lowercase();
    let class_at = find(&lower, CLASS, 0)?;
    let start = rfind(&lower[..class_at], b"<div")?;
    // Its own tag must hold the class (no `>` between).
    if lower[start..class_at].contains(&b'>') {
        return None;
    }
    // Each tag is looked for only once past the last one found: a search from every tag to
    // the end of the message took minutes for one of many.
    let mut depth = 0usize;
    let mut open = Some(start);
    let mut close = find(&lower, b"</div", start)?;
    loop {
        match open {
            Some(at) if at < close => {
                depth += 1;
                open = find(&lower, b"<div", at + 4);
            }
            _ => {
                depth = depth.checked_sub(1)?;
                let end = lower[close..].iter().position(|&b| b == b'>')? + close + 1;
                if depth == 0 {
                    let mut out = html[..start].to_vec();
                    out.extend_from_slice(&html[end..]);
                    return Some(out);
                }
                if open.is_some_and(|open| open < end) {
                    open = find(&lower, b"<div", end);
                }
                close = find(&lower, b"</div", end)?;
            }
        }
    }
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|at| at + from)
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

/// A text body without RFC 9788's legacy display element: its first lines, when each is
/// a `Name: value` header line, up to and with the blank line after them.
fn without_legacy_display(text: &[u8]) -> &[u8] {
    let mut at = 0;
    let mut seen = false;
    while at < text.len() {
        let end = text[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(text.len(), |end| at + end + 1);
        let line = text[at..end].trim_ascii();
        if line.is_empty() {
            return if seen { &text[end..] } else { text };
        }
        let header = line.iter().position(|&b| b == b':').is_some_and(|colon| {
            colon > 0
                && line[..colon]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        });
        if !header {
            return text;
        }
        seen = true;
        at = end;
    }
    text
}

/// A header field's name, lowercase, trimmed.
fn name_of(field: &[u8]) -> Vec<u8> {
    field
        .split(|&b| b == b':')
        .next()
        .unwrap_or_default()
        .trim_ascii()
        .to_ascii_lowercase()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    count(haystack, needle) > 0
}

fn count(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    haystack
        .windows(needle.len())
        .filter(|w| *w == needle)
        .count()
}

#[cfg(test)]
thread_local! {
    /// How many times this thread read the book (tests).
    static SNAPSHOTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The book, taken once for the message (`book::snapshot`, which never makes it). Tests
/// read their own (`testing::know`), never the app's.
fn snapshot() -> std::sync::Arc<super::book::Snapshot> {
    #[cfg(test)]
    SNAPSHOTS.with(|count| count.set(count.get() + 1));
    #[cfg(test)]
    return std::sync::Arc::new(
        testing::BOOK.with(|book| super::book::Snapshot::holding(&book.borrow())),
    );
    #[cfg(not(test))]
    super::book::snapshot()
}

/// Whether a key of this fingerprint is `issuer`: the same, or ending with it when it is a
/// key id (eight bytes).
fn is_issuer(fingerprint: &Fingerprint, issuer: &Fingerprint) -> bool {
    let (fingerprint, issuer) = (fingerprint.as_bytes(), issuer.as_bytes());
    !issuer.is_empty()
        && (fingerprint == issuer || (issuer.len() == 8 && fingerprint.ends_with(issuer)))
}

#[cfg(test)]
pub(super) mod testing {
    use std::cell::RefCell;

    use super::super::{PublicKey, Trust};

    thread_local! {
        /// The book a test reads with (each test runs on its own thread).
        pub(in super::super) static BOOK: RefCell<Vec<(PublicKey, Trust)>> =
            const { RefCell::new(Vec::new()) };
    }

    /// Puts `key` in this test's book, trusted as `trust`.
    pub(in super::super) fn know(key: PublicKey, trust: Trust) {
        BOOK.with(|book| book.borrow_mut().push((key, trust)));
    }
}

#[cfg(test)]
#[path = "tests_read.rs"]
mod tests_read;
