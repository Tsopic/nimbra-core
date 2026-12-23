//! Header protection for encrypted mail (RFC 9788), with its baseline policy
//! (`hcp_baseline`): the real Subject travels only inside the encryption, the one outside is
//! `[...]`.
//!
//! - The Cryptographic Payload (the entity that is encrypted) carries a copy of the
//!   message's headers, `hp="cipher"` on its Content-Type, and an `HP-Outer` copy of each
//!   header left outside, so a reader knows which were hidden.
//! - The main text and HTML parts begin with a Legacy Display Element (the real Subject),
//!   marked `hp-legacy-display="1"`, so a program that knows nothing of this still shows it;
//!   one that does hides it.
//! - Bcc is never copied inside: every recipient can read the payload.
//! - Drafts and signed-only mail are written as before (`applies`).
//!
//! The writing is the same for both standards; `protects` says which use it. S/MIME does
//! not yet: Nimbra reads a message's Subject (the list, search) and body from outside the
//! encryption for S/MIME, so its own encrypted mail would list as `[...]` and show the
//! Legacy Display Element in its text. OpenPGP mail is read with header protection
//! (`openpgp::open`).

use crate::protection::{Protection, Scheme};

/// Whether a message is written with header protection: only mail encrypted to its
/// recipients (never a draft, which only its writer reads, nor signed-only mail), in a
/// standard that `protects` headers. The one switch: return `false` to turn it off.
pub(crate) fn applies(protection: Protection, draft: bool) -> bool {
    protection.encrypt && !draft && protects(protection.scheme)
}

/// Which standards write header protection (see the module's docs for S/MIME).
const fn protects(scheme: Scheme) -> bool {
    match scheme {
        Scheme::OpenPgp => true,
        Scheme::Smime => false,
    }
}

/// The parameter that marks a part with a Legacy Display Element.
pub(crate) const LEGACY_DISPLAY: &str = "; hp-legacy-display=\"1\"";

/// The Legacy Display Element of a text/plain part: the hidden Subject, then a blank line.
pub(crate) fn legacy_text(subject: &str, text: &str) -> String {
    format!("Subject: {subject}\r\n\r\n{text}")
}

/// The Legacy Display Element of a text/html part, at the start of its body.
pub(crate) fn legacy_html(subject: &str, html: &str) -> String {
    let element = format!(
        "<div class=\"header-protection-legacy-display\"><pre>Subject: {}</pre></div>",
        escape(subject)
    );
    let at = html
        .to_ascii_lowercase()
        .find("<body")
        .and_then(|start| html[start..].find('>').map(|end| start + end + 1))
        .unwrap_or(0);
    let mut out = String::with_capacity(html.len() + element.len());
    out.push_str(&html[..at]);
    out.push_str(&element);
    out.push_str(&html[at..]);
    out
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The headers outside and the payload inside: `headers` (the message's own, CRLF, each
/// field with its folded lines) are copied into `entity` before its Content-Type, which
/// gets `hp="cipher"`, with an `HP-Outer` for each header left outside; outside, Subject is
/// `[...]`.
pub(crate) fn protect(headers: &str, entity: &str) -> (String, String) {
    let fields = fields(headers);
    let is = |field: &str, name: &str| {
        field
            .split_once(':')
            .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case(name))
    };
    let mut outer = String::with_capacity(headers.len());
    let mut inner = String::with_capacity(headers.len() * 2 + entity.len());
    let mut hp_outer = String::new();
    for field in &fields {
        let shown = if is(field, "Subject") {
            "Subject: [...]\r\n"
        } else {
            field
        };
        outer.push_str(shown);
        if !is(field, "Bcc") {
            inner.push_str(field);
            hp_outer.push_str("HP-Outer: ");
            hp_outer.push_str(shown);
        }
    }
    inner.push_str(&hp_outer);
    // The entity starts with its own Content-Type, on one line (`Outgoing::build`).
    match entity.split_once("\r\n") {
        Some((content_type, rest)) => {
            inner.push_str(content_type);
            inner.push_str("; hp=\"cipher\"\r\n");
            inner.push_str(rest);
        }
        None => inner.push_str(entity),
    }
    (outer, inner)
}

/// A header block's fields, each with its folded lines and its CRLF.
fn fields(headers: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut start = 0;
    for (at, _) in headers.match_indices("\r\n") {
        let next = at + 2;
        if !matches!(headers.as_bytes().get(next), Some(b' ' | b'\t')) {
            if !headers[start..next].trim().is_empty() {
                fields.push(&headers[start..next]);
            }
            start = next;
        }
    }
    fields
}
