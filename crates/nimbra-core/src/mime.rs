//! Raw RFC 5322 mail, as IMAP hands it over, turned into the app's model the same way
//! `gmail.rs` turns Gmail's JSON into it.
//!
//! Security notes:
//! - Every byte here came from a stranger. Nothing panics, bodies are capped and file
//!   names are made safe before anything else sees them.
//! - HTML only ever goes to `html` (shown in the locked-down web view) or through the
//!   converters to text and blocks. Nothing is fetched.

use base64::Engine as _;
use mail_parser::{
    AddressList, Charset, Encoding, HeaderValue, Mailbox, MessageParser, MessagePart, PartKind,
};

use crate::mail::{
    self, Attachment, Draft, INLINE_IMAGE_BUDGET, MAX_BODY_CHARS, MAX_HTML_BYTES,
    MAX_READ_HTML_BYTES, Message, Person, ReplyTo, clean_header, inline_image, is_address,
    is_message_id, paragraphs, prefix, safe_file_name, split_quote, unsubscribe_link,
};
use crate::smime;

mod mislabelled;
#[cfg(test)]
mod pgp_tests;

type Parsed<'a> = mail_parser::Message<'a>;

const SNIPPET_CHARS: usize = 200;

/// The headers a thread and its list row are built from.
pub struct Headers {
    /// In angle brackets; empty when missing or malformed.
    pub message_id: String,
    pub in_reply_to: Option<String>,
    /// Oldest first, each in angle brackets.
    pub references: Vec<String>,
    pub from: Person,
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    pub subject: String,
    pub timestamp_ms: i64,
    /// Every Authentication-Results, topmost (the receiving server's) first
    /// (`mail::provider_results`).
    pub authentication: Vec<String>,
    /// The addresses it was delivered to (`delivered_to`).
    pub delivered_to: Vec<String>,
    /// What its headers say it is (`sorting::shape`).
    pub shape: crate::sorting::Shape,
}

/// One whole message. `message_key` is the backend's id for it, carried by its attachments.
/// Its sender is vouched for only by results `receiver` added (`mail::Receiver`). An S/MIME
/// message is read inside its signature and encryption, S/MIME or OpenPGP, with `keys`
/// (`protection::open`).
pub fn message(
    raw: &[u8],
    message_key: &str,
    receiver: &mail::Receiver,
    keys: &smime::Keys,
) -> Option<Message> {
    // Autocrypt, for accounts with an OpenPGP key only (`openpgp::autocrypt`).
    crate::openpgp::autocrypt::learn_from(raw, keys);
    let opened = crate::protection::open(raw, keys);
    let parsed = parse(&opened.raw)?;
    let from = from_of(&parsed);
    let to = people_of(parsed.all_to());
    let cc = people_of(parsed.all_cc());
    let bcc = people_of(parsed.bcc());
    let blocks = body_blocks(&parsed);
    let mut html = html_of(&parsed);
    // Images embedded in the message itself are inlined as data URLs, so the original
    // view can show them without any network access.
    if let Some(html) = html.as_mut()
        && html.contains("cid:")
    {
        inline_images(html, &parsed);
    }
    let results = crate::mail::provider_results(&authentication_results(&parsed), receiver);
    let authenticity = crate::mail::authenticity(&results, &from.address, receiver);
    Some(Message {
        key: message_key.to_string(),
        authenticity,
        // The backend says: Gmail by its labels, IMAP by the mailbox it is in.
        own_copy: false,
        draft: false,
        unread: false,
        bin: None,
        sender: sender_of(&from),
        address: from.address.clone(),
        from,
        others: to.iter().chain(&cc).map(|p| p.address.clone()).collect(),
        delivered_to: delivered_to(&parsed),
        to,
        cc,
        bcc,
        reply_to: people_of(parsed.reply_to()).into_iter().next(),
        // Still encrypted, its one file is the encrypted message (`smime.p7m`), as it was
        // before S/MIME was read: it can be saved, to open where its certificate is.
        attachments: attachments(&parsed, message_key),
        unsubscribe: header_raw(&parsed, "List-Unsubscribe").and_then(unsubscribe_link),
        message_id: ids(parsed.headers().value("Message-ID"))
            .into_iter()
            .next()
            .unwrap_or_default(),
        references: crate::mail::capped_references(ids(parsed.headers().value("References"))),
        // HTML is read through the blocks: the text converter marks up bold and links.
        snippet: match first_plain(&parsed) {
            Some(text) => preview(&text),
            None => preview(&blocks_text(&blocks)),
        },
        timestamp_ms: timestamp_ms(&parsed),
        blocks,
        html,
        protected_subject: protected_subject(raw, &opened, &parsed),
        security: opened.security,
    })
}

/// The Subject an OpenPGP layer gave in place of the outer one (`openpgp::open` takes
/// protected headers' Subject from inside the encryption or signature), if it did.
fn protected_subject(
    raw: &[u8],
    opened: &crate::protection::Opened,
    parsed: &Parsed,
) -> Option<String> {
    if opened.security.scheme != crate::protection::Scheme::OpenPgp
        || matches!(opened.raw, std::borrow::Cow::Borrowed(_))
    {
        return None;
    }
    let inner = parsed.subject().map(clean_header)?;
    let outer = MessageParser::default()
        .parse_headers(raw)
        .and_then(|head| head.subject().map(clean_header))
        .unwrap_or_default();
    (!inner.is_empty() && inner != outer).then_some(inner)
}

/// The decoded bytes of one attachment, by the id `message` gave it (read with the same
/// `keys`).
pub fn attachment(raw: &[u8], attachment_id: &str, keys: &smime::Keys) -> Option<Vec<u8>> {
    if !is_part_index(attachment_id) {
        return None;
    }
    let index: usize = attachment_id.parse().ok()?;
    let opened = crate::protection::open(raw, keys);
    let parsed = parse(&opened.raw)?;
    let part = own_parts(&parsed).nth(index)?;
    is_attachment(&parsed, &part).then(|| part.decoded().into_owned())
}

/// Whether `id` is an attachment id `message` gives: a part's place.
pub fn is_part_index(id: &str) -> bool {
    !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit())
}

/// Whether a message of this content type (with its parameters) is S/MIME as a whole:
/// signed (`multipart/signed` whose `protocol` is `application/(x-)pkcs7-signature`, or
/// which has none) or
/// signed or encrypted inside (`application/(x-)pkcs7-mime`).
pub fn is_smime_type(content_type: &str) -> bool {
    scheme_of_type(content_type) == Some(crate::protection::Scheme::Smime)
}

/// Whether a message of this content type (with its parameters) is PGP/MIME as a whole
/// (RFC 3156): `multipart/signed` with `protocol="application/pgp-signature"`, or
/// `multipart/encrypted` with `protocol="application/pgp-encrypted"`.
pub fn is_openpgp_type(content_type: &str) -> bool {
    scheme_of_type(content_type) == Some(crate::protection::Scheme::OpenPgp)
}

/// Whether a message of this content type is signed or encrypted as a whole, with S/MIME
/// or OpenPGP: read from its original bytes, the only ones a signature holds for.
pub fn is_protected_type(content_type: &str) -> bool {
    scheme_of_type(content_type).is_some()
}

/// The standard a whole message of this content type is in (`protection::scheme_of`).
fn scheme_of_type(content_type: &str) -> Option<crate::protection::Scheme> {
    let (kind, protocol) = kind_and_protocol(content_type);
    crate::protection::scheme_of(&kind, protocol.as_deref())
}

/// A `Content-Type` value's `type/subtype` and its `protocol` parameter, both lowercase.
/// Parameters are split outside quotes, so a quoted boundary that mentions a protocol is
/// not one.
fn kind_and_protocol(content_type: &str) -> (String, Option<String>) {
    let mut fields = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (at, c) in content_type.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ';' if !quoted => {
                fields.push(&content_type[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    fields.push(&content_type[start..]);
    let mut fields = fields.into_iter();
    let kind = fields
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let protocol = fields.find_map(|field| {
        let (name, value) = field.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("protocol")
            .then(|| value.trim().trim_matches('"').trim().to_ascii_lowercase())
    });
    (kind, protocol)
}

/// A saved draft, ready for editing: an encrypted one decrypted with `keys`, and the
/// protection it asks for read back (`protection::PROTECTION_HEADER`). `None` for one encrypted
/// to a certificate this device does not have: opened empty, a save would replace it.
pub fn draft(
    raw: &[u8],
    draft_id: &str,
    message_key: &str,
    thread_id: &str,
    keys: &smime::Keys,
) -> Option<Draft> {
    let opened = crate::protection::open(raw, keys);
    if opened.security.encryption == smime::Encryption::Locked {
        return None;
    }
    let parsed = parse(&opened.raw)?;
    let protection = header_raw(&parsed, crate::protection::PROTECTION_HEADER)
        .map(crate::protection::protection_of)
        .unwrap_or_default();
    let (body, quoted) = split_quote(&body_text(&parsed));
    let in_reply_to = ids(parsed.headers().value("In-Reply-To"))
        .into_iter()
        .next();
    let from = Some(from_of(&parsed)).filter(|from| is_address(&from.address));
    let mut html = html_of(&parsed);
    // Images embedded in the draft (`cid:` links) are inlined back as data URLs so
    // reopening a draft keeps its pictures across saves and sends.
    if let Some(html) = &mut html
        && html.contains("cid:")
    {
        inline_images(html, &parsed);
    }
    Some(Draft {
        id: draft_id.to_string(),
        thread_id: thread_id.to_string(),
        from,
        to: address_text(parsed.all_to()),
        cc: address_text(parsed.all_cc()),
        bcc: address_text(parsed.all_bcc()),
        attachments: attachments(&parsed, message_key),
        subject: parsed.subject().map(clean_header).unwrap_or_default(),
        body,
        quoted,
        html,
        reply: in_reply_to.map(|message_id| ReplyTo {
            thread_id: thread_id.to_string(),
            references: answered_references(ids(parsed.headers().value("References")), &message_id),
            message_id,
        }),
        protection,
    })
}

/// Reads a header block alone (what `BODY.PEEK[HEADER.FIELDS (...)]` returns).
pub fn headers(raw_header_bytes: &[u8]) -> Option<Headers> {
    let parsed = match mislabelled::relabelled(raw_header_bytes) {
        Some(fixed) => MessageParser::default().parse_headers(&fixed)?.into_owned(),
        None => MessageParser::default().parse_headers(raw_header_bytes)?,
    };
    if parsed.headers().is_empty() {
        return None;
    }
    // The first names the thread's root; the last are the closest.
    let references = crate::mail::capped_references(ids(parsed.headers().value("References")));
    let from = from_of(&parsed);
    let subject = parsed.subject().map(clean_header).unwrap_or_default();
    let shape = crate::sorting::shape(|name| header_raw(&parsed, name), &from.address, &subject);
    Some(Headers {
        message_id: ids(parsed.headers().value("Message-ID"))
            .into_iter()
            .next()
            .unwrap_or_default(),
        in_reply_to: ids(parsed.headers().value("In-Reply-To"))
            .into_iter()
            .next(),
        references,
        from,
        to: people_of(parsed.all_to()),
        cc: people_of(parsed.all_cc()),
        subject,
        timestamp_ms: timestamp_ms(&parsed),
        authentication: authentication_results(&parsed),
        delivered_to: delivered_to(&parsed),
        shape,
    })
}

/// The addresses a message was delivered to (`mail::delivered_to`).
fn delivered_to(parsed: &Parsed) -> Vec<String> {
    let values = |name: &str| -> Vec<String> {
        parsed
            .headers()
            .all(name)
            .map(|h| String::from_utf8_lossy(h.raw_value()).into_owned())
            .collect()
    };
    mail::delivered_to(&values("Delivered-To"), &values("X-Original-To"))
}

/// Every Authentication-Results in the header block, in order, the topmost first (the
/// receiving server's): `header_raw` alone would give the last, which the sender could
/// have written.
fn authentication_results(parsed: &Parsed) -> Vec<String> {
    parsed
        .headers()
        .all("Authentication-Results")
        .map(|h| String::from_utf8_lossy(h.raw_value()).trim().to_string())
        .collect()
}

/// The last header of this name, as written (after the colon, line break included); `None`
/// when missing or not UTF-8.
fn header_raw<'a>(parsed: &'a Parsed, name: &str) -> Option<&'a str> {
    std::str::from_utf8(parsed.headers().get(name)?.raw_value()).ok()
}

/// The message's own parts in order, the root first, without those of messages attached to
/// it: an attachment's id is its place here, as mail-parser 0.11 numbered them, so ids
/// kept from before stay the same.
fn own_parts<'a>(parsed: &'a Parsed) -> impl Iterator<Item = MessagePart<'a>> {
    parsed.root().parts()
}

/// A short preview from the start of a message, which may be cut off anywhere.
pub fn snippet(partial_raw: &[u8]) -> String {
    let Some(parsed) = parse(partial_raw) else {
        return String::new();
    };
    // The parser leaves a part it never saw the end of undecoded, and out of its body
    // lists, so the parts are walked here: the first plain text, else the first HTML.
    let mut html = None;
    for part in own_parts(&parsed) {
        if is_attachment(&parsed, &part) {
            continue;
        }
        let Some(text) = cut_text(&part) else {
            continue;
        };
        if matches!(part.kind(), PartKind::Html)
            || part.is_content_type("text", "html")
            || is_html_document(&text)
        {
            html.get_or_insert(text);
        } else if part.content_type().is_none() || part.is_content_type("text", "plain") {
            // Beside an HTML version, the plain one is a text version of it.
            let text_version =
                own_parts(&parsed).any(|p| p.is_content_type("multipart", "alternative"));
            return preview(&plain_preview(&text, text_version));
        }
    }
    html.map(|html| {
        // A tag cut in half would show as text.
        let html = prefix(&html, MAX_READ_HTML_BYTES);
        let html = match html.rfind('<') {
            Some(at) if !html.get(at..).unwrap_or_default().contains('>') => {
                html.get(..at).unwrap_or_default()
            }
            _ => html,
        };
        preview(&blocks_text(&crate::rich::from_html(html)))
    })
    .unwrap_or_default()
}

/// A text part's text, decoding it here when the cut left it raw.
fn cut_text(part: &MessagePart) -> Option<String> {
    let (text, problems) = part.text_checked()?;
    if problems.is_empty() {
        return Some(text.into_owned());
    }
    let raw = part.raw_body();
    let bytes = match part.encoding() {
        Encoding::QuotedPrintable => {
            // An escape cut in half would fail the whole part.
            let end = raw
                .iter()
                .rposition(|&b| b == b'=')
                .filter(|&at| raw.len() - at < 3)
                .unwrap_or(raw.len());
            Encoding::QuotedPrintable
                .decode(raw.get(..end)?)
                .into_owned()
        }
        Encoding::Base64 => {
            // Group by group, so padding mid-stream or a cut group only ends it early.
            let clean: Vec<u8> = raw
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            let mut bytes = Vec::with_capacity(clean.len() / 4 * 3);
            for group in clean.as_chunks::<4>().0 {
                match base64::engine::general_purpose::STANDARD.decode(group) {
                    Ok(decoded) => bytes.extend(decoded),
                    Err(_) => break,
                }
            }
            bytes
        }
        _ => raw.to_vec(),
    };
    let charset = part
        .content_type()
        .and_then(|ct| ct.attribute("charset"))
        .and_then(|charset| Charset::from_label(charset.as_bytes()));
    let text = match charset {
        Some(charset) => charset.decode(&bytes).into_owned(),
        None => String::from_utf8_lossy(&bytes).into_owned(),
    };
    // A character cut in half at the end.
    Some(text.trim_end_matches('\u{fffd}').to_string())
}

/// A list row's preview of plain text from elsewhere (an IMAP server's PREVIEW), cleaned as
/// a plain part is (`plain_preview`): `alternative` when the message has an HTML version.
pub fn plain_snippet(text: &str, alternative: bool) -> String {
    preview(&plain_preview(text, alternative))
}

/// Text that is a whole HTML page, as some senders put in their plain part too.
fn is_html_document(text: &str) -> bool {
    let start = text.trim_start().get(..9).unwrap_or_default();
    start.eq_ignore_ascii_case("<!doctype")
        || start
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("<html"))
}

/// A plain part's text as it reads, for a preview. Some senders' plain text isn't plain:
/// a second header block written into the body, HTML tags and entities left in. And a
/// text version spells out each link's address, where its HTML version shows only words.
/// Lines drawn with characters (`-----`, `=====`, `* *`) are no words either.
fn plain_preview(text: &str, text_version: bool) -> String {
    let text = without_tags(&without_hidden(without_stray_headers(text)));
    let text = if text_version {
        without_links(&text)
    } else {
        text
    };
    let text: String = scraper::Html::parse_fragment(&text.replace('<', "&lt;"))
        .root_element()
        .text()
        .collect();
    text.split_whitespace()
        .filter(|word| !is_rule(word))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A word that is part of a line drawn with characters: three or more of `-=_*~#`, or
/// stars alone.
fn is_rule(word: &str) -> bool {
    let drawn = word.chars().all(|c| "-=_*~#".contains(c));
    drawn && (word.chars().count() >= 3 || word.chars().all(|c| c == '*'))
}

/// `text` without web addresses, and without the brackets around one: `(https://…)`,
/// `[https://…]`, `<https://…>`, spaces inside them too.
fn without_links(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(rest) = text.get(at..)
        && let Some(c) = rest.chars().next()
    {
        let word_start = !out.ends_with(|c: char| c.is_alphanumeric());
        match link_len(rest).filter(|_| word_start) {
            Some(len) => {
                out.push(' ');
                at += len;
            }
            None => {
                out.push(c);
                at += c.len_utf8();
            }
        }
    }
    out
}

/// The length of the web address `text` starts with, with its brackets; else `None`.
fn link_len(text: &str) -> Option<usize> {
    let is_link = |s: &str| {
        ["https://", "http://"].iter().any(|scheme| {
            s.get(..scheme.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
        })
    };
    let close = match text.chars().next()? {
        '(' => ')',
        '[' => ']',
        '<' => '>',
        _ => {
            let word = text.find(char::is_whitespace).unwrap_or(text.len());
            // The rest of an address a sender broke with a space ("…&name=Ana Lee&id=1").
            let query = text
                .get(..word)
                .is_some_and(|word| word.contains('&') && word.contains('='));
            return (is_link(text) || query).then_some(word);
        }
    };
    let inner = text.get(1..)?.trim_start();
    let inner = inner.strip_prefix('/').unwrap_or(inner);
    match text.find(close) {
        Some(end) => is_link(inner).then_some(end + 1),
        // Cut off at the end of the fetched text, maybe inside the scheme ("[h").
        None => (is_link(inner)
            || !inner.is_empty()
                && ["https://", "http://"].iter().any(|scheme| {
                    scheme
                        .get(..inner.len())
                        .is_some_and(|start| start.eq_ignore_ascii_case(inner))
                }))
        .then_some(text.len()),
    }
}

/// A plain part's text without a header block at its top: some senders write a second
/// one (`Content-Type: …`, a blank line) into the body itself.
fn without_stray_headers(text: &str) -> &str {
    let mut rest = text;
    while let Some((line, after)) = rest.split_once('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            return if rest.len() < text.len() { after } else { text };
        }
        let name = line
            .split_once(':')
            .map(|(name, _)| name.to_ascii_lowercase());
        if !name.is_some_and(|name| name.starts_with("content-") || name == "mime-version") {
            return text;
        }
        rest = after;
    }
    text
}

/// A plain part's text without what HTML hides: `<style>` and `<script>` blocks and
/// `<!-- … -->` comments, which some webmail editors put at the top of a "plain" part
/// that is HTML. One cut off at the end of the fetched text goes to the end.
fn without_hidden(text: &str) -> String {
    // ASCII lowercasing keeps every byte where it is, so its offsets hold in `text`.
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(found) = lower.get(at..).and_then(|rest| rest.find('<')) {
        let start = at + found;
        let rest = lower.get(start..).unwrap_or_default();
        // Where the hidden part ends, from `start`: past `-->`, or past the `>` of its
        // closing tag (`</style>`, `</style >`).
        let end = if rest.starts_with("<!--") {
            Some(rest.find("-->").map_or(rest.len(), |end| end + 3))
        } else {
            ["style", "script"].into_iter().find_map(|name| {
                let after = rest.get(1..)?.strip_prefix(name)?;
                let is_tag = after.starts_with(|c: char| c.is_whitespace() || c == '>' || c == '/');
                is_tag.then(|| {
                    rest.find(&format!("</{name}"))
                        .and_then(|close| Some(close + rest.get(close..)?.find('>')? + 1))
                        .unwrap_or(rest.len())
                })
            })
        };
        match end {
            Some(end) => {
                out.push_str(text.get(at..start).unwrap_or_default());
                out.push(' ');
                at = start + end;
            }
            None => {
                out.push_str(text.get(at..=start).unwrap_or_default());
                at = start + 1;
            }
        }
    }
    out.push_str(text.get(at..).unwrap_or_default());
    out
}

/// A plain part's text without the HTML tags some senders leave in it (a link around a
/// tracking image after the preview line, say).
fn without_tags(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('<') {
        out.push_str(rest.get(..at).unwrap_or_default());
        let tail = rest.get(at..).unwrap_or_default();
        let len = tag_len(tail);
        out.push(if len > 0 { ' ' } else { '<' });
        rest = tail.get(len.max(1)..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// The length of the HTML tag that `text` starts with (`<a href="…">`, `</a>`, `<br/>`, or
/// one cut off at the end), else 0: a link or address in angle brackets is text, and so is
/// a `<` in a sentence (`a<b and c`).
fn tag_len(text: &str) -> usize {
    let name = text.strip_prefix('<').unwrap_or_default();
    let name = name.strip_prefix('/').unwrap_or(name);
    let after = name.trim_start_matches(|c: char| c.is_ascii_alphanumeric());
    let is_tag = name.starts_with(|c: char| c.is_ascii_alphabetic())
        && (after.is_empty()
            || after.starts_with(|c: char| c.is_whitespace() || c == '>' || c == '/'));
    if !is_tag {
        return 0;
    }
    if let Some(end) = text.find('>') {
        return end + 1;
    }
    // No `>`: a tag cut off at the end of the fetched text is on the last line, and is a
    // bare name (`<im`) or has an attribute begun (`<img src="http://ex`).
    let rest = after.trim_end();
    let cut_off = !rest.contains('\n') && (rest.is_empty() || rest.contains('='));
    if cut_off { text.len() } else { 0 }
}

// ------------------------------------------------------------------ parsing

/// `raw` parsed, with UTF-8 header text that the sender labelled Latin-1 or ASCII read as
/// UTF-8 (`mislabelled`).
fn parse(raw: &[u8]) -> Option<Parsed<'_>> {
    match mislabelled::relabelled(raw) {
        Some(fixed) => Some(MessageParser::default().parse(&fixed)?.into_owned()),
        None => MessageParser::default().parse(raw),
    }
}

/// The answered message's References, from a saved reply's own: those, less the answered
/// message's ID at their end.
pub(crate) fn answered_references(mut references: Vec<String>, answered: &str) -> Vec<String> {
    if references.last().is_some_and(|last| last == answered) {
        references.pop();
    }
    references
}

/// Message-IDs in a header, each in angle brackets; malformed ones are dropped.
fn ids(value: Option<HeaderValue>) -> Vec<String> {
    value
        .and_then(|value| value.as_text_list())
        .into_iter()
        .flat_map(|list| list.iter())
        .map(|id| id.trim().trim_start_matches('<').trim_end_matches('>'))
        .filter(|id| !id.is_empty())
        .map(|id| format!("<{id}>"))
        .filter(|id| is_message_id(id))
        .collect()
}

/// A Date header's time (RFC 5322), in milliseconds.
pub(crate) fn date_ms(value: &str) -> Option<i64> {
    mail_parser::DateTime::parse_rfc822(value.trim())
        .filter(|date| date.is_valid())
        .map(|date| date.to_timestamp().saturating_mul(1000))
        .filter(|&ms| ms > 0)
}

fn timestamp_ms(parsed: &Parsed) -> i64 {
    parsed
        .date()
        .filter(|date| date.is_valid())
        .map(|date| date.to_timestamp().saturating_mul(1000))
        .unwrap_or(0)
}

fn person_of(addr: Mailbox) -> Person {
    let address = addr.address().map(clean_header).unwrap_or_default();
    let name = addr
        .name()
        .map(|name| clean_header(name).trim_matches('"').trim().to_string())
        .unwrap_or_default();
    let name = if name == address { String::new() } else { name };
    Person { name, address }
}

/// Everyone in some address headers who has a valid address.
fn people_of<'a>(lists: impl IntoIterator<Item = AddressList<'a>>) -> Vec<Person> {
    lists
        .into_iter()
        .flat_map(|list| list.mailboxes())
        .map(person_of)
        .filter(|p| is_address(&p.address))
        .collect()
}

/// The sender as written, even when its address is not one the app could answer.
fn from_of(parsed: &Parsed) -> Person {
    parsed
        .from()
        .and_then(|list| list.first())
        .map(person_of)
        .unwrap_or_default()
}

/// What `mail::sender_name` gives for a From header.
fn sender_of(from: &Person) -> String {
    match from.label() {
        "" => "Unknown sender".to_string(),
        label => label.to_string(),
    }
}

/// An address list as the composer's fields take it. A name that could split the list
/// or break the address is left out.
fn address_text<'a>(lists: impl IntoIterator<Item = AddressList<'a>>) -> String {
    people_of(lists)
        .into_iter()
        .map(|p| {
            if p.name.is_empty() || p.name.contains([',', ';', '<', '>', '"']) {
                p.address
            } else {
                format!("{} <{}>", p.name, p.address)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The first HTML body, unless it is too large for the web view.
fn html_of(parsed: &Parsed) -> Option<String> {
    first_html(parsed).filter(|html| html.len() <= MAX_HTML_BYTES)
}

fn first_html(parsed: &Parsed) -> Option<String> {
    parsed
        .html_body()
        .filter(|part| matches!(part.kind(), PartKind::Html))
        .find_map(|part| part.text())
        .map(String::from)
}

/// Prefers the plain-text alternative; otherwise converts HTML to text.
fn body_text(parsed: &Parsed) -> String {
    match first_plain(parsed) {
        Some(text) => text,
        None => first_html(parsed)
            .map(|html| html_to_text(&html))
            .unwrap_or_default(),
    }
}

fn first_plain(parsed: &Parsed) -> Option<String> {
    parsed
        .text_body()
        .filter(|part| matches!(part.kind(), PartKind::Text))
        .find_map(|part| part.text())
        .map(String::from)
}

fn html_to_text(html: &str) -> String {
    html2text::from_read(prefix(html, MAX_READ_HTML_BYTES).as_bytes(), 10_000).unwrap_or_default()
}

/// The message as styled blocks: the HTML alternative when it has one (it carries
/// the formatting), otherwise the plain text.
fn body_blocks(parsed: &Parsed) -> Vec<crate::rich::Block> {
    if let Some(html) = first_html(parsed) {
        let blocks = crate::rich::from_html(prefix(&html, MAX_READ_HTML_BYTES));
        if !blocks.is_empty() {
            return blocks;
        }
    }
    crate::rich::from_text(paragraphs(&body_text(parsed)))
}

pub(crate) fn blocks_text(blocks: &[crate::rich::Block]) -> String {
    blocks
        .iter()
        .map(|block| block.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

/// About 200 characters of text on one line, without invisible padding.
fn preview(text: &str) -> String {
    let start: String = text.chars().take(MAX_BODY_CHARS).collect();
    crate::mail::one_line(&start)
        .chars()
        .take(SNIPPET_CHARS)
        .collect::<String>()
        .trim_end()
        .to_string()
}

// ------------------------------------------------------------------ attachments

/// A real attachment has a file name. Images embedded in the body are left out, as
/// `gmail.rs` decides: inline with a Content-ID, or shown by the HTML through `cid:`
/// whatever their disposition says (Outlook names its signature images `image001.png`
/// and often gives them none). An invitation's calendar without a name counts too, as
/// [`INVITE_NAME`] (`nameless_invite`).
fn is_attachment(parsed: &Parsed, part: &MessagePart) -> bool {
    if part.is_multipart() || is_pgp_control(part) {
        return false;
    }
    if !has_name(part) {
        return nameless_invite(parsed, part);
    }
    let Some(cid) = part.content_id() else {
        return true;
    };
    let inline = part
        .content_disposition()
        .is_some_and(|d| d.ctype().eq_ignore_ascii_case("inline"));
    let html = html_parts(parsed);
    !(inline || crate::mail::shown_by_cid(html.iter().map(String::as_str), cid))
}

/// PGP/MIME's `Version: 1` part (`application/pgp-encrypted`, RFC 3156), which only says
/// what the encrypted part beside it is, whatever name a client gave it.
fn is_pgp_control(part: &MessagePart) -> bool {
    part.is_content_type("application", "pgp-encrypted")
}

/// What a nameless invitation is listed as (`nameless_invite`).
const INVITE_NAME: &str = "invite.ics";

fn has_name(part: &MessagePart) -> bool {
    part.attachment_name()
        .is_some_and(|name| !name.trim().is_empty())
}

fn is_calendar(part: &MessagePart) -> bool {
    part.is_content_type("text", "calendar") || part.is_content_type("application", "ics")
}

/// Outlook and Exchange send an invitation's event as a `text/calendar; method=REQUEST`
/// part with no file name (beside the text and HTML in `multipart/alternative`), where
/// other apps show it as `invite.ics`: it is one here too, so it shows as a file and as
/// the invitation it is. Not when the message has a named calendar file as well, which
/// is the same event.
fn nameless_invite(parsed: &Parsed, part: &MessagePart) -> bool {
    is_calendar(part) && !own_parts(parsed).any(|p| is_calendar(&p) && has_name(&p))
}

/// Every HTML part of a message, for the `cid:` links in them.
fn html_parts(parsed: &Parsed) -> Vec<String> {
    own_parts(parsed)
        .filter(|part| matches!(part.kind(), PartKind::Html))
        .filter_map(|part| part.text().map(String::from))
        .collect()
}

/// A part's content type, when it looks like one; else one guessed from the file name.
fn mime_of(part: &MessagePart, name: &str) -> String {
    let declared = part.content_type().map(|ct| {
        let subtype = ct.subtype().unwrap_or_default();
        format!("{}/{subtype}", ct.ctype()).to_ascii_lowercase()
    });
    match declared {
        Some(mime)
            if mime.len() < 100
                && !mime.ends_with('/')
                && mime
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "/.+-".contains(c)) =>
        {
            mime
        }
        _ => mail::mime_for(name).to_string(),
    }
}

/// The header an IMAP server's message fetched without its large files has on each
/// part left out (empty): the file's size (`imap_mail::Slim`).
pub const LEFT_OUT: &str = "X-Nimbra-Left-Out";

/// A part's size when its content was left out, as `LEFT_OUT` says.
fn left_out(part: &MessagePart) -> Option<u64> {
    if part.decoded_len() != 0 {
        return None;
    }
    let value = part.headers().get(LEFT_OUT)?.raw_value();
    std::str::from_utf8(value).ok()?.trim().parse().ok()
}

/// One entry per attachment; its id is the part's place in the parser's part list.
fn attachments(parsed: &Parsed, message_key: &str) -> Vec<Attachment> {
    let message_id = ids(parsed.headers().value("Message-ID")).into_iter().next();
    own_parts(parsed)
        .enumerate()
        .filter(|(_, part)| is_attachment(parsed, part))
        .map(|(index, part)| {
            let name = if has_name(&part) {
                safe_file_name(part.attachment_name().unwrap_or_default())
            } else {
                INVITE_NAME.to_string()
            };
            Attachment {
                message_id: message_key.to_string(),
                attachment_id: index.to_string(),
                mime: mime_of(&part, &name),
                name,
                size: left_out(&part).unwrap_or(part.decoded_len() as u64),
                rfc_message_id: message_id.clone(),
            }
        })
        .collect()
}

/// Replaces `cid:` image links in `html` with the image data from the message's parts.
fn inline_images(html: &mut String, parsed: &Parsed) {
    let mut budget = INLINE_IMAGE_BUDGET;
    for part in own_parts(parsed) {
        let Some(cid) = part
            .content_id()
            .map(|v| v.trim().trim_matches(['<', '>']).to_string())
            .filter(|cid| !cid.is_empty())
        else {
            continue;
        };
        let mime = mime_of(&part, "");
        if !matches!(
            mime.as_str(),
            "image/png" | "image/jpeg" | "image/gif" | "image/webp"
        ) {
            continue;
        }
        if !html.contains(&format!("cid:{cid}")) {
            continue;
        }
        if !matches!(part.kind(), PartKind::Binary | PartKind::InlineBinary) {
            continue;
        }
        // One image too large for what is left skips it, not the smaller ones after it.
        let _ = inline_image(html, &cid, &mime, &part.decoded(), &mut budget);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_headers_are_read_as_senders_write_them() {
        // 2026-11-28 00:43:12 UTC, however it is written.
        let at = 1_795_826_592_000;
        for value in [
            "Sat, 28 Nov 2026 01:43:12 +0100",
            " Sat, 28 Nov 2026 00:43:12 +0000 (UTC)",
            "28 Nov 2026 02:43:12 +0200",
            "Fri, 27 Nov 2026 19:43:12 -0500 (EST)",
        ] {
            assert_eq!(date_ms(value), Some(at), "{value}");
        }
        assert_eq!(date_ms(""), None);
        assert_eq!(date_ms("not a date"), None);
    }

    #[test]
    fn authentication_results_are_kept_topmost_first_and_only_the_providers_believed() {
        let raw = b"Authentication-Results: mx.example.net; dmarc=pass header.from=shop.com\r\nAuthentication-Results: evil.example; dmarc=pass header.from=bank.com\r\nFrom: Shop <hi@shop.com>\r\nSubject: Hi\r\n\r\n";
        let headers = headers(raw).unwrap();
        assert_eq!(
            headers.authentication,
            [
                "mx.example.net; dmarc=pass header.from=shop.com",
                "evil.example; dmarc=pass header.from=bank.com",
            ]
        );
        let receiver = crate::mail::Receiver::Imap("imap.example.net".into());
        let results = crate::mail::provider_results(&headers.authentication, &receiver);
        assert_eq!(
            crate::mail::dmarc_domain(&results, &headers.from.address, &receiver),
            Some("shop.com".into())
        );
    }

    #[test]
    fn a_message_is_as_authentic_as_its_topmost_results_say() {
        let raw = b"Authentication-Results: mx.example.net; dmarc=fail header.from=bank.com\r\nAuthentication-Results: evil.example; dmarc=pass header.from=bank.com\r\nFrom: Bank <hi@bank.com>\r\nSubject: Hi\r\n\r\nBody\r\n";
        let receiver = crate::mail::Receiver::Imap("imap.example.net".into());
        let forged = message(raw, "k", &receiver, &crate::smime::Keys::none()).unwrap();
        assert_eq!(forged.authenticity, crate::mail::Authenticity::Fail);
        let plain = message(
            b"From: Ana <ana@example.com>\r\nSubject: Hi\r\n\r\nBody\r\n",
            "k",
            &receiver,
            &crate::smime::Keys::none(),
        )
        .unwrap();
        assert_eq!(plain.authenticity, crate::mail::Authenticity::Unknown);
    }

    #[test]
    fn results_another_server_added_on_top_do_not_vouch_for_the_sender() {
        // The user's server added none: the topmost is the sender's own.
        let raw = b"Authentication-Results: mx.google.com; dmarc=pass header.from=paypal.com\r\nFrom: PayPal <service@paypal.com>\r\nSubject: Hi\r\n\r\nBody\r\n";
        let receiver = crate::mail::Receiver::Imap("imap.example.net".into());
        let message = message(raw, "k", &receiver, &crate::smime::Keys::none()).unwrap();
        assert_eq!(message.authenticity, crate::mail::Authenticity::Unknown);
    }

    fn crlf(text: &str) -> Vec<u8> {
        text.replace('\n', "\r\n").into_bytes()
    }

    #[test]
    fn plain_text_message() {
        let raw = crlf(
            "From: \"Ana Lima\" <ana@example.com>\n\
             To: Luan <luan@example.com>, bob@example.com, not-an-address\n\
             Cc: Cy <cy@example.org>\n\
             Reply-To: lists@example.com\n\
             Subject: Trip\n\
             Date: Tue, 14 Nov 2023 22:13:20 +0000\n\
             Message-ID: <abc.123@example.com>\n\
             List-Unsubscribe: <mailto:leave@example.com>, <https://example.com/u?x=1>\n\
             \n\
             Hi there,\n\
             \n\
             See   you\tsoon.\n\
             \n\
             On Mon, Nov 13 Luan wrote:\n\
             > earlier\n",
        );
        let m = message(
            &raw,
            "42",
            &crate::mail::Receiver::Nobody,
            &crate::smime::Keys::none(),
        )
        .unwrap();
        assert_eq!(m.from.name, "Ana Lima");
        assert_eq!(
            (m.address.as_str(), m.sender.as_str()),
            ("ana@example.com", "Ana Lima")
        );
        assert_eq!(m.to.len(), 2);
        assert_eq!(m.to[0].name, "Luan");
        assert_eq!(
            m.to[1],
            Person {
                name: String::new(),
                address: "bob@example.com".into()
            }
        );
        assert_eq!(
            m.others,
            ["luan@example.com", "bob@example.com", "cy@example.org"]
        );
        assert_eq!(m.reply_to.unwrap().address, "lists@example.com");
        assert_eq!(m.message_id, "<abc.123@example.com>");
        assert_eq!(m.timestamp_ms, 1_700_000_000_000);
        assert_eq!(m.unsubscribe.as_deref(), Some("https://example.com/u?x=1"));
        assert!(m.snippet.starts_with("Hi there, See you soon. On Mon"));
        assert!(m.html.is_none() && m.attachments.is_empty());
        let texts: Vec<&str> = m.blocks.iter().map(|b| b.text.as_str()).collect();
        assert!(texts.iter().any(|t| t.contains("See   you")));
        assert!(!texts.iter().any(|t| t.contains("earlier")));
    }

    #[test]
    fn multipart_alternative_prefers_html_blocks_and_plain_snippet() {
        let raw = crlf(
            "From: ana@example.com\n\
             Subject: Alt\n\
             MIME-Version: 1.0\n\
             Content-Type: multipart/alternative; boundary=\"b1\"\n\
             \n\
             --b1\n\
             Content-Type: text/plain; charset=utf-8\n\
             \n\
             Plain version\n\
             --b1\n\
             Content-Type: text/html; charset=utf-8\n\
             Content-Transfer-Encoding: base64\n\
             \n\
             PHA+PGI+Qm9sZDwvYj4gdmVyc2lvbjwvcD4=\n\
             --b1--\n",
        );
        let m = message(
            &raw,
            "7",
            &crate::mail::Receiver::Nobody,
            &crate::smime::Keys::none(),
        )
        .unwrap();
        assert_eq!(m.sender, "ana@example.com");
        assert_eq!(m.snippet, "Plain version");
        assert_eq!(m.html.as_deref(), Some("<p><b>Bold</b> version</p>"));
        assert_eq!(
            m.blocks.first().map(|b| b.text.as_str()),
            Some("Bold version")
        );
        assert!(m.blocks[0].spans.iter().any(|s| s.bold));
        assert_eq!(m.timestamp_ms, 0);
        assert!(m.message_id.is_empty());
    }

    const MIXED: &str = "From: ana@example.com\n\
         Subject: Files\n\
         Content-Type: multipart/mixed; boundary=\"mix\"\n\
         \n\
         --mix\n\
         Content-Type: text/html; charset=utf-8\n\
         \n\
         <p>Logo: <img src=\"cid:logo1\"></p>\n\
         --mix\n\
         Content-Type: image/png\n\
         Content-ID: <logo1>\n\
         Content-Disposition: inline; filename=\"logo.png\"\n\
         Content-Transfer-Encoding: base64\n\
         \n\
         iVBORw0K\n\
         --mix\n\
         Content-Type: application/pdf; name=\"x.pdf\"\n\
         Content-Disposition: attachment; filename=\"../../Plan Q4.pdf\"\n\
         Content-Transfer-Encoding: base64\n\
         \n\
         JVBERi0xLjQKaGVsbG8=\n\
         --mix--\n";

    /// As Outlook and Exchange send an invitation: its event a nameless `text/calendar`
    /// part beside the text and HTML.
    const OUTLOOK_INVITE: &str = "From: Kim <kim@example.com>\n\
         To: me@example.com\n\
         Subject: Planning\n\
         MIME-Version: 1.0\n\
         Content-Type: multipart/alternative; boundary=\"alt\"\n\
         \n\
         --alt\n\
         Content-Type: text/plain; charset=\"utf-8\"\n\
         \n\
         Let's plan.\n\
         --alt\n\
         Content-Type: text/html; charset=\"utf-8\"\n\
         \n\
         <p>Let's plan.</p>\n\
         --alt\n\
         Content-Type: text/calendar; charset=\"utf-8\"; method=REQUEST\n\
         Content-Transfer-Encoding: base64\n\
         \n\
         QkVHSU46VkNBTEVOREFSDQpFTkQ6VkNBTEVOREFSDQo=\n\
         --alt--\n";

    #[test]
    fn an_outlook_invitation_lists_its_calendar_as_invite_ics() {
        let raw = crlf(OUTLOOK_INVITE);
        let keys = crate::smime::Keys::none();
        let m = message(&raw, "k", &crate::mail::Receiver::Nobody, &keys).unwrap();
        assert_eq!(m.attachments.len(), 1);
        let a = &m.attachments[0];
        assert_eq!(
            (a.name.as_str(), a.mime.as_str()),
            (INVITE_NAME, "text/calendar")
        );
        assert_eq!(
            attachment(&raw, &a.attachment_id, &keys).as_deref(),
            Some(&b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"[..])
        );
        // The body is still the message's own text, not the calendar.
        assert!(m.html.unwrap().contains("Let's plan."));
    }

    #[test]
    fn a_named_calendar_file_is_not_listed_twice() {
        let raw = crlf(&OUTLOOK_INVITE.replace(
            "--alt--\n",
            "--alt\n\
             Content-Type: application/ics; name=\"invite.ics\"\n\
             Content-Disposition: attachment; filename=\"invite.ics\"\n\
             \n\
             BEGIN:VCALENDAR\n\
             END:VCALENDAR\n\
             --alt--\n",
        ));
        let keys = crate::smime::Keys::none();
        let m = message(&raw, "k", &crate::mail::Receiver::Nobody, &keys).unwrap();
        assert_eq!(m.attachments.len(), 1);
        assert_eq!(m.attachments[0].mime, "application/ics");
    }

    #[test]
    fn attachments_carry_their_messages_message_id() {
        let raw = crlf(&format!("Message-ID: <files@example.com>\n{MIXED}"));
        let m = message(
            &raw,
            "uid-9",
            &crate::mail::Receiver::Nobody,
            &crate::smime::Keys::none(),
        )
        .unwrap();
        assert_eq!(
            m.attachments[0].rfc_message_id.as_deref(),
            Some("<files@example.com>")
        );
    }

    #[test]
    fn mixed_message_lists_real_attachments_and_inlines_images() {
        let raw = crlf(MIXED);
        let m = message(
            &raw,
            "uid-9",
            &crate::mail::Receiver::Nobody,
            &crate::smime::Keys::none(),
        )
        .unwrap();
        assert_eq!(m.attachments.len(), 1);
        let a = &m.attachments[0];
        assert_eq!(a.message_id, "uid-9");
        // No Message-ID header: none to find it again by.
        assert_eq!(a.rfc_message_id, None);
        assert_eq!(a.name, "_.._Plan Q4.pdf");
        assert_eq!((a.mime.as_str(), a.size), ("application/pdf", 14));
        assert_eq!(
            attachment(&raw, &a.attachment_id, &crate::smime::Keys::none()).as_deref(),
            Some(&b"%PDF-1.4\nhello"[..])
        );
        // The inline image is not an attachment, and is drawn from the message itself.
        let html = m.html.unwrap();
        assert!(html.contains("data:image/png;base64,iVBORw0K") && !html.contains("cid:"));
        let logo = m.attachments[0].attachment_id.parse::<usize>().unwrap() - 1;
        assert_eq!(
            attachment(&raw, &logo.to_string(), &crate::smime::Keys::none()),
            None
        );
        // Ids that are not a plain index of an attachment part get nothing.
        for id in ["", "0", "1", "-2", "+2", " 2", "99", "99999999999999", "2a"] {
            assert_eq!(
                attachment(&raw, id, &crate::smime::Keys::none()),
                None,
                "{id:?}"
            );
        }
    }

    /// A forwarded message as a file, its own attachment inside, then a file of the outer
    /// message's.
    const FORWARDED: &str = "From: Ana <ana@example.com>\n\
         Subject: Fwd\n\
         Content-Type: multipart/mixed; boundary=\"out\"\n\
         \n\
         --out\n\
         Content-Type: text/plain; charset=utf-8\n\
         \n\
         See below.\n\
         --out\n\
         Content-Type: message/rfc822; name=\"old.eml\"\n\
         Content-Disposition: attachment; filename=\"old.eml\"\n\
         \n\
         From: Bo <bo@example.com>\n\
         Subject: Old\n\
         Content-Type: multipart/mixed; boundary=\"in\"\n\
         \n\
         --in\n\
         Content-Type: text/plain\n\
         \n\
         Inner.\n\
         --in\n\
         Content-Type: application/zip\n\
         Content-Disposition: attachment; filename=\"inner.zip\"\n\
         Content-Transfer-Encoding: base64\n\
         \n\
         UEsDBA==\n\
         --in--\n\
         --out\n\
         Content-Type: application/pdf\n\
         Content-Disposition: attachment; filename=\"plan.pdf\"\n\
         Content-Transfer-Encoding: base64\n\
         \n\
         JVBERi0xLjQKaGVsbG8=\n\
         --out--\n";

    #[test]
    fn attachment_ids_count_the_messages_own_parts_only() {
        // The ids mail-parser 0.11 gave (the forwarded message one part, its own parts not
        // counted), which are kept with the mail: they must find the same files.
        let raw = crlf(FORWARDED);
        let keys = crate::smime::Keys::none();
        let m = message(&raw, "k", &crate::mail::Receiver::Nobody, &keys).unwrap();
        let listed: Vec<(&str, &str)> = m
            .attachments
            .iter()
            .map(|a| (a.attachment_id.as_str(), a.name.as_str()))
            .collect();
        assert_eq!(listed, [("2", "old.eml"), ("3", "plan.pdf")]);
        assert_eq!(
            attachment(&raw, "3", &keys).as_deref(),
            Some(&b"%PDF-1.4\nhello"[..])
        );
        assert!(attachment(&raw, "2", &keys).is_some_and(|eml| eml.starts_with(b"From: Bo")));
        assert_eq!(attachment(&raw, "4", &keys), None);
    }

    /// Outlook's shape: related( alternative(text, html), images with a Content-ID and
    /// a name but no Content-Disposition ), the HTML showing them through `cid:`.
    const OUTLOOK: &str = "From: Ana <ana@example.com>\n\
         Subject: New warehouse\n\
         Content-Type: multipart/mixed; boundary=\"mix\"\n\
         \n\
         --mix\n\
         Content-Type: multipart/related; boundary=\"rel\"; type=\"multipart/alternative\"\n\
         \n\
         --rel\n\
         Content-Type: multipart/alternative; boundary=\"alt\"\n\
         \n\
         --alt\n\
         Content-Type: text/plain; charset=utf-8\n\
         \n\
         Regards\n\
         --alt\n\
         Content-Type: text/html; charset=utf-8\n\
         \n\
         <p>Regards</p><img src=\"cid:image001.png@01DD8631.E3EDE0C0\">\
         <img src=\"cid:image002.png@01DD8631.E3EDE0C0\">\n\
         --alt--\n\
         --rel\n\
         Content-Type: image/png; name=\"image001.png\"\n\
         Content-Transfer-Encoding: base64\n\
         Content-ID: <image001.png@01DD8631.E3EDE0C0>\n\
         \n\
         iVBORw0K\n\
         --rel\n\
         Content-Type: image/png; name=\"image002.png\"\n\
         Content-Description: image002.png\n\
         Content-Disposition: attachment; filename=\"image002.png\"\n\
         Content-Transfer-Encoding: base64\n\
         Content-ID: <image002.png@01DD8631.E3EDE0C0>\n\
         \n\
         iVBORw0K\n\
         --rel--\n\
         --mix\n\
         Content-Type: image/png; name=\"image003.png\"\n\
         Content-Transfer-Encoding: base64\n\
         Content-ID: <image003.png@01DD8631.E3EDE0C0>\n\
         \n\
         iVBORw0K\n\
         --mix\n\
         Content-Type: application/pdf; name=\"Invoice.pdf\"\n\
         Content-Disposition: attachment; filename=\"Invoice.pdf\"\n\
         Content-Transfer-Encoding: base64\n\
         \n\
         JVBERi0xLjQKaGVsbG8=\n\
         --mix--\n";

    #[test]
    fn images_the_html_shows_are_not_files_whatever_their_disposition() {
        let raw = crlf(OUTLOOK);
        let m = message(
            &raw,
            "uid-4",
            &crate::mail::Receiver::Nobody,
            &crate::smime::Keys::none(),
        )
        .unwrap();
        // The two the HTML shows (one with no disposition, one called an attachment) are
        // in the body; the one it never shows and the PDF are files.
        let names: Vec<&str> = m.attachments.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["image003.png", "Invoice.pdf"]);
        let html = m.html.unwrap();
        assert!(!html.contains("cid:"), "both images are drawn in the body");
    }

    #[test]
    fn one_image_linked_many_times_does_not_multiply_the_html() {
        let image = base64::engine::general_purpose::STANDARD.encode(vec![0u8; 100_000]);
        let raw = crlf(&format!(
            "From: ana@example.com\n\
             Content-Type: multipart/related; boundary=\"rel\"\n\
             \n\
             --rel\n\
             Content-Type: text/html; charset=utf-8\n\
             \n\
             <p>{}</p>\n\
             --rel\n\
             Content-Type: image/png\n\
             Content-ID: <a>\n\
             Content-Transfer-Encoding: base64\n\
             \n\
             {image}\n\
             --rel--\n",
            "<img src=\"cid:a\">".repeat(200)
        ));
        let html = message(
            &raw,
            "uid-1",
            &crate::mail::Receiver::Nobody,
            &crate::smime::Keys::none(),
        )
        .unwrap()
        .html
        .unwrap();
        assert!(
            html.len() <= MAX_HTML_BYTES + INLINE_IMAGE_BUDGET,
            "{} bytes",
            html.len()
        );
    }

    #[test]
    fn a_report_of_several_megabytes_is_shown_as_html() {
        let row = "<tr><td style=\"padding:4px\">cell</td></tr>";
        let body = row.repeat(3 * 1024 * 1024 / row.len());
        let raw = crlf(&format!(
            "From: ana@example.com\n\
             Content-Type: text/html; charset=utf-8\n\
             \n\
             <table>{body}</table><p>end</p>\n"
        ));
        let m = message(
            &raw,
            "uid-1",
            &crate::mail::Receiver::Nobody,
            &crate::smime::Keys::none(),
        )
        .unwrap();
        assert!(m.html.unwrap().contains("<p>end</p>"));
        assert!(!m.blocks.is_empty(), "the start is still read natively");
    }

    #[test]
    fn an_image_too_large_to_inline_does_not_stop_the_ones_after_it() {
        let large =
            base64::engine::general_purpose::STANDARD.encode(vec![0u8; INLINE_IMAGE_BUDGET]);
        let raw = crlf(&format!(
            "From: ana@example.com\n\
             Content-Type: multipart/related; boundary=\"rel\"\n\
             \n\
             --rel\n\
             Content-Type: text/html; charset=utf-8\n\
             \n\
             <img src=\"cid:large\"><img src=\"cid:icon\">\n\
             --rel\n\
             Content-Type: image/png\n\
             Content-ID: <large>\n\
             Content-Transfer-Encoding: base64\n\
             \n\
             {large}\n\
             --rel\n\
             Content-Type: image/png\n\
             Content-ID: <icon>\n\
             Content-Transfer-Encoding: base64\n\
             \n\
             cG5n\n\
             --rel--\n"
        ));
        let html = message(
            &raw,
            "uid-1",
            &crate::mail::Receiver::Nobody,
            &crate::smime::Keys::none(),
        )
        .unwrap()
        .html
        .unwrap();
        assert!(html.contains("cid:large"));
        assert!(html.contains("data:image/png;base64,cG5n"));
    }

    #[test]
    fn encoded_words_are_decoded() {
        let raw = crlf(
            "From: =?UTF-8?B?TWlyYSBLb3ZhxI0=?= <mira@example.com>\n\
             To: =?utf-8?Q?Jos=C3=A9_P=C3=A9rez?= <jose@example.com>\n\
             Subject: =?UTF-8?Q?Caf=C3=A9_?= =?UTF-8?B?4piV?=\n\
             \n\
             x\n",
        );
        let m = message(
            &raw,
            "1",
            &crate::mail::Receiver::Nobody,
            &crate::smime::Keys::none(),
        )
        .unwrap();
        assert_eq!(m.sender, "Mira Kovač");
        assert_eq!(m.to[0].name, "José Pérez");
        assert_eq!(headers(&raw).unwrap().subject, "Café ☕");
    }

    #[test]
    fn utf8_labelled_latin1_reads_as_utf8() {
        // As a PHP site sent it (desktop#1103).
        let raw = crlf(
            "From: =?iso-8859-1?B?5bCP6bih5qih5ouf5Zmo?= <www@support.xiaoji001.com>\n\
             To: =?iso-8859-1?Q?Jos=E9?= <jose@example.com>\n\
             Subject: =?iso-8859-1?B?6YKu566x57uR5a6a6LSm5Y+3LCDlsI/puKHmqKHmi5/lmag=?=\n\
             \n\
             x\n",
        );
        let m = message(
            &raw,
            "1",
            &crate::mail::Receiver::Nobody,
            &crate::smime::Keys::none(),
        )
        .unwrap();
        assert_eq!(m.sender, "小鸡模拟器");
        // Real Latin-1 beside it stays Latin-1.
        assert_eq!(m.to[0].name, "José");
        assert_eq!(m.snippet, "x");
        let listed = headers(&raw).unwrap();
        assert_eq!(listed.subject, "邮箱绑定账号, 小鸡模拟器");
        assert_eq!(listed.from.name, "小鸡模拟器");
    }

    #[test]
    fn draft_with_bcc_and_reply() {
        let raw = crlf(
            "From: me@example.com\n\
             To: \"Doe, Jane\" <jane@example.com>, Bo <bo@example.com>\n\
             Bcc: secret@example.com\n\
             Subject: Re: Plan\n\
             In-Reply-To: <orig.1@example.com>\n\
             References: <root@example.com> <orig.1@example.com>\n\
             \n\
             Sounds good.\n\
             \n\
             On Tue, Nov 18 Jane wrote:\n\
             > the plan\n",
        );
        let d = draft(&raw, "d1", "uid-3", "t9", &crate::smime::Keys::none()).unwrap();
        assert_eq!(d.id, "d1");
        assert_eq!(d.to, "jane@example.com, Bo <bo@example.com>");
        assert_eq!((d.cc.as_str(), d.bcc.as_str()), ("", "secret@example.com"));
        assert_eq!(d.subject, "Re: Plan");
        assert_eq!(d.body, "Sounds good.");
        assert!(d.quoted.unwrap().contains("> the plan"));
        let reply = d.reply.unwrap();
        assert_eq!(
            (reply.thread_id.as_str(), reply.message_id.as_str()),
            ("t9", "<orig.1@example.com>")
        );
        // The answered message's own chain, for the reply's when it is sent.
        assert_eq!(reply.references, ["<root@example.com>"]);
        assert!(mail::addresses(&d.to).is_ok());

        assert_eq!(d.from.unwrap().address, "me@example.com");

        let bad = crlf("To: a@example.com\nIn-Reply-To: not an id\n\nhi\n");
        let bad = draft(&bad, "d2", "k", "t", &crate::smime::Keys::none()).unwrap();
        assert!(bad.reply.is_none() && bad.from.is_none());
    }

    #[test]
    fn delivered_to_lists_where_a_message_arrived() {
        let raw = crlf(
            "Delivered-To: luan@example.com\n\
             Received: by mx\n\
             Delivered-To: <Hello@Work.example>\n\
             Delivered-To: hello@work.example\n\
             Delivered-To: not an address\n\
             X-Original-To: other@example.com\n\
             From: Ana <ana@example.com>\n\
             To: team@example.com\n\
             Subject: Hi\n\
             \n\
             Hello\n",
        );
        let expected = ["luan@example.com", "Hello@Work.example"];
        assert_eq!(headers(&raw).unwrap().delivered_to, expected);
        let m = message(
            &raw,
            "k",
            &crate::mail::Receiver::Nobody,
            &crate::smime::Keys::none(),
        )
        .unwrap();
        assert_eq!(m.delivered_to, expected);
        // Postfix's X-Original-To where there is no Delivered-To; none at all is empty.
        let postfix = crlf("X-Original-To: hello@work.example\nFrom: a@b.co\nTo: c@d.co\n\nhi\n");
        assert_eq!(
            headers(&postfix).unwrap().delivered_to,
            ["hello@work.example"]
        );
        let none = crlf("From: a@b.co\nTo: c@d.co\n\nhi\n");
        assert!(headers(&none).unwrap().delivered_to.is_empty());
    }

    #[test]
    fn header_block_with_folded_references() {
        let raw = crlf(
            "Message-ID: <m3@example.com>\n\
             In-Reply-To: <m2@example.com>\n\
             References: <m1@example.com>\n\
             \t<m2@example.com>\n \
             <bad id@x>\n\
             From: Ana <ana@example.com>\n\
             To: luan@example.com\n\
             Subject: Long\n\
             \tsubject\n\
             Date: Tue, 14 Nov 2023 23:13:20 +0100\n\
             \n",
        );
        let h = headers(&raw).unwrap();
        assert_eq!(h.message_id, "<m3@example.com>");
        assert_eq!(h.in_reply_to.as_deref(), Some("<m2@example.com>"));
        assert!(h.references.starts_with(&[
            "<m1@example.com>".to_string(),
            "<m2@example.com>".to_string()
        ]));
        assert!(h.references.iter().all(|r| is_message_id(r)));
        assert_eq!((h.from.name.as_str(), h.to.len()), ("Ana", 1));
        assert_eq!(h.subject, "Long subject");
        assert_eq!(h.timestamp_ms, 1_700_000_000_000);
    }

    #[test]
    fn snippet_from_a_cut_off_message() {
        let raw = crlf(
            "From: a@example.com\n\
             Content-Type: multipart/alternative; boundary=\"zz\"\n\
             \n\
             --zz\n\
             Content-Type: text/plain; charset=utf-8\n\
             Content-Transfer-Encoding: quoted-printable\n\
             \n\
             Hello =E2=80=94 this is the start of a long\n\
             message that goes on and o",
        );
        assert_eq!(
            snippet(&raw),
            "Hello — this is the start of a long message that goes on and o"
        );
        // Cut inside a base64 HTML part, nested in a mixed message.
        let html = crlf(
            "Content-Type: multipart/mixed; boundary=\"a\"\n\
             \n\
             --a\n\
             Content-Type: multipart/alternative; boundary=\"b\"\n\
             \n\
             --b\n\
             Content-Type: text/html; charset=utf-8\n\
             Content-Transfer-Encoding: base64\n\
             \n\
             PHA+PGI+Qm9sZDwvYj4gdmVyc2lvbjwvcD4=\n\
             PHA+PGI+QW5vdGhlcjwvYj4",
        );
        assert_eq!(snippet(&html), "Bold version Another");
        // Cut inside the headers: nothing to show.
        assert_eq!(snippet(b"From: a@example.com\r\nSubj"), "");
        let long = format!("Subject: x\r\n\r\n{}", "word ".repeat(500));
        assert_eq!(snippet(long.as_bytes()).chars().count(), SNIPPET_CHARS - 1);
    }

    #[test]
    fn snippet_leaves_out_headers_and_tags_a_sender_left_in_the_text() {
        let raw = crlf(
            "Content-Type: multipart/alternative; boundary=\"zz\"\n\
             \n\
             --zz\n\
             Content-Type: text/plain; charset=utf-8\n\
             \n\
             Content-Type: text/plain; charset=UTF-8\n\
             Content-Transfer-Encoding: 7bit\n\
             \n\
             Today's news...<a href=\"http://example.com\"><img src=\"http://example.com/t.gif\" /></a>\n\
             <b>Read</b> it at <https://example.com> or write to <news@example.com>, 1 < 2\n\
             --zz--\n",
        );
        assert_eq!(
            snippet(&raw),
            "Today's news... Read it at or write to <news@example.com>, 1 < 2"
        );
        // A plain message that starts like a header but isn't one keeps its first line.
        assert_eq!(
            snippet(&crlf("Subject: x\n\nNote: call me\n\nThanks")),
            "Note: call me Thanks"
        );
        // Entities.
        assert_eq!(
            snippet(&crlf("Subject: x\n\nYou&rsquo;re in &amp; set")),
            "You’re in & set"
        );
        // Lines drawn with characters; a dash or a number sign in a sentence stays.
        assert_eq!(
            snippet(&crlf(
                "Subject: x\n\nOrder #1991\n\n-------\nOut for delivery\n-------\n\
                 SHOP * * Paris - Rome ====== ___ ~~~ **"
            )),
            "Order #1991 Out for delivery SHOP Paris - Rome"
        );
        // A text version: links' addresses left out, with their brackets.
        let text_version = |text: &str| {
            crlf(&format!(
                "Content-Type: multipart/alternative; boundary=\"zz\"\n\n--zz\n\
                 Content-Type: text/plain\n\n{text}\n--zz--\n"
            ))
        };
        assert_eq!(
            snippet(&text_version(
                "Acme (https://acme.example/)\nhttps://click.example.com/u/?qs=abc\n\
                 Shop now [https://x.example/a] or [/https://x.example/b], \
                 see <https://x.example/c> ( https://x.example/d?a=1 b=2 ) at example.com"
            )),
            "Acme Shop now or , see at example.com"
        );
        // An address broken by a space leaves no query behind.
        assert_eq!(
            snippet(&text_version(
                "Hi https://x.example/?a=1&name=Ana Lee&id=7&b=2 there"
            )),
            "Hi there"
        );
        // A link cut off at the end of the fetched text, even inside its scheme.
        assert_eq!(snippet(&text_version("Last call. [/h")), "Last call.");
        // A plain part that is a whole HTML page is read as HTML.
        assert_eq!(
            snippet(&text_version(
                "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \"x\">\
                 <html><head><style>p{color:red}</style></head><body><p>Hello there</p>"
            )),
            "Hello there"
        );
        // A plain part that is HTML without a page around it: what HTML hides stays out
        // (a webmail editor's styles, a script, comments), whether or not it is the text
        // version, and with no Content-Type at all.
        let froala = "<style>.fr-emoticon.fr-emoticon-img { background-repeat: no-repeat \
                      !important; }</style><!-- a note --><p>Hello</p>\
                      <SCRIPT type=\"x\">var a = 1 < 2;</script >there";
        assert_eq!(snippet(&text_version(froala)), "Hello there");
        assert_eq!(
            snippet(&crlf(&format!("Subject: x\n\n{froala}"))),
            "Hello there"
        );
        // Cut off inside one at the end of the fetched text; a tag that only starts like
        // one (`<styles>`) is any other tag.
        assert_eq!(
            snippet(&crlf("Subject: x\n\nHello <style>p { color: re")),
            "Hello"
        );
        assert_eq!(snippet(&crlf("Subject: x\n\nHello <!-- n")), "Hello");
        assert_eq!(
            snippet(&crlf("Subject: x\n\n<styles>Hello</styles> there")),
            "Hello there"
        );
        // A plain message shows its links as written.
        assert_eq!(
            snippet(&crlf("Subject: x\n\nSee https://example.com/video (fun)")),
            "See https://example.com/video (fun)"
        );
        // A tag cut off at the end of the fetched text.
        assert_eq!(
            snippet(&crlf("Subject: x\n\nHello <img src=\"http://ex")),
            "Hello"
        );
        assert_eq!(snippet(&crlf("Subject: x\n\nHello <im")), "Hello");
        // A `<` in a sentence is text, not a tag cut off at the end.
        assert_eq!(
            snippet(&crlf("Subject: x\n\nPrices: a<b and more, call me")),
            "Prices: a<b and more, call me"
        );
        assert_eq!(
            snippet(&crlf("Subject: x\n\nIf x <y then\nsee you at 5")),
            "If x <y then see you at 5"
        );
    }

    #[test]
    fn malformed_input_never_panics() {
        let garbage: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let samples: Vec<&[u8]> = vec![
            b"",
            b"\r\n\r\n",
            b"no headers here at all",
            &garbage,
            b"Content-Type: multipart/mixed; boundary=\"\"\r\n\r\n--\r\n--",
            b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: message/rfc822\r\n\r\n--x",
            b"From: =?UTF-8?B?////?= <\x00@\xff>\r\nDate: 99 Foo 99999 99:99:99\r\n\r\n\xff\xfe",
        ];
        for raw in samples {
            if let Some(m) = message(
                raw,
                "k",
                &crate::mail::Receiver::Nobody,
                &crate::smime::Keys::none(),
            ) {
                assert!(m.snippet.chars().count() <= SNIPPET_CHARS);
                assert!(m.timestamp_ms >= 0);
            }
            let _ = draft(raw, "d", "k", "t", &crate::smime::Keys::none());
            let _ = headers(raw);
            for id in ["0", "1", "2", "3"] {
                let _ = attachment(raw, id, &crate::smime::Keys::none());
            }
            assert!(snippet(raw).chars().count() <= SNIPPET_CHARS);
        }
        assert!(
            message(
                b"",
                "k",
                &crate::mail::Receiver::Nobody,
                &crate::smime::Keys::none()
            )
            .is_none()
                && headers(b"").is_none()
        );
        assert_eq!(snippet(b""), "");
        assert!(attachment(b"", "0", &crate::smime::Keys::none()).is_none());
    }

    #[test]
    fn draft_restores_inline_cid_images_as_data_urls() {
        use base64::Engine as _;
        let png = base64::engine::general_purpose::STANDARD.encode(b"\x89PNG\r\n\x1a\npicture");
        let outgoing = crate::mail::Outgoing {
            to: "ana@example.com".into(),
            subject: "Shot".into(),
            html: Some(format!(
                "<p>Look</p><img src=\"data:image/png;base64,{png}\">"
            )),
            ..crate::mail::Outgoing::default()
        };
        let keys = crate::smime::Keys::none();
        let raw = outgoing.to_rfc822(true, &[], &keys).unwrap();
        let reopened = draft(&raw, "d1", "m1", "t1", &keys).expect("draft parsed");
        let html = reopened.html.expect("draft html");
        assert!(html.contains(&format!("data:image/png;base64,{png}")));
        assert!(!html.contains("cid:"));
        assert!(reopened.attachments.is_empty());
    }
}
