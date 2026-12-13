//! Conservative Email/get body reads. Rebuilt MIME is temporary parser input only:
//! it is never cached as the original, exported, forwarded or used for drafts.
use std::collections::{HashMap, HashSet};

use anyhow::{Result, anyhow};
use base64::Engine as _;
use mail_parser::{MessageParser, MimeHeaders};
use serde_json::{Value, json};

use super::super::{Client, Email, checked, is_id};
use crate::mail::{Attachment, Message, Receiver, safe_file_name};

const PROPERTIES: &[&str] = &["id", "blobId", "headers", "bodyStructure", "bodyValues"];
const PART_PROPERTIES: &[&str] = &[
    "partId",
    "blobId",
    "size",
    "name",
    "type",
    "charset",
    "disposition",
    "cid",
    "subParts",
];
// A complete body above this limit takes the original path rather than silently
// rendering a truncated value. Bounds the extra work before that fallback as well.
const BODY_BYTES: usize = 8 * 1024 * 1024;
const ATTACHMENT_PREFIX: &str = "jmap:";

impl Client {
    pub(super) fn selective_messages(
        &self,
        copies: &[Vec<&Email>],
        receiver: &Receiver,
    ) -> Result<HashMap<String, Message>> {
        let pending: Vec<&Email> = {
            let raw = self.raw.lock().unwrap();
            copies
                .iter()
                .map(|copies| copies[0])
                .filter(|email| !raw.iter().any(|(id, _)| id == &email.id))
                .collect()
        };
        let mut messages = HashMap::new();
        if pending.is_empty() {
            return Ok(messages);
        }
        let limit = self.session()?.limits.get.clamp(1, 128);
        let mut rest = pending.as_slice();
        while !rest.is_empty() {
            let count = batch_count(rest, limit);
            let (emails, more) = rest.split_at(count);
            rest = more;
            let ids: Vec<_> = emails.iter().map(|email| &email.id).collect();
            let answer = match self.call_one(
                "Email/get",
                json!({
                    "accountId": self.account_id()?, "ids": ids,
                    "properties": PROPERTIES, "bodyProperties": PART_PROPERTIES,
                    "fetchTextBodyValues": true, "fetchHTMLBodyValues": true,
                    "maxBodyValueBytes": BODY_BYTES
                }),
            ) {
                Ok(answer) => answer,
                // Avoid a burst of blob downloads when the server asks us to wait.
                Err(error)
                    if crate::mail::retry_later(&error)
                        || error.is::<crate::mail::SignedOut>()
                        || error.is::<crate::quota::Held>() =>
                {
                    return Err(error);
                }
                // A server or response limit can reject the optional projection.
                // Preserve previous batches and use original MIME for the rest.
                Err(_) => break,
            };
            for value in answer["list"].as_array().into_iter().flatten() {
                let Some(email) = emails.iter().find(|email| {
                    value["id"].as_str() == Some(email.id.as_str())
                        && value["blobId"].as_str() == Some(email.blob_id.as_str())
                }) else {
                    continue;
                };
                if let Some(message) = message(value, &email.id, receiver) {
                    messages.insert(email.id.clone(), message);
                }
            }
        }
        Ok(messages)
    }

    /// Selective IDs name a part, never a caller-chosen blob. Resolve the part against
    /// this message again before downloading; old numeric IDs keep the raw MIME path.
    pub(in crate::jmap) fn read_attachment(
        &self,
        message_id: &str,
        attachment_id: &str,
    ) -> Result<Vec<u8>> {
        checked(message_id, "message")?;
        if let Some(part_id) = attachment_id.strip_prefix(ATTACHMENT_PREFIX) {
            if part_id.is_empty() || part_id.len() > 255 || part_id.chars().any(char::is_control) {
                return Err(anyhow!("unexpected attachment id"));
            }
            let session = self.session()?;
            let answer = self.call_one(
                "Email/get",
                json!({
                    "accountId": session.account_id, "ids": [message_id],
                    "properties": ["id", "bodyStructure"], "bodyProperties": PART_PROPERTIES
                }),
            )?;
            let value = answer["list"]
                .as_array()
                .and_then(|list| {
                    list.iter()
                        .find(|email| email["id"].as_str() == Some(message_id))
                })
                .ok_or_else(|| super::super::gone("message"))?;
            let part = find_part(&value["bodyStructure"], part_id, 0)
                .filter(|part| file(part, message_id).is_some())
                .ok_or_else(|| anyhow!("That attachment is not in the message any more."))?;
            let attachment = file(part, message_id).unwrap();
            let blob = part["blobId"]
                .as_str()
                .filter(|blob| is_id(blob))
                .ok_or_else(|| anyhow!("That attachment cannot be downloaded."))?;
            return self.download_blob(blob, &attachment.name, &attachment.mime);
        }
        let raw = self.raw(message_id)?;
        if attachment_id == crate::mail::ORIGINAL {
            return Ok(raw.to_vec());
        }
        crate::mime::attachment(&raw, attachment_id)
            .ok_or_else(|| anyhow!("That attachment is not in the message any more."))
    }
}

// Reserve room below the 64 MiB JSON cap for headers, escaping and decoded
// alternatives. A single large attachment still benefits from a selective read.
fn batch_count(emails: &[&Email], limit: usize) -> usize {
    let mut left = 16_u64 << 20;
    emails
        .iter()
        .take(limit)
        .take_while(|email| {
            let size = email.size.filter(|n| *n > 0).unwrap_or(BODY_BYTES as u64);
            let Some(next) = left.checked_sub(size) else {
                return false;
            };
            left = next;
            true
        })
        .count()
        .max(1)
}

fn find_part<'a>(part: &'a Value, id: &str, depth: usize) -> Option<&'a Value> {
    if depth > 32 {
        return None;
    }
    if part["partId"].as_str() == Some(id) {
        return Some(part);
    }
    part["subParts"]
        .as_array()?
        .iter()
        .find_map(|part| find_part(part, id, depth + 1))
}

fn mime(part: &Value) -> Option<String> {
    let mime = part["type"].as_str()?.to_ascii_lowercase();
    let (main, sub) = mime.split_once('/')?;
    if main.is_empty()
        || sub.is_empty()
        || mime.len() > 100
        || !mime
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/.+-".contains(&c))
    {
        return None;
    }
    // These are containers or cryptographic data, whose interpretation must use the
    // exact original. Refuse them even when the server labels them an attachment.
    if main == "message"
        || sub.contains("pkcs7")
        || sub.contains("pgp")
        || matches!(mime.as_str(), "multipart/signed" | "multipart/encrypted")
    {
        return None;
    }
    Some(mime)
}

fn file(part: &Value, message_id: &str) -> Option<Attachment> {
    let name = part["name"]
        .as_str()
        .filter(|name| !name.trim().is_empty())?;
    let id = part["partId"]
        .as_str()
        .filter(|id| !id.is_empty() && id.len() <= 255 && !id.chars().any(char::is_control))?;
    let kind = mime(part)?;
    if kind.starts_with("multipart/") {
        return None;
    }
    Some(Attachment {
        message_id: message_id.to_owned(),
        attachment_id: format!("{ATTACHMENT_PREFIX}{id}"),
        name: safe_file_name(name),
        mime: kind,
        size: part["size"].as_u64()?,
    })
}

/// Header values may fold, but never introduce a new header or body. Keep every
/// duplicate in wire order, especially Authentication-Results and Received.
fn headers(value: &Value) -> Option<String> {
    let mut out = String::new();
    for header in value.as_array()? {
        let name = header["name"].as_str()?;
        let value = header["value"].as_str()?;
        if name.is_empty() || !name.bytes().all(|b| (33..=126).contains(&b) && b != b':') {
            return None;
        }
        let bytes = value.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\r' {
                if bytes.get(i + 1) != Some(&b'\n')
                    || !matches!(bytes.get(i + 2), Some(b' ' | b'\t'))
                {
                    return None;
                }
                i += 2;
            } else if bytes[i] == b'\n'
                || bytes[i] == 0
                || (bytes[i] < 32 && bytes[i] != b'\t')
                || bytes[i] == 127
            {
                return None;
            }
            i += 1;
        }
        out.push_str(name);
        out.push(':');
        out.push_str(value);
        out.push_str("\r\n");
    }
    Some(out)
}

fn message(value: &Value, id: &str, receiver: &Receiver) -> Option<Message> {
    let headers = headers(&value["headers"])?;
    if headers.len() > 256 * 1024 {
        return None;
    }
    // Reject a disagreement about the top-level MIME type rather than stripping a
    // signed/encrypted Content-Type from the original header block.
    let original = format!("{headers}\r\n");
    let parsed = MessageParser::default().parse(original.as_bytes())?;
    let original_type = parsed
        .content_type()
        .map(|kind| {
            format!("{}/{}", kind.ctype(), kind.subtype().unwrap_or("plain")).to_ascii_lowercase()
        })
        .unwrap_or_else(|| "text/plain".to_owned());
    if original_type != mime(&value["bodyStructure"])? {
        return None;
    }
    let mut raw = String::new();
    for header in value["headers"].as_array()? {
        let name = header["name"].as_str()?;
        if ![
            "content-type",
            "content-transfer-encoding",
            "content-disposition",
            "mime-version",
        ]
        .iter()
        .any(|ignored| name.eq_ignore_ascii_case(ignored))
        {
            raw.push_str(name);
            raw.push(':');
            raw.push_str(header["value"].as_str()?);
            raw.push_str("\r\n");
        }
    }
    raw.push_str("MIME-Version: 1.0\r\n");
    let mut attachments = Vec::new();
    let mut seen = HashSet::new();
    render(
        &value["bodyStructure"],
        &value["bodyValues"],
        id,
        &mut raw,
        &mut attachments,
        &mut seen,
        0,
    )?;
    let mut message = crate::mime::message(raw.as_bytes(), id, receiver)?;
    message.attachments = attachments;
    Some(message)
}

fn render(
    part: &Value,
    values: &Value,
    id: &str,
    raw: &mut String,
    attachments: &mut Vec<Attachment>,
    seen: &mut HashSet<String>,
    depth: usize,
) -> Option<()> {
    if depth > 32 || seen.len() > 1024 || raw.len() > BODY_BYTES * 2 {
        return None;
    }
    let kind = mime(part)?;
    // CID images and related containers require original parsing/inlining for now.
    if part["cid"].as_str().is_some_and(|cid| !cid.is_empty()) {
        return None;
    }
    if kind.starts_with("multipart/") {
        if !matches!(kind.as_str(), "multipart/mixed" | "multipart/alternative") {
            return None;
        }
        if part["name"]
            .as_str()
            .is_some_and(|name| !name.trim().is_empty())
        {
            return None;
        }
        let children = part["subParts"]
            .as_array()
            .filter(|parts| !parts.is_empty())?;
        let boundary = format!("nimbra_selective_{depth}");
        raw.push_str(&format!(
            "Content-Type: {kind}; boundary=\"{boundary}\"\r\n\r\n"
        ));
        for child in children {
            raw.push_str(&format!("--{boundary}\r\n"));
            render(child, values, id, raw, attachments, seen, depth + 1)?;
            raw.push_str("\r\n");
        }
        raw.push_str(&format!("--{boundary}--\r\n"));
        return Some(());
    }
    if part["subParts"]
        .as_array()
        .is_some_and(|parts| !parts.is_empty())
    {
        return None;
    }
    let part_id = part["partId"]
        .as_str()
        .filter(|id| !id.is_empty() && id.len() <= 255 && !id.chars().any(char::is_control))?;
    if !seen.insert(part_id.to_owned()) {
        return None;
    }
    let attachment = file(part, id);
    if let Some(attachment) = attachment {
        part["blobId"].as_str().filter(|blob| is_id(blob))?;
        raw.push_str(&format!("Content-Type: {kind}\r\nContent-Disposition: attachment; filename=\"file\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"));
        attachments.push(attachment);
    } else {
        if !matches!(kind.as_str(), "text/plain" | "text/html")
            || part["disposition"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("attachment"))
        {
            return None;
        }
        let value = values.get(part_id)?;
        // Missing flags are also incomplete answers, never a basis for a partial read.
        if value["isTruncated"].as_bool() != Some(false)
            || value["isEncodingProblem"].as_bool() != Some(false)
        {
            return None;
        }
        let text = value["value"].as_str()?;
        if text.len() > BODY_BYTES || text.contains("cid:") {
            return None;
        }
        raw.push_str(&format!(
            "Content-Type: {kind}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        ));
        raw.push_str(&base64::engine::general_purpose::STANDARD.encode(text));
        raw.push_str("\r\n");
    }
    Some(())
}

#[cfg(test)]
mod tests;
