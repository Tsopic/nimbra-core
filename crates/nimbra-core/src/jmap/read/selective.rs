//! Only a mixed message with one text body (or a plain/HTML pair) followed
//! by named binary files. The temporary MIME has the same part ordering as
//! the original. It is never kept as raw mail or used to serve an attachment.
use super::super::{checked, is_id};
use crate::mail::Attachment;
use anyhow::{Result, anyhow};
use base64::Engine as _;
use mail_parser::{MessageParser, MimeHeaders};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

use super::{Client, Email};
use crate::mail::{Message, Receiver, safe_file_name};

// Small files rarely pay for the extra JSON and MIME work.
const MIN_FILES: u64 = 64 * 1024;
const MAX_TEXT: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug)]
pub(in crate::jmap) struct Projection {
    text_bytes: usize,
    text: Vec<(String, String)>,
    files: Vec<(String, String, u64)>,
}

fn parts(value: &Value) -> Option<&[Value]> {
    if !value["cid"].is_null() || !value["name"].is_null() || !value["disposition"].is_null() {
        return None;
    }
    value["subParts"].as_array().map(Vec::as_slice)
}

impl Projection {
    pub(in crate::jmap) fn plan(root: &Value) -> Option<Self> {
        if root["type"] != "multipart/mixed" {
            return None;
        }
        let (body, files) = parts(root)?.split_first()?;
        if files.is_empty() || files.len() > 100 {
            return None;
        }
        let bodies = if body["type"] == "multipart/alternative" {
            let pair = parts(body)?;
            if pair.len() != 2 || pair[0]["type"] != "text/plain" || pair[1]["type"] != "text/html"
            {
                return None;
            }
            pair
        } else {
            std::slice::from_ref(body)
        };
        let mut ids = HashSet::new();
        let mut text_bytes = 0;
        let mut text = Vec::new();
        let mut attachments = Vec::new();
        let mut bytes = 0u64;
        for part in bodies.iter().chain(files) {
            let id = part["partId"].as_str()?;
            if id.is_empty()
                || id.len() > 255
                || !ids.insert(id)
                || !part["cid"].is_null()
                || !part["subParts"].is_null()
            {
                return None;
            }
            let kind = part["type"].as_str()?;
            let size = part["size"].as_u64()?;
            if text.len() < bodies.len() {
                if !matches!(kind, "text/plain" | "text/html")
                    || !part["name"].is_null()
                    || !(part["disposition"].is_null() || part["disposition"] == "inline")
                    || size > MAX_TEXT as u64
                {
                    return None;
                }
                text_bytes += size as usize;
                text.push((id.to_string(), kind.to_string()));
            } else {
                let name = part["name"].as_str()?;
                let (main, sub) = kind.split_once('/')?;
                if !matches!(main, "application" | "image" | "audio" | "video")
                    || sub.is_empty()
                    || kind.len() >= 100
                    || !sub.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b".+-".contains(&b)
                    })
                    || sub.contains("pkcs7")
                    || sub.contains("pgp")
                    || name.trim().is_empty()
                    || part["disposition"] != "attachment"
                {
                    return None;
                }
                bytes = bytes.checked_add(size)?;
                attachments.push((safe_file_name(name), kind.to_string(), size));
            }
        }
        (bytes >= MIN_FILES).then_some(Self {
            text_bytes,
            text,
            files: attachments,
        })
    }

    fn message(&self, value: &Value, id: &str, receiver: &Receiver) -> Option<Message> {
        let mut raw = headers(&value["headers"])?;
        raw.push_str(
            "Content-Type: multipart/mixed; boundary=nimbra_files\r\n\r\n--nimbra_files\r\n",
        );
        let pair = self.text.len() == 2;
        if pair {
            raw.push_str("Content-Type: multipart/alternative; boundary=nimbra_text\r\n\r\n");
        }
        for (part, kind) in &self.text {
            let body = &value["bodyValues"][part];
            let text = body["value"].as_str()?;
            if body["isTruncated"] != false
                || body["isEncodingProblem"] != false
                || text.len() > MAX_TEXT
                || text.contains("cid:")
            {
                return None;
            }
            if pair {
                raw.push_str("--nimbra_text\r\n");
            }
            // Base64 keeps arbitrary text from becoming a MIME delimiter.
            raw.push_str(&format!(
                "Content-Type: {kind}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            ));
            base64::engine::general_purpose::STANDARD.encode_string(text, &mut raw);
            raw.push_str("\r\n");
        }
        if pair {
            raw.push_str("--nimbra_text--\r\n");
        }
        for _ in &self.files {
            raw.push_str("--nimbra_files\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"file\"\r\n\r\n\r\n");
        }
        raw.push_str("--nimbra_files--\r\n");
        let mut message = crate::mime::message(raw.as_bytes(), id, receiver)?;
        if message.attachments.len() != self.files.len() {
            return None;
        }
        // Retain the numeric indices assigned by the same parser as the raw
        // download. A JMAP partId is opaque and must never be persisted.
        for (file, (name, kind, size)) in message.attachments.iter_mut().zip(&self.files) {
            file.name.clone_from(name);
            file.mime.clone_from(kind);
            file.size = *size;
        }
        Some(message)
    }
}

/// Preserve received and authentication headers in order. A folded line may
/// continue a value but cannot introduce a new header or a second message.
fn headers(values: &Value) -> Option<String> {
    let mut out = String::new();
    let mut mixed = false;
    for field in values.as_array()? {
        let name = field["name"].as_str()?;
        let value = field["value"].as_str()?;
        if name.is_empty()
            || !name.bytes().all(|b| (33..=126).contains(&b) && b != b':')
            || value.split("\r\n").enumerate().any(|(i, line)| {
                (i > 0 && !line.starts_with([' ', '\t']))
                    || line.bytes().any(|b| b.is_ascii_control() && b != b'\t')
            })
        {
            return None;
        }
        if name.eq_ignore_ascii_case("Content-Type") {
            let original = format!("Content-Type:{value}\r\n\r\n");
            let parsed = MessageParser::default().parse(original.as_bytes())?;
            let kind = parsed.content_type()?;
            if mixed
                || !kind.ctype().eq_ignore_ascii_case("multipart")
                || !kind.subtype()?.eq_ignore_ascii_case("mixed")
            {
                return None;
            }
            mixed = true;
        } else if !name.eq_ignore_ascii_case("Content-Transfer-Encoding")
            && !name.eq_ignore_ascii_case("Content-Disposition")
        {
            out.push_str(name);
            out.push(':');
            out.push_str(value);
            out.push_str("\r\n");
        }
        if out.len() > 256 * 1024 {
            return None;
        }
    }
    mixed.then_some(out)
}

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
const ATTACHMENT_PREFIX: &str = "jmap:";
impl Client {
    /// Batch only supported, uncached bodies. Target 8 MiB of text
    /// per group before headers and JSON escaping. Fall back on oversized replies.
    pub(super) fn projected(
        &self,
        copies: &[Vec<&Email>],
        receiver: &Receiver,
    ) -> Result<HashMap<String, Message>> {
        let pending: Vec<_> = {
            let raw = self.raw.lock().unwrap();
            copies
                .iter()
                .map(|c| c[0])
                .filter(|e| {
                    e.projection.is_some()
                        && is_id(&e.blob_id)
                        && !raw.iter().any(|(id, _)| id == &e.id)
                })
                .collect()
        };
        let mut messages = HashMap::new();
        if pending.is_empty() {
            return Ok(messages);
        }
        let session = self.session()?;
        let limit = session.limits.get.clamp(1, 64);
        let mut rest = pending.as_slice();
        while !rest.is_empty() {
            let mut bytes = 0;
            let count = rest
                .iter()
                .take(limit)
                .take_while(|email| {
                    bytes += email.projection.as_ref().unwrap().text_bytes.max(64 * 1024);
                    bytes <= 8 * 1024 * 1024
                })
                .count()
                .max(1);
            let (batch, more) = rest.split_at(count);
            rest = more;
            let ids: Vec<_> = batch.iter().map(|email| &email.id).collect();
            let Some(answer)=super::super::reported(self.call_one("Email/get",json!({
                "accountId": session.account_id, "ids": ids,
                "properties":["id","blobId","headers","bodyValues"],
                "fetchTextBodyValues":true,"fetchHTMLBodyValues":true,"maxBodyValueBytes":MAX_TEXT
            })))? else {break;};
            if answer["accountId"] != session.account_id {
                break;
            }
            for item in answer["list"].as_array().into_iter().flatten().take(count) {
                if let Some(email) = batch
                    .iter()
                    .find(|e| item["id"] == e.id && item["blobId"] == e.blob_id)
                    && let Some(message) = email
                        .projection
                        .as_ref()
                        .and_then(|plan| plan.message(item, &email.id, receiver))
                {
                    messages.insert(email.id.clone(), message);
                }
            }
        }
        Ok(messages)
    }

    /// The parser numbers the root zero, then the text subtree, then the files.
    /// Only map a number when the freshly fetched structure proves that layout.
    /// Older previews also stored opaque part IDs, resolved only within this email.
    pub(in crate::jmap) fn read_attachment(
        &self,
        message_id: &str,
        attachment_id: &str,
    ) -> Result<Vec<u8>> {
        checked(message_id, "message")?;
        let legacy = attachment_id.strip_prefix(ATTACHMENT_PREFIX);
        let index = attachment_id.parse::<usize>().ok();
        if legacy.is_some()
            || (index.is_some()
                && !self
                    .raw
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(id, _)| id == message_id))
        {
            let account = self.account_id()?;
            if let Some(answer)=super::super::reported(self.call_one("Email/get",json!({
                "accountId":account,"ids":[message_id],"properties":["id","bodyStructure"],"bodyProperties":PART_PROPERTIES
            })))?
                && answer["accountId"]==account
                && let Some([item])=answer["list"].as_array().map(Vec::as_slice)
                && item["id"]==message_id
            {
                let root=&item["bodyStructure"];
                let part=if let Some(id)=legacy{
                    find_part(root,id,0)
                }else{
                    Projection::plan(root).and_then(|plan|{
                        let first=if plan.text.len()==2{4}else{2};
                        let offset=index?.checked_sub(first)?;
                        root["subParts"].as_array()?.get(offset.checked_add(1)?)
                    })
                };
                if let Some(part)=part
                    && let Some(attachment)=file(part,message_id)
                    && let Some(blob)=part["blobId"].as_str().filter(|id|is_id(id))
                    && let Some(bytes)=super::super::reported(self.download_blob(blob,&attachment.name,&attachment.mime))?
                    && bytes.len() as u64==attachment.size
                {
                    return Ok(bytes);
                }
            }
            if legacy.is_some() {
                return Err(anyhow!("That attachment is not in the message any more."));
            }
        }
        let raw = self.raw(message_id)?;
        if attachment_id == crate::mail::ORIGINAL {
            return Ok(raw.to_vec());
        }
        crate::mime::attachment(&raw, attachment_id)
            .ok_or_else(|| anyhow!("That attachment is not in the message any more."))
    }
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

#[cfg(test)]
mod tests;
