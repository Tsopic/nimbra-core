//! Only a mixed message with one text body (or a plain/HTML pair) followed
//! by named binary files. The temporary MIME has the same part ordering as
//! the original. It is never kept as raw mail or used to serve an attachment.
use anyhow::Result;
use base64::Engine as _;
use mail_parser::{MessageParser, MimeHeaders};
use serde_json::{Value, json};
use std::collections::HashSet;

use super::{Client, Email};
use crate::mail::{Message, Receiver, safe_file_name};

// Small files rarely pay for the extra JSON and MIME work.
const MIN_FILES: u64 = 64 * 1024;
const MAX_TEXT: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug)]
pub(in crate::jmap) struct Projection {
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
            text,
            files: attachments,
        })
    }

    pub(super) fn read(
        &self,
        client: &Client,
        email: &Email,
        receiver: &Receiver,
    ) -> Result<Option<Message>> {
        let account = client.account_id()?;
        let Some(answer) = super::super::reported(client.call_one(
            "Email/get",
            json!({
                "accountId":account,"ids":[email.id],
                "properties":["id","blobId","headers","bodyValues"],
                "fetchTextBodyValues":true,"fetchHTMLBodyValues":true,"maxBodyValueBytes":MAX_TEXT
            }),
        ))?
        else {
            return Ok(None);
        };
        if answer["accountId"] != account {
            return Ok(None);
        }
        let Some([item]) = answer["list"].as_array().map(Vec::as_slice) else {
            return Ok(None);
        };
        if item["id"] != email.id || item["blobId"] != email.blob_id {
            return Ok(None);
        }
        Ok(self.message(item, &email.id, receiver))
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

#[cfg(test)]
mod tests;
