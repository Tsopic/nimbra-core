//! Messages already parsed, so reading a thread again (a reply just came, a label
//! changed) parses and downloads only what is new. Each is known by its account, its
//! email id and its blob, which JMAP never changes for an email: a different blob is a
//! different message, never served from here. What depends on where the copies are
//! (`own_copy`, `unread`, `bin`, a missing sent time) is set afresh on every read from
//! the metadata just fetched, never taken from here. In memory only, bounded by count
//! and by an estimate of the size, the least recently read dropped first.

use std::collections::VecDeque;
use std::mem::size_of;
use std::sync::Arc;

use super::super::is_id;
use crate::mail::{Attachment, Message, Person};
use crate::rich::{Block, Kind, Span};

/// How many parsed messages are kept, and at most about how much of them.
const PARSED_KEPT: usize = 200;
const PARSED_KEPT_BYTES: usize = 32 * 1024 * 1024;

struct Entry {
    account: String,
    id: String,
    blob: String,
    weight: usize,
    message: Arc<Message>,
}

/// What a lookup found (`Parsed::find`).
pub(super) enum Found {
    Hit(Arc<Message>),
    /// Kept for another blob of this email: dropped, and whatever else was kept of the
    /// email (its raw content, its files) is stale too.
    Changed,
    Miss,
}

#[derive(Default)]
pub(in crate::jmap) struct Parsed {
    kept: VecDeque<Entry>,
    bytes: usize,
}

impl Parsed {
    pub(in crate::jmap) fn clear(&mut self) {
        self.kept.clear();
        self.bytes = 0;
    }

    /// The message parsed from this account's email with this blob, as the parser or
    /// the selective read gave it, labels not set. A hit becomes the most recent.
    pub(super) fn find(&mut self, account: &str, id: &str, blob: &str) -> Found {
        let Some(at) = self
            .kept
            .iter()
            .position(|e| e.account == account && e.id == id)
        else {
            return Found::Miss;
        };
        let entry = self.kept.remove(at).expect("position is in range");
        if entry.blob != blob || !is_id(blob) {
            self.bytes -= entry.weight;
            return Found::Changed;
        }
        let message = Arc::clone(&entry.message);
        self.kept.push_back(entry);
        Found::Hit(message)
    }

    /// Keeps a parsed message of this account's email with this blob, replacing any
    /// other of the same email, then drops the oldest past the count or the size (the
    /// oversized messages are left out).
    pub(super) fn keep(&mut self, account: &str, id: &str, blob: &str, message: &Message) {
        if account.is_empty() || !is_id(id) || !is_id(blob) || message.key != id {
            return;
        }
        self.forget(account, id);
        let weight = weight(message);
        if weight > PARSED_KEPT_BYTES {
            return;
        }
        self.kept.push_back(Entry {
            account: account.to_owned(),
            id: id.to_owned(),
            blob: blob.to_owned(),
            weight,
            message: Arc::new(copy(message)),
        });
        self.bytes += weight;
        while self.kept.len() > PARSED_KEPT || self.bytes > PARSED_KEPT_BYTES {
            if let Some(dropped) = self.kept.pop_front() {
                self.bytes -= dropped.weight;
            }
        }
    }

    fn forget(&mut self, account: &str, id: &str) {
        let bytes = &mut self.bytes;
        self.kept.retain(|e| {
            let gone = e.account == account && e.id == id;
            if gone {
                *bytes -= e.weight;
            }
            !gone
        });
    }
}

/// A copy of a parsed message, with no labels: those are the reader's to set.
/// Every field is named, so a new one cannot be left out unnoticed.
pub(super) fn copy(message: &Message) -> Message {
    Message {
        key: message.key.clone(),
        from: message.from.clone(),
        to: message.to.clone(),
        cc: message.cc.clone(),
        bcc: message.bcc.clone(),
        reply_to: message.reply_to.clone(),
        attachments: message.attachments.clone(),
        unsubscribe: message.unsubscribe.clone(),
        address: message.address.clone(),
        message_id: message.message_id.clone(),
        references: message.references.clone(),
        others: message.others.clone(),
        delivered_to: message.delivered_to.clone(),
        sender: message.sender.clone(),
        snippet: message.snippet.clone(),
        timestamp_ms: message.timestamp_ms,
        blocks: message.blocks.clone(),
        html: message.html.clone(),
        authenticity: message.authenticity,
        own_copy: false,
        unread: false,
        bin: None,
    }
}

/// About how much memory a parsed message holds.
fn weight(message: &Message) -> usize {
    let person = |p: &Person| size_of::<Person>() + p.name.len() + p.address.len();
    let people = |all: &[Person]| all.iter().map(person).sum::<usize>();
    let strings = |all: &[String]| {
        all.iter()
            .map(|s| size_of::<String>() + s.len())
            .sum::<usize>()
    };
    let file = |a: &Attachment| {
        size_of::<Attachment>()
            + a.message_id.len()
            + a.attachment_id.len()
            + a.name.len()
            + a.mime.len()
    };
    let span = |s: &Span| size_of::<Span>() + s.link.as_ref().map_or(0, String::len);
    let block = |b: &Block| {
        size_of::<Block>()
            + b.text.len()
            + b.spans.iter().map(span).sum::<usize>()
            + match &b.kind {
                Kind::Item { marker, .. } => marker.len(),
                Kind::Image { src, alt, .. } => src.len() + alt.len(),
                _ => 0,
            }
    };
    size_of::<Entry>()
        + message.key.len() * 2
        + person(&message.from)
        + people(&message.to)
        + people(&message.cc)
        + people(&message.bcc)
        + message.reply_to.as_ref().map_or(0, person)
        + message.attachments.iter().map(file).sum::<usize>()
        + message.unsubscribe.as_ref().map_or(0, String::len)
        + message.address.len()
        + message.message_id.len()
        + strings(&message.references)
        + strings(&message.others)
        + strings(&message.delivered_to)
        + message.sender.len()
        + message.snippet.len()
        + message.blocks.iter().map(block).sum::<usize>()
        + message.html.as_ref().map_or(0, String::len)
}

#[cfg(test)]
mod tests;
