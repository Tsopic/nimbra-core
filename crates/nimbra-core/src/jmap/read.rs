//! Both original messages and selective reads go through the same MIME parser as
//! IMAP, so sender authenticity, links and images are checked the same way.
//! Drafts, attachments and exports always use the original blob.

mod selective;
pub(super) use selective::Projection;

use std::collections::VecDeque;
use std::sync::Arc;

use anyhow::{Result, anyhow};

use super::mapping;
use super::{Client, Email, RAW_KEPT, RAW_KEPT_BYTES, checked, gone};
use crate::mail::{Draft, DraftGone, Message};

/// What reading a message needs besides its blob.
const META: &[&str] = &[
    "id",
    "threadId",
    "blobId",
    "mailboxIds",
    "keywords",
    "receivedAt",
    "messageId",
];

/// Adds a message to those kept in memory, dropping the oldest past the count or the size.
fn keep_raw(kept: &mut VecDeque<(String, Arc<Vec<u8>>)>, key: &str, raw: Arc<Vec<u8>>) {
    kept.retain(|(k, _)| k != key);
    kept.push_back((key.to_string(), raw));
    let mut size: usize = kept.iter().map(|(_, raw)| raw.len()).sum();
    while kept.len() > RAW_KEPT || (kept.len() > 1 && size > RAW_KEPT_BYTES) {
        if let Some((_, dropped)) = kept.pop_front() {
            size -= dropped.len();
        }
    }
}

/// Download only the next pair, consuming it in input order before starting another.
/// This bounds both live downloads and messages being parsed. Blob downloads
/// take no API request slot (`Client::download_blob`), so this is their limit.
/// Background fills, and servers that take one request at a time (`limit`, at this
/// priority), download one by one on the calling thread, which keeps its cancellation
/// context.
fn ordered_downloads<T: Sync, R: Send>(
    items: &[T],
    limit: usize,
    download: impl Fn(&T) -> Result<R> + Sync,
    mut consume: impl FnMut(&T, R) -> Result<()>,
) -> Result<()> {
    if super::scheduler::capacity(limit) == 1
        || crate::quota::current() == crate::quota::Priority::Background
    {
        for item in items {
            consume(item, download(item)?)?;
        }
        return Ok(());
    }
    let context = crate::quota::context();
    #[cfg(test)]
    let routes = crate::fetching::routes();
    for pair in items.chunks(2) {
        if pair.len() == 1 {
            consume(&pair[0], download(&pair[0])?)?;
            continue;
        }
        let (first, second) = std::thread::scope(|scope| {
            let second = std::thread::Builder::new().spawn_scoped(scope, || {
                let _context = crate::quota::enter(&context);
                #[cfg(test)]
                crate::fetching::set_routes(routes.clone());
                download(&pair[1])
            });
            let first = download(&pair[0]);
            let second = match second {
                Ok(worker) => worker
                    .join()
                    .unwrap_or_else(|_| Err(anyhow!("The message download stopped."))),
                // Thread creation failed: the caller can still finish this pair.
                Err(_) => download(&pair[1]),
            };
            (first, second)
        });
        consume(&pair[0], first?)?;
        consume(&pair[1], second?)?;
    }
    Ok(())
}

impl Client {
    /// A thread's messages with what reading them needs. Blocking (network: one request).
    fn thread_emails(&self, id: &str) -> Result<Vec<Email>> {
        self.thread_messages(id, META)
    }

    /// A message's raw content, from memory or the server: its blob, found by its id.
    /// Blocking (network, unless kept).
    pub(super) fn raw(&self, id: &str) -> Result<Arc<Vec<u8>>> {
        checked(id, "message")?;
        if let Some((_, raw)) = self.raw.lock().unwrap().iter().find(|(k, _)| k == id) {
            return Ok(raw.clone());
        }
        let email = self
            .emails(&[id.to_string()], META)?
            .pop()
            .ok_or_else(|| gone("message"))?;
        self.raw_of(&email)
    }

    /// A message's raw content, from memory or its blob. Blocking (network, unless kept).
    fn raw_of(&self, email: &Email) -> Result<Arc<Vec<u8>>> {
        if let Some((_, raw)) = self
            .raw
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| *k == email.id)
        {
            return Ok(raw.clone());
        }
        let raw = Arc::new(self.download_blob(&email.blob_id, "message.eml", "message/rfc822")?);
        keep_raw(&mut self.raw.lock().unwrap(), &email.id, raw.clone());
        Ok(raw)
    }

    /// A thread's messages, oldest first. Ask for the structure with the usual
    /// metadata, then read either the text values or the original for each message.
    pub(super) fn read_thread(&self, id: &str) -> Result<Vec<Message>> {
        let mut properties = META.to_vec();
        properties.push("bodyStructure");
        // A server can reject the extra property, or the tree can put a
        // large thread over the response size or JSON nesting limit.
        let result = self.thread_messages(id, &properties);
        let emails = match result {
            Err(error) if crate::mail::is_gone(&error) => return Err(error),
            found => match super::reported(found)? {
                Some(emails) => emails,
                None => self.thread_emails(id)?,
            },
        };
        self.read_emails(&emails)
    }

    /// `read_thread` for several threads (`Provider::threads`): their messages' structure
    /// in one request (`threads_messages`), then each thread's read as `read_thread` reads
    /// it. When that request is refused (too large, a server that reads fewer at once),
    /// one thread at a time.
    pub(super) fn read_threads(&self, ids: &[String]) -> Vec<Result<Vec<Message>>> {
        let mut properties = META.to_vec();
        properties.push("bodyStructure");
        let emails = match self.threads_messages(ids, &properties) {
            Ok(emails) => emails,
            // Offline, signed out, the server too busy: every thread waits.
            Err(error)
                if crate::mail::retry_later(&error) || error.is::<crate::mail::SignedOut>() =>
            {
                let mut errors = crate::mail::Errors::new(error);
                return ids.iter().map(|_| Err(errors.next())).collect();
            }
            Err(_) => return ids.iter().map(|id| self.read_thread(id)).collect(),
        };
        ids.iter()
            .map(|id| {
                let mine: Vec<Email> = emails
                    .iter()
                    .filter(|email| email.thread_id == *id)
                    .cloned()
                    .collect();
                if mine.is_empty() {
                    return Err(gone("conversation"));
                }
                self.read_emails(&mine)
            })
            .collect()
    }

    /// One message of a message row (`Provider::message`, `id` its row's): read as
    /// `read_thread` reads each. Blocking (network: one request, and its blob unless kept).
    pub(super) fn read_message(&self, id: &str) -> Result<Message> {
        let (thread, email) = crate::mail::message_row(id)
            .filter(|(thread, email)| super::is_thread_id(thread) && super::is_id(email))
            .ok_or_else(|| anyhow!("unexpected message id"))?;
        let mut properties = META.to_vec();
        properties.push("bodyStructure");
        let asked = [email.to_string()];
        let emails = match super::reported(self.emails(&asked, &properties))? {
            Some(emails) => emails,
            None => self.emails(&asked, META)?,
        };
        let emails: Vec<Email> = emails
            .into_iter()
            .filter(|e| e.thread_id == thread)
            .collect();
        if emails.is_empty() {
            return Err(gone("message"));
        }
        self.learn(&emails);
        self.read_emails(&emails)?
            .pop()
            .ok_or_else(|| anyhow!("That message could not be read."))
    }

    /// Messages read from their metadata (`META`, perhaps with `bodyStructure`), oldest
    /// first: one for each Message-ID (`by_message`).
    fn read_emails(&self, emails: &[Email]) -> Result<Vec<Message>> {
        let mailboxes = self.mailboxes()?;
        let receiver = self.receiver();
        let keys = self.keys();
        let mut messages = Vec::new();
        // One message for each Message-ID (`by_message`): the account's own when any copy
        // of it is.
        let copies = super::by_message(emails, &mailboxes);
        // The metadata request loaded the session. If the server just invalidated
        // it, keep this read sequential until the new budget is known.
        let limit = self
            .session
            .lock()
            .unwrap()
            .as_ref()
            .map_or(1, |s| s.limits.concurrent);
        ordered_downloads(
            &copies,
            limit,
            |copies| {
                let email = copies[0];
                if let Some(plan) = &email.projection
                    && super::is_blob_id(&email.blob_id)
                    && !self
                        .raw
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|(id, _)| id == &email.id)
                    && let Some(message) = plan.read(self, email, &receiver)?
                {
                    return Ok(Some(message));
                }
                let raw = self.raw_of(email)?;
                Ok(crate::mime::message(&raw, &email.id, &receiver, &keys))
            },
            |copies, message| {
                let email = copies[0];
                if let Some(mut message) = message {
                    if message.timestamp_ms == 0 {
                        message.timestamp_ms = email.received_ms;
                    }
                    message.own_copy = copies.iter().any(|copy| mailboxes.own_copy(copy));
                    message.draft = crate::mail::is_unsent(&mailboxes.labels_of_copies(copies));
                    // Unread: it arrived (a copy not the user's own, as mail to oneself has) and
                    // no such copy is seen.
                    let mut arrived = copies.iter().filter(|copy| !mailboxes.own_copy(copy));
                    message.unread = arrived.clone().next().is_some()
                        && arrived.all(|copy| !copy.has(super::mapping::SEEN));
                    message.bin = super::bin_of(copies, &mailboxes);
                    messages.push(message);
                }
                Ok(())
            },
        )?;
        messages.sort_by_key(|m| m.timestamp_ms);
        Ok(messages)
    }

    /// Whether a message is a draft here: in Drafts (or marked one, `$draft`).
    pub(super) fn is_draft(&self, email: &Email) -> Result<bool> {
        let mailboxes = self.mailboxes()?;
        Ok(email.has(mapping::DRAFT)
            || mailboxes
                .role_id("drafts")
                .is_some_and(|drafts| email.is_in(drafts)))
    }

    /// A draft by its id (`Provider::draft`): `DraftGone` when it is not there, or no
    /// longer a draft. Blocking (network).
    pub(super) fn read_draft(&self, id: &str) -> Result<Draft> {
        checked(id, "draft")?;
        let email = self
            .emails(&[id.to_string()], META)?
            .pop()
            .ok_or(DraftGone)?;
        if !self.is_draft(&email)? {
            return Err(DraftGone.into());
        }
        let raw = self.raw_of(&email)?;
        crate::mime::draft(&raw, id, id, &email.thread_id, &self.keys())
            .ok_or_else(|| anyhow!("That draft could not be read."))
    }

    /// The newest draft in a thread (`Provider::draft_for_thread`). Blocking (network).
    pub(super) fn thread_draft(&self, thread_id: &str) -> Result<Draft> {
        let emails = match self.thread_emails(thread_id) {
            Ok(emails) => emails,
            Err(error) if crate::mail::is_gone(&error) => return Err(DraftGone.into()),
            Err(error) => return Err(error),
        };
        let mut drafts = Vec::new();
        for email in emails {
            if self.is_draft(&email)? {
                drafts.push(email);
            }
        }
        let email = drafts
            .into_iter()
            .max_by_key(|e| e.received_ms)
            .ok_or(DraftGone)?;
        let raw = self.raw_of(&email)?;
        crate::mime::draft(&raw, &email.id, &email.id, thread_id, &self.keys())
            .ok_or_else(|| anyhow!("That draft could not be read."))
    }
}

#[cfg(test)]
mod tests;
