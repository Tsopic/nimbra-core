//! Both original messages and selective reads go through the same MIME parser as
//! IMAP, so sender authenticity, links and images are checked the same way.
//! Drafts and exports always use the original blob.

mod parsed;
mod selective;
pub(super) use parsed::Parsed;
pub(super) use selective::{Parts, Projection};

use std::cmp::Reverse;
use std::collections::VecDeque;
use std::ops::ControlFlow;
use std::sync::Arc;

use anyhow::{Result, anyhow};

use super::mapping;
use super::{Client, Email, RAW_KEPT, RAW_KEPT_BYTES, checked, gone};
use crate::mail::{Draft, DraftGone, Message, Receiver};

/// What reading a message needs besides its blob.
const META: &[&str] = &[
    "id",
    "threadId",
    "blobId",
    "mailboxIds",
    "keywords",
    "receivedAt",
    "messageId",
    "size",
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
        let emails = self.read_metadata(id)?;
        self.read_emails(&emails)
    }

    fn read_metadata(&self, id: &str) -> Result<Vec<Email>> {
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
        Ok(emails)
    }

    /// Automatic reading first budgets the entire original messages, attachments
    /// included. Unknown sizes and overflow decline the read before any bodies or
    /// blobs are requested, so a later MIME fallback cannot bypass this check.
    pub(super) fn prefetch_within(&self, id: &str, bytes: u64) -> Result<Option<Vec<Message>>> {
        let emails = self.read_metadata(id)?;
        let total = emails.iter().try_fold(0u64, |total, email| {
            total.checked_add(email.size.filter(|size| *size > 0)?)
        });
        if total.is_none_or(|total| total > bytes) {
            return Ok(None);
        }
        self.read_emails(&emails).map(Some)
    }

    fn read_emails(&self, emails: &[Email]) -> Result<Vec<Message>> {
        let mailboxes = self.mailboxes()?;
        let receiver = self.receiver();
        // One message for each Message-ID (`by_message`): the account's own when any copy
        // of it is.
        let groups: Vec<_> = super::by_message(emails, mailboxes.role_id("trash"))
            .into_iter()
            .enumerate()
            .collect();
        let mut read = Vec::with_capacity(groups.len());
        self.read_groups(&groups, &mailboxes, &receiver, &mut read)?;
        Ok(ordered(read))
    }

    /// A long thread read newest first, in batches of `first` messages and then twice as
    /// many each time. After each batch `on_batch` gets the messages it read, in the order
    /// `read_thread` shows them, and can stop the read before the next batch begins
    /// (`Ok(None)`). Otherwise the whole thread, exactly as `read_thread` returns it.
    /// Each message is asked for once: one metadata request, as `read_thread` makes, then
    /// only each batch's own bodies. Nothing is stored until the whole thread is read.
    /// Blocking (network).
    pub(super) fn read_thread_progressive(
        &self,
        id: &str,
        first: usize,
        on_batch: &mut dyn FnMut(&[Message]) -> ControlFlow<()>,
    ) -> Result<Option<Vec<Message>>> {
        let emails = self.read_metadata(id)?;
        let mailboxes = self.mailboxes()?;
        let receiver = self.receiver();
        let mut groups: Vec<_> = super::by_message(&emails, mailboxes.role_id("trash"))
            .into_iter()
            .enumerate()
            .collect();
        // Shown times come from the parsed messages; arrival orders the batches.
        groups.sort_by_key(|(at, copies)| {
            (
                Reverse(copies.iter().map(|copy| copy.received_ms).max()),
                *at,
            )
        });
        let mut read = Vec::with_capacity(groups.len());
        let mut size = first.max(1);
        let mut rest = groups.as_slice();
        loop {
            let (batch, more) = rest.split_at(size.min(rest.len()));
            rest = more;
            let mut fresh = Vec::with_capacity(batch.len());
            self.read_groups(batch, &mailboxes, &receiver, &mut fresh)?;
            fresh.sort_by_key(|(at, _)| *at);
            fresh.sort_by_key(|(_, message)| message.timestamp_ms);
            let (places, messages): (Vec<_>, Vec<_>) = fresh.into_iter().unzip();
            if on_batch(&messages).is_break() {
                return Ok(None);
            }
            read.extend(places.into_iter().zip(messages));
            if rest.is_empty() {
                return Ok(Some(ordered(read)));
            }
            size = size.saturating_mul(2);
        }
    }

    /// Reads these copy groups, each with its place in the thread (`by_message`), adding
    /// the messages read to `read` in the groups' order. Messages parsed before (`Parsed`)
    /// are neither asked for nor parsed again; their labels come from `groups`.
    fn read_groups(
        &self,
        groups: &[(usize, Vec<&Email>)],
        mailboxes: &mapping::Mailboxes,
        receiver: &Receiver,
        read: &mut Vec<(usize, Message)>,
    ) -> Result<()> {
        // The account the metadata was read in. Without a session, nothing is reused.
        let account = self
            .session
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.account_id.clone());
        let mut parsed = self.parsed_of(groups, account.as_deref());
        let first: Vec<&Email> = groups
            .iter()
            .map(|(_, copies)| copies[0])
            .filter(|email| !parsed.contains_key(&email.id))
            .collect();
        let mut projected = self.projected(&first, receiver)?;
        // The metadata request loaded the session. If the server just invalidated
        // it, keep this read sequential until the new budget is known.
        let (limit, same) = self
            .session
            .lock()
            .unwrap()
            .as_ref()
            .map_or((1, false), |s| {
                (s.limits.concurrent, account.as_ref() == Some(&s.account_id))
            });
        // Keep what this read parses only while the session is still that account's.
        let account = account.filter(|_| same);
        if let Some(account) = &account {
            let mut kept = self.parsed.lock().unwrap();
            for email in &first {
                if let Some(message) = projected.get(&email.id) {
                    kept.keep(account, &email.id, &email.blob_id, message);
                }
            }
        }
        let ready: std::collections::HashSet<_> =
            projected.keys().chain(parsed.keys()).cloned().collect();
        ordered_downloads(
            groups,
            limit,
            |(_, copies)| {
                let email = copies[0];
                if ready.contains(&email.id) {
                    return Ok(None);
                }
                let raw = self.raw_of(email)?;
                Ok(crate::mime::message(&raw, &email.id, receiver))
            },
            |(at, copies), message| {
                let email = copies[0];
                if let (Some(message), Some(account)) = (&message, &account) {
                    self.parsed
                        .lock()
                        .unwrap()
                        .keep(account, &email.id, &email.blob_id, message);
                }
                let message = message
                    .or_else(|| parsed.remove(&email.id).map(|m| parsed::copy(&m)))
                    .or_else(|| projected.remove(&email.id));
                if let Some(mut message) = message {
                    if message.timestamp_ms == 0 {
                        message.timestamp_ms = email.received_ms;
                    }
                    message.own_copy = copies.iter().any(|copy| mailboxes.own_copy(copy));
                    // Unread: it arrived (a copy not the user's own, as mail to oneself has) and
                    // no such copy is seen.
                    let mut arrived = copies.iter().filter(|copy| !mailboxes.own_copy(copy));
                    message.unread = arrived.clone().next().is_some()
                        && arrived.all(|copy| !copy.has(super::mapping::SEEN));
                    message.bin = super::bin_of(copies, mailboxes);
                    read.push((*at, message));
                }
                Ok(())
            },
        )
    }

    /// The groups' messages already parsed in this account, by email id. An email kept
    /// with another blob is not reused, and its raw content and files are forgotten too.
    fn parsed_of(
        &self,
        groups: &[(usize, Vec<&Email>)],
        account: Option<&str>,
    ) -> std::collections::HashMap<String, std::sync::Arc<Message>> {
        let mut found = std::collections::HashMap::new();
        let Some(account) = account else {
            return found;
        };
        let mut changed = Vec::new();
        {
            let mut kept = self.parsed.lock().unwrap();
            for (_, copies) in groups {
                let email = copies[0];
                match kept.find(account, &email.id, &email.blob_id) {
                    parsed::Found::Hit(message) => {
                        found.insert(email.id.clone(), message);
                    }
                    parsed::Found::Changed => changed.push(email.id.as_str()),
                    parsed::Found::Miss => {}
                }
            }
        }
        if !changed.is_empty() {
            self.raw
                .lock()
                .unwrap()
                .retain(|(id, _)| !changed.contains(&id.as_str()));
            let mut parts = self.parts.lock().unwrap();
            for id in changed {
                parts.forget(id);
            }
        }
        found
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
        crate::mime::draft(&raw, id, id, &email.thread_id)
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
        crate::mime::draft(&raw, &email.id, &email.id, thread_id)
            .ok_or_else(|| anyhow!("That draft could not be read."))
    }
}

/// Messages in `read_thread`'s order: by shown time, ties in the thread's order.
fn ordered(mut read: Vec<(usize, Message)>) -> Vec<Message> {
    read.sort_by_key(|(at, _)| *at);
    read.sort_by_key(|(_, message)| message.timestamp_ms);
    read.into_iter().map(|(_, message)| message).collect()
}

#[cfg(test)]
mod tests;
