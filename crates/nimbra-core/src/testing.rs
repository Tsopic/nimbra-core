//! A mail server in memory, for tests here and in the apps (`test-support`): threads with
//! labels, a scripted change feed, and a record of what was asked of it. Nothing leaves the
//! process.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::{Result, anyhow};

use crate::mail::{
    Busy, Change, Changes, Draft, DraftGone, HistoryExpired, Label, Message, Offline, Outgoing,
    Person, Provider, SavedDraft, SearchCount, Summary, View,
};
use crate::store::Store;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The change feed point that is too old (`HistoryExpired`).
pub const EXPIRED: &str = "expired";

/// A provider in memory.
pub struct Fake {
    pub email: String,
    /// Every thread, as rows.
    pub threads: Mutex<Vec<Summary>>,
    /// What the change feed says next, whatever point it is read from (but `EXPIRED`).
    pub changes: Mutex<Changes>,
    /// The feed's point now.
    pub latest: Mutex<String>,
    /// Labels.
    pub labels: Mutex<Vec<Label>>,
    /// Every change asked for, in order.
    pub asked: Mutex<Vec<(String, String)>>,
    /// Messages sent.
    pub sent: Mutex<Vec<Outgoing>>,
    /// Drafts by id.
    pub drafts: Mutex<HashMap<String, Outgoing>>,
    /// The thread each draft is in now, by draft id. As on Gmail, a save puts a draft that
    /// is not a reply in a new thread.
    pub draft_threads: Mutex<HashMap<String, String>>,
    /// Everything fails as offline.
    pub offline: AtomicBool,
    /// Changes to these threads fail as offline while the server answers the rest (a
    /// server that drops the connection on one request).
    pub unreachable_threads: Mutex<Vec<String>>,
    /// These threads come with no messages, as an IMAP server answers a thread it no
    /// longer has.
    pub empty_threads: Mutex<Vec<String>>,
    /// Sending fails as offline while the server answers the rest (its SMTP server, say).
    pub sending_unreachable: AtomicBool,
    /// Changes and sending fail as `Busy` (the server had no room for them) while the
    /// server answers the rest.
    pub busy: AtomicBool,
    /// `wait_for_change` says there was one.
    pub changed: AtomicBool,
    /// How many times `counts` was asked.
    pub counts_asked: AtomicU64,
    clock: crate::listing::CountClock,
    serial: AtomicU64,
}

impl Fake {
    pub fn new(email: &str) -> Arc<Self> {
        Arc::new(Fake {
            email: email.to_string(),
            threads: Mutex::new(Vec::new()),
            changes: Mutex::new(Changes::default()),
            latest: Mutex::new("1".into()),
            labels: Mutex::new(Vec::new()),
            asked: Mutex::new(Vec::new()),
            sent: Mutex::new(Vec::new()),
            drafts: Mutex::new(HashMap::new()),
            draft_threads: Mutex::new(HashMap::new()),
            offline: AtomicBool::new(false),
            unreachable_threads: Mutex::new(Vec::new()),
            empty_threads: Mutex::new(Vec::new()),
            sending_unreachable: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            changed: AtomicBool::new(false),
            counts_asked: AtomicU64::new(0),
            clock: crate::listing::CountClock::default(),
            serial: AtomicU64::new(0),
        })
    }

    /// A thread row with these labels, from `sender`, at `at`.
    pub fn thread(id: &str, labels: &[&str], at: i64) -> Summary {
        Summary {
            id: id.into(),
            sender: format!("Sender {id}"),
            sender_address: format!("{id}@example.com"),
            brand_domain: None,
            authenticity: Default::default(),
            subject: format!("Subject {id}"),
            snippet: format!("Snippet {id}"),
            timestamp_ms: at,
            message_count: 1,
            unread: labels.contains(&"UNREAD"),
            starred: labels.contains(&"STARRED"),
            labels: labels.iter().map(|l| l.to_string()).collect(),
            message_labels: vec![labels.iter().map(|l| l.to_string()).collect()],
            senders: vec![format!("{id}@example.com")],
            has_attachments: None,
            people: Vec::new(),
        }
    }

    pub fn add(&self, summary: Summary) {
        let mut threads = locked(&self.threads);
        threads.retain(|t| t.id != summary.id);
        threads.push(summary);
    }

    pub fn labels_of(&self, id: &str) -> Vec<String> {
        locked(&self.threads)
            .iter()
            .find(|t| t.id == id)
            .map(|t| t.labels.clone())
            .unwrap_or_default()
    }

    /// The changes asked for, as `(thread, what)`.
    pub fn asked(&self) -> Vec<(String, String)> {
        locked(&self.asked).clone()
    }

    fn online(&self) -> Result<()> {
        if self.offline.load(Ordering::SeqCst) {
            return Err(Offline.into());
        }
        Ok(())
    }

    fn edit(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        let mut threads = locked(&self.threads);
        let thread = threads
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or_else(|| anyhow!("Gmail error 404: no such thread"))?;
        thread.labels.retain(|l| !remove.contains(&l.as_str()));
        for label in add {
            if !thread.labels.iter().any(|l| l == label) {
                thread.labels.push(label.to_string());
            }
        }
        thread.message_labels = vec![thread.labels.clone()];
        thread.unread = thread.labels.iter().any(|l| l == "UNREAD");
        thread.starred = thread.labels.iter().any(|l| l == "STARRED");
        Ok(())
    }
}

impl Provider for Fake {
    fn profile(&self) -> Result<(String, String)> {
        self.online()?;
        Ok((self.email.clone(), locked(&self.latest).clone()))
    }
    fn writes(&self) -> u64 {
        locked(&self.asked).len() as u64
    }
    fn forget_rows(&self) {}
    fn keep_rows_in(&self, _: &Arc<Store>) {}
    fn history(&self, start: &str) -> Result<Changes> {
        self.online()?;
        if start == EXPIRED {
            return Err(HistoryExpired.into());
        }
        let changes = std::mem::take(&mut *locked(&self.changes));
        let latest = if changes.latest.is_empty() {
            locked(&self.latest).clone()
        } else {
            changes.latest.clone()
        };
        *locked(&self.latest) = latest.clone();
        Ok(Changes { latest, ..changes })
    }
    fn wait_for_change(&self, _: std::time::Duration) -> bool {
        self.changed.swap(false, Ordering::SeqCst)
    }
    /// What each thread's row says of its files, as Gmail's own list would answer.
    fn attachment_flags(
        &self,
        _view: View,
        _label_id: Option<&str>,
        ids: &[String],
        _newest_ms: i64,
    ) -> Result<Vec<Option<bool>>> {
        self.online()?;
        let threads = locked(&self.threads);
        Ok(ids
            .iter()
            .map(|id| {
                threads
                    .iter()
                    .find(|t| &t.id == id)
                    .and_then(|t| t.has_attachments)
            })
            .collect())
    }
    /// The threads whose subject has `query` in it, as `threads_page` finds them; none
    /// for a blank query, as Gmail and IMAP count it.
    fn search_count(&self, query: &str) -> Result<Option<SearchCount>> {
        self.online()?;
        if query.trim().is_empty() {
            return Ok(Some(SearchCount::NONE));
        }
        let results = locked(&self.threads)
            .iter()
            .filter(|t| t.subject.contains(query))
            .count();
        Ok(Some(SearchCount {
            results,
            exact: true,
        }))
    }
    fn threads_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        self.online()?;
        let mut threads: Vec<Summary> = locked(&self.threads)
            .iter()
            .filter(|t| match view {
                View::Search => label_id.is_some_and(|q| t.subject.contains(q)),
                View::Snoozed | View::Reminders | View::Scheduled => false,
                view => view.takes(t, label_id),
            })
            .cloned()
            .collect();
        threads.sort_by_key(|t| std::cmp::Reverse(t.timestamp_ms));
        let from: usize = page.map_or(0, |p| p.parse().unwrap_or(0));
        let next = (from + limit < threads.len()).then(|| (from + limit).to_string());
        Ok((threads.into_iter().skip(from).take(limit).collect(), next))
    }
    fn page_after(
        &self,
        view: View,
        label_id: Option<&str>,
        count: usize,
    ) -> Result<Option<String>> {
        let (all, _) = self.threads_page(view, label_id, usize::MAX / 2, None)?;
        Ok((count < all.len()).then(|| count.to_string()))
    }
    fn summary(&self, id: &str, _: bool) -> Result<Summary> {
        self.online()?;
        locked(&self.threads)
            .iter()
            .find(|t| t.id == id)
            .cloned()
            .ok_or_else(|| {
                crate::mail::Answered {
                    code: 404,
                    text: "no such thread".into(),
                    from: Some("Gmail"),
                }
                .into()
            })
    }
    fn thread(&self, id: &str) -> Result<Vec<Message>> {
        let summary = self.summary(id, false)?;
        if locked(&self.empty_threads).iter().any(|t| t == id) {
            return Ok(Vec::new());
        }
        let from = Person {
            name: summary.sender.clone(),
            address: format!("{id}@example.com"),
        };
        Ok(vec![Message {
            key: format!("{id}-1"),
            from: from.clone(),
            to: vec![Person {
                name: String::new(),
                address: self.email.clone(),
            }],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: None,
            attachments: Vec::new(),
            unsubscribe: None,
            address: from.address.clone(),
            message_id: format!("<{id}@example.com>"),
            references: Vec::new(),
            others: Vec::new(),
            sender: summary.sender.clone(),
            snippet: summary.snippet.clone(),
            timestamp_ms: summary.timestamp_ms,
            blocks: crate::rich::from_text(vec![format!("Body of {id}")]),
            html: None,
            authenticity: Default::default(),
            own_copy: summary.labels.iter().any(|l| l == "SENT" || l == "DRAFT"),
            unread: false,
            bin: crate::mail::Bin::of_labels(&summary.labels),
            delivered_to: Vec::new(),
        }])
    }
    fn download(&self, _: &str, _: &str) -> Result<Vec<u8>> {
        self.online()?;
        Ok(b"file".to_vec())
    }
    fn change(&self, id: &str, change: Change) -> Result<()> {
        self.online()?;
        if self.busy.load(Ordering::SeqCst) {
            return Err(Busy.into());
        }
        if locked(&self.unreachable_threads).iter().any(|t| t == id) {
            return Err(anyhow!(Offline).context("the server closed the connection"));
        }
        locked(&self.asked).push((id.to_string(), format!("{change:?}")));
        let (add, remove): (&[&str], &[&str]) = match change {
            Change::Archive => (&[], &["INBOX"]),
            Change::Unarchive => (&["INBOX"], &[]),
            Change::Trash => (&["TRASH"], &["INBOX"]),
            Change::Untrash => (&[], &["TRASH"]),
            Change::Star => (&["STARRED"], &[]),
            Change::Unstar => (&[], &["STARRED"]),
            Change::MarkRead => (&[], &["UNREAD"]),
            Change::MarkUnread => (&["UNREAD"], &[]),
            Change::Spam => (&["SPAM"], &["INBOX"]),
            Change::NotSpam => (&["INBOX"], &["SPAM"]),
        };
        self.edit(id, add, remove)
    }
    /// The draft in the thread a save last put it in; [`DraftGone`] when none is.
    fn draft_for_thread(&self, thread_id: &str) -> Result<Draft> {
        self.online()?;
        let id = locked(&self.draft_threads)
            .iter()
            .find(|(_, thread)| *thread == thread_id)
            .map(|(id, _)| id.clone())
            .ok_or(DraftGone)?;
        self.draft(&id)
    }
    fn draft(&self, id: &str) -> Result<Draft> {
        self.online()?;
        let out = locked(&self.drafts).get(id).cloned().ok_or(DraftGone)?;
        let thread_id = locked(&self.draft_threads)
            .get(id)
            .cloned()
            .unwrap_or_default();
        Ok(Draft {
            id: id.to_string(),
            thread_id,
            from: out.from,
            to: out.to,
            cc: out.cc,
            bcc: out.bcc,
            attachments: out.kept,
            subject: out.subject,
            body: out.body,
            quoted: None,
            html: out.html,
            reply: out.reply,
        })
    }
    /// Over a draft that is gone (sent or discarded) it fails with `DraftGone`, as Gmail's
    /// does. Each save is a new message; one that is not a reply is in a new thread too.
    fn save_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        self.online()?;
        if let Some(id) = id
            && !locked(&self.drafts).contains_key(id)
        {
            return Err(crate::mail::DraftGone.into());
        }
        let serial = self.serial.fetch_add(1, Ordering::SeqCst);
        let id = id
            .map(String::from)
            .unwrap_or_else(|| format!("draft-{serial}"));
        let thread_id = match &outgoing.reply {
            Some(reply) if !reply.thread_id.is_empty() => reply.thread_id.clone(),
            _ => format!("draft-thread-{serial}"),
        };
        locked(&self.drafts).insert(id.clone(), outgoing.clone());
        locked(&self.draft_threads).insert(id.clone(), thread_id.clone());
        Ok(SavedDraft {
            id,
            message_id: format!("draft-message-{serial}"),
            thread_id,
        })
    }
    fn send_draft(&self, id: &str, outgoing: &Outgoing) -> Result<()> {
        self.online()?;
        if self.busy.load(Ordering::SeqCst) {
            return Err(Busy.into());
        }
        if !locked(&self.drafts).contains_key(id) {
            return Err(crate::mail::DraftGone.into());
        }
        locked(&self.drafts).remove(id);
        locked(&self.draft_threads).remove(id);
        locked(&self.sent).push(outgoing.clone());
        Ok(())
    }
    fn keep_as_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        self.save_draft(id, outgoing)
    }
    fn send_saved_draft(&self, id: &str) -> Result<()> {
        self.online()?;
        locked(&self.draft_threads).remove(id);
        let draft = locked(&self.drafts)
            .remove(id)
            .ok_or_else(|| anyhow!("Gmail error 404: no such draft"))?;
        locked(&self.sent).push(draft);
        Ok(())
    }
    fn delete_draft(&self, id: &str) -> Result<()> {
        self.online()?;
        locked(&self.drafts).remove(id);
        locked(&self.draft_threads).remove(id);
        Ok(())
    }
    fn send_message(&self, outgoing: &Outgoing) -> Result<()> {
        self.online()?;
        if self.busy.load(Ordering::SeqCst) {
            return Err(Busy.into());
        }
        if self.sending_unreachable.load(Ordering::SeqCst) {
            return Err(anyhow!(Offline).context("the mail server closed the connection"));
        }
        locked(&self.sent).push(outgoing.clone());
        Ok(())
    }
    fn delete_thread(&self, id: &str) -> Result<()> {
        self.online()?;
        locked(&self.threads).retain(|t| t.id != id);
        Ok(())
    }
    fn labels(&self) -> Result<Vec<Label>> {
        self.online()?;
        Ok(locked(&self.labels).clone())
    }
    fn create_label(&self, name: &str) -> Result<Label> {
        self.online()?;
        let label = Label {
            id: format!("Label_{}", self.serial.fetch_add(1, Ordering::SeqCst)),
            name: name.to_string(),
            color: None,
        };
        locked(&self.labels).push(label.clone());
        Ok(label)
    }
    fn rename_label(&self, id: &str, name: &str) -> Result<()> {
        self.online()?;
        for label in locked(&self.labels).iter_mut().filter(|l| l.id == id) {
            label.name = name.to_string();
        }
        Ok(())
    }
    fn delete_label(&self, id: &str) -> Result<()> {
        self.online()?;
        locked(&self.labels).retain(|l| l.id != id);
        Ok(())
    }
    fn add_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel(id, &[label_id], &[])
    }
    fn remove_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel(id, &[], &[label_id])
    }
    fn relabel(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        self.online()?;
        locked(&self.asked).push((id.to_string(), format!("relabel +{add:?} -{remove:?}")));
        self.edit(id, add, remove)
    }
    fn counts(&self, label_ids: &[String]) -> HashMap<String, (u32, u32)> {
        self.counts_asked.fetch_add(1, Ordering::SeqCst);
        let threads = locked(&self.threads);
        let counts: HashMap<String, (u32, u32)> = label_ids
            .iter()
            .map(|id| {
                let with: Vec<&Summary> =
                    threads.iter().filter(|t| t.labels.contains(id)).collect();
                let unread = with.iter().filter(|t| t.unread).count() as u32;
                (id.clone(), (unread, with.len() as u32))
            })
            .collect();
        self.clock.counted(counts.keys());
        counts
    }
    fn count_clock(&self) -> Option<&crate::listing::CountClock> {
        Some(&self.clock)
    }
    /// Unread threads with one of `labels` (the user's own) and none of the inbox, Spam,
    /// Trash, Sent, Drafts or Blocked.
    fn unread_elsewhere(&self) -> Result<u32> {
        self.online()?;
        let labels = locked(&self.labels);
        let (blocked, own): (Vec<&Label>, Vec<&Label>) = labels
            .iter()
            .partition(|l| crate::blocking::is_label(&l.name));
        let own: Vec<&str> = own.iter().map(|l| l.id.as_str()).collect();
        let mut away = vec!["INBOX", "SPAM", "TRASH", "SENT", "DRAFT"];
        away.extend(blocked.iter().map(|l| l.id.as_str()));
        let threads = locked(&self.threads);
        let count = threads
            .iter()
            .filter(|t| t.unread)
            .filter(|t| t.labels.iter().any(|l| own.contains(&l.as_str())))
            .filter(|t| !t.labels.iter().any(|l| away.contains(&l.as_str())))
            .count();
        Ok(count as u32)
    }
}
