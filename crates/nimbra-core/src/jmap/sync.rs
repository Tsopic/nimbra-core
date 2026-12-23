//! The change feed, from `Email/changes` (RFC 8621 4.3): the point is the server's state
//! string, and each change names its message. The app syncs threads, so each message is
//! taken to its thread: from `Email/get` in the same request for one created or changed,
//! and from the index for one that is gone, which the server can no longer say anything
//! of. The index (`Index`, the store's "jmap-index" record) holds the thread of each
//! message read here, and, for mail moved to Trash or Spam, the mailboxes it was in.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::mapping::{self, Mailboxes};
use super::scheduler::locked;
use super::{Batch, Client, Email, back, emails_in, ids_in, refused_for};
use crate::mail::{Changes, HistoryExpired};
use crate::store::Store;

/// The store record of the index; a shared account's is it and the account's id
/// (`Client::index_record`).
pub(super) const INDEX: &str = "jmap-index";
/// The most messages whose threads are kept: past it, the longest unseen half goes.
const THREADS_KEPT: usize = 50_000;
/// The most messages whose mailboxes before Trash or Spam are kept.
const ORIGINS_KEPT: usize = 20_000;
/// Changes asked for at once.
const CHANGES_AT_ONCE: usize = 500;
/// Pages of changes read in one sync before the feed is taken as expired and the
/// mailboxes are listed afresh instead.
const MOST_PAGES: usize = 40;

/// What is known of the account's messages, kept in its store.
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Index {
    /// Each message's thread, and when it was last learnt (`clock`).
    #[serde(default)]
    threads: HashMap<String, (String, u64)>,
    /// The mailboxes a message was in before Trash or Spam, to put it back; and when.
    #[serde(default)]
    origins: HashMap<String, (Vec<String>, u64)>,
    #[serde(default)]
    clock: u64,
    /// The `sorting::VERSION` that sorted the rows the app keeps (`Client::sorted_anew`):
    /// 0 for an index kept before.
    #[serde(default)]
    pub(super) sorted: u32,
}

impl Index {
    /// Learns the thread of each message.
    pub(crate) fn learn(&mut self, emails: &[Email]) {
        self.clock += 1;
        for email in emails {
            if super::is_thread_id(&email.thread_id) {
                self.threads
                    .insert(email.id.clone(), (email.thread_id.clone(), self.clock));
            }
        }
        if self.threads.len() > THREADS_KEPT {
            keep_newest(&mut self.threads, THREADS_KEPT / 2);
        }
    }

    /// Every thread it knows a message of.
    pub(crate) fn threads(&self) -> std::collections::BTreeSet<&str> {
        self.threads
            .values()
            .map(|(thread, _)| thread.as_str())
            .collect()
    }

    pub(crate) fn thread_of(&self, email: &str) -> Option<&str> {
        self.threads.get(email).map(|(thread, _)| thread.as_str())
    }

    pub(crate) fn forget(&mut self, email: &str) {
        self.threads.remove(email);
        self.origins.remove(email);
    }

    /// Remembers where a message was before Trash or Spam.
    pub(crate) fn keep_origin(&mut self, email: &str, mailboxes: Vec<String>) {
        self.clock += 1;
        self.origins
            .insert(email.to_string(), (mailboxes, self.clock));
        if self.origins.len() > ORIGINS_KEPT {
            keep_newest(&mut self.origins, ORIGINS_KEPT / 2);
        }
    }

    /// Where a message was before Trash or Spam, as remembered.
    pub(crate) fn origin_of(&self, email: &str) -> Option<Vec<String>> {
        self.origins
            .get(email)
            .map(|(mailboxes, _)| mailboxes.clone())
    }

    /// Where a message was before Trash or Spam, forgotten as it is put back.
    pub(crate) fn take_origin(&mut self, email: &str) -> Option<Vec<String>> {
        self.origins.remove(email).map(|(mailboxes, _)| mailboxes)
    }
}

/// Keeps the `keep` entries learnt last.
fn keep_newest<T>(map: &mut HashMap<String, (T, u64)>, keep: usize) {
    let mut times: Vec<u64> = map.values().map(|(_, at)| *at).collect();
    times.sort_unstable_by(|a, b| b.cmp(a));
    if let Some(&oldest_kept) = times.get(keep.saturating_sub(1)) {
        map.retain(|_, (_, at)| *at >= oldest_kept);
    }
}

/// `Mailbox/get` of every mailbox, with what the sidebar shows of each.
fn mailbox_query(account: &str) -> Value {
    json!({
        "accountId": account,
        "ids": null,
        "properties": ["id", "name", "parentId", "role", "sortOrder",
            "totalThreads", "unreadThreads"],
    })
}

/// `Email/get` of no message: only its `state`, the point in the change feed now.
fn state_query(account: &str) -> Value {
    json!({ "accountId": account, "ids": [], "properties": ["id"] })
}

/// The `state` of an `Email/get` answer.
fn email_state(answer: &Value) -> Result<String> {
    answer
        .get("state")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow!("The mail server did not say where its mail is at."))
}

impl Client {
    /// The store record its index is kept in: a shared account's of its own, as its ids
    /// may be the same as the account's own.
    pub(super) fn index_record(&self) -> String {
        match &self.scope {
            Some(shared) => format!("{INDEX}-{}", shared.key),
            None => INDEX.to_string(),
        }
    }

    /// The mailboxes in a `Mailbox/get` answer, as this client shows them: a shared
    /// account's each a label of it (`Mailboxes::shared`).
    fn mailboxes_in(&self, answer: &Value) -> Mailboxes {
        let mut mailboxes = Mailboxes::from_answer(answer);
        mailboxes.shared = self.scope.as_ref().map(|shared| shared.place());
        if mailboxes.shared.is_none() {
            mailboxes.choose(&self.chosen);
        }
        mailboxes
    }

    /// Takes up the index kept in the store, unless one is already in use.
    pub(super) fn take_up_index(&self, store: &Arc<Store>) {
        let mut index = self.index.lock().unwrap();
        match store.load::<Index>(&self.index_record()) {
            Some(saved) if index.threads.is_empty() && index.origins.is_empty() => *index = saved,
            Some(_) => {}
            // A new account: nothing kept was sorted by another version.
            None => index.sorted = crate::sorting::VERSION,
        }
    }

    /// Keeps the index in the store, unless the store is not open yet.
    pub(super) fn save_index(&self) {
        let Some(store) = self.store.lock().unwrap().clone() else {
            return;
        };
        let index = self.index.lock().unwrap();
        if let Err(error) = store.save(&self.index_record(), &*index) {
            eprintln!("nimbra: could not keep the JMAP index: {error:#}");
        }
    }

    /// Learns the threads of these messages (`Index::learn`).
    pub(super) fn learn(&self, emails: &[Email]) {
        self.index.lock().unwrap().learn(emails);
    }

    /// The mailboxes, as last fetched, or fetched now. Blocking (network, the first time).
    pub(super) fn mailboxes(&self) -> Result<Arc<Mailboxes>> {
        if let Some((_, mailboxes)) = self.mailboxes.lock().unwrap().clone() {
            return Ok(mailboxes);
        }
        self.load_mailboxes(0)
    }

    /// The mailboxes (with their counts) from a `Mailbox/get` that started after this was
    /// called, so they show any change made before it: one another caller started meanwhile
    /// is shared, one already out when this was called is not. Blocking (network, unless
    /// such a fetch just ended).
    pub(super) fn fresh_mailboxes(&self) -> Result<Arc<Mailboxes>> {
        // Any fetch that starts from now on takes at least this generation.
        let wanted = self.mailbox_generation.load(Ordering::SeqCst) + 1;
        self.load_mailboxes(wanted)
    }

    /// The mailboxes kept, if a fetch of generation `wanted` or later brought them (any
    /// kept ones, for 0), or else fetched now. Fetches go one at a time, so callers waiting
    /// here take what the one before them brought when it is recent enough. Blocking
    /// (network, when they are fetched).
    pub(super) fn load_mailboxes(&self, wanted: u64) -> Result<Arc<Mailboxes>> {
        let _loading = locked(&self.loading_mailboxes);
        if let Some((generation, current)) = self.mailboxes.lock().unwrap().clone()
            && generation >= wanted
        {
            return Ok(current);
        }
        let generation = self.mailbox_fetch_started();
        let answer = self.call_one("Mailbox/get", mailbox_query(&self.account_id()?))?;
        let mailboxes = Arc::new(self.mailboxes_in(&answer));
        self.keep_mailboxes(generation, &mailboxes);
        Ok(mailboxes)
    }

    /// A `Mailbox/get` starting now: its generation. Called holding `loading_mailboxes`.
    pub(super) fn mailbox_fetch_started(&self) -> u64 {
        self.mailbox_generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Keeps the mailboxes a fetch of `generation` brought, unless they were forgotten
    /// since it started: a change made meanwhile may not be in them.
    pub(super) fn keep_mailboxes(&self, generation: u64, mailboxes: &Arc<Mailboxes>) {
        let mut kept = self.mailboxes.lock().unwrap();
        if self.mailbox_generation.load(Ordering::SeqCst) == generation {
            *kept = Some((generation, mailboxes.clone()));
        }
    }

    /// Drops the mailboxes kept (a mailbox was made, renamed or removed), and any a fetch
    /// already out would keep: the next caller fetches them again.
    pub(super) fn forget_mailboxes(&self) {
        let mut kept = self.mailboxes.lock().unwrap();
        self.mailbox_generation.fetch_add(1, Ordering::SeqCst);
        *kept = None;
    }

    /// The sidebar counts of these labels (`Mailboxes::counts`). Blocking (network).
    pub(super) fn count_labels(&self, label_ids: &[String]) -> Result<HashMap<String, (u32, u32)>> {
        if label_ids.is_empty() {
            return Ok(HashMap::new());
        }
        Ok(self.fresh_mailboxes()?.counts(label_ids))
    }

    /// The point in the change feed now: the server's state of its messages. Blocking
    /// (network: one `Email/get` of no message).
    pub(super) fn email_state(&self) -> Result<String> {
        email_state(&self.call_one("Email/get", state_query(&self.account_id()?))?)
    }

    /// The point in the change feed and the sidebar, in one request (`Email/get` of no
    /// message and `Mailbox/get`), for a first listing (`Provider::listing_snapshot`). The
    /// mailboxes are kept as `mailboxes` would fetch them. Blocking (network: one request).
    pub(super) fn snapshot(&self) -> Result<crate::listing::Snapshot> {
        let account = self.account_id()?;
        let _loading = locked(&self.loading_mailboxes);
        let generation = self.mailbox_fetch_started();
        let mut batch = Batch::new();
        let point = batch.add("Email/get", state_query(&account));
        let boxes = batch.add("Mailbox/get", mailbox_query(&account));
        let answers = self.call(&batch)?;
        let history_id = email_state(answers.of(&point, "Email/get")?)?;
        let answer = answers.of(&boxes, "Mailbox/get")?;
        let mailboxes = Arc::new(self.mailboxes_in(answer));
        let labels = mailboxes.labels();
        let ids = crate::listing::count_ids(labels.iter().map(|label| label.id.as_str()));
        let counts = mailboxes.counts(&ids);
        self.clock.counted(&ids);
        *self.mailbox_state.lock().unwrap() = answer["state"].as_str().map(str::to_owned);
        self.keep_mailboxes(generation, &mailboxes);
        Ok(crate::listing::Snapshot {
            email: self.email.clone(),
            history_id,
            labels,
            counts,
        })
    }

    /// What changed since `start` (`Provider::history`): every thread with a message
    /// created, changed or gone, read a page of changes at a time until the server has no
    /// more. A point the server can no longer go from (`cannotCalculateChanges`) is
    /// `HistoryExpired`, and the app lists its mailboxes afresh. A thread with a new unread
    /// message in the inbox (not the user's own) is in `new_unread_inbox`, one in the user's
    /// own mailboxes and not the inbox in `new_unread_elsewhere`. Changes to the
    /// mailboxes themselves (a label renamed elsewhere) drop the ones kept, to be fetched
    /// again. Blocking (network: one request per page of changes).
    pub(super) fn changes_since(&self, start: &str) -> Result<Changes> {
        if start.is_empty() || start.len() > 1024 {
            return Err(HistoryExpired.into());
        }
        let account = self.account_id()?;
        let mailboxes = self.mailboxes()?;
        let inbox = mailboxes.role_id("inbox").map(str::to_string);
        let mut since = start.to_string();
        let mut changes = Changes::default();
        fn add(list: &mut Vec<String>, thread: &str) {
            if !list.iter().any(|t| t == thread) {
                list.push(thread.to_string());
            }
        }
        let at_once = CHANGES_AT_ONCE.min(self.session()?.limits.get);
        let mut boxes_changed = false;
        for page in 0.. {
            if page == MOST_PAGES {
                return Err(HistoryExpired.into());
            }
            let mut batch = Batch::new();
            let changed = batch.add(
                "Email/changes",
                json!({ "accountId": account, "sinceState": since, "maxChanges": at_once }),
            );
            let created = batch.add(
                "Email/get",
                json!({ "accountId": account,
                    "#ids": back(&changed, "Email/changes", "/created"),
                    "properties": ["id", "threadId", "mailboxIds", "keywords"] }),
            );
            let updated = batch.add(
                "Email/get",
                json!({ "accountId": account,
                    "#ids": back(&changed, "Email/changes", "/updated"),
                    "properties": ["id", "threadId"] }),
            );
            let boxes = (page == 0).then(|| {
                batch.add(
                    "Mailbox/get",
                    json!({ "accountId": account, "ids": [], "properties": ["id"] }),
                )
            });
            let answers = self.call(&batch)?;
            let feed = match answers.of(&changed, "Email/changes") {
                Ok(feed) => feed,
                Err(error) if refused_for(&error, "cannotCalculateChanges") => {
                    return Err(error.context(HistoryExpired));
                }
                Err(error) => return Err(error),
            };
            let new = emails_in(answers.of(&created, "Email/get")?);
            let moved = emails_in(answers.of(&updated, "Email/get")?);
            let destroyed = ids_in(feed, "destroyed");
            {
                let mut index = self.index.lock().unwrap();
                index.learn(&new);
                index.learn(&moved);
                for email in &new {
                    add(&mut changes.threads, &email.thread_id);
                    let arrived = inbox.as_deref().is_some_and(|inbox| email.is_in(inbox))
                        && !email.has(mapping::SEEN)
                        && !mailboxes.own_copy(email);
                    if arrived {
                        add(&mut changes.new_unread_inbox, &email.thread_id);
                    } else if !email.has(mapping::SEEN)
                        && !mailboxes.own_copy(email)
                        && mailboxes.filed(email)
                    {
                        add(&mut changes.new_unread_elsewhere, &email.thread_id);
                    }
                }
                for email in &moved {
                    add(&mut changes.threads, &email.thread_id);
                }
                // Created or changed, then gone before it was read: known from before, or
                // nowhere the app has listed.
                let unread: Vec<String> = ids_in(feed, "created")
                    .into_iter()
                    .chain(ids_in(feed, "updated"))
                    .filter(|id| !new.iter().chain(&moved).any(|e| &e.id == id))
                    .chain(destroyed.iter().cloned())
                    .collect();
                for id in &unread {
                    if let Some(thread) = index.thread_of(id).map(str::to_string) {
                        add(&mut changes.threads, &thread);
                    }
                }
                for id in &destroyed {
                    index.forget(id);
                }
            }
            if let Some(boxes) = boxes {
                let state = answers
                    .of(&boxes, "Mailbox/get")?
                    .get("state")
                    .and_then(|s| s.as_str())
                    .map(str::to_string);
                boxes_changed = state != self.mailbox_state.lock().unwrap().clone();
                *self.mailbox_state.lock().unwrap() = state;
            }
            since = feed
                .get("newState")
                .and_then(|s| s.as_str())
                .ok_or_else(|| anyhow!("The mail server did not say where its mail is at."))?
                .to_string();
            if feed.get("hasMoreChanges").and_then(|m| m.as_bool()) != Some(true) {
                break;
            }
        }
        if boxes_changed {
            self.forget_mailboxes();
        }
        // Once: new in the inbox too, it is the inbox's.
        let inbox = &changes.new_unread_inbox;
        changes.new_unread_elsewhere.retain(|t| !inbox.contains(t));
        self.save_index();
        changes.latest = since;
        Ok(changes)
    }
}
