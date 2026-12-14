//! Mailboxes as lists of rows, and what the encrypted store keeps of them: the newest
//! threads of each mailbox (with the full text of the newest), so an app opens straight
//! into its mail and works offline, and where each mailbox's change feed was last read.
//!
//! The rows here are what is stored and what both apps list. The macOS app draws them
//! through its own `data::Mail`, which is a `Row` with display fields beside it
//! (`Listed`); the iOS app lists them as they are.
//!
//! Fetching is blocking: call it from a background thread.

use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::mail::{self, Label, Summary, View};
use crate::rich::{self, Block};

/// The newest threads kept of a mailbox.
pub const KEEP_THREADS: usize = 300;
/// The newest threads of a mailbox kept with their full text; older ones are downloaded
/// again when opened.
pub const KEEP_BODIES: usize = 100;
/// Threads asked for in a first page.
pub const PAGE: usize = 30;
/// The record the account's sidebar state and sync points are kept under.
pub const META: &str = "meta";
/// More changed threads than this in one look: listing again is cheaper than reading each.
pub const MOST_CHANGES: usize = 40;

// ------------------------------------------------------------------ rows

/// A thread's messages, shared between the copies of its row (the list, the cache of each
/// mailbox, what is being saved) instead of copied for each. Changed in place only where no
/// other copy has it; stored as the value itself.
#[derive(Default, Debug, PartialEq)]
pub struct Shared<T>(Arc<T>);

impl<T> Shared<T> {
    /// Where the value is, to tell copies that share it apart from ones that do not.
    pub fn as_ptr(&self) -> *const T {
        Arc::as_ptr(&self.0)
    }
}

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Shared(self.0.clone())
    }
}

impl<T> Deref for Shared<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Clone> DerefMut for Shared<T> {
    fn deref_mut(&mut self) -> &mut T {
        Arc::make_mut(&mut self.0)
    }
}

impl<T> From<T> for Shared<T> {
    fn from(value: T) -> Self {
        Shared(Arc::new(value))
    }
}

impl<'a, T> IntoIterator for &'a Shared<T>
where
    &'a T: IntoIterator,
{
    type Item = <&'a T as IntoIterator>::Item;
    type IntoIter = <&'a T as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        (&*self.0).into_iter()
    }
}

impl<T: Serialize> Serialize for Shared<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Shared<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(Shared::from)
    }
}

/// What a message says about itself, for the header of a message being read.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Header {
    /// The provider's id of the message (`mail::Message::key`). Empty for a message kept by
    /// an earlier version, until its thread is read again.
    #[serde(default)]
    pub key: String,
    pub from: mail::Person,
    pub to: Vec<mail::Person>,
    pub cc: Vec<mail::Person>,
    /// Who it was sent to unseen, when the mail says: only a sender's own copy does.
    #[serde(default)]
    pub bcc: Vec<mail::Person>,
    pub reply_to: Option<mail::Person>,
    pub date_ms: i64,
    pub attachments: Vec<mail::Attachment>,
    pub unsubscribe: Option<String>,
    /// The RFC 5322 Message-ID, to reply to this message specifically.
    pub message_id: String,
    /// Its References, oldest first, for a reply's (`mail::ReplyTo::references`). Empty for
    /// a message kept before they were, until its thread is read again.
    #[serde(default)]
    pub references: Vec<String>,
    /// Whether its sender is vouched for (`mail::authenticity`). `Unknown` for a message
    /// kept before it was read.
    #[serde(default)]
    pub authenticity: mail::Authenticity,
    /// The account's own copy (`mail::Message::own_copy`). False for a message kept before
    /// it was read, until its thread is read again.
    #[serde(default)]
    pub own_copy: bool,
    /// The addresses it was delivered to (`mail::Message::delivered_to`), for the alias a
    /// reply is sent from (`composing::sent_to`). Empty for a message kept before it was
    /// read.
    #[serde(default)]
    pub delivered_to: Vec<String>,
    /// In Trash or Spam (`mail::Message::bin`). `None` for a message kept before it was read.
    #[serde(default)]
    pub bin: Option<mail::Bin>,
}

impl Header {
    pub fn from_message(message: &mail::Message) -> Self {
        Header {
            key: message.key.clone(),
            from: message.from.clone(),
            to: message.to.clone(),
            cc: message.cc.clone(),
            bcc: message.bcc.clone(),
            reply_to: message.reply_to.clone(),
            date_ms: message.timestamp_ms,
            attachments: message.attachments.clone(),
            unsubscribe: message.unsubscribe.clone(),
            message_id: message.message_id.clone(),
            references: message.references.clone(),
            authenticity: message.authenticity,
            own_copy: message.own_copy,
            delivered_to: message.delivered_to.clone(),
            bin: message.bin,
        }
    }

    /// Who replies go to: Reply-To if set, else the sender.
    pub fn reply_address(&self) -> &str {
        self.reply_to
            .as_ref()
            .map_or(self.from.address.as_str(), |p| p.address.as_str())
    }

    /// Everyone on To and Cc, for reply-all.
    pub fn everyone(&self) -> Vec<String> {
        self.to
            .iter()
            .chain(&self.cc)
            .map(|p| p.address.clone())
            .collect()
    }
}

/// An older message of a thread, shown collapsed above the latest one.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Earlier {
    pub sender: String,
    pub snippet: String,
    pub blocks: Vec<Block>,
    /// Opened from its one line, by a click.
    #[serde(default)]
    pub expanded: bool,
    #[serde(default)]
    pub header: Header,
    /// Its original HTML, if it has one, for the original view.
    #[serde(default)]
    pub html: Option<String>,
}

impl Earlier {
    /// A message as a conversation holds it: unread ones open, to be read at once.
    fn from_message(message: mail::Message) -> Self {
        Earlier {
            header: Header::from_message(&message),
            sender: message.sender,
            snippet: message.snippet,
            blocks: message.blocks,
            html: message.html,
            expanded: message.unread,
        }
    }
}

/// One thread in a mailbox's list: its row, and once fetched its messages.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Row {
    /// The provider's thread id; `None` for built-in sample data.
    pub id: Option<String>,
    pub sender: String,
    /// The address of whoever `sender` names (`Summary::sender_address`). Empty for rows
    /// kept before it was (until the thread changes) and for sample data.
    pub sender_address: String,
    /// Whose brand logo may stand for the sender (`Summary::brand_domain`).
    #[serde(default)]
    pub brand_domain: Option<String>,
    /// Whether the sender is vouched for (`Summary::authenticity`), for their picture.
    pub authenticity: mail::Authenticity,
    /// Whether any of its messages has files attached (`Summary::has_attachments`).
    pub has_attachments: Option<bool>,
    pub subject: String,
    pub snippet: String,
    /// How many messages, as shown beside the row when there is more than one.
    pub thread: Option<String>,
    pub unread: bool,
    pub starred: bool,
    /// Who wrote in it, once its messages are fetched ("Ana, Ben · 3 messages").
    pub participants: String,
    /// Older messages, newest first.
    pub earlier: Shared<Vec<Earlier>>,
    /// The latest message's text.
    pub body: Shared<Vec<Block>>,
    /// Whether `body` and `earlier` have been fetched. Kept as `fetched`: rows kept as
    /// `loaded`, before earlier messages kept their HTML, are fetched again when opened.
    #[serde(rename = "fetched")]
    pub loaded: bool,
    /// Who and what a reply answers (the latest message), once the thread is loaded.
    pub reply: Option<(String, mail::ReplyTo)>,
    /// The other recipients of the latest message, for reply-all.
    pub reply_all: Vec<String>,
    /// The latest message's original HTML.
    pub html: Option<String>,
    /// When the latest message arrived.
    pub timestamp_ms: i64,
    /// Headers of the latest message (sender, recipients, date, attachments).
    pub header: Header,
    /// The provider's labels on the thread.
    pub labels: Vec<String>,
    /// The account this thread belongs to, when the list mixes accounts (All inboxes).
    pub account: Option<String>,
    /// Where it is listed: in Trash or Spam a conversation shows only its messages there;
    /// anywhere else (`None`) it sets those aside, as Gmail does (`Row::place`).
    pub listed_in: Option<mail::Bin>,
    /// The messages it sets aside, newest first: "1 deleted message", shown on asking.
    pub aside: Shared<Vec<Earlier>>,
    /// Those set aside are shown in place too (`show_aside`), until it is laid out again.
    #[serde(skip)]
    pub showing_aside: bool,
    /// Each message's labels (`Summary::message_labels`), to count what it shows.
    pub message_labels: Vec<Vec<String>>,
    /// How many messages the conversation has, those set aside too.
    pub message_count: usize,
    /// The latest shown message's sender and snippet, to arrange it again (`place`).
    pub latest_sender: String,
    pub latest_snippet: String,
}

impl Row {
    /// A list row for a thread. Its messages are filled in by [`Row::fill`].
    pub fn from_summary(summary: Summary) -> Self {
        Row {
            id: Some(summary.id),
            participants: summary.sender.clone(),
            sender: summary.sender,
            sender_address: summary.sender_address,
            brand_domain: summary.brand_domain,
            authenticity: summary.authenticity,
            has_attachments: summary.has_attachments,
            subject: summary.subject,
            snippet: summary.snippet,
            timestamp_ms: summary.timestamp_ms,
            thread: (summary.message_count > 1).then(|| summary.message_count.to_string()),
            unread: summary.unread,
            starred: summary.starred,
            labels: summary.labels,
            message_labels: summary.message_labels,
            message_count: summary.message_count,
            ..Row::default()
        }
        .counted()
    }

    /// A row for a thread listed in `view`: in Trash or Spam it shows only its messages
    /// there (`place`).
    pub fn listed(summary: Summary, view: View) -> Self {
        let mut row = Row::from_summary(summary);
        row.place(view);
        row
    }

    /// Lists it in `view`: in Trash or Spam it shows only the messages there, anywhere else
    /// it sets those aside. Its count, labels and messages follow.
    pub fn place(&mut self, view: View) {
        let bin = mail::Bin::of_view(view);
        if bin == self.listed_in {
            return;
        }
        self.listed_in = bin;
        *self = std::mem::take(self).counted();
        if self.loaded {
            self.rearrange();
        }
    }

    /// Lays out the messages it holds again for where it is listed (`listed_in`): after
    /// they were copied from a row listed elsewhere.
    pub(crate) fn rearrange(&mut self) {
        let messages = self.messages();
        self.arrange(messages);
    }

    /// Its count, labels, unread and starred from the messages it shows, when each
    /// message's labels are known; as the thread's otherwise (a row kept before they were).
    fn counted(mut self) -> Self {
        let known =
            !self.message_labels.is_empty() && self.message_labels.len() == self.message_count;
        let mut count = self.message_count;
        if known {
            let mut shown: Vec<&Vec<String>> = self
                .message_labels
                .iter()
                .filter(|labels| mail::Bin::of_labels(labels) == self.listed_in)
                .collect();
            if shown.is_empty() {
                shown = self.message_labels.iter().collect();
            }
            count = shown.len();
            let mut labels: Vec<String> = Vec::new();
            for label in shown.iter().copied().flatten() {
                if !labels.contains(label) {
                    labels.push(label.clone());
                }
            }
            self.unread = labels.iter().any(|l| l == "UNREAD");
            self.starred = labels.iter().any(|l| l == "STARRED");
            self.labels = labels;
        }
        if self.message_count > 0 {
            self.thread = (count > 1).then(|| count.to_string());
        }
        self
    }

    /// Fills in the thread once its messages (oldest first) have been fetched: those set
    /// aside where it is listed (`listed_in`) go to `aside`.
    pub fn fill(&mut self, messages: Vec<mail::Message>) {
        let messages = messages.into_iter().map(Earlier::from_message).collect();
        self.arrange(messages);
        self.loaded = true;
    }

    /// Shows the messages it sets aside in place, among the others (`true`), or sets them
    /// aside again. They stay in `aside` either way.
    pub fn show_aside(&mut self, show: bool) {
        if show == self.showing_aside || (show && self.aside.is_empty()) {
            return;
        }
        let messages = self.messages();
        self.showing_aside = show;
        self.arrange(messages);
    }

    /// Every message it holds, oldest first: those shown and those set aside.
    pub fn messages(&self) -> Vec<Earlier> {
        let latest =
            (!self.header.message_id.is_empty() || !self.body.is_empty()).then(|| Earlier {
                sender: self.latest_sender.clone(),
                snippet: self.latest_snippet.clone(),
                blocks: self.body.to_vec(),
                expanded: false,
                header: self.header.clone(),
                html: self.html.clone(),
            });
        let mut messages: Vec<Earlier> = self
            .earlier
            .iter()
            .rev()
            .cloned()
            .chain(latest)
            // Shown in place, they are among the others already.
            .chain(
                self.aside
                    .iter()
                    .rev()
                    .filter(|_| !self.showing_aside)
                    .cloned(),
            )
            .collect();
        messages.sort_by_key(|m| m.header.date_ms);
        messages
    }

    /// Lays out a conversation's messages (oldest first) for where it is listed: the latest
    /// shown one is read, the others shown fold above it, the rest are set aside. When none
    /// would show (messages kept before they said where they are), all do.
    fn arrange(&mut self, messages: Vec<Earlier>) {
        let (mut shown, mut aside): (Vec<Earlier>, Vec<Earlier>) = messages
            .into_iter()
            .partition(|m| m.header.bin == self.listed_in);
        if shown.is_empty() {
            shown = std::mem::take(&mut aside);
        }
        if self.showing_aside && !aside.is_empty() {
            shown.extend(aside.iter().cloned());
            shown.sort_by_key(|m| m.header.date_ms);
        } else {
            self.showing_aside = false;
        }
        let count = shown.len();
        let mut senders: Vec<&str> = Vec::new();
        for message in &shown {
            if !senders.contains(&message.sender.as_str()) {
                senders.push(&message.sender);
            }
        }
        self.participants = if count > 1 {
            format!("{} · {count} messages", senders.join(", "))
        } else {
            senders.join(", ")
        };
        if let Some(latest) = shown.pop() {
            self.reply_all = latest.header.everyone();
            self.reply = self.id.clone().map(|thread_id| {
                (
                    latest.header.from.address.clone(),
                    mail::ReplyTo {
                        thread_id,
                        message_id: latest.header.message_id.clone(),
                        references: latest.header.references.clone(),
                    },
                )
            });
            self.header = latest.header;
            self.html = latest.html;
            self.body = if latest.blocks.is_empty() {
                rich::from_text(vec![latest.snippet.clone()])
            } else {
                latest.blocks
            }
            .into();
            self.latest_sender = latest.sender;
            self.latest_snippet = latest.snippet;
        }
        self.earlier = shown.into_iter().rev().collect::<Vec<_>>().into();
        self.aside = aside.into_iter().rev().collect::<Vec<_>>().into();
    }

    /// Drops its messages (kept for older threads, or with a snooze): they are downloaded
    /// again when it is opened.
    pub fn without_content(&self) -> Row {
        Row {
            loaded: false,
            body: Default::default(),
            earlier: Default::default(),
            aside: Default::default(),
            html: None,
            ..self.clone()
        }
    }
}

/// A list row as an app holds it: a `Row`, perhaps with what it needs to draw it. The
/// listing functions work on any of them, so both apps run the same code.
pub trait Listed: AsRef<Row> + AsMut<Row> + From<Row> {}

impl<T: AsRef<Row> + AsMut<Row> + From<Row>> Listed for T {}

impl AsRef<Row> for Row {
    fn as_ref(&self) -> &Row {
        self
    }
}

impl AsMut<Row> for Row {
    fn as_mut(&mut self) -> &mut Row {
        self
    }
}

/// Combines a freshly fetched listing with what is already in memory, so thread contents
/// that were already downloaded are not fetched again.
///
/// A thread keeps its cached messages only while its snippet and message count are
/// unchanged; a new reply changes both, which makes it load again.
pub fn merge<T: Listed>(cached: &[T], fresh: Vec<T>) -> Vec<T> {
    // Thread ids are each account's own (All inboxes mixes accounts).
    let loaded: HashMap<(&str, Option<&str>), &Row> = cached
        .iter()
        .map(AsRef::as_ref)
        .filter(|old| old.loaded)
        .filter_map(|old| Some(((old.id.as_deref()?, old.account.as_deref()), old)))
        .collect();
    fresh
        .into_iter()
        .map(|mut fresh| {
            let mail = fresh.as_mut();
            let key = mail.id.as_deref().map(|id| (id, mail.account.as_deref()));
            // A draft saved again (or sent) keeps its count and often its snippet: its
            // date moved.
            let draft = |row: &Row| row.labels.iter().any(|l| l == "DRAFT");
            if let Some(old) = key.and_then(|key| loaded.get(&key))
                && old.snippet == mail.snippet
                && old.thread == mail.thread
                && (old.timestamp_ms == mail.timestamp_ms || !(draft(old) || draft(mail)))
            {
                mail.body = old.body.clone();
                mail.earlier = old.earlier.clone();
                mail.aside = old.aside.clone();
                mail.showing_aside = old.showing_aside;
                mail.latest_sender = old.latest_sender.clone();
                mail.latest_snippet = old.latest_snippet.clone();
                mail.participants = old.participants.clone();
                mail.reply = old.reply.clone();
                mail.header = old.header.clone();
                mail.reply_all = old.reply_all.clone();
                mail.html = old.html.clone();
                mail.loaded = true;
            }
            fresh
        })
        .collect()
}

/// What is kept of a list: the newest `KEEP_THREADS`, the newest `KEEP_BODIES` with their
/// messages. Copies of the rows share their messages: this is no copy of the mail itself.
pub fn kept<'a>(rows: impl IntoIterator<Item = &'a Row>) -> Vec<Row> {
    rows.into_iter()
        .take(KEEP_THREADS)
        .enumerate()
        .map(|(index, row)| {
            if index >= KEEP_BODIES && row.loaded {
                row.without_content()
            } else {
                row.clone()
            }
        })
        .collect()
}

/// Newest first, as every mailbox is listed.
pub fn sort_newest_first<T: Listed>(list: &mut [T]) {
    list.sort_by_key(|row| std::cmp::Reverse(row.as_ref().timestamp_ms));
}

// ------------------------------------------------------------------ records

/// A stable number per mailbox: its record in the store (and the Mac's element ids).
pub fn view_number(view: View) -> usize {
    view.number()
}

/// The store record a mailbox is kept under. A label's is named by its id (`label_id`),
/// which outlives its place in the list; without one it goes by its place.
pub fn record(view: View, label_id: Option<&str>) -> String {
    match (view, label_id) {
        (View::Label(_), Some(id)) => format!(
            "label-{}",
            id.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .take(50)
                .collect::<String>()
        ),
        (view, _) => format!("view-{}", view_number(view)),
    }
}

/// The account's sidebar state and sync points, kept beside its mailboxes.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Meta {
    /// The address the store was saved for: another one starts it clean.
    pub account: String,
    pub initials: String,
    /// Unread and total threads by label id.
    pub counts: HashMap<String, (u32, u32)>,
    pub labels: Vec<Label>,
    /// Where each mailbox's change feed was last read, by record.
    #[serde(default)]
    pub synced_to: HashMap<String, String>,
    /// The rows' format when they were kept (`ROWS`).
    #[serde(default)]
    pub rows: u32,
}

/// The rows' format: 1 added `Row::brand_domain`, 2 previews without the characters that
/// take no room (`mail::one_line`), 3 Gmail's times as Gmail shows them (`mail::shown_time`), 4 previews
/// without padding words of joiners alone, 5 `Row::authenticity`. Rows kept in an older one only
/// gain what is new when their thread changes, so `Meta::current` lists each mailbox afresh once.
pub const ROWS: u32 = 5;

impl Meta {
    /// As the current rows' format wants it: kept in an older one, without its sync points,
    /// so each mailbox is listed afresh (its first page) rather than followed.
    pub fn current(mut self) -> Self {
        if self.rows < ROWS {
            self.synced_to.clear();
            self.rows = ROWS;
        }
        self
    }
}

/// The labels counted for the sidebar: the system mailboxes, then every label. Spam's
/// unread are counted, so a real message caught there is seen; Trash, Sent and All Mail
/// have no count.
pub fn count_ids<'a>(labels: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    [
        "INBOX",
        "DRAFT",
        "SPAM",
        "CATEGORY_PERSONAL",
        "CATEGORY_UPDATES",
        "CATEGORY_PROMOTIONS",
        "CATEGORY_SOCIAL",
    ]
    .into_iter()
    .chain(labels)
    .map(String::from)
    .collect()
}

/// How long the sidebar's counts stand when nothing changed: past it, they are asked for
/// again with the next check (`counts_due`), so a change the feed does not tell of (a
/// label's count on another device, a folder IMAP looks at less often) still shows.
pub const COUNT_EVERY: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// When a connection last counted each label for the sidebar (`Provider::count_clock`),
/// in memory: a new connection (a launch, a sign-in) has counted none, so every label is
/// counted once even when its feed brings no change.
#[derive(Debug, Default)]
pub struct CountClock {
    counted: std::sync::Mutex<HashMap<String, std::time::Instant>>,
}

impl CountClock {
    /// The server settled these ids, including those absent from a complete listing.
    pub fn counted<'a>(&self, ids: impl IntoIterator<Item = &'a String>) {
        let now = std::time::Instant::now();
        let mut counted = self.counted.lock().unwrap_or_else(|e| e.into_inner());
        for id in ids {
            counted.insert(id.clone(), now);
        }
    }

    /// Whether any of `ids` was never counted, or not within `every`.
    pub fn due(&self, ids: &[String], every: std::time::Duration) -> bool {
        let counted = self.counted.lock().unwrap_or_else(|e| e.into_inner());
        ids.iter()
            .any(|id| counted.get(id).is_none_or(|at| at.elapsed() >= every))
    }
}

/// Whether the sidebar's counts of `ids` are wanted even though nothing changed: the
/// connection never counted one of them, or not for `COUNT_EVERY` (`CountClock`). False
/// for none asked, and where the connection keeps no clock. Not blocking.
pub fn counts_due(client: &mail::Client, ids: &[String]) -> bool {
    !ids.is_empty()
        && client
            .count_clock()
            .is_some_and(|clock| clock.due(ids, COUNT_EVERY))
}

// ------------------------------------------------------------------ fetching

/// The point in the change feed before a fresh listing, with the sidebar from the same
/// request (`Provider::listing_snapshot`).
pub struct Snapshot {
    /// The account's address, to tell a store saved for another apart.
    pub email: String,
    /// Where the change feed is: read before the list, so nothing that changes meanwhile
    /// is missed by the next sync.
    pub history_id: String,
    /// Every label of the account, as `Provider::labels` gives them.
    pub labels: Vec<Label>,
    /// The sidebar's counts (`count_ids` of `labels`), as `Provider::counts` gives them.
    pub counts: HashMap<String, (u32, u32)>,
}

/// A mailbox listed afresh (`first_page`).
pub struct FirstPage {
    /// The account's address, to tell a store saved for another apart.
    pub email: String,
    /// Where the change feed is: read before the list, so nothing that changes meanwhile
    /// is missed by the next sync.
    pub history_id: String,
    pub threads: Vec<Summary>,
    /// The labels, when they were asked for (none were known).
    pub labels: Option<Vec<Label>>,
    /// The sidebar counts, when they were asked for. Empty when not.
    pub counts: HashMap<String, (u32, u32)>,
    pub next_page: Option<String>,
}

/// Lists a mailbox's first `count` threads afresh. `label_id` is the label (or the search
/// words). `known_labels` are counted when the labels are not asked for again. Blocking.
pub fn first_page(
    client: &mail::Client,
    view: View,
    label_id: Option<&str>,
    count: usize,
    need_labels: bool,
    known_labels: &[String],
    counts_wanted: bool,
) -> Result<FirstPage> {
    if need_labels && let Some(snapshot) = client.listing_snapshot()? {
        let (threads, next_page) = client.threads_page(view, label_id, count, None)?;
        return Ok(FirstPage {
            email: snapshot.email,
            history_id: snapshot.history_id,
            threads,
            labels: Some(snapshot.labels),
            counts: snapshot.counts,
            next_page,
        });
    }
    let (email, history_id) = client.profile()?;
    let (threads, next_page) = client.threads_page(view, label_id, count, None)?;
    // Labels are a nicety; the mailbox still loads without them.
    let labels = need_labels.then(|| client.labels().unwrap_or_default());
    let ids = match &labels {
        Some(labels) => count_ids(labels.iter().map(|l| l.id.as_str())),
        None => count_ids(known_labels.iter().map(String::as_str)),
    };
    let counts = if counts_wanted || need_labels {
        client.counts(&ids)
    } else {
        HashMap::new()
    };
    Ok(FirstPage {
        email,
        history_id,
        threads,
        labels,
        counts,
        next_page,
    })
}

/// What changed in a mailbox since its sync point (`sync`).
pub struct Synced {
    /// The next sync point.
    pub latest: String,
    /// Each changed thread with its row now; `None` when it is gone.
    pub updates: Vec<(String, Option<Summary>)>,
    /// The sidebar counts, when asked for and something changed or they were due
    /// (`counts_due`).
    pub counts: Option<HashMap<String, (u32, u32)>>,
    /// Where the page after the `listed` rows starts, when asked for (`Some(None)`: there
    /// is none).
    pub page: Option<Option<String>>,
}

/// Reads the change feed from `start` and the fresh row of every thread it names. Too many
/// changes is `HistoryExpired`: the mailbox is listed again instead. `find_page` also asks
/// where the page after the `listed` rows starts (a list kept on the device has no token
/// for it). Blocking.
#[allow(clippy::too_many_arguments)]
pub fn sync(
    client: &mail::Client,
    start: &str,
    view: View,
    label_id: Option<&str>,
    find_page: bool,
    listed: usize,
    counts_wanted: bool,
    count_ids: &[String],
) -> Result<Synced> {
    let changes = client.history(start)?;
    if changes.threads.len() > MOST_CHANGES {
        return Err(mail::HistoryExpired.into());
    }
    let recipient = matches!(view, View::Sent | View::Drafts);
    // Every changed thread's row in one go (Gmail: one batch request); `None` when gone.
    let rows = client.summaries(&changes.threads, recipient)?;
    let updates: Vec<(String, Option<Summary>)> =
        changes.threads.iter().cloned().zip(rows).collect();
    // When something changed, and once a session (and every `COUNT_EVERY`) when not.
    let counts = (counts_wanted && (!updates.is_empty() || counts_due(client, count_ids)))
        .then(|| client.counts(count_ids));
    let page = if !find_page {
        None
    } else if (1..=500).contains(&listed) {
        client.page_after(view, label_id, listed).ok()
    } else {
        Some(None)
    };
    Ok(Synced {
        latest: changes.latest,
        updates,
        counts,
        page,
    })
}

/// Applies a sync's updates to a list: each changed thread leaves it, and comes back where
/// its date puts it if it still belongs in the mailbox.
pub fn apply_updates<T: Listed>(
    list: &mut Vec<T>,
    updates: Vec<(String, Option<Summary>)>,
    view: View,
    label_id: Option<&str>,
) {
    for (id, summary) in updates {
        list.retain(|row| row.as_ref().id.as_deref() != Some(id.as_str()));
        if let Some(summary) = summary
            && view.takes(&summary, label_id)
        {
            list.push(T::from(Row::listed(summary, view)));
        }
    }
    sort_newest_first(list);
}

// ------------------------------------------------------------------ kept mailboxes

/// A mailbox brought up to date in the store (`refresh`).
pub struct Refreshed {
    /// The whole mailbox as it is kept now, newest first: what `stored` returns next. After
    /// listing afresh, its first page; after the change feed, every page kept so far (the
    /// first and those `more` added), with the changes made.
    pub rows: Vec<Row>,
    /// Where the page after `rows` starts, for `more`; `None`: the server has no more.
    pub next_page: Option<String>,
    /// It was listed afresh rather than patched from the change feed.
    pub relisted: bool,
}

/// A mailbox as the store keeps it, and the account's kept state. Search results are never
/// kept. An inbox comes without blocked threads (`blocking::Screen`), also those kept
/// before they were blocked. Blocking (disk).
pub fn stored(store: &crate::store::Store, view: View, label_id: Option<&str>) -> Vec<Row> {
    if matches!(view, View::Search | View::Every(_)) {
        return Vec::new();
    }
    let mut rows: Vec<Row> = store.load(&record(view, label_id)).unwrap_or_default();
    crate::blocking::Screen::load(store).drop_rows(view, &mut rows);
    // Rows kept before they said where they are listed.
    for row in &mut rows {
        row.place(view);
    }
    rows
}

/// Brings a kept mailbox up to date, as the macOS app does for the one it shows: from the
/// change feed when the store knows where it was last read and the mailbox can follow it,
/// else by listing its first page afresh, keeping the messages already downloaded. The
/// store is written (`kept`) and its sync point and counts with it, only once all of it
/// was read (a failure keeps nothing). An inbox keeps no blocked thread
/// (`blocking::Screen`): its first page may be shorter than a page, and `next_page` is
/// still where the server's next one starts. Blocking (network).
pub fn refresh(
    client: &mail::Client,
    store: &crate::store::Store,
    view: View,
    label_id: Option<&str>,
) -> Result<Refreshed> {
    let name = record(view, label_id);
    let mut meta: Meta = store.load::<Meta>(META).unwrap_or_default().current();
    let cached: Vec<Row> = stored(store, view, label_id);
    let ids = count_ids(meta.labels.iter().map(|l| l.id.as_str()));
    let start = meta.synced_to.get(&name).cloned();
    let screen = crate::blocking::Screen::load(store);
    if view.syncs(label_id)
        && !cached.is_empty()
        && let Some(start) = start
    {
        // The page after is found once the changes are made: as many threads as are kept
        // then, so that `more` starts right after them.
        match sync(
            client,
            &start,
            view,
            label_id,
            false,
            cached.len(),
            true,
            &ids,
        ) {
            Ok(synced) => {
                let mut rows = cached.clone();
                apply_updates(&mut rows, synced.updates, view, label_id);
                screen.drop_rows(view, &mut rows);
                let rows = kept(&rows);
                // Everything left: the first page is listed afresh below.
                if !rows.is_empty() {
                    let next_page = client.page_after(view, label_id, rows.len())?;
                    meta.synced_to.insert(name.clone(), synced.latest);
                    if let Some(counts) = synced.counts.filter(|c| !c.is_empty()) {
                        meta.counts = counts;
                    }
                    store.save(&name, &rows)?;
                    store.save(META, &meta)?;
                    return Ok(Refreshed {
                        rows,
                        next_page,
                        relisted: false,
                    });
                }
            }
            Err(error) if error.is::<mail::HistoryExpired>() => {}
            Err(error) => return Err(error),
        }
    }
    let known: Vec<String> = meta.labels.iter().map(|l| l.id.clone()).collect();
    let page = first_page(
        client,
        view,
        label_id,
        PAGE,
        meta.labels.is_empty(),
        &known,
        true,
    )?;
    // Another account than the one the store was kept for: it starts clean.
    let cached = if meta.account.contains('@') && meta.account != page.email {
        for kept in store
            .names("view-")
            .into_iter()
            .chain(store.names("label-"))
        {
            store.remove(&kept);
        }
        meta = Meta::default();
        Vec::new()
    } else {
        cached
    };
    let mut screen = screen;
    if screen.label.is_none()
        && let Some(labels) = &page.labels
    {
        // The first look at the account's labels may be the first time it is known.
        screen.label = labels
            .iter()
            .find(|l| crate::blocking::is_label(&l.name))
            .map(|l| l.id.clone());
    }
    let mut threads = page.threads;
    screen.drop_threads(view, &mut threads);
    let fresh: Vec<Row> = threads
        .into_iter()
        .map(|summary| Row::listed(summary, view))
        .collect();
    let rows = kept(&merge(&cached, fresh));
    meta.initials = page
        .email
        .chars()
        .next()
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_default();
    meta.account = page.email;
    if view.syncs(label_id) {
        meta.synced_to.insert(name.clone(), page.history_id);
    }
    if !page.counts.is_empty() {
        meta.counts = page.counts;
    }
    if let Some(labels) = page.labels {
        meta.labels = labels;
    }
    store.save(&name, &rows)?;
    store.save(META, &meta)?;
    Ok(Refreshed {
        rows,
        next_page: page.next_page,
        relisted: true,
    })
}

/// The next page of a kept mailbox from `page`, put after what is kept (without threads
/// already there) and kept with it. The rows of that page, and where the one after starts.
/// An inbox's page comes without blocked threads (`blocking::Screen`): it may be short,
/// even empty, with a page still after it. Blocking (network).
pub fn more(
    client: &mail::Client,
    store: &crate::store::Store,
    view: View,
    label_id: Option<&str>,
    page: &str,
) -> Result<(Vec<Row>, Option<String>)> {
    let (mut threads, next) = client.threads_page(view, label_id, PAGE, Some(page))?;
    crate::blocking::Screen::load(store).drop_threads(view, &mut threads);
    let mut rows = stored(store, view, label_id);
    let known: std::collections::HashSet<String> =
        rows.iter().filter_map(|row| row.id.clone()).collect();
    let fresh: Vec<Row> = threads
        .into_iter()
        .filter(|summary| !known.contains(&summary.id))
        .map(|summary| Row::listed(summary, view))
        .collect();
    if !matches!(view, View::Search | View::Every(_)) {
        rows.extend(fresh.iter().cloned());
        store.save(&record(view, label_id), &kept(&rows))?;
    }
    Ok((fresh, next))
}

/// Keeps a thread's messages with its row in every mailbox the store lists it in, so it
/// opens at once, also offline. Blocking (disk).
pub fn keep_thread(
    store: &crate::store::Store,
    thread_id: &str,
    messages: Vec<mail::Message>,
) -> Result<()> {
    let mut messages = Some(messages);
    let mut filled: Option<Row> = None;
    for name in store
        .names("view-")
        .into_iter()
        .chain(store.names("label-"))
    {
        let Some(mut rows) = store.load::<Vec<Row>>(&name) else {
            continue;
        };
        let Some(row) = rows
            .iter_mut()
            .take(KEEP_BODIES)
            .find(|row| row.id.as_deref() == Some(thread_id))
        else {
            continue;
        };
        match (&filled, messages.take()) {
            (Some(done), _) => {
                row.participants = done.participants.clone();
                // The same messages, laid out for where this one is listed.
                let mut copy = done.clone();
                let messages = done.messages();
                copy.listed_in = row.listed_in;
                copy.showing_aside = false;
                copy.arrange(messages);
                row.participants = copy.participants;
                row.earlier = copy.earlier;
                row.aside = copy.aside;
                row.body = copy.body;
                row.reply = copy.reply;
                row.reply_all = copy.reply_all;
                row.html = copy.html;
                row.header = copy.header;
                row.latest_sender = copy.latest_sender;
                row.latest_snippet = copy.latest_snippet;
                row.loaded = true;
            }
            (None, Some(messages)) => {
                row.fill(messages);
                filled = Some(row.clone());
            }
            (None, None) => continue,
        }
        store.save(&name, &rows)?;
    }
    Ok(())
}

/// A thread as kept with its row, when its messages are (`keep_thread`). Blocking (disk).
pub fn kept_thread(store: &crate::store::Store, thread_id: &str) -> Option<Row> {
    store
        .names("view-")
        .into_iter()
        .chain(store.names("label-"))
        .filter_map(|name| store.load::<Vec<Row>>(&name))
        .flatten()
        .find(|row| row.loaded && row.id.as_deref() == Some(thread_id))
}

// ------------------------------------------------------------------ mailboxes

/// The mailboxes that are an inbox, one account's or every account's: Done archives there,
/// Snooze and Move take the thread out.
pub fn inbox_like(view: View) -> bool {
    matches!(
        view.base(),
        View::Inbox | View::Primary | View::Updates | View::Promotions | View::Social
    )
}

/// What Move to Inbox does from `view`: out of Spam or Trash, else out of the archive.
pub fn to_inbox(view: View) -> mail::Change {
    match view.base() {
        View::Spam => mail::Change::NotSpam,
        View::Trash => mail::Change::Untrash,
        _ => mail::Change::Unarchive,
    }
}

/// A thread's row as some kept mailbox lists it. Blocking (disk).
pub fn find_kept(store: &crate::store::Store, thread_id: &str) -> Option<Row> {
    store
        .names("view-")
        .into_iter()
        .chain(store.names("label-"))
        .filter_map(|name| store.load::<Vec<Row>>(&name))
        .flatten()
        .find(|row| row.id.as_deref() == Some(thread_id))
}

/// The same labels under the same names, in any order: a label made or renamed elsewhere
/// is a change.
pub fn same_labels(a: &[Label], b: &[Label]) -> bool {
    a.len() == b.len()
        && a.iter()
            .all(|x| b.iter().any(|y| y.id == x.id && y.name == x.name))
}

/// Labels as they are listed: by name, in any case.
pub fn sort_labels(labels: &mut [Label]) {
    labels.sort_by_key(|l| label_order(&l.name));
}

/// Where a label's name sorts: alphabetically, in any case, each level of a nested name
/// ("Finance/Taxes") on its own, and at each level a name that starts with an emoji or
/// another symbol before those starting with a letter or digit, as the Unicode collation
/// order (and Finder) lists them.
pub fn label_order(name: &str) -> Vec<(bool, String)> {
    name.split('/')
        .map(|part| {
            let part = part.to_lowercase();
            (part.starts_with(char::is_alphanumeric), part)
        })
        .collect()
}

/// The label already called `name` (in any case): a new one by that name is that one.
pub fn label_named<'a>(labels: &'a [Label], name: &str) -> Option<&'a Label> {
    labels
        .iter()
        .find(|l| l.name.eq_ignore_ascii_case(name.trim()))
}

/// The most labels an account lists.
pub const LABELS_SHOWN: usize = 40;

/// A label as every account's mailboxes list it: one name, and each account's label by
/// that name.
#[derive(Clone, Debug, PartialEq)]
pub struct NamedLabel {
    /// As the first account that has it spells it.
    pub name: String,
    /// By account id, that account's label id.
    pub ids: Vec<(String, String)>,
}

/// Every account's labels, one per name in any case (a label is each account's own, so
/// labels by the same name are one), sorted by name.
pub fn labels_by_name<'a>(
    accounts: impl IntoIterator<Item = (&'a str, &'a [Label])>,
) -> Vec<NamedLabel> {
    let mut named: Vec<NamedLabel> = Vec::new();
    for (account, labels) in accounts {
        for label in labels {
            let id = (account.to_string(), label.id.clone());
            match named
                .iter_mut()
                .find(|n| n.name.eq_ignore_ascii_case(label.name.trim()))
            {
                Some(known) if !known.ids.iter().any(|(a, _)| a == account) => known.ids.push(id),
                Some(_) => {}
                None => named.push(NamedLabel {
                    name: label.name.trim().to_string(),
                    ids: vec![id],
                }),
            }
        }
    }
    named.sort_by_key(|n| label_order(&n.name));
    named
}

/// The Split Inbox, in its default order: the inbox and Gmail's four categories. An account
/// with its own servers (IMAP) has none: its server has no categories.
pub fn split_mailboxes(own_servers: bool) -> Vec<View> {
    if own_servers {
        return Vec::new();
    }
    vec![
        View::Inbox,
        View::Primary,
        View::Updates,
        View::Promotions,
        View::Social,
    ]
}

/// The other mailboxes, in their default order. An account with its own servers lists its
/// inbox here (it has no split), and has no Important.
pub fn mailboxes(own_servers: bool) -> Vec<View> {
    let mut views = Vec::new();
    if own_servers {
        views.push(View::Inbox);
    }
    views.push(View::Starred);
    if !own_servers {
        views.push(View::Important);
    }
    views.extend([
        View::Snoozed,
        View::Reminders,
        View::Drafts,
        View::Sent,
        View::Done,
        View::AllMail,
        View::Spam,
        View::Trash,
    ]);
    views
}

// ------------------------------------------------------------------ every account's

/// One account's part of every account's mailbox (All inboxes is one): its rows, where its
/// next page starts, and its count.
pub type AccountInbox<T> = (Vec<T>, Option<String>, u32);

/// An account's next page of every account's mailbox: by account id, the page asked for,
/// and what came.
pub type MoreOfAccount = (String, String, Result<(Vec<Summary>, Option<String>)>);

/// The most of one account's mailbox every account's lists at once.
pub const ALL_INBOXES_MOST: usize = 480;

/// How many of an account's threads every account's mailbox asks for, when `listed` of
/// them are listed now: as far as it was scrolled, in whole pages, so listing again drops
/// nothing.
pub fn all_inboxes_count(listed: usize) -> usize {
    listed.next_multiple_of(PAGE).clamp(PAGE, ALL_INBOXES_MOST)
}

/// Whether an account takes part in every account's `view`: Gmail's own mailboxes leave
/// out the accounts with their own servers (IMAP).
pub fn takes_part(view: View, own_servers: bool) -> bool {
    !(own_servers && view.gmail_only())
}

/// The label a mailbox's sidebar count is read from, and whether it counts every thread
/// (Drafts) rather than the unread ones. `None` for those without a count.
pub fn count_of(view: View, label_id: Option<&str>) -> Option<(String, bool)> {
    let unread = |id: &str| Some((id.to_string(), false));
    match view.base() {
        View::Inbox => unread("INBOX"),
        View::Primary => unread("CATEGORY_PERSONAL"),
        View::Updates => unread("CATEGORY_UPDATES"),
        View::Promotions => unread("CATEGORY_PROMOTIONS"),
        View::Social => unread("CATEGORY_SOCIAL"),
        View::Label(_) => label_id.and_then(unread),
        View::Drafts => Some(("DRAFT".to_string(), true)),
        View::Spam => unread("SPAM"),
        _ => None,
    }
}

/// An account's sidebar count for a mailbox (see `count_of`), 0 for one without a count.
/// Blocking (network).
pub fn mailbox_count(client: &mail::Client, view: View, label_id: Option<&str>) -> u32 {
    let Some((id, total)) = count_of(view, label_id) else {
        return 0;
    };
    client
        .counts(std::slice::from_ref(&id))
        .get(&id)
        .map_or(0, |(unread, all)| if total { *all } else { *unread })
}

/// The unread threads in an account's inbox (All inboxes, the badge).
pub fn inbox_unread(client: &mail::Client) -> u32 {
    mailbox_count(client, View::Inbox, None)
}

/// The unread threads in an account's own folders and labels and not in its inbox (the
/// badge, with `BadgeCount::AllFolders`); `None` when the server could not be asked, so the
/// last number is kept. Blocking (network).
pub fn unread_elsewhere(client: &mail::Client) -> Option<u32> {
    client.unread_elsewhere().ok()
}

/// A row of `account`'s, for a list that mixes accounts.
pub fn of_account<T: Listed>(summary: Summary, account: &str) -> T {
    let mut row = Row::from_summary(summary);
    row.account = Some(account.to_string());
    T::from(row)
}

/// One account's part of All inboxes: its newest `count` inbox threads, where its next
/// page starts, and its unread count. Blocking.
pub fn account_inbox<T: Listed>(
    client: &mail::Client,
    account: &str,
    count: usize,
) -> Result<AccountInbox<T>> {
    account_view(client, account, View::Inbox, None, count)
}

/// One account's part of every account's `view`: its newest `count` threads of the
/// mailbox (`label_id`: this account's label, for a label), where its next page starts,
/// and its count (`mailbox_count`). It has no store, so blocked threads are still in it:
/// drop them with the account's `blocking::Screen` (`drop_rows`). Blocking (network).
pub fn account_view<T: Listed>(
    client: &mail::Client,
    account: &str,
    view: View,
    label_id: Option<&str>,
    count: usize,
) -> Result<AccountInbox<T>> {
    let view = view.base();
    let (threads, next) = client.threads_page(view, label_id, count, None)?;
    let unread = mailbox_count(client, view, label_id);
    let rows = threads
        .into_iter()
        .map(|summary| of_account(summary, account))
        .collect();
    Ok((rows, next, unread))
}

/// Every account's part put together (`all_inboxes`).
pub struct AllInboxes<T> {
    /// Newest first, each row marked with its account.
    pub rows: Vec<T>,
    /// Where each account's next page starts, by account id.
    pub pages: HashMap<String, String>,
    /// Each account's unread count, by account id.
    pub unread: HashMap<String, u32>,
    /// How many accounts could not be listed.
    pub failed: usize,
    /// The first of their errors.
    pub first_error: Option<anyhow::Error>,
}

/// Puts the accounts' parts of All inboxes together, newest first. An account that failed
/// is left out (and counted); all failing is for the caller to report.
pub fn all_inboxes<T: Listed>(results: Vec<(String, Result<AccountInbox<T>>)>) -> AllInboxes<T> {
    let mut all = AllInboxes {
        rows: Vec::new(),
        pages: HashMap::new(),
        unread: HashMap::new(),
        failed: 0,
        first_error: None,
    };
    for (id, result) in results {
        match result {
            Ok((rows, next, unread)) => {
                if let Some(next) = next {
                    all.pages.insert(id.clone(), next);
                }
                all.unread.insert(id, unread);
                all.rows.extend(rows);
            }
            Err(error) => {
                all.failed += 1;
                all.first_error.get_or_insert(error);
            }
        }
    }
    sort_newest_first(&mut all.rows);
    all
}

/// The next page of each account in All inboxes, put into `list` (newest first), without
/// the threads in `known` (by thread id and account: what is listed, cleared rows kept for
/// Undo too). `pages` holds where each account's next page starts and is moved on; an
/// answer for a page that is no longer the account's (a listing made meanwhile) is left
/// out. The first error, if any.
pub fn more_of_all_inboxes<T: Listed>(
    list: &mut Vec<T>,
    known: &std::collections::HashSet<(String, String)>,
    pages: &mut HashMap<String, String>,
    results: Vec<MoreOfAccount>,
) -> Option<anyhow::Error> {
    let mut first_error = None;
    for (id, page, result) in results {
        if pages.get(&id) != Some(&page) {
            continue;
        }
        match result {
            Ok((threads, next)) => {
                match next {
                    Some(next) => pages.insert(id.clone(), next),
                    None => pages.remove(&id),
                };
                list.extend(
                    threads
                        .into_iter()
                        .filter(|summary| !known.contains(&(summary.id.clone(), id.clone())))
                        .map(|summary| of_account(summary, &id)),
                );
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    sort_newest_first(list);
    first_error
}

/// How long what a check found stands, while nothing is seen to change.
const STANDS: std::time::Duration = std::time::Duration::from_secs(60);

/// When something was asked of the server, and how much had been seen to change by then:
/// our own writes and what the change feed brought.
#[derive(Clone, Copy)]
pub struct Asked {
    // Not an `Instant`, which stands still while the Mac sleeps.
    at: std::time::SystemTime,
    changes: u64,
}

impl Asked {
    pub fn now(changes: u64) -> Self {
        Self {
            at: std::time::SystemTime::now(),
            changes,
        }
    }

    /// Whether asking again now would be for nothing.
    pub fn stands(self, changes: u64) -> bool {
        self.changes == changes && self.at.elapsed().is_ok_and(|age| age < STANDS)
    }
}

/// The labels inside `old` (by name, "old/…"), each with the name it takes once `old` is
/// `new`: parents first, so each is renamed after the one it is in. For Gmail, whose
/// nesting is in the names (`gmail::Client`'s `rename_label`).
pub fn moved_inside(old: &str, new: &str, labels: &[crate::mail::Label]) -> Vec<(String, String)> {
    let within = format!("{old}/");
    let mut inside: Vec<(usize, String, String)> = labels
        .iter()
        .filter(|l| l.name.starts_with(&within))
        .map(|l| {
            (
                l.name.len(),
                l.id.clone(),
                format!("{new}{}", &l.name[old.len()..]),
            )
        })
        .collect();
    inside.sort_by_key(|(len, _, _)| *len);
    inside.into_iter().map(|(_, id, name)| (id, name)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_is_due_until_counted_and_again_after_a_while() {
        let clock = CountClock::default();
        let ids = count_ids(["Label_1"]);
        assert!(clock.due(&ids, COUNT_EVERY));
        // Some answered: the rest are still due.
        clock.counted(ids.iter().take(3));
        assert!(clock.due(&ids, COUNT_EVERY));
        clock.counted(&ids);
        assert!(!clock.due(&ids, COUNT_EVERY));
        assert!(!clock.due(&ids[..1], COUNT_EVERY));
        // Past its time, due again.
        assert!(clock.due(&ids, std::time::Duration::ZERO));
        // A connection with no clock never says so; nor is anything due for no ids.
        let fake = crate::testing::Fake::new("me@example.com");
        assert!(counts_due(&*fake, &ids));
        crate::mail::Provider::counts(&*fake, &ids);
        assert!(!counts_due(&*fake, &ids));
        assert!(!counts_due(&*fake, &[]));
    }

    #[test]
    fn a_sync_with_no_change_counts_once_a_session() {
        let fake = crate::testing::Fake::new("me@example.com");
        fake.add(crate::testing::Fake::thread("a", &["INBOX", "UNREAD"], 1));
        let ids = count_ids([]);
        let synced = |wanted| sync(&*fake, "1", View::Inbox, None, false, 1, wanted, &ids);
        // Not wanted: never counted.
        assert!(synced(false).unwrap().counts.is_none());
        assert_eq!(synced(true).unwrap().counts.unwrap()["INBOX"], (1, 1));
        assert!(synced(true).unwrap().counts.is_none());
    }

    #[test]
    fn spam_counts_its_unread_and_trash_sent_and_all_mail_nothing() {
        assert_eq!(count_of(View::Spam, None), Some(("SPAM".into(), false)));
        assert_eq!(count_of(View::Drafts, None), Some(("DRAFT".into(), true)));
        for view in [View::Trash, View::Sent, View::AllMail] {
            assert_eq!(count_of(view, None), None);
        }
        assert!(count_ids([]).contains(&"SPAM".to_string()));
    }

    #[test]
    fn the_labels_inside_move_with_their_parent_parents_first() {
        let label = |id: &str, name: &str| crate::mail::Label {
            id: id.into(),
            name: name.into(),
            color: None,
        };
        let labels = [
            label("1", "Finance"),
            label("3", "Finance/Investing/Bonds"),
            label("2", "Finance/Investing"),
            label("4", "Financial"),
            label("5", "Travel"),
        ];
        assert_eq!(
            moved_inside("Finance", "Money", &labels),
            [
                ("2".to_string(), "Money/Investing".to_string()),
                ("3".to_string(), "Money/Investing/Bonds".to_string()),
            ]
        );
        assert_eq!(
            moved_inside("Finance/Investing", "Investing", &labels),
            [("3".to_string(), "Investing/Bonds".to_string())]
        );
        assert!(moved_inside("Travel", "Trips", &labels).is_empty());
    }

    fn thread(id: &str, snippet: &str) -> Row {
        Row {
            id: Some(id.into()),
            sender: "Ana".into(),
            subject: "Subject".into(),
            snippet: snippet.into(),
            ..Row::default()
        }
    }

    #[test]
    fn merge_keeps_downloaded_threads_and_refetches_changed_ones() {
        let mut same = thread("a", "hello");
        same.body = rich::from_text(vec!["Downloaded body".into()]).into();
        same.loaded = true;
        let mut changed = thread("b", "old reply");
        changed.body = rich::from_text(vec!["Stale body".into()]).into();
        changed.loaded = true;
        let cached = vec![same, changed];

        let merged = merge(
            &cached,
            vec![
                thread("c", "brand new"),
                thread("a", "hello"),
                thread("b", "new reply"),
            ],
        );

        // Order follows the fresh listing.
        let ids: Vec<_> = merged.iter().map(|m| m.id.clone().unwrap()).collect();
        assert_eq!(ids, ["c", "a", "b"]);
        // Unchanged thread keeps its body; new and changed ones will load again.
        assert!(merged[1].loaded);
        assert_eq!(merged[1].body[0].text, "Downloaded body");
        assert!(!merged[0].loaded && merged[0].body.is_empty());
        assert!(!merged[2].loaded && merged[2].body.is_empty());
    }

    #[test]
    fn merge_reads_a_draft_saved_again_though_its_snippet_and_count_are_the_same() {
        let row = |at: i64, labels: &[&str]| {
            let mut row = thread("d", "1x PLA");
            row.timestamp_ms = at;
            row.labels = labels.iter().map(|l| l.to_string()).collect();
            row
        };
        let mut kept = row(1_000, &["DRAFT"]);
        kept.body = rich::from_text(vec!["Before".into()]).into();
        kept.loaded = true;
        let cached = vec![kept];
        assert!(!merge(&cached, vec![row(61_000, &["DRAFT"])])[0].loaded);
        assert!(
            !merge(&cached, vec![row(61_000, &["SENT"])])[0].loaded,
            "sent since"
        );
        assert!(merge(&cached, vec![row(1_000, &["DRAFT"])])[0].loaded);
        // Not a draft: the date alone changes nothing.
        let mut other = row(1_000, &["INBOX"]);
        other.loaded = true;
        assert!(merge(&[other], vec![row(61_000, &["INBOX"])])[0].loaded);
    }

    #[test]
    fn merge_keeps_each_accounts_thread_apart() {
        let mut mine = thread("a", "hello");
        mine.body = rich::from_text(vec!["Mine".into()]).into();
        mine.loaded = true;
        let mut fresh_theirs = thread("a", "hello");
        fresh_theirs.account = Some("bbbbbbbbbbbb".into());
        let merged = merge(&[mine], vec![fresh_theirs, thread("a", "hello")]);
        assert!(
            !merged[0].loaded,
            "another account's thread with the same id"
        );
        assert_eq!(merged[1].body[0].text, "Mine");
    }

    #[test]
    fn a_copied_row_shares_its_messages_until_one_copy_changes_them() {
        let mut row = thread("a", "hello");
        row.body = rich::from_text(vec!["Body".into()]).into();
        let copy = row.clone();
        assert!(std::ptr::eq(row.body.as_ptr(), copy.body.as_ptr()));
        row.body[0].text = "Changed".into();
        assert_eq!(copy.body[0].text, "Body");
    }

    #[test]
    fn rows_stored_before_messages_were_shared_still_load() {
        let mut row = thread("a", "hello");
        row.body = rich::from_text(vec!["Body".into()]).into();
        let stored = serde_json::to_value(&row).unwrap();
        assert!(stored["body"].is_array(), "stored as the list itself");
        let back: Row = serde_json::from_value(stored).unwrap();
        assert_eq!(back.body[0].text, "Body");
    }

    #[test]
    fn rows_the_mac_kept_with_its_display_fields_still_load() {
        // As the macOS app wrote them before rows moved here: display fields beside the row.
        let stored = serde_json::json!({
            "id": "t1", "sender": "Ana", "initials": "A", "tone": "Mint", "subject": "Hi",
            "snippet": "hello", "time": "9:00", "thread": "2", "unread": true,
            "starred": false, "tag": null, "yesterday": false, "brief": "",
            "participants": "Ana, Ben · 2 messages",
            "earlier": [{"tone": "Rose", "initials": "B", "sender": "Ben", "snippet": "hi",
                         "when": "Mon", "blocks": [], "expanded": false}],
            "body": [], "rich": false, "loaded": true, "reply": null, "reply_all": [],
            "html": null, "timestamp_ms": 5
        });
        let row: Row = serde_json::from_value(stored).unwrap();
        assert_eq!(row.id.as_deref(), Some("t1"));
        assert_eq!(row.thread.as_deref(), Some("2"));
        assert_eq!(row.earlier[0].sender, "Ben");
        assert!(row.unread);
        // Kept before earlier messages kept their HTML: fetched again when opened.
        assert!(!row.loaded);
    }

    #[test]
    fn a_messages_key_is_kept_and_empty_when_kept_before() {
        let old: Header = serde_json::from_str(
            r#"{"from":{"name":"","address":"me@example.com"},"to":[],"cc":[],"reply_to":null,
                "date_ms":0,"attachments":[],"unsubscribe":null,"message_id":"<1@x>"}"#,
        )
        .unwrap();
        assert_eq!(old.key, "");
        let keyed = Header {
            key: "18c2f".into(),
            ..Header::default()
        };
        let again: Header = serde_json::from_str(&serde_json::to_string(&keyed).unwrap()).unwrap();
        assert_eq!(again.key, "18c2f");
    }

    #[test]
    fn whether_a_message_is_the_accounts_own_copy_is_kept_and_false_when_kept_before() {
        // As kept by a version before `own_copy`: not the user's own, until read again.
        let old: Header = serde_json::from_str(
            r#"{"from":{"name":"","address":"me@example.com"},"to":[],"cc":[],"reply_to":null,
                "date_ms":0,"attachments":[],"unsubscribe":null,"message_id":"<1@x>"}"#,
        )
        .unwrap();
        assert!(!old.own_copy);
        let own = Header {
            own_copy: true,
            ..Header::default()
        };
        let again: Header = serde_json::from_str(&serde_json::to_string(&own).unwrap()).unwrap();
        assert!(again.own_copy);
    }

    #[test]
    fn a_fetched_thread_keeps_every_messages_html() {
        let message = |sender: &str, html: Option<&str>| mail::Message {
            key: String::new(),
            from: mail::Person::default(),
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: None,
            attachments: Vec::new(),
            unsubscribe: None,
            address: String::new(),
            message_id: String::new(),
            references: Vec::new(),
            others: Vec::new(),
            sender: sender.into(),
            snippet: format!("from {sender}"),
            timestamp_ms: 0,
            blocks: Vec::new(),
            html: html.map(str::to_string),
            authenticity: Default::default(),
            own_copy: false,
            unread: sender == "Ben",
            bin: None,
            delivered_to: Vec::new(),
        };
        let mut row = Row::default();
        row.fill(vec![
            message("Ana", Some("<p>first</p>")),
            message("Ben", None),
            message("Cy", Some("<p>latest</p>")),
        ]);
        assert_eq!(row.html.as_deref(), Some("<p>latest</p>"));
        // Newest first.
        assert_eq!(row.earlier[0].html, None);
        assert_eq!(row.earlier[1].html.as_deref(), Some("<p>first</p>"));
        // An unread one comes open, a read one folded.
        assert!(row.earlier[0].expanded);
        assert!(!row.earlier[1].expanded);
        // And it stays fetched, with its HTML, once kept.
        let kept: Row = serde_json::from_value(serde_json::to_value(&row).unwrap()).unwrap();
        assert!(kept.loaded);
        assert_eq!(kept.earlier[1].html.as_deref(), Some("<p>first</p>"));
    }

    /// A message of a conversation: `bin` where it is set aside, at `at` ms.
    fn binned(sender: &str, at: i64, bin: Option<mail::Bin>) -> mail::Message {
        mail::Message {
            key: String::new(),
            from: mail::Person {
                name: sender.into(),
                address: format!("{}@example.com", sender.to_lowercase()),
            },
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: None,
            attachments: Vec::new(),
            unsubscribe: None,
            address: format!("{}@example.com", sender.to_lowercase()),
            message_id: format!("<{sender}@x>"),
            references: Vec::new(),
            others: Vec::new(),
            sender: sender.into(),
            snippet: format!("from {sender}"),
            timestamp_ms: at,
            blocks: Vec::new(),
            html: None,
            authenticity: Default::default(),
            own_copy: false,
            unread: false,
            bin,
            delivered_to: Vec::new(),
        }
    }

    fn summary_of(labels: &[&[&str]]) -> Summary {
        let message_labels: Vec<Vec<String>> = labels
            .iter()
            .map(|l| l.iter().map(|l| l.to_string()).collect())
            .collect();
        let mut all: Vec<String> = Vec::new();
        for label in message_labels.iter().flatten() {
            if !all.contains(label) {
                all.push(label.clone());
            }
        }
        let mut summary = summary("t", &[], 1);
        summary.message_count = labels.len();
        summary.labels = all;
        summary.message_labels = message_labels;
        summary
    }

    #[test]
    fn a_conversation_sets_aside_what_is_in_trash_or_spam_as_gmail_does() {
        use mail::Bin::{Spam, Trash};
        // An old message trashed, a reply to it in Spam, a newer one in the inbox.
        let labels: &[&[&str]] = &[&["TRASH"], &["SPAM", "UNREAD"], &["INBOX"]];
        let messages = || {
            vec![
                binned("Ana", 1, Some(Trash)),
                binned("Ben", 2, Some(Spam)),
                binned("Cy", 3, None),
            ]
        };
        // In the inbox: only Cy's, read, counted alone; the other two set aside.
        let mut inbox = Row::listed(summary_of(labels), View::Inbox);
        assert_eq!(inbox.thread, None);
        assert!(!inbox.unread);
        assert_eq!(inbox.labels, ["INBOX"]);
        inbox.fill(messages());
        assert_eq!(inbox.header.from.name, "Cy");
        assert!(inbox.earlier.is_empty());
        let aside: Vec<&str> = inbox.aside.iter().map(|m| m.sender.as_str()).collect();
        assert_eq!(aside, ["Ben", "Ana"]);
        assert_eq!(inbox.participants, "Cy");
        // In Spam: only Ben's, unread.
        let mut spam = Row::listed(summary_of(labels), View::Spam);
        assert!(spam.unread);
        spam.fill(messages());
        assert_eq!(spam.header.from.name, "Ben");
        assert_eq!(spam.reply.as_ref().unwrap().1.message_id, "<Ben@x>");
        // In Trash: only Ana's.
        let mut trash = Row::listed(summary_of(labels), View::Trash);
        trash.fill(messages());
        assert_eq!(trash.header.from.name, "Ana");
        assert_eq!(trash.aside.len(), 2);
        // The inbox's row moved to Trash lays out the same messages again.
        inbox.place(View::Trash);
        assert_eq!(inbox.header.from.name, "Ana");
        assert_eq!(inbox.latest_snippet, "from Ana");
        let aside: Vec<&str> = inbox.aside.iter().map(|m| m.sender.as_str()).collect();
        assert_eq!(aside, ["Cy", "Ben"]);
        inbox.place(View::Inbox);
        assert_eq!(inbox.header.from.name, "Cy");
        assert_eq!(inbox.messages().len(), 3);
        // Shown on asking, in place, then set aside again.
        inbox.show_aside(true);
        let earlier: Vec<&str> = inbox.earlier.iter().map(|m| m.sender.as_str()).collect();
        assert_eq!(earlier, ["Ben", "Ana"]);
        assert_eq!(inbox.aside.len(), 2);
        assert_eq!(inbox.messages().len(), 3);
        inbox.show_aside(false);
        assert!(inbox.earlier.is_empty());
        assert_eq!(inbox.messages().len(), 3);
    }

    #[test]
    fn a_conversation_with_nothing_where_it_is_listed_shows_every_message() {
        // Messages kept before they said where they are, listed in Trash.
        let mut row = Row::listed(summary_of(&[&[], &[]]), View::Trash);
        assert_eq!(row.thread.as_deref(), Some("2"));
        row.fill(vec![binned("Ana", 1, None), binned("Ben", 2, None)]);
        assert_eq!(row.header.from.name, "Ben");
        assert_eq!(row.earlier.len(), 1);
        assert!(row.aside.is_empty());
        // A row kept before each message's labels were: the thread's count.
        let mut old = summary_of(&[&["INBOX"], &["TRASH"]]);
        old.message_labels.clear();
        assert_eq!(Row::listed(old, View::Inbox).thread.as_deref(), Some("2"));
    }

    #[test]
    fn only_the_newest_are_kept_and_only_the_newest_with_their_text() {
        let rows: Vec<Row> = (0..KEEP_THREADS + 5)
            .map(|i| Row {
                loaded: true,
                body: rich::from_text(vec!["x".into()]).into(),
                ..thread(&i.to_string(), "s")
            })
            .collect();
        let kept = kept(&rows);
        assert_eq!(kept.len(), KEEP_THREADS);
        assert!(kept[KEEP_BODIES - 1].loaded);
        assert!(!kept[KEEP_BODIES].loaded && kept[KEEP_BODIES].body.is_empty());
    }

    #[test]
    fn records_are_named_by_mailbox_and_by_label_id() {
        assert_eq!(record(View::Inbox, None), "view-0");
        assert_eq!(record(View::Reminders, None), "view-15");
        assert_eq!(record(View::Label(3), Some("Label_7/x")), "label-Label_7x");
        assert_eq!(record(View::Label(3), None), "view-103");
    }

    fn summary(id: &str, labels: &[&str], at: i64) -> Summary {
        Summary {
            id: id.into(),
            sender: "Ana".into(),
            sender_address: String::new(),
            brand_domain: None,
            authenticity: Default::default(),
            subject: "s".into(),
            snippet: "s".into(),
            timestamp_ms: at,
            message_count: 1,
            unread: false,
            starred: false,
            labels: labels.iter().map(|l| l.to_string()).collect(),
            message_labels: vec![labels.iter().map(|l| l.to_string()).collect()],
            senders: Vec::new(),
            has_attachments: None,
            people: Vec::new(),
        }
    }

    #[test]
    fn a_sync_moves_changed_threads_and_drops_those_that_left() {
        let mut list = vec![
            Row::from_summary(summary("a", &["INBOX"], 3)),
            Row::from_summary(summary("b", &["INBOX"], 2)),
        ];
        apply_updates(
            &mut list,
            vec![
                ("b".into(), Some(summary("b", &["INBOX"], 9))),
                ("a".into(), Some(summary("a", &[], 3))),
                ("c".into(), None),
            ],
            View::Inbox,
            None,
        );
        let ids: Vec<_> = list.iter().map(|r| r.id.clone().unwrap()).collect();
        assert_eq!(ids, ["b"]);
    }

    #[test]
    fn rows_kept_in_an_older_format_are_listed_afresh_once() {
        let mut old = Meta::default();
        old.synced_to.insert("view-0".into(), "41".into());
        let now = old.current();
        assert!(now.synced_to.is_empty(), "listed afresh");
        assert_eq!(now.rows, ROWS);
        // Then followed again as before.
        let mut kept = now;
        kept.synced_to.insert("view-0".into(), "42".into());
        assert_eq!(
            kept.clone()
                .current()
                .synced_to
                .get("view-0")
                .map(String::as_str),
            Some("42")
        );
    }

    #[test]
    fn every_accounts_mailbox_is_made_of_its_base() {
        for base in [
            View::Inbox,
            View::Primary,
            View::Updates,
            View::Promotions,
            View::Social,
            View::Starred,
            View::Snoozed,
            View::Reminders,
            View::Drafts,
            View::Sent,
            View::Done,
            View::AllMail,
            View::Important,
            View::Spam,
            View::Trash,
            View::Label(3),
        ] {
            let every = View::every(base);
            assert!(every.is_every() && !base.is_every());
            assert_eq!(every.base(), base);
            assert_eq!(View::every(every), every, "never nested");
            assert_ne!(view_number(every), view_number(base));
            assert_eq!(inbox_like(every), inbox_like(base));
        }
        assert_eq!(View::ALL_INBOXES.base(), View::Inbox);
        assert_eq!(View::Inbox.base(), View::Inbox);
    }

    #[test]
    fn gmails_own_mailboxes_leave_out_accounts_with_their_own_servers() {
        for view in [View::Primary, View::Social, View::Important] {
            assert!(takes_part(View::every(view), false));
            assert!(!takes_part(View::every(view), true));
        }
        for view in [
            View::Inbox,
            View::Trash,
            View::Sent,
            View::Drafts,
            View::Snoozed,
        ] {
            assert!(takes_part(View::every(view), true));
        }
    }

    #[test]
    fn an_accounts_part_lists_its_mailbox_with_its_count() {
        let fake = Fake::new("me@example.com");
        fake.add(Fake::thread("in", &["INBOX", "UNREAD"], 1));
        fake.add(Fake::thread("bin", &["TRASH", "UNREAD"], 2));
        fake.add(Fake::thread("d1", &["DRAFT"], 3));
        fake.add(Fake::thread("d2", &["DRAFT"], 4));
        fake.add(Fake::thread(
            "p",
            &["INBOX", "CATEGORY_PERSONAL", "UNREAD"],
            5,
        ));
        let client: Arc<mail::Client> = fake.clone();
        let part = |view: View| -> AccountInbox<Row> {
            account_view(&*client, "a1", View::every(view), None, PAGE).unwrap()
        };
        let (rows, _, count) = part(View::Trash);
        assert_eq!(ids(&rows), ["bin"]);
        assert_eq!(rows[0].account.as_deref(), Some("a1"));
        assert_eq!(count, 0, "Trash has no count");
        let (rows, _, count) = part(View::Drafts);
        assert_eq!(ids(&rows), ["d2", "d1"]);
        assert_eq!(count, 2, "every draft");
        let (rows, _, count) = part(View::Primary);
        assert_eq!(ids(&rows), ["p"]);
        assert_eq!(count, 1);
        assert_eq!(part(View::Inbox).2, 2);
    }

    #[test]
    fn labels_by_the_same_name_are_one() {
        let label = |id: &str, name: &str| Label {
            id: id.into(),
            name: name.into(),
            color: None,
        };
        let one = [label("L1", "Receipts"), label("L2", "Travel")];
        let two = [label("L9", "receipts"), label("L1", "Work")];
        let named = labels_by_name([("a", &one[..]), ("b", &two[..])]);
        let names: Vec<&str> = named.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["Receipts", "Travel", "Work"]);
        assert_eq!(
            named[0].ids,
            [("a".into(), "L1".into()), ("b".into(), "L9".into())]
        );
        assert_eq!(named[2].ids, [("b".into(), "L1".into())]);
    }

    #[test]
    fn all_inboxes_merges_newest_first_and_counts_what_failed() {
        let all = all_inboxes::<Row>(vec![
            (
                "a".into(),
                Ok((
                    vec![of_account(summary("1", &["INBOX"], 5), "a")],
                    Some("next-a".into()),
                    2,
                )),
            ),
            ("b".into(), Err(anyhow::anyhow!("offline"))),
            (
                "c".into(),
                Ok((vec![of_account(summary("2", &["INBOX"], 9), "c")], None, 0)),
            ),
        ]);
        let order: Vec<_> = all
            .rows
            .iter()
            .map(|r| r.account.clone().unwrap())
            .collect();
        assert_eq!(order, ["c", "a"]);
        assert_eq!(all.failed, 1);
        assert_eq!(all.pages.get("a").map(String::as_str), Some("next-a"));
        assert_eq!(all.unread.get("a"), Some(&2));
        assert_eq!(all_inboxes_count(0), PAGE);
        assert_eq!(all_inboxes_count(31), 60);
        assert_eq!(all_inboxes_count(10_000), ALL_INBOXES_MOST);
    }

    #[test]
    fn a_next_page_of_all_inboxes_skips_what_is_listed_and_stale_pages() {
        let mut list: Vec<Row> = vec![of_account(summary("1", &["INBOX"], 9), "a")];
        let mut pages: HashMap<String, String> = [
            ("a".to_string(), "p1".to_string()),
            ("b".to_string(), "q1".to_string()),
        ]
        .into();
        let known = [("1".to_string(), "a".to_string())].into();
        let error = more_of_all_inboxes(
            &mut list,
            &known,
            &mut pages,
            vec![
                (
                    "a".into(),
                    "p1".into(),
                    Ok((vec![summary("1", &[], 9), summary("2", &[], 3)], None)),
                ),
                (
                    "b".into(),
                    "stale".into(),
                    Ok((vec![summary("x", &[], 1)], None)),
                ),
            ],
        );
        assert!(error.is_none());
        let ids: Vec<_> = list.iter().map(|r| r.id.clone().unwrap()).collect();
        assert_eq!(ids, ["1", "2"]);
        assert!(!pages.contains_key("a"));
        assert_eq!(pages.get("b").map(String::as_str), Some("q1"));
    }

    use crate::store::Store;
    use crate::testing::{EXPIRED, Fake};

    fn ids(rows: &[Row]) -> Vec<String> {
        rows.iter().map(|r| r.id.clone().unwrap()).collect()
    }

    #[test]
    fn a_kept_mailbox_is_listed_then_followed_from_the_change_feed() {
        let fake = Fake::new("me@example.com");
        fake.add(Fake::thread("a", &["INBOX"], 1));
        fake.add(Fake::thread("b", &["INBOX", "UNREAD"], 2));
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();

        let first = refresh(&*client, &store, View::Inbox, None).unwrap();
        assert!(first.relisted);
        assert_eq!(ids(&first.rows), ["b", "a"]);
        assert_eq!(ids(&stored(&store, View::Inbox, None)), ["b", "a"]);
        let meta: Meta = store.load(META).unwrap();
        assert_eq!(meta.account, "me@example.com");
        assert_eq!(meta.counts.get("INBOX"), Some(&(1, 2)));

        // A new thread, and one archived: only those are read again.
        fake.add(Fake::thread("c", &["INBOX"], 3));
        client.change("a", mail::Change::Archive).unwrap();
        *fake.changes.lock().unwrap() = mail::Changes {
            latest: "2".into(),
            threads: vec!["c".into(), "a".into()],
            ..Default::default()
        };
        let second = refresh(&*client, &store, View::Inbox, None).unwrap();
        assert!(!second.relisted);
        assert_eq!(ids(&second.rows), ["c", "b"]);
        let meta: Meta = store.load(META).unwrap();
        assert_eq!(meta.synced_to.get("view-0").map(String::as_str), Some("2"));
    }

    #[test]
    fn an_inbox_never_lists_blocked_threads_and_its_pages_still_go_on() {
        let fake = Fake::new("me@example.com");
        let client: Arc<mail::Client> = fake.clone();
        let blocked = client.create_label("Blocked").unwrap().id;
        // The whole first page is blocked: by the label (a filter left it in the inbox) or
        // by its sender.
        for i in 0..PAGE {
            let labels: &[&str] = if i % 2 == 0 {
                &["INBOX", blocked.as_str()]
            } else {
                &["INBOX"]
            };
            let mut thread = Fake::thread(&format!("b{i}"), labels, 1000 + i as i64);
            if i % 2 == 1 {
                thread.senders = vec!["spam@ads.example".into()];
                thread.sender_address = "spam@ads.example".into();
            }
            fake.add(thread);
        }
        for i in 0..5 {
            fake.add(Fake::thread(&format!("ok{i}"), &["INBOX"], i));
        }
        let store = Store::temp();
        crate::blocking::set(&store, "spam@ads.example", true).unwrap();
        // The label is known from the sidebar's labels, kept with the mailbox.
        let first = refresh(&*client, &store, View::Inbox, None).unwrap();
        assert!(first.rows.is_empty(), "every row blocked: none listed");
        let page = first.next_page.expect("the server has more");
        let (more_rows, next) = more(&*client, &store, View::Inbox, None, &page).unwrap();
        assert_eq!(ids(&more_rows), ["ok4", "ok3", "ok2", "ok1", "ok0"]);
        assert!(next.is_none());
        assert_eq!(stored(&store, View::Inbox, None).len(), 5);

        // The label itself lists them all.
        let label = refresh(&*client, &store, View::Label(0), Some(&blocked)).unwrap();
        assert_eq!(label.rows.len(), PAGE / 2);

        // Rows kept before a sender was blocked leave at once, before any sync.
        crate::blocking::set(&store, "ok4@example.com", true).unwrap();
        assert_eq!(stored(&store, View::Inbox, None).len(), 4);
    }

    #[test]
    fn after_the_change_feed_every_kept_page_comes_back_and_more_starts_after_them() {
        let fake = Fake::new("me@example.com");
        for i in 0..(PAGE * 2 + 5) {
            fake.add(Fake::thread(&format!("t{i}"), &["INBOX"], i as i64 + 10));
        }
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();
        let first = refresh(&*client, &store, View::Inbox, None).unwrap();
        assert_eq!(first.rows.len(), PAGE);
        let (second, _) = more(
            &*client,
            &store,
            View::Inbox,
            None,
            first.next_page.as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(second.len(), PAGE);
        // One new thread, and two of the first page archived: one fewer is kept.
        fake.add(Fake::thread("new", &["INBOX"], 1000));
        client.change("t60", mail::Change::Archive).unwrap();
        client.change("t61", mail::Change::Archive).unwrap();
        *fake.changes.lock().unwrap() = mail::Changes {
            latest: "5".into(),
            threads: vec!["new".into(), "t60".into(), "t61".into()],
            ..Default::default()
        };
        let synced = refresh(&*client, &store, View::Inbox, None).unwrap();
        assert!(!synced.relisted);
        assert_eq!(synced.rows.len(), PAGE * 2 - 1, "both pages, changed");
        assert_eq!(ids(&synced.rows)[..2], ["new", "t64"]);
        assert_eq!(ids(&synced.rows), ids(&stored(&store, View::Inbox, None)));
        // The page after starts right after them: nothing listed twice, nothing missed.
        let (rest, next) = more(
            &*client,
            &store,
            View::Inbox,
            None,
            synced.next_page.as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(ids(&rest), ["t4", "t3", "t2", "t1", "t0"]);
        assert!(next.is_none());
    }

    #[test]
    fn a_feed_too_old_lists_again_and_keeps_what_was_downloaded() {
        let fake = Fake::new("me@example.com");
        fake.add(Fake::thread("a", &["INBOX"], 1));
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();
        refresh(&*client, &store, View::Inbox, None).unwrap();
        keep_thread(&store, "a", client.thread("a").unwrap()).unwrap();
        assert!(kept_thread(&store, "a").is_some_and(|row| row.body[0].text == "Body of a"));
        let mut meta: Meta = store.load(META).unwrap();
        meta.synced_to.insert("view-0".into(), EXPIRED.into());
        store.save(META, &meta).unwrap();
        let again = refresh(&*client, &store, View::Inbox, None).unwrap();
        assert!(again.relisted);
        assert!(
            again.rows[0].loaded,
            "the downloaded thread stays downloaded"
        );
    }

    #[test]
    fn a_store_kept_for_another_address_starts_clean() {
        let store = Store::temp();
        let before = Fake::new("old@example.com");
        before.add(Fake::thread("old", &["INBOX"], 1));
        let client: Arc<mail::Client> = before.clone();
        refresh(&*client, &store, View::Inbox, None).unwrap();
        refresh(&*client, &store, View::Sent, None).unwrap();
        let now = Fake::new("new@example.com");
        now.add(Fake::thread("new", &["INBOX"], 2));
        let client: Arc<mail::Client> = now.clone();
        let mut meta: Meta = store.load(META).unwrap();
        meta.synced_to.clear();
        store.save(META, &meta).unwrap();
        let listed = refresh(&*client, &store, View::Inbox, None).unwrap();
        assert_eq!(ids(&listed.rows), ["new"]);
        assert!(stored(&store, View::Sent, None).is_empty());
    }

    #[test]
    fn more_comes_after_what_is_kept() {
        let fake = Fake::new("me@example.com");
        for i in 0..(PAGE + 5) {
            fake.add(Fake::thread(&format!("t{i}"), &["INBOX"], i as i64));
        }
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();
        let first = refresh(&*client, &store, View::Inbox, None).unwrap();
        assert_eq!(first.rows.len(), PAGE);
        let (more_rows, next) = more(
            &*client,
            &store,
            View::Inbox,
            None,
            first.next_page.as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(more_rows.len(), 5);
        assert!(next.is_none());
        assert_eq!(stored(&store, View::Inbox, None).len(), PAGE + 5);
    }

    fn label(id: &str, name: &str) -> Label {
        Label {
            id: id.into(),
            name: name.into(),
            color: None,
        }
    }

    #[test]
    fn labels_starting_with_an_emoji_come_first_at_each_level() {
        let mut labels: Vec<Label> = [
            "Travel",
            "📌 Pinned",
            "Finance/Taxes",
            "Finance Old",
            "2026",
            "Finance",
            "Finance/⭐ Current",
            "alpha",
        ]
        .iter()
        .map(|name| label(name, name))
        .collect();
        sort_labels(&mut labels);
        let names: Vec<&str> = labels.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "📌 Pinned",
                "2026",
                "alpha",
                "Finance",
                "Finance/⭐ Current",
                "Finance/Taxes",
                "Finance Old",
                "Travel",
            ]
        );
    }

    #[test]
    fn a_label_made_or_renamed_elsewhere_is_a_change() {
        let here = [label("Label_1", "Blocked"), label("Label_2", "Later")];
        let reordered = [label("Label_2", "Later"), label("Label_1", "Blocked")];
        assert!(same_labels(&here, &reordered));
        let more = [
            label("Label_1", "Blocked"),
            label("Label_2", "Later"),
            label("Label_3", "Flights"),
        ];
        assert!(!same_labels(&here, &more));
        let renamed = [label("Label_1", "Blocked"), label("Label_2", "Soon")];
        assert!(!same_labels(&here, &renamed));
        assert!(!same_labels(&here, &here[..1]));
        assert_eq!(
            label_named(&here, " later ").map(|l| l.id.as_str()),
            Some("Label_2")
        );
    }

    #[test]
    fn what_was_found_stands_for_a_minute_or_until_a_change() {
        use std::time::{Duration, SystemTime};
        let asked = Asked::now(3);
        assert!(asked.stands(3) && !asked.stands(4));
        let aged = |seconds| Asked {
            at: SystemTime::now() - Duration::from_secs(seconds),
            changes: 3,
        };
        assert!(aged(50).stands(3) && !aged(61).stands(3));
        // The clock was set back.
        let ahead = Asked {
            at: SystemTime::now() + Duration::from_secs(600),
            changes: 3,
        };
        assert!(!ahead.stands(3));
    }
}
