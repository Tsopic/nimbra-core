//! What tells the user about mail, as the apps decide it: which new mail notifies
//! (blocked senders' never do: it is put away first), how much of it is named, the badge's
//! number, and when an opened thread counts as read. The apps show the notifications.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, SystemTime};

use crate::mail::{self, EmailKey, Summary};
use crate::settings::{BadgeCount, CategoryStyle, MarkRead};
use crate::store::Store;

/// New mail named in notifications of its own; the rest are summed up in one.
pub const NAMED: usize = 3;

/// Default maximum threads inspected when deduplicating notifications and overflow counts.
pub const MAX_INSPECT: usize = 20;

/// Default time a notified email is remembered for cross-account deduplication.
pub const DEFAULT_DEDUP_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Default maximum number of emails remembered by [`Deduplicator`].
pub const DEFAULT_DEDUP_MAX: usize = 4096;

/// How long a thread stays open before it counts as read, with `MarkRead::Delay`.
pub const MARK_READ_DELAY: Duration = Duration::from_secs(2);

/// What to tell about new mail (`new_mail`).
pub struct NewMail {
    /// The threads that arrived, without blocked senders' (which were put away).
    pub fresh: Vec<String>,
    /// The first few of them, with sender and subject, each its own notification.
    pub named: Vec<Summary>,
    /// How many more arrived ("N more new messages").
    pub more: usize,
}

/// Screens blocked senders and fetches summaries for up to `limit` fresh threads so callers
/// can deduplicate both named notifications and overflow counts. Blocking (network).
pub fn fresh_summaries(
    client: &mail::Client,
    store: Option<&Store>,
    fresh: Vec<String>,
    limit: usize,
) -> (Vec<String>, Vec<Summary>) {
    let fresh = match store {
        Some(store) => crate::blocking::screen(client, store, fresh),
        None => fresh,
    };
    let summaries = fresh
        .iter()
        .take(limit)
        .filter_map(|id| client.summary(id, false).ok())
        .collect();
    (fresh, summaries)
}

/// New unread threads in an inbox (`Changes::new_unread_inbox`): blocked senders' mail is
/// moved away first and never notifies; the first `NAMED` are named. Blocking (network).
pub fn new_mail(client: &mail::Client, store: Option<&Store>, fresh: Vec<String>) -> NewMail {
    let (fresh, named) = fresh_summaries(client, store, fresh, NAMED);
    let more = fresh.len().saturating_sub(named.len());
    NewMail { fresh, named, more }
}

/// Tracks recently notified emails (`EmailKey`) across accounts so duplicate copies do
/// not produce repeated notifications. Uses `SystemTime` so sleep does not pause TTL expiry.
#[derive(Debug, Clone)]
pub struct Deduplicator {
    ttl: Duration,
    max_entries: usize,
    seen: HashMap<EmailKey, SystemTime>,
    order: VecDeque<(EmailKey, SystemTime)>,
}

impl Default for Deduplicator {
    fn default() -> Self {
        Self::new()
    }
}

impl Deduplicator {
    /// Creates a deduplicator with `DEFAULT_DEDUP_TTL` and `DEFAULT_DEDUP_MAX`.
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_DEDUP_TTL, DEFAULT_DEDUP_MAX)
    }

    /// Creates a deduplicator with explicit TTL and maximum remembered entries.
    pub fn with_limits(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries,
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn prune_at(&mut self, now: SystemTime) {
        while let Some((id, at)) = self.order.front() {
            let expired = now
                .duration_since(*at)
                .is_ok_and(|elapsed| elapsed >= self.ttl);
            let stale = self.seen.get(id) != Some(at);
            if expired || stale {
                let (id, at) = self.order.pop_front().expect("front exists");
                if self.seen.get(&id) == Some(&at) {
                    self.seen.remove(&id);
                }
            } else {
                break;
            }
        }
        while self.seen.len() > self.max_entries {
            let Some((id, at)) = self.order.pop_front() else {
                break;
            };
            if self.seen.get(&id) == Some(&at) {
                self.seen.remove(&id);
            }
        }
    }

    /// Whether `email` was told about recently.
    pub fn is_duplicate(&mut self, email: &EmailKey) -> bool {
        self.is_duplicate_at(email, SystemTime::now())
    }

    /// `is_duplicate` evaluated at `now`.
    pub fn is_duplicate_at(&mut self, email: &EmailKey, now: SystemTime) -> bool {
        self.prune_at(now);
        self.seen.contains_key(email)
    }

    /// Remembers `email` as told about now. Callers must skip this for muted accounts.
    pub fn record(&mut self, email: EmailKey) {
        self.record_at(email, SystemTime::now());
    }

    /// `record` evaluated at `now`.
    pub fn record_at(&mut self, email: EmailKey, now: SystemTime) {
        self.seen.insert(email.clone(), now);
        self.order.push_back((email, now));
        self.prune_at(now);
    }

    /// Filters a `NewMail` batch against recently notified emails and `already_read`.
    /// When `record` is true, every surviving summary's `EmailKey` is recorded
    /// (including overflow summaries beyond `NAMED`). Returned `named` is capped at `NAMED`.
    pub fn filter_new_mail(
        &mut self,
        news: &NewMail,
        already_read: impl Fn(&EmailKey) -> bool,
        record: bool,
    ) -> NewMail {
        self.filter_new_mail_at(news, already_read, record, SystemTime::now())
    }

    /// `filter_new_mail` evaluated at `now`.
    pub fn filter_new_mail_at(
        &mut self,
        news: &NewMail,
        already_read: impl Fn(&EmailKey) -> bool,
        record: bool,
        now: SystemTime,
    ) -> NewMail {
        let mut dropped: HashSet<&str> = HashSet::new();
        let mut surviving: Vec<Summary> = Vec::new();
        let mut to_record: Vec<EmailKey> = Vec::new();
        let mut batch_seen: HashSet<EmailKey> = HashSet::new();

        for summary in &news.named {
            let key = EmailKey::of_summary(summary);
            if let Some(ref id) = key
                && (self.is_duplicate_at(id, now)
                    || already_read(id)
                    || !batch_seen.insert(id.clone()))
            {
                dropped.insert(summary.id.as_str());
                continue;
            }
            if record && let Some(id) = key {
                to_record.push(id);
            }
            surviving.push(summary.clone());
        }

        if record {
            for id in to_record {
                self.record_at(id, now);
            }
        }

        let fresh: Vec<String> = news
            .fresh
            .iter()
            .filter(|id| !dropped.contains(id.as_str()))
            .cloned()
            .collect();
        // `fresh` has mail that is not told about too (`new_important_mail`).
        let more = news.more + surviving.len().saturating_sub(NAMED);
        surviving.truncate(NAMED);
        NewMail {
            fresh,
            named: surviving,
            more,
        }
    }
}

/// `new_mail` for an account that notifies only for important mail
/// (`Settings::notifies_only`): only the threads `important` lets through are named and
/// counted. `fresh` keeps them all (lists still show the rest). Rows that cannot be read
/// notify, as with `new_mail`.
pub fn new_important_mail(
    client: &mail::Client,
    store: Option<&Store>,
    fresh: Vec<String>,
    style: CategoryStyle,
) -> NewMail {
    if style == CategoryStyle::Off {
        return new_mail(client, store, fresh);
    }
    let fresh = match store {
        Some(store) => crate::blocking::screen(client, store, fresh),
        None => fresh,
    };
    let Ok(rows) = client.summaries(&fresh, false) else {
        return new_mail(client, None, fresh);
    };
    let mut told = rows
        .into_iter()
        .flatten()
        .filter(|row| important(style, &row.labels));
    let named: Vec<Summary> = told.by_ref().take(NAMED).collect();
    let more = told.count();
    NewMail { fresh, named, more }
}

/// Whether a thread with these labels is worth a notification under `style`: People and
/// Notifications with Categories, Important with Important and Other. A thread not sorted
/// (no category label) always is, and so is one outside the inbox (Notify about: All
/// folders): only the inbox is sorted.
pub fn important(style: CategoryStyle, labels: &[String]) -> bool {
    let wanted: &[&str] = match style {
        CategoryStyle::Off => return true,
        CategoryStyle::Categories => &[
            "CATEGORY_PERSONAL",
            "CATEGORY_UPDATES",
            "CATEGORY_FORUMS",
            "CATEGORY_SOCIAL",
        ],
        CategoryStyle::ImportantOther => &["CATEGORY_PERSONAL", "CATEGORY_UPDATES"],
    };
    !labels.iter().any(|l| l == "INBOX")
        || !labels.iter().any(|l| l.starts_with("CATEGORY_"))
        || labels.iter().any(|l| wanted.contains(&l.as_str()))
}

/// When an opened thread counts as read: at once, after `MARK_READ_DELAY`, or only when
/// the user says so (`None`).
pub fn mark_read_after(choice: MarkRead) -> Option<Duration> {
    match choice {
        MarkRead::Open => Some(Duration::ZERO),
        MarkRead::Delay => Some(MARK_READ_DELAY),
        MarkRead::Never => None,
    }
}

/// The shown account's inbox count (None while it is not connected) and each other
/// connected account's. The shown account is never counted twice, whatever its id ("" for
/// the first one).
pub fn inbox_badge(
    shown: &str,
    shown_unread: Option<u32>,
    account_unread: &HashMap<String, u32>,
    connected: impl Fn(&str) -> bool,
) -> u32 {
    account_unread
        .iter()
        .filter(|(id, _)| id.as_str() != shown && connected(id))
        .fold(shown_unread.unwrap_or(0), |sum, (_, unread)| {
            sum.saturating_add(*unread)
        })
}

/// The Dock icon's number: `inbox_badge`, and with `BadgeCount::AllFolders` each connected
/// account's unread in its own folders and labels outside the inbox (`elsewhere`, by account
/// id, the shown one's too: `mail::Provider::unread_elsewhere`). A conversation in the inbox
/// is never in `elsewhere`, so none is counted twice.
pub fn badge(
    count: BadgeCount,
    shown: &str,
    shown_unread: Option<u32>,
    account_unread: &HashMap<String, u32>,
    elsewhere: &HashMap<String, u32>,
    connected: impl Fn(&str) -> bool,
) -> u32 {
    let inboxes = inbox_badge(shown, shown_unread, account_unread, &connected);
    if count == BadgeCount::Inbox {
        return inboxes;
    }
    elsewhere
        .iter()
        .filter(|(id, _)| {
            if id.as_str() == shown {
                shown_unread.is_some()
            } else {
                connected(id)
            }
        })
        .fold(inboxes, |sum, (_, unread)| sum.saturating_add(*unread))
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_important_categories_notify_and_unsorted_mail_always_does() {
        let fake = crate::testing::Fake::new("me@example.com");
        for (id, category) in [
            ("people", Some("CATEGORY_PERSONAL")),
            ("notice", Some("CATEGORY_UPDATES")),
            ("list", Some("CATEGORY_FORUMS")),
            ("news", Some("CATEGORY_PROMOTIONS")),
            ("unsorted", None),
        ] {
            let labels: Vec<&str> = ["INBOX", "UNREAD"].into_iter().chain(category).collect();
            fake.add(crate::testing::Fake::thread(id, &labels, 1));
        }
        // Gmail keeps a category on mail filed out of the inbox.
        fake.add(crate::testing::Fake::thread(
            "filed",
            &["Label_1", "CATEGORY_PROMOTIONS", "UNREAD"],
            1,
        ));
        let client: Arc<mail::Client> = fake.clone();
        assert!(important(
            CategoryStyle::ImportantOther,
            &client.summary("filed", false).unwrap().labels
        ));
        let all = || -> Vec<String> {
            ["people", "notice", "list", "news", "unsorted"]
                .map(String::from)
                .to_vec()
        };
        let told = |style| {
            let news = new_important_mail(&*client, None, all(), style);
            assert_eq!(news.fresh, all(), "lists still get every arrival");
            (
                news.named.into_iter().map(|row| row.id).collect::<Vec<_>>(),
                news.more,
            )
        };
        assert_eq!(
            told(CategoryStyle::ImportantOther),
            (vec!["people".into(), "notice".into(), "unsorted".into()], 0)
        );
        assert_eq!(
            told(CategoryStyle::Categories),
            (vec!["people".into(), "notice".into(), "list".into()], 1),
            "Newsletters do not notify"
        );
        assert_eq!(
            told(CategoryStyle::Off),
            (vec!["people".into(), "notice".into(), "list".into()], 2)
        );
    }

    use super::*;
    use std::sync::Arc;

    fn unread(pairs: &[(&str, u32)]) -> HashMap<String, u32> {
        pairs.iter().map(|(id, n)| (id.to_string(), *n)).collect()
    }

    #[test]
    fn the_badge_sums_every_connected_inbox() {
        let others = unread(&[("b", 3), ("c", 4)]);
        assert_eq!(inbox_badge("", Some(2), &others, |_| true), 9);
    }

    #[test]
    fn the_first_account_is_counted_once_and_as_another_account() {
        // The first account's id is "": shown, its own entry is not added again.
        let all = unread(&[("", 5), ("b", 3)]);
        assert_eq!(inbox_badge("", Some(5), &all, |_| true), 8);
        // Another account shown: the first one counts like any other.
        assert_eq!(inbox_badge("b", Some(3), &all, |_| true), 8);
    }

    #[test]
    fn signed_out_accounts_do_not_count() {
        let others = unread(&[("b", 3), ("c", 4)]);
        assert_eq!(inbox_badge("a", None, &others, |id| id == "c"), 4);
        assert_eq!(inbox_badge("a", None, &HashMap::new(), |_| true), 0);
    }

    #[test]
    fn every_folder_adds_each_connected_accounts_own_folders_once() {
        let inboxes = unread(&[("b", 3), ("c", 4)]);
        let elsewhere = unread(&[("", 2), ("b", 5), ("c", 6)]);
        let connected = |id: &str| id == "b";
        // Inbox only: the folders are never added.
        let inbox_only = badge(
            BadgeCount::Inbox,
            "",
            Some(1),
            &inboxes,
            &elsewhere,
            connected,
        );
        assert_eq!(inbox_only, 4);
        // Every folder: the shown one's 2 and b's 5; c is signed out.
        let every = badge(
            BadgeCount::AllFolders,
            "",
            Some(1),
            &inboxes,
            &elsewhere,
            connected,
        );
        assert_eq!(every, 1 + 3 + 2 + 5);
        // The shown account not connected: neither its inbox nor its folders.
        let away = badge(
            BadgeCount::AllFolders,
            "",
            None,
            &inboxes,
            &elsewhere,
            connected,
        );
        assert_eq!(away, 3 + 5);
        // Not known yet: nothing added.
        let empty = HashMap::new();
        assert_eq!(
            badge(
                BadgeCount::AllFolders,
                "",
                Some(1),
                &inboxes,
                &empty,
                connected
            ),
            4
        );
        let huge = unread(&[("b", u32::MAX)]);
        assert_eq!(
            badge(BadgeCount::AllFolders, "a", Some(1), &empty, &huge, |_| {
                true
            }),
            u32::MAX
        );
    }

    #[test]
    fn blocked_mail_is_never_in_the_unread_elsewhere() {
        let fake = crate::testing::Fake::new("me@example.com");
        *fake.labels.lock().unwrap() = vec![
            mail::Label::new("Label_1", "Work"),
            mail::Label::new("Label_2", "Spark/Blocked"),
        ];
        for (id, labels) in [
            ("t1", &["Label_1", "UNREAD"][..]),
            ("t2", &["Label_2", "UNREAD"]),
            ("t3", &["Label_1", "Label_2", "UNREAD"]),
            ("t4", &["INBOX", "Label_1", "UNREAD"]),
        ] {
            fake.add(crate::testing::Fake::thread(id, labels, 1));
        }
        let client: Arc<mail::Client> = fake.clone();
        // Only t1: t2 and t3 were put away in Blocked, t4 is the inbox's.
        assert_eq!(crate::listing::unread_elsewhere(&*client), Some(1));
    }

    #[test]
    fn the_badge_does_not_overflow() {
        let others = unread(&[("b", u32::MAX)]);
        assert_eq!(inbox_badge("a", Some(1), &others, |_| true), u32::MAX);
    }

    #[test]
    fn blocked_senders_never_notify_and_only_a_few_are_named() {
        let fake = crate::testing::Fake::new("me@example.com");
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();
        for i in 0..5 {
            fake.add(crate::testing::Fake::thread(
                &format!("t{i}"),
                &["INBOX", "UNREAD"],
                i,
            ));
        }
        crate::blocking::set(&store, "t4@example.com", true).unwrap();
        let ids: Vec<String> = (0..5).map(|i| format!("t{i}")).collect();
        let news = new_mail(&*client, Some(&store), ids);
        assert_eq!(
            news.fresh.len(),
            4,
            "the blocked sender's thread was put away"
        );
        assert_eq!(news.named.len(), NAMED);
        assert_eq!(news.more, 1);
        assert_eq!(mark_read_after(MarkRead::Delay), Some(MARK_READ_DELAY));
        assert_eq!(mark_read_after(MarkRead::Never), None);
    }

    fn summary_with_id(id: &str, message_id: Option<&str>) -> Summary {
        let mut s = crate::testing::Fake::thread(id, &["INBOX", "UNREAD"], 1);
        s.message_ids = message_id.map(str::to_string).into_iter().collect();
        s.sender_address = "ana@example.com".into();
        s
    }

    /// The key of ana@example.com's email with this Message-ID.
    fn key(message_id: &str) -> EmailKey {
        EmailKey::of_summary(&summary_with_id("t", Some(message_id))).expect("a key")
    }

    #[test]
    fn an_alert_told_never_silences_another_sender_s() {
        let news = |sender: &str| {
            let mut mail = summary_with_id("t", Some("<m@x>"));
            mail.sender_address = sender.into();
            NewMail {
                fresh: vec!["t".into()],
                named: vec![mail],
                more: 0,
            }
        };
        let mut dedup = Deduplicator::new();
        let mut told = |sender| {
            let filtered = dedup.filter_new_mail(&news(sender), |_| false, true);
            filtered.named.len()
        };
        assert_eq!(told("mallory@example.net"), 1);
        assert_eq!(told("ana@example.com"), 1);
        assert_eq!(told("Ana@example.com"), 0);
    }

    #[test]
    fn deduplicator_normalizes_expires_and_evicts_oldest() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let mut dedup = Deduplicator::with_limits(Duration::from_secs(60), 2);

        assert!(!dedup.is_duplicate_at(&key("<AbC@EXAMPLE.COM>"), t0));
        dedup.record_at(key("<AbC@EXAMPLE.COM>"), t0);
        assert!(dedup.is_duplicate_at(&key("<AbC@example.com>"), t0));
        assert!(!dedup.is_duplicate_at(&key("<abc@example.com>"), t0));

        // Clock moving backward keeps entry alive.
        assert!(dedup.is_duplicate_at(&key("<AbC@example.com>"), t0 - Duration::from_secs(5)));

        // Re-record refreshes position so the other entry is evicted first.
        dedup.record_at(key("<second@example.com>"), t0 + Duration::from_secs(10));
        dedup.record_at(key("<AbC@example.com>"), t0 + Duration::from_secs(20));
        dedup.record_at(key("<third@example.com>"), t0 + Duration::from_secs(30));
        assert!(dedup.is_duplicate_at(&key("<AbC@example.com>"), t0 + Duration::from_secs(30)));
        assert!(dedup.is_duplicate_at(&key("<third@example.com>"), t0 + Duration::from_secs(30)));
        assert!(!dedup.is_duplicate_at(&key("<second@example.com>"), t0 + Duration::from_secs(30)));

        // Past TTL expires cleanly.
        assert!(!dedup.is_duplicate_at(&key("<AbC@example.com>"), t0 + Duration::from_secs(80)));
        assert!(!dedup.is_duplicate_at(&key("<third@example.com>"), t0 + Duration::from_secs(90)));

        // Zero capacity never records or reports duplicates.
        let mut disabled = Deduplicator::with_limits(Duration::from_secs(60), 0);
        disabled.record_at(key("<a@example.com>"), t0);
        assert!(!disabled.is_duplicate_at(&key("<a@example.com>"), t0));
    }

    /// `new_important_mail` keeps in `fresh` the mail it does not tell about: that is not
    /// counted once duplicates are left out.
    #[test]
    fn filter_new_mail_counts_only_what_was_to_be_told() {
        let news = NewMail {
            fresh: vec!["important".into(), "promotion".into()],
            named: vec![summary_with_id("important", Some("<m1@example.com>"))],
            more: 0,
        };
        let told = Deduplicator::new().filter_new_mail(&news, |_| false, true);
        assert_eq!(told.fresh, news.fresh);
        assert_eq!((told.named.len(), told.more), (1, 0));
    }

    #[test]
    fn filter_new_mail_deduplicates_named_overflow_and_respects_record_flag() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let mut dedup = Deduplicator::new();
        let news = NewMail {
            fresh: vec!["t1", "t2", "t3", "t4", "t5"]
                .into_iter()
                .map(String::from)
                .collect(),
            named: vec![
                summary_with_id("t1", Some("<m1@EXAMPLE.COM>")),
                summary_with_id("t2", Some("<m2@example.com>")),
                summary_with_id("t3", Some("<m3@example.com>")),
                summary_with_id("t4", Some("<m4@example.com>")),
                summary_with_id("t5", None),
            ],
            more: 0,
        };

        // Muted account (record = false): does not pollute deduplicator.
        let muted =
            dedup.filter_new_mail_at(&news, |email| *email == key("<m2@example.com>"), false, t0);
        assert_eq!(muted.fresh, vec!["t1", "t3", "t4", "t5"]);
        assert_eq!(muted.named.len(), NAMED);
        assert_eq!(muted.more, 1);
        assert!(!dedup.is_duplicate_at(&key("<m1@example.com>"), t0));

        // Delivered account (record = true): records all surviving inspected IDs including overflow.
        let delivered =
            dedup.filter_new_mail_at(&news, |email| *email == key("<m2@example.com>"), true, t0);
        assert_eq!(delivered.fresh, vec!["t1", "t3", "t4", "t5"]);
        let ids: Vec<_> = delivered.named.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, vec!["t1", "t3", "t4"]);
        assert_eq!(delivered.more, 1);
        assert!(dedup.is_duplicate_at(&key("<m1@example.com>"), t0));
        assert!(!dedup.is_duplicate_at(&key("<m2@example.com>"), t0));
        assert!(dedup.is_duplicate_at(&key("<m3@example.com>"), t0));
        assert!(dedup.is_duplicate_at(&key("<m4@example.com>"), t0));

        // Second account receiving copies of the same burst stays quiet for all recorded IDs.
        let second = NewMail {
            fresh: vec!["x1", "x4", "x5"]
                .into_iter()
                .map(String::from)
                .collect(),
            named: vec![
                summary_with_id("x1", Some("<m1@example.com>")),
                summary_with_id("x4", Some("<m4@example.com>")),
                summary_with_id("x5", Some("<m5@example.com>")),
            ],
            more: 0,
        };
        let filtered = dedup.filter_new_mail_at(&second, |_| false, true, t0);
        assert_eq!(filtered.fresh, vec!["x5"]);
        assert_eq!(filtered.named.len(), 1);
        assert_eq!(filtered.named[0].id, "x5");
        assert_eq!(filtered.more, 0);
    }

    #[test]
    fn fresh_summaries_screens_blocked_and_respects_limit() {
        let fake = crate::testing::Fake::new("me@example.com");
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();
        for i in 0..5 {
            fake.add(crate::testing::Fake::thread(
                &format!("t{i}"),
                &["INBOX", "UNREAD"],
                i,
            ));
        }
        crate::blocking::set(&store, "t4@example.com", true).unwrap();
        let ids: Vec<String> = (0..5).map(|i| format!("t{i}")).collect();
        let (screened, summaries) = fresh_summaries(&*client, Some(&store), ids, 4);
        assert_eq!(screened.len(), 4);
        assert_eq!(summaries.len(), 4);
    }
}
