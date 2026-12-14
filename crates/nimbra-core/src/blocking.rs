//! Blocked mail. Mail in the "Blocked" label (or folder) never notifies and never shows in
//! an inbox, whoever sent it: a thread that carries the label is blocked, as is one whose
//! latest message from someone else is from a sender on the account's block list. The same
//! label Spark files them under, so an account blocked there carries on, and a Gmail filter
//! that labels mail "Blocked" blocks it here too.
//!
//! - The block list is each account's own, kept in its store on this device. It learns the
//!   senders of the mail in the Blocked label at every sweep (the newest threads of the
//!   label, only those newer than the last ones learnt), except the senders the user
//!   unblocked here (`Blocklist::unblocked`), whose old mail may still be in the label.
//! - Blocked mail found in an inbox is put away: into the Blocked label, out of the inbox,
//!   read (`put_away`). New mail is screened as it arrives (`screen`); what arrived while
//!   Nimbra was closed is found by `sweep`, once per session.
//! - Inbox lists drop blocked threads even before they are moved (`Screen`), from the
//!   store alone.
//! - Move to Inbox takes the thread out of the Blocked label too (`label_to_leave`), or it
//!   would be put straight back, and unblocks its sender (`release`): their mail is wanted.
//!   Unblocking (`unblock`, `release`) saves the list only once the thread has moved, so a
//!   move that fails (offline) leaves the sender blocked.

use crate::listing::{self, Listed, Row};
use crate::mail::{self, Summary, View};
use crate::store::Store;
use anyhow::Result;
use serde::{Deserialize, Serialize};

/// The label blocked mail goes to.
pub const LABEL: &str = "Blocked";

/// How many threads of the Blocked label teach the list its senders the first time.
const SEED_THREADS: usize = 200;
/// How many of the label's newest threads each later sweep learns from (only those newer
/// than the last ones learnt add senders).
const LEARN_THREADS: usize = 25;
/// How many threads both in the inbox and in the Blocked label a sweep puts away at most.
const LABELLED_IN_INBOX: usize = 100;
/// A page of the inbox, as a sweep reads it.
const INBOX_PAGE: usize = 100;
/// How deep into the inbox a sweep looks for blocked senders' threads: the newest page,
/// or after the list grew (or once, the first time) this many.
const INBOX_SHALLOW: usize = INBOX_PAGE;
const INBOX_DEEP: usize = 3 * INBOX_PAGE;

#[derive(Default, Serialize, Deserialize)]
pub struct Blocklist {
    /// Bare addresses, lowercase.
    pub senders: Vec<String>,
    /// Whether the senders already in the Blocked label have been taken in (the first,
    /// larger look at it).
    #[serde(default)]
    pub seeded: bool,
    /// Senders the user unblocked here (bare, lowercase): never learnt again from the mail
    /// of theirs still in the Blocked label. Blocking them again takes them out.
    #[serde(default)]
    pub unblocked: Vec<String>,
    /// The date of the newest thread of the Blocked label learnt from (ms since the epoch):
    /// a sweep learns only from newer ones.
    #[serde(default)]
    pub learnt_ms: i64,
    /// The Blocked label's id, as last found (`None`: the account has none, or it was not
    /// looked for yet). What lists and new mail are screened with, without the network.
    #[serde(default)]
    pub label: Option<String>,
    /// Whether the inbox was looked through deep (`INBOX_DEEP`) since the list last grew.
    #[serde(default)]
    pub swept_deep: bool,
}

const KEY: &str = "blocked";

pub fn load(store: &Store) -> Blocklist {
    store.load(KEY).unwrap_or_default()
}

/// Adds (or with `on` false, takes out) a sender. Taken out, they are on the list of
/// senders the user unblocked, and never learnt again from the Blocked label; added, they
/// leave it. Gives back whether it was a valid address. Blocking (disk).
pub fn set(store: &Store, address: &str, on: bool) -> Result<bool> {
    let address = mail::address_of(address).trim().to_lowercase();
    if !mail::is_address(&address) {
        return Ok(false);
    }
    store.update(KEY, |list: &mut Blocklist| {
        list.senders.retain(|s| *s != address);
        list.unblocked.retain(|s| *s != address);
        if on {
            list.senders.push(address);
            // Their older threads may be deeper in the inbox than a sweep usually looks.
            list.swept_deep = false;
        } else {
            list.unblocked.push(address);
        }
    })?;
    Ok(true)
}

/// Whether `name` is the Blocked label (also when nested, as "Spark/Blocked").
pub fn is_label(name: &str) -> bool {
    let last = name.rsplit('/').next().unwrap_or(name).trim();
    last.eq_ignore_ascii_case(LABEL)
}

/// The Blocked label's id, made if the account has none yet. Blocking (network).
pub fn label_id(client: &mail::Client) -> Result<String> {
    if let Some(id) = find_label(client)? {
        return Ok(id);
    }
    Ok(client.create_label(LABEL)?.id)
}

/// The Blocked label's id, if the account has one (never made here). Blocking (network:
/// Gmail's label list, 1 quota unit; IMAP's folder list).
pub fn find_label(client: &mail::Client) -> Result<Option<String>> {
    Ok(client
        .labels()?
        .into_iter()
        .find(|l| is_label(&l.name))
        .map(|l| l.id))
}

/// The Blocked label's id as this device knows it: as last found, else among the labels
/// kept for the sidebar. Blocking (disk).
pub fn known_label(store: &Store) -> Option<String> {
    load(store).label.or_else(|| label_in_meta(store))
}

fn label_in_meta(store: &Store) -> Option<String> {
    let meta: listing::Meta = store.load(listing::META)?;
    meta.labels
        .into_iter()
        .find(|l| is_label(&l.name))
        .map(|l| l.id)
}

/// Whether a thread is blocked, the one rule everything here applies: it carries the
/// Blocked label (`blocked_label`: its id, or on IMAP the folder's), on any message or on
/// the thread, or its latest message from someone else is from one of `senders` (bare
/// addresses, lowercase: `blocks`). Pure: no store, no network, so a push or a peek at new
/// mail can ask it of a row (`Summary`) it already has.
pub fn is_blocked(thread: &Summary, senders: &[String], blocked_label: Option<&str>) -> bool {
    has_label(&thread.labels, &thread.message_labels, blocked_label) || blocks(senders, thread)
}

fn has_label(labels: &[String], message_labels: &[Vec<String>], label: Option<&str>) -> bool {
    label.is_some_and(|label| {
        labels.iter().any(|l| l == label) || message_labels.iter().flatten().any(|l| l == label)
    })
}

/// Whether the thread's latest message from someone else is from a blocked sender.
pub fn blocks(senders: &[String], thread: &Summary) -> bool {
    theirs(thread).is_some_and(|sender| senders.iter().any(|s| s == sender))
}

/// The sender of the thread's latest message from someone else (bare, lowercase): the one
/// `blocks` judges. `None` when every message is the user's own.
fn theirs(thread: &Summary) -> Option<&String> {
    let own = |index: usize| {
        thread
            .message_labels
            .get(index)
            .is_some_and(|labels| labels.iter().any(|l| l == "SENT" || l == "DRAFT"))
    };
    thread
        .senders
        .iter()
        .enumerate()
        .rev()
        .find(|(index, _)| !own(*index))
        .map(|(_, sender)| sender)
}

/// What blocks mail in one account: the Blocked label and the blocked senders. Made from
/// the store alone (`Screen::load`), so lists are screened without the network.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Screen {
    /// The Blocked label's id, when the account has one.
    pub label: Option<String>,
    /// Blocked senders: bare addresses, lowercase.
    pub senders: Vec<String>,
}

impl Screen {
    /// The account's screen, as this device knows it. Blocking (disk).
    pub fn load(store: &Store) -> Screen {
        let list = load(store);
        Screen {
            label: list.label.or_else(|| label_in_meta(store)),
            senders: list.senders,
        }
    }

    /// Whether it blocks nothing (no label known, no sender listed).
    pub fn is_empty(&self) -> bool {
        self.label.is_none() && self.senders.is_empty()
    }

    /// Whether a thread is blocked (`is_blocked`).
    pub fn hides(&self, thread: &Summary) -> bool {
        is_blocked(thread, &self.senders, self.label.as_deref())
    }

    /// Whether a list row is blocked: it carries the Blocked label, or the sender it names
    /// is blocked. (A row does not keep each message's sender, so a row whose latest
    /// message is the user's own reply is judged by the label alone; `hides` judges the
    /// thread itself when it is listed.)
    pub fn hides_row(&self, row: &Row) -> bool {
        has_label(&row.labels, &[], self.label.as_deref())
            || (!row.sender_address.is_empty()
                && self
                    .senders
                    .contains(&mail::address_of(&row.sender_address).to_lowercase()))
    }

    /// Drops blocked threads from a page of `view`, when it is an inbox (one account's, All
    /// inboxes or a Split Inbox category); any other mailbox is left as it is. Page tokens
    /// and cursors stay as they were: a page may come back shorter, even empty, and the
    /// next one is still where the server said.
    pub fn drop_threads(&self, view: View, threads: &mut Vec<Summary>) {
        if !self.is_empty() && listing::inbox_like(view) {
            threads.retain(|thread| !self.hides(thread));
        }
    }

    /// `drop_threads` for list rows.
    pub fn drop_rows<T: Listed>(&self, view: View, rows: &mut Vec<T>) {
        if !self.is_empty() && listing::inbox_like(view) {
            rows.retain(|row| !self.hides_row(row.as_ref()));
        }
    }
}

/// Blocks a sender: on the account's list from now on, and their threads in the inbox put
/// away in the Blocked label (made when there is none). The label's id and how many threads
/// went there. Blocking (network: `sweep`, deep).
pub fn block(client: &mail::Client, store: &Store, address: &str) -> Result<(String, usize)> {
    if !set(store, address, true)? {
        anyhow::bail!("That sender has no address to block.");
    }
    // Their other threads in the inbox go too.
    let label = label_id(client)?;
    remember_label(store, Some(&label));
    let moved = sweep(client, store);
    Ok((label, moved))
}

/// Unblocks a sender: off the list, on the list of those the user unblocked (never learnt
/// again from the Blocked label), and `thread` (theirs), when given, back in the inbox and
/// out of the Blocked label. The list is saved only once the thread has moved: a move that
/// fails (offline) leaves the sender blocked. Gives back whether it was a valid address.
/// Blocking (network with a thread, else disk).
pub fn unblock(
    client: &mail::Client,
    store: &Store,
    address: &str,
    thread: Option<&str>,
) -> Result<bool> {
    if !mail::is_address(&mail::address_of(address).trim().to_lowercase()) {
        return Ok(false);
    }
    if let Some(thread) = thread {
        let label = match known_label(store) {
            Some(label) => Some(label),
            None => find_label(client)?,
        };
        let leave: Vec<&str> = label.iter().map(String::as_str).collect();
        client.relabel(thread, &["INBOX"], &leave)?;
    }
    set(store, address, false)
}

/// Move to Inbox out of the Blocked label (`label`, as `label_to_leave` gave it): the thread
/// changes as `change` says (`listing::to_inbox`: back in the inbox, out of Spam or Trash)
/// and leaves the label, and its sender (the latest message from someone else, the one
/// `blocks` judges) is unblocked, as `unblock` does: off the list, and never learnt again
/// from their mail still in the label, also when they were not listed (blocked by the label
/// alone). Otherwise the thread would be hidden from inbox lists and the next sweep would
/// put it back. The list is saved only once the thread has moved: a move that fails
/// (offline) leaves it as it was. Gives back the sender unblocked (`None`: every message
/// is the user's own). Blocking (network: the thread's row, then one change, or two out of
/// Spam or Trash).
pub fn release(
    client: &mail::Client,
    store: &Store,
    thread_id: &str,
    change: mail::Change,
    label: &str,
) -> Result<Option<String>> {
    // Read before the move, which may change what the row says.
    let thread = client.summary(thread_id, false)?;
    if change == mail::Change::Unarchive {
        // One change: into the inbox, out of the label.
        client.relabel(thread_id, &["INBOX"], &[label])?;
    } else {
        client.change(thread_id, change)?;
        client.remove_label(thread_id, label)?;
    }
    let Some(sender) = theirs(&thread) else {
        return Ok(None);
    };
    Ok(set(store, sender, false)?.then(|| sender.clone()))
}

/// The Blocked label a Move to Inbox from `view` (`label_id`: its label, for a label) must
/// also take off the thread, or it would be put straight back: when the mailbox is the
/// Blocked label, or the thread as kept on this device carries it. `None`: a plain Move to
/// Inbox (`listing::to_inbox`). With a label, the move is `release`, which also unblocks
/// the sender. Blocking (disk).
pub fn label_to_leave(
    store: &Store,
    view: View,
    label_id: Option<&str>,
    thread_id: &str,
) -> Option<String> {
    let label = known_label(store).or_else(|| {
        // IMAP: a folder's label id is its name.
        label_id
            .filter(|id| matches!(view, View::Label(_)) && is_label(id))
            .map(String::from)
    })?;
    let from_label = matches!(view, View::Label(_)) && label_id == Some(label.as_str());
    let carried =
        || listing::find_kept(store, thread_id).is_some_and(|row| row.labels.contains(&label));
    (from_label || carried()).then_some(label)
}

/// Moves a thread to the Blocked label: out of the inbox, and read. Blocking (network).
pub fn put_away(client: &mail::Client, thread: &str, label: &str) -> Result<()> {
    client.relabel(thread, &[label], &["INBOX", "UNREAD"])
}

/// Of the threads that just got new mail in an inbox, the blocked ones (`Screen::hides`)
/// are put away; the rest are given back, to notify about. Nothing is asked
/// of the server while the account blocks nothing. Blocking (network: the threads' rows,
/// Gmail in one batch request, 10 quota units each; one change per thread put away).
pub fn screen(client: &mail::Client, store: &Store, fresh: Vec<String>) -> Vec<String> {
    let screen = Screen::load(store);
    if screen.is_empty() || fresh.is_empty() {
        return fresh;
    }
    let Ok(rows) = client.summaries(&fresh, false) else {
        // Unknown, so not hidden: it notifies as any new mail.
        return fresh;
    };
    screen_rows(
        client,
        store,
        screen,
        fresh.into_iter().zip(rows.iter().map(Option::as_ref)),
    )
}

/// Screen a complete set of rows already obtained with the notification feed.
/// A missing row falls back to the provider, so blocked mail stays screened.
pub fn screen_known(
    client: &mail::Client,
    store: &Store,
    fresh: Vec<String>,
    rows: &std::collections::HashMap<String, Summary>,
) -> Vec<String> {
    if !fresh
        .iter()
        .all(|id| rows.get(id).is_some_and(|row| row.id == *id))
    {
        return screen(client, store, fresh);
    }
    let screen = Screen::load(store);
    if screen.is_empty() {
        return fresh;
    }
    screen_rows(
        client,
        store,
        screen,
        fresh.into_iter().map(|id| {
            let row = rows.get(&id);
            (id, row)
        }),
    )
}

fn screen_rows<'a>(
    client: &mail::Client,
    store: &Store,
    screen: Screen,
    rows: impl Iterator<Item = (String, Option<&'a Summary>)>,
) -> Vec<String> {
    let mut label = screen.label.clone();
    rows.filter(|(_, row)| {
        let Some(thread) = row else {
            return true;
        };
        if !screen.hides(thread) {
            return true;
        }
        if label.is_none() {
            label = label_id(client).ok();
            remember_label(store, label.as_deref());
        }
        // Moved or not, blocked mail does not notify.
        if let Some(label) = &label
            && put_away(client, &thread.id, label).is_err()
        {
            eprintln!("nimbra: could not move a blocked thread");
        }
        false
    })
    .map(|(id, _)| id)
    .collect()
}

/// Once per session for each account (and after a block): finds the Blocked label, learns
/// the senders of its newest mail (all of its newest 200 threads the first time, then the
/// newest 25 when newer than the last learnt, never a sender the user unblocked), then puts
/// away the blocked mail in the inbox: what is both in the label and in the inbox, and
/// blocked senders' threads among the newest 100 inbox threads (300 after the list grew,
/// and once the first time). Gives back how many threads it moved.
///
/// Blocking (network). On Gmail, about 1 + 10 + 10 + 10 quota units when nothing moved
/// and the rows are known (each list request is 10; each thread whose row changed since it
/// was last listed, 10 more; each thread moved, 5), and a deep look 20 more.
pub fn sweep(client: &mail::Client, store: &Store) -> usize {
    let mut list = load(store);
    let label = match find_label(client) {
        Ok(label) => label,
        // Offline or the like: what is known still screens.
        Err(_) => list.label.clone(),
    };
    if label != list.label {
        remember_label(store, label.as_deref());
    }
    let mut grew = false;
    if let Some(label) = &label {
        let (limit, since) = if list.seeded {
            (LEARN_THREADS, list.learnt_ms)
        } else {
            (SEED_THREADS, i64::MIN)
        };
        if let Ok((threads, _)) = client.threads_page(View::Label(0), Some(label), limit, None) {
            let found = learn(&threads, since, &list.unblocked);
            let newest = threads.iter().map(|t| t.timestamp_ms).max();
            if let Ok(saved) = store.update(KEY, |kept: &mut Blocklist| {
                for sender in &found {
                    if !kept.senders.contains(sender) && !kept.unblocked.contains(sender) {
                        kept.senders.push(sender.clone());
                        grew = true;
                    }
                }
                kept.seeded = true;
                kept.learnt_ms = kept.learnt_ms.max(newest.unwrap_or(kept.learnt_ms));
                if grew {
                    kept.swept_deep = false;
                }
            }) {
                list = saved;
            }
        }
    }
    let screen = Screen {
        label: label.clone(),
        senders: list.senders.clone(),
    };
    if screen.is_empty() {
        return 0;
    }
    let mut found: Vec<Summary> = Vec::new();
    if let Some(label) = &label
        && let Ok(threads) = client.inbox_threads_with(label, LABELLED_IN_INBOX)
    {
        found.extend(threads);
    }
    let deep = !list.swept_deep;
    let depth = if deep { INBOX_DEEP } else { INBOX_SHALLOW };
    let mut page: Option<String> = None;
    let mut read = 0;
    let mut whole = true;
    while read < depth {
        let Ok((threads, next)) =
            client.threads_page(View::Inbox, None, INBOX_PAGE, page.as_deref())
        else {
            whole = false;
            break;
        };
        read += threads.len().max(1);
        found.extend(threads.into_iter().filter(|t| screen.hides(t)));
        match next {
            Some(next) => page = Some(next),
            None => break,
        }
    }
    if deep && whole {
        let _ = store.update(KEY, |kept: &mut Blocklist| kept.swept_deep = true);
    }
    let mut seen = std::collections::HashSet::new();
    found.retain(|t| seen.insert(t.id.clone()));
    if found.is_empty() {
        return 0;
    }
    let label = match label {
        Some(label) => label,
        None => match label_id(client) {
            Ok(label) => {
                remember_label(store, Some(&label));
                label
            }
            Err(_) => return 0,
        },
    };
    found
        .iter()
        .filter(|t| put_away(client, &t.id, &label).is_ok())
        .count()
}

/// Keeps the Blocked label's id as found (`None`: the account has none). Blocking (disk).
fn remember_label(store: &Store, label: Option<&str>) {
    if store
        .update(KEY, |list: &mut Blocklist| {
            list.label = label.map(String::from)
        })
        .is_err()
    {
        eprintln!("nimbra: could not save the blocked senders");
    }
}

/// The senders of the threads (of the Blocked label) newer than `since`, but the user's
/// own messages and the senders in `unblocked`.
fn learn(threads: &[Summary], since: i64, unblocked: &[String]) -> Vec<String> {
    let mut senders: Vec<String> = Vec::new();
    for thread in threads.iter().filter(|t| t.timestamp_ms > since) {
        for (index, sender) in thread.senders.iter().enumerate() {
            let own = thread
                .message_labels
                .get(index)
                .is_some_and(|labels| labels.iter().any(|l| l == "SENT" || l == "DRAFT"));
            if !own
                && mail::is_address(sender)
                && !unblocked.contains(sender)
                && !senders.contains(sender)
            {
                senders.push(sender.clone());
            }
        }
    }
    senders
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::Provider;
    use crate::testing::Fake;
    use std::sync::Arc;

    fn thread(messages: &[(&str, &[&str])]) -> Summary {
        Summary {
            id: "t".into(),
            sender: String::new(),
            sender_address: String::new(),
            brand_domain: None,
            authenticity: Default::default(),
            subject: String::new(),
            snippet: String::new(),
            timestamp_ms: 0,
            message_count: messages.len(),
            unread: true,
            starred: false,
            labels: Vec::new(),
            message_labels: messages
                .iter()
                .map(|(_, l)| l.iter().map(|s| s.to_string()).collect())
                .collect(),
            senders: messages.iter().map(|(s, _)| s.to_string()).collect(),
            has_attachments: None,
            people: Vec::new(),
        }
    }

    #[test]
    fn the_latest_message_from_someone_else_decides() {
        let blocked = vec!["spam@ads.example".to_string()];
        assert!(blocks(
            &blocked,
            &thread(&[("spam@ads.example", &["INBOX"])])
        ));
        // My own reply after theirs does not unblock it.
        assert!(blocks(
            &blocked,
            &thread(&[
                ("spam@ads.example", &["INBOX"]),
                ("me@home.example", &["SENT"])
            ])
        ));
        // Someone else wrote last.
        assert!(!blocks(
            &blocked,
            &thread(&[("spam@ads.example", &[]), ("ana@work.example", &["INBOX"])])
        ));
        assert!(!blocks(&[], &thread(&[("spam@ads.example", &["INBOX"])])));
    }

    #[test]
    fn one_rule_without_a_store_for_a_push_or_a_peek() {
        let senders = vec!["spam@ads.example".to_string()];
        // Gmail's rows: label ids on each message.
        let labelled = thread(&[("ana@work.example", &["INBOX", "Label_7"])]);
        assert!(is_blocked(&labelled, &[], Some("Label_7")));
        assert!(!is_blocked(&labelled, &[], Some("Label_8")));
        assert!(!is_blocked(&labelled, &[], None));
        let theirs = thread(&[("spam@ads.example", &["INBOX"])]);
        assert!(is_blocked(&theirs, &senders, None));
        assert!(!is_blocked(&theirs, &[], Some("Label_7")));
    }

    #[test]
    fn the_label_is_found_by_name_also_when_nested() {
        assert!(is_label("Blocked"));
        assert!(is_label("blocked"));
        assert!(is_label("Spark/Blocked"));
        assert!(!is_label("Blocked senders"));
    }

    /// An account whose Blocked label is `Label_0`, made before anything else.
    fn account() -> (Arc<Fake>, Arc<mail::Client>, Store) {
        let fake = Fake::new("me@example.com");
        fake.create_label("Spark/Blocked").unwrap();
        let client: Arc<mail::Client> = fake.clone();
        (fake, client, Store::temp())
    }

    #[test]
    fn a_thread_in_the_blocked_label_is_screened_and_put_away_whoever_sent_it() {
        let (fake, client, store) = account();
        // A Gmail filter labelled it, and left it in the inbox; its sender is on no list.
        fake.add(Fake::thread("filtered", &["INBOX", "UNREAD", "Label_0"], 2));
        fake.add(Fake::thread("ana", &["INBOX", "UNREAD"], 1));
        assert_eq!(sweep(&*client, &store), 1, "found in both, and moved");
        assert_eq!(
            fake.labels_of("filtered"),
            ["Label_0"],
            "out of the inbox, read"
        );
        assert_eq!(load(&store).label.as_deref(), Some("Label_0"));

        // New mail labelled so as it arrives never notifies.
        fake.add(Fake::thread("again", &["INBOX", "UNREAD", "Label_0"], 3));
        let fresh = screen(&*client, &store, vec!["again".into(), "ana".into()]);
        assert_eq!(fresh, ["ana"]);
        assert_eq!(fake.labels_of("again"), ["Label_0"]);
    }

    #[test]
    fn nothing_is_asked_while_the_account_blocks_nothing() {
        let fake = Fake::new("me@example.com");
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();
        fake.add(Fake::thread("ana", &["INBOX", "UNREAD"], 1));
        fake.offline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(screen(&*client, &store, vec!["ana".into()]), ["ana"]);
    }

    #[test]
    fn the_label_teaches_its_senders_at_every_sweep_but_never_an_unblocked_one() {
        let (fake, client, store) = account();
        fake.add(Fake::thread("old", &["Label_0"], 1));
        sweep(&*client, &store);
        assert_eq!(load(&store).senders, ["old@example.com"]);

        // Mail put in the label elsewhere (Spark, Gmail) later is learnt at the next sweep.
        fake.add(Fake::thread("later", &["Label_0"], 5));
        // The user unblocks the first one here: their old mail stays in the label.
        assert!(set(&store, "Old <old@example.com>", false).unwrap());
        sweep(&*client, &store);
        let list = load(&store);
        assert_eq!(list.senders, ["later@example.com"]);
        assert_eq!(list.unblocked, ["old@example.com"]);
        assert_eq!(list.learnt_ms, 5);

        // Not learnt again, not even from newer mail of theirs in the label.
        let mut newer = Fake::thread("old2", &["Label_0"], 9);
        newer.senders = vec!["old@example.com".into()];
        fake.add(newer);
        sweep(&*client, &store);
        assert!(
            !load(&store)
                .senders
                .contains(&"old@example.com".to_string())
        );

        // Blocking them again takes them off the unblocked list.
        set(&store, "old@example.com", true).unwrap();
        let list = load(&store);
        assert!(list.senders.contains(&"old@example.com".to_string()));
        assert!(list.unblocked.is_empty());
    }

    #[test]
    fn a_list_kept_before_the_label_was_learnt_from_still_loads() {
        let store = Store::temp();
        #[derive(Serialize)]
        struct Old {
            senders: Vec<String>,
            seeded: bool,
        }
        store
            .save(
                KEY,
                &Old {
                    senders: vec!["spam@ads.example".into()],
                    seeded: true,
                },
            )
            .unwrap();
        let list = load(&store);
        assert_eq!(list.senders, ["spam@ads.example"]);
        assert!(list.seeded && list.unblocked.is_empty() && list.label.is_none());
        assert!(!list.swept_deep, "one deep look is due");
    }

    #[test]
    fn a_sweep_looks_deeper_into_the_inbox_once_and_after_a_block() {
        let (fake, client, store) = account();
        for i in 0..250 {
            fake.add(Fake::thread(&format!("t{i}"), &["INBOX"], 1000 + i));
        }
        // Older than the newest page.
        fake.add(Fake::thread("deep", &["INBOX"], 1));
        set(&store, "deep@example.com", true).unwrap();
        assert_eq!(sweep(&*client, &store), 1);
        assert!(load(&store).swept_deep);
        assert_eq!(fake.labels_of("deep"), ["Label_0"]);

        // Later sweeps read the newest page only.
        fake.add(Fake::thread("deep", &["INBOX"], 1));
        assert_eq!(sweep(&*client, &store), 0);
        // Blocking someone looks deep again.
        let (_, moved) = block(&*client, &store, "deep@example.com").unwrap();
        assert_eq!(moved, 1);
    }

    #[test]
    fn inbox_lists_drop_blocked_threads_and_rows() {
        let screen = Screen {
            label: Some("Label_0".into()),
            senders: vec!["spam@ads.example".into()],
        };
        let mut threads = vec![
            Fake::thread("labelled", &["INBOX", "Label_0"], 3),
            Fake::thread("ana", &["INBOX"], 2),
            thread(&[("spam@ads.example", &["INBOX"])]),
        ];
        let mut elsewhere = threads.clone();
        screen.drop_threads(View::Label(0), &mut elsewhere);
        assert_eq!(elsewhere.len(), 3, "only inboxes are screened");
        screen.drop_threads(View::ALL_INBOXES, &mut threads);
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0].id, "ana");

        let mut spam = Row::from_summary(Fake::thread("s", &["INBOX"], 1));
        spam.sender_address = "Spam@Ads.example".into();
        let mut rows = vec![
            Row::from_summary(Fake::thread("labelled", &["INBOX", "Label_0"], 3)),
            Row::from_summary(Fake::thread("ana", &["INBOX"], 2)),
            spam,
        ];
        screen.drop_rows(View::Primary, &mut rows);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id.as_deref(), Some("ana"));
    }

    #[test]
    fn move_to_inbox_from_the_blocked_label_takes_it_off_and_unblocking_moves_it_back() {
        let (fake, client, store) = account();
        fake.add(Fake::thread("spam", &["Label_0"], 1));
        sweep(&*client, &store);
        // From the label itself.
        assert_eq!(
            label_to_leave(&store, View::Label(3), Some("Label_0"), "spam").as_deref(),
            Some("Label_0")
        );
        // From another mailbox, for a thread that does not carry it: a plain move.
        assert_eq!(label_to_leave(&store, View::Done, None, "spam"), None);
        // An IMAP folder found by its name before any sweep.
        let fresh = Store::temp();
        assert_eq!(
            label_to_leave(&fresh, View::Label(0), Some("Spark/Blocked"), "x").as_deref(),
            Some("Spark/Blocked")
        );

        assert!(unblock(&*client, &store, "spam@example.com", Some("spam")).unwrap());
        assert_eq!(fake.labels_of("spam"), ["INBOX"]);
        assert_eq!(load(&store).unblocked, ["spam@example.com"]);
        // The sender is not learnt back from the label, and the thread stays in the inbox.
        sweep(&*client, &store);
        assert!(load(&store).senders.is_empty());
        assert_eq!(fake.labels_of("spam"), ["INBOX"]);
    }

    #[test]
    fn a_listed_senders_thread_moved_to_inbox_from_the_label_stays_there() {
        let (fake, client, store) = account();
        fake.add(Fake::thread("spam", &["Label_0"], 1));
        // More of their mail, left in the label.
        let mut more = Fake::thread("spam2", &["Label_0"], 2);
        more.senders = vec!["spam@example.com".into()];
        fake.add(more);
        sweep(&*client, &store);
        assert_eq!(load(&store).senders, ["spam@example.com"]);

        let label = label_to_leave(&store, View::Label(3), Some("Label_0"), "spam").unwrap();
        let unblocked = release(&*client, &store, "spam", mail::Change::Unarchive, &label);
        assert_eq!(unblocked.unwrap().as_deref(), Some("spam@example.com"));
        assert_eq!(fake.labels_of("spam"), ["INBOX"]);
        let list = load(&store);
        assert!(list.senders.is_empty());
        assert_eq!(list.unblocked, ["spam@example.com"]);

        // Inbox lists show it, and a sweep neither learns them back nor moves it.
        let moved = client.summary("spam", false).unwrap();
        assert!(!Screen::load(&store).hides(&moved));
        assert_eq!(sweep(&*client, &store), 0);
        assert!(load(&store).senders.is_empty());
        assert_eq!(fake.labels_of("spam"), ["INBOX"]);
        assert_eq!(fake.labels_of("spam2"), ["Label_0"]);
    }

    #[test]
    fn a_thread_blocked_by_the_label_alone_unblocks_its_sender_too() {
        let (fake, client, store) = account();
        // Seeded while the label was empty: the sender was never learnt.
        sweep(&*client, &store);
        fake.add(Fake::thread("filtered", &["Label_0"], 5));
        let mut more = Fake::thread("filtered2", &["Label_0"], 6);
        more.senders = vec!["filtered@example.com".into()];
        fake.add(more);
        assert!(load(&store).senders.is_empty());

        // Out of Trash, for a thread kept as carrying the label: two changes.
        client.relabel("filtered", &["TRASH"], &[]).unwrap();
        let unblocked = release(
            &*client,
            &store,
            "filtered",
            mail::Change::Untrash,
            "Label_0",
        );
        assert_eq!(unblocked.unwrap().as_deref(), Some("filtered@example.com"));
        assert!(!fake.labels_of("filtered").contains(&"Label_0".to_string()));
        assert_eq!(load(&store).unblocked, ["filtered@example.com"]);

        // Their other mail in the label does not teach the list their address.
        sweep(&*client, &store);
        assert!(load(&store).senders.is_empty());
    }

    #[test]
    fn a_move_that_fails_leaves_the_block_list_as_it_was() {
        let (fake, client, store) = account();
        fake.add(Fake::thread("spam", &["Label_0"], 1));
        sweep(&*client, &store);
        fake.offline
            .store(true, std::sync::atomic::Ordering::SeqCst);

        assert!(release(&*client, &store, "spam", mail::Change::Unarchive, "Label_0").is_err());
        assert!(unblock(&*client, &store, "spam@example.com", Some("spam")).is_err());
        let list = load(&store);
        assert_eq!(list.senders, ["spam@example.com"]);
        assert!(list.unblocked.is_empty());
        assert_eq!(fake.labels_of("spam"), ["Label_0"]);

        // Without a thread to move, unblocking needs no network.
        assert!(unblock(&*client, &store, "spam@example.com", None).unwrap());
        assert!(!unblock(&*client, &store, "not an address", Some("spam")).unwrap());
        assert_eq!(load(&store).unblocked, ["spam@example.com"]);
    }
}
