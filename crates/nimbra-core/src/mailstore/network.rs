//! The store and the server together: paging that reads the store first and asks the
//! server only past it, and the change feed applied to every kept mailbox. Nothing older
//! than the window (`Window`) is kept: past it, pages come from the server alone. Blocking
//! (network): call it from a background thread.

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::{Context as _, Result};
use rusqlite::{Transaction, params};

use super::{
    Cursor, HISTORY, MESSAGES_DUE, MailStore, Mailbox, PAST_WINDOW, RELIST_DUE, add_mailbox,
    all_mail_of, cutoff_of, delete_messages_of, delete_thread, get_value, in_window,
    lists_messages, mailbox, mailboxes, names_recipient, past_window_in, place, put_thread,
    set_edge, set_value, shown_down_to, stored_name, stored_name_of, stored_thread,
};
use crate::listing::Row;
use crate::mail::{self, HistoryExpired, Summary, View};

/// Threads asked of the server in one page past what the store has.
pub(crate) const FETCH: usize = 50;
/// The most pages of the server one `page` asks for.
const MOST_PAGES: usize = 5;

/// A page of a mailbox (`page`).
#[derive(Default)]
pub struct Page {
    /// Newest first.
    pub rows: Vec<Row>,
    /// Where the page after starts: hand it back to `page`. `None` at the end.
    pub cursor: Option<String>,
    /// There is more past these rows (in the store or on the server).
    pub more: bool,
    /// The server was asked.
    pub fetched: bool,
}

/// Starts an empty store from a provider's batched sidebar and sync point
/// (`Provider::listing_snapshot`), with the first page of this mailbox kept, the point
/// taken as the store's own. `None` when the store already has a point or mailboxes (those
/// go through `sync`, so no change is skipped), when the mailbox is not one the store
/// keeps, or when the provider cannot batch: then use `page` and `sync` as before.
/// Blocking (network).
pub fn initial_page(
    client: &mail::Client,
    db: &MailStore,
    view: View,
    label_id: Option<&str>,
    count: usize,
) -> Result<Option<(crate::listing::Snapshot, Page)>> {
    if stored_name(view, label_id).is_none()
        || db.history()?.is_some()
        || !db.read(mailboxes)?.is_empty()
    {
        return Ok(None);
    }
    let Some(snapshot) = client.listing_snapshot()? else {
        return Ok(None);
    };
    let page = page_at(
        client,
        db,
        view,
        label_id,
        None,
        count,
        Some(&snapshot.history_id),
        false,
    )?;
    Ok(Some((snapshot, page)))
}

/// A page of a mailbox: from the store, and from the server only for what is past what
/// the store has of it (kept as it comes, with where the page after starts, so it pages on
/// after a relaunch). Past the window, pages come from the server and are not kept. A
/// mailbox the store does not keep (a search, Snoozed, every account's) comes from the
/// server alone, `cursor` being the server's page token. A mailbox listed before comes
/// from the store: `sync` brings it up to date. Given up on (`quota::unless`), it stops
/// before its next page of the server with `quota::Held`. Blocking (network, unless the
/// store has the whole page).
pub fn page(
    client: &mail::Client,
    db: &MailStore,
    view: View,
    label_id: Option<&str>,
    cursor: Option<&str>,
    count: usize,
) -> Result<Page> {
    page_at(client, db, view, label_id, cursor, count, None, false)
}

/// `page`, of a mailbox's messages listed one by one (`Provider::messages_page`, rows
/// `mail::message_row_id`), kept under their own mailbox (`stored_messages_name`) beside
/// its conversations, and kept up to date by `sync` as they are. A provider that lists
/// only threads (`Provider::lists_messages`) gives its conversations, as `page`. Blocking
/// (network, unless the store has the whole page).
pub fn messages_page(
    client: &mail::Client,
    db: &MailStore,
    view: View,
    label_id: Option<&str>,
    cursor: Option<&str>,
    count: usize,
) -> Result<Page> {
    let messages = client.lists_messages();
    if messages && client.lists_messages_cheaply() {
        keep_messages_all_mail(db)?;
    }
    page_at(client, db, view, label_id, cursor, count, None, messages)
}

/// Keeps the messages' All Mail, empty until the background fill lists it (`Backfill`),
/// once a list of messages is kept: every other list of them then opens from the store
/// (`adopt`). Only where listing messages costs no request each
/// (`Provider::lists_messages_cheaply`). Blocking (disk).
fn keep_messages_all_mail(db: &MailStore) -> Result<()> {
    let name = all_mail_of(true);
    let read = name.clone();
    if db.read(move |db| Ok(mailbox(db, &read)?.is_some()))? {
        return Ok(());
    }
    db.write(move |tx| {
        if mailbox(tx, &name)?.is_none() {
            add_mailbox(tx, &name, View::AllMail, None)?;
        }
        Ok(())
    })
}

/// A page from the server: of a mailbox's messages one by one (`messages`), or its
/// threads.
fn list(
    client: &mail::Client,
    messages: bool,
    view: View,
    label_id: Option<&str>,
    limit: usize,
    page: Option<&str>,
) -> Result<(Vec<Summary>, Option<String>)> {
    if messages {
        client.messages_page(view, label_id, limit, page)
    } else {
        client.threads_page(view, label_id, limit, page)
    }
}

#[allow(clippy::too_many_arguments)]
fn page_at(
    client: &mail::Client,
    db: &MailStore,
    view: View,
    label_id: Option<&str>,
    cursor: Option<&str>,
    count: usize,
    initial_state: Option<&str>,
    messages: bool,
) -> Result<Page> {
    let count = count.clamp(1, 500);
    let Some(name) = stored_name_of(view, label_id, messages) else {
        let (threads, next) = list(client, messages, view, label_id, count, cursor)?;
        return Ok(Page {
            rows: threads
                .into_iter()
                .map(|summary| Row::listed(summary, view))
                .collect(),
            more: next.is_some(),
            cursor: next,
            fetched: true,
        });
    };
    if let Some(token) = cursor.and_then(|c| c.strip_prefix(PAST_WINDOW)) {
        let token = (!token.is_empty()).then_some(token);
        return past_window(client, db, &name, view, label_id, token, Vec::new(), count);
    }
    let mut pages = 0;
    let mut fetched = false;
    loop {
        crate::quota::go_on()?;
        let stored = db.page_of(view, label_id, cursor, count, messages)?;
        if !stored.at_edge || stored.end || pages >= MOST_PAGES {
            return Ok(Page {
                more: !stored.end,
                rows: stored.rows,
                cursor: stored.cursor,
                fetched,
            });
        }
        match extend(client, db, &name, view, label_id, FETCH, initial_state) {
            Ok(Extended::More | Extended::End) => {}
            Ok(Extended::AtWindow(token)) => {
                // What the store has now (the page just kept), then the server's past it.
                let stored = db.page_of(view, label_id, cursor, count, messages)?;
                return past_window(
                    client,
                    db,
                    &name,
                    view,
                    label_id,
                    token.as_deref(),
                    stored.rows,
                    count,
                );
            }
            // What the store has, now: the rest when the server answers.
            Err(_) if !stored.rows.is_empty() => {
                return Ok(Page {
                    more: true,
                    rows: stored.rows,
                    cursor: stored.cursor,
                    fetched,
                });
            }
            Err(error) => return Err(error),
        }
        fetched = true;
        pages += 1;
    }
}

/// The rows past the window, after `rows` from the store: from the server, from `token`
/// (the page that crosses the window; `None`: the first), leaving out what the store
/// lists already: down to where its pages go, not the older rows it keeps for their drafts,
/// which no page of the store shows. Nothing is kept.
#[allow(clippy::too_many_arguments)]
fn past_window(
    client: &mail::Client,
    db: &MailStore,
    name: &str,
    view: View,
    label_id: Option<&str>,
    token: Option<&str>,
    mut rows: Vec<Row>,
    count: usize,
) -> Result<Page> {
    let listed: HashSet<String> = {
        let name = name.to_string();
        let shared = db.shared_label(view, label_id);
        db.read(move |db| {
            let Some(kept) = mailbox(db, &name)? else {
                return Ok(HashSet::new());
            };
            let (floor, _) = shown_down_to(db, &kept, shared)?;
            let mut statement = db.prepare_cached(
                "SELECT t.id FROM members m JOIN threads t ON t.rowid = m.thread
                 WHERE m.mailbox = ?1 AND (m.timestamp_ms, m.thread) >= (?2, ?3)",
            )?;
            let ids = statement
                .query_map(params![name, floor.timestamp_ms, floor.thread], |r| {
                    r.get::<_, String>(0)
                })?
                .collect::<rusqlite::Result<HashSet<String>>>()?;
            Ok(ids)
        })?
    };
    let mut token = token.map(String::from);
    for _ in 0..MOST_PAGES {
        crate::quota::go_on()?;
        let (threads, next) = list(
            client,
            lists_messages(name),
            view,
            label_id,
            count,
            token.as_deref(),
        )?;
        for summary in threads {
            let shown = rows.iter().any(|r| r.id.as_ref() == Some(&summary.id));
            if !listed.contains(&summary.id) && !shown {
                rows.push(Row::listed(summary, view));
            }
        }
        token = next;
        if rows.len() >= count || token.is_none() {
            break;
        }
    }
    Ok(Page {
        more: token.is_some(),
        cursor: token.map(|t| format!("{PAST_WINDOW}{t}")),
        rows,
        fetched: true,
    })
}

/// What `extend` did.
#[derive(Debug, PartialEq)]
pub(crate) enum Extended {
    /// A page was kept; there is more on the server.
    More,
    /// The server has no more.
    End,
    /// The store has the mailbox down to the window; the server's page that crosses it
    /// starts at this token (`None`: the first page).
    AtWindow(Option<String>),
}

/// Lists the page past what the store has of a mailbox (its first page, when it was
/// never listed) and keeps what of it is inside the window. Blocking (network).
pub(crate) fn extend(
    client: &mail::Client,
    db: &MailStore,
    name: &str,
    view: View,
    label_id: Option<&str>,
    size: usize,
    initial_state: Option<&str>,
) -> Result<Extended> {
    let (kept, cutoff) = {
        let name = name.to_string();
        db.read(move |db| Ok((mailbox(db, &name)?, cutoff_of(db)?)))?
    };
    let token: Option<String> = match &kept {
        // Never listed: its first page, after the feed's point.
        None => None,
        Some(kept) if kept.complete => return Ok(Extended::End),
        Some(kept) if kept.at_window => {
            // Down to the window already, and the window is no longer than it was.
            let edge = kept.edge.map_or(i64::MIN, |e| e.timestamp_ms);
            if cutoff.is_some_and(|cutoff| cutoff >= edge) {
                return Ok(Extended::AtWindow(kept.next_page.clone()));
            }
            kept.next_page.clone()
        }
        Some(kept) => match kept.next_page.clone() {
            Some(token) => Some(token),
            // The messages' All Mail, kept before its first page for the fill
            // (`keep_messages_all_mail`): from the top. (`page_after` below counts
            // conversations.)
            None if kept.messages => None,
            // Imported: where the page after them is.
            None => match listed_count(db, kept)? {
                0 => None,
                listed => match client.page_after(view, label_id, listed)? {
                    Some(token) => Some(token),
                    None => {
                        let (name, kept) = (name.to_string(), kept.clone());
                        db.write(move |tx| {
                            set_edge(tx, &name, kept.edge, None, true, false)?;
                            if kept.stale {
                                finish_check(tx, &name, kept.edge)?;
                            }
                            Ok(())
                        })?;
                        return Ok(Extended::End);
                    }
                },
            },
        },
    };
    // The feed's point before the first list, so nothing that changes meanwhile is missed.
    let point = match (&kept, db.history()?) {
        (None, None) => Some(match initial_state {
            Some(point) => point.to_owned(),
            None => client.profile()?.1,
        }),
        _ => None,
    };
    let (threads, next) = list(
        client,
        lists_messages(name),
        view,
        label_id,
        size,
        token.as_deref(),
    )?;
    let name = name.to_string();
    let label_id = label_id.map(String::from);
    db.write(move |tx| {
        if let Some(point) = point
            && get_value::<String>(tx, HISTORY)?.is_none()
        {
            set_value(tx, HISTORY, &point)?;
        }
        let top = match &kept {
            None => {
                add_mailbox(tx, &name, view, label_id.as_deref())?;
                true
            }
            Some(kept) => {
                // Another page of it landed meanwhile (scrolling and the fill at once):
                // what is new of this one is kept, the edge stays where that one put it.
                let now = mailbox(tx, &name)?.context("a kept mailbox went")?;
                if now.next_page != kept.next_page
                    || now.edge != kept.edge
                    || now.at_window != kept.at_window
                {
                    let inside: Vec<Summary> = threads
                        .into_iter()
                        .filter(|t| in_window(t, cutoff))
                        .collect();
                    keep_listed(tx, &name, view, &inside)?;
                    return Ok(Extended::More);
                }
                false
            }
        };
        land(
            tx,
            &name,
            view,
            &threads,
            token.as_deref(),
            next.as_deref(),
            cutoff,
            top,
        )
    })
}

/// Keeps a page the server listed for a mailbox from `token` (the one after it at
/// `next`), what of it is inside the window, and moves the mailbox's edge: down past it,
/// or to the window when the page crosses it. `top`: it is the mailbox's first page
/// (listed for the first time, or again), so the edge starts from it.
#[allow(clippy::too_many_arguments)]
fn land(
    tx: &Transaction,
    name: &str,
    view: View,
    threads: &[Summary],
    token: Option<&str>,
    next: Option<&str>,
    cutoff: Option<i64>,
    top: bool,
) -> Result<Extended> {
    let now = mailbox(tx, name)?.context("a kept mailbox went")?;
    let inside: Vec<Summary> = threads
        .iter()
        .filter(|t| in_window(t, cutoff))
        .cloned()
        .collect();
    let (low, span) = keep_listed(tx, name, view, &inside)?;
    if now.stale {
        match (top, span.low, span.high) {
            (true, Some(low), _) => reconcile(tx, name, low, Cursor::TOP, &span.rowids)?,
            (false, Some(low), Some(high)) => reconcile(tx, name, low, high, &span.rowids)?,
            _ => {}
        }
    }
    if let (Some(cutoff), true) = (cutoff, inside.len() < threads.len()) {
        // It crosses the window: the store has the mailbox down to it. The page is where
        // to go on from, past the window or when the window grows.
        let edge = Cursor {
            timestamp_ms: cutoff,
            thread: i64::MIN,
        };
        set_edge(tx, name, Some(edge), token, false, true)?;
        if now.stale {
            finish_check(tx, name, Some(edge))?;
        }
        return Ok(Extended::AtWindow(token.map(String::from)));
    }
    let old = if top { None } else { now.edge };
    let edge = match (old, low) {
        (Some(old), Some(low)) => Some(old.min(low)),
        (old, low) => old.or(low),
    };
    set_edge(tx, name, edge, next, next.is_none(), false)?;
    if next.is_none() && now.stale {
        finish_check(tx, name, edge)?;
    }
    Ok(if next.is_none() {
        Extended::End
    } else {
        Extended::More
    })
}

/// Keeps a page the server listed for a mailbox: each thread's row, in every kept mailbox
/// it belongs in, and in this one. The lowest place of the page in it, and its span.
fn keep_listed(
    tx: &Transaction,
    name: &str,
    view: View,
    threads: &[Summary],
) -> Result<(Option<Cursor>, PageSpan)> {
    let all = mailboxes(tx)?;
    let mut span = PageSpan::default();
    // A list of messages keeps message rows alone, and a list of conversations none.
    let messages = lists_messages(name);
    for summary in threads
        .iter()
        .filter(|t| mail::is_message_row(&t.id) == messages)
    {
        let rowid = keep_row(tx, summary, names_recipient(view))?;
        place(tx, rowid, summary, &all)?;
        // The server lists it here, whatever the rules make of it.
        tx.execute(
            "INSERT OR IGNORE INTO members (mailbox, thread, timestamp_ms) VALUES (?1, ?2, ?3)",
            params![name, rowid, summary.timestamp_ms],
        )?;
        let at = Cursor {
            timestamp_ms: summary.timestamp_ms,
            thread: rowid,
        };
        span.low = Some(span.low.map_or(at, |low| low.min(at)));
        span.high = Some(span.high.map_or(at, |high| high.max(at)));
        span.rowids.insert(rowid);
    }
    Ok((span.low, span))
}

#[derive(Default)]
struct PageSpan {
    low: Option<Cursor>,
    high: Option<Cursor>,
    rowids: HashSet<i64>,
}

/// Keeps a thread's row. One listed as Sent and Drafts list it (naming the recipient)
/// keeps the sender's name it was kept with, beside the recipient's.
pub(super) fn keep_row(tx: &Transaction, summary: &Summary, recipient: bool) -> Result<i64> {
    if !recipient {
        return put_thread(tx, summary, None);
    }
    let named = Some((summary.sender.as_str(), summary.sender_address.as_str()));
    match stored_thread(tx, &summary.id)? {
        Some(kept) => {
            let mut summary = summary.clone();
            summary.sender = kept.summary.sender;
            summary.sender_address = kept.summary.sender_address;
            summary.brand_domain = kept.summary.brand_domain;
            summary.authenticity = kept.summary.authenticity;
            put_thread(tx, &summary, named)
        }
        None => put_thread(tx, summary, named),
    }
}

/// Takes out of a mailbox being checked again (`stale`) what it lists between `low` and
/// `high` (a page the server just listed) but the server did not.
fn reconcile(
    tx: &Transaction,
    name: &str,
    low: Cursor,
    high: Cursor,
    kept: &HashSet<i64>,
) -> Result<()> {
    let mut statement = tx.prepare(
        "SELECT thread FROM members WHERE mailbox = ?1
         AND (timestamp_ms, thread) >= (?2, ?3) AND (timestamp_ms, thread) <= (?4, ?5)",
    )?;
    let listed = statement
        .query_map(
            params![
                name,
                low.timestamp_ms,
                low.thread,
                high.timestamp_ms,
                high.thread
            ],
            |r| r.get::<_, i64>(0),
        )?
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    for thread in listed.into_iter().filter(|t| !kept.contains(t)) {
        tx.execute(
            "DELETE FROM members WHERE mailbox = ?1 AND thread = ?2",
            params![name, thread],
        )?;
    }
    Ok(())
}

/// The end of a stale mailbox reached: what it lists past the edge is not on the server.
fn finish_check(tx: &Transaction, name: &str, edge: Option<Cursor>) -> Result<()> {
    let edge = edge.unwrap_or(Cursor::TOP);
    tx.execute(
        "DELETE FROM members WHERE mailbox = ?1 AND (timestamp_ms, thread) < (?2, ?3)",
        params![name, edge.timestamp_ms, edge.thread],
    )?;
    tx.execute(
        "UPDATE mailboxes SET stale = 0 WHERE name = ?1",
        params![name],
    )?;
    Ok(())
}

/// How many rows the store shows of a mailbox, down to its edge.
fn listed_count(db: &MailStore, kept: &Mailbox) -> Result<usize> {
    let name = kept.name.clone();
    let edge = kept.edge.unwrap_or(Cursor::TOP);
    db.read(move |db| {
        let count: i64 = db.query_row(
            "SELECT count(*) FROM members WHERE mailbox = ?1 AND (timestamp_ms, thread) >= (?2, ?3)",
            params![name, edge.timestamp_ms, edge.thread],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as usize)
    })
}

// ---------------------------------------------------------------- the change feed

/// What a sync changed (`sync`).
#[derive(Default, Debug)]
pub struct Synced {
    /// Threads whose rows changed (kept anew, in every mailbox they belong in).
    pub changed: Vec<String>,
    /// Threads the server no longer has (taken out of the store).
    pub gone: Vec<String>,
    /// Threads that received a new unread message in the inbox (for notifications).
    pub new_unread_inbox: Vec<String>,
    /// The sidebar counts of `count_ids`, when some were asked for and anything changed or
    /// they were due (`listing::counts_due`).
    pub counts: Option<HashMap<String, (u32, u32)>>,
    /// The feed had expired: every kept mailbox's first page was listed afresh, and what
    /// is past it is checked again as it is paged through.
    pub relisted: bool,
}

/// Brings the whole store up to date from the account's change feed: every thread that
/// changed is kept anew and listed in every kept mailbox it belongs in now (moved,
/// labelled, read, starred, archived or trashed elsewhere), and one the server no longer
/// has (or now older than the window) is taken out. However many changed. When the feed
/// has expired, nothing kept is dropped: each kept mailbox's first page is listed afresh
/// and the rest checked as it is paged. Then the store is kept within its window and
/// budget (`MailStore::prune`). `count_ids` are counted for the sidebar when anything
/// changed, or when they are due (`listing::counts_due`). Blocking (network).
pub fn sync(client: &mail::Client, db: &MailStore, count_ids: &[String]) -> Result<Synced> {
    let synced = changes(client, db, count_ids)?;
    db.prune()?;
    Ok(synced)
}

fn changes(client: &mail::Client, db: &MailStore, count_ids: &[String]) -> Result<Synced> {
    let kept = db.read(mailboxes)?;
    // A relist cut short (the check given up, the app quit) goes on where it stopped.
    if let Some(due) = db.value::<RelistDue>(RELIST_DUE)? {
        eprintln!(
            "nimbra: listing kept mailboxes again goes on ({} left)",
            due.names.len()
        );
        return finish_relist(client, db, kept, due, count_ids);
    }
    let Some(point) = db.history()? else {
        if kept.is_empty() {
            return Ok(Synced::default());
        }
        return relist(client, db, kept, count_ids);
    };
    let changes = match client.history(&point) {
        Ok(changes) => changes,
        Err(error) if error.is::<HistoryExpired>() => return relist(client, db, kept, count_ids),
        Err(error) => return Err(error),
    };
    // A thread's id is never a message row's: one that is, is no thread's.
    let threads: Vec<String> = changes
        .threads
        .iter()
        .filter(|id| !mail::is_message_row(id))
        .cloned()
        .collect();
    let rows: Vec<(String, Option<Summary>)> = threads
        .iter()
        .cloned()
        .zip(summaries(client, &threads, false)?)
        .collect();
    // Sent and Drafts name the recipient: their threads' rows that way too, when kept.
    let named: Vec<String> = if kept.iter().any(|m| names_recipient(m.view)) {
        rows.iter()
            .filter_map(|(id, row)| {
                let row = row.as_ref()?;
                row.labels
                    .iter()
                    .any(|l| l == "SENT" || l == "DRAFT")
                    .then(|| id.clone())
            })
            .collect()
    } else {
        Vec::new()
    };
    let recipients: HashMap<String, (String, String)> = named
        .iter()
        .cloned()
        .zip(summaries(client, &named, true)?)
        .filter_map(|(id, row)| row.map(|r| (id, (r.sender, r.sender_address))))
        .collect();
    let mut synced = Synced {
        new_unread_inbox: changes.new_unread_inbox.clone(),
        ..Default::default()
    };
    for (id, row) in &rows {
        match row {
            Some(_) => synced.changed.push(id.clone()),
            None => synced.gone.push(id.clone()),
        }
    }
    // Never in the way of the conversations: when the messages cannot be read, the lists of
    // them keep what they have, and are brought up to date with the next changes.
    let asked = with_messages_due(db, &rows)?;
    let messages = message_rows(client, &kept, &asked).ok();
    let asked: Vec<String> = asked.into_iter().map(|(id, _)| id).collect();
    let latest = changes.latest.clone();
    db.write(move |tx| {
        let all = mailboxes(tx)?;
        let cutoff = cutoff_of(tx)?;
        for (id, row) in rows {
            let named = recipients.get(&id).map(|(n, a)| (n.as_str(), a.as_str()));
            apply(tx, &id, row.as_ref(), named, &all, cutoff)?;
        }
        keep_message_rows(tx, &asked, messages, &all, cutoff)?;
        move_point(tx, &latest)
    })?;
    // When something changed, and once a session (and every `COUNT_EVERY`) when not.
    if !count_ids.is_empty()
        && (!changes.threads.is_empty() || crate::listing::counts_due(client, count_ids))
    {
        synced.counts = Some(client.counts(count_ids));
    }
    Ok(synced)
}

/// A message row as kept: its row, and for Sent and Drafts its recipient's name.
type MessageRow = (Summary, Option<(String, String)>);

/// The message rows of the changed threads (`rows`, `None` when gone), for the mailboxes
/// that list messages one by one, when any is kept: each thread's, `None` when the server
/// no longer has it. Those that Sent and Drafts would list name their recipient too.
/// Nothing (no request) when no such mailbox is kept. Blocking (network).
#[allow(clippy::type_complexity)]
fn message_rows(
    client: &mail::Client,
    kept: &[Mailbox],
    rows: &[(String, Option<Summary>)],
) -> Result<Vec<(String, Option<Vec<MessageRow>>)>> {
    if !kept.iter().any(|m| m.messages) || !client.lists_messages() {
        return Ok(Vec::new());
    }
    // A gone thread's messages are gone too: not asked for.
    let ids: Vec<String> = rows
        .iter()
        .filter(|(_, row)| row.is_some())
        .map(|(id, _)| id.clone())
        .collect();
    let mut fresh: HashMap<String, Option<Vec<Summary>>> = ids
        .iter()
        .cloned()
        .zip(message_rows_of(client, &ids, false)?)
        .collect();
    let named: Vec<String> = if kept.iter().any(|m| m.messages && names_recipient(m.view)) {
        rows.iter()
            .filter(|(_, row)| {
                row.as_ref()
                    .is_some_and(|row| row.labels.iter().any(|l| l == "SENT" || l == "DRAFT"))
            })
            .map(|(id, _)| id.clone())
            .collect()
    } else {
        Vec::new()
    };
    let recipients: HashMap<String, (String, String)> = message_rows_of(client, &named, true)?
        .into_iter()
        .flatten()
        .flatten()
        .map(|row| (row.id, (row.sender, row.sender_address)))
        .collect();
    Ok(rows
        .iter()
        .map(|(id, _)| {
            let found = fresh.remove(id).flatten().map(|rows| {
                rows.into_iter()
                    .map(|row| {
                        let named = recipients.get(&row.id).cloned();
                        (row, named)
                    })
                    .collect()
            });
            (id.clone(), found)
        })
        .collect())
}

/// `Provider::message_rows`, checked to answer each thread asked for.
fn message_rows_of(
    client: &mail::Client,
    ids: &[String],
    recipient: bool,
) -> Result<Vec<Option<Vec<Summary>>>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = client.message_rows(ids, recipient)?;
    anyhow::ensure!(
        rows.len() == ids.len(),
        "message rows for other threads than asked for"
    );
    Ok(rows)
}

/// The changed threads (`rows`), and those whose message rows a sync before could not read
/// (`MESSAGES_DUE`), each as the store has it now (`None` when it no longer does): the
/// threads whose message rows are read now. Blocking (disk).
fn with_messages_due(
    db: &MailStore,
    rows: &[(String, Option<Summary>)],
) -> Result<Vec<(String, Option<Summary>)>> {
    let changed: HashSet<&str> = rows.iter().map(|(id, _)| id.as_str()).collect();
    let due: Vec<String> = db
        .value::<BTreeSet<String>>(MESSAGES_DUE)?
        .unwrap_or_default()
        .into_iter()
        .filter(|id| !changed.contains(id.as_str()))
        .collect();
    let mut asked = rows.to_vec();
    if !due.is_empty() {
        asked.extend(db.read(move |db| {
            due.into_iter()
                .map(|id| Ok((id.clone(), stored_thread(db, &id)?.map(|kept| kept.summary))))
                .collect::<Result<Vec<_>>>()
        })?);
    }
    Ok(asked)
}

/// The most threads due (`MESSAGES_DUE`): a provider that keeps failing never makes every
/// sync read more than these again.
pub(super) const MOST_DUE: usize = if cfg!(test) { 2 } else { 500 };

/// Keeps what `message_rows` read of the threads `asked` (`apply_messages`). When it could
/// not be read (`None`), each list of messages keeps what it has, and those threads are
/// due (`MESSAGES_DUE`): their message rows are read again with the next changes, so one
/// failure never drops a list nor leaves it behind for good.
fn keep_message_rows(
    tx: &Transaction,
    asked: &[String],
    messages: Option<Vec<(String, Option<Vec<MessageRow>>)>>,
    all: &[Mailbox],
    cutoff: Option<i64>,
) -> Result<()> {
    let mut due: BTreeSet<String> = get_value(tx, MESSAGES_DUE)?.unwrap_or_default();
    match messages {
        Some(messages) => {
            for (thread, rows) in messages {
                apply_messages(tx, &thread, rows.as_deref(), all, cutoff)?;
            }
            for id in asked {
                due.remove(id);
            }
        }
        None => {
            due.extend(asked.iter().cloned());
            // Past the most, the rest wait for their threads' next change.
            while due.len() > MOST_DUE {
                due.pop_last();
            }
        }
    }
    if due.is_empty() {
        tx.execute("DELETE FROM state WHERE key = ?1", params![MESSAGES_DUE])?;
    } else {
        set_value(tx, MESSAGES_DUE, &due)?;
    }
    Ok(())
}

/// Keeps a changed thread's message rows as the server has them now, each listed in every
/// kept mailbox of messages it belongs in; those it no longer has, or that are older than
/// what is kept, go. `None`: the thread is gone, and its messages with it.
fn apply_messages(
    tx: &Transaction,
    thread: &str,
    rows: Option<&[MessageRow]>,
    all: &[Mailbox],
    cutoff: Option<i64>,
) -> Result<()> {
    let mut keep = HashSet::new();
    for (summary, named) in rows.into_iter().flatten() {
        if mail::message_row(&summary.id).is_none_or(|(t, _)| t != thread) {
            continue;
        }
        if !in_window(summary, cutoff) {
            past_window_in(tx, summary, all, cutoff)?;
            continue;
        }
        let named = named.as_ref().map(|(n, a)| (n.as_str(), a.as_str()));
        let rowid = put_thread(tx, summary, named)?;
        place(tx, rowid, summary, all)?;
        keep.insert(summary.id.clone());
    }
    delete_messages_of(tx, thread, &keep)
}

/// Keeps a changed thread's row as the server has it now, listed in every kept mailbox it
/// belongs in and in none it does not; or takes it out when it is gone (`None`) or older
/// than what is kept.
fn apply(
    tx: &Transaction,
    id: &str,
    row: Option<&Summary>,
    named: Option<(&str, &str)>,
    all: &[Mailbox],
    cutoff: Option<i64>,
) -> Result<()> {
    match row {
        Some(summary) if in_window(summary, cutoff) => {
            let rowid = put_thread(tx, summary, named)?;
            place(tx, rowid, summary, all)
        }
        Some(summary) => {
            past_window_in(tx, summary, all, cutoff)?;
            delete_thread(tx, id)
        }
        None => delete_thread(tx, id),
    }
}

/// Brings one thread's row up to date from the server now, as `sync` would when the feed
/// names it: kept anew in every kept mailbox it belongs in (and taken out of the others),
/// or taken out of the store when the server no longer has it. For when the server just
/// said a row is out of date (Edit draft on a draft that is gone). Its row now, `None` when
/// gone. Given a message row's id (`mail::message_row_id`), its thread is brought up to
/// date, with its message rows when lists of messages are kept, and the row returned is
/// that message's. Blocking (network).
pub fn recheck(client: &mail::Client, db: &MailStore, row_id: &str) -> Result<Option<Summary>> {
    let thread_id = mail::thread_of_row(row_id);
    if mail::is_message_row(thread_id) {
        anyhow::bail!("unexpected thread id");
    }
    let ids = [thread_id.to_string()];
    let row = summaries(client, &ids, false)?.pop().flatten();
    let kept = db.read(mailboxes)?;
    let checked = [(thread_id.to_string(), row.clone())];
    let messages = message_rows(client, &kept, &checked).ok();
    let message = mail::is_message_row(row_id).then(|| {
        messages
            .iter()
            .flatten()
            .filter_map(|(_, rows)| rows.as_ref())
            .flatten()
            .find(|(summary, _)| summary.id == row_id)
            .map(|(summary, _)| summary.clone())
    });
    let named = match &row {
        Some(row)
            if kept.iter().any(|m| names_recipient(m.view))
                && row.labels.iter().any(|l| l == "SENT" || l == "DRAFT") =>
        {
            summaries(client, &ids, true)?
                .pop()
                .flatten()
                .map(|r| (r.sender, r.sender_address))
        }
        _ => None,
    };
    let (id, kept_row) = (thread_id.to_string(), row.clone());
    db.write(move |tx| {
        let named = named.as_ref().map(|(n, a)| (n.as_str(), a.as_str()));
        let (all, cutoff) = (mailboxes(tx)?, cutoff_of(tx)?);
        apply(tx, &id, kept_row.as_ref(), named, &all, cutoff)?;
        keep_message_rows(tx, std::slice::from_ref(&id), messages, &all, cutoff)
    })?;
    Ok(match message {
        Some(message) => message,
        None => row,
    })
}

/// The feed's point moves on, never back (two syncs at once land in any order), and is
/// not written again where it already is.
fn move_point(tx: &Transaction, latest: &str) -> Result<()> {
    if latest.is_empty() {
        return Ok(());
    }
    let now: Option<String> = get_value(tx, HISTORY)?;
    let newer = match now.as_deref().map(str::parse::<u128>) {
        Some(Ok(now)) => latest.parse::<u128>().is_ok_and(|latest| latest > now),
        _ => now.as_deref() != Some(latest),
    };
    if newer {
        set_value(tx, HISTORY, &latest)?;
    }
    Ok(())
}

/// A relist under way (`RELIST_DUE`).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct RelistDue {
    /// The feed's point from before the first mailbox was listed: kept once all are.
    pub(super) point: String,
    /// The kept mailboxes not listed yet.
    pub(super) names: BTreeSet<String>,
}

/// The feed expired: the point now first, then every kept mailbox's first page afresh,
/// each marked to be checked as it is paged. The point is kept only once all of them
/// were listed. What is still to list is kept as it goes (`RELIST_DUE`), so one cut short
/// goes on where it stopped: on a big account, starting over each time could never end.
fn relist(
    client: &mail::Client,
    db: &MailStore,
    kept: Vec<Mailbox>,
    count_ids: &[String],
) -> Result<Synced> {
    let (_, point) = client.profile()?;
    let due = RelistDue {
        point,
        names: kept.iter().map(|listed| listed.name.clone()).collect(),
    };
    eprintln!(
        "nimbra: the change feed expired; listing {} kept mailboxes again",
        due.names.len()
    );
    let saved = due.clone();
    db.write(move |tx| set_value(tx, RELIST_DUE, &saved))?;
    finish_relist(client, db, kept, due, count_ids)
}

/// Lists the kept mailboxes a relist has still to list (each taken off `RELIST_DUE` as it
/// lands), then keeps its point.
fn finish_relist(
    client: &mail::Client,
    db: &MailStore,
    kept: Vec<Mailbox>,
    due: RelistDue,
    count_ids: &[String],
) -> Result<Synced> {
    for listed in kept.into_iter().filter(|m| due.names.contains(&m.name)) {
        crate::quota::go_on()?;
        relist_mailbox(client, db, listed)?;
    }
    let point = due.point;
    db.write(move |tx| {
        set_value(tx, HISTORY, &point)?;
        tx.execute("DELETE FROM state WHERE key = ?1", params![RELIST_DUE])?;
        Ok(())
    })?;
    Ok(Synced {
        relisted: true,
        counts: (!count_ids.is_empty()).then(|| client.counts(count_ids)),
        ..Default::default()
    })
}

/// Lists a kept mailbox's first page afresh: its rows as the server has them now, and
/// those the store had there that the server no longer lists taken out (`reconcile`); the
/// rest is checked again as it is paged through.
fn relist_mailbox(client: &mail::Client, db: &MailStore, listed: Mailbox) -> Result<()> {
    let (threads, next) = list(
        client,
        listed.messages,
        listed.view,
        listed.label_id.as_deref(),
        FETCH,
        None,
    )?;
    db.write(move |tx| {
        tx.execute(
            "UPDATE mailboxes SET stale = 1 WHERE name = ?1",
            params![listed.name],
        )?;
        // Listed: off a relist's list, with its page.
        if let Some(mut due) = get_value::<RelistDue>(tx, RELIST_DUE)?
            && due.names.remove(&listed.name)
        {
            set_value(tx, RELIST_DUE, &due)?;
        }
        let cutoff = cutoff_of(tx)?;
        land(
            tx,
            &listed.name,
            listed.view,
            &threads,
            None,
            next.as_deref(),
            cutoff,
            true,
        )?;
        Ok(())
    })
}

/// Checks a kept mailbox against the server, for when the user reloads it: its first page
/// is listed afresh (`relist_mailbox`), so a row the store has wrong (a change the feed
/// never named) is put right. Whether the store keeps it. Blocking (network).
pub fn relist_kept(
    client: &mail::Client,
    db: &MailStore,
    view: View,
    label_id: Option<&str>,
    messages: bool,
) -> Result<bool> {
    let Some(name) = stored_name_of(view, label_id, messages) else {
        return Ok(false);
    };
    let Some(kept) = db.read(move |db| mailbox(db, &name))? else {
        return Ok(false);
    };
    relist_mailbox(client, db, kept)?;
    Ok(true)
}

/// Each thread's row now, in the order of `ids`, `None` for one the server no longer has:
/// in batches for Gmail (`Provider::summaries`).
fn summaries(
    client: &mail::Client,
    ids: &[String],
    recipient: bool,
) -> Result<Vec<Option<Summary>>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = client.summaries(ids, recipient)?;
    anyhow::ensure!(
        rows.len() == ids.len(),
        "rows for other threads than asked for"
    );
    Ok(rows)
}

/// Whether threads have files attached and invitations, for rows shown that do not say
/// (`Provider::attachment_flags`: `ids` a run of `view`'s rows in their listed order, the
/// newest dated `newest_ms`), kept in the store for those it keeps. Each `None` when not
/// known. Apart from the rows, so a page never waits for it: an app asks once they are
/// shown, in the background. Blocking (network for Gmail, then disk).
pub fn attachment_flags(
    client: &mail::Client,
    db: Option<&MailStore>,
    view: View,
    label_id: Option<&str>,
    ids: &[String],
    newest_ms: i64,
) -> Result<Vec<mail::Attached>> {
    let flags = client.attachment_flags(view, label_id, ids, newest_ms)?;
    if let Some(db) = db {
        let known: Vec<(String, mail::Attached)> = ids
            .iter()
            .zip(&flags)
            .filter(|(_, found)| **found != mail::Attached::default())
            .map(|(id, found)| (id.clone(), *found))
            .collect();
        db.keep_attachment_flags(known)?;
    }
    Ok(flags)
}
