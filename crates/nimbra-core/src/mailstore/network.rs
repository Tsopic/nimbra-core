//! The store and the server together: paging that reads the store first and asks the
//! server only past it, and the change feed applied to every kept mailbox. Nothing older
//! than the window (`Window`) is kept: past it, pages come from the server alone. Blocking
//! (network): call it from a background thread.

use std::collections::{HashMap, HashSet};

use anyhow::{Context as _, Result};
use rusqlite::{Transaction, params};

use super::{
    Cursor, HISTORY, MailStore, Mailbox, PAST_WINDOW, add_mailbox, cutoff_of, delete_thread,
    get_value, in_window, mailbox, mailboxes, names_recipient, place, put_thread, set_edge,
    set_value, stored_name, stored_thread,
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
    let _foreground = super::foreground();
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
        PageSource::Initial(&snapshot.history_id),
    )?;
    Ok(Some((snapshot, page)))
}

/// A page of a mailbox: from the store, and from the server only for what is past what
/// the store has of it (kept as it comes, with where the page after starts, so it pages on
/// after a relaunch). Past the window, pages come from the server and are not kept. A
/// mailbox the store does not keep (a search, Snoozed, every account's) comes from the
/// server alone, `cursor` being the server's page token. A mailbox listed before comes
/// from the store: `sync` brings it up to date. Blocking (network, unless the store has
/// the whole page).
pub fn page(
    client: &mail::Client,
    db: &MailStore,
    view: View,
    label_id: Option<&str>,
    cursor: Option<&str>,
    count: usize,
) -> Result<Page> {
    let _foreground = super::foreground();
    page_at(client, db, view, label_id, cursor, count, PageSource::Full)
}

/// List rows only. Message bodies stay on disk until a conversation is opened.
pub fn summary_page(
    client: &mail::Client,
    db: &MailStore,
    view: View,
    label_id: Option<&str>,
    cursor: Option<&str>,
    count: usize,
) -> Result<Page> {
    let _foreground = super::foreground();
    page_at(
        client,
        db,
        view,
        label_id,
        cursor,
        count,
        PageSource::Summary,
    )
}

enum PageSource<'a> {
    Full,
    Summary,
    Initial(&'a str),
}

fn page_at(
    client: &mail::Client,
    db: &MailStore,
    view: View,
    label_id: Option<&str>,
    cursor: Option<&str>,
    count: usize,
    source: PageSource<'_>,
) -> Result<Page> {
    let (initial_state, mode) = match source {
        PageSource::Full => (None, super::PageRead::Full),
        PageSource::Summary => (None, super::PageRead::Summary),
        PageSource::Initial(point) => (Some(point), super::PageRead::Full),
    };
    let count = count.clamp(1, 500);
    let Some(name) = stored_name(view, label_id) else {
        let (threads, next) = client.threads_page(view, label_id, count, cursor)?;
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
        let stored = db.read_page(view, label_id, cursor, count, mode)?;
        if !stored.at_edge || stored.end || pages >= MOST_PAGES {
            return Ok(Page {
                more: !stored.end,
                rows: stored.rows,
                cursor: stored.cursor,
                fetched,
            });
        }
        // A budget eviction can leave a gap before older, protected rows. Do
        // not extend and immediately evict the same page on every scroll.
        if db.budget_full()? {
            let prefix = {
                let name = name.clone();
                db.read(move |db| {
                    let Some(kept) = mailbox(db, &name)? else {
                        return Ok(0);
                    };
                    let (floor, _) = super::shown_down_to(db, &kept)?;
                    count_prefix(db, &name, floor)
                })?
            };
            let remote = || -> Result<Page> {
                let token = if prefix == 0 {
                    None
                } else {
                    let Some(next) = client.page_after(view, label_id, prefix)? else {
                        return Ok(Page {
                            rows: stored.rows.clone(),
                            fetched: true,
                            ..Default::default()
                        });
                    };
                    Some(next)
                };
                past_window(
                    client,
                    db,
                    &name,
                    view,
                    label_id,
                    token.as_deref(),
                    stored.rows.clone(),
                    count,
                )
            };
            return match remote() {
                Err(_) if !stored.rows.is_empty() => Ok(Page {
                    more: true,
                    rows: stored.rows,
                    cursor: stored.cursor,
                    fetched,
                }),
                other => other,
            };
        }
        match extend(client, db, &name, view, label_id, FETCH, initial_state) {
            Ok(Extended::More | Extended::End) => {}
            Ok(Extended::AtWindow(token)) => {
                // What the store has now (the page just kept), then the server's past it.
                let stored = db.read_page(view, label_id, cursor, count, mode)?;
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
/// lists already. Nothing is kept.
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
        db.read(move |db| {
            let Some(kept) = mailbox(db, &name)? else {
                return Ok(HashSet::new());
            };
            let (floor, _) = super::shown_down_to(db, &kept)?;
            let mut statement = db.prepare_cached(
                "SELECT t.id FROM members m JOIN threads t ON t.rowid = m.thread
                 WHERE m.mailbox = ?1 AND (m.timestamp_ms,m.thread) >= (?2,?3)",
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
        let (threads, next) = client.threads_page(view, label_id, count, token.as_deref())?;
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
            // Kept before page tokens were (imported): where the page after them is.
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
    let (threads, next) = client.threads_page(view, label_id, size, token.as_deref())?;
    let name = name.to_string();
    let label_id = label_id.map(String::from);
    db.write(move |tx| {
        // A shorter retention window may have been committed while the
        // server answered. Apply the current cutoff before keeping any rows.
        let cutoff = cutoff_of(tx)?;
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
    for summary in threads {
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
    db.read(move |db| count_prefix(db, &name, edge))
}

fn count_prefix(db: &rusqlite::Connection, name: &str, edge: Cursor) -> Result<usize> {
    let count: i64 = db.query_row(
        "SELECT count(*) FROM members WHERE mailbox = ?1 AND (timestamp_ms, thread) >= (?2, ?3)",
        params![name, edge.timestamp_ms, edge.thread],
        |r| r.get(0),
    )?;
    Ok(count.max(0) as usize)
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

/// A short-lived handoff from the notification watcher to one mailbox refresh.
/// The weak reference identifies the connection without keeping it signed in.
pub struct Observed {
    client: std::sync::Weak<mail::Client>,
    start: String,
    writes: u64,
    at: std::time::Instant,
    changes: mail::Changes,
    rows: Vec<Option<Summary>>,
    recipients: HashMap<String, (String, String)>,
    counts: HashMap<String, (u32, u32)>,
    counted: Vec<String>,
}

impl Observed {
    /// Only the bounded set of notification candidates, in memory.
    pub fn arrivals(&self) -> HashMap<String, Summary> {
        self.rows
            .iter()
            .flatten()
            .filter(|row| {
                self.changes.new_unread_inbox.contains(&row.id)
                    || self.changes.new_unread_elsewhere.contains(&row.id)
            })
            .take(64)
            .map(|row| (row.id.clone(), row.clone()))
            .collect()
    }
    pub fn counts(&self) -> &HashMap<String, (u32, u32)> {
        &self.counts
    }

    fn current(&self, client: &mail::Client, point: &str) -> bool {
        self.start == point
            && std::ptr::addr_eq(self.client.as_ptr(), client)
            && self.writes == client.writes()
            && self.at.elapsed() < std::time::Duration::from_secs(3)
    }
}

/// Read the notification feed. A small JMAP change can also serve the store and
/// notifications. On any incomplete read, leave the regular sync path intact.
pub fn observe(
    client: &std::sync::Arc<mail::Client>,
    start: &str,
    count_ids: &[String],
) -> Result<(mail::Changes, Option<Observed>)> {
    let writes = client.writes();
    let changes = client.history(start)?;
    if client.as_jmap().is_none() || changes.threads.is_empty() || changes.threads.len() > 64 {
        return Ok((changes, None));
    }
    let mut recipients = HashMap::new();
    let counts = client.counts(count_ids);
    let Ok(rows) = client.sync_summaries(&changes.threads, &mut recipients) else {
        return Ok((changes, None));
    };
    if rows.len() != changes.threads.len() || client.writes() != writes {
        return Ok((changes, None));
    }
    let read = Observed {
        client: std::sync::Arc::downgrade(client),
        start: start.into(),
        writes,
        at: std::time::Instant::now(),
        changes: changes.clone(),
        rows,
        recipients,
        counts,
        counted: count_ids.to_vec(),
    };
    Ok((changes, Some(read)))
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
    sync_observed(client, db, count_ids, None)
}

/// As `sync`, reusing the watcher's read only at exactly the store's checkpoint.
/// A different account, intervening write or delayed refresh falls back to the feed.
pub fn sync_observed(
    client: &mail::Client,
    db: &MailStore,
    count_ids: &[String],
    observed: Option<Observed>,
) -> Result<Synced> {
    let _foreground = super::foreground();
    let synced = changes(client, db, count_ids, observed, true)?;
    db.prune()?;
    Ok(synced)
}

fn changes(
    client: &mail::Client,
    db: &MailStore,
    count_ids: &[String],
    observed: Option<Observed>,
    retry: bool,
) -> Result<Synced> {
    let kept = db.read(mailboxes)?;
    let Some(point) = db.history()? else {
        if kept.is_empty() {
            return Ok(Synced::default());
        }
        return relist(client, db, kept, count_ids);
    };
    let mut ready_counts = None;
    let (changes, summaries, recipients) =
        if let Some(read) = observed.filter(|r| r.current(client, &point)) {
            if read.counted == count_ids && !read.counts.is_empty() {
                ready_counts = Some(read.counts);
            }
            (read.changes, read.rows, read.recipients)
        } else {
            let changes = match client.history(&point) {
                Ok(changes) => changes,
                Err(error) if error.is::<HistoryExpired>() => {
                    return relist(client, db, kept, count_ids);
                }
                Err(error) => return Err(error),
            };
            let mut recipients = HashMap::new();
            let ids = &changes.threads;
            let summaries = if !ids.is_empty() && kept.iter().any(|m| names_recipient(m.view)) {
                client.sync_summaries(ids, &mut recipients)?
            } else {
                summaries(client, ids, false)?
            };
            (changes, summaries, recipients)
        };
    let ids = &changes.threads;
    anyhow::ensure!(summaries.len() == ids.len(), "incomplete sync response");
    let rows: Vec<_> = ids.iter().cloned().zip(summaries).collect();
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
    let latest = changes.latest.clone();
    if !rows.is_empty() || latest != point {
        let applied = db.write(move |tx| {
            if get_value::<String>(tx, HISTORY)?.as_deref() != Some(&point) {
                return Ok(false);
            }
            let all = mailboxes(tx)?;
            let cutoff = cutoff_of(tx)?;
            for (id, row) in rows {
                let named = recipients.get(&id).map(|(n, a)| (n.as_str(), a.as_str()));
                apply(tx, &id, row.as_ref(), named, &all, cutoff)?;
            }
            move_point(tx, &latest)?;
            Ok(true)
        })?;
        if !applied && retry {
            return self::changes(client, db, count_ids, None, false);
        }
        // Two other checks already advanced the store. Read their page and
        // leave this stale response (including its counts) out of the result.
        if !applied {
            return Ok(Synced::default());
        }
    }
    // When something changed, and once a session (and every `COUNT_EVERY`) when not.
    if !count_ids.is_empty()
        && (!changes.threads.is_empty() || crate::listing::counts_due(client, count_ids))
    {
        synced.counts = Some(ready_counts.unwrap_or_else(|| client.counts(count_ids)));
    }
    Ok(synced)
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
        _ => delete_thread(tx, id),
    }
}

/// Brings one thread's row up to date from the server now, as `sync` would when the feed
/// names it: kept anew in every kept mailbox it belongs in (and taken out of the others),
/// or taken out of the store when the server no longer has it. For when the server just
/// said a row is out of date (Edit draft on a draft that is gone). Its row now, `None` when
/// gone. Blocking (network).
pub fn recheck(client: &mail::Client, db: &MailStore, thread_id: &str) -> Result<Option<Summary>> {
    let _foreground = super::foreground();
    let ids = [thread_id.to_string()];
    let row = summaries(client, &ids, false)?.pop().flatten();
    let kept = db.read(mailboxes)?;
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
        apply(
            tx,
            &id,
            kept_row.as_ref(),
            named,
            &mailboxes(tx)?,
            cutoff_of(tx)?,
        )
    })?;
    Ok(row)
}

/// The feed's point moves on, never back (two syncs at once land in any order).
fn move_point(tx: &Transaction, latest: &str) -> Result<()> {
    if latest.is_empty() {
        return Ok(());
    }
    let now: Option<String> = get_value(tx, HISTORY)?;
    let newer = match now.as_deref().map(str::parse::<u128>) {
        Some(Ok(now)) => latest.parse::<u128>().is_ok_and(|latest| latest >= now),
        _ => true,
    };
    if newer {
        set_value(tx, HISTORY, &latest)?;
    }
    Ok(())
}

/// The feed expired: the point now first, then every kept mailbox's first page afresh,
/// each marked to be checked as it is paged. The point is kept only once all of them
/// were listed, so a failure lists them again next time.
fn relist(
    client: &mail::Client,
    db: &MailStore,
    kept: Vec<Mailbox>,
    count_ids: &[String],
) -> Result<Synced> {
    let (_, point) = client.profile()?;
    for listed in kept {
        let (threads, next) =
            client.threads_page(listed.view, listed.label_id.as_deref(), FETCH, None)?;
        db.write(move |tx| {
            tx.execute(
                "UPDATE mailboxes SET stale = 1 WHERE name = ?1",
                params![listed.name],
            )?;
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
        })?;
    }
    db.write(move |tx| set_value(tx, HISTORY, &point))?;
    Ok(Synced {
        relisted: true,
        counts: (!count_ids.is_empty()).then(|| client.counts(count_ids)),
        ..Default::default()
    })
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

/// Whether threads have files attached, for rows shown that do not say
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
) -> Result<Vec<Option<bool>>> {
    let _foreground = super::foreground();
    let flags = client.attachment_flags(view, label_id, ids, newest_ms)?;
    if let Some(db) = db {
        let known: Vec<(String, bool)> = ids
            .iter()
            .zip(&flags)
            .filter_map(|(id, has)| has.map(|has| (id.clone(), has)))
            .collect();
        db.keep_attachment_flags(known)?;
    }
    Ok(flags)
}
