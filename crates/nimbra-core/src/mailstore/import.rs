//! The first open of an account's mail database: what the record store kept of each
//! mailbox (`view-*` and `label-*`, the newest 300 rows, the newest 100 with their
//! messages) comes in, so nothing is downloaded again. The records stay where they are
//! (the apps still read them until they move to this store), as do the outbox, the
//! snoozes, the messages being sent, `meta`, the Gmail row cache and the IMAP index.

use anyhow::Result;
use rusqlite::params;

use super::{
    Content, Cursor, HISTORY, MailStore, add_mailbox, cutoff_of, get_value, in_window, mailboxes,
    names_recipient, place, put_content, put_thread, set_edge, set_value, stored_name,
    stored_thread,
};
use crate::listing::{self, Meta, Row};
use crate::mail::{Summary, View};
use crate::store::Store;

/// The state key that says the records came in.
const IMPORTED: &str = "imported";

/// A kept mailbox's record name, back to its view and label.
fn view_of(record: &str) -> Option<(View, Option<String>)> {
    if let Some(number) = record.strip_prefix("view-") {
        let number: usize = number.parse().ok()?;
        let view = View::from_number(number);
        // `from_number` reads what it does not know as the Inbox.
        return (view.number() == number).then_some((view, None));
    }
    let id = record.strip_prefix("label-")?;
    (!id.is_empty()).then(|| (View::Label(0), Some(id.to_string())))
}

fn summary_of(row: &Row) -> Option<Summary> {
    Some(Summary {
        id: row.id.clone()?,
        sender: row.sender.clone(),
        sender_address: row.sender_address.clone(),
        brand_domain: row.brand_domain.clone(),
        authenticity: row.authenticity,
        subject: row.subject.clone(),
        snippet: row.snippet.clone(),
        timestamp_ms: row.timestamp_ms,
        message_count: row
            .thread
            .as_deref()
            .and_then(|n| n.parse().ok())
            .unwrap_or(1),
        unread: row.unread,
        starred: row.starred,
        labels: row.labels.clone(),
        // Rows kept no labels per message: the thread's stand in, until it changes.
        message_labels: vec![row.labels.clone()],
        senders: vec![row.sender_address.to_lowercase()],
        message_ids: Vec::new(),
        has_attachments: row.has_attachments,
        has_invite: row.has_invite,
        people: Vec::new(),
        shapes: Vec::new(),
    })
}

/// Brings the old mailbox records in, once. Blocking (disk).
pub(super) fn once(store: &Store, db: &MailStore) -> Result<()> {
    if db.value::<bool>(IMPORTED)?.unwrap_or(false) {
        return Ok(());
    }
    let mut kept: Vec<(String, View, Option<String>, Vec<Row>)> = Vec::new();
    for record in store
        .names("view-")
        .into_iter()
        .chain(store.names("label-"))
    {
        let Some((view, label_id)) = view_of(&record) else {
            continue;
        };
        if stored_name(view, label_id.as_deref()).as_deref() != Some(record.as_str()) {
            continue;
        }
        let rows: Vec<Row> = store.load(&record).unwrap_or_default();
        kept.push((record, view, label_id, rows));
    }
    // Sent and Drafts name recipients: the other mailboxes' rows first, so the sender
    // they keep is the sender's.
    kept.sort_by_key(|(_, view, _, _)| names_recipient(*view));
    // The feed's point every mailbox followed: the oldest of theirs.
    let meta: Meta = store.load(listing::META).unwrap_or_default();
    let point = meta
        .current()
        .synced_to
        .values()
        .filter_map(|p| p.parse::<u128>().ok())
        .min();
    db.write(move |tx| {
        if get_value::<bool>(tx, IMPORTED)?.unwrap_or(false) {
            return Ok(());
        }
        for (record, view, label_id, _) in &kept {
            add_mailbox(tx, record, *view, label_id.as_deref())?;
        }
        let all = mailboxes(tx)?;
        // What is older than the window is not kept.
        let cutoff = cutoff_of(tx)?;
        for (record, view, _, rows) in &kept {
            let mut edge: Option<Cursor> = None;
            for row in rows {
                let Some(summary) = summary_of(row).filter(|s| in_window(s, cutoff)) else {
                    continue;
                };
                let rowid = if names_recipient(*view) {
                    let named = Some((summary.sender.as_str(), summary.sender_address.as_str()));
                    match stored_thread(tx, &summary.id)? {
                        Some(known) => {
                            let mut summary = summary.clone();
                            summary.sender = known.summary.sender;
                            summary.sender_address = known.summary.sender_address;
                            summary.brand_domain = known.summary.brand_domain;
                            summary.authenticity = known.summary.authenticity;
                            put_thread(tx, &summary, named)?
                        }
                        None => put_thread(tx, &summary, named)?,
                    }
                } else {
                    put_thread(tx, &summary, None)?
                };
                place(tx, rowid, &summary, &all)?;
                tx.execute(
                    "INSERT OR IGNORE INTO members (mailbox, thread, timestamp_ms)
                     VALUES (?1, ?2, ?3)",
                    params![record, rowid, summary.timestamp_ms],
                )?;
                if row.loaded && !names_recipient(*view) {
                    put_content(tx, &summary.id, &Content::of(row), row.html.as_deref())?;
                }
                let at = Cursor {
                    timestamp_ms: summary.timestamp_ms,
                    thread: rowid,
                };
                edge = Some(edge.map_or(at, |edge| edge.min(at)));
            }
            // No page token was kept: the page after is found when it is paged to.
            set_edge(tx, record, edge, None, false, false)?;
        }
        if let Some(point) = point
            && get_value::<String>(tx, HISTORY)?.is_none()
        {
            set_value(tx, HISTORY, &point.to_string())?;
        }
        set_value(tx, IMPORTED, &true)
    })
}
