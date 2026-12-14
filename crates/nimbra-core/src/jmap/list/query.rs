//! Bounded, account-local first-page query state. A delta never becomes a page until
//! its state, ids, positions and total have all been checked.
//!
//! A first page is kept with its rows and the `Email` state they were read at. Asked for
//! again, one request carries `Email/queryChanges` (who is on the page now), `Email/changes`
//! (which messages changed since the rows were read) and the threads of what both name.
//! Only threads that are new to the page or that hold a changed message are read again,
//! in a second request, so no row keeps an old flag, label or message count; when nothing
//! touched the page it is one request. Anything the delta cannot vouch for (a stale state,
//! more changes than one answer, a mailbox layout that changed) reads the page afresh.
use std::collections::HashSet;

use super::*;

/// Most query or message changes asked for in a delta.
const CHANGES: usize = 1000;
/// First pages kept per account.
const PAGES_KEPT: usize = 16;

#[derive(Default)]
pub(in crate::jmap) struct QueryPages {
    pages: HashMap<String, Cached>,
}
#[derive(Clone)]
struct Cached {
    state: String,
    ids: Vec<String>,
    total: usize,
    rows: Option<Rows>,
}

/// A first page's rows as read, and what is needed to know when one is out of date.
#[derive(Clone)]
pub(super) struct Rows {
    /// The `Email` state the rows were read at, or one before it.
    email_state: String,
    /// The mailboxes' ids and roles, in order: what labels are made from.
    layout: Vec<(String, Option<String>)>,
    /// Each row by its thread.
    rows: HashMap<String, Summary>,
    /// Every known message of the page's threads (and each query id) to its thread.
    thread_of: HashMap<String, String>,
}

impl Rows {
    /// `ids` are the query's ids kept with them, the one past the page too.
    pub(super) fn new(
        email_state: &str,
        mailboxes: &Mailboxes,
        rows: &[Summary],
        ids: &[String],
        thread_of: HashMap<String, String>,
    ) -> Option<Rows> {
        state(&json!(email_state))?;
        let threads: HashSet<&str> = rows.iter().map(|r| r.id.as_str()).collect();
        let thread_of = thread_of
            .into_iter()
            .filter(|(e, t)| threads.contains(t.as_str()) || ids.contains(e))
            .collect();
        Some(Rows {
            email_state: email_state.to_string(),
            layout: layout(mailboxes),
            rows: rows.iter().map(|r| (r.id.clone(), r.clone())).collect(),
            thread_of,
        })
    }
}

fn layout(mailboxes: &Mailboxes) -> Vec<(String, Option<String>)> {
    mailboxes
        .all
        .iter()
        .map(|m| (m.id.clone(), m.role.clone()))
        .collect()
}

pub(super) fn token(id: &str, position: usize) -> String {
    format!("a1:{position}:{id}")
}
pub(super) fn cursor(page: Option<&str>) -> Result<(usize, Option<&str>)> {
    match page {
        None => Ok((0, None)),
        Some(value) => {
            if let Some(value) = value.strip_prefix("a1:") {
                let (position, id) = value.split_once(':').context("unexpected page token")?;
                checked(id, "page anchor")?;
                Ok((position.parse().context("unexpected page token")?, Some(id)))
            } else {
                Ok((value.parse().context("unexpected page token")?, None))
            }
        }
    }
}
fn key(filter: &Value, limit: usize) -> String {
    format!("{limit}:{filter}")
}
pub(super) fn strict_ids(value: &Value) -> Option<Vec<String>> {
    let mut ids = Vec::new();
    for value in value.as_array()? {
        let id = value.as_str()?;
        if !super::super::is_id(id) || ids.iter().any(|i| i == id) {
            return None;
        }
        ids.push(id.to_string());
    }
    Some(ids)
}
pub(super) fn number(value: &Value) -> Option<usize> {
    usize::try_from(value.as_u64()?).ok()
}
fn state(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| !s.is_empty() && s.len() <= 4096)
}

/// Apply RFC 8620 removals first, then additions at their final indices. When every
/// result is cached, an unknown removal or a gap means the delta does not fit. When only a
/// prefix is, those lie past it and leave it as it is; a prefix that comes out shorter
/// than a page cannot be made whole without guessing.
fn apply(old: &Cached, answer: &Value, limit: usize) -> Option<Cached> {
    if state(&answer["oldQueryState"])? != old.state
        || answer["hasMoreChanges"].as_bool() == Some(true)
    {
        return None;
    }
    let next = state(&answer["newQueryState"])?;
    let total = number(&answer["total"])?;
    let removed = strict_ids(&answer["removed"])?;
    let partial = old.total > old.ids.len();
    let mut ids = old.ids.clone();
    for id in removed {
        match ids.iter().position(|i| *i == id) {
            Some(index) => {
                ids.remove(index);
            }
            None if partial => {}
            None => return None,
        }
    }
    let mut previous = None;
    for added in answer["added"].as_array()? {
        let index = number(&added["index"])?;
        let id = added["id"].as_str()?;
        if !super::super::is_id(id)
            || ids.iter().any(|i| i == id)
            || previous.is_some_and(|p| index <= p)
        {
            return None;
        }
        previous = Some(index);
        if index > ids.len() {
            if partial {
                continue;
            }
            return None;
        }
        ids.insert(index, id.to_string());
    }
    // upToId deltas can omit the tail; never guess replacement ids after removals.
    if total < ids.len() || (!partial && total != ids.len()) {
        return None;
    }
    let needed = total.min(limit + 1);
    if ids.len() < needed || (total <= limit && ids.len() != total) {
        return None;
    }
    ids.truncate(needed);
    Some(Cached {
        state: next.to_string(),
        ids,
        total,
        rows: None,
    })
}

impl Client {
    /// The first page from the one kept, brought up to date (see the module docs). `None`
    /// when there is none or the delta cannot vouch for it: then read it afresh. Blocking
    /// (network: one request, two when a thread on the page changed).
    pub(super) fn page_delta(
        &self,
        view: View,
        filter: &Value,
        limit: usize,
        mailboxes: &Mailboxes,
    ) -> Option<(Vec<Summary>, Option<String>)> {
        let key = key(filter, limit);
        // Taken out, so no lock is held over the network; a page read meanwhile is kept
        // by whichever finishes last.
        let old = self.query_pages.lock().unwrap().pages.remove(&key)?;
        let kept = old.rows.as_ref()?;
        if kept.layout != layout(mailboxes) {
            return None;
        }
        let session = self.session().ok()?;
        let account = session.account_id.clone();
        let most = CHANGES.min(session.limits.get.max(1));
        let mut batch = Batch::new();
        let mut args = json!({ "accountId": account, "filter": filter, "sort": newest_first(),
            "collapseThreads": true, "sinceQueryState": old.state, "maxChanges": most,
            "calculateTotal": true });
        if old.total > old.ids.len() {
            args["upToId"] = json!(old.ids.last()?);
        }
        let query = batch.add("Email/queryChanges", args);
        let changes = batch.add(
            "Email/changes",
            json!({ "accountId": account, "sinceState": kept.email_state, "maxChanges": most }),
        );
        let added = batch.add(
            "Email/get",
            json!({ "accountId": account,
                "#ids": back(&query, "Email/queryChanges", "/added/*/id"),
                "properties": ["id", "threadId"] }),
        );
        let created = batch.add(
            "Email/get",
            json!({ "accountId": account, "#ids": back(&changes, "Email/changes", "/created"),
                "properties": ["id", "threadId"] }),
        );
        let answers = self.call(&batch).ok()?;
        let answer = answers.of(&query, "Email/queryChanges").ok()?;
        if answer["accountId"].as_str()? != account {
            return None;
        }
        let updated = apply(&old, answer, limit)?;
        let changed = answers.of(&changes, "Email/changes").ok()?;
        if changed["accountId"].as_str()? != account
            || changed["hasMoreChanges"].as_bool() != Some(false)
            || state(&changed["oldState"])? != kept.email_state
        {
            return None;
        }
        let email_state = state(&changed["newState"])?.to_string();
        let mut thread_of = kept.thread_of.clone();
        for call in [&added, &created] {
            for email in emails_in(answers.of(call, "Email/get").ok()?) {
                thread_of.insert(email.id, email.thread_id);
            }
        }
        let selected = &updated.ids[..updated.ids.len().min(limit)];
        let mut order: Vec<String> = Vec::new();
        for id in selected {
            let thread = thread_of.get(id)?;
            if !order.contains(thread) {
                order.push(thread.clone());
            }
        }
        // A thread is read again when it is new to the page, was just added to the query,
        // or holds a message made, changed or destroyed since its row was read.
        let mut touched: HashSet<&str> = HashSet::new();
        for kind in ["created", "updated", "destroyed"] {
            for id in changed[kind].as_array()?.iter() {
                if let Some(thread) = thread_of.get(id.as_str()?) {
                    touched.insert(thread);
                }
            }
        }
        for added in answer["added"].as_array().into_iter().flatten() {
            if let Some(thread) = added["id"].as_str().and_then(|id| thread_of.get(id)) {
                touched.insert(thread);
            }
        }
        let dirty: Vec<String> = order
            .iter()
            .filter(|t| !kept.rows.contains_key(*t) || touched.contains(t.as_str()))
            .cloned()
            .collect();
        let mut by_thread = kept.rows.clone();
        if !dirty.is_empty() {
            let found = self.threads_emails(&dirty, ROW).ok()?;
            let recipient = matches!(view.base(), View::Sent | View::Drafts);
            let receiver = self.receiver();
            for thread in &dirty {
                by_thread.remove(thread);
                if let Some(emails) = found.get(thread).filter(|e| !e.is_empty()) {
                    for email in emails {
                        thread_of.insert(email.id.clone(), thread.clone());
                    }
                    let fresh = row(thread, emails, recipient, mailboxes, &receiver);
                    by_thread.insert(thread.clone(), fresh);
                }
            }
        }
        let mut rows: Vec<Summary> = order
            .iter()
            .filter_map(|t| by_thread.get(t).cloned())
            .collect();
        if view.base() == View::Search && !dirty.is_empty() {
            let ids: Vec<String> = selected
                .iter()
                .filter(|id| thread_of.get(*id).is_some_and(|t| dirty.contains(t)))
                .cloned()
                .collect();
            self.search_snippets(filter, &ids, &thread_of, &mut rows);
        }
        let next = (updated.ids.len() > limit).then(|| token(&updated.ids[limit - 1], limit));
        let rows_kept = Rows::new(&email_state, mailboxes, &rows, &updated.ids, thread_of);
        let mut pages = self.query_pages.lock().unwrap();
        if pages.pages.len() >= PAGES_KEPT {
            pages.pages.clear();
        }
        pages.pages.insert(
            key,
            Cached {
                rows: rows_kept,
                ..updated
            },
        );
        Some((rows, next))
    }

    /// Keeps a first page's query answer, with its rows when they can be vouched for.
    pub(super) fn remember_query(
        &self,
        filter: &Value,
        limit: usize,
        answer: &Value,
        rows: Option<Rows>,
    ) {
        if let Ok(account) = self.account_id() {
            remember(
                &mut self.query_pages.lock().unwrap(),
                filter,
                limit,
                answer,
                &account,
                rows,
            );
        }
    }

    pub(super) fn search_snippets(
        &self,
        filter: &Value,
        ids: &[String],
        threads: &HashMap<String, String>,
        rows: &mut [Summary],
    ) {
        let Ok(session) = self.session() else {
            return;
        };
        for chunk in ids.chunks(session.limits.get.clamp(1, 100)) {
            let Ok(answer) = self.call_one(
                "SearchSnippet/get",
                json!({"accountId":session.account_id,
                "filter":filter, "emailIds":chunk}),
            ) else {
                return;
            };
            apply_snippets(&answer, chunk, threads, rows);
        }
    }
}

/// A `SearchSnippet/get` answer's highlighted previews in place of the rows' own, for the
/// messages asked about only.
pub(super) fn apply_snippets(
    answer: &Value,
    ids: &[String],
    threads: &HashMap<String, String>,
    rows: &mut [Summary],
) {
    for snippet in answer["list"]
        .as_array()
        .into_iter()
        .flatten()
        .take(ids.len())
    {
        let Some(id) = snippet["emailId"]
            .as_str()
            .filter(|id| ids.iter().any(|i| i == id))
        else {
            continue;
        };
        let Some(thread) = threads.get(id) else {
            continue;
        };
        let Some(row) = rows.iter_mut().find(|row| row.id == *thread) else {
            continue;
        };
        if let Some(preview) = snippet["preview"]
            .as_str()
            .and_then(plain_snippet)
            .filter(|s| !s.is_empty())
        {
            row.snippet = preview;
        }
    }
}

fn remember(
    pages: &mut QueryPages,
    filter: &Value,
    limit: usize,
    answer: &Value,
    account: &str,
    rows: Option<Rows>,
) {
    pages.pages.remove(&key(filter, limit));
    if answer["canCalculateChanges"].as_bool() == Some(true)
        && number(&answer["position"]) == Some(0)
        && let (Some(state), Some(total), Some(ids)) = (
            state(&answer["queryState"]),
            number(&answer["total"]),
            strict_ids(&answer["ids"]),
        )
        && ids.len() == total.min(limit + 1)
        && answer["accountId"].as_str() == Some(account)
    {
        if pages.pages.len() >= PAGES_KEPT {
            pages.pages.clear();
        }
        pages.pages.insert(
            key(filter, limit),
            Cached {
                state: state.to_string(),
                ids,
                total,
                rows,
            },
        );
    }
}

fn plain_snippet(html: &str) -> Option<String> {
    // Snippets contain server-provided HTML highlighting. Parse as inert text, never
    // hand markup to a renderer, and bound both parsing work and displayed text.
    if html.len() > 16 * 1024 {
        return None;
    }
    let text = html2text::from_read(html.as_bytes(), 10_000).ok()?;
    Some(
        text.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .filter(|c| !c.is_control())
            .take(512)
            .collect(),
    )
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
