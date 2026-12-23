//! Changes: labels, read, starred, archive, Trash and Spam, as `Email/set` patches of each
//! message's `mailboxIds` and `keywords` (RFC 8621 4.6), and labels themselves as
//! mailboxes (`Mailbox/set`, 2.5).
//!
//! - A message's mailboxes are a set, so a label is added and taken off as on Gmail.
//!   Taking the last one off files it in Archive (made if the account has none), which is
//!   what Done is.
//! - Into Trash or Spam, a message leaves every other mailbox, and the ones it was in are
//!   remembered (`sync::Index`) to put it back; out of them, it goes back there (the inbox
//!   when nothing was remembered). Spam also sets `$junk` (and back, `$notjunk`), which
//!   trains the server's filter where it has one.
//! - Back into the inbox, as Gmail does: what was archived leaves Archive, and the user's
//!   own messages (only in Sent or Drafts) stay where they are, unless they are all the
//!   thread has.
//! - Where the server keeps each message in one mailbox (`maxMailboxesPerEmail` 1), a label
//!   is a move, as on a one-folder IMAP server.

use std::collections::HashSet;

use anyhow::{Result, anyhow, bail};
use serde_json::{Map, Value, json};

use super::mapping::{self, Mailboxes};
use super::{Batch, Client, Email, MethodError, back, checked, checked_thread, emails_in, gone};
use crate::mail::{Change, Errors, Label};

/// What a change needs to know of each message.
const FLAGS: &[&str] = &["id", "threadId", "mailboxIds", "keywords"];
/// The most messages a label being deleted is looked through for, for those it alone holds.
const MOST_IN_LABEL: usize = 100_000;

/// The changes to make, worked out from the messages as they are (`plan`).
#[derive(Debug, Default)]
pub(crate) struct Plan {
    /// Each message's patch.
    pub(crate) updates: Vec<(String, Map<String, Value>)>,
    /// Where messages going into Trash or Spam were, to remember.
    pub(crate) keep: Vec<(String, Vec<String>)>,
    /// Messages coming back out of Trash or Spam, whose remembered mailboxes were used.
    pub(crate) taken: Vec<String>,
    /// A message would be left in no mailbox, and the account has no Archive to file it in.
    pub(crate) needs_archive: bool,
}

/// The patches that add and remove `labels` on a thread's messages. `origin` gives where a
/// message was before Trash or Spam (as remembered), `folders_only` says a label is a move.
/// UNREAD and STARRED are keywords; any other label not in `mailboxes` is left alone.
pub(crate) fn plan(
    emails: &[Email],
    add: &[&str],
    remove: &[&str],
    mailboxes: &Mailboxes,
    origin: &dyn Fn(&str) -> Option<Vec<String>>,
    folders_only: bool,
) -> Plan {
    let mut plan = Plan::default();
    let role = |role: &str| mailboxes.role_id(role).map(str::to_string);
    let (inbox, archive) = (role("inbox"), role("archive"));
    let bins: Vec<String> = [role("trash"), role("junk")]
        .into_iter()
        .flatten()
        .collect();
    let own_roles: Vec<String> = [role("sent"), role("drafts")]
        .into_iter()
        .flatten()
        .collect();
    let boxes = |labels: &[&str]| -> Vec<String> {
        labels
            .iter()
            .filter_map(|l| mailboxes.mailbox_of(l))
            .map(str::to_string)
            .collect()
    };
    let (add_ids, remove_ids) = (boxes(add), boxes(remove));
    let to_bin = add_ids.iter().find(|id| bins.contains(id)).cloned();
    let into_spam = add.contains(&"SPAM");
    let out_of_spam = remove.contains(&"SPAM");
    let to_inbox = inbox.as_ref().is_some_and(|inbox| add_ids.contains(inbox));
    // Only the user's own: in Sent or Drafts and nowhere else.
    let own = |email: &Email| {
        !email.mailbox_ids.is_empty() && email.mailbox_ids.iter().all(|id| own_roles.contains(id))
    };
    let others = emails.iter().any(|email| !own(email));
    for email in emails {
        let current: HashSet<&String> = email.mailbox_ids.iter().collect();
        let mut new: Vec<String> = email.mailbox_ids.clone();
        if let Some(bin) = &to_bin {
            if !(current.len() == 1 && current.contains(bin)) {
                let was: Vec<String> = email
                    .mailbox_ids
                    .iter()
                    .filter(|id| !bins.contains(id))
                    .cloned()
                    .collect();
                if !was.is_empty() {
                    plan.keep.push((email.id.clone(), was));
                }
                new = vec![bin.clone()];
            }
        } else {
            let leaving: Vec<&String> = remove_ids
                .iter()
                .filter(|id| bins.contains(id) && current.contains(id))
                .collect();
            if !leaving.is_empty() {
                new.retain(|id| !leaving.contains(&id));
                let back: Vec<String> = origin(&email.id)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|id| mailboxes.get(id).is_some() && !bins.contains(id))
                    .collect();
                if back.is_empty() {
                    new.extend(inbox.clone());
                } else {
                    plan.taken.push(email.id.clone());
                    new.extend(back);
                }
            }
            for id in &add_ids {
                let keep_own = to_inbox && Some(id) == inbox.as_ref() && others && own(email);
                if !keep_own {
                    new.push(id.clone());
                }
            }
            if to_inbox && !(others && own(email)) {
                new.retain(|id| Some(id) != archive.as_ref());
            }
            new.retain(|id| !remove_ids.contains(id));
            if folders_only && !own(email) {
                if let Some(first) = add_ids.first() {
                    new = vec![first.clone()];
                } else if new.is_empty()
                    && !inbox
                        .as_ref()
                        .is_some_and(|inbox| remove_ids.contains(inbox))
                {
                    // Out of a label's mailbox, back to the inbox; out of the inbox (Done),
                    // to Archive below.
                    new.extend(inbox.clone());
                }
            }
            if new.is_empty() {
                match &archive {
                    Some(archive) => new.push(archive.clone()),
                    None => plan.needs_archive = true,
                }
            }
        }
        let new: HashSet<&String> = new.iter().collect();
        let mut patch = Map::new();
        for id in new.difference(&current) {
            patch.insert(format!("mailboxIds/{id}"), Value::Bool(true));
        }
        for id in current.difference(&new) {
            patch.insert(format!("mailboxIds/{id}"), Value::Null);
        }
        let mut keyword = |name: &str, on: bool| {
            if email.has(name) != on {
                patch.insert(
                    format!("keywords/{name}"),
                    if on { Value::Bool(true) } else { Value::Null },
                );
            }
        };
        if add.contains(&"UNREAD") {
            keyword(mapping::SEEN, false);
        } else if remove.contains(&"UNREAD") {
            keyword(mapping::SEEN, true);
        }
        if add.contains(&"STARRED") {
            keyword(mapping::FLAGGED, true);
        } else if remove.contains(&"STARRED") {
            keyword(mapping::FLAGGED, false);
        }
        if into_spam {
            keyword("$junk", true);
            keyword("$notjunk", false);
        } else if out_of_spam && current.iter().any(|id| bins.contains(id)) {
            keyword("$junk", false);
            keyword("$notjunk", true);
        }
        if !patch.is_empty() {
            plan.updates.push((email.id.clone(), patch));
        }
    }
    plan
}

/// The first refusal in a `*/set` answer's `notCreated`, `notUpdated` or `notDestroyed`.
pub(crate) fn refusal(answer: &Value, list: &str) -> Option<(String, MethodError)> {
    let (id, error) = answer.get(list)?.as_object()?.iter().next()?;
    Some((id.clone(), method_error_of(error)))
}

/// A row's thread, and for a message row (`mail::message_row_id`) its message: each id
/// checked.
fn row_of(id: &str) -> Result<(&str, Option<&str>)> {
    match crate::mail::message_row(id) {
        Some((thread, message)) => {
            checked_thread(thread)?;
            checked(message, "message")?;
            Ok((thread, Some(message)))
        }
        None => {
            checked_thread(id)?;
            Ok((id, None))
        }
    }
}

/// The labels a change adds and removes.
pub(super) fn labels_of(change: Change) -> (&'static [&'static str], &'static [&'static str]) {
    match change {
        Change::Archive => (&[], &["INBOX"]),
        Change::Unarchive => (&["INBOX"], &["ARCHIVE"]),
        Change::Star => (&["STARRED"], &[]),
        Change::Unstar => (&[], &["STARRED"]),
        Change::MarkRead => (&[], &["UNREAD"]),
        Change::MarkUnread => (&["UNREAD"], &[]),
        Change::Trash => (&["TRASH"], &[]),
        Change::Untrash => (&[], &["TRASH"]),
        Change::Spam => (&["SPAM"], &[]),
        Change::NotSpam => (&[], &["SPAM"]),
    }
}

/// A message's patch, with the place of its thread in a selection (`update_many`).
type Patch<'a> = (usize, &'a String, &'a Map<String, Value>);

/// A `*/set` refusal of one object (RFC 8620 5.3, `SetError`).
fn method_error_of(error: &Value) -> MethodError {
    let text = |name: &str| {
        error
            .get(name)
            .and_then(Value::as_str)
            .map(crate::mail::sanitize)
            .unwrap_or_default()
    };
    MethodError {
        kind: text("type"),
        description: text("description"),
    }
}

/// What `update_many` did, by the place of each thread: the first error a thread met, and
/// how many of its messages the server no longer has.
#[derive(Default)]
struct Updated {
    failed: std::collections::HashMap<usize, anyhow::Error>,
    missing: std::collections::HashMap<usize, usize>,
}

impl Updated {
    /// One error for every thread these patches are of (`mail::Errors`), unless it
    /// already has one.
    fn fail_all(&mut self, updates: &[Patch<'_>], error: anyhow::Error) {
        let mut errors = Errors::new(error);
        for (at, _, _) in updates {
            if !self.failed.contains_key(at) {
                self.failed.insert(*at, errors.next());
            }
        }
    }

    fn remove(&mut self, at: usize) -> Option<anyhow::Error> {
        self.failed.remove(&at)
    }

    /// Whether the server had none of a thread's `patched` messages: it is gone.
    fn all_missing(&self, at: usize, patched: usize) -> bool {
        patched > 0 && self.missing.get(&at) == Some(&patched)
    }
}

/// The places of the threads with no result yet.
fn waiting(results: &[Option<Result<()>>]) -> impl Iterator<Item = usize> + '_ {
    results
        .iter()
        .enumerate()
        .filter(|(_, r)| r.is_none())
        .map(|(at, _)| at)
}

/// Every thread still waiting gets the error (`mail::Errors`).
fn fail_waiting(mut results: Vec<Option<Result<()>>>, error: anyhow::Error) -> Vec<Result<()>> {
    let mut errors = Errors::new(error);
    for result in results.iter_mut().filter(|r| r.is_none()) {
        *result = Some(Err(errors.next()));
    }
    finished(results)
}

/// The results, every thread having one.
fn finished(results: Vec<Option<Result<()>>>) -> Vec<Result<()>> {
    results
        .into_iter()
        .map(|r| r.unwrap_or_else(|| Err(anyhow!("The mail server did not answer."))))
        .collect()
}

/// The name of a label checked as it is typed: its path of names ("Work/Clients"), each
/// trimmed and not empty, without control characters, and not too long.
fn label_path(name: &str) -> Result<Vec<String>> {
    let name = name.trim();
    let parts: Vec<String> = name.split('/').map(|p| p.trim().to_string()).collect();
    if name.is_empty()
        || name.len() > 400
        || name.chars().any(char::is_control)
        || parts.iter().any(String::is_empty)
    {
        bail!("That name cannot be a label.");
    }
    Ok(parts)
}

impl Client {
    /// A thread's messages with their mailboxes and keywords. Blocking (network).
    fn thread_flags(&self, id: &str) -> Result<Vec<Email>> {
        self.thread_messages(id, FLAGS)
    }

    /// Patches messages, as many requests as the server's limits need. Messages the server
    /// no longer has are passed over; when it has none of them, the thread is gone.
    fn update(&self, updates: Vec<(String, Map<String, Value>)>) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        let session = self.session()?;
        let account = self.account_id()?;
        let total = updates.len();
        let mut missing = 0;
        for part in updates.chunks(session.limits.set.max(1)) {
            let update: Map<String, Value> = part
                .iter()
                .map(|(id, patch)| (id.clone(), Value::Object(patch.clone())))
                .collect();
            let answer = self.call_one(
                "Email/set",
                json!({ "accountId": account, "update": update }),
            )?;
            if let Some(failed) = answer.get("notUpdated").and_then(Value::as_object) {
                for error in failed.values() {
                    if error.get("type").and_then(Value::as_str) == Some("notFound") {
                        missing += 1;
                    } else if let Some((_, refused)) = refusal(&answer, "notUpdated") {
                        return Err(refused.into());
                    }
                }
            }
        }
        if missing == total {
            return Err(gone("conversation"));
        }
        Ok(())
    }

    /// Makes an Archive mailbox, for an account that has none: never in a shared account,
    /// which is not the user's to add to. Blocking (network).
    fn make_archive(&self) -> Result<()> {
        if self.scope.is_some() {
            bail!("This mailbox has no Archive.");
        }
        let answer = self.call_one(
            "Mailbox/set",
            json!({ "accountId": self.account_id()?,
                "create": { "a": { "name": "Archive", "role": "archive" } } }),
        )?;
        if let Some((_, refused)) = refusal(&answer, "notCreated") {
            return Err(anyhow!(refused).context("This account has no Archive mailbox."));
        }
        self.forget_mailboxes();
        Ok(())
    }

    /// Adds and removes labels on every message of a thread (`relabel_threads` for one).
    /// Blocking (network).
    pub(super) fn relabel_thread(&self, thread: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        self.relabel_threads(&[thread.to_string()], add, remove)
            .pop()
            .expect("one result for one thread")
    }

    /// Adds and removes labels on every message of these threads (`plan`), one result for
    /// each, in order (`Provider::relabel_many`): one request reads every thread's
    /// messages and one sends every message's patch (more past the server's limits:
    /// `maxObjectsInGet` threads a read, `maxObjectsInSet` patches an `Email/set`,
    /// `maxCallsInRequest` of those a request). A thread fails alone when it is gone or
    /// one of its messages was refused; what fails for all (a request, the mailboxes)
    /// fails each thread still waiting (`mail::Errors`). Blocking (network).
    pub(super) fn relabel_threads(
        &self,
        ids: &[String],
        add: &[&str],
        remove: &[&str],
    ) -> Vec<Result<()>> {
        // A message row (`mail::message_row_id`) is its thread's message alone.
        let rows: Vec<Option<(&str, Option<&str>)>> =
            ids.iter().map(|id| row_of(id).ok()).collect();
        let mut results: Vec<Option<Result<()>>> =
            ids.iter().map(|id| row_of(id).err().map(Err)).collect();
        let mut asked: Vec<String> = Vec::new();
        for at in waiting(&results) {
            if let Some((thread, _)) = rows[at]
                && !asked.iter().any(|a| a == thread)
            {
                asked.push(thread.to_string());
            }
        }
        let found = match self.threads_emails(&asked, FLAGS) {
            Ok(found) => found,
            Err(error) => return fail_waiting(results, error),
        };
        let mut threads: Vec<(usize, Vec<Email>)> = Vec::new();
        for at in waiting(&results).collect::<Vec<_>>() {
            let Some((thread, message)) = rows[at] else {
                continue;
            };
            let emails: Vec<Email> = found
                .get(thread)
                .into_iter()
                .flatten()
                .filter(|email| message.is_none_or(|m| email.id == m))
                .cloned()
                .collect();
            if emails.is_empty() {
                let what = if message.is_some() {
                    "message"
                } else {
                    "conversation"
                };
                results[at] = Some(Err(gone(what)));
            } else {
                threads.push((at, emails));
            }
        }
        if threads.is_empty() {
            return finished(results);
        }
        let mut mailboxes = match self.labels_known(add, remove) {
            Ok(mailboxes) => mailboxes,
            Err(error) => return fail_waiting(results, error),
        };
        let folders_only = crate::mail::Provider::folders_only(self);
        let make = |mailboxes: &Mailboxes, emails: &[Email]| {
            let index = self.index.lock().unwrap();
            let origin = |id: &str| index.origin_of(id);
            plan(emails, add, remove, mailboxes, &origin, folders_only)
        };
        let mut plans: Vec<(usize, Plan)> = threads
            .iter()
            .map(|(at, emails)| (*at, make(&mailboxes, emails)))
            .collect();
        let archive_asked = add.contains(&"ARCHIVE") && mailboxes.role_id("archive").is_none();
        if archive_asked || plans.iter().any(|(_, p)| p.needs_archive) {
            let made = self.make_archive().and_then(|()| self.fresh_mailboxes());
            match made {
                Ok(fresh) => {
                    mailboxes = fresh;
                    plans = threads
                        .iter()
                        .map(|(at, emails)| (*at, make(&mailboxes, emails)))
                        .collect();
                }
                Err(error) => {
                    // Only the threads that needed it fail; the others go on as planned.
                    let mut errors = Errors::new(error);
                    plans.retain(|(at, plan)| {
                        if archive_asked || plan.needs_archive {
                            results[*at] = Some(Err(errors.next()));
                            false
                        } else {
                            true
                        }
                    });
                }
            }
        }
        if plans.is_empty() {
            return finished(results);
        }
        self.wrote();
        let updates: Vec<Patch<'_>> = plans
            .iter()
            .flat_map(|(at, plan)| plan.updates.iter().map(move |(id, p)| (*at, id, p)))
            .collect();
        let mut outcome = self.update_many(&updates);
        let mut index = self.index.lock().unwrap();
        let mut kept = false;
        for (at, plan) in plans {
            let result = match outcome.remove(at) {
                Some(error) => Err(error),
                _ if outcome.all_missing(at, plan.updates.len()) => Err(gone("conversation")),
                _ => {
                    for (id, was) in plan.keep {
                        index.keep_origin(&id, was);
                    }
                    for id in plan.taken {
                        index.take_origin(&id);
                    }
                    kept = true;
                    Ok(())
                }
            };
            results[at] = Some(result);
        }
        drop(index);
        if kept {
            self.save_index();
        }
        finished(results)
    }

    /// The mailboxes, fetched again when a label asked for is not among them (made or
    /// renamed since they were fetched). A label to add that is still not there is gone.
    /// Blocking (network, when they are fetched).
    fn labels_known(&self, add: &[&str], remove: &[&str]) -> Result<std::sync::Arc<Mailboxes>> {
        let mut mailboxes = self.mailboxes()?;
        let known = |m: &Mailboxes, label: &str| {
            matches!(label, "UNREAD" | "STARRED") || m.mailbox_of(label).is_some()
        };
        if add.iter().chain(remove).any(|l| !known(&mailboxes, l)) {
            mailboxes = self.fresh_mailboxes()?;
        }
        if let Some(label) = add
            .iter()
            .find(|l| !known(&mailboxes, l) && **l != "ARCHIVE")
        {
            // A role the account has no mailbox for (a shared account may have only some).
            let role = match *label {
                "INBOX" => "Inbox",
                "SENT" => "Sent",
                "DRAFT" => "Drafts",
                "TRASH" => "Trash",
                "SPAM" => "Spam",
                _ => return Err(gone("label")),
            };
            bail!("This mailbox has no {role}.");
        }
        Ok(mailboxes)
    }

    /// Sends patches of many threads' messages (each with the place of its thread): one
    /// `Email/set` per `maxObjectsInSet` patches, up to `maxCallsInRequest` of them a
    /// request. A request that fails fails every thread it or a later one carried, and
    /// nothing more is sent. Blocking (network).
    fn update_many(&self, updates: &[Patch<'_>]) -> Updated {
        let mut outcome = Updated::default();
        let (session, account) = match self.session().and_then(|s| Ok((s, self.account_id()?))) {
            Ok(found) => found,
            Err(error) => {
                outcome.fail_all(updates, error);
                return outcome;
            }
        };
        let parts: Vec<&[Patch<'_>]> = updates.chunks(session.limits.set.max(1)).collect();
        let requests: Vec<&[&[Patch<'_>]]> = parts.chunks(session.limits.calls.max(1)).collect();
        let mut sent = 0;
        for request in requests {
            let mut batch = Batch::new();
            let calls: Vec<String> = request
                .iter()
                .map(|part| {
                    let update: Map<String, Value> = part
                        .iter()
                        .map(|(_, id, patch)| ((*id).clone(), Value::Object((*patch).clone())))
                        .collect();
                    batch.add(
                        "Email/set",
                        json!({ "accountId": account, "update": update }),
                    )
                })
                .collect();
            let answers = match self.call(&batch) {
                Ok(answers) => answers,
                Err(error) => {
                    outcome.fail_all(&updates[sent..], error);
                    return outcome;
                }
            };
            for (part, call) in request.iter().zip(&calls) {
                sent += part.len();
                let answer = match answers.of(call, "Email/set") {
                    Ok(answer) => answer,
                    Err(error) => {
                        outcome.fail_all(part, error);
                        continue;
                    }
                };
                let owner: std::collections::HashMap<&str, usize> =
                    part.iter().map(|(at, id, _)| (id.as_str(), *at)).collect();
                let refused = answer.get("notUpdated").and_then(Value::as_object);
                for (id, error) in refused.into_iter().flatten() {
                    let Some(&at) = owner.get(id.as_str()) else {
                        continue;
                    };
                    let refused = method_error_of(error);
                    if refused.kind == "notFound" {
                        *outcome.missing.entry(at).or_default() += 1;
                    } else {
                        outcome.failed.entry(at).or_insert_with(|| refused.into());
                    }
                }
            }
        }
        outcome
    }

    /// Deletes every message of a thread for good (`Provider::delete_thread`). Blocking
    /// (network).
    /// A message row's id (`mail::message_row_id`) deletes that message alone.
    pub(super) fn destroy_thread(&self, id: &str) -> Result<()> {
        if let (thread, Some(message)) = row_of(id)? {
            // That message, only while it is in that thread.
            let found = self.thread_flags(thread)?;
            if !found.iter().any(|email| email.id == message) {
                return Err(gone("message"));
            }
            return self.destroy(&[message.to_string()]);
        }
        let emails = self.thread_flags(id)?;
        let ids: Vec<String> = emails.into_iter().map(|e| e.id).collect();
        self.destroy(&ids)
    }

    /// Destroys every message in Trash or Spam (`Provider::empty_bin`): the mailbox's
    /// messages found a read's worth at a time and destroyed, until none is left. How many
    /// it destroyed. Blocking (network).
    pub(super) fn destroy_bin(&self, bin: crate::mail::Bin) -> Result<usize> {
        let session = self.session()?;
        let account = self.account_id()?;
        let role = match bin {
            crate::mail::Bin::Trash => "trash",
            crate::mail::Bin::Spam => "junk",
        };
        let Some(mailbox) = self.fresh_mailboxes()?.role_id(role).map(str::to_string) else {
            return Ok(0);
        };
        let mut destroyed = 0;
        // Each round finds the first ones again: what was destroyed is gone from the list.
        while destroyed < crate::mail::MOST_EMPTIED {
            let answer = self.call_one(
                "Email/query",
                json!({ "accountId": account, "filter": { "inMailbox": mailbox },
                    "position": 0, "limit": session.limits.get.max(1) }),
            )?;
            let ids = super::ids_in(&answer, "ids");
            if ids.is_empty() {
                break;
            }
            self.destroy(&ids)?;
            destroyed += ids.len();
        }
        Ok(destroyed)
    }

    /// Destroys messages, as many requests as the server's limits need. Blocking (network).
    pub(super) fn destroy(&self, ids: &[String]) -> Result<()> {
        let session = self.session()?;
        let account = self.account_id()?;
        self.wrote();
        for part in ids.chunks(session.limits.set.max(1)) {
            let answer = self.call_one(
                "Email/set",
                json!({ "accountId": account, "destroy": part }),
            )?;
            if let Some((_, refused)) = refusal(&answer, "notDestroyed")
                && refused.kind != "notFound"
            {
                return Err(refused.into());
            }
        }
        // The index keeps their threads: the feed names each destroyed message by its id
        // alone, and takes its thread from there (then forgets it, `changes_since`).
        Ok(())
    }

    /// Deletes a draft (`Provider::delete_draft`): only a message that is one. Blocking
    /// (network).
    pub(super) fn destroy_draft(&self, id: &str) -> Result<()> {
        checked(id, "draft")?;
        let email = self
            .emails(&[id.to_string()], FLAGS)?
            .pop()
            .ok_or_else(|| gone("draft"))?;
        if !self.is_draft(&email)? {
            bail!("unexpected draft id");
        }
        self.destroy(&[email.id])
    }

    /// The mailboxes to create for `parents` (the path a label goes in): `create` gets each
    /// one missing, by creation id ("m0"...); the parent the label goes under (an id, or a
    /// creation id as "#m1"), or `None` for the top (`home`, where the server keeps the
    /// account's own in one mailbox). A parent can be a mailbox with a role, as the Inbox
    /// (`parent_by_path`): it is never made again.
    fn missing_path(
        mailboxes: &Mailboxes,
        parents: &[String],
        create: &mut Map<String, Value>,
    ) -> Option<String> {
        // At the top: in the mailbox the account's own are kept in, where there is one
        // (Mailflare makes none outside it).
        let mut parent: Option<String> = mailboxes.home().map(str::to_string);
        for (at, name) in parents.iter().enumerate() {
            let path = parents[..=at].join("/");
            if create.is_empty()
                && let Some(found) = mailboxes.parent_by_path(&path)
            {
                parent = Some(found.id.clone());
                continue;
            }
            let id = format!("m{}", create.len());
            create.insert(
                id.clone(),
                json!({ "name": name, "parentId": parent.clone() }),
            );
            parent = Some(format!("#{id}"));
        }
        parent
    }

    /// Makes a label (`Provider::create_label`): a mailbox, nested under the ones its path
    /// names ("Work/Clients"), made as needed. One already there by that path is it.
    /// Blocking (network: the mailboxes, then one `Mailbox/set`).
    pub(super) fn make_label(&self, name: &str) -> Result<Label> {
        let parts = label_path(name)?;
        let mailboxes = self.fresh_mailboxes()?;
        if let Some(found) = mailboxes.by_path(&parts.join("/")) {
            return Ok(Label {
                id: mailboxes.label_of(&found.id).unwrap_or_default(),
                name: mailboxes.path(&found.id),
                color: None,
                proton: None,
                shared: None,
                fixed: false,
                kind: crate::mail::LabelKind::Folder,
            });
        }
        let mut create = Map::new();
        let (name, parents) = parts.split_last().expect("a label's path has a name");
        let parent = Self::missing_path(&mailboxes, parents, &mut create);
        let last = format!("m{}", create.len());
        create.insert(last.clone(), json!({ "name": name, "parentId": parent }));
        self.wrote();
        let answer = self.call_one(
            "Mailbox/set",
            json!({ "accountId": self.account_id()?, "create": create }),
        )?;
        if let Some((_, refused)) = refusal(&answer, "notCreated") {
            return Err(refused.into());
        }
        let id = answer
            .pointer(&format!("/created/{last}/id"))
            .and_then(Value::as_str)
            .filter(|id| super::is_mailbox_id(id))
            .ok_or_else(|| anyhow!("The mail server did not make the label."))?;
        self.forget_mailboxes();
        Ok(Label {
            id: format!("jmap-{id}"),
            name: parts.join("/"),
            color: None,
            proton: None,
            shared: None,
            fixed: false,
            kind: crate::mail::LabelKind::Folder,
        })
    }

    /// The label's mailbox, which must be one without a role.
    fn label_mailbox(&self, id: &str) -> Result<(std::sync::Arc<Mailboxes>, String)> {
        let mailboxes = self.fresh_mailboxes()?;
        let mailbox = id
            .strip_prefix("jmap-")
            .filter(|m| super::is_mailbox_id(m))
            .ok_or_else(|| anyhow!("unexpected label id"))?;
        match mailboxes.get(mailbox) {
            Some(found) if found.role.is_none() => {}
            Some(_) => bail!("That mailbox is one the account needs."),
            None => return Err(gone("label")),
        }
        let mailbox = mailbox.to_string();
        Ok((mailboxes, mailbox))
    }

    /// Renames a label (`Provider::rename_label`); a new path moves it under the labels it
    /// names, made as needed. Blocking (network).
    pub(super) fn rename_mailbox(&self, id: &str, name: &str) -> Result<()> {
        let parts = label_path(name)?;
        let (mailboxes, mailbox) = self.label_mailbox(id)?;
        let mut create = Map::new();
        let parent = Self::missing_path(&mailboxes, &parts[..parts.len() - 1], &mut create);
        let last = parts.last().cloned().unwrap_or_default();
        let mut args = json!({
            "accountId": self.account_id()?,
            "update": { mailbox.clone(): { "name": last, "parentId": parent } },
        });
        if !create.is_empty() {
            args["create"] = Value::Object(create);
        }
        self.wrote();
        let answer = self.call_one("Mailbox/set", args)?;
        for list in ["notCreated", "notUpdated"] {
            if let Some((_, refused)) = refusal(&answer, list) {
                return Err(refused.into());
            }
        }
        self.forget_mailboxes();
        Ok(())
    }

    /// Deletes a label (`Provider::delete_label`). Its messages stay: those it alone held
    /// are filed in Archive first, as Gmail keeps them in All Mail. A label with labels
    /// inside is refused. Blocking (network: the label's messages, a page at a time, then
    /// the changes).
    pub(super) fn destroy_label(&self, id: &str) -> Result<()> {
        let (mailboxes, mailbox) = self.label_mailbox(id)?;
        if mailboxes
            .all
            .iter()
            .any(|m| m.parent_id.as_deref() == Some(mailbox.as_str()))
        {
            bail!("That label has labels inside it. Delete those first.");
        }
        let session = self.session()?;
        let account = self.account_id()?;
        let mut alone: Vec<String> = Vec::new();
        let mut position = 0;
        loop {
            let mut batch = Batch::new();
            let query = batch.add(
                "Email/query",
                json!({ "accountId": account, "filter": { "inMailbox": mailbox },
                    "position": position, "limit": session.limits.get }),
            );
            let got = batch.add(
                "Email/get",
                json!({ "accountId": account,
                    "#ids": back(&query, "Email/query", "/ids"),
                    "properties": ["id", "mailboxIds"] }),
            );
            let answers = self.call(&batch)?;
            let found = super::ids_in(answers.of(&query, "Email/query")?, "ids").len();
            for email in emails_in(answers.of(&got, "Email/get")?) {
                if email.mailbox_ids.iter().all(|m| *m == mailbox) {
                    alone.push(email.id);
                }
            }
            position += found;
            if found < session.limits.get || found == 0 || position >= MOST_IN_LABEL {
                break;
            }
        }
        self.wrote();
        if !alone.is_empty() {
            let mut archive = mailboxes.role_id("archive").map(str::to_string);
            if archive.is_none() {
                self.make_archive()?;
                archive = self
                    .fresh_mailboxes()?
                    .role_id("archive")
                    .map(str::to_string);
            }
            let archive = archive.ok_or_else(|| anyhow!("This account has no Archive mailbox."))?;
            let updates = alone
                .into_iter()
                .map(|id| {
                    let mut patch = Map::new();
                    patch.insert(format!("mailboxIds/{archive}"), Value::Bool(true));
                    (id, patch)
                })
                .collect();
            match self.update(updates) {
                Err(error) if crate::mail::is_gone(&error) => {}
                other => other?,
            }
        }
        let answer = self.call_one(
            "Mailbox/set",
            json!({ "accountId": account, "destroy": [mailbox],
                "onDestroyRemoveEmails": true }),
        )?;
        if let Some((_, refused)) = refusal(&answer, "notDestroyed") {
            if refused.kind == "notFound" {
                return Err(gone("label"));
            }
            return Err(refused.into());
        }
        self.forget_mailboxes();
        Ok(())
    }
}
