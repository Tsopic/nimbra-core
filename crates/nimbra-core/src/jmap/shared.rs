//! Shared accounts: the mail accounts the sign-in can open beside its own (RFC 8620 2, an
//! account with `isPersonal` false, such as a team's mailbox or another user's).
//!
//! - Each is read by a client of its own (`Client::child`), which shares the account's
//!   session, sign-in, request slots and event stream, and keeps its own mailboxes, index
//!   (`Client::index_record`), first pages and raw messages. Its mailboxes are labels with
//!   `mail::Label::shared` set (`mapping::Mailboxes::shared`), its rows carry
//!   `mail::SHARED`, and nothing of it is in the account's own mailboxes, counts or
//!   notifications.
//! - Its ids leave with its account's key before them and `;` between (`b;T12`; a message
//!   row's both parts, `m:b;T12:b;M4`), as shared accounts' ids may be the same as the
//!   account's own. The key is the account's id when short, else a digest of it
//!   (`Account::key`), so store records named after a label stay apart and whole. `;` is in
//!   no JMAP id (RFC 8620 1.2), no Message-ID (RFC 5322 3.6.4, a thread id on Mailflare)
//!   and no blob id (whose `~` Mailflare uses); it is not the colon a message row splits
//!   at, and a store record's name drops it. An id is taken for a shared account's only
//!   when the part before `;` is the key of one the session lists.
//! - A shared account that fails (but for not being found: no longer shared) is left out
//!   of that round, its last point kept: the account's own and the others go on.
//! - Built-in mailboxes, search, counting the unread elsewhere, sending and new labels
//!   stay the account's own: a draft kept in a shared account is sent from the account's
//!   own, as any message is. A move or label across accounts is refused
//!   (`mail::OtherMailbox`).
//! - The point in the change feed is the account's own state alone while it has no shared
//!   account (as before there were any), else every account's (`Points`). A shared
//!   account new to it starts from its state then; one no longer shared has its threads
//!   said to change, to be found gone (`Client::history_since`).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::mapping::LABEL_PREFIX;
use super::{Client, MAIL, gone, is_id, refused_for};
use crate::mail::{
    Changes, Draft, HistoryExpired, Label, Message, OtherMailbox, Outgoing, OutgoingFile,
    Provider as _, SavedDraft, Summary, View,
};

/// What goes between a shared account's id and an id of its.
const SEPARATOR: char = ';';
/// The most shared accounts read.
const MOST_SHARED: usize = 16;
/// The longest shared account id used as its key (`Account::key`); a longer one's key is
/// `_` and `DIGEST` hex digits of its SHA-256, one longer, so the two never meet. Store
/// records hold a key: its index's, and each list's, which keeps 50 characters of a label
/// id's letters, digits, `-` and `_` (`listing::record`, `;` left out): with `jmap-`,
/// 36 are left for the mailbox's id, a UUID's length.
const MOST_KEY: usize = 8;
const DIGEST: usize = MOST_KEY;
/// The longest point in the change feed taken (`Points`): each account's state, at most
/// 1024 bytes each as before (`Client::changes_since`), under its key.
const MOST_POINT: usize = (MOST_SHARED + 1) * (1024 + MOST_KEY + 1 + 8) + 64;
/// The longest shared account name kept.
const MOST_NAME: usize = 200;

/// A shared account, as the session lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Account {
    /// Its JMAP id, as requests name it (RFC 8620: 1 to 255 letters, digits, `-`, `_`).
    pub(crate) id: String,
    /// What its ids, labels, index and point in the change feed go by (`key`).
    pub(crate) key: String,
    /// Its name as the session gives it (usually its address).
    pub(crate) name: String,
}

impl Account {
    /// The shared mailbox its labels are folders of (`mail::Label::shared`).
    pub(crate) fn place(&self) -> crate::mail::Shared {
        crate::mail::Shared {
            group: self.key.clone(),
            name: self.name.clone(),
            role: None,
        }
    }
}

/// The session's shared accounts: every account with mail that is not `own` and not the
/// user's own (`isPersonal` false), with a valid id, ordered by id, at most `MOST_SHARED`,
/// each key once.
pub(crate) fn accounts(session: &Value, own: &str) -> Vec<Account> {
    let Some(all) = session.get("accounts").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut found: Vec<Account> = all
        .iter()
        .filter(|(id, account)| {
            id.as_str() != own
                && is_id(id)
                && account.get("isPersonal").and_then(Value::as_bool) == Some(false)
                && account
                    .get("accountCapabilities")
                    .and_then(|capabilities| capabilities.get(MAIL))
                    .is_some()
        })
        .map(|(id, account)| {
            let name: String = account
                .get("name")
                .and_then(Value::as_str)
                .map(crate::mail::clean_header)
                .unwrap_or_default()
                .chars()
                .take(MOST_NAME)
                .collect();
            Account {
                id: id.clone(),
                key: key(id),
                name: if name.trim().is_empty() {
                    id.clone()
                } else {
                    name
                },
            }
        })
        .collect();
    found.sort_by(|a, b| a.id.cmp(&b.id));
    let mut keys = std::collections::HashSet::new();
    found.retain(|account| keys.insert(account.key.clone()));
    found.truncate(MOST_SHARED);
    found
}

/// What a shared account's ids go by: its id when at most `MOST_KEY` long, else `_` and
/// the start of its SHA-256 in hex (`MOST_KEY + 1` long, so never a short id).
fn key(id: &str) -> String {
    if id.len() <= MOST_KEY {
        return id.to_string();
    }
    let digest = Sha256::digest(id.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("_{}", &hex[..DIGEST])
}

/// An id of a shared account's, as it leaves: the account's id before it.
fn scoped(account: &str, id: &str) -> String {
    format!("{account}{SEPARATOR}{id}")
}

/// A row's id as it leaves: a thread's scoped, or a message row's thread and message each.
fn scoped_row(account: &str, id: &str) -> String {
    match crate::mail::message_row(id) {
        Some((thread, message)) => {
            crate::mail::message_row_id(&scoped(account, thread), &scoped(account, message))
        }
        None => scoped(account, id),
    }
}

/// The account part and the rest of a scoped id; `None` for one that is not.
fn split(id: &str) -> Option<(&str, &str)> {
    id.split_once(SEPARATOR)
        .filter(|(account, rest)| is_id(account) && !rest.is_empty())
}

/// The account part of a scoped row id and the row's own id: a message row's when both
/// its parts are the same account's.
fn split_row(id: &str) -> Option<(&str, String)> {
    match crate::mail::message_row(id) {
        Some((thread, message)) => {
            let (account, thread) = split(thread)?;
            let (same, message) = split(message)?;
            (same == account).then(|| (account, crate::mail::message_row_id(thread, message)))
        }
        None => split(id).map(|(account, rest)| (account, rest.to_string())),
    }
}

/// What a shared account's client gives, its ids made the account's (`scoped`) as it
/// leaves.
pub(super) trait Scoped {
    fn scoped(self, account: &str) -> Self;
}

impl Scoped for () {
    fn scoped(self, _: &str) -> Self {}
}

/// A page token: the shared account's own, asked again of it.
impl Scoped for String {
    fn scoped(self, _: &str) -> Self {
        self
    }
}

impl<T: Scoped> Scoped for Option<T> {
    fn scoped(self, account: &str) -> Self {
        self.map(|t| t.scoped(account))
    }
}

/// What has no ids in it (a message's raw content).
pub(super) struct Unscoped<T>(pub(super) T);

impl<T> Scoped for Unscoped<T> {
    fn scoped(self, _: &str) -> Self {
        self
    }
}

impl<T: Scoped> Scoped for Vec<T> {
    fn scoped(self, account: &str) -> Self {
        self.into_iter().map(|t| t.scoped(account)).collect()
    }
}

/// A label's count.
impl Scoped for (u32, u32) {
    fn scoped(self, _: &str) -> Self {
        self
    }
}

impl<T: Scoped> Scoped for Result<T> {
    fn scoped(self, account: &str) -> Self {
        self.map(|t| t.scoped(account))
    }
}

impl<A: Scoped, B: Scoped> Scoped for (A, B) {
    fn scoped(self, account: &str) -> Self {
        (self.0.scoped(account), self.1.scoped(account))
    }
}

/// Its folders' labels made the account's, and `SHARED` beside them.
fn scoped_labels(account: &str, labels: &mut Vec<String>) {
    for label in labels.iter_mut() {
        if label.starts_with(LABEL_PREFIX) {
            *label = scoped(account, label);
        }
    }
    labels.push(crate::mail::SHARED.to_string());
}

impl Scoped for Summary {
    fn scoped(mut self, account: &str) -> Self {
        self.id = scoped_row(account, &self.id);
        scoped_labels(account, &mut self.labels);
        for labels in &mut self.message_labels {
            scoped_labels(account, labels);
        }
        self
    }
}

impl Scoped for Message {
    fn scoped(mut self, account: &str) -> Self {
        self.key = scoped(account, &self.key);
        for attachment in &mut self.attachments {
            attachment.message_id = scoped(account, &attachment.message_id);
        }
        self
    }
}

/// A thread id that may be empty (not known): scoped when it is not.
fn scoped_thread(account: &str, thread: &mut String) {
    if !thread.is_empty() {
        *thread = scoped(account, thread);
    }
}

impl Scoped for Draft {
    fn scoped(mut self, account: &str) -> Self {
        self.id = scoped(account, &self.id);
        scoped_thread(account, &mut self.thread_id);
        for attachment in &mut self.attachments {
            attachment.message_id = scoped(account, &attachment.message_id);
        }
        if let Some(reply) = &mut self.reply {
            scoped_thread(account, &mut reply.thread_id);
        }
        self
    }
}

impl Scoped for SavedDraft {
    fn scoped(mut self, account: &str) -> Self {
        self.id = scoped(account, &self.id);
        scoped_thread(account, &mut self.thread_id);
        self
    }
}

impl Scoped for Label {
    fn scoped(mut self, account: &str) -> Self {
        self.id = scoped(account, &self.id);
        self
    }
}

/// Sidebar counts (unread, total) by label id.
type Counts = HashMap<String, (u32, u32)>;

/// Which client an id is for.
enum Route {
    /// The account's own.
    Own,
    /// A shared account's client, and the id as it knows it.
    Shared(Arc<Client>, String),
    /// A shared account's that is no longer shared (`Client::history_since`).
    Gone,
}

/// Where the change feed is for the account and its shared accounts (`Provider::history`):
/// the account's own state alone while it has none (as before there were any), else this
/// as JSON.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Points {
    own: String,
    shared: BTreeMap<String, String>,
}

impl Points {
    /// The points in `text`: a plain state is the account's own alone.
    fn read(text: &str) -> Points {
        serde_json::from_str(text).unwrap_or_else(|_| Points {
            own: text.to_string(),
            shared: BTreeMap::new(),
        })
    }

    fn text(&self) -> String {
        if self.shared.is_empty() {
            self.own.clone()
        } else {
            serde_json::to_string(self).unwrap_or_default()
        }
    }
}

impl Client {
    /// A client of a shared account, with this one's session, sign-in, request slots and
    /// event stream.
    fn child(&self, account: &Account) -> Client {
        let mut child = Client::new(
            self.account.clone(),
            self.email.clone(),
            self.server.clone(),
            String::new(),
        );
        child.authorization = self.authorization.clone();
        child.scheduler = self.scheduler.clone();
        child.refusals = self.refusals.clone();
        child.loading_session = self.loading_session.clone();
        child.session = self.session.clone();
        child.watch = self.watch.clone();
        child.scope = Some(account.clone());
        child
    }

    /// The shared account's key (`Account::key`), for its client.
    fn scope_key(&self) -> Option<&str> {
        self.scope.as_ref().map(|shared| shared.key.as_str())
    }

    /// A client for each shared account the session lists, in its order: kept from one
    /// call to the next, made for a new one (taking up its index), dropped for one no
    /// longer listed. None for a shared account's own client. Blocking (network: the
    /// session, if not known).
    pub(super) fn shared(&self) -> Result<Vec<Arc<Client>>> {
        if self.scope.is_some() {
            return Ok(Vec::new());
        }
        let session = self.session()?;
        // One the session (asked again since it was found gone) still lists is shared:
        // its ids are its own again.
        self.revoked
            .lock()
            .unwrap()
            .retain(|key| session.shared.iter().all(|account| &account.key != key));
        let mut children = self.children.lock().unwrap();
        if !children
            .iter()
            .map(|child| child.scope.as_ref())
            .eq(session.shared.iter().map(Some))
        {
            let store = self.store.lock().unwrap().clone();
            *children = session
                .shared
                .iter()
                .map(|account| {
                    let kept = children.iter().find(|c| c.scope.as_ref() == Some(account));
                    kept.cloned().unwrap_or_else(|| {
                        let child = Arc::new(self.child(account));
                        if let Some(store) = &store {
                            crate::mail::Provider::keep_rows_in(&*child, store);
                        }
                        child
                    })
                })
                .collect();
        }
        Ok(children.clone())
    }

    /// The shared accounts' clients made so far. Not blocking.
    pub(super) fn shared_known(&self) -> Vec<Arc<Client>> {
        self.children.lock().unwrap().clone()
    }

    /// Which client the account part of a scoped id (`split`) is for.
    fn route_to(&self, account: &str, id: String) -> Result<Route> {
        let children = self.shared()?;
        if self.revoked.lock().unwrap().contains(account) {
            return Ok(Route::Gone);
        }
        if let Some(child) = children
            .into_iter()
            .find(|child| child.scope_key() == Some(account))
        {
            return Ok(Route::Shared(child, id));
        }
        Ok(Route::Own)
    }

    /// Which client a thread's, message row's or message's id is for. Blocking (network:
    /// the session, if not known, for an id that may be a shared account's).
    fn route(&self, id: &str) -> Result<Route> {
        match split_row(id) {
            Some((account, id)) => self.route_to(account, id),
            None => Ok(Route::Own),
        }
    }

    /// Which client a label's id is for. Blocking, as `route`.
    fn route_label(&self, label: &str) -> Result<Route> {
        match split(label) {
            Some((account, id)) => self.route_to(account, id.to_string()),
            None => Ok(Route::Own),
        }
    }

    /// `f` of the client `id` is for, with the id it knows, what it gives made the
    /// account's. A shared account no longer shared has nothing. Blocking (`f`'s).
    pub(super) fn routed<T: Scoped>(
        &self,
        id: &str,
        f: impl FnOnce(&Client, &str) -> Result<T>,
    ) -> Result<T> {
        self.run(self.route(id)?, id, "conversation", f)
    }

    /// `routed` for a label's id.
    pub(super) fn routed_label<T: Scoped>(
        &self,
        id: &str,
        f: impl FnOnce(&Client, &str) -> Result<T>,
    ) -> Result<T> {
        self.run(self.route_label(id)?, id, "label", f)
    }

    /// `f` of the client `route` says, `what` gone for a shared account no longer shared.
    fn run<T: Scoped>(
        &self,
        route: Route,
        id: &str,
        what: &str,
        f: impl FnOnce(&Client, &str) -> Result<T>,
    ) -> Result<T> {
        match route {
            Route::Own => f(self, id),
            Route::Shared(child, id) => f(&child, &id).map(|t| t.scoped(&child.scoped_as())),
            Route::Gone => Err(gone(what)),
        }
    }

    /// `f` of each client for the ids it is for, together in the order given; `gone` for
    /// each of a shared account no longer shared. A shared account that fails fails it, as
    /// the account's own does: never said gone, as its rows would be taken out (a sync's
    /// are read ahead, `history_since`, so a failure there holds up nothing). Blocking
    /// (`f`'s, once per client).
    pub(super) fn routed_many<T: Scoped>(
        &self,
        ids: &[String],
        gone: impl Fn() -> T,
        f: impl Fn(&Client, &[String]) -> Result<Vec<T>>,
    ) -> Result<Vec<T>> {
        let mut found: Vec<Option<T>> = ids.iter().map(|_| None).collect();
        let mut own: Vec<usize> = Vec::new();
        let mut shared: Vec<(Arc<Client>, Vec<usize>, Vec<String>)> = Vec::new();
        for (at, id) in ids.iter().enumerate() {
            match self.route(id)? {
                Route::Own => own.push(at),
                Route::Gone => found[at] = Some(gone()),
                Route::Shared(child, id) => {
                    match shared.iter_mut().find(|(c, _, _)| Arc::ptr_eq(c, &child)) {
                        Some((_, places, asked)) => {
                            places.push(at);
                            asked.push(id);
                        }
                        None => shared.push((child, vec![at], vec![id])),
                    }
                }
            }
        }
        if !own.is_empty() {
            let asked: Vec<String> = own.iter().map(|at| ids[*at].clone()).collect();
            for (at, t) in own.into_iter().zip(f(self, &asked)?) {
                found[at] = Some(t);
            }
        }
        for (child, places, asked) in shared {
            let account = child.scoped_as();
            let theirs = f(&child, &asked).inspect_err(|error| self.child_failed(error))?;
            for (at, t) in places.into_iter().zip(theirs) {
                found[at] = Some(t.scoped(&account));
            }
        }
        found
            .into_iter()
            .map(|t| t.ok_or_else(|| anyhow!("The mail server did not answer.")))
            .collect()
    }

    /// The rows of these threads (`Provider::summaries`): a shared account's read ahead
    /// by the change feed this round (`history_since`) as read then, every other from its
    /// account. The read-ahead rows are a thread's as any list but Sent and Drafts shows
    /// it (`recipient` false), and a shared account's are in neither. Blocking (network).
    pub(super) fn summaries_routed(
        &self,
        ids: &[String],
        recipient: bool,
    ) -> Result<Vec<Option<Summary>>> {
        let mut ahead = self.read_ahead.lock().unwrap();
        let mut found: Vec<Option<Option<Summary>>> =
            ids.iter().map(|id| ahead.remove(id)).collect();
        drop(ahead);
        let rest: Vec<String> = ids
            .iter()
            .zip(&found)
            .filter(|(_, row)| row.is_none())
            .map(|(id, _)| id.clone())
            .collect();
        let mut read = self
            .routed_many(&rest, || None, |client, ids| client.rows_of(ids, recipient))?
            .into_iter();
        for row in &mut found {
            if row.is_none() {
                *row = Some(read.next().flatten());
            }
        }
        Ok(found.into_iter().map(Option::flatten).collect())
    }

    /// `f` of the client a mailbox is for (a shared account's for one of its labels, the
    /// account's own for every other), with the label as it knows it. Blocking (`f`'s).
    pub(super) fn in_label<T: Scoped>(
        &self,
        view: View,
        label_id: Option<&str>,
        f: impl FnOnce(&Client, Option<&str>) -> Result<T>,
    ) -> Result<T> {
        if let (View::Label(_), Some(label)) = (view, label_id) {
            match self.route_label(label)? {
                Route::Shared(child, label) => {
                    return f(&child, Some(&label)).map(|t| t.scoped(&child.scoped_as()));
                }
                Route::Gone => return Err(gone("label")),
                Route::Own => {}
            }
        }
        f(self, label_id)
    }

    /// The key its ids are scoped with: its shared account's.
    fn scoped_as(&self) -> String {
        self.scope_key().unwrap_or_default().to_string()
    }

    /// The labels to add or remove on a thread of `scope` (a shared account's id, `None`
    /// for the account's own), as its client knows them. Its own system labels (Inbox,
    /// Trash, Spam...) are its own; another account's label is refused (`OtherMailbox`).
    /// So no id of another account's ever reaches a client: Stalwart takes a mailbox id
    /// of another account's as its own. Blocking, as `route`.
    fn labels_for(&self, scope: Option<&str>, labels: &[&str]) -> Result<Vec<String>> {
        labels
            .iter()
            .map(|label| match (self.route_label(label)?, scope) {
                (Route::Own, None) => Ok(label.to_string()),
                (Route::Own, Some(_)) if !label.starts_with(LABEL_PREFIX) => Ok(label.to_string()),
                (Route::Shared(child, label), Some(scope)) if child.scope_key() == Some(scope) => {
                    Ok(label)
                }
                _ => Err(OtherMailbox.into()),
            })
            .collect()
    }

    /// Adds and removes labels on a thread (`Provider::relabel`), of whichever account it
    /// is, refused across accounts (`labels_for`). Blocking (network).
    pub(super) fn relabel_routed(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        self.routed(id, |client, id| {
            let (add, remove) = self.labels_both(client, add, remove)?;
            client.relabel_thread(id, &refs(&add), &refs(&remove))
        })
    }

    /// `relabel_routed` for many threads (`Provider::relabel_many`): each account's in one
    /// go. Blocking (network).
    pub(super) fn relabel_many_routed(
        &self,
        ids: &[String],
        add: &[&str],
        remove: &[&str],
    ) -> Vec<Result<()>> {
        each(
            ids,
            self.routed_many(
                ids,
                || Err(gone("conversation")),
                |client, ids| {
                    Ok(match self.labels_both(client, add, remove) {
                        Ok((add, remove)) => {
                            client.relabel_threads(ids, &refs(&add), &refs(&remove))
                        }
                        Err(error) => each(ids, Err(error)),
                    })
                },
            ),
        )
    }

    /// `labels_for` of the labels to add and those to remove, for `client`'s threads.
    fn labels_both(
        &self,
        client: &Client,
        add: &[&str],
        remove: &[&str],
    ) -> Result<(Vec<String>, Vec<String>)> {
        let scope = client.scope_key();
        Ok((
            self.labels_for(scope, add)?,
            self.labels_for(scope, remove)?,
        ))
    }

    /// A message as `client` saves it: as it is for the account's own; for a shared
    /// account's, the files kept from its own messages named as it knows them, and those
    /// of any other account's (whose ids may be its own too) downloaded here, from theirs,
    /// and attached anew. Blocking (network: those downloads).
    pub(super) fn outgoing_for<'a>(
        &self,
        client: &Client,
        outgoing: &'a Outgoing,
    ) -> Result<Cow<'a, Outgoing>> {
        let Some(account) = client.scope_key() else {
            return Ok(Cow::Borrowed(outgoing));
        };
        let mut own = outgoing.clone();
        let kept = std::mem::take(&mut own.kept);
        for mut file in kept {
            match split(&file.message_id) {
                Some((of, id)) if of == account => {
                    file.message_id = id.to_string();
                    own.kept.push(file);
                }
                _ => own.files.push(OutgoingFile {
                    bytes: self.download(&file.message_id, &file.attachment_id)?,
                    name: file.name,
                    mime: file.mime,
                }),
            }
        }
        Ok(Cow::Owned(own))
    }

    /// Sends a draft as it is saved (`Provider::send_saved_draft`). One kept in a shared
    /// account is read there and sent from the account's own, as any message is, then
    /// deleted there (`Provider::send_draft`). Blocking (network).
    pub(super) fn send_saved_routed(&self, id: &str) -> Result<()> {
        match self.route(id)? {
            Route::Own => self.send_draft_as_saved(id),
            _ => self.send_draft(id, &Outgoing::from(&self.draft(id)?)),
        }
    }

    /// Every label: the account's own, then each shared account's (`Provider::labels`).
    /// Blocking (network: a `Mailbox/get` for each account).
    /// One that fails gives the labels it had (none, if never read).
    pub(super) fn all_labels(&self) -> Result<Vec<Label>> {
        let mut labels = self.fresh_mailboxes()?.labels();
        for child in self.shared()? {
            let theirs = match child.fresh_mailboxes() {
                Ok(mailboxes) => mailboxes.labels(),
                Err(error) => {
                    skipped(&error);
                    let kept = child.mailboxes.lock().unwrap().clone();
                    kept.map(|(_, mailboxes)| mailboxes.labels())
                        .unwrap_or_default()
                }
            };
            labels.extend(theirs.scoped(&child.scoped_as()));
        }
        Ok(labels)
    }

    /// The sidebar counts of these labels, each from its account (`Provider::counts`),
    /// and the labels settled: counted, or with no mailbox (a label no longer shared too).
    /// Those of a shared account that fails are neither, to be counted next time.
    /// Blocking (network: a `Mailbox/get` for each account with a label asked for).
    pub(super) fn count_all(&self, label_ids: &[String]) -> Result<(Counts, Vec<String>)> {
        // `None`: not settled; `Some(None)`: settled, no mailbox.
        let found: Vec<Option<Option<(u32, u32)>>> = self.routed_many(
            label_ids,
            || Some(None),
            |client, ids| match client.count_labels(ids) {
                Ok(counts) => Ok(ids.iter().map(|id| Some(counts.get(id).copied())).collect()),
                Err(error) if client.scope.is_some() => {
                    self.child_failed(&error);
                    Ok(ids.iter().map(|_| None).collect())
                }
                Err(error) => Err(error),
            },
        )?;
        let mut counts = HashMap::new();
        let mut settled = Vec::new();
        for (label, found) in label_ids.iter().zip(found) {
            let Some(count) = found else { continue };
            settled.push(label.clone());
            if let Some(count) = count {
                counts.insert(label.clone(), count);
            }
        }
        Ok((counts, settled))
    }

    /// The point in every account's change feed now (`Provider::profile`); a shared account
    /// that fails is left out, to start from its state the next time (`history_since`).
    /// Blocking (network: an `Email/get` of no message for each account).
    pub(super) fn point_now(&self) -> Result<String> {
        let mut points = Points {
            own: self.email_state()?,
            shared: BTreeMap::new(),
        };
        for child in self.shared()? {
            match child.email_state() {
                Ok(point) => {
                    points.shared.insert(child.scoped_as(), point);
                }
                Err(error) => skipped(&error),
            }
        }
        Ok(points.text())
    }

    /// The first listing's snapshot (`Provider::listing_snapshot`) of every account: the
    /// point in each one's feed, every label and its count. Blocking (network: one request
    /// for each account). A shared account that fails is left out, as in `point_now`.
    pub(super) fn snapshot_all(&self) -> Result<crate::listing::Snapshot> {
        let mut snapshot = self.snapshot()?;
        let mut points = Points {
            own: snapshot.history_id,
            shared: BTreeMap::new(),
        };
        for child in self.shared()? {
            let account = child.scoped_as();
            let theirs = match child.snapshot() {
                Ok(theirs) => theirs,
                Err(error) => {
                    skipped(&error);
                    continue;
                }
            };
            points.shared.insert(account.clone(), theirs.history_id);
            snapshot.labels.extend(theirs.labels.scoped(&account));
            snapshot.counts.extend(
                theirs
                    .counts
                    .into_iter()
                    .map(|(label, count)| (scoped(&account, &label), count)),
            );
        }
        snapshot.history_id = points.text();
        Ok(snapshot)
    }

    /// What changed since `start` in every account (`Provider::history`): the account's own
    /// changes (`changes_since`), and each shared account's threads, never among the new
    /// mail to tell of: their rows read here (`read_ahead`, for `summaries_routed`), so a
    /// shared account whose changes cannot be read has none told, its point kept, and is
    /// asked for them again next time, its rows kept as they are meanwhile. A shared
    /// account new since `start` starts from its state now; the threads of one no longer
    /// shared are said to change, and are gone from then on (`Route::Gone`), its index
    /// forgotten. One that fails otherwise keeps its point, to go on from it next time.
    /// Blocking (network: as `changes_since` for each account, and an `Email/get` of no
    /// message for each new one).
    pub(super) fn history_since(&self, start: &str) -> Result<Changes> {
        if start.len() > MOST_POINT {
            return Err(HistoryExpired.into());
        }
        let points = Points::read(start);
        let children = self.shared()?;
        self.read_ahead.lock().unwrap().clear();
        let mut changes = self.changes_since(&points.own)?;
        let mut latest = Points {
            own: std::mem::take(&mut changes.latest),
            shared: BTreeMap::new(),
        };
        let mut listed: Vec<String> = Vec::new();
        for child in &children {
            let account = child.scoped_as();
            let point = match points.shared.get(&account) {
                Some(since) => child.changes_since(since).and_then(|theirs| {
                    let rows = match theirs.threads.is_empty() {
                        true => Vec::new(),
                        false => child.rows_of(&theirs.threads, false)?,
                    };
                    let mut ahead = self.read_ahead.lock().unwrap();
                    for (thread, row) in theirs.threads.iter().zip(rows) {
                        let thread = scoped(&account, thread);
                        ahead.insert(thread.clone(), row.scoped(&account));
                        changes.threads.push(thread);
                    }
                    Ok(theirs.latest)
                }),
                None => child.email_state(),
            };
            match point {
                Ok(point) => {
                    latest.shared.insert(account.clone(), point);
                    listed.push(account);
                }
                // No longer shared, though the session kept said so: asked for again.
                Err(error) if refused_for(&error, "accountNotFound") => {
                    self.child_failed(&error);
                }
                // Too far back to go on from: every account is listed afresh, as for the
                // account's own.
                Err(error) if error.is::<HistoryExpired>() => return Err(error),
                Err(error) => {
                    skipped(&error);
                    if let Some(since) = points.shared.get(&account) {
                        latest.shared.insert(account.clone(), since.clone());
                    }
                    listed.push(account);
                }
            }
        }
        for account in points.shared.keys() {
            if !listed.contains(account) {
                // Gone, as read ahead: not asked of an account that may answer again.
                let gone = self.forget_shared(account);
                let mut ahead = self.read_ahead.lock().unwrap();
                ahead.extend(gone.iter().map(|thread| (thread.clone(), None)));
                changes.threads.extend(gone);
            }
        }
        changes.latest = latest.text();
        Ok(changes)
    }

    /// The threads of a shared account no longer shared, as its index knew them, and the
    /// index forgotten: from now on its ids are gone (`Route::Gone`).
    fn forget_shared(&self, account: &str) -> Vec<String> {
        self.revoked.lock().unwrap().insert(account.to_string());
        let Some(store) = self.store.lock().unwrap().clone() else {
            return Vec::new();
        };
        let record = format!("{}-{account}", super::sync::INDEX);
        let threads = store
            .load::<super::sync::Index>(&record)
            .map(|index| {
                index
                    .threads()
                    .into_iter()
                    .map(|t| scoped(account, t))
                    .collect()
            })
            .unwrap_or_default();
        store.remove(&record);
        threads
    }
}

impl Client {
    /// A shared account's request failed: told (`skipped`), and the session asked for
    /// again if it was not found (no longer shared, or not for now: `shared`).
    fn child_failed(&self, error: &anyhow::Error) {
        if refused_for(error, "accountNotFound") {
            *self.session.lock().unwrap() = None;
        } else {
            skipped(error);
        }
    }
}

/// Says a shared account was left out of this round, naming no account, mailbox or
/// address (the error's own words may hold them).
fn skipped(error: &anyhow::Error) {
    let why = if crate::mail::retry_later(error) {
        "could not be reached"
    } else {
        "failed"
    };
    eprintln!("nimbra: a shared mailbox {why}; it is read again on the next check");
}

/// Borrowed, as the clients' own methods take them.
fn refs(labels: &[String]) -> Vec<&str> {
    labels.iter().map(String::as_str).collect()
}

/// One result for each id: `found`'s, or its error for each (`mail::Errors`).
fn each(ids: &[String], found: Result<Vec<Result<()>>>) -> Vec<Result<()>> {
    match found {
        Ok(found) => found,
        Err(error) => {
            let mut errors = crate::mail::Errors::new(error);
            ids.iter().map(|_| Err(errors.next())).collect()
        }
    }
}

#[cfg(test)]
mod tests;
