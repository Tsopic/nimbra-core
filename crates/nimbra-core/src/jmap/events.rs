//! New mail as the server says it comes: RFC 8887 WebSocket push when advertised, falling
//! back to RFC 8620 7.3 Server-Sent Events when an upgrade is blocked. A thread of its
//! own wakes `wait_for_change` as soon as mail or mailboxes move, as IMAP IDLE does.
//!
//! - It asks for Email and Mailbox changes, a ping every 30 seconds, and a stream that
//!   stays open. A stream that goes quiet for three pings is taken as dropped.
//! - The first SSE event says where things are (Fastmail's "connect"): it wakes
//!   nothing, unless it differs from what an earlier stream said, which is a change missed
//!   while reconnecting.
//!   WebSocket changes have no assumed baseline: the first real change wakes the app.
//!   Every WebSocket reconnect wakes a catch-up check even without a new event.
//! - Each wait hands the thread the current session's stream URLs and account. When a
//!   fetched-again session moved them, the open stream ends and the new one opens at
//!   once (a WebSocket at once; SSE at its next event or ping).
//! - A burst of changes (a filter moving mail, a batch arriving) wakes one sync, not one
//!   each: after the first, a wait lets more come while each follows the last within
//!   `SETTLE_QUIET`, for at most `SETTLE_MOST`.
//! - A failed or dropped stream is opened again after 5 seconds, twice as long each time up
//!   to 5 minutes. A refused token stops it for good, so the same refused token is never
//!   sent again and again; the app's own checks then find the sign-in refused.
//! - While it is not running (no session yet, a server with no stream, or stopped),
//!   `wait_for_change` is false at once, and the app checks on its timer as for Gmail.
//! - The thread holds the stream's URL, shared refreshable credentials and what it shares with the client
//!   (`Watch`), never the client: when the client goes, the thread ends at its next event
//!   or ping.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;

use super::{Client, expand};
use crate::mail::{PushStatus, PushTransport};

/// The ping the server is asked for, in seconds.
const PING: u32 = 30;
/// How long a stream may say nothing: three pings.
const QUIET_LIMIT: Duration = Duration::from_secs(3 * PING as u64);
/// Waits before opening the stream again after it failed: the first, the most.
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_MOST: Duration = Duration::from_secs(5 * 60);
/// A stream that lasted this long starts the waits over.
const LASTED: Duration = Duration::from_secs(60);
/// The longest line read of the stream.
const MAX_LINE: u64 = 256 * 1024;
/// The types whose changes wake the app.
const TYPES: [&str; 2] = ["Email", "Mailbox"];
/// After a change wakes a wait, how long it waits for the next of a burst, and for the
/// whole burst at most: what it adds to a lone change's delay, and to a burst's.
const SETTLE_QUIET: Duration = Duration::from_millis(20);
const SETTLE_MOST: Duration = Duration::from_millis(60);

/// What the stream's thread and the client share. The thread holds this, never the client.
#[derive(Default)]
pub(crate) struct Watch {
    state: Mutex<Watching>,
    pub(super) requests: super::websocket::Requests,
    collaboration_types: Mutex<Vec<String>>,
    collaboration_accounts: Mutex<HashMap<String, String>>,
    collaboration_generation: std::sync::atomic::AtomicU64,
    /// Where the stream is opened, from the latest session `wait` saw.
    endpoint: Mutex<Option<Endpoint>>,
    endpoint_generation: std::sync::atomic::AtomicU64,
    /// Signalled when a change is announced, and when the thread stops or gives up.
    wake: Condvar,
    /// The counts the last sync read with its change feed (`sync::SyncedCounts`).
    pub(super) synced_counts: Mutex<Option<super::sync::SyncedCounts>>,
}

/// The stream's URLs and account, from one session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub websocket: Option<String>,
    pub events: Option<String>,
    pub account: String,
}

#[derive(Default)]
struct Watching {
    started: bool,
    status: PushStatus,
    /// Latest Email push awaiting a matching Email/changes result. Never logged.
    pending_email: Option<(String, SystemTime)>,
    /// The thread gave up for good (the token was refused).
    off: bool,
    /// The client is gone.
    stop: bool,
    /// Changes the server announced, and how many of them a wait has returned for.
    announced: u64,
    seen: u64,
}

/// Drop on every exit path, including malformed frames and timeouts.
pub(super) struct Stream<'a>(&'a Watch);

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        self.0.set_status(PushStatus::Retrying);
    }
}

impl Stream<'_> {
    pub(super) fn changed(&self, change: StateChange) {
        if change == StateChange::Unchanged {
            return;
        }
        let mut state = self.0.state.lock().unwrap();
        if let StateChange::Email(email) = change {
            state.pending_email = Some((email, SystemTime::now()));
        }
        state.announced += 1;
        self.0.wake.notify_all();
    }
}

impl Watch {
    /// A replay-safe read on the active socket. None permits HTTP fallback for reads
    /// only; mutating or unrecognised methods are never dispatched here.
    pub(super) fn request(&self, body: &[u8]) -> Option<Vec<u8>> {
        if self.stopped() {
            return None;
        }
        self.requests.request(body)
    }

    /// Configure supported collaboration data types. A change reaches an open stream
    /// through the endpoint its next wait publishes (the SSE URL names the types).
    pub(super) fn set_collaboration_types(&self, types: &[&str]) {
        *self.collaboration_types.lock().unwrap() = types
            .iter()
            .filter(|kind| {
                matches!(
                    **kind,
                    "AddressBook"
                        | "ContactCard"
                        | "Contact"
                        | "ContactGroup"
                        | "Calendar"
                        | "CalendarEvent"
                )
            })
            .map(|kind| (*kind).to_owned())
            .collect();
    }

    /// Targets may differ from the primary mail account.
    pub(super) fn set_collaboration_accounts(&self, accounts: &[(&str, &str)]) {
        *self.collaboration_accounts.lock().unwrap() = accounts
            .iter()
            .map(|(kind, account)| ((*kind).to_owned(), (*account).to_owned()))
            .collect();
    }

    /// Records where the stream should be. A change ends the open stream (its thread
    /// opens the new one) and is counted, so a stream knows it is stale.
    pub(super) fn publish(&self, endpoint: Endpoint) {
        {
            let mut current = self.endpoint.lock().unwrap();
            if current.as_ref() == Some(&endpoint) {
                return;
            }
            *current = Some(endpoint);
            self.endpoint_generation
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        self.requests.wake();
    }

    fn endpoint(&self) -> Option<(Endpoint, u64)> {
        let endpoint = self.endpoint.lock().unwrap();
        let generation = self.endpoint_generation();
        endpoint.clone().map(|endpoint| (endpoint, generation))
    }

    pub(super) fn endpoint_generation(&self) -> u64 {
        self.endpoint_generation
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub(super) fn collaboration_reconnect(&self) {
        if !self.collaboration_types.lock().unwrap().is_empty() {
            self.collaboration_generation
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    pub(super) fn collaboration_generation(&self) -> u64 {
        self.collaboration_generation
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub(super) fn data_types(&self) -> Vec<String> {
        TYPES
            .iter()
            .map(|kind| (*kind).to_owned())
            .chain(self.collaboration_types.lock().unwrap().iter().cloned())
            .collect()
    }

    pub(super) fn collaboration_changed(
        &self,
        data: &str,
        account: &str,
        known: &mut HashMap<String, String>,
        first: bool,
    ) {
        let Ok(value) = serde_json::from_str::<Value>(data) else {
            return;
        };
        if value["@type"] != "StateChange" {
            return;
        }
        let accounts = self.collaboration_accounts.lock().unwrap();
        let mut changed = false;
        for kind in self.collaboration_types.lock().unwrap().iter() {
            let target = accounts.get(kind).map(String::as_str).unwrap_or(account);
            let states = &value["changed"][target];
            if let Some(next) = states.get(kind).and_then(Value::as_str) {
                let previous = known.insert(format!("{target}/{kind}"), next.to_owned());
                changed |= previous.as_deref() != Some(next) && !(first && previous.is_none());
            }
        }
        if changed {
            self.collaboration_generation
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.announce();
        }
    }

    pub(super) fn status(&self) -> PushStatus {
        let state = self.state.lock().unwrap();
        if state.off || state.stop {
            PushStatus::Polling
        } else {
            state.status
        }
    }

    fn set_status(&self, status: PushStatus) {
        let mut state = self.state.lock().unwrap();
        state.pending_email = None;
        state.status = status;
    }

    /// Push says only that something changed. Attribute new mail to this stream
    /// conservatively: the API must reach the exact state the stream announced.
    pub(super) fn inbox_arrived(&self, latest: &str) {
        let mut state = self.state.lock().unwrap();
        let Some((email, at)) = &state.pending_email else {
            return;
        };
        if email != latest {
            return;
        }
        let at = *at;
        state.pending_email = None;
        if let PushStatus::Listening { last_inbox, .. } = &mut state.status {
            *last_inbox = Some(at);
        }
    }

    pub(super) fn connected(&self, via: PushTransport) -> Stream<'_> {
        self.set_status(PushStatus::Listening {
            via,
            last_inbox: None,
        });
        Stream(self)
    }

    pub(super) fn announce(&self) {
        self.state.lock().unwrap().announced += 1;
        self.wake.notify_all();
    }

    pub(super) fn stopped(&self) -> bool {
        self.state.lock().unwrap().stop
    }

    fn give_up(&self) {
        self.state.lock().unwrap().off = true;
        self.wake.notify_all();
    }

    /// Ends the thread at its next event or ping.
    pub(crate) fn stop(&self) {
        self.state.lock().unwrap().stop = true;
        self.wake.notify_all();
        // An idle WebSocket thread sleeps in its poller, not on the condvar.
        self.requests.wake();
    }

    /// Waits for `wait`, or less if stopped meanwhile. False when stopped.
    fn pause(&self, wait: Duration) -> bool {
        self.set_status(PushStatus::Retrying);
        let state = self.state.lock().unwrap();
        let (state, _) = self
            .wake
            .wait_timeout_while(state, wait, |s| !s.stop)
            .unwrap();
        !state.stop
    }

    /// Lets a burst of changes settle once one woke a wait: waits while more keep coming,
    /// each within `SETTLE_QUIET` of the one before, for at most `SETTLE_MOST`, and never
    /// past `deadline`. Returns at once when stopped or given up.
    fn settle<'a>(
        &self,
        mut state: MutexGuard<'a, Watching>,
        deadline: Option<Instant>,
    ) -> MutexGuard<'a, Watching> {
        let most = Instant::now() + SETTLE_MOST;
        let until = deadline.map_or(most, |deadline| deadline.min(most));
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || state.off || state.stop {
                return state;
            }
            let before = state.announced;
            let (next, waited) = self
                .wake
                .wait_timeout_while(state, SETTLE_QUIET.min(left), |s| {
                    s.announced == before && !s.off && !s.stop
                })
                .unwrap();
            state = next;
            if waited.timed_out() {
                return state;
            }
        }
    }

    /// Whether the thread gave up for good.
    #[cfg(test)]
    pub(crate) fn is_off(&self) -> bool {
        self.state.lock().unwrap().off
    }

    #[cfg(test)]
    pub(super) fn announced(&self) -> u64 {
        self.state.lock().unwrap().announced
    }
}

/// The wait before the next try, after one of `retry` failed: twice as long, to a limit.
pub(crate) fn next_retry(retry: Duration) -> Duration {
    (retry * 2).clamp(RETRY_FIRST, RETRY_MOST)
}

/// How a stream ended.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Ended {
    /// The token was refused: never again.
    Refused,
    /// The client is gone.
    Stopped,
    /// It failed, or the server ended it: open it again.
    Dropped,
    Unavailable,
    /// The WebSocket transport was blocked or unsupported; try SSE instead.
    Blocked,
    /// The session moved the stream (another URL or account): open the new one now.
    Moved,
}

impl Client {
    /// Waits up to `timeout` for the server to say something changed (`Provider::
    /// wait_for_change`), starting the stream's thread the first time. False at once while
    /// it cannot run (see the module's notes). Not blocking beyond `timeout`; no network of
    /// its own (the thread's is apart).
    pub(super) fn wait(&self, timeout: Duration) -> bool {
        let deadline = Instant::now().checked_add(timeout);
        let Some(session) = self.session.lock().unwrap().clone() else {
            return false;
        };
        if session.event_source_url.is_none() && session.web_socket_url.is_none() {
            return false;
        }
        let ping = PING.to_string();
        let events = session.event_source_url.as_ref().map(|template| {
            expand(
                template,
                &[
                    ("types", &self.watch.data_types().join(",")),
                    ("closeafter", "no"),
                    ("ping", &ping),
                ],
            )
            // `types` is a list: its commas stay commas.
            .replace("%2C", ",")
        });
        // Before the thread starts, and again whenever the session was fetched anew.
        self.watch.publish(Endpoint {
            websocket: session.web_socket_url.clone(),
            events,
            account: session.account_id.clone(),
        });
        let mut state = self.watch.state.lock().unwrap();
        if state.off || state.stop {
            return false;
        }
        if !state.started {
            state.started = true;
            state.status = PushStatus::Connecting;
            let watch = self.watch.clone();
            let authorization = self.authorization.clone();
            #[cfg(test)]
            let routes = crate::fetching::routes();
            let spawned = std::thread::Builder::new()
                .name("nimbra-jmap-events".into())
                .spawn(move || {
                    #[cfg(test)]
                    crate::fetching::set_routes(routes);
                    watch_stream(&watch, &authorization);
                });
            if spawned.is_err() {
                state.off = true;
                return false;
            }
        }
        let (mut state, _) = self
            .watch
            .wake
            .wait_timeout_while(state, timeout, |s| {
                s.announced == s.seen && !s.off && !s.stop
            })
            .unwrap();
        let changed = state.announced != state.seen;
        if changed {
            // One sync for the burst: what comes meanwhile is in its feed.
            state = self.watch.settle(state, deadline);
        }
        state.seen = state.announced;
        changed
    }

    #[cfg(test)]
    pub(crate) fn watch(&self) -> &std::sync::Arc<Watch> {
        &self.watch
    }
}

/// The stream's thread: opens it, again after it drops, until it is stopped or refused.
fn watch_stream(watch: &Watch, credentials: &super::Credentials) {
    let mut retry = RETRY_FIRST;
    // The states the last stream said, by type: what the next one's first event is
    // compared with. Only for the account they were said for.
    let mut known: HashMap<String, String> = HashMap::new();
    let mut known_for: Option<String> = None;
    let mut reconnect = false;
    // A WebSocket URL an intermediary refused: SSE for it from then on.
    let mut blocked: Option<String> = None;
    loop {
        if watch.stopped() {
            return;
        }
        let Some((endpoint, generation)) = watch.endpoint() else {
            watch.give_up();
            return;
        };
        if known_for.as_deref() != Some(endpoint.account.as_str()) {
            known.clear();
            known_for = Some(endpoint.account.clone());
        }
        let account = endpoint.account.as_str();
        let url = endpoint.events.as_deref();
        let websocket = endpoint
            .websocket
            .as_deref()
            .filter(|socket| blocked.as_deref() != Some(*socket));
        watch.set_status(PushStatus::Connecting);
        let opened = Instant::now();
        let Ok(authorization) = credentials.header() else {
            if !watch.pause(retry) {
                return;
            }
            retry = next_retry(retry);
            continue;
        };
        let ended = if let Some(socket_url) = websocket {
            super::websocket::listen(
                watch,
                socket_url,
                &authorization,
                account,
                &mut known,
                reconnect,
                generation,
            )
        } else if let Some(url) = url {
            listen(watch, url, &authorization, account, &mut known, generation)
        } else {
            watch.give_up();
            return;
        };
        let ended = match (ended, url) {
            (Ended::Unavailable, Some(url)) if !watch.stopped() => {
                listen(watch, url, &authorization, account, &mut known, generation)
            }
            (ended, _) => ended,
        };
        reconnect = true;
        match ended {
            Ended::Refused => {
                watch.give_up();
                return;
            }
            Ended::Stopped => return,
            Ended::Dropped | Ended::Unavailable => {}
            Ended::Blocked => {
                blocked = websocket.map(str::to_owned);
                // Try SSE immediately when an intermediary refuses the upgrade.
                continue;
            }
            Ended::Moved => {
                retry = RETRY_FIRST;
                continue;
            }
        }
        if opened.elapsed() >= LASTED {
            retry = RETRY_FIRST;
        }
        if !watch.pause(retry) {
            return;
        }
        retry = next_retry(retry);
    }
}

/// Reads one stream until it ends.
fn listen(
    watch: &Watch,
    url: &str,
    authorization: &str,
    account: &str,
    known: &mut HashMap<String, String>,
    generation: u64,
) -> Ended {
    let answer = crate::http::streaming(QUIET_LIMIT)
        .get(url)
        .set("Authorization", authorization)
        .set("Accept", "text/event-stream")
        .call();
    let response = match answer {
        Ok(response) => response,
        Err(ureq::Error::Status(401 | 403, _)) => return Ended::Refused,
        Err(_) => return Ended::Dropped,
    };
    // Keep accepting servers that omit the media type. For those, wait for
    // an actual event before reporting an open stream.
    let connected = || watch.connected(PushTransport::EventSource);
    let mut stream = response
        .content_type()
        .eq_ignore_ascii_case("text/event-stream")
        .then(connected);
    let mut reader = BufReader::new(response.into_reader());
    let mut first = true;
    let mut event = String::new();
    let mut data = String::new();
    loop {
        if watch.stopped() {
            return Ended::Stopped;
        }
        if watch.endpoint_generation() != generation {
            return Ended::Moved;
        }
        let mut line = String::new();
        match (&mut reader).take(MAX_LINE).read_line(&mut line) {
            Ok(0) | Err(_) => return Ended::Dropped,
            Ok(_) if !line.ends_with('\n') => return Ended::Dropped,
            Ok(_) => {}
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            // The end of an event.
            if event.is_empty() || event == "state" {
                watch.collaboration_changed(&data, account, known, first);
            }
            if (event.is_empty() || event == "state")
                && let Some(changed) = changed_states(&data, account, known, first)
            {
                let stream = stream.get_or_insert_with(connected);
                if first && changed != StateChange::Unchanged {
                    // A reconnect baseline can wake catch-up but proves no delivery.
                    watch.announce();
                } else {
                    stream.changed(changed);
                }
                first = false;
            }
            event.clear();
            data.clear();
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => event = value.to_string(),
            "data" => {
                if !data.is_empty() {
                    data.push('\n');
                }
                if data.len() + value.len() <= MAX_LINE as usize {
                    data.push_str(value);
                }
            }
            _ => {}
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StateChange {
    Unchanged,
    Mailbox,
    Email(String),
}

/// Reads a state event (a `StateChange`, RFC 8620 7.1): whether the account's mail or
/// mailboxes moved since `known`, which it updates. The first event of a stream (`first`)
/// moves nothing unless an earlier stream said otherwise. `None` for an event that is not a
/// state change.
pub(crate) fn changed_states(
    data: &str,
    account: &str,
    known: &mut HashMap<String, String>,
    first: bool,
) -> Option<StateChange> {
    let value: Value = serde_json::from_str(data).ok()?;
    if value.get("@type").and_then(Value::as_str) != Some("StateChange") {
        return None;
    }
    let states = &value["changed"][account];
    let mut advance = |kind: &str| {
        let next = states.get(kind)?.as_str()?;
        let previous = known.insert(kind.to_owned(), next.to_owned());
        let baseline = first && previous.is_none();
        (!baseline && previous.as_deref() != Some(next)).then_some(next)
    };
    // Update both cursors even when a single push announces both changes.
    let email = advance("Email");
    let mailbox = advance("Mailbox");
    Some(match (email, mailbox) {
        (Some(state), _) => StateChange::Email(state.to_owned()),
        (None, Some(_)) => StateChange::Mailbox,
        (None, None) => StateChange::Unchanged,
    })
}

#[cfg(test)]
mod tests;
