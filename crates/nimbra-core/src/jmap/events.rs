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
//! - A failed or dropped stream is opened again after 5 seconds, twice as long each time up
//!   to 5 minutes. A refused token stops it for good, so the same refused token is never
//!   sent again and again; the app's own checks then find the sign-in refused.
//! - While it is not running (no session yet, a server with no stream, or stopped),
//!   `wait_for_change` is false at once, and the app checks on its timer as for Gmail.
//! - The thread holds the stream's URL, the `Authorization` header (token or password) and what it shares with the client
//!   (`Watch`), never the client: when the client goes, the thread ends at its next event
//!   or ping.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{Client, expand};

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

/// What the stream's thread and the client share. The thread holds this, never the client.
#[derive(Default)]
pub(crate) struct Watch {
    state: Mutex<Watching>,
    /// Signalled when a change is announced, and when the thread stops or gives up.
    wake: Condvar,
}

#[derive(Default)]
struct Watching {
    started: bool,
    /// The thread gave up for good (the token was refused).
    off: bool,
    /// The client is gone.
    stop: bool,
    /// Changes the server announced, and how many of them a wait has returned for.
    announced: u64,
    seen: u64,
    /// Bumped on wake from sleep or network change to drop stale streams and end waits.
    resets: u64,
}

impl Watch {
    pub(super) fn announce(&self) {
        self.state.lock().unwrap().announced += 1;
        self.wake.notify_all();
    }

    pub(super) fn stopped(&self) -> bool {
        self.state.lock().unwrap().stop
    }

    pub(super) fn resets(&self) -> u64 {
        self.state.lock().unwrap().resets
    }

    /// Wakes any waiter and backoff pause, and asks the stream to reconnect.
    pub(crate) fn reset(&self) {
        self.state.lock().unwrap().resets += 1;
        self.wake.notify_all();
    }

    fn give_up(&self) {
        self.state.lock().unwrap().off = true;
        self.wake.notify_all();
    }

    /// Ends the thread at its next event or ping.
    pub(crate) fn stop(&self) {
        self.state.lock().unwrap().stop = true;
        self.wake.notify_all();
    }

    /// Waits for `wait`, or less if stopped or reset meanwhile. False when stopped.
    fn pause(&self, wait: Duration) -> (bool, bool) {
        let state = self.state.lock().unwrap();
        let resets = state.resets;
        let (state, _) = self
            .wake
            .wait_timeout_while(state, wait, |s| !s.stop && s.resets == resets)
            .unwrap();
        (!state.stop, state.resets != resets)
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
}

impl Client {
    /// Waits up to `timeout` for the server to say something changed (`Provider::
    /// wait_for_change`), starting the stream's thread the first time. False at once while
    /// it cannot run (see the module's notes). Not blocking beyond `timeout`; no network of
    /// its own (the thread's is apart).
    pub(super) fn wait(&self, timeout: Duration) -> bool {
        let Some(session) = self.session.lock().unwrap().clone() else {
            return false;
        };
        if session.event_source_url.is_none() && session.web_socket_url.is_none() {
            return false;
        }
        let mut state = self.watch.state.lock().unwrap();
        if state.off || state.stop {
            return false;
        }
        if !state.started {
            state.started = true;
            let ping = PING.to_string();
            let url = session.event_source_url.as_ref().map(|template| {
                expand(
                    template,
                    &[
                        ("types", &TYPES.join(",")),
                        ("closeafter", "no"),
                        ("ping", &ping),
                    ],
                )
                // `types` is a list: its commas stay commas.
                .replace("%2C", ",")
            });
            let websocket = session.web_socket_url.clone();
            let watch = self.watch.clone();
            let authorization = self.authorization.clone();
            // The account's own and every shared one's.
            let accounts: Vec<String> = std::iter::once(session.account_id.clone())
                .chain(session.shared.iter().map(|shared| shared.id.clone()))
                .collect();
            #[cfg(test)]
            let routes = crate::fetching::routes();
            let spawned = std::thread::Builder::new()
                .name("nimbra-jmap-events".into())
                .spawn(move || {
                    #[cfg(test)]
                    crate::fetching::set_routes(routes);
                    watch_stream(
                        &watch,
                        websocket.as_deref(),
                        url.as_deref(),
                        &authorization,
                        &accounts,
                    );
                });
            if spawned.is_err() {
                state.off = true;
                return false;
            }
        }
        let resets = state.resets;
        let (mut state, _) = self
            .watch
            .wake
            .wait_timeout_while(state, timeout, |s| {
                s.announced == s.seen && s.resets == resets && !s.off && !s.stop
            })
            .unwrap();
        let changed = state.announced != state.seen;
        let reset = state.resets != resets;
        state.seen = state.announced;
        changed || reset
    }

    #[cfg(test)]
    pub(crate) fn watch(&self) -> &std::sync::Arc<Watch> {
        &self.watch
    }
}

/// The stream's thread: opens it, again after it drops, until it is stopped or refused.
fn watch_stream(
    watch: &Watch,
    mut websocket: Option<&str>,
    url: Option<&str>,
    authorization: &str,
    accounts: &[String],
) {
    let mut retry = RETRY_FIRST;
    // The states the last stream said, by account and type: what the next one's first event
    // is compared with.
    let mut known: HashMap<String, String> = HashMap::new();
    let mut reconnect = false;
    loop {
        if watch.stopped() {
            return;
        }
        let opened = Instant::now();
        let resets = watch.resets();
        let ended = if let Some(socket_url) = websocket {
            super::websocket::listen(
                watch,
                socket_url,
                authorization,
                accounts,
                &mut known,
                reconnect,
            )
        } else if let Some(url) = url {
            listen(watch, url, authorization, accounts, &mut known)
        } else {
            watch.give_up();
            return;
        };
        let ended = match (ended, url) {
            (Ended::Unavailable, Some(url)) if !watch.stopped() => {
                listen(watch, url, authorization, accounts, &mut known)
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
                websocket = None;
                // Try SSE immediately when an intermediary refuses the upgrade.
                continue;
            }
        }
        if watch.resets() != resets {
            // Dropped to be opened again at once (`reset`: the computer woke, say).
            retry = RETRY_FIRST;
            continue;
        }
        if opened.elapsed() >= LASTED {
            retry = RETRY_FIRST;
        }
        let (keep_going, reset) = watch.pause(crate::watching::jittered(retry));
        if !keep_going {
            return;
        }
        retry = if reset {
            RETRY_FIRST
        } else {
            next_retry(retry)
        };
    }
}

/// Reads one stream until it ends.
fn listen(
    watch: &Watch,
    url: &str,
    authorization: &str,
    accounts: &[String],
    known: &mut HashMap<String, String>,
) -> Ended {
    let answer = crate::http::streaming(QUIET_LIMIT)
        .get(url)
        .set("Authorization", authorization)
        .set("Accept", "text/event-stream")
        .call();
    let response = match answer {
        Ok(response) => response,
        Err(crate::http::Error::Status(401 | 403, _)) => return Ended::Refused,
        Err(_) => return Ended::Dropped,
    };
    let mut reader = BufReader::new(response.into_reader());
    let mut first = true;
    let mut event = String::new();
    let mut data = String::new();
    loop {
        if watch.stopped() {
            return Ended::Stopped;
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
            if (event.is_empty() || event == "state")
                && let Some(changed) = changed_states(&data, accounts, known, first)
            {
                first = false;
                if changed {
                    watch.announce();
                }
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

/// Reads a state event (a `StateChange`, RFC 8620 7.1): whether the mail or mailboxes of
/// any of `accounts` (the account's own and its shared ones) moved since `known`, which it
/// updates. The first event of a stream (`first`)
/// moves nothing unless an earlier stream said otherwise. `None` for an event that is not a
/// state change.
pub(crate) fn changed_states(
    data: &str,
    accounts: &[String],
    known: &mut HashMap<String, String>,
    first: bool,
) -> Option<bool> {
    let value: Value = serde_json::from_str(data).ok()?;
    if value.get("@type").and_then(Value::as_str) != Some("StateChange") {
        return None;
    }
    let mut changed = false;
    for account in accounts {
        let Some(states) = value
            .get("changed")
            .and_then(|changed| changed.get(account))
            .and_then(Value::as_object)
        else {
            continue;
        };
        for kind in TYPES {
            let Some(state) = states.get(kind).and_then(Value::as_str) else {
                continue;
            };
            let before = known.insert(format!("{account}/{kind}"), state.to_string());
            if before.as_deref() != Some(state) && (!first || before.is_some()) {
                changed = true;
            }
        }
    }
    Some(changed)
}
