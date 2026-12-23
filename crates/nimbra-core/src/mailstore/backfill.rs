//! The background fill: older mail kept page by page, newest to oldest, through the
//! account's All Mail, so search and scrolling find it on the device; then the messages of
//! every thread kept, a few at a time, newest first, so each opens at once, offline too,
//! and search finds the words in them. Resumable (where it is, is All Mail's edge and the
//! threads without their messages in the store), bounded (a page or a few threads, then a
//! pause; longer pauses when the server says to slow down) and stopped at the window the
//! user chose. The app decides when it runs (`Backfill::start`, or `backfill_step` step by
//! step).

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use super::network::{Extended, extend};
use super::{MailStore, all_mail_of, down_to_window, locked, mailboxes, rows_of};
use crate::mail::{self, View};

/// How long mail is kept on the device: the setting "Keep mail on this Mac for". It
/// bounds what the store keeps (a thread whose latest message is older goes, drafts
/// aside), how far back the background fill goes, and so how much room the mail takes.
/// Kept in the store (`MailStore::window`, `set_window`).
///
/// A name it does not know (a newer version's choice) reads as the default, so a settings
/// file, a backup or a store written by a newer version still opens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
pub enum Window {
    OneWeek,
    OneMonth,
    ThreeMonths,
    SixMonths,
    #[default]
    OneYear,
    TwoYears,
    FiveYears,
    Everything,
}

impl Window {
    /// Every choice, shortest first, for the Settings row.
    pub const ALL: [Window; 8] = [
        Window::OneWeek,
        Window::OneMonth,
        Window::ThreeMonths,
        Window::SixMonths,
        Window::OneYear,
        Window::TwoYears,
        Window::FiveYears,
        Window::Everything,
    ];

    /// How many days it keeps, `None` for everything.
    pub fn days(self) -> Option<i64> {
        Some(match self {
            Window::OneWeek => 7,
            Window::OneMonth => 30,
            Window::ThreeMonths => 91,
            Window::SixMonths => 182,
            Window::OneYear => 365,
            Window::TwoYears => 730,
            Window::FiveYears => 1826,
            Window::Everything => return None,
        })
    }

    /// The oldest time it keeps, `None` for everything: the start (UTC) of the day that
    /// many days back, so it moves once a day, not with every check. A cutoff that moved
    /// with the clock had the prune (`MailStore::prune`) set every mailbox's edge again on
    /// each sync, and forget where the server's page past the window starts.
    pub fn cutoff_ms(self, now_ms: i64) -> Option<i64> {
        const DAY_MS: i64 = 24 * 60 * 60 * 1000;
        self.days()
            .map(|days| (now_ms - days * DAY_MS).div_euclid(DAY_MS) * DAY_MS)
    }
}

impl<'de> Deserialize<'de> for Window {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        // The derived `Debug` and `Serialize` both write the variant's name.
        Ok(Window::ALL
            .into_iter()
            .find(|window| format!("{window:?}") == name)
            .unwrap_or_default())
    }
}

/// How fast the fill goes.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// Between two pages, at least. Gmail's own pace is its rate limit's (`quota.rs`):
    /// the fill's requests go in the background, so they wait for units and give way to
    /// everything else. This only spaces out providers without one (IMAP).
    pub pause: Duration,
    /// The longest wait after the server said to slow down, or a failure.
    pub longest_wait: Duration,
    /// The most bytes of messages (`Provider::downloaded`) the fill downloads in any 24
    /// hours, for a server that holds an account back for hours past a daily limit (Gmail
    /// over IMAP: about 2,500 MB). Past it, the fill waits until that much of the day has
    /// gone by. `None`: no budget.
    pub daily_bytes: Option<u64>,
}

impl Pace {
    /// A page a second at least, waits up to ten minutes, no daily budget.
    pub const DEFAULT: Pace = Pace {
        pause: Duration::from_secs(1),
        longest_wait: Duration::from_secs(10 * 60),
        daily_bytes: None,
    };
}

impl Default for Pace {
    fn default() -> Self {
        Pace::DEFAULT
    }
}

/// Hours the daily budget looks back over.
const DAY_HOURS: u64 = 24;

/// Hours since 1970, and seconds, at `now`.
fn hour_of(now: SystemTime) -> (u64, u64) {
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    (secs / 3600, secs)
}

/// How long the fill waits before its next step, with `limit` bytes a day and `by_hour`
/// downloaded (`MailStore::fill_bytes`): `None` while there is room. Room comes back as
/// the oldest hours drop out of the last 24.
fn budget_wait(by_hour: &[(u64, u64)], limit: u64, now: SystemTime) -> Option<Duration> {
    let (hour, secs) = hour_of(now);
    let mut recent: Vec<(u64, u64)> = by_hour
        .iter()
        .copied()
        .filter(|(h, _)| h + DAY_HOURS > hour)
        .collect();
    let mut used: u64 = recent.iter().map(|(_, bytes)| bytes).sum();
    if used < limit {
        return None;
    }
    recent.sort_unstable();
    let mut free_at = hour + DAY_HOURS;
    for (h, bytes) in recent {
        used -= bytes;
        if used < limit {
            free_at = h + DAY_HOURS;
            break;
        }
    }
    Some(Duration::from_secs(
        (free_at * 3600).saturating_sub(secs).max(60),
    ))
}

/// `by_hour` with `bytes` more at `now`, and the hours past the last 24 gone.
fn add_bytes(by_hour: &mut Vec<(u64, u64)>, bytes: u64, now: SystemTime) {
    let (hour, _) = hour_of(now);
    by_hour.retain(|(h, _)| h + DAY_HOURS > hour);
    match by_hour.iter_mut().find(|(h, _)| *h == hour) {
        Some((_, kept)) => *kept += bytes,
        None => by_hour.push((hour, bytes)),
    }
}

/// What one step of the fill did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// A page was kept; there is more within the window.
    More,
    /// It has reached the window (or the account's oldest mail).
    Done,
}

/// How far the fill is.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Progress {
    /// Threads kept of All Mail.
    pub threads: u64,
    /// The oldest date All Mail is kept back to, without a gap.
    pub oldest_ms: Option<i64>,
    /// All Mail's rows are kept back to the window or the account's oldest mail.
    pub listed: bool,
    /// So are its messages' rows, one each (`super::stored_messages_name`), when they are
    /// kept for the lists of messages one by one (`network::keep_messages_all_mail`): every
    /// such list then opens from the store. True when they are not (no list of messages
    /// kept, or a provider whose messages each cost a request).
    pub messages_listed: bool,
    /// Rows of All Mail's messages one by one listed so far (`messages_listed`), 0 when
    /// they are not kept.
    pub messages: u64,
    /// Threads kept with their messages, and without them yet.
    pub with_messages: u64,
    pub without_messages: u64,
    /// Both: every thread back to the window is kept with its messages.
    pub done: bool,
    /// A job is running (`Backfill`), and paused.
    pub running: bool,
    pub paused: bool,
    /// Why the last step failed, when it did; `None` once one goes through.
    pub stalled: Option<Stalled>,
    /// When it tries again after that failure; `None` when it has stopped (signed out).
    pub retry_at: Option<SystemTime>,
    /// When the step under way started; `None` between steps.
    pub step_since: Option<Instant>,
}

/// Why a step of the fill failed, for the app to say. Never what the server said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stalled {
    Offline,
    SignedOut,
    /// The server asked to slow down (Gmail's rate limit, or a 429).
    SlowDown,
    /// Anything else: the server did not answer, or answered with an error.
    NoAnswer,
    /// The day's download budget is used (`Pace::daily_bytes`).
    DailyLimit,
}

impl Stalled {
    /// Why `error` failed a step; `None` when it was only the account's other requests
    /// keeping its request slots taken (`mail::Busy`): no failure to show.
    fn of(error: &anyhow::Error) -> Option<Stalled> {
        Some(if error.is::<mail::Offline>() {
            Stalled::Offline
        } else if error.is::<mail::SignedOut>() {
            Stalled::SignedOut
        } else if rate_limited(error) {
            Stalled::SlowDown
        } else if error.is::<mail::Busy>() {
            return None;
        } else {
            Stalled::NoAnswer
        })
    }

    /// Worth ending its wait for (`Backfill::wake`): the network or the server may be back.
    /// A rate limit's backoff and the day's budget are waited out.
    fn wakes(self) -> bool {
        matches!(self, Stalled::Offline | Stalled::NoAnswer)
    }

    /// In a few words, for the log.
    fn words(self) -> &'static str {
        match self {
            Stalled::Offline => "offline",
            Stalled::SignedOut => "signed out",
            Stalled::SlowDown => "the server asked to slow down",
            Stalled::NoAnswer => "the server did not answer",
            Stalled::DailyLimit => "the day's download budget is used",
        }
    }
}

impl Progress {
    /// What the fill is at, in a few words for the log; `None` once done.
    pub fn stage(&self) -> Option<&'static str> {
        if self.done {
            None
        } else if !self.listed {
            Some("listing conversations")
        } else if !self.messages_listed {
            Some("listing messages")
        } else {
            Some("downloading messages")
        }
    }
}

/// A step that takes this long is said in the log, with what it was at.
const SLOW_STEP: Duration = Duration::from_secs(60);

/// One step of the fill: the page of All Mail past what the store has, kept, back to the
/// store's window; once there, the same of All Mail's messages one by one when they are
/// kept (`Progress::messages_listed`); then the messages of the newest few threads
/// kept without them.
/// A thread whose messages cannot be had (gone from the server) is passed over in this
/// step. Blocking (network).
/// Its requests go in the background (`quota::background`): they wait for what Gmail's
/// rate limit leaves, and never before a request someone is waiting for.
pub fn backfill_step(client: &mail::Client, db: &MailStore) -> Result<Step> {
    step(client, db, None, &mut HashSet::new())
}

/// `backfill_step`; while `hold` is set, its requests give up waiting for units at once
/// (`quota::Held`). Threads in `passed` are passed over; one whose messages cannot be had
/// joins them.
fn step(
    client: &mail::Client,
    db: &MailStore,
    hold: Option<&Arc<AtomicBool>>,
    passed: &mut HashSet<String>,
) -> Result<Step> {
    let now = progress(db)?;
    if now.done {
        return Ok(Step::Done);
    }
    let background = |work: &mut dyn FnMut() -> Result<Step>| match hold {
        Some(hold) => crate::quota::background_unless(hold, work),
        None => crate::quota::background(work),
    };
    if !now.listed || !now.messages_listed {
        // The conversations first, then the messages.
        let name = all_mail_of(now.listed);
        let size = client.fill_page().clamp(1, 500);
        return background(&mut || {
            Ok(
                match extend(client, db, &name, View::AllMail, None, size, None)? {
                    Extended::More => Step::More,
                    // What is left next, if anything: the messages' list, or the threads'
                    // messages.
                    Extended::End | Extended::AtWindow(_) => {
                        if progress(db)?.done {
                            Step::Done
                        } else {
                            Step::More
                        }
                    }
                },
            )
        });
    }
    background(&mut || keep_messages(client, db, passed))
}

/// Fetches and keeps the messages of the newest threads kept without them, as many as the
/// provider fetches in a step (`Provider::fill_threads`), those in `passed` aside. A
/// thread that changed while its messages were on their way is left for a later step; one
/// whose messages cannot be had joins `passed`. `Done` when none is left, or none of them
/// could be had.
fn keep_messages(
    client: &mail::Client,
    db: &MailStore,
    passed: &mut HashSet<String>,
) -> Result<Step> {
    let step = client.fill_threads().max(1);
    let wanted = {
        let most = (passed.len() + step) as i64;
        db.read(move |db| {
            let mut statement = db.prepare_cached(&format!(
                "SELECT t.id FROM threads t
                 WHERE NOT EXISTS (SELECT 1 FROM contents c WHERE c.thread = t.rowid)
                   AND {}
                 ORDER BY t.timestamp_ms DESC LIMIT ?1",
                rows_of(false)
            ))?;
            let ids = statement
                .query_map(params![most], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            Ok(ids)
        })?
    };
    let wanted: Vec<String> = wanted
        .into_iter()
        .filter(|id| !passed.contains(id))
        .take(step)
        .collect();
    if wanted.is_empty() {
        return Ok(Step::Done);
    }
    crate::quota::go_on()?;
    // As listed now: each kept only if still so once its messages are here.
    let mut before = Vec::new();
    for id in &wanted {
        before.push(db.thread(id)?);
    }
    let fetched = client.threads(&wanted);
    // Every one passed over: none left that can be had (until a later run). Those the
    // provider stopped short of are asked for in the next step.
    let mut all_passed = fetched.len() == wanted.len();
    for ((id, before), messages) in wanted.into_iter().zip(before).zip(fetched) {
        let Some(before) = before else {
            continue;
        };
        let messages = match messages {
            Ok(messages) if !messages.is_empty() => messages,
            // Offline, signed out, the rate limit, a pause: the step stops, to go on later.
            Err(error) if waits(&error) => return Err(error),
            // Gone from the server (IMAP answers it with no messages), or a message it
            // cannot read: passed over, never kept as a thread without messages.
            _ => {
                passed.insert(id);
                continue;
            }
        };
        all_passed = false;
        let Some(mut row) = db.thread(&id)? else {
            continue;
        };
        if row.loaded || row.snippet != before.snippet || row.message_count != before.message_count
        {
            continue;
        }
        row.fill(messages);
        db.keep_content(&row)?;
    }
    Ok(if all_passed { Step::Done } else { Step::More })
}

/// Whether a failed fetch is the account's or the connection's (try again later, for
/// every thread) rather than the thread's own.
fn waits(error: &anyhow::Error) -> bool {
    error.is::<crate::quota::Held>()
        || error.is::<mail::Offline>()
        || error.is::<mail::SignedOut>()
        || rate_limited(error)
}

/// Threads kept with their messages, and without them. Blocking (disk).
fn message_counts(db: &MailStore) -> Result<(u64, u64)> {
    let (threads, with) = db.counts()?;
    Ok((with, threads.saturating_sub(with)))
}

/// How far the fill is, from the store (also when no job runs). Blocking (disk).
pub fn progress(db: &MailStore) -> Result<Progress> {
    let Some(listed) = db.read(move |db| {
        let (name, messages) = (all_mail_of(false), all_mail_of(true));
        let all = mailboxes(db)?;
        let Some(kept) = all.iter().find(|m| m.name == name) else {
            return Ok(None);
        };
        let threads: i64 = db.query_row(
            "SELECT count(*) FROM members WHERE mailbox = ?1",
            params![name],
            |r| r.get(0),
        )?;
        let (messages_listed, messages_count) = match all.iter().find(|m| m.name == messages) {
            Some(listed) => (
                down_to_window(db, listed)?,
                db.query_row(
                    "SELECT count(*) FROM members WHERE mailbox = ?1",
                    params![messages],
                    |r| r.get::<_, i64>(0),
                )?,
            ),
            None => (true, 0),
        };
        Ok(Some((
            threads,
            kept.edge.map(|e| e.timestamp_ms),
            down_to_window(db, kept)?,
            messages_listed,
            messages_count,
        )))
    })?
    else {
        return Ok(Progress::default());
    };
    let (threads, oldest_ms, listed, messages_listed, messages) = listed;
    let (with_messages, without_messages) = message_counts(db)?;
    Ok(Progress {
        threads: threads.max(0) as u64,
        oldest_ms,
        listed,
        messages_listed,
        messages: messages.max(0) as u64,
        with_messages,
        without_messages,
        done: listed && messages_listed && without_messages == 0,
        ..Default::default()
    })
}

struct Control {
    stop: bool,
    paused: bool,
    /// Ends the wait before the next step (`Backfill::wake`); cleared as each wait starts.
    woken: bool,
    progress: Progress,
}

struct Shared {
    control: Mutex<Control>,
    wake: Condvar,
    /// Set while paused or stopped: the step under way gives up its place in the rate
    /// limit's queue at once.
    hold: Arc<AtomicBool>,
}

/// A fill running on a thread of its own. It stops when told (`stop`) or dropped; where it
/// was is in the store, so a new one goes on from there.
pub struct Backfill {
    shared: Arc<Shared>,
}

impl Backfill {
    /// Starts filling the account's older mail, page by page at `pace`, back to the
    /// store's window.
    pub fn start(client: Arc<mail::Client>, db: Arc<MailStore>, pace: Pace) -> Backfill {
        Self::start_with(client, db, pace, false)
    }

    /// For providers with their own request scheduler. After a successful page,
    /// idle for its elapsed time, capped by the usual pause.
    pub fn start_adaptive(client: Arc<mail::Client>, db: Arc<MailStore>, pace: Pace) -> Backfill {
        Self::start_with(client, db, pace, true)
    }

    fn start_with(
        client: Arc<mail::Client>,
        db: Arc<MailStore>,
        pace: Pace,
        adaptive: bool,
    ) -> Backfill {
        let shared = Arc::new(Shared {
            control: Mutex::new(Control {
                stop: false,
                paused: false,
                woken: false,
                progress: Progress {
                    running: true,
                    ..progress(&db).unwrap_or_default()
                },
            }),
            wake: Condvar::new(),
            hold: Arc::new(AtomicBool::new(false)),
        });
        let running = shared.clone();
        let started = std::thread::Builder::new()
            .name("nimbra-backfill".into())
            .spawn(move || run(&*client, &db, pace, &running, adaptive));
        if started.is_err() {
            locked(&shared.control).progress.running = false;
        }
        Backfill { shared }
    }

    pub fn progress(&self) -> Progress {
        locked(&self.shared.control).progress.clone()
    }

    /// Pauses until `resume`. The page under way gives up what it still waits for of
    /// Gmail's rate limit at once (a request already sent finishes), and is asked again
    /// after `resume`.
    pub fn pause(&self) {
        let mut control = locked(&self.shared.control);
        control.paused = true;
        control.progress.paused = true;
        self.shared.hold.store(true, Ordering::SeqCst);
        self.shared.wake.notify_all();
    }

    pub fn resume(&self) {
        let mut control = locked(&self.shared.control);
        control.paused = false;
        control.progress.paused = false;
        self.shared.hold.store(false, Ordering::SeqCst);
        self.shared.wake.notify_all();
    }

    /// Takes the next step now, not after the wait for the network or for a server that did
    /// not answer (`Stalled::Offline`, `NoAnswer`): it may be back. Never a rate limit's
    /// backoff, the pause between pages or the day's budget. Not while paused.
    pub fn wake(&self) {
        let mut control = locked(&self.shared.control);
        if !control.paused && control.progress.stalled.is_some_and(Stalled::wakes) {
            control.woken = true;
            self.shared.wake.notify_all();
        }
    }

    /// Stops, as `pause` does, for good. Returns at once.
    pub fn stop(&self) {
        locked(&self.shared.control).stop = true;
        self.shared.hold.store(true, Ordering::SeqCst);
        self.shared.wake.notify_all();
    }
}

impl Drop for Backfill {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The pause after a page that came: adaptive, as long as the page took (at least 150 ms,
/// at most `pace.pause`), so a fast server fills sooner and a slow one is given room.
fn page_pause(pace: Pace, adaptive: bool, elapsed: Duration) -> Duration {
    if adaptive {
        elapsed.max(Duration::from_millis(150)).min(pace.pause)
    } else {
        pace.pause
    }
}

fn run(client: &mail::Client, db: &MailStore, pace: Pace, shared: &Shared, adaptive: bool) {
    let mut wait = pace.pause;
    // Threads whose messages could not be had, passed over until the next run.
    let mut passed = HashSet::new();
    let mut stage = {
        let progress = locked(&shared.control).progress.clone();
        say(&progress);
        progress.stage()
    };
    loop {
        {
            let control = locked(&shared.control);
            let control = shared
                .wake
                .wait_while(control, |c| c.paused && !c.stop)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if control.stop {
                break;
            }
        }
        // Past the day's budget: no step until there is room again.
        let budget = pace
            .daily_bytes
            .map(|limit| (limit, db.fill_bytes().unwrap_or_default()));
        if let Some(wait) = budget
            .as_ref()
            .and_then(|(limit, by_hour)| budget_wait(by_hour, *limit, SystemTime::now()))
        {
            eprintln!(
                "nimbra: older mail: the day's download budget is used; going on in {} min",
                wait.as_secs().div_ceil(60)
            );
            let mut control = locked(&shared.control);
            control.progress.stalled = Some(Stalled::DailyLimit);
            control.progress.retry_at = Some(SystemTime::now() + wait);
            let (control, _) = shared
                .wake
                .wait_timeout_while(control, wait, |c| !c.stop && !c.paused)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if control.stop {
                break;
            }
            continue;
        }
        let downloaded = client.downloaded();
        let started = Instant::now();
        locked(&shared.control).progress.step_since = Some(started);
        let step = step(client, db, Some(&shared.hold), &mut passed);
        if let Some((_, mut by_hour)) = budget {
            let bytes = client.downloaded().saturating_sub(downloaded);
            if bytes > 0 {
                add_bytes(&mut by_hour, bytes, SystemTime::now());
                if db.set_fill_bytes(by_hour).is_err() {
                    eprintln!("nimbra: older mail: could not keep what it downloaded");
                }
            }
        }
        let stalled = match &step {
            // Paused or stopped while it waited: asked again on resume, no error.
            Err(error) if !error.is::<crate::quota::Held>() => Stalled::of(error),
            _ => None,
        };
        {
            let mut control = locked(&shared.control);
            control.progress.stalled = stalled;
            control.progress.retry_at = None;
            // A wake ends the next wait from now on, even one that comes while what is kept
            // is counted below, but never one from before the step ended.
            control.woken = false;
        }
        // Read before the lock is taken: an app draws from it (`Backfill::progress`) on its
        // main thread, which must never wait for the database, nor for its writer.
        let now = progress(db);
        let mut control = locked(&shared.control);
        control.progress.step_since = None;
        if let Ok(now) = now {
            control.progress.threads = now.threads;
            control.progress.oldest_ms = now.oldest_ms;
            control.progress.listed = now.listed;
            control.progress.messages_listed = now.messages_listed;
            control.progress.messages = now.messages;
            control.progress.with_messages = now.with_messages;
            control.progress.without_messages = now.without_messages;
            control.progress.done = now.done;
            if now.stage() != stage && now.stage().is_some() {
                say(&now);
            }
            stage = now.stage();
        }
        let took = started.elapsed();
        if took >= SLOW_STEP {
            eprintln!(
                "nimbra: older mail: a step took {} s ({})",
                took.as_secs(),
                stage.unwrap_or("done")
            );
        }
        match step {
            Ok(Step::Done) => {
                control.progress.done = true;
                eprintln!(
                    "nimbra: older mail all kept ({} threads, {} passed over)",
                    control.progress.threads,
                    passed.len()
                );
                break;
            }
            Ok(Step::More) => wait = page_pause(pace, adaptive, started.elapsed()),
            Err(error) if error.is::<crate::quota::Held>() => {}
            Err(error) => {
                let why = stalled.map_or("the account is busy", Stalled::words);
                if stalled == Some(Stalled::SignedOut) {
                    eprintln!("nimbra: older mail stopped ({why})");
                    break;
                }
                // Slower after each failure, up to the longest wait.
                wait = (wait.max(pace.pause) * 2).min(pace.longest_wait);
                if adaptive && error.is::<mail::RateLimited>() {
                    wait = wait.max(Duration::from_secs(5)).min(pace.longest_wait);
                }
                if stalled.is_some() {
                    control.progress.retry_at = Some(SystemTime::now() + wait);
                }
                eprintln!(
                    "nimbra: older mail paused ({why}); trying again in {} s",
                    wait.as_secs()
                );
            }
        }
        let (control, _) = shared
            .wake
            // A pause ends the wait too: the loop then waits for `resume`.
            .wait_timeout_while(control, wait, |c| !c.stop && !c.paused && !c.woken)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if control.stop {
            break;
        }
    }
    locked(&shared.control).progress.running = false;
}

/// Says in the log what the fill is at, and how far it has come: never what the mail says.
fn say(progress: &Progress) {
    if let Some(stage) = progress.stage() {
        eprintln!(
            "nimbra: older mail: {stage} ({} threads, {} messages listed, {} without their messages)",
            progress.threads, progress.messages, progress.without_messages
        );
    }
}

/// Gmail said to slow down (`mail::RateLimited`), or another server answered 429.
fn rate_limited(error: &anyhow::Error) -> bool {
    error.is::<mail::RateLimited>()
        || error
            .downcast_ref::<mail::Answered>()
            .is_some_and(|answer| answer.code == 429)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_window_reads_back_and_an_unknown_one_is_the_default() {
        for window in Window::ALL {
            let json = serde_json::to_string(&window).unwrap();
            assert_eq!(serde_json::from_str::<Window>(&json).unwrap(), window);
        }
        assert_eq!(
            serde_json::from_str::<Window>("\"TenYears\"").unwrap(),
            Window::OneYear
        );
        assert!(serde_json::from_str::<Window>("7").is_err());
    }

    #[test]
    fn the_short_windows_keep_a_week_and_a_month() {
        assert_eq!(Window::OneWeek.days(), Some(7));
        assert_eq!(Window::OneMonth.days(), Some(30));
        // Shortest first, for the Settings row.
        let days: Vec<i64> = Window::ALL.iter().filter_map(|w| w.days()).collect();
        assert!(days.is_sorted());
    }

    #[test]
    fn the_daily_budget_waits_for_the_oldest_hours_to_drop_out() {
        let at =
            |hour: u64, minute: u64| UNIX_EPOCH + Duration::from_secs(hour * 3600 + minute * 60);
        let mut by_hour = Vec::new();
        add_bytes(&mut by_hour, 600, at(100, 5));
        add_bytes(&mut by_hour, 300, at(100, 50));
        add_bytes(&mut by_hour, 500, at(110, 0));
        assert_eq!(by_hour, [(100, 900), (110, 500)]);
        // Room left: no wait.
        assert_eq!(budget_wait(&by_hour, 2_000, at(111, 0)), None);
        // Used up: until hour 100 drops out, at hour 124.
        assert_eq!(
            budget_wait(&by_hour, 1_000, at(120, 30)),
            Some(Duration::from_secs(3 * 3600 + 30 * 60))
        );
        // Then hour 110 is all that counts.
        assert_eq!(budget_wait(&by_hour, 1_000, at(124, 0)), None);
        // A day on, the old hours are gone when more is kept.
        add_bytes(&mut by_hour, 1, at(134, 0));
        assert_eq!(by_hour, [(134, 1)]);
    }

    #[test]
    fn adaptive_pause_tracks_successful_pages_within_bounds() {
        let pace = Pace::default();
        let ms = Duration::from_millis;
        assert_eq!(page_pause(pace, true, ms(10)), ms(150));
        assert_eq!(page_pause(pace, true, ms(420)), ms(420));
        assert_eq!(page_pause(pace, true, ms(1500)), pace.pause);
        assert_eq!(page_pause(pace, false, ms(10)), pace.pause);
    }

    #[test]
    fn each_failure_says_why_it_stalled() {
        let of = |error: anyhow::Error| Stalled::of(&error);
        assert_eq!(of(mail::RateLimited.into()), Some(Stalled::SlowDown));
        let answered = mail::Answered {
            code: 429,
            text: String::new(),
            from: Some("Gmail"),
        };
        assert_eq!(of(answered.into()), Some(Stalled::SlowDown));
        assert_eq!(of(mail::Offline.into()), Some(Stalled::Offline));
        assert_eq!(
            of(mail::SignedOut {
                account: String::new()
            }
            .into()),
            Some(Stalled::SignedOut)
        );
        assert_eq!(
            of(anyhow::anyhow!("Gmail error 500")),
            Some(Stalled::NoAnswer)
        );
        // Waiting on the account's own requests is no failure to show.
        assert_eq!(of(mail::Busy.into()), None);
    }
}
