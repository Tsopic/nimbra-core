//! Gmail's per-user rate limit, kept on this side: every Gmail request takes its cost in
//! quota units from the account's bucket first, and waits when the bucket is short, so
//! the list, the background fill and sync together never ask more of Gmail than it
//! allows (250 units a second per user; a thread's row is 10, a page of the list 10, the
//! change feed 2).
//!
//! Three priorities. Foreground (what someone is waiting for: a page of the list, a thread
//! opened, sync, sending and changes) takes units as soon as there are enough. Background
//! (the fill, `background`) takes them only while no foreground request is waiting, never
//! leaves fewer than `BACKGROUND_FLOOR` in the bucket, and stops for a while after Gmail
//! said to slow down. So a foreground request never waits behind the fill for more than
//! the time its own cost takes to come back. Interactive (a search being typed,
//! `interactive`) is to the foreground what the foreground is to the background: while one
//! waits, no other request takes units, so a search goes first once the bucket has its
//! cost. Gmail's pause after a slow-down still holds it, as every request.
//!
//! When Gmail says to slow down all the same (another app on the account, or a lower
//! limit than ours), the bucket learns: every request waits a moment (`PAUSES`), the
//! rate halves (down to `SLOWEST_RATE`) and comes back a step each calm minute, and the
//! fill stays out longer each time it happens again (`QUIET`). An account Gmail never
//! slows down keeps `RATE`.
//!
//! A slow-down is remembered over a relaunch (`remember`, `recall`): Nimbra quit and opened
//! again within `CALM` of one starts where it left off (the rate still low, the pause and
//! the background's wait what is left of them), not at full speed into a limit Gmail still
//! holds. Only for an app that asks (`keep_slow_downs`).
//!
//! The priority is the calling thread's (`background` sets it for a closure); worker
//! threads a request spreads over take the priority of the thread that started them
//! (`current`, `with`).

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Units a second the bucket fills with: under Gmail's 250, for headroom.
pub(crate) const RATE: f64 = 200.0;
/// The most units the bucket holds: the largest burst.
pub(crate) const CAPACITY: f64 = 200.0;
/// Units the background leaves in the bucket for the foreground.
pub(crate) const BACKGROUND_FLOOR: f64 = 100.0;
/// How long the background stays out after Gmail said to slow down: the first time.
pub(crate) const COOL_DOWN: Duration = Duration::from_secs(10);
/// The longest wait taken from Gmail (`Retry-After`).
pub(crate) const LONGEST_COOL_DOWN: Duration = Duration::from_secs(60);
/// How long the background stays out after Gmail said to slow down, by how many times in
/// a row it did (`strikes`): longer each time, the fill can wait.
pub(crate) const QUIET: [Duration; 4] = [
    COOL_DOWN,
    Duration::from_secs(30),
    Duration::from_secs(120),
    Duration::from_secs(300),
];
/// How long every request waits after Gmail said to slow down, by `strikes`, unless Gmail
/// said how long (`Retry-After`, up to `LONGEST_COOL_DOWN`): its per-minute window lets
/// nothing through until it has moved on.
pub(crate) const PAUSES: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(20),
    LONGEST_COOL_DOWN,
];
/// The lowest rate the bucket slows down to.
pub(crate) const SLOWEST_RATE: f64 = 25.0;
/// After a minute without Gmail saying to slow down, the rate comes back by
/// `RATE_STEP`; after `CALM` without, the strikes are forgotten.
pub(crate) const CALM_STEP: Duration = Duration::from_secs(60);
pub(crate) const RATE_STEP: f64 = RATE / 8.0;
pub(crate) const CALM: Duration = Duration::from_secs(300);
/// For this long after an account's first request in a session (a new sign-in, or Nimbra
/// starting, when the list, sync and the fill all begin at once), the background goes
/// gently: at most `WARM_UP_RATE` units a second, so the start never runs into Gmail's
/// per-minute limit.
pub(crate) const WARM_UP: Duration = Duration::from_secs(60);
pub(crate) const WARM_UP_RATE: f64 = 60.0;
/// How often a background request waiting behind the foreground looks again.
const RECHECK: Duration = Duration::from_millis(100);

/// Who is waiting for a request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Priority {
    /// Someone is: the list, a thread, sync, sending.
    #[default]
    Foreground,
    /// No one is: the background fill.
    Background,
    /// Someone is waiting on this request alone, now: a search being typed. Everything
    /// else gives way to it.
    Interactive,
}

impl Priority {
    /// Its place among the priorities: a request gives way to any waiting at a higher one.
    pub(crate) fn rank(self) -> usize {
        match self {
            Priority::Background => 0,
            Priority::Foreground => 1,
            Priority::Interactive => 2,
        }
    }
}

/// What the calling thread's requests are: their priority, and for the background, the
/// flag that holds them (a paused or stopped fill).
#[derive(Clone, Default)]
pub struct Context {
    priority: Priority,
    hold: Option<Arc<AtomicBool>>,
    /// `hold` stops for good (`unless`): nobody waits for the work any more. Else it pauses
    /// it (`background_unless`), and it goes on later.
    stops: bool,
}

thread_local! {
    static CONTEXT: RefCell<Context> = RefCell::new(Context::default());
}

/// The calling thread's priority.
pub fn current() -> Priority {
    CONTEXT.with_borrow(|c| c.priority)
}

/// Whether what the calling thread does was given up on for good (`unless`), not paused:
/// work it handed over and nothing has begun yet can be taken back.
pub(crate) fn stopped() -> bool {
    CONTEXT.with_borrow(|context| context.stops) && held()
}

pub(crate) fn held() -> bool {
    CONTEXT.with_borrow(|context| {
        context
            .hold
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    })
}

/// The calling thread's context, for worker threads to take up (`enter`).
pub(crate) fn context() -> Context {
    CONTEXT.with_borrow(Context::clone)
}

/// Sets the calling thread's context until the guard goes: for a worker thread, the one
/// of the thread that started it.
pub(crate) fn enter(context: &Context) -> impl Drop + use<> {
    struct Restore(Option<Context>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(context) = self.0.take() {
                CONTEXT.set(context);
            }
        }
    }
    Restore(Some(CONTEXT.replace(context.clone())))
}

/// Runs `work` with requests at `priority`, then puts the thread's own back. What holds
/// the caller (`unless`) holds `work` too: a load given up on stops whatever priority its
/// parts ask at.
pub fn with<R>(priority: Priority, work: impl FnOnce() -> R) -> R {
    let (hold, stops) = CONTEXT.with_borrow(|c| (c.hold.clone(), c.stops));
    let _restore = enter(&Context {
        priority,
        hold,
        stops,
    });
    work()
}

/// Runs `work` with its requests in the background: they give way to everything else.
pub fn background<R>(work: impl FnOnce() -> R) -> R {
    with(Priority::Background, work)
}

/// Runs `work` with its requests ahead of everything else (`Priority::Interactive`): for
/// a search someone is typing.
pub fn interactive<R>(work: impl FnOnce() -> R) -> R {
    with(Priority::Interactive, work)
}

/// `background`, and while `hold` is set its requests do not wait for units: one waiting
/// gives up its place at once and fails with `Held` (a fill paused or stopped).
pub fn background_unless<R>(hold: &Arc<AtomicBool>, work: impl FnOnce() -> R) -> R {
    let _restore = enter(&Context {
        priority: Priority::Background,
        hold: Some(hold.clone()),
        stops: false,
    });
    work()
}

/// Runs `work` at the calling thread's priority, given up on once `stop` is set: a request
/// waiting for units then gives up its place and fails with `Held`, and work between
/// requests (a pass over an index) stops at its next `go_on`. For a load nobody waits for
/// any more (a newer one took its place, or the app stopped waiting).
pub fn unless<R>(stop: &Arc<AtomicBool>, work: impl FnOnce() -> R) -> R {
    let _restore = enter(&Context {
        priority: current(),
        hold: Some(stop.clone()),
        stops: true,
    });
    work()
}

/// `Held` once what the calling thread does was given up on (`unless`,
/// `background_unless`), else nothing: where long work between requests stops.
pub fn go_on() -> Result<(), Held> {
    if held() { Err(Held) } else { Ok(()) }
}

/// A background request gave up its place: what started it was paused or stopped.
#[derive(Debug)]
pub struct Held;

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a background request gave way")
    }
}

impl std::error::Error for Held {}

/// Why `take_until` took nothing.
enum Stop {
    Held,
    /// The units would come after the deadline.
    Late,
}

/// The most units one request at `priority` takes: a larger one is split
/// (`batch_size`) or, when it cannot be, charged this much.
fn most(priority: Priority) -> f64 {
    match priority {
        Priority::Foreground | Priority::Interactive => CAPACITY,
        Priority::Background => CAPACITY - BACKGROUND_FLOOR,
    }
}

/// How many calls of `unit` units each go in one batch at `priority`, so that its cost
/// fits the bucket: 20 threads' rows in the foreground, 10 in the background.
pub(crate) fn batch_size(priority: Priority, unit: u32) -> usize {
    ((most(priority) / f64::from(unit.max(1))).floor() as usize).max(1)
}

/// The bucket itself, on a clock it is handed (milliseconds), so it can be tested on a
/// fake one.
#[derive(Debug)]
pub(crate) struct Bucket {
    tokens: f64,
    at_ms: u64,
    /// The background stays out until then (Gmail said to slow down).
    quiet_until_ms: u64,
    /// The warm-up ends then (`WARM_UP`); none for a bucket made without one.
    warm_until_ms: u64,
    /// In the warm-up, the background's next request may go then.
    background_next_ms: u64,
    /// Units a second it fills with now: `RATE`, lower after Gmail said to slow down.
    rate: f64,
    /// No request goes until then (Gmail said to slow down).
    paused_until_ms: u64,
    /// How many times in a row Gmail said to slow down (forgotten after `CALM`).
    strikes: usize,
    /// When Gmail last said to slow down, and when the rate last came back a step.
    limited_ms: u64,
    stepped_ms: u64,
}

impl Bucket {
    pub(crate) fn new(now_ms: u64) -> Self {
        Bucket {
            tokens: CAPACITY,
            at_ms: now_ms,
            quiet_until_ms: 0,
            warm_until_ms: 0,
            background_next_ms: 0,
            rate: RATE,
            paused_until_ms: 0,
            strikes: 0,
            limited_ms: 0,
            stepped_ms: 0,
        }
    }

    /// A bucket whose background goes gently for `WARM_UP` from `now_ms`.
    pub(crate) fn warming(now_ms: u64) -> Self {
        Bucket {
            warm_until_ms: now_ms + WARM_UP.as_millis() as u64,
            ..Bucket::new(now_ms)
        }
    }

    /// A bucket as it would be `elapsed` after Gmail said to slow down for the
    /// `strikes`-th time in a row, made at `now_ms`: empty, the rate down and come back a
    /// step for each calm minute since, and what is left of the pause and of the
    /// background's wait. `None` when that was `CALM` or longer ago, or there was none.
    pub(crate) fn after_limit(now_ms: u64, elapsed: Duration, strikes: usize) -> Option<Self> {
        if strikes == 0 || elapsed >= CALM {
            return None;
        }
        let strikes = strikes.min(16);
        let halved = (0..strikes).fold(RATE, |rate, _| (rate / 2.0).max(SLOWEST_RATE));
        let steps = (elapsed.as_millis() / CALM_STEP.as_millis()) as f64;
        let left = |wait: Duration| wait.saturating_sub(elapsed).as_millis() as u64;
        let pause = PAUSES[(strikes - 1).min(PAUSES.len() - 1)];
        let quiet = QUIET[(strikes - 1).min(QUIET.len() - 1)];
        Some(Bucket {
            tokens: 0.0,
            rate: (halved + steps * RATE_STEP).min(RATE),
            strikes,
            paused_until_ms: now_ms + left(pause),
            quiet_until_ms: now_ms + left(quiet),
            // The strikes are forgotten a calm `CALM` from here.
            limited_ms: now_ms,
            stepped_ms: now_ms,
            ..Bucket::warming(now_ms)
        })
    }

    fn refill(&mut self, now_ms: u64) {
        let elapsed = now_ms.saturating_sub(self.at_ms) as f64;
        self.tokens = (self.tokens + elapsed * self.rate / 1000.0).min(CAPACITY);
        self.at_ms = self.at_ms.max(now_ms);
        self.recover(now_ms);
    }

    /// Each calm minute brings the rate back a step; a calm `CALM` forgets the strikes.
    fn recover(&mut self, now_ms: u64) {
        let step = CALM_STEP.as_millis() as u64;
        while self.rate < RATE && now_ms >= self.stepped_ms + step {
            self.stepped_ms += step;
            self.rate = (self.rate + RATE_STEP).min(RATE);
        }
        if self.strikes > 0 && now_ms >= self.limited_ms + CALM.as_millis() as u64 {
            self.strikes = 0;
        }
    }

    /// Takes `cost` units for a request at `priority` when it may go now (`None`), or says
    /// how long to wait before asking again. `higher_waiting`: a request of a higher
    /// priority is waiting, so this one may not take any.
    pub(crate) fn try_take(
        &mut self,
        now_ms: u64,
        cost: u32,
        priority: Priority,
        higher_waiting: bool,
    ) -> Option<Duration> {
        self.refill(now_ms);
        // Gmail said to slow down: everything waits, the background longest.
        let until_ms = match priority {
            Priority::Foreground | Priority::Interactive => self.paused_until_ms,
            Priority::Background => self.paused_until_ms.max(self.quiet_until_ms),
        };
        if now_ms < until_ms {
            return Some(Duration::from_millis(until_ms - now_ms));
        }
        if higher_waiting {
            return Some(RECHECK);
        }
        let cost = f64::from(cost).min(most(priority));
        let needed = match priority {
            Priority::Foreground | Priority::Interactive => cost,
            Priority::Background => {
                if now_ms < self.background_next_ms {
                    return Some(Duration::from_millis(self.background_next_ms - now_ms));
                }
                cost + BACKGROUND_FLOOR
            }
        };
        if self.tokens >= needed {
            self.tokens -= cost;
            if priority == Priority::Background && now_ms < self.warm_until_ms {
                self.background_next_ms = now_ms + (cost * 1000.0 / WARM_UP_RATE).ceil() as u64;
            }
            return None;
        }
        let ms = ((needed - self.tokens) * 1000.0 / self.rate).ceil() as u64;
        Some(Duration::from_millis(ms.max(1)))
    }

    /// Gmail said to slow down: the bucket is emptied, every request waits (`PAUSES`, or
    /// as long as Gmail said, `retry_after`, up to `LONGEST_COOL_DOWN`), the rate halves,
    /// and the background stays out (`QUIET`, and at least as long as Gmail said).
    pub(crate) fn slow_down(&mut self, now_ms: u64, retry_after: Option<Duration>) {
        self.refill(now_ms);
        self.tokens = 0.0;
        // One request's answers coming in together are one strike: a request already
        // waiting out this pause did not go.
        if now_ms >= self.paused_until_ms {
            self.strikes += 1;
            self.rate = (self.rate / 2.0).max(SLOWEST_RATE);
        }
        self.limited_ms = now_ms;
        self.stepped_ms = now_ms;
        let asked = retry_after.map(|wait| wait.min(LONGEST_COOL_DOWN));
        let pause = asked.unwrap_or(PAUSES[(self.strikes - 1).min(PAUSES.len() - 1)]);
        self.paused_until_ms = self.paused_until_ms.max(now_ms + pause.as_millis() as u64);
        let quiet = QUIET[(self.strikes - 1).min(QUIET.len() - 1)].max(asked.unwrap_or_default());
        self.quiet_until_ms = self.quiet_until_ms.max(now_ms + quiet.as_millis() as u64);
    }

    /// How long every request still waits (Gmail said to slow down).
    pub(crate) fn paused_for(&self, now_ms: u64) -> Duration {
        Duration::from_millis(self.paused_until_ms.saturating_sub(now_ms))
    }

    #[cfg(test)]
    fn tokens(&self) -> f64 {
        self.tokens
    }
}

struct State {
    bucket: Bucket,
    /// Requests waiting for units, by priority (`Priority::rank`).
    waiting: [usize; 3],
}

impl State {
    /// Whether a request of a priority above `priority` is waiting.
    fn higher_waiting(&self, priority: Priority) -> bool {
        self.waiting[priority.rank() + 1..].iter().any(|&n| n > 0)
    }
}

/// One account's bucket, shared by every connection to it.
pub(crate) struct Quota {
    state: Mutex<State>,
    wake: Condvar,
    started: Instant,
    /// The account it is for: whose slow-down is remembered over a relaunch.
    account: String,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Quota {
    fn new(account: &str) -> Self {
        // A slow-down a moment ago, before Nimbra was opened again, still holds.
        let bucket = recall(account)
            .and_then(|(elapsed, strikes)| Bucket::after_limit(0, elapsed, strikes))
            .unwrap_or_else(|| Bucket::warming(0));
        Quota {
            state: Mutex::new(State {
                bucket,
                waiting: [0; 3],
            }),
            wake: Condvar::new(),
            started: Instant::now(),
            account: account.to_string(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Waits until a request of `cost` units may go, at the calling thread's priority,
    /// and takes them. Blocking.
    #[cfg(test)]
    pub(crate) fn take(&self, cost: u32) -> Result<(), Held> {
        self.take_until(cost, None).map_err(|_| Held)
    }

    /// `take`, giving up (`Offline`, out of time) instead of waiting past `deadline`: the
    /// notification extension's time. Blocking.
    pub(crate) fn take_by(&self, cost: u32, deadline: Option<Instant>) -> anyhow::Result<()> {
        self.take_until(cost, deadline).map_err(|stop| match stop {
            Stop::Held => anyhow::Error::new(Held),
            Stop::Late => anyhow::Error::new(crate::mail::Offline).context("out of time"),
        })
    }

    fn take_until(&self, cost: u32, deadline: Option<Instant>) -> Result<(), Stop> {
        if cost == 0 {
            return Ok(());
        }
        let Context { priority, hold, .. } = context();
        let held = || hold.as_ref().is_some_and(|h| h.load(Ordering::SeqCst));
        if held() {
            return Err(Stop::Held);
        }
        let mut state = locked(&self.state);
        state.waiting[priority.rank()] += 1;
        let taken = loop {
            let higher = state.higher_waiting(priority);
            let now = self.now_ms();
            match state.bucket.try_take(now, cost, priority, higher) {
                None => break Ok(()),
                Some(_) if held() => break Err(Stop::Held),
                // The units would come too late: nothing is taken.
                Some(wait) if deadline.is_some_and(|d| Instant::now() + wait >= d) => {
                    break Err(Stop::Late);
                }
                Some(wait) => {
                    // One that can be held looks at its flag often.
                    let wait = if hold.is_some() {
                        wait.min(RECHECK)
                    } else {
                        wait
                    };
                    state = self
                        .wake
                        .wait_timeout(state, wait)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
            }
        };
        state.waiting[priority.rank()] -= 1;
        drop(state);
        // A request waiting behind this one may go now.
        self.wake.notify_all();
        taken
    }

    /// Gmail answered that it is too busy (429, or a rate limit reason), and maybe how
    /// long to wait.
    pub(crate) fn slow_down(&self, retry_after: Option<Duration>) {
        let now = self.now_ms();
        let strikes = {
            let mut state = locked(&self.state);
            state.bucket.slow_down(now, retry_after);
            state.bucket.strikes
        };
        remember(&self.account, strikes);
    }

    /// How long every request still waits after Gmail said to slow down.
    pub(crate) fn paused_for(&self) -> Duration {
        let now = self.now_ms();
        locked(&self.state).bucket.paused_for(now)
    }
}

impl Quota {
    /// Whether Gmail said to slow down in the last minute: what holds a request now is
    /// the account's own limit, not a slow server.
    fn held_back(&self) -> bool {
        let now = self.now_ms();
        let state = locked(&self.state);
        state.bucket.held_back(now)
    }
}

impl Bucket {
    fn held_back(&self, now_ms: u64) -> bool {
        self.strikes > 0
            && (now_ms < self.paused_until_ms
                || now_ms < self.limited_ms + CALM_STEP.as_millis() as u64)
    }
}

/// Whether Gmail said to slow down for `account` in the last minute: a request of it that
/// took long waited on Gmail's limit, not on a slow server.
pub fn held_back(account: &str) -> bool {
    let quota = locked(&QUOTAS).get(account).cloned();
    quota.is_some_and(|quota| quota.held_back())
}

static QUOTAS: LazyLock<Mutex<HashMap<String, Arc<Quota>>>> = LazyLock::new(Default::default);

/// The bucket of the account with this id (every connection to it shares one).
pub(crate) fn of(account: &str) -> Arc<Quota> {
    locked(&QUOTAS)
        .entry(account.to_string())
        .or_insert_with(|| Arc::new(Quota::new(account)))
        .clone()
}

/// The file the slow-downs are remembered in, over a relaunch (`slow_downs_path`).
const SLOW_DOWNS: &str = "gmail-slow-downs.json";

/// Whether slow-downs are remembered over a relaunch (`keep_slow_downs`). Off by default:
/// the notification extension's requests touch no file.
static KEEPING: AtomicBool = AtomicBool::new(false);

/// Remembers Gmail's slow-downs over a relaunch, in the data folder: for an app, which
/// opens again, not for the notification extension, which touches no file. Call before
/// the first request.
pub fn keep_slow_downs() {
    KEEPING.store(true, Ordering::Relaxed);
}

/// One account's last slow-down: when (milliseconds since 1970) and how many in a row.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq)]
struct SlowDown {
    at_ms: u64,
    strikes: usize,
}

/// Writes are one at a time: two accounts slowed down together each keep theirs.
static REMEMBERING: Mutex<()> = Mutex::new(());

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Notes that Gmail just said to slow down for `account` (`strikes` in a row), for a
/// relaunch to start from (`recall`). Best effort: a file that cannot be written only
/// means a relaunch starts at full speed, as before.
fn remember(account: &str, strikes: usize) {
    if !KEEPING.load(Ordering::Relaxed) {
        return;
    }
    let Some(path) = slow_downs_path() else {
        return;
    };
    let _one = locked(&REMEMBERING);
    remember_in(&path, account, strikes, unix_ms());
}

fn remember_in(path: &std::path::Path, account: &str, strikes: usize, now_ms: u64) {
    let mut all = read_slow_downs(path);
    // Only the ones that still matter: an old one is forgotten anyway.
    all.retain(|_, s| now_ms.saturating_sub(s.at_ms) < CALM.as_millis() as u64);
    all.insert(
        account.to_string(),
        SlowDown {
            at_ms: now_ms,
            strikes,
        },
    );
    let Ok(text) = serde_json::to_vec(&all) else {
        return;
    };
    let partial = path.with_extension("json.partial");
    if std::fs::write(&partial, text).is_ok() && std::fs::rename(&partial, path).is_err() {
        let _ = std::fs::remove_file(&partial);
    }
}

/// How long ago Gmail last said to slow down for `account`, and how many times in a row,
/// when it was within `CALM` (a relaunch carries on from it).
fn recall(account: &str) -> Option<(Duration, usize)> {
    if !KEEPING.load(Ordering::Relaxed) {
        return None;
    }
    recall_in(&slow_downs_path()?, account, unix_ms())
}

fn recall_in(path: &std::path::Path, account: &str, now_ms: u64) -> Option<(Duration, usize)> {
    let last = *read_slow_downs(path).get(account)?;
    // A clock set back reads as just now, not as long ago.
    let elapsed = Duration::from_millis(now_ms.saturating_sub(last.at_ms));
    (elapsed < CALM).then_some((elapsed, last.strikes))
}

/// The slow-downs' file: in the data folder a front end set, else the Mac app's own (as
/// the settings are).
fn slow_downs_path() -> Option<std::path::PathBuf> {
    if let Some(dir) = crate::paths::data_dir() {
        return Some(dir.join(SLOW_DOWNS));
    }
    let home = std::env::var_os("HOME")?;
    Some(
        std::path::PathBuf::from(home)
            .join("Library/Application Support/Nimbra")
            .join(SLOW_DOWNS),
    )
}

fn read_slow_downs(path: &std::path::Path) -> HashMap<String, SlowDown> {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// What a Gmail API request costs, in Gmail's quota units, by its method and path.
/// Calls outside the Gmail API (sign-in, the profile photo) cost nothing here.
pub(crate) fn cost_of(method: &str, url: &str) -> u32 {
    const API: &str = "/gmail/v1/users/me/";
    let Some(at) = url.find(API) else {
        return 0;
    };
    let path = url[at + API.len()..].split('?').next().unwrap_or("");
    let parts: Vec<&str> = path.split('/').collect();
    let read = method == "GET";
    match parts.as_slice() {
        ["profile"] => 1,
        ["watch"] => 100,
        ["stop"] => 50,
        ["history"] => 2,
        ["labels", ..] => {
            if read {
                1
            } else {
                5
            }
        }
        ["messages", "send"] | ["drafts", "send"] => 100,
        ["messages", "batchModify" | "batchDelete"] => 50,
        ["messages", "import" | "insert"] => 25,
        ["messages", ..] => 5,
        ["threads", _, "modify" | "trash" | "untrash"] => 10,
        ["threads", _] if method == "DELETE" => 20,
        ["threads", ..] => 10,
        ["drafts", ..] => 10,
        _ => 10,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROW: u32 = 10;

    #[test]
    fn a_search_being_typed_goes_before_everything_else() {
        let mut bucket = Bucket::new(0);
        // While one waits, a foreground request gives way, as the background does.
        assert_eq!(
            bucket.try_take(0, ROW, Priority::Foreground, true),
            Some(RECHECK)
        );
        assert_eq!(
            bucket.try_take(0, ROW, Priority::Background, true),
            Some(RECHECK)
        );
        // It takes the whole bucket if it needs to, as the foreground may.
        assert_eq!(bucket.try_take(0, 200, Priority::Interactive, false), None);
        assert_eq!(
            batch_size(Priority::Interactive, ROW),
            batch_size(Priority::Foreground, ROW)
        );
        // Gmail's pause holds it as every request.
        bucket.slow_down(1_000, None);
        assert_eq!(
            bucket.try_take(1_000, ROW, Priority::Interactive, false),
            Some(PAUSES[0])
        );
        // Who gives way to whom.
        let mut state = State {
            bucket: Bucket::new(0),
            waiting: [0; 3],
        };
        state.waiting[Priority::Interactive.rank()] = 1;
        assert!(state.higher_waiting(Priority::Foreground));
        assert!(state.higher_waiting(Priority::Background));
        assert!(!state.higher_waiting(Priority::Interactive));
        state.waiting = [0; 3];
        state.waiting[Priority::Foreground.rank()] = 1;
        assert!(!state.higher_waiting(Priority::Interactive));
        assert!(!state.higher_waiting(Priority::Foreground));
        assert!(state.higher_waiting(Priority::Background));
    }

    #[test]
    fn interactive_sets_the_priority_for_its_work_alone() {
        assert_eq!(current(), Priority::Foreground);
        assert_eq!(interactive(current), Priority::Interactive);
        assert_eq!(current(), Priority::Foreground);
    }

    #[test]
    fn a_full_bucket_lets_a_burst_go_then_makes_it_wait() {
        let mut bucket = Bucket::new(0);
        assert_eq!(bucket.try_take(0, 200, Priority::Foreground, false), None);
        // Empty: 100 units take half a second to come back.
        assert_eq!(
            bucket.try_take(0, 100, Priority::Foreground, false),
            Some(Duration::from_millis(500))
        );
        assert_eq!(bucket.try_take(500, 100, Priority::Foreground, false), None);
        // It never fills past its capacity.
        bucket.try_take(60_000, 0, Priority::Foreground, false);
        assert_eq!(bucket.tokens(), CAPACITY);
    }

    #[test]
    fn the_background_gives_way_and_leaves_headroom() {
        let mut bucket = Bucket::new(0);
        // A foreground request is waiting: the background takes nothing.
        assert!(
            bucket
                .try_take(0, ROW, Priority::Background, true)
                .is_some()
        );
        // Never below the floor: 200 in the bucket, 100 kept, so 100 may go.
        assert_eq!(bucket.try_take(0, 100, Priority::Background, false), None);
        assert!(
            bucket
                .try_take(0, ROW, Priority::Background, false)
                .is_some()
        );
        // What it left is the foreground's at once.
        assert_eq!(bucket.try_take(0, 100, Priority::Foreground, false), None);
    }

    #[test]
    fn after_a_slow_down_everything_pauses_and_the_background_longest() {
        let mut bucket = Bucket::new(0);
        bucket.slow_down(1_000, None);
        // Every request waits out the pause, the foreground too.
        assert_eq!(
            bucket.try_take(1_000, ROW, Priority::Foreground, false),
            Some(PAUSES[0])
        );
        assert_eq!(
            bucket.try_take(1_000, ROW, Priority::Background, false),
            Some(COOL_DOWN)
        );
        // After the pause, the foreground goes (its units came back meanwhile).
        assert_eq!(
            bucket.try_take(6_000, ROW, Priority::Foreground, false),
            None
        );
        assert!(
            bucket
                .try_take(6_000, ROW, Priority::Background, false)
                .is_some()
        );
        assert_eq!(
            bucket.try_take(11_000, ROW, Priority::Background, false),
            None
        );
    }

    #[test]
    fn gmails_retry_after_is_the_pause_up_to_a_minute() {
        let mut bucket = Bucket::new(0);
        bucket.slow_down(0, Some(Duration::from_secs(30)));
        assert_eq!(
            bucket.try_take(0, ROW, Priority::Foreground, false),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            bucket.try_take(0, ROW, Priority::Background, false),
            Some(Duration::from_secs(30))
        );
        // A short one is the pause; the background still stays out its cool-down.
        let mut short = Bucket::new(0);
        short.slow_down(0, Some(Duration::from_secs(1)));
        assert_eq!(short.paused_for(0), Duration::from_secs(1));
        assert_eq!(
            short.try_take(0, ROW, Priority::Background, false),
            Some(COOL_DOWN)
        );
        // A long one is capped.
        let mut long = Bucket::new(0);
        long.slow_down(0, Some(Duration::from_secs(3_600)));
        assert_eq!(long.paused_for(0), LONGEST_COOL_DOWN);
        assert_eq!(
            long.try_take(0, ROW, Priority::Background, false),
            Some(LONGEST_COOL_DOWN)
        );
    }

    #[test]
    fn each_slow_down_halves_the_rate_and_calm_minutes_bring_it_back() {
        let mut bucket = Bucket::new(0);
        bucket.slow_down(0, None);
        assert_eq!(bucket.rate, RATE / 2.0);
        // Answers to requests that went before the pause are the same strike.
        bucket.slow_down(1_000, None);
        assert_eq!((bucket.rate, bucket.strikes), (RATE / 2.0, 1));
        // Refused again after the pause: halved again, down to the floor at most.
        let mut now = 0;
        for _ in 0..5 {
            now = bucket.paused_until_ms;
            bucket.slow_down(now, None);
        }
        assert_eq!(bucket.rate, SLOWEST_RATE);
        // Its pause ends a calm minute later, a step up: 100 units take 2 s to come back.
        let at = bucket.paused_until_ms;
        assert_eq!(at, now + 60_000);
        bucket.try_take(at, 0, Priority::Foreground, false);
        assert_eq!(bucket.rate, SLOWEST_RATE + RATE_STEP);
        let mut drained = Bucket {
            tokens: 0.0,
            ..bucket
        };
        assert_eq!(
            drained.try_take(at, 100, Priority::Foreground, false),
            Some(Duration::from_secs(2))
        );
        // Each calm minute brings back a step, until the full rate.
        drained.try_take(at + 20 * 60_000, 0, Priority::Foreground, false);
        assert_eq!(drained.rate, RATE);
    }

    #[test]
    fn the_background_stays_out_longer_each_time_and_calm_forgets() {
        let mut bucket = Bucket::new(0);
        let mut now = 0;
        let mut quiet = Vec::new();
        let mut pauses = Vec::new();
        for _ in 0..5 {
            bucket.slow_down(now, None);
            pauses.push(bucket.paused_for(now));
            quiet.push(Duration::from_millis(bucket.quiet_until_ms - now));
            now = bucket.paused_until_ms;
        }
        assert_eq!(quiet, [QUIET[0], QUIET[1], QUIET[2], QUIET[3], QUIET[3]]);
        assert_eq!(
            pauses,
            [PAUSES[0], PAUSES[1], PAUSES[2], PAUSES[2], PAUSES[2]]
        );
        // After a calm `CALM`, the next slow-down is a first one again.
        now += CALM.as_millis() as u64;
        bucket.slow_down(now, None);
        assert_eq!(bucket.paused_for(now), PAUSES[0]);
    }

    #[test]
    fn an_account_gmail_never_slows_keeps_the_full_rate() {
        let mut bucket = Bucket::new(0);
        for now in (0..600_000u64).step_by(50) {
            bucket.try_take(now, ROW, Priority::Foreground, false);
        }
        assert_eq!(
            (bucket.rate, bucket.strikes, bucket.paused_until_ms),
            (RATE, 0, 0)
        );
    }

    #[test]
    fn in_the_warm_up_the_background_goes_gently_and_the_foreground_does_not() {
        let mut bucket = Bucket::warming(0);
        // A batch of 10 rows (100 units), then the next only after 100 / 60 s.
        assert_eq!(bucket.try_take(0, 100, Priority::Background, false), None);
        assert_eq!(
            bucket.try_take(1_000, 100, Priority::Background, false),
            Some(Duration::from_millis(667))
        );
        // The foreground is not held back.
        assert_eq!(
            bucket.try_take(1_000, 100, Priority::Foreground, false),
            None
        );
        // Over the warm-up minute, the background takes about 60 a second at most.
        let mut taken = 100.0;
        for now in 1_001..60_000u64 {
            if bucket
                .try_take(now, 100, Priority::Background, false)
                .is_none()
            {
                taken += 100.0;
            }
        }
        assert!(taken <= WARM_UP_RATE * 60.0 + 100.0, "{taken} units");
        // After it, the background is back to full pace: two batches in a row once the
        // bucket is full again.
        bucket.try_take(70_000, 0, Priority::Foreground, false);
        assert_eq!(
            bucket.try_take(70_000, 100, Priority::Background, false),
            None
        );
        assert!(
            bucket
                .try_take(70_000, 100, Priority::Background, false)
                .is_some()
        );
        assert_eq!(
            bucket.try_take(70_500, 100, Priority::Background, false),
            None
        );
    }

    #[test]
    fn batches_are_split_to_fit_the_bucket() {
        assert_eq!(batch_size(Priority::Foreground, ROW), 20);
        assert_eq!(batch_size(Priority::Background, ROW), 10);
        assert_eq!(batch_size(Priority::Foreground, 1_000), 1);
        // A request larger than the bucket is charged what the bucket holds, so it can go.
        let mut bucket = Bucket::new(0);
        assert_eq!(bucket.try_take(0, 1_000, Priority::Foreground, false), None);
    }

    /// Two callers on a fake clock, for a minute: the list asks for a page (310 units, as
    /// a 30-thread page split in two batches and its list) every 2 s, the fill a 10-row
    /// batch whenever it can. Gmail's limit is never passed, the list never waits more
    /// than its own cost takes to come back, and the fill still gets what is left.
    #[test]
    fn the_foreground_is_never_starved_and_gmails_limit_is_kept() {
        let mut bucket = Bucket::new(0);
        let mut spent: Vec<(u64, u32)> = Vec::new();
        let mut longest_foreground_wait = 0;
        let mut background_rows = 0;
        let mut next_page = 0;
        let mut page_parts: Vec<u32> = Vec::new();
        let mut page_asked_at = 0;
        for now in 0..60_000u64 {
            if now == next_page {
                page_parts = vec![10, 200, 100];
                page_asked_at = now;
                next_page += 2_000;
            }
            let waiting = !page_parts.is_empty();
            if let Some(&cost) = page_parts.first()
                && bucket
                    .try_take(now, cost, Priority::Foreground, false)
                    .is_none()
            {
                spent.push((now, cost));
                page_parts.remove(0);
                if page_parts.is_empty() {
                    longest_foreground_wait = longest_foreground_wait.max(now - page_asked_at);
                }
            }
            if bucket
                .try_take(now, 100, Priority::Background, waiting)
                .is_none()
            {
                spent.push((now, 100));
                background_rows += 10;
            }
        }
        // Over any second, no more than the bucket's burst and its rate (Gmail's limit is
        // a moving average that allows short bursts), and on average under 250.
        for &(start, _) in &spent {
            let in_second: u32 = spent
                .iter()
                .filter(|(at, _)| *at >= start && *at < start + 1_000)
                .map(|(_, cost)| cost)
                .sum();
            assert!(
                in_second <= (CAPACITY + RATE) as u32,
                "{in_second} at {start}"
            );
        }
        let average: u32 = spent.iter().map(|(_, c)| c).sum::<u32>() / 60;
        assert!(average <= RATE as u32 + 4, "{average} a second");
        // A page's 310 units at 200 a second, from an empty bucket at worst.
        assert!(
            longest_foreground_wait <= 1_600,
            "{longest_foreground_wait} ms"
        );
        // The fill gets what the list leaves: 200 a second less 310 every 2 s is 45 a
        // second, so about 27 batches of 10 rows a minute.
        assert!(background_rows >= 250, "{background_rows} rows filled");
    }

    #[test]
    fn a_waiting_foreground_request_goes_before_a_background_one() {
        let quota = Arc::new(Quota::new("test"));
        // Empty it.
        quota.take(200).unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        // Alone, the fill's 10 units (with the floor, 110) would be there before the
        // list's 150: it waits for the list all the same.
        let fill = {
            let (quota, order) = (quota.clone(), order.clone());
            std::thread::spawn(move || {
                background(|| quota.take(10)).unwrap();
                order.lock().unwrap().push("fill");
            })
        };
        std::thread::sleep(Duration::from_millis(20));
        quota.take(150).unwrap();
        order.lock().unwrap().push("list");
        fill.join().unwrap();
        assert_eq!(*order.lock().unwrap(), ["list", "fill"]);
    }

    #[test]
    fn the_priority_is_the_threads_and_comes_back() {
        assert_eq!(current(), Priority::Foreground);
        background(|| {
            assert_eq!(current(), Priority::Background);
            let inner = &context();
            std::thread::scope(|scope| {
                scope
                    .spawn(move || {
                        let _inner = enter(inner);
                        assert_eq!(current(), Priority::Background);
                    })
                    .join()
                    .unwrap();
            });
        });
        assert_eq!(current(), Priority::Foreground);
    }

    #[test]
    fn a_held_background_request_gives_up_its_place_at_once() {
        let quota = Arc::new(Quota::new("test"));
        quota.take(200).unwrap();
        let hold = Arc::new(AtomicBool::new(false));
        let waiting = {
            let (quota, hold) = (quota.clone(), hold.clone());
            std::thread::spawn(move || {
                let asked = Instant::now();
                let taken = background_unless(&hold, || quota.take(10));
                (taken.is_err(), asked.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        hold.store(true, Ordering::SeqCst);
        let (held, waited) = waiting.join().unwrap();
        assert!(held);
        // Not the half second its units would take: about one look at the flag.
        assert!(waited < Duration::from_millis(400), "{waited:?}");
        // Held from the start: no wait at all.
        assert!(background_unless(&hold, || quota.take(10)).is_err());
        // The foreground is never held.
        assert!(quota.take(10).is_ok());
    }

    #[test]
    fn work_given_up_on_stops_at_its_next_look_and_keeps_its_priority() {
        let stop = Arc::new(AtomicBool::new(false));
        interactive(|| {
            unless(&stop, || {
                assert_eq!(current(), Priority::Interactive);
                assert!(go_on().is_ok());
                stop.store(true, Ordering::SeqCst);
                assert!(go_on().is_err());
            });
        });
        // A priority asked for inside it is held by it too.
        unless(&stop, || background(|| assert!(go_on().is_err())));
        // Outside it, nothing is held.
        assert!(go_on().is_ok());
        assert_eq!(current(), Priority::Foreground);
    }

    #[test]
    fn waiting_for_units_gives_up_at_the_deadline() {
        let quota = Quota::new("test");
        quota.take(200).unwrap();
        // The 150 units would take over a second to come back: no waiting past the deadline.
        let asked = Instant::now();
        let error = quota
            .take_by(150, Some(Instant::now() + Duration::from_millis(200)))
            .unwrap_err();
        assert!(error.is::<crate::mail::Offline>());
        assert!(
            asked.elapsed() < Duration::from_millis(100),
            "it did not wait"
        );
        // Units that are there need no waiting: taken whatever the deadline.
        let fresh = Quota::new("test");
        assert!(fresh.take_by(10, Some(Instant::now())).is_ok());
    }

    #[test]
    fn requests_cost_what_gmail_charges() {
        let api = "https://gmail.googleapis.com/gmail/v1/users/me";
        assert_eq!(cost_of("GET", &format!("{api}/threads?maxResults=30")), 10);
        assert_eq!(
            cost_of("GET", &format!("{api}/threads/abc?format=metadata")),
            10
        );
        assert_eq!(
            cost_of("GET", &format!("{api}/history?startHistoryId=1")),
            2
        );
        assert_eq!(
            cost_of("GET", &format!("{api}/messages/m1/attachments/a")),
            5
        );
        assert_eq!(cost_of("POST", &format!("{api}/messages/send")), 100);
        assert_eq!(cost_of("POST", &format!("{api}/threads/abc/modify")), 10);
        assert_eq!(cost_of("DELETE", &format!("{api}/threads/abc")), 20);
        assert_eq!(cost_of("POST", &format!("{api}/messages/batchDelete")), 50);
        assert_eq!(cost_of("GET", &format!("{api}/labels")), 1);
        assert_eq!(cost_of("GET", &format!("{api}/profile")), 1);
        assert_eq!(cost_of("POST", &format!("{api}/watch")), 100);
        assert_eq!(cost_of("POST", &format!("{api}/stop")), 50);
        assert_eq!(cost_of("POST", "https://oauth2.googleapis.com/token"), 0);
    }

    #[test]
    fn a_relaunch_just_after_a_slow_down_carries_on_from_it() {
        // Two strikes, 10 s ago: the rate a quarter, the 20 s pause's last 10 s, the
        // background's 30 s wait's last 20 s, and nothing in the bucket to burst with.
        let bucket = Bucket::after_limit(0, Duration::from_secs(10), 2).unwrap();
        assert_eq!(bucket.rate, RATE / 4.0);
        assert_eq!(bucket.paused_for(0), Duration::from_secs(10));
        assert_eq!(bucket.quiet_until_ms, 20_000);
        assert_eq!(bucket.tokens(), 0.0);
        assert_eq!(bucket.strikes, 2);
        // Each calm minute since brought the rate back a step.
        let later = Bucket::after_limit(0, Duration::from_secs(130), 2).unwrap();
        assert_eq!(later.rate, RATE / 4.0 + 2.0 * RATE_STEP);
        assert_eq!(later.paused_for(0), Duration::ZERO);
        // Long enough ago, or none: a fresh start.
        assert!(Bucket::after_limit(0, CALM, 2).is_none());
        assert!(Bucket::after_limit(0, Duration::from_secs(1), 0).is_none());
        // Many strikes stop at the slowest rate.
        let many = Bucket::after_limit(0, Duration::ZERO, 40).unwrap();
        assert_eq!(many.rate, SLOWEST_RATE);
    }

    #[test]
    fn slow_downs_are_remembered_per_account_for_a_while() {
        let dir = std::env::temp_dir().join(format!(
            "nimbra-slow-downs-{}-{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(SLOW_DOWNS);
        let now = 1_700_000_000_000;
        assert_eq!(recall_in(&path, "a", now), None, "nothing kept yet");
        remember_in(&path, "a", 1, now);
        remember_in(&path, "b", 3, now + 1_000);
        assert_eq!(
            recall_in(&path, "a", now + 5_000),
            Some((Duration::from_secs(5), 1))
        );
        assert_eq!(
            recall_in(&path, "b", now + 1_000),
            Some((Duration::ZERO, 3))
        );
        // Past `CALM`, forgotten; and a later write drops it from the file.
        let late = now + CALM.as_millis() as u64;
        assert_eq!(recall_in(&path, "a", late), None);
        remember_in(&path, "c", 1, late + 2_000);
        assert!(!read_slow_downs(&path).contains_key("a"));
        // A clock set back reads as just now.
        assert_eq!(recall_in(&path, "c", now), Some((Duration::ZERO, 1)));
        // A broken file is as no file.
        std::fs::write(&path, b"{not json").unwrap();
        assert_eq!(recall_in(&path, "c", late), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn held_back_for_a_minute_after_gmail_said_to_slow_down() {
        let mut bucket = Bucket::new(0);
        assert!(!bucket.held_back(0));
        bucket.slow_down(1_000, None);
        assert!(bucket.held_back(1_000));
        assert!(bucket.held_back(60_000));
        assert!(!bucket.held_back(61_001));
        // A relaunch just after one is held back too.
        assert!(
            Bucket::after_limit(0, Duration::from_secs(5), 1)
                .unwrap()
                .held_back(0)
        );
        assert!(!held_back("never-asked"));
    }
}
