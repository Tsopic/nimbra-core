//! The background fill: older mail kept page by page, newest to oldest, through the
//! account's All Mail, so search and scrolling find it on the device. Resumable (where it
//! is, is All Mail's edge in the store), bounded (a page, then a pause; longer pauses when
//! the server says to slow down) and stopped at the window the user chose. The app
//! decides when it runs (`Backfill::start`, or `backfill_step` page by page).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use super::network::{Extended, FETCH, extend};
use super::{MailStore, cutoff_of, locked, mailbox};
use crate::listing;
use crate::mail::{self, View};

/// How long mail is kept on the device: the setting "Keep mail on this Mac for". It
/// bounds what the store keeps (a thread whose latest message is older goes, drafts
/// aside) and how far back the background fill goes. Kept in the store
/// (`MailStore::window`, `set_window`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Window {
    OneDay,
    SevenDays,
    ThirtyDays,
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
    pub const ALL: [Window; 9] = [
        Window::OneDay,
        Window::SevenDays,
        Window::ThirtyDays,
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
            Window::OneDay => 1,
            Window::SevenDays => 7,
            Window::ThirtyDays => 30,
            Window::ThreeMonths => 91,
            Window::SixMonths => 182,
            Window::OneYear => 365,
            Window::TwoYears => 730,
            Window::FiveYears => 1826,
            Window::Everything => return None,
        })
    }

    /// The oldest time it keeps, `None` for everything.
    pub fn cutoff_ms(self, now_ms: i64) -> Option<i64> {
        const DAY_MS: i64 = 24 * 60 * 60 * 1000;
        self.days().map(|days| now_ms - days * DAY_MS)
    }
}

/// Automatic history downloads on this device. A count bounds the most recent
/// conversations indexed in the background. Opening older pages is always allowed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncLimit {
    Recent500,
    Recent2000,
    Recent10000,
    Unlimited,
    #[default]
    #[serde(other)]
    OnDemand,
}

impl SyncLimit {
    pub const ALL: [Self; 5] = [
        Self::OnDemand,
        Self::Recent500,
        Self::Recent2000,
        Self::Recent10000,
        Self::Unlimited,
    ];

    pub fn conversations(self) -> Option<u64> {
        match self {
            Self::OnDemand => Some(0),
            Self::Recent500 => Some(500),
            Self::Recent2000 => Some(2_000),
            Self::Recent10000 => Some(10_000),
            Self::Unlimited => None,
        }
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
}

impl Default for Pace {
    fn default() -> Self {
        Pace {
            pause: Duration::from_secs(1),
            longest_wait: Duration::from_secs(10 * 60),
        }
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
    /// It reached the window, the account's oldest mail or this job's count limit.
    pub done: bool,
    /// A job is running (`Backfill`), and paused.
    pub running: bool,
    pub paused: bool,
    /// Why the last step failed, when it did (it tries again later).
    pub error: Option<String>,
}

fn all_mail() -> String {
    listing::record(View::AllMail, None)
}

/// One page of the fill: the page of All Mail past what the store has, kept, back to the
/// store's window. Blocking (network).
/// Its requests go in the background (`quota::background`): they wait for what Gmail's
/// rate limit leaves, and never before a request someone is waiting for.
pub fn backfill_step(client: &mail::Client, db: &MailStore) -> Result<Step> {
    step(client, db, None, None)
}

/// `backfill_step`; while `hold` is set, its requests give up waiting for units at once
/// (`quota::Held`).
fn step(
    client: &mail::Client,
    db: &MailStore,
    hold: Option<&Arc<AtomicBool>>,
    limit: Option<u64>,
) -> Result<Step> {
    let kept = progress_for(db, limit)?;
    if kept.done {
        return Ok(Step::Done);
    }
    let count = limit.map_or(FETCH, |max| {
        max.saturating_sub(kept.threads).min(FETCH as u64) as usize
    });
    let fill = || extend(client, db, &all_mail(), View::AllMail, None, count, None);
    let extended = match hold {
        Some(hold) => crate::quota::background_unless(hold, fill),
        None => crate::quota::background(fill),
    }?;
    Ok(match extended {
        Extended::More => Step::More,
        Extended::End | Extended::AtWindow(_) => Step::Done,
    })
}

/// How far the fill is, from the store (also when no job runs). Blocking (disk).
pub fn progress(db: &MailStore) -> Result<Progress> {
    progress_for(db, None)
}

// A target applies to this worker only. Never mark the mailbox complete at the
// count limit, since scrolling and a later larger target need its next page.
fn progress_for(db: &MailStore, limit: Option<u64>) -> Result<Progress> {
    db.read(move |db| {
        let full = super::budget::at_capacity(db)?;
        let name = all_mail();
        let Some(kept) = mailbox(db, &name)? else {
            return Ok(Progress {
                done: full || limit == Some(0),
                ..Progress::default()
            });
        };
        // Other folders can have contributed isolated older rows. Only the
        // contiguous range of All Mail counts towards a bounded download.
        let floor = if limit.is_some() && !kept.complete {
            kept.edge.unwrap_or(super::Cursor::TOP)
        } else {
            super::Cursor::BOTTOM
        };
        let threads: i64 = db.query_row(
            "SELECT count(*) FROM members WHERE mailbox = ?1 AND (timestamp_ms, thread) >= (?2, ?3)",
            params![name, floor.timestamp_ms, floor.thread],
            |r| r.get(0),
        )?;
        let oldest_ms = kept.edge.map(|e| e.timestamp_ms);
        // At the window, and the window no longer than when it got there.
        let at_window = kept.at_window
            && cutoff_of(db)?.is_some_and(|cutoff| oldest_ms.is_none_or(|edge| cutoff >= edge));
        let threads = threads.max(0) as u64;
        let at_limit = limit.is_some_and(|max| threads >= max);
        Ok(Progress {
            threads,
            oldest_ms,
            done: full || (!kept.stale && (kept.complete || at_window)) || at_limit,
            ..Default::default()
        })
    })
}

struct Control {
    stop: bool,
    paused: bool,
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
        Self::start_limited(client, db, pace, false, SyncLimit::Unlimited)
    }

    /// For providers with their own request scheduler. After a successful page,
    /// idle for its elapsed time, capped by the usual pause.
    pub fn start_adaptive(client: Arc<mail::Client>, db: Arc<MailStore>, pace: Pace) -> Backfill {
        Self::start_limited(client, db, pace, true, SyncLimit::Unlimited)
    }

    /// Fill up to the conversation target or the store's time window, whichever
    /// comes first. The target never evicts existing rows or limits user requests.
    pub fn start_limited(
        client: Arc<mail::Client>,
        db: Arc<MailStore>,
        pace: Pace,
        adaptive: bool,
        target: SyncLimit,
    ) -> Backfill {
        let limit = target.conversations();
        let shared = Arc::new(Shared {
            control: Mutex::new(Control {
                stop: false,
                paused: false,
                progress: Progress {
                    running: true,
                    ..Progress::default()
                },
            }),
            wake: Condvar::new(),
            hold: Arc::new(AtomicBool::new(false)),
        });
        let running = shared.clone();
        let started = std::thread::Builder::new()
            .name("nimbra-backfill".into())
            .spawn(move || run(&*client, &db, pace, &running, adaptive, limit));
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

fn run(
    client: &mail::Client,
    db: &MailStore,
    pace: Pace,
    shared: &Shared,
    adaptive: bool,
    limit: Option<u64>,
) {
    let mut wait = pace.pause;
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
        let started = Instant::now();
        let step = step(client, db, Some(&shared.hold), limit);
        // Never hold the UI's progress lock across a database read.
        let now = progress_for(db, limit);
        let mut control = locked(&shared.control);
        if let Ok(now) = now {
            control.progress.threads = now.threads;
            control.progress.oldest_ms = now.oldest_ms;
            control.progress.done = now.done;
        }
        match step {
            Ok(Step::Done) => {
                control.progress.done = true;
                control.progress.error = None;
                eprintln!(
                    "nimbra: history download finished ({} threads)",
                    control.progress.threads
                );
                break;
            }
            Ok(Step::More) => {
                control.progress.error = None;
                wait = page_pause(pace, adaptive, started.elapsed());
            }
            // Paused or stopped while it waited: asked again on resume, no error.
            Err(error) if error.is::<crate::quota::Held>() => {}
            Err(error) => {
                let signed_out = error.is::<mail::SignedOut>();
                // Gmail saying to slow down is no error to show: it waits, and goes on.
                control.progress.error = describe(&error);
                let why = control
                    .progress
                    .error
                    .clone()
                    .unwrap_or_else(|| "the server asked to slow down".into());
                if signed_out {
                    eprintln!("nimbra: older mail stopped ({why})");
                    break;
                }
                // Slower after each failure, up to the longest wait.
                wait = (wait.max(pace.pause) * 2).min(pace.longest_wait);
                if adaptive && error.is::<mail::RateLimited>() {
                    wait = wait.max(Duration::from_secs(5)).min(pace.longest_wait);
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
            .wait_timeout_while(control, wait, |c| !c.stop && !c.paused)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if control.stop {
            break;
        }
    }
    locked(&shared.control).progress.running = false;
}

/// Why a step failed, in a few words (never what the server said about the mail), or
/// `None` when it is only the server's rate limit, or the account's other requests keeping
/// its request slots taken (`mail::Busy`).
fn describe(error: &anyhow::Error) -> Option<String> {
    Some(if error.is::<mail::Offline>() {
        "offline".into()
    } else if error.is::<mail::SignedOut>() {
        "signed out".into()
    } else if rate_limited(error) || error.is::<mail::Busy>() {
        return None;
    } else {
        "the server did not answer".into()
    })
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
    fn adaptive_pause_tracks_successful_pages_within_bounds() {
        let pace = Pace::default();
        let ms = Duration::from_millis;
        assert_eq!(page_pause(pace, true, ms(10)), ms(150));
        assert_eq!(page_pause(pace, true, ms(420)), ms(420));
        assert_eq!(page_pause(pace, true, ms(1500)), pace.pause);
        assert_eq!(page_pause(pace, false, ms(10)), pace.pause);
    }

    #[test]
    fn a_rate_limit_is_no_error_to_show() {
        assert_eq!(describe(&mail::RateLimited.into()), None);
        // Waiting on the account's own requests is no error to show either.
        assert_eq!(describe(&mail::Busy.into()), None);
        let answered = mail::Answered {
            code: 429,
            text: String::new(),
            from: Some("Gmail"),
        };
        assert_eq!(describe(&answered.into()), None);
        assert_eq!(describe(&mail::Offline.into()).as_deref(), Some("offline"));
        assert_eq!(
            describe(&anyhow::anyhow!("Gmail error 500")).as_deref(),
            Some("the server did not answer")
        );
    }
}
