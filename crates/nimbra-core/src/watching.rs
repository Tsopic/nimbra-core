//! Watching for new mail while an app is open: how often to check, and waiting for the
//! server to say something changed in between (IMAP IDLE). Gmail has no way to say so to a
//! mail app: its connection answers at once, and the check waits out the interval. Also
//! how far apart to try again after failing.

use std::time::{Duration, Instant};

use crate::mail;

/// The longest one wait on the server lasts, so that whoever waits can stop (the account
/// was switched or left) within it.
pub const SLICE: Duration = Duration::from_secs(30);

/// The fewest seconds between two checks (`Settings.check_every`), and the most.
pub const FASTEST: u32 = 10;
pub const SLOWEST: u32 = 3600;

/// How long to wait between two checks for mail, as set (seconds).
pub fn check_interval(check_every: u32) -> Duration {
    Duration::from_secs(check_every.clamp(FASTEST, SLOWEST) as u64)
}

/// How a wait ended (`wait`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Woke {
    /// The server said something changed: check now.
    Changed,
    /// The time is up: check now.
    TimedOut,
    /// `cancelled` said to stop.
    Cancelled,
}

/// Waits up to `wait` for the server to say something changed, in slices of at most
/// `SLICE`, asking `cancelled` between them. A provider that cannot say (Gmail) makes this
/// a plain wait of the same length, cut short by `cancelled` too. Blocking.
pub fn wait(client: &mail::Client, wait: Duration, cancelled: impl Fn() -> bool) -> Woke {
    let began = Instant::now();
    loop {
        if cancelled() {
            return Woke::Cancelled;
        }
        let left = wait.saturating_sub(began.elapsed());
        if left.is_zero() {
            return Woke::TimedOut;
        }
        let slice = left.min(SLICE);
        let sliced = Instant::now();
        if client.wait_for_change(slice) {
            return Woke::Changed;
        }
        // Answered at once (no IDLE): the slice is waited here, a little at a time.
        let mut rest = slice.saturating_sub(sliced.elapsed());
        while !rest.is_zero() {
            if cancelled() {
                return Woke::Cancelled;
            }
            let step = rest.min(Duration::from_millis(250));
            std::thread::sleep(step);
            rest = rest.saturating_sub(step);
        }
    }
}

/// `wait`, give or take up to a fifth, at random: clients that failed together (a server
/// that went down) do not all try again in the same instant.
pub fn jittered(wait: Duration) -> Duration {
    let spread = getrandom::u32().unwrap_or(u32::MAX / 2) as f64 / u32::MAX as f64;
    wait.mul_f64(0.8 + 0.4 * spread)
}

/// The first wait after a server refused an account's password, and the longest.
const REFUSED_FIRST: Duration = Duration::from_secs(10 * 60);
const REFUSED_MOST: Duration = Duration::from_secs(60 * 60);

/// Refused sign-ins in a row: until the wait after the last is over, a sign-in is not
/// tried, so a wrong password is not sent every few seconds (servers lock an account that
/// keeps failing). Twice as long each time, to an hour; over at the next sign-in that works.
#[derive(Default)]
pub struct Refusals(pub(crate) std::sync::Mutex<Option<(u32, Instant)>>);

impl Refusals {
    /// The server refused the password just now.
    pub fn refused(&self) {
        let mut state = self.0.lock().unwrap();
        let strikes = state.map_or(0, |(strikes, _)| strikes) + 1;
        let wait = REFUSED_FIRST
            .saturating_mul(1 << (strikes - 1).min(8))
            .min(REFUSED_MOST);
        *state = Some((strikes, Instant::now() + jittered(wait)));
    }

    /// A sign-in worked.
    pub fn accepted(&self) {
        *self.0.lock().unwrap() = None;
    }

    /// Whether a sign-in waits still, after a refusal.
    pub fn holding(&self) -> bool {
        self.0
            .lock()
            .unwrap()
            .is_some_and(|(_, until)| Instant::now() < until)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn jitter_stays_within_a_fifth() {
        for _ in 0..100 {
            let wait = jittered(Duration::from_secs(10));
            assert!(wait >= Duration::from_secs(8) && wait <= Duration::from_secs(12));
        }
    }

    #[test]
    fn a_refused_password_waits_longer_each_time_until_one_works() {
        let refusals = Refusals::default();
        assert!(!refusals.holding());
        refusals.refused();
        assert!(refusals.holding());
        let until = |r: &Refusals| r.0.lock().unwrap().unwrap().1 - Instant::now();
        assert!(until(&refusals) >= Duration::from_secs(7 * 60));
        refusals.refused();
        assert!(until(&refusals) >= Duration::from_secs(15 * 60));
        for _ in 0..20 {
            refusals.refused();
        }
        assert!(until(&refusals) <= Duration::from_secs(72 * 60));
        refusals.accepted();
        assert!(!refusals.holding());
    }

    #[test]
    fn the_interval_stays_between_ten_seconds_and_an_hour() {
        assert_eq!(check_interval(1), Duration::from_secs(10));
        assert_eq!(check_interval(60), Duration::from_secs(60));
        assert_eq!(check_interval(u32::MAX), Duration::from_secs(3600));
    }

    #[test]
    fn a_wait_ends_on_a_change_on_time_or_when_cancelled() {
        let fake = crate::testing::Fake::new("me@example.com");
        let client: Arc<mail::Client> = fake.clone();
        fake.changed.store(true, Ordering::SeqCst);
        assert_eq!(
            wait(&*client, Duration::from_secs(5), || false),
            Woke::Changed
        );
        let began = Instant::now();
        assert_eq!(
            wait(&*client, Duration::from_millis(300), || false),
            Woke::TimedOut
        );
        assert!(began.elapsed() >= Duration::from_millis(300));
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            stopping.store(true, Ordering::SeqCst);
        });
        let began = Instant::now();
        assert_eq!(
            wait(&*client, Duration::from_secs(20), || stop
                .load(Ordering::SeqCst)),
            Woke::Cancelled
        );
        assert!(began.elapsed() < Duration::from_secs(2));
    }
}
