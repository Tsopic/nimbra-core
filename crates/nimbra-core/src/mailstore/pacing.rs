//! When the background fill may run, and how long it rests between steps. Pure state, no
//! threads: `backfill::run` asks the `Gate` before each step and the `Pacer` after it.
//!
//! - The gate holds the fill while the app paused it, while the device is short of power or
//!   on a constrained network (as the app reports them, `Conditions`), while a foreground
//!   request is under way (`mailstore::foreground`) and a moment after, and a few seconds
//!   after the user last did something (`Backfill::user_active`).
//! - The pacer rests longer when the server is slow or a step moved a lot of data, so the
//!   fill keeps to a share of the link, and takes fewer threads a step meanwhile, so a hold
//!   comes into effect sooner.
//!
//! None of it is a setting: the app reports what the device is doing, and the pace follows.

use std::time::{Duration, Instant};

use super::backfill::{Pace, THREADS_A_STEP, page_pause};

/// What the device is doing, as the app reads it from the system.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Conditions {
    /// Low Power Mode / battery saver, or a battery running low.
    pub power_constrained: bool,
    /// A metered, expensive or Low Data Mode connection.
    pub network_constrained: bool,
}

/// Why the fill is waiting (`Progress::waiting`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waiting {
    /// The app paused it (`Backfill::pause`).
    Paused,
    /// The device is short of power.
    Power,
    /// The connection is constrained.
    Network,
    /// A request someone waits for is under way, or just finished.
    Foreground,
    /// The user did something a moment ago.
    UserActive,
}

/// How long after the user last did something the fill waits.
pub(super) const ACTIVITY_GRACE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 4 });
/// How long after a foreground request the fill waits: back-to-back requests (a page, then
/// the thread it shows) go one after another without a step of the fill between them.
pub(super) const FOREGROUND_GRACE: Duration = Duration::from_millis(400);

#[derive(Debug, Default)]
pub(super) struct Gate {
    pub paused: bool,
    pub conditions: Conditions,
    /// Foreground requests under way, as last told.
    pub foreground: bool,
    pub foreground_ended: Option<Instant>,
    pub active_at: Option<Instant>,
}

impl Gate {
    /// Why the fill must wait now, and until when (`None`: until told otherwise).
    pub fn waiting(&self, now: Instant) -> Option<(Waiting, Option<Instant>)> {
        if self.paused {
            return Some((Waiting::Paused, None));
        }
        if self.conditions.power_constrained {
            return Some((Waiting::Power, None));
        }
        if self.conditions.network_constrained {
            return Some((Waiting::Network, None));
        }
        if self.foreground {
            return Some((Waiting::Foreground, None));
        }
        let until = |at: Option<Instant>, grace| at.map(|at| at + grace).filter(|end| *end > now);
        if let Some(end) = until(self.foreground_ended, FOREGROUND_GRACE) {
            return Some((Waiting::Foreground, Some(end)));
        }
        if let Some(end) = until(self.active_at, ACTIVITY_GRACE) {
            return Some((Waiting::UserActive, Some(end)));
        }
        None
    }
}

/// A round trip this long or more is a slow link: rest at least as long as the step took.
const SLOW: Duration = Duration::from_millis(1500);
/// This long or more: rest twice as long as the step took.
const VERY_SLOW: Duration = Duration::from_secs(5);
/// A step that kept this much is a heavy one.
const HEAVY_BYTES: u64 = 1 << 20;
/// What the fill may average on the link, about, when it moves a lot.
const BACKGROUND_RATE: u64 = 2 << 20;
/// The longest rest after a step that came (failures back off further, `Pace::longest_wait`).
const LONGEST_REST: Duration = Duration::from_secs(60);
/// The fewest threads a step fetches the messages of.
const FEWEST_THREADS: usize = 3;

/// Tracks how the server answers the fill, smoothed, to pace it.
#[derive(Debug, Default)]
pub(super) struct Pacer {
    /// Smoothed time a step takes.
    latency: Option<Duration>,
    /// What the last step kept.
    bytes: u64,
}

impl Pacer {
    /// Records a step that came (`elapsed`, `bytes` kept) and returns the rest after it.
    pub fn rest(&mut self, pace: Pace, adaptive: bool, elapsed: Duration, bytes: u64) -> Duration {
        let latency = match self.latency {
            // Three tenths of the new step, seven of the old.
            Some(before) => (before * 7 + elapsed * 3) / 10,
            None => elapsed,
        };
        self.latency = Some(latency);
        self.bytes = bytes;
        let mut rest = page_pause(pace, adaptive, latency);
        if latency >= VERY_SLOW {
            rest = rest.max(latency * 2);
        } else if latency >= SLOW {
            rest = rest.max(latency);
        }
        if bytes >= HEAVY_BYTES {
            let share = Duration::from_millis(bytes.saturating_mul(1000) / BACKGROUND_RATE);
            rest = rest.max(elapsed * 2).max(share);
        }
        // Never longer than a failure would wait.
        rest.min(LONGEST_REST.min(pace.longest_wait.max(pace.pause)))
    }

    /// How many threads the next step fetches the messages of.
    pub fn threads(&self) -> usize {
        let latency = self.latency.unwrap_or_default();
        if latency >= VERY_SLOW || self.bytes >= HEAVY_BYTES * 4 {
            FEWEST_THREADS
        } else if latency >= SLOW || self.bytes >= HEAVY_BYTES {
            THREADS_A_STEP / 2
        } else {
            THREADS_A_STEP
        }
    }

    /// A failure: the latency seen before it says nothing of the server now.
    pub fn forget(&mut self) {
        *self = Pacer::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: fn(u64) -> Duration = Duration::from_secs;
    const MS: fn(u64) -> Duration = Duration::from_millis;

    fn pace() -> Pace {
        Pace::default()
    }

    #[test]
    fn the_gate_holds_for_pause_power_network_and_foreground_until_told() {
        let now = Instant::now();
        let mut gate = Gate::default();
        assert_eq!(gate.waiting(now), None);
        gate.foreground = true;
        assert_eq!(gate.waiting(now), Some((Waiting::Foreground, None)));
        gate.conditions.network_constrained = true;
        assert_eq!(gate.waiting(now), Some((Waiting::Network, None)));
        gate.conditions.power_constrained = true;
        assert_eq!(gate.waiting(now), Some((Waiting::Power, None)));
        gate.paused = true;
        assert_eq!(gate.waiting(now), Some((Waiting::Paused, None)));
    }

    #[test]
    fn the_gate_waits_a_moment_after_foreground_work_and_user_activity() {
        let now = Instant::now();
        let gate = Gate {
            foreground_ended: Some(now),
            ..Gate::default()
        };
        assert_eq!(
            gate.waiting(now),
            Some((Waiting::Foreground, Some(now + FOREGROUND_GRACE)))
        );
        assert_eq!(gate.waiting(now + FOREGROUND_GRACE), None);
        let gate = Gate {
            active_at: Some(now),
            ..Gate::default()
        };
        assert_eq!(
            gate.waiting(now + MS(10)),
            Some((Waiting::UserActive, Some(now + ACTIVITY_GRACE)))
        );
        assert_eq!(gate.waiting(now + ACTIVITY_GRACE), None);
    }

    #[test]
    fn fast_steps_keep_the_usual_pace() {
        let mut pacer = Pacer::default();
        assert_eq!(pacer.rest(pace(), true, MS(10), 0), MS(150));
        assert_eq!(pacer.threads(), THREADS_A_STEP);
        let mut fixed = Pacer::default();
        assert_eq!(fixed.rest(pace(), false, MS(10), 0), pace().pause);
    }

    #[test]
    fn a_slow_server_gets_longer_rests_and_smaller_steps() {
        let mut pacer = Pacer::default();
        assert_eq!(pacer.rest(pace(), true, S(2), 0), S(2));
        assert_eq!(pacer.threads(), THREADS_A_STEP / 2);
        let mut pacer = Pacer::default();
        assert_eq!(pacer.rest(pace(), false, S(8), 0), S(16));
        assert_eq!(pacer.threads(), FEWEST_THREADS);
        // Smoothed: one fast step after slow ones does not undo it at once.
        let rest = pacer.rest(pace(), false, MS(100), 0);
        assert!(rest >= S(5), "{rest:?}");
        // Capped, and forgotten after a failure.
        assert_eq!(Pacer::default().rest(pace(), true, S(600), 0), LONGEST_REST);
        pacer.forget();
        assert_eq!(pacer.threads(), THREADS_A_STEP);
    }

    #[test]
    fn heavy_steps_keep_the_fill_to_a_share_of_the_link() {
        let mut pacer = Pacer::default();
        // 8 MiB in 400 ms: rest for 4 s (about 2 MiB/s on average).
        assert_eq!(pacer.rest(pace(), true, MS(400), 8 << 20), S(4));
        assert_eq!(pacer.threads(), FEWEST_THREADS);
        // 1 MiB in 900 ms: at least twice the step.
        let mut pacer = Pacer::default();
        assert_eq!(pacer.rest(pace(), true, MS(900), 1 << 20), MS(1800));
        assert_eq!(pacer.threads(), THREADS_A_STEP / 2);
    }

    #[test]
    fn rests_never_outlast_a_short_test_pace() {
        let quick = Pace {
            pause: MS(1),
            longest_wait: MS(5),
        };
        let mut pacer = Pacer::default();
        assert_eq!(pacer.rest(quick, true, S(9), 64 << 20), MS(5));
    }
}
