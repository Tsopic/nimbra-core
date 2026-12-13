//! Blocking request admission shared by every connection using one credential owner.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use crate::quota::{self, Priority};

/// How long a request waits for a slot before it gives up with `Busy`.
const MAX_WAIT: Duration = Duration::from_secs(30);
const RECHECK: Duration = Duration::from_millis(100);
static OWNERS: LazyLock<Mutex<HashMap<String, Weak<Scheduler>>>> = LazyLock::new(Default::default);

/// A request waited too long for one of the account's request slots: the server's limit
/// stayed taken by the account's other requests. Not `Offline`: the server is reachable, and
/// this request never left, so it can simply be asked again.
#[derive(Debug)]
pub(crate) struct Busy;

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The mail server is busy; try again in a moment.")
    }
}

impl std::error::Error for Busy {}

#[derive(Default)]
struct State {
    active: usize,
    background: bool,
    next: u64,
    waiting: VecDeque<(u64, Priority)>,
}

#[derive(Default)]
pub(super) struct Scheduler {
    state: Mutex<State>,
    wake: Condvar,
}

/// Locks `mutex`, even after a thread panicked holding it: one failed request must not
/// stop every later one of the account.
pub(super) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

/// One slot stays available for an interactive read when the server allows it.
/// Background requests also serialize with each other, even across clients.
pub(super) fn capacity(limit: usize) -> usize {
    let limit = limit.clamp(1, 4);
    match quota::current() {
        Priority::Interactive => limit,
        _ => (limit - 1).max(1),
    }
}

impl Scheduler {
    /// Empty and synthetic test accounts get independent schedulers.
    pub(super) fn for_owner(owner: &str) -> Arc<Self> {
        if owner.is_empty() || !crate::mail::is_account_id(owner) {
            return Arc::new(Self::default());
        }
        let mut owners = locked(&OWNERS);
        owners.retain(|_, scheduler| scheduler.strong_count() > 0);
        if let Some(scheduler) = owners.get(owner).and_then(Weak::upgrade) {
            return scheduler;
        }
        let scheduler = Arc::new(Self::default());
        owners.insert(owner.to_owned(), Arc::downgrade(&scheduler));
        scheduler
    }

    /// Holds one API request slot until its permit drops, including while its body is read.
    /// Blob downloads take none: the server's limit (RFC 8620 2, `maxConcurrentRequests`)
    /// counts API requests. `Busy` after `MAX_WAIT`; `quota::Held` once a held background
    /// request is no longer wanted.
    pub(super) fn acquire(&self, limit: usize) -> anyhow::Result<Permit<'_>> {
        self.acquire_by(limit, Instant::now() + MAX_WAIT)
    }

    fn acquire_by(&self, limit: usize, deadline: Instant) -> anyhow::Result<Permit<'_>> {
        let limit = capacity(limit);
        let priority = quota::current();
        let mut state = locked(&self.state);
        let ticket = state.next;
        state.next = state.next.wrapping_add(1);
        state.waiting.push_back((ticket, priority));
        loop {
            let first = state
                .waiting
                .iter()
                .max_by_key(|(id, p)| (p.rank(), std::cmp::Reverse(*id)))
                .map(|(id, _)| *id);
            let available =
                state.active < limit && (priority != Priority::Background || !state.background);
            let error = if quota::held() {
                Some(anyhow::Error::new(quota::Held))
            } else if Instant::now() >= deadline {
                Some(anyhow::Error::new(Busy))
            } else {
                None
            };
            if let Some(error) = error {
                state.waiting.retain(|(id, _)| *id != ticket);
                self.wake.notify_all();
                return Err(error);
            }
            if first == Some(ticket) && available {
                state.waiting.retain(|(id, _)| *id != ticket);
                state.active += 1;
                if priority == Priority::Background {
                    state.background = true;
                }
                self.wake.notify_all();
                return Ok(Permit {
                    scheduler: self,
                    priority,
                });
            }
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .min(RECHECK);
            state = self
                .wake
                .wait_timeout(state, wait)
                .unwrap_or_else(|error| error.into_inner())
                .0;
        }
    }
}

pub(super) struct Permit<'a> {
    scheduler: &'a Scheduler,
    priority: Priority,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut state = locked(&self.scheduler.state);
        state.active -= 1;
        if self.priority == Priority::Background {
            state.background = false;
        }
        self.scheduler.wake.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::thread;

    fn queued(scheduler: &Scheduler, count: usize) {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if locked(&scheduler.state).waiting.len() == count {
                return;
            }
            assert!(Instant::now() < until, "requests did not queue");
            thread::yield_now();
        }
    }

    #[test]
    fn owners_share_but_empty_and_test_accounts_are_isolated() {
        let first = Scheduler::for_owner("abcdef123456");
        assert!(Arc::ptr_eq(&first, &Scheduler::for_owner("abcdef123456")));
        assert!(!Arc::ptr_eq(&first, &Scheduler::for_owner("abcdef123457")));
        for owner in ["", "test-account"] {
            assert!(!Arc::ptr_eq(
                &Scheduler::for_owner(owner),
                &Scheduler::for_owner(owner)
            ));
        }
        let weak = Arc::downgrade(&first);
        drop(first);
        assert!(weak.upgrade().is_none());
        let _next = Scheduler::for_owner("abcdef123458");
        assert!(!locked(&OWNERS).contains_key("abcdef123456"));
    }

    #[test]
    fn cap_one_orders_queued_priorities_then_fifo() {
        let scheduler = Scheduler::default();
        let occupied = scheduler.acquire(1).unwrap();
        thread::scope(|scope| {
            let (send, receive) = mpsc::channel();
            for (index, priority) in [
                Priority::Background,
                Priority::Foreground,
                Priority::Interactive,
                Priority::Interactive,
            ]
            .into_iter()
            .enumerate()
            {
                let send = send.clone();
                let scheduler = &scheduler;
                scope.spawn(move || {
                    quota::with(priority, || {
                        let _permit = scheduler.acquire(1).unwrap();
                        send.send(index).unwrap();
                    })
                });
                queued(scheduler, index + 1);
            }
            drop(occupied);
            for index in [2, 3, 1, 0] {
                assert_eq!(receive.recv_timeout(Duration::from_secs(3)).unwrap(), index);
            }
        });
        assert_eq!(locked(&scheduler.state).active, 0);
    }

    #[test]
    fn cap_four_reserves_interactive_slot_and_never_exceeds_cap() {
        let scheduler = Scheduler::default();
        let first = scheduler.acquire(4).unwrap();
        let second = scheduler.acquire(4).unwrap();
        let third = scheduler.acquire(4).unwrap();
        thread::scope(|scope| {
            let (send, receive) = mpsc::channel();
            let scheduler = &scheduler;
            scope.spawn(move || {
                let _permit = scheduler.acquire(4).unwrap();
                send.send(()).unwrap();
            });
            queued(scheduler, 1);
            quota::interactive(|| {
                let fourth = scheduler.acquire(4).unwrap();
                assert_eq!(locked(&scheduler.state).active, 4);
                // Waiting too long is the server being busy, never being offline.
                let expired = scheduler.acquire_by(4, Instant::now()).err().unwrap();
                assert!(expired.is::<Busy>() && !expired.is::<crate::mail::Offline>());
                assert_eq!(
                    expired.to_string(),
                    "The mail server is busy; try again in a moment."
                );
                assert_eq!(locked(&scheduler.state).active, 4);
                drop(fourth);
            });
            // Foreground still leaves the reserved slot unused.
            assert!(receive.try_recv().is_err());
            drop(first);
            receive.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        drop((second, third));
        assert_eq!(locked(&scheduler.state).active, 0);
    }

    #[test]
    fn only_one_background_request_runs_and_timeout_cleans_queue() {
        let scheduler = Scheduler::default();
        quota::background(|| {
            let first = scheduler.acquire(4).unwrap();
            assert!(scheduler.acquire_by(4, Instant::now()).is_err());
            assert_eq!(locked(&scheduler.state).active, 1);
            assert!(locked(&scheduler.state).waiting.is_empty());
            thread::scope(|scope| {
                let (send, receive) = mpsc::channel();
                let scheduler = &scheduler;
                scope.spawn(move || {
                    quota::background(|| {
                        let _permit = scheduler.acquire(4).unwrap();
                        send.send(()).unwrap();
                    })
                });
                queued(scheduler, 1);
                let foreground =
                    quota::with(Priority::Foreground, || scheduler.acquire(4).unwrap());
                drop(first);
                receive.recv_timeout(Duration::from_secs(3)).unwrap();
                drop(foreground);
            });
        });
        assert_eq!(locked(&scheduler.state).active, 0);
        assert!(!locked(&scheduler.state).background);
    }

    #[test]
    fn held_background_request_leaves_no_waiter_or_permit() {
        let scheduler = Scheduler::default();
        let hold = Arc::new(AtomicBool::new(false));
        let occupied = scheduler.acquire(1).unwrap();
        thread::scope(|scope| {
            let scheduler = &scheduler;
            let hold = &hold;
            let task = scope.spawn(move || {
                quota::background_unless(hold, || {
                    scheduler.acquire(1).err().unwrap().is::<quota::Held>()
                })
            });
            queued(scheduler, 1);
            hold.store(true, Ordering::SeqCst);
            assert!(task.join().unwrap());
        });
        assert!(locked(&scheduler.state).waiting.is_empty());
        drop(occupied);
        assert!(
            quota::background_unless(&hold, || scheduler.acquire(1))
                .err()
                .unwrap()
                .is::<quota::Held>()
        );
        assert_eq!(locked(&scheduler.state).active, 0);
        let permit = scheduler.acquire(1).unwrap();
        drop(permit);
        assert_eq!(locked(&scheduler.state).active, 0);
    }
}
