//! What is still on its way to the server, and what quitting does about it: wait a while,
//! and have on disk whatever might not make it. Changes to one thread go in order (`Steps`).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::Instant;

use crate::mail;
use crate::outbox::Action;
use crate::scheduled::{self, Scheduled};
use crate::sending::{self, Job};
use crate::store::Store;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counts work that quitting waits for.
#[derive(Clone, Default)]
pub struct Underway(Arc<(Mutex<usize>, Condvar)>);

/// One piece of that work, until dropped.
pub struct Working(Underway);

impl Underway {
    /// Called before the work is handed to another thread, and moved into it.
    pub fn begin(&self) -> Working {
        *locked(&self.0.0) += 1;
        Working(self.clone())
    }

    pub fn any(&self) -> bool {
        *locked(&self.0.0) > 0
    }

    fn wait(&self, deadline: Instant) {
        let left = deadline.saturating_duration_since(Instant::now());
        let count = locked(&self.0.0);
        drop(self.0.1.wait_timeout_while(count, left, |count| *count > 0));
    }
}

impl Drop for Working {
    fn drop(&mut self) {
        let underway = &*self.0.0;
        *locked(&underway.0) -= 1;
        underway.1.notify_all();
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum End {
    Through,
    /// Gmail was not reached.
    Offline,
    /// Gmail failed or said no.
    Failed,
}

/// One change to a thread (Done, Trash, a star), from the action until it is settled.
/// Those of one thread go in order, or Done followed at once by Undo could land reversed.
pub struct Step {
    pub account: String,
    pub id: String,
    pub change: Action,
    before: Mutex<Option<Arc<Step>>>,
    end: Mutex<Option<End>>,
    ended: Condvar,
}

impl Step {
    /// Waits for the thread's change before it, then makes this one. Blocking.
    pub fn run(&self, client: &mail::Client) -> anyhow::Result<()> {
        self.run_with(|| {
            self.change
                .make_many(client, std::slice::from_ref(&self.id))
                .pop()
                .expect("one result for one thread")
        })
    }

    fn run_with(&self, make: impl FnOnce() -> anyhow::Result<()>) -> anyhow::Result<()> {
        Self::run_all_with(std::slice::from_ref(self), |_| vec![make()])
            .pop()
            .expect("one result for one step")
    }

    /// `run` for the steps of a selection (one change, one account, each thread once),
    /// made together with `change_many`: a few requests for hundreds of threads. Each
    /// still waits for its thread's change before it. One result for each, in order.
    /// Blocking.
    pub fn run_all(steps: &[Arc<Step>], client: &mail::Client) -> Vec<anyhow::Result<()>> {
        let Some(change) = steps.first().map(|step| step.change.clone()) else {
            return Vec::new();
        };
        debug_assert!(steps.iter().all(|step| step.change == change));
        Self::run_all_with(steps, |ids| change.make_many(client, ids))
    }

    /// Ends steps that are not to go out (an action cancelled before its turn came), each
    /// with `error()`, without asking the server. Each still waits for its thread's change
    /// before it, as `run_all` does, so what follows them (an Undo) is never held up. One
    /// result for each, in order. Blocking.
    pub fn end_all(
        steps: &[Arc<Step>],
        error: impl Fn() -> anyhow::Error,
    ) -> Vec<anyhow::Result<()>> {
        Self::run_all_with(steps, |ids| ids.iter().map(|_| Err(error())).collect())
    }

    fn run_all_with<S: std::borrow::Borrow<Step>>(
        steps: &[S],
        make: impl FnOnce(&[String]) -> Vec<anyhow::Result<()>>,
    ) -> Vec<anyhow::Result<()>> {
        // Those whose change before them could not go out wait with it: that one will be
        // made again later, and these have to follow it.
        let follows: Vec<bool> = steps
            .iter()
            .map(|step| {
                let before = locked(&step.borrow().before).take();
                matches!(before.map(|step| step.wait()), Some(End::Offline))
            })
            .collect();
        let ids: Vec<String> = steps
            .iter()
            .zip(&follows)
            .filter(|(_, follows)| !**follows)
            .map(|(step, _)| step.borrow().id.clone())
            .collect();
        let mut made = if ids.is_empty() {
            Vec::new()
        } else {
            make(&ids)
        }
        .into_iter();
        let results: Vec<anyhow::Result<()>> = follows
            .iter()
            .map(|follows| {
                if *follows {
                    Err(mail::Offline.into())
                } else {
                    made.next()
                        .unwrap_or_else(|| Err(anyhow::anyhow!("no answer for this change")))
                }
            })
            .collect();
        for (step, result) in steps.iter().zip(&results) {
            let step = step.borrow();
            *locked(&step.end) = Some(match result {
                Ok(()) => End::Through,
                Err(error) if error.is::<mail::Offline>() => End::Offline,
                Err(_) => End::Failed,
            });
            step.ended.notify_all();
        }
        results
    }

    fn wait(&self) -> End {
        let end = self
            .ended
            .wait_while(locked(&self.end), |end| end.is_none());
        end.unwrap_or_else(PoisonError::into_inner)
            .unwrap_or(End::Failed)
    }

    fn end(&self) -> Option<End> {
        *locked(&self.end)
    }
}

/// A thread's changes that are not settled, each with its place among all those made.
type OfThread = VecDeque<(u64, Arc<Step>)>;

/// The changes that are not settled, by account and by thread: a selection of thousands
/// starts and settles one for each, and neither looks through the others'.
#[derive(Default)]
pub struct Steps {
    made: u64,
    unsettled: HashMap<String, HashMap<String, OfThread>>,
}

impl Steps {
    pub fn start(&mut self, account: String, id: String, change: impl Into<Action>) -> Arc<Step> {
        let threads = self.unsettled.entry(account.clone()).or_default();
        let steps = threads.entry(id.clone()).or_default();
        let step = Arc::new(Step {
            account,
            id,
            change: change.into(),
            before: Mutex::new(steps.back().map(|(_, step)| step.clone())),
            end: Mutex::new(None),
            ended: Condvar::new(),
        });
        steps.push_back((self.made, step.clone()));
        self.made += 1;
        step
    }

    /// Takes out a thread's changes that have ended, up to the first that has not. Their
    /// answers can arrive out of order, and what goes into the offline queue must not.
    pub fn settle(&mut self, account: &str, id: &str) -> Vec<(Arc<Step>, End)> {
        let mut settled = Vec::new();
        let Some(threads) = self.unsettled.get_mut(account) else {
            return settled;
        };
        let Some(steps) = threads.get_mut(id) else {
            return settled;
        };
        while let Some((_, step)) = steps.front() {
            let Some(end) = step.end() else {
                return settled;
            };
            settled.push((step.clone(), end));
            steps.pop_front();
        }
        threads.remove(id);
        settled
    }

    pub fn forget(&mut self, account: &str) {
        self.unsettled.remove(account);
    }

    pub fn all(&self) -> Vec<Arc<Step>> {
        let threads = self.unsettled.values().flat_map(HashMap::values);
        let mut steps: Vec<_> = threads.flatten().collect();
        steps.sort_unstable_by_key(|(made, _)| *made);
        steps.into_iter().map(|(_, step)| step.clone()).collect()
    }
}

/// What a draft save left in Gmail: the draft's id and the edit count it has.
pub type SavedAs = Arc<Mutex<Option<(String, u64)>>>;

/// Something still being written, being scheduled, or just discarded.
pub struct Unfinished {
    pub job: Arc<Job>,
    pub edits: u64,
    pub saved: SavedAs,
    /// When to send it, and whose list that goes in.
    pub later: Option<(String, Option<Arc<Store>>, Scheduled)>,
}

/// An account's changes that may not make it, with those that waited already.
pub struct Changes {
    pub account: String,
    pub store: Option<Arc<Store>>,
    /// Made offline before the store was open, so not on disk yet.
    pub unsaved: Vec<(String, Action)>,
    pub steps: Vec<Arc<Step>>,
}

pub struct Leaving {
    pub sends: Vec<(Arc<Job>, SavedAs)>,
    pub unfinished: Vec<Unfinished>,
    pub changes: Vec<Changes>,
    pub saves: Underway,
    pub writes: Underway,
}

impl Leaving {
    pub fn is_empty(&self) -> bool {
        self.sends.is_empty()
            && self.unfinished.is_empty()
            && self.changes.is_empty()
            && !self.saves.any()
            && !self.writes.any()
    }

    /// Returns at the deadline at the latest, even if the keychain never answers.
    pub fn finish(self, deadline: Instant) {
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            self.work(deadline);
            done.send(()).ok();
        });
        // A moment more, for writing down what the deadline cut off.
        let left = deadline.saturating_duration_since(Instant::now());
        let _ = finished.recv_timeout(left + std::time::Duration::from_secs(1));
    }

    fn work(self, deadline: Instant) {
        let Leaving {
            sends,
            unfinished,
            changes,
            saves,
            writes,
        } = self;
        // On disk before anything is waited for: being killed while waiting loses nothing.
        for item in &unfinished {
            item.job.keep();
        }
        let queues: Vec<_> = changes.into_iter().filter_map(Queue::keep).collect();

        // A save that is out tells which draft to send, or to write over.
        saves.wait(deadline);
        let mut jobs = Vec::new();
        for (job, saved) in sends {
            job.set_draft(locked(&saved).clone().map(|(id, _)| id));
            jobs.push(job);
        }
        let (done, finished) = mpsc::channel();
        let count = unfinished.len();
        for item in unfinished {
            let done = done.clone();
            std::thread::spawn(move || {
                item.finish();
                done.send(()).ok();
            });
        }
        sending::finish(&jobs, deadline);
        for _ in 0..count {
            let left = deadline.saturating_duration_since(Instant::now());
            if finished.recv_timeout(left).is_err() {
                break;
            }
        }
        writes.wait(deadline);
        for queue in &queues {
            queue.save();
        }
    }
}

impl Unfinished {
    fn finish(self) {
        let saved = locked(&self.saved).clone();
        if self.job.stage() == sending::Stage::Discarded {
            self.job.set_draft(saved.map(|(id, _)| id));
            self.job.discard();
            return;
        }
        let id = match saved {
            Some((id, edits)) if edits == self.edits => {
                self.job.forget();
                Some(id)
            }
            saved => {
                self.job.set_draft(saved.map(|(id, _)| id));
                self.job.saved_as_draft()
            }
        };
        let (Some(draft_id), Some((account, store, item))) = (id, self.later) else {
            return;
        };
        let store = store.or_else(|| Store::open_quietly(&account).ok().map(Arc::new));
        let kept = store
            .is_some_and(|store| scheduled::add(&store, Scheduled { draft_id, ..item }).is_ok());
        if !kept {
            eprintln!("nimbra: could not save the send-later list");
        }
    }
}

/// An account's offline queue as quitting leaves it.
struct Queue {
    store: Arc<Store>,
    before: Vec<(String, Action)>,
    steps: Vec<Arc<Step>>,
}

impl Queue {
    fn keep(changes: Changes) -> Option<Self> {
        let store = match changes.store {
            Some(store) => store,
            None => Arc::new(Store::open_quietly(&changes.account).ok()?),
        };
        let mut before = store
            .load::<crate::outbox::Outbox>("outbox")
            .unwrap_or_default()
            .changes;
        before.extend(changes.unsaved);
        let queue = Self {
            store,
            before,
            steps: changes.steps,
        };
        queue.save();
        Some(queue)
    }

    /// Everything that has not got through by now. Making a change twice does no harm.
    fn save(&self) {
        let mut all = self.before.clone();
        all.extend(
            self.steps
                .iter()
                .filter(|step| step.end() != Some(End::Through))
                .map(|step| (step.id.clone(), step.change.clone())),
        );
        let saved = self
            .store
            .update("outbox", |outbox: &mut crate::outbox::Outbox| {
                outbox.changes = all
            });
        // Through, or in the queue now: not for the next run to make again (`outbox::recover`).
        let settled = || {
            let steps = self.steps.iter();
            crate::outbox::settled_now(
                &self.store,
                steps
                    .map(|step| (step.id.clone(), step.change.clone()))
                    .collect(),
            )
        };
        if saved.is_err() || settled().is_err() {
            eprintln!("nimbra: could not save the offline queue");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_follows_the_one_before_it_into_the_offline_queue_in_order() {
        let mut steps = Steps::default();
        let new = |steps: &mut Steps, change| steps.start(String::new(), "t".into(), change);
        let done = new(&mut steps, mail::Change::Archive);
        let undo = new(&mut steps, mail::Change::Unarchive);
        let after = std::thread::spawn({
            let undo = undo.clone();
            move || undo.run_with(|| panic!("must not be sent before the one it follows"))
        });
        assert!(steps.settle("", "t").is_empty());
        assert!(done.run_with(|| Err(mail::Offline.into())).is_err());
        assert!(after.join().unwrap().is_err());
        let settled = steps.settle("", "t");
        assert!(Arc::ptr_eq(&settled[0].0, &done) && Arc::ptr_eq(&settled[1].0, &undo));
        assert!(settled.iter().all(|(_, end)| *end == End::Offline));
    }

    #[test]
    fn a_selection_goes_together_and_each_still_follows_its_threads_change_before_it() {
        let mut steps = Steps::default();
        let new = |steps: &mut Steps, id: &str, change| {
            steps.start(String::new(), id.to_string(), change)
        };
        // "a" was starred, offline: its Done has to wait for that star, later.
        let star = new(&mut steps, "a", mail::Change::Star);
        assert!(star.run_with(|| Err(mail::Offline.into())).is_err());
        let picked: Vec<Arc<Step>> = ["a", "b", "c"]
            .iter()
            .map(|id| new(&mut steps, id, mail::Change::Archive))
            .collect();
        let results = Step::run_all_with(&picked, |ids| {
            assert_eq!(ids, ["b", "c"], "a waits for its star");
            vec![Ok(()), Err(anyhow::anyhow!("gone"))]
        });
        assert!(results[0].as_ref().unwrap_err().is::<mail::Offline>());
        assert!(results[1].is_ok() && results[2].is_err());
        let ends: Vec<Option<End>> = picked.iter().map(|step| step.end()).collect();
        assert_eq!(
            ends,
            [Some(End::Offline), Some(End::Through), Some(End::Failed)]
        );
    }

    #[test]
    fn a_refused_change_does_not_hold_up_the_next() {
        let mut steps = Steps::default();
        let first = steps.start(String::new(), "t".into(), mail::Change::Star);
        let next = steps.start(String::new(), "t".into(), mail::Change::Unstar);
        let other = steps.start(String::new(), "u".into(), mail::Change::Star);
        assert!(first.run_with(|| Err(anyhow::anyhow!("no"))).is_err());
        assert!(next.run_with(|| Ok(())).is_ok());
        assert_eq!(steps.settle("", "t").len(), 2);
        assert!(Arc::ptr_eq(&steps.all()[0], &other));
    }

    #[test]
    fn what_is_not_settled_stays_in_the_order_it_was_made() {
        let mut steps = Steps::default();
        let mut made = Vec::new();
        for change in [mail::Change::Star, mail::Change::Archive] {
            for thread in ["c", "a", "b"] {
                for account in ["two", "one"] {
                    made.push(steps.start(account.into(), thread.into(), change));
                }
            }
        }
        let same = |steps: &Steps, expected: &[&Arc<Step>]| {
            let all = steps.all();
            assert_eq!(all.len(), expected.len());
            assert!(all.iter().zip(expected).all(|(a, b)| Arc::ptr_eq(a, b)));
        };
        same(&steps, &made.iter().collect::<Vec<_>>());
        // Every star goes through but that of "b" in "one", so its thread keeps both.
        let held = |step: &Step| step.account == "one" && step.id == "b";
        for star in made[..6].iter().filter(|step| !held(step)) {
            assert!(star.run_with(|| Ok(())).is_ok());
        }
        for star in &made[..6] {
            let settled = steps.settle(&star.account, &star.id);
            assert_eq!(settled.len(), usize::from(!held(star)));
        }
        let left = made[..6].iter().filter(|step| held(step)).chain(&made[6..]);
        same(&steps, &left.collect::<Vec<_>>());
        steps.forget("one");
        let left = made[6..].iter().filter(|step| step.account == "two");
        same(&steps, &left.collect::<Vec<_>>());
        assert!(steps.settle("one", "b").is_empty());
    }

    #[test]
    fn an_ended_step_is_not_sent_and_does_not_hold_up_the_next() {
        let mut steps = Steps::default();
        let new = |steps: &mut Steps, id: &str, change| {
            steps.start(String::new(), id.to_string(), change)
        };
        let picked: Vec<Arc<Step>> = ["a", "b"]
            .iter()
            .map(|id| new(&mut steps, id, mail::Change::Archive))
            .collect();
        let undo = new(&mut steps, "a", mail::Change::Unarchive);
        let after = std::thread::spawn({
            let undo = undo.clone();
            move || undo.run_with(|| Ok(()))
        });
        let results = Step::end_all(&picked, || anyhow::anyhow!("cancelled"));
        assert!(results.iter().all(|result| result.is_err()));
        assert!(
            after.join().unwrap().is_ok(),
            "the Undo after it still goes"
        );
        let ends: Vec<Option<End>> = picked.iter().map(|step| step.end()).collect();
        assert_eq!(ends, [Some(End::Failed), Some(End::Failed)]);
        assert_eq!(steps.settle("", "a").len(), 2);
    }

    #[test]
    fn quitting_keeps_what_was_queued_while_the_stored_queue_was_read_after_it() {
        let (store, release) = Store::temp_held();
        let mut stored = crate::outbox::Outbox::default();
        stored
            .changes
            .push(("a".into(), mail::Change::Archive.into()));
        store.save_soon("outbox", stored);
        let quitting = std::thread::spawn({
            let store = store.clone();
            move || {
                Queue::keep(Changes {
                    account: String::new(),
                    store: Some(store),
                    unsaved: vec![("b".into(), mail::Change::MarkRead.into())],
                    steps: Vec::new(),
                })
                .is_some()
            }
        });
        release.send(()).unwrap();
        assert!(quitting.join().unwrap());
        let kept: crate::outbox::Outbox = Store::temp_like(&store).load("outbox").unwrap();
        let ids: Vec<&str> = kept.changes.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, ["a", "b"]);
    }

    #[test]
    fn waiting_ends_with_the_work_or_at_the_deadline() {
        let underway = Underway::default();
        let working = underway.begin();
        underway.wait(Instant::now() + std::time::Duration::from_millis(20));
        assert!(underway.any());
        std::thread::spawn(move || drop(working));
        underway.wait(Instant::now() + std::time::Duration::from_secs(5));
        assert!(!underway.any());
    }
}
