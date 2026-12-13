//! What waits for the connection, and the decisions about a message on its way out: the
//! offline queue of changes (Done, a star) made while the server could not be reached, the
//! catch-up that makes them and sends what waits once it can, what a failed send means,
//! and what becomes of a message an earlier run left (`sending::Job::left_behind`).
//!
//! The apps own the timers: they retry every `RETRY_EVERY` (or sooner, when the network is
//! back), and hand each message to the server once its undo time (`undo_delay`) is over.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::mail;
use crate::sending::{Job, QueuedMail, Stage};
use crate::store::Store;

/// The record each account's offline queue is kept under.
pub const RECORD: &str = "outbox";

/// How long to wait before checking again whether the server can be reached.
pub const RETRY_EVERY: Duration = Duration::from_secs(15);

/// How many catch-ups in a row may stop at the same change or message while the server
/// answers before it is set aside: about a minute (`RETRY_EVERY`). Without a limit, one
/// request a server keeps dropping would hold the account offline for good.
pub const TRIES: u32 = 4;

/// The longest a sent message can still be taken back.
pub const LONGEST_UNDO: Duration = Duration::from_secs(60);

/// Changes and messages made while offline, sent once the server can be reached again.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Outbox {
    pub changes: Vec<(String, mail::Change)>,
    /// Only as earlier versions saved it: waiting mail has records of its own now (see
    /// `sending`), and these become such records when the store opens.
    #[serde(default)]
    pub mail: Vec<QueuedMail>,
}

/// The offline queue as kept. Blocking (disk).
pub fn load(store: &Store) -> Outbox {
    store.load(RECORD).unwrap_or_default()
}

/// Puts a change that could not be made into the account's offline queue, after what waits
/// there. Blocking (disk).
pub fn queue(store: &Store, thread_id: &str, change: mail::Change) -> anyhow::Result<()> {
    store.update(RECORD, |outbox: &mut Outbox| {
        outbox.changes.push((thread_id.to_string(), change))
    })?;
    Ok(())
}

/// `queue` for many changes, in one write. Blocking (disk).
pub fn queue_all(store: &Store, changes: Vec<(String, mail::Change)>) -> anyhow::Result<()> {
    store.update(RECORD, |outbox: &mut Outbox| outbox.changes.extend(changes))?;
    Ok(())
}

/// Catch-ups in a row that stopped at what waited first although the server answered, and
/// why the last one did. The app keeps one for each account, in memory: a relaunch counts
/// afresh.
#[derive(Clone, Debug, Default)]
pub struct Stuck {
    tries: u32,
    why: Option<String>,
}

impl Stuck {
    /// How many catch-ups in a row stopped there.
    pub fn tries(&self) -> u32 {
        self.tries
    }

    /// Why the last one stopped, while it still waits.
    pub fn why(&self) -> Option<&str> {
        self.why.as_deref()
    }

    /// One more catch-up stopped at the first thing waiting: whether to set it aside now.
    fn stopped(&mut self, done: &CaughtUp, error: &anyhow::Error) -> bool {
        // It got further than last time: what stopped it is new.
        if done.changes > 0 || done.sent > 0 || !done.kept.is_empty() {
            self.tries = 0;
        }
        self.tries += 1;
        self.why = Some(format!("{error:#}"));
        self.tries >= TRIES
    }

    /// It went through, or was set aside: the next thing starts counting afresh.
    fn clear(&mut self) {
        *self = Stuck::default();
    }
}

/// What a catch-up got done.
#[derive(Default)]
pub struct CaughtUp {
    /// Changes taken out of the queue, those set aside included.
    pub changes: usize,
    /// Of those, the ones set aside: the server answered, but never to them (`TRIES`).
    pub set_aside: usize,
    pub sent: usize,
    /// Not sent by itself: the subject, whether it may have arrived all the same, and
    /// whether Drafts has it.
    pub kept: Vec<(String, bool, bool)>,
}

/// Changes sent together at most (`Provider::change_many`).
pub const AT_ONCE: usize = 100;

/// The queue in batches to send with `change_many`, in order: each a run of the same
/// change, a thread at most once, `AT_ONCE` at most. A thread's later change waits for
/// the next batch, after its earlier one.
fn batches(changes: &[(String, mail::Change)]) -> Vec<&[(String, mail::Change)]> {
    let mut batches = Vec::new();
    let mut start = 0;
    let mut threads = std::collections::HashSet::new();
    for (n, (id, change)) in changes.iter().enumerate() {
        let ends = n > start
            && (n - start == AT_ONCE || *change != changes[start].1 || threads.contains(id));
        if ends {
            batches.push(&changes[start..n]);
            start = n;
            threads.clear();
        }
        threads.insert(id);
    }
    if start < changes.len() {
        batches.push(&changes[start..]);
    }
    batches
}

/// Sends what waited for the connection, in order. Blocking.
///
/// `stuck` is the account's count of catch-ups that stopped while the server answered
/// (`Stuck`): a change it never takes is set aside after `TRIES`, and so is a message,
/// which goes to Drafts.
pub fn catch_up(
    client: &mail::Client,
    changes: &[(String, mail::Change)],
    queue: &[Arc<Job>],
    stuck: &mut Stuck,
) -> anyhow::Result<CaughtUp> {
    // Is the server reachable again?
    client.profile()?;
    let mut done = CaughtUp::default();
    for batch in batches(changes) {
        let ids: Vec<String> = batch.iter().map(|(id, _)| id.clone()).collect();
        for result in client.change_many(&ids, batch[0].1) {
            match result {
                Err(error) if error.is::<mail::Offline>() => {
                    if !stuck.stopped(&done, &error) {
                        return Ok(done);
                    }
                    stuck.clear();
                    done.changes += 1;
                    done.set_aside += 1;
                }
                // The server answered but said to slow down, or had no room for the
                // request: it stays queued for the next pass, never counted as stuck (that
                // is not this change's fault) and never dropped.
                Err(error) if mail::retry_later(&error) => return Ok(done),
                // Anything else (the thread is gone, say) is dropped.
                _ => done.changes += 1,
            }
        }
    }
    for job in queue {
        match job.send() {
            None => {}
            Some(Ok(())) => done.sent += 1,
            Some(Err(error)) => {
                let unsure = match job.stage() {
                    // The server had no room for it: it waits for the next pass, not
                    // counted as stuck.
                    Stage::Held if error.is::<mail::Busy>() => return Ok(done),
                    // Still offline, unless the server answered and this never goes.
                    Stage::Held => {
                        if !stuck.stopped(&done, &error) {
                            return Ok(done);
                        }
                        // To Drafts, or it waits on: never lost.
                        if !job.to_drafts() {
                            return Ok(done);
                        }
                        stuck.clear();
                        done.kept.push((job.subject(), false, true));
                        continue;
                    }
                    stage => stage == Stage::Unsure,
                };
                done.kept.push((job.subject(), unsure, job.to_drafts()));
            }
        }
    }
    stuck.clear();
    Ok(done)
}

/// The offline queue read from a store, without the `caught_up` changes at its start that
/// were made since it was read, and with what was queued meanwhile after it.
pub fn with_caught_up(
    mut read: Outbox,
    caught_up: usize,
    mut meanwhile: Vec<(String, mail::Change)>,
) -> Outbox {
    read.changes.drain(..caught_up.min(read.changes.len()));
    read.changes.append(&mut meanwhile);
    read
}

/// Takes the changes a catch-up got through out of a kept queue. Whether anything is left.
/// Blocking (disk).
pub fn drop_caught_up(store: &Store, changes: usize) -> anyhow::Result<bool> {
    let mut left = false;
    store.update(RECORD, |outbox: &mut Outbox| {
        outbox.changes.drain(..changes.min(outbox.changes.len()));
        left = !outbox.changes.is_empty();
    })?;
    Ok(left)
}

// ------------------------------------------------------------------ decisions

/// How long a sent message can still be taken back, as set (`Settings.undo_send`, seconds).
pub fn undo_delay(seconds: u32) -> Duration {
    Duration::from_secs(seconds as u64).min(LONGEST_UNDO)
}

/// Why a message may not be sent as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotReady {
    /// An address is not one (the provider's words).
    Recipients(String),
    /// No subject, no text and no files.
    Empty,
    /// The files are over `mail::ATTACHMENT_LIMIT` in total.
    TooLarge,
}

/// Whether a message may be sent as it is.
pub fn ready(outgoing: &mail::Outgoing) -> Result<(), NotReady> {
    if let Err(error) = outgoing.recipients() {
        return Err(NotReady::Recipients(error.to_string()));
    }
    if outgoing.subject.trim().is_empty()
        && outgoing.body.trim().is_empty()
        && outgoing.files.is_empty()
    {
        return Err(NotReady::Empty);
    }
    if outgoing.attachment_size() > mail::ATTACHMENT_LIMIT {
        return Err(NotReady::TooLarge);
    }
    Ok(())
}

/// What a failed send means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    /// The server could not be reached, or had no room for the request (`mail::Busy`), and
    /// nothing left: it waits in the queue.
    Offline,
    /// A request was out and its answer never came: it may have been sent. Never sent again
    /// by itself: to Drafts, and the user checks Sent.
    Unsure,
    /// The server said no: back to the user (or to Drafts).
    Refused,
}

/// What a failed send means, from its error.
pub fn failed(error: &anyhow::Error) -> Failed {
    if error.is::<mail::MayHaveArrived>() {
        Failed::Unsure
    } else if error.is::<mail::Offline>() || error.is::<mail::Busy>() {
        Failed::Offline
    } else {
        Failed::Refused
    }
}

/// What to do with a message an earlier run left in the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickUp {
    /// It never left: send it.
    Send,
    /// It may already have gone (a request was out): to Drafts, never sent again by itself.
    MaybeSent,
    /// The server refused it: to Drafts.
    Refused,
    /// It was still being written when the app quit: to Drafts.
    Writing,
    /// It was to be sent later, and that was not written down before the app quit: to
    /// Drafts.
    Unscheduled,
    /// It was discarded as the app quit: delete what was saved of it.
    Discard,
    /// Nothing is left of it.
    Forget,
}

/// What to do with a message found in the store (`Job::left_behind`).
pub fn pick_up(stage: Stage) -> PickUp {
    match stage {
        Stage::Held => PickUp::Send,
        Stage::Out | Stage::Unsure => PickUp::MaybeSent,
        Stage::Refused => PickUp::Refused,
        Stage::Writing => PickUp::Writing,
        Stage::Unscheduled => PickUp::Unscheduled,
        Stage::Discarded => PickUp::Discard,
        Stage::Over => PickUp::Forget,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(id: &str) -> (String, mail::Change) {
        (id.to_string(), mail::Change::Archive)
    }

    #[test]
    fn the_queue_goes_out_in_batches_of_one_change_each_thread_once_in_order() {
        use mail::Change::{Archive, Star};
        let mut changes: Vec<(String, mail::Change)> = (0..AT_ONCE + 5)
            .map(|n| (format!("t{n}"), Archive))
            .collect();
        changes.push(("t0".into(), Star));
        changes.push(("s".into(), Star));
        changes.push(("s".into(), Archive));
        changes.push(("u".into(), Archive));
        changes.push(("u".into(), Archive));
        let sizes: Vec<(usize, mail::Change)> = batches(&changes)
            .iter()
            .map(|b| (b.len(), b[0].1))
            .collect();
        assert_eq!(
            sizes,
            [
                (AT_ONCE, Archive),
                (5, Archive),
                (2, Star),
                (2, Archive),
                (1, Archive)
            ]
        );
        let flat: Vec<&(String, mail::Change)> = batches(&changes).into_iter().flatten().collect();
        assert!(flat.into_iter().eq(changes.iter()), "nothing reordered");
        assert!(batches(&[]).is_empty());
    }

    #[test]
    fn the_queue_read_as_the_store_opens_loses_what_was_caught_up_and_keeps_the_rest() {
        let read = Outbox {
            changes: vec![change("a"), change("b"), change("c")],
            ..Outbox::default()
        };
        let merged = with_caught_up(read, 2, vec![change("d")]);
        let ids: Vec<&str> = merged.changes.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids, ["c", "d"]);
    }

    #[test]
    fn a_queue_handed_to_the_writer_is_on_disk_once_quitting_has_flushed() {
        let (store, release) = Store::temp_held();
        let outbox = Outbox {
            changes: vec![change("a"), change("b")],
            ..Outbox::default()
        };
        store.save_soon(RECORD, outbox.clone());
        drop(release);
        // What a later launch reads, through a store of its own.
        let reader = Store::temp_like(&store);
        assert!(crate::store::flush_store(
            &store,
            std::time::Instant::now() + Duration::from_secs(30)
        ));
        let back: Outbox = reader.load(RECORD).unwrap();
        assert_eq!(back.changes.len(), 2);
    }

    #[test]
    fn changes_made_offline_are_made_once_the_server_is_back() {
        let fake = crate::testing::Fake::new("me@example.com");
        fake.add(crate::testing::Fake::thread("a", &["INBOX"], 1));
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();
        queue(&store, "a", mail::Change::Archive).unwrap();
        queue(&store, "gone", mail::Change::Star).unwrap();
        fake.offline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(catch_up(&*client, &load(&store).changes, &[], &mut Stuck::default()).is_err());
        fake.offline
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let done = catch_up(&*client, &load(&store).changes, &[], &mut Stuck::default()).unwrap();
        assert_eq!(done.changes, 2, "one that cannot be made is dropped");
        assert!(!drop_caught_up(&store, done.changes).unwrap());
        assert!(!fake.labels_of("a").contains(&"INBOX".to_string()));
    }

    #[test]
    fn a_change_the_server_never_takes_is_set_aside_after_a_few_tries() {
        let fake = crate::testing::Fake::new("me@example.com");
        fake.add(crate::testing::Fake::thread("a", &["INBOX"], 1));
        fake.add(crate::testing::Fake::thread("b", &["INBOX"], 2));
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();
        queue(&store, "a", mail::Change::Archive).unwrap();
        queue(&store, "b", mail::Change::Archive).unwrap();
        fake.unreachable_threads.lock().unwrap().push("a".into());
        let mut stuck = Stuck::default();
        for tried in 1..TRIES {
            let done = catch_up(&*client, &load(&store).changes, &[], &mut stuck).unwrap();
            assert_eq!(done.changes, 0, "it waits while there are tries left");
            assert_eq!(stuck.tries(), tried);
            assert!(stuck.why().unwrap().contains("closed the connection"));
        }
        let done = catch_up(&*client, &load(&store).changes, &[], &mut stuck).unwrap();
        assert_eq!((done.changes, done.set_aside), (2, 1));
        assert!(!drop_caught_up(&store, done.changes).unwrap());
        assert!(
            !fake.labels_of("b").contains(&"INBOX".to_string()),
            "the next one is made"
        );
        assert_eq!((stuck.tries(), stuck.why()), (0, None));
    }

    #[test]
    fn being_offline_is_never_counted_as_stuck() {
        let fake = crate::testing::Fake::new("me@example.com");
        fake.add(crate::testing::Fake::thread("a", &["INBOX"], 1));
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();
        queue(&store, "a", mail::Change::Archive).unwrap();
        fake.offline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut stuck = Stuck::default();
        for _ in 0..TRIES * 2 {
            assert!(catch_up(&*client, &load(&store).changes, &[], &mut stuck).is_err());
        }
        assert_eq!(stuck.tries(), 0, "the server never answered");
        assert_eq!(load(&store).changes.len(), 1, "nothing set aside");
    }

    #[test]
    fn a_change_the_server_is_too_busy_for_waits_and_is_never_stuck() {
        let fake = crate::testing::Fake::new("me@example.com");
        fake.add(crate::testing::Fake::thread("a", &["INBOX"], 1));
        fake.add(crate::testing::Fake::thread("b", &["INBOX"], 2));
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();
        queue(&store, "a", mail::Change::Archive).unwrap();
        queue(&store, "b", mail::Change::Star).unwrap();
        fake.busy.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut stuck = Stuck::default();
        for _ in 0..TRIES * 2 {
            let done = catch_up(&*client, &load(&store).changes, &[], &mut stuck).unwrap();
            assert_eq!((done.changes, done.set_aside), (0, 0), "it stays queued");
        }
        assert_eq!(
            (stuck.tries(), stuck.why()),
            (0, None),
            "never counted as stuck"
        );
        assert_eq!(load(&store).changes.len(), 2, "nothing dropped");
        fake.busy.store(false, std::sync::atomic::Ordering::SeqCst);
        let done = catch_up(&*client, &load(&store).changes, &[], &mut stuck).unwrap();
        assert_eq!((done.changes, done.set_aside), (2, 0));
        assert!(!drop_caught_up(&store, done.changes).unwrap());
        assert!(!fake.labels_of("a").contains(&"INBOX".to_string()));
        assert!(fake.labels_of("b").contains(&"STARRED".to_string()));
    }

    #[test]
    fn a_message_the_server_is_too_busy_for_waits_and_is_sent_later() {
        let fake = crate::testing::Fake::new("me@example.com");
        let client: Arc<mail::Client> = fake.clone();
        let store = Arc::new(Store::temp());
        let mail = QueuedMail {
            draft_id: None,
            outgoing: mail::Outgoing {
                to: "ana@example.com".into(),
                subject: "Hello".into(),
                ..mail::Outgoing::default()
            },
        };
        let job = Job::new("me".into(), 1, client.clone(), Some(store), mail).unwrap();
        fake.busy.store(true, std::sync::atomic::Ordering::SeqCst);
        let error = job.send().unwrap().unwrap_err();
        assert_eq!(failed(&error), Failed::Offline, "not refused");
        assert_eq!(job.stage(), Stage::Held, "it waits");
        let mut stuck = Stuck::default();
        for _ in 0..TRIES * 2 {
            let done = catch_up(&*client, &[], std::slice::from_ref(&job), &mut stuck).unwrap();
            assert!(done.kept.is_empty() && done.sent == 0);
            assert_eq!(job.stage(), Stage::Held, "it still waits, never to Drafts");
        }
        assert_eq!(stuck.tries(), 0, "never counted as stuck");
        fake.busy.store(false, std::sync::atomic::Ordering::SeqCst);
        let done = catch_up(&*client, &[], std::slice::from_ref(&job), &mut stuck).unwrap();
        assert_eq!(done.sent, 1);
        assert_eq!(job.stage(), Stage::Over);
        assert_eq!(fake.sent.lock().unwrap().len(), 1);
        assert!(fake.drafts.lock().unwrap().is_empty());
    }

    #[test]
    fn a_message_that_never_goes_while_the_server_answers_moves_to_drafts() {
        let fake = crate::testing::Fake::new("me@example.com");
        let client: Arc<mail::Client> = fake.clone();
        let store = Arc::new(Store::temp());
        let mail = QueuedMail {
            draft_id: None,
            outgoing: mail::Outgoing {
                to: "ana@example.com".into(),
                subject: "Hello".into(),
                ..mail::Outgoing::default()
            },
        };
        let job = Job::new("me".into(), 1, client.clone(), Some(store), mail).unwrap();
        fake.sending_unreachable
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut stuck = Stuck::default();
        for _ in 1..TRIES {
            let done = catch_up(&*client, &[], std::slice::from_ref(&job), &mut stuck).unwrap();
            assert!(done.kept.is_empty() && done.sent == 0);
            assert_eq!(job.stage(), Stage::Held, "it still waits");
        }
        let done = catch_up(&*client, &[], std::slice::from_ref(&job), &mut stuck).unwrap();
        assert_eq!(done.kept, vec![("Hello".to_string(), false, true)]);
        assert_eq!(job.stage(), Stage::Over, "out of the queue");
        assert!(fake.sent.lock().unwrap().is_empty(), "never sent");
        assert_eq!(fake.drafts.lock().unwrap().len(), 1, "in Drafts");
    }

    #[test]
    fn a_send_that_may_have_gone_is_never_sent_again_by_itself() {
        assert_eq!(
            failed(&anyhow::Error::msg(mail::MayHaveArrived)),
            Failed::Unsure
        );
        assert_eq!(failed(&mail::Offline.into()), Failed::Offline);
        assert_eq!(failed(&mail::Busy.into()), Failed::Offline);
        assert_eq!(failed(&anyhow::anyhow!("no")), Failed::Refused);
        assert_eq!(pick_up(Stage::Out), PickUp::MaybeSent);
        assert_eq!(pick_up(Stage::Held), PickUp::Send);
        assert_eq!(undo_delay(600), LONGEST_UNDO);
    }

    #[test]
    fn a_message_needs_recipients_and_something_in_it() {
        let mut message = mail::Outgoing {
            to: "ana@example.com".into(),
            ..mail::Outgoing::default()
        };
        assert_eq!(ready(&message), Err(NotReady::Empty));
        message.subject = "Hi".into();
        assert_eq!(ready(&message), Ok(()));
        message.to = "not an address".into();
        assert!(matches!(ready(&message), Err(NotReady::Recipients(_))));
    }
}
