//! Deterministic sync benchmark against the in-memory JMAP server (`fake.rs`).
//!
//! Each account gets its own fake server and its own encrypted temporary store
//! (`MailStore::temp`). The store is filled the way the app fills it
//! (`mailstore::initial_page` for the inbox, then a page of Sent), and then the real
//! `mailstore::sync` runs under an injected per-request API delay for:
//!
//! - the first quiet sync after the cold listing,
//! - a steady quiet sync (nothing changed on the server),
//! - new unread mail in the inbox,
//! - mail filed in Sent (the recipient-named rows path).
//!
//! It reports request counts, JMAP method names and elapsed time only: no addresses,
//! subjects or ids. Ignored by default; run with
//! `cargo test -p nimbra-core jmap::tests::performance -- --ignored --nocapture`.
//!
//! The assertions are semantic, so a regression fails here rather than only showing up as
//! a slower number: what each sync reports as changed, the sidebar counts, the sync point,
//! and that the number of requests never grows with the size of the mailbox.

use std::time::{Duration, Instant};

use super::names;
use crate::jmap::fake::{Fake, ME, message};
use crate::listing;
use crate::mail::View;
use crate::mailstore::{self, MailStore, Window};

/// Injected latency of every JMAP API request (the session request is not delayed).
const DELAY: Duration = Duration::from_millis(25);
/// Mailbox sizes compared: request counts must not depend on them.
const SIZES: [usize; 2] = [10, 200];
/// New unread messages delivered in the "new mail" step.
const ARRIVALS: usize = 3;

/// One measured sync: how many API requests, which methods, how long.
#[derive(Debug, Clone)]
struct Step {
    label: &'static str,
    requests: usize,
    methods: Vec<Vec<String>>,
    elapsed: Duration,
}

impl Step {
    fn report(&self, size: usize) {
        eprintln!(
            "[jmap sync bench] size={size:>4} {:<18} requests={} elapsed={:>7.1?} methods={:?}",
            self.label, self.requests, self.elapsed, self.methods
        );
    }

    fn flat(&self) -> Vec<String> {
        self.methods.iter().flatten().cloned().collect()
    }
}

/// Runs `work`, counting the API requests it made and timing it.
fn measure<T>(fake: &Fake, label: &'static str, work: impl FnOnce() -> T) -> (T, Step) {
    let before = fake.requests().len();
    let started = Instant::now();
    let out = work();
    let elapsed = started.elapsed();
    let methods: Vec<Vec<String>> = fake.requests()[before..].iter().map(names).collect();
    let step = Step {
        label,
        requests: methods.len(),
        methods,
        elapsed,
    };
    (out, step)
}

/// `size` inbox conversations (every third one read) and two sent messages.
fn seed(fake: &Fake, size: usize) {
    for i in 0..size {
        let keywords: &[&str] = if i % 3 == 0 { &["$seen"] } else { &[] };
        fake.deliver(
            &message(
                &format!("seed{i}@x.test"),
                "Sender <sender@x.test>",
                ME,
                &format!("Seed {i}"),
                "",
                "Body",
            ),
            "inbox",
            keywords,
            10_000 + i as i64 * 60,
        );
    }
    for i in 0..2 {
        fake.deliver(
            &message(
                &format!("sent{i}@x.test"),
                ME,
                "Peer <peer@x.test>",
                &format!("Out {i}"),
                "",
                "Body",
            ),
            "sent",
            &["$seen"],
            5_000 + i * 60,
        );
    }
}

/// What one account's run measured.
struct Run {
    size: usize,
    steps: Vec<Step>,
}

impl Run {
    fn step(&self, label: &str) -> &Step {
        self.steps.iter().find(|s| s.label == label).unwrap()
    }
}

/// One account end to end. Must run on its own thread: `Fake::start` routes the fake
/// host on the calling thread only, so two accounts on one thread would share a server.
fn account(size: usize) -> Run {
    let fake = Fake::start();
    seed(&fake, size);
    let client = fake.client();
    let db = MailStore::temp();
    db.set_window(Window::Everything).unwrap();
    let mut steps = Vec::new();

    // Cold listing, as the app does on first open: no delay, not measured for timing
    // regressions here (`cold_inbox_batches_the_sidebar_and_sync_point` covers it).
    let (snapshot, first) = mailstore::initial_page(&client, &db, View::Inbox, None, listing::PAGE)
        .unwrap()
        .expect("a fresh store lists the inbox");
    let ids = listing::count_ids(snapshot.labels.iter().map(|l| l.id.as_str()));
    assert_eq!(first.rows.len(), size.min(listing::PAGE));
    assert_eq!(
        db.history().unwrap().as_deref(),
        Some(snapshot.history_id.as_str())
    );
    let unread_before = snapshot.counts.get("INBOX").map(|c| c.0).unwrap_or(0);
    // Keep Sent too, so the sync takes the recipient-named path for sent threads.
    let sent = mailstore::page(&client, &db, View::Sent, None, None, listing::PAGE).unwrap();
    assert_eq!(sent.rows.len(), 2);

    fake.model().api_delay = DELAY;

    // 1. First quiet sync after the cold listing (sidebar counts may be due once).
    let (synced, step) = measure(&fake, "quiet-first", || {
        mailstore::sync(&client, &db, &ids).unwrap()
    });
    assert!(synced.changed.is_empty(), "nothing changed on the server");
    assert!(synced.gone.is_empty());
    assert!(synced.new_unread_inbox.is_empty());
    assert!(!synced.relisted, "a fresh point never expires");
    if let Some(counts) = &synced.counts {
        assert_eq!(counts.get("INBOX").map(|c| c.0).unwrap_or(0), unread_before);
    }
    steps.push(step);

    // 2. Steady quiet sync: the common case of a poll or a push with nothing new.
    let point = db.history().unwrap();
    let (synced, step) = measure(&fake, "quiet-steady", || {
        mailstore::sync(&client, &db, &ids).unwrap()
    });
    assert!(synced.changed.is_empty());
    assert!(synced.gone.is_empty());
    assert!(synced.new_unread_inbox.is_empty());
    assert_eq!(db.history().unwrap(), point, "a quiet sync keeps its point");
    steps.push(step);

    // 3. New unread mail in the inbox.
    let rows_before = db.counts().unwrap().0;
    for i in 0..ARRIVALS {
        fake.deliver(
            &message(
                &format!("new{i}@x.test"),
                "Arrival <arrival@x.test>",
                ME,
                &format!("New {i}"),
                "",
                "Body",
            ),
            "inbox",
            &[],
            1_000_000 + i as i64,
        );
    }
    let (synced, step) = measure(&fake, "new-mail", || {
        mailstore::sync(&client, &db, &ids).unwrap()
    });
    assert_eq!(
        synced.changed.len(),
        ARRIVALS,
        "each arrival is its own thread"
    );
    assert_eq!(synced.new_unread_inbox.len(), ARRIVALS);
    assert!(synced.gone.is_empty());
    let counts = synced.counts.as_ref().expect("counts follow a change");
    assert_eq!(
        counts.get("INBOX").map(|c| c.0).unwrap_or(0),
        unread_before + ARRIVALS as u32
    );
    assert_eq!(db.counts().unwrap().0, rows_before + ARRIVALS as u64);
    assert_ne!(db.history().unwrap(), point, "the point moves on");
    let top = mailstore::page(&client, &db, View::Inbox, None, None, ARRIVALS).unwrap();
    let top: Vec<_> = top.rows.iter().filter_map(|r| r.id.clone()).collect();
    for thread in &synced.new_unread_inbox {
        assert!(top.contains(thread), "new mail is at the top of the inbox");
    }
    steps.push(step);

    // 4. Mail filed in Sent elsewhere (another client sent it).
    fake.deliver(
        &message(
            "sent-new@x.test",
            ME,
            "Peer <peer@x.test>",
            "Out new",
            "",
            "Body",
        ),
        "sent",
        &["$seen"],
        2_000_000,
    );
    let (synced, step) = measure(&fake, "sent-change", || {
        mailstore::sync(&client, &db, &ids).unwrap()
    });
    assert_eq!(synced.changed.len(), 1);
    assert!(
        synced.new_unread_inbox.is_empty(),
        "own sent mail never notifies"
    );
    assert!(synced.gone.is_empty());
    let sent = mailstore::page(&client, &db, View::Sent, None, None, listing::PAGE).unwrap();
    assert_eq!(sent.rows.len(), 3);
    assert_eq!(sent.rows[0].id.as_ref(), synced.changed.first());
    steps.push(step);

    db.close();
    std::fs::remove_dir_all(db.path().parent().unwrap()).unwrap();
    Run { size, steps }
}

#[test]
#[ignore = "benchmark: run with --ignored --nocapture"]
fn sync_benchmark_quiet_new_mail_and_sent_across_accounts() {
    // Every account syncs on its own thread, at once, as the app does for several accounts.
    let started = Instant::now();
    let runs: Vec<Run> = std::thread::scope(|scope| {
        let handles: Vec<_> = SIZES
            .iter()
            .map(|&size| scope.spawn(move || account(size)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let wall = started.elapsed();
    for run in &runs {
        for step in &run.steps {
            step.report(run.size);
        }
    }
    eprintln!(
        "[jmap sync bench] {} accounts in parallel, wall {wall:.1?} (API delay {DELAY:?})",
        runs.len()
    );

    for run in &runs {
        for step in &run.steps {
            // Every sync goes to the server at least once, so it pays the delay.
            assert!(step.requests >= 1 && step.elapsed >= DELAY, "{step:?}");
            // The change feed is read in one of the first two requests (the first may
            // be a `Mailbox/get` when the mailbox state moved since the last sync).
            assert!(
                step.methods
                    .iter()
                    .take(2)
                    .any(|m| m.iter().any(|n| n == "Email/changes")),
                "{} reads the change feed early: {step:?}",
                step.label
            );
        }
        let steady = run.step("quiet-steady");
        // The feed includes current sidebar counts.
        assert_eq!(
            steady.methods[0].first().map(String::as_str),
            Some("Email/changes"),
            "a quiet sync refetches nothing first: {steady:?}"
        );
        assert!(steady.requests == 1, "quiet sync grew: {steady:?}");
        assert!(
            !steady.flat().iter().any(|m| m == "Thread/get"),
            "quiet sync reads no threads: {steady:?}"
        );
        assert!(
            run.step("quiet-first").requests == 1,
            "{:?}",
            run.step("quiet-first")
        );
        // Feed with counts, then changed threads.
        let new_mail = run.step("new-mail");
        assert!(new_mail.requests == 2, "new mail sync grew: {new_mail:?}");
        // The same two requests, even for recipient names.
        let sent = run.step("sent-change");
        assert!(sent.requests == 2, "sent sync grew: {sent:?}");
    }

    // The number of requests depends on what changed, never on how much is kept.
    let shape = |run: &Run| -> Vec<(&'static str, usize)> {
        run.steps.iter().map(|s| (s.label, s.requests)).collect()
    };
    let first = shape(&runs[0]);
    for run in &runs[1..] {
        assert_eq!(shape(run), first, "requests scale with mailbox size");
    }
}

#[test]
fn notification_then_mailbox_share_one_feed_and_summary_batch() {
    let fake = Fake::start();
    seed(&fake, 10);
    let client: std::sync::Arc<crate::mail::Client> = std::sync::Arc::new(fake.client());
    let db = MailStore::temp();
    db.set_window(Window::Everything).unwrap();
    let (snapshot, _) = mailstore::initial_page(&*client, &db, View::Inbox, None, 30)
        .unwrap()
        .unwrap();
    let ids = listing::count_ids(snapshot.labels.iter().map(|l| l.id.as_str()));
    let before = fake.requests().len();
    fake.deliver(
        &message("new@bench.test", "a@example.org", ME, "Hello", "", "New"),
        "inbox",
        &[],
        1_800_000_000_000,
    );
    let (changes, observed) = mailstore::observe(&client, &snapshot.history_id, &ids).unwrap();
    assert_eq!(changes.new_unread_inbox.len(), 1);
    let ready = observed.as_ref().unwrap();
    assert_eq!(
        ready.arrivals()[&changes.new_unread_inbox[0]].subject,
        "Hello"
    );
    let counts = ready.counts().clone();
    let update = mailstore::sync_observed(&*client, &db, &ids, observed).unwrap();
    assert_eq!(update.changed, changes.threads);
    assert_eq!(update.counts, Some(counts));
    assert_eq!(db.history().unwrap().unwrap(), changes.latest);
    assert_eq!(fake.requests().len() - before, 2);
    assert_eq!(
        db.preview_page(View::Inbox, None, None, 30)
            .unwrap()
            .rows
            .len(),
        11
    );
    db.close();
}

#[test]
fn notification_read_is_discarded_after_an_edit_or_a_different_checkpoint_or_connection() {
    use crate::mail::Provider;
    let fake = Fake::start();
    seed(&fake, 10);
    let original = std::sync::Arc::new(fake.client());
    let client: std::sync::Arc<crate::mail::Client> = original.clone();
    let db = MailStore::temp();
    db.set_window(Window::Everything).unwrap();
    let (snapshot, _) = mailstore::initial_page(&*client, &db, View::Inbox, None, 30)
        .unwrap()
        .unwrap();
    let ids = listing::count_ids([]);
    fake.deliver(
        &message("a@bench.test", "a@example.org", ME, "First", "", "One"),
        "inbox",
        &[],
        1_800_000_000_000,
    );
    let (_, read) = mailstore::observe(&client, &snapshot.history_id, &ids).unwrap();
    assert!(read.is_some());
    original.wrote();
    let before = fake.requests().len();
    mailstore::sync_observed(&*client, &db, &ids, read).unwrap();
    assert!(fake.requests().len() > before);
    let (_, stale) = mailstore::observe(&client, &snapshot.history_id, &ids).unwrap();
    let update = mailstore::sync_observed(&*client, &db, &ids, stale).unwrap();
    assert!(update.changed.is_empty());
    let point = db.history().unwrap().unwrap();
    fake.deliver(
        &message("b@bench.test", "b@example.org", ME, "Second", "", "Two"),
        "inbox",
        &[],
        1_800_000_010_000,
    );
    let (_, read) = mailstore::observe(&client, &point, &ids).unwrap();
    let other = fake.client();
    other.labels().unwrap();
    let before = fake.requests().len();
    mailstore::sync_observed(&other, &db, &ids, read).unwrap();
    assert!(fake.requests().len() > before);
    db.close();
}
