//! Scale benchmarks for the encrypted mail store: synthetic accounts of 1k, 50k and 250k
//! conversations, made from a fixed seed (no real mail, no network), so every run builds
//! the same store.
//!
//! For each size it measures, and checks the answers of:
//! - opening the encrypted database cold and showing the Inbox's first page;
//! - switching between kept folders (the committed preview and the ordered page);
//! - scrolling every kept folder to its end (count, order and membership checked);
//! - opening stored conversations (body and HTML kept on the device);
//! - local search (a rare word, a common one, two words, `with:`, body text, no hit);
//! - all of these again while a background writer keeps conversations and the user
//!   stars and unstars, as the fill and the change feed do.
//!
//! `scale_1k_store_is_correct_and_reports_its_speed` runs with every `cargo test` (correctness
//! only, timings printed). `scale_benchmark` is ignored by default; run it in release:
//!
//! ```text
//! NIMBRA_SCALE_SIZES=1k,50k,250k cargo test --release -p nimbra-core --lib scale_benchmark \
//!   -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Environment (all optional):
//! - `NIMBRA_SCALE_SIZES`: sizes, `1000,50k,250k` (default).
//! - `NIMBRA_SCALE_SAMPLES`: samples per metric (default 200).
//! - `NIMBRA_SCALE_REPORT`: where to write the JSON report.
//! - `NIMBRA_SCALE_BASELINE`: an earlier report to compare against (missing: no compare).
//! - `NIMBRA_SCALE_NEXT_BASELINE`: where to write the baseline after this run (the
//!   baseline's entries, those measured now replaced).
//! - `NIMBRA_SCALE_SUMMARY`: a Markdown file to append a table to (`$GITHUB_STEP_SUMMARY`).
//! - `NIMBRA_SCALE_TOLERANCE` (default 1.5) and `NIMBRA_SCALE_FLOOR_US` (default 2000): a
//!   metric regressed when both its p50 and its p95 exceed `baseline * tolerance + floor`.
//! - `NIMBRA_SCALE_BUDGET_SCALE`: multiplies the absolute p95 budgets (default 1; 0 turns
//!   them off).
//! - `NIMBRA_SCALE_REGRESSION`: `fail` (default) or `warn`.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize};

use serde_json::{Value, json};

use super::*;
use crate::mail::{Message, Person};

const SEED: u64 = 0x6e69_6d62_7261_5f31;
/// Between two conversations, newest first.
const SPACING_MS: i64 = 60_000;
/// Conversations kept per write while building the store.
const BATCH: usize = 2_000;
/// Every this many conversations, one is kept with its messages and HTML.
const CONTENT_EVERY: usize = 250;
const HTML_BYTES: usize = 16 * 1024;
const SENDERS: usize = 500;
/// The sender searched with `with:` (`k % SENDERS`).
const SEARCHED_SENDER: usize = 17;
const PAGE: usize = 50;
const SCROLL: usize = 200;
const SEARCH_LIMIT: usize = 50;
const BACKGROUND_BATCH: usize = 250;
const COLD_OPENS: usize = 3;
const LABEL: &str = "Label_1";
const WORDS: [&str; 24] = [
    "project",
    "meeting",
    "update",
    "shipping",
    "travel",
    "budget",
    "review",
    "contract",
    "agenda",
    "release",
    "family",
    "weekend",
    "dinner",
    "photos",
    "receipt",
    "order",
    "delivery",
    "statement",
    "renewal",
    "security",
    "invoice",
    "schedule",
    "garden",
    "launch",
];
/// Words that never appear in plain text inside the encrypted files.
const MARKERS: [&str; 3] = ["quarterly", "ledgerwork", "corp3.example"];
/// Above this, only the start of each file is scanned for `MARKERS`.
const FULL_SCAN_BYTES: u64 = 512 << 20;
const PARTIAL_SCAN_BYTES: u64 = 64 << 20;

/// The kept folders: view, label, name in reports.
const FOLDERS: [(View, Option<&str>, &str); 5] = [
    (View::Inbox, None, "inbox"),
    (View::AllMail, None, "all mail"),
    (View::Starred, None, "starred"),
    (View::Sent, None, "sent"),
    (View::Label(0), Some(LABEL), "label"),
];
const ALL_MAIL: usize = 1;
const STARRED: usize = 2;

// ---------------------------------------------------------------- the synthetic account

/// splitmix64: the same numbers on every machine.
struct Rng(u64);

impl Rng {
    fn new(stream: u64) -> Self {
        Rng(SEED ^ stream.wrapping_mul(0x9e37_79b9_7f4a_7c15))
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn word(&mut self) -> &'static str {
        WORDS[self.below(WORDS.len())]
    }
}

/// Conversation `k`'s labels. `t0` is the newest and in every kept folder; Trash and Spam
/// conversations carry nothing else.
fn labels_of(k: usize) -> Vec<&'static str> {
    if k == 0 {
        return vec!["INBOX", "STARRED", "SENT", LABEL];
    }
    let mut rng = Rng::new(k as u64);
    match rng.below(100) {
        0 | 1 => return vec!["TRASH"],
        2 => return vec!["SPAM"],
        _ => {}
    }
    let mut labels = Vec::new();
    for (label, percent) in [
        ("INBOX", 45),
        ("SENT", 15),
        ("STARRED", 5),
        (LABEL, 10),
        ("UNREAD", 30),
        ("IMPORTANT", 20),
    ] {
        if rng.below(100) < percent {
            labels.push(label);
        }
    }
    labels
}

fn binned(labels: &[&str]) -> bool {
    labels.contains(&"TRASH") || labels.contains(&"SPAM")
}

/// Whether conversation `k` belongs in `FOLDERS[folder]`, by the labels alone.
fn in_folder(folder: usize, k: usize) -> bool {
    let labels = labels_of(k);
    match folder {
        0 => labels.contains(&"INBOX"),
        ALL_MAIL => !binned(&labels),
        STARRED => labels.contains(&"STARRED"),
        3 => labels.contains(&"SENT"),
        _ => labels.contains(&LABEL),
    }
}

fn at(k: usize, base: i64) -> i64 {
    base - k as i64 * SPACING_MS
}

fn k_of(row: &Row) -> usize {
    let id = row.id.as_deref().expect("a kept row has an id");
    id.strip_prefix('t')
        .and_then(|k| k.parse().ok())
        .unwrap_or_else(|| panic!("not a synthetic id: {id}"))
}

fn summary_of(k: usize, base: i64) -> Summary {
    let labels = labels_of(k);
    let mut summary = Fake::thread(&format!("t{k}"), &labels, at(k, base));
    let mut rng = Rng::new(k as u64 ^ 0x5eed);
    let person = k % SENDERS;
    summary.sender = format!("Person {person}");
    summary.sender_address = format!("person{person}@corp{}.example", person % 7);
    summary.senders = vec![summary.sender_address.clone()];
    let mut subject = format!("{} {} nz{k}x", rng.word(), rng.word());
    if k % 10 == 3 {
        subject.push_str(" quarterly");
    }
    if k % 20 == 3 {
        subject.push_str(" report");
    }
    summary.subject = subject;
    summary.snippet = format!(
        "{} {} {} a normal snippet of synthetic mail",
        rng.word(),
        rng.word(),
        rng.word()
    );
    summary
}

/// What the background writer keeps: older than everything, in All Mail alone.
fn background_summary(k: usize, base: i64) -> Summary {
    let mut summary = Fake::thread(&format!("t{k}"), &["Label_9"], at(k, base));
    summary.subject = format!("background nz{k}x");
    summary
}

fn has_content(k: usize) -> bool {
    k.is_multiple_of(CONTENT_EVERY) && !binned(&labels_of(k))
}

fn message_of(summary: &Summary) -> Message {
    let mut rng = Rng::new(summary.timestamp_ms as u64 ^ 0xb0d1);
    let from = Person {
        name: summary.sender.clone(),
        address: summary.sender_address.clone(),
    };
    let body = format!(
        "Body of {}: ledgerwork {} {} {} and a few more ordinary words.",
        summary.id,
        rng.word(),
        rng.word(),
        rng.word()
    );
    Message {
        key: format!("{}-1", summary.id),
        from: from.clone(),
        to: vec![Person {
            name: String::new(),
            address: "me@example.com".into(),
        }],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: None,
        attachments: Vec::new(),
        unsubscribe: None,
        address: from.address.clone(),
        message_id: format!("<{}@example.com>", summary.id),
        references: Vec::new(),
        others: Vec::new(),
        sender: summary.sender.clone(),
        snippet: summary.snippet.clone(),
        timestamp_ms: summary.timestamp_ms,
        blocks: crate::rich::from_text(vec![body]),
        html: None,
        authenticity: Default::default(),
        own_copy: summary.labels.iter().any(|l| l == "SENT" || l == "DRAFT"),
        unread: false,
        bin: crate::mail::Bin::of_labels(&summary.labels),
        delivered_to: Vec::new(),
    }
}

fn html_of(k: usize) -> String {
    let paragraph = format!("<p>Synthetic message t{k}, a paragraph of ordinary text.</p>");
    let mut html = paragraph.repeat(HTML_BYTES / paragraph.len() + 1);
    html.truncate(HTML_BYTES);
    html
}

/// What the store must answer for a size.
struct Expected {
    size: usize,
    base: i64,
    folders: [usize; FOLDERS.len()],
    content: Vec<usize>,
    rare: usize,
    quarterly: usize,
    quarterly_report: usize,
    sender: usize,
}

impl Expected {
    fn of(size: usize, base: i64) -> Self {
        let mut folders = [0; FOLDERS.len()];
        let (mut quarterly, mut quarterly_report, mut sender) = (0, 0, 0);
        let mut content = Vec::new();
        for k in 0..size {
            for (folder, count) in folders.iter_mut().enumerate() {
                *count += usize::from(in_folder(folder, k));
            }
            quarterly += usize::from(k % 10 == 3);
            quarterly_report += usize::from(k % 20 == 3);
            sender += usize::from(k % SENDERS == SEARCHED_SENDER);
            if has_content(k) {
                content.push(k);
            }
        }
        Expected {
            size,
            base,
            folders,
            content,
            rare: size / 2,
            quarterly,
            quarterly_report,
            sender,
        }
    }
}

// ---------------------------------------------------------------- measuring

#[derive(Clone)]
struct Metric {
    size: usize,
    name: String,
    samples: usize,
    p50_us: u64,
    p95_us: u64,
    max_us: u64,
    mean_us: u64,
}

impl Metric {
    fn of(size: usize, name: &str, mut times: Vec<Duration>) -> Self {
        assert!(!times.is_empty(), "{name}: no samples");
        times.sort_unstable();
        let n = times.len();
        let rank = |p: f64| times[((p * n as f64).ceil() as usize).clamp(1, n) - 1];
        let us = |d: Duration| d.as_micros() as u64;
        let total: Duration = times.iter().sum();
        Metric {
            size,
            name: name.to_string(),
            samples: n,
            p50_us: us(rank(0.50)),
            p95_us: us(rank(0.95)),
            max_us: us(times[n - 1]),
            mean_us: us(total / n as u32),
        }
    }

    fn json(&self) -> Value {
        json!({
            "size": self.size, "name": self.name, "samples": self.samples,
            "p50_us": self.p50_us, "p95_us": self.p95_us,
            "max_us": self.max_us, "mean_us": self.mean_us,
        })
    }
}

#[derive(Default)]
struct Report {
    metrics: Vec<Metric>,
    /// One JSON object per size: build time, size on disk, background throughput.
    fixtures: Vec<Value>,
}

impl Report {
    fn add(&mut self, size: usize, name: &str, times: Vec<Duration>) {
        self.metrics.push(Metric::of(size, name, times));
    }
}

fn timed<T>(times: &mut Vec<Duration>, work: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let answer = work();
    times.push(start.elapsed());
    answer
}

/// Stops the background writer however the test ends.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Removes a store's folder however the test ends.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn folder_name(folder: usize) -> String {
    let (view, label, _) = FOLDERS[folder];
    stored_name(view, label).expect("a kept folder")
}

fn members(db: &MailStore, folder: usize) -> usize {
    let name = folder_name(folder);
    let count: i64 = db
        .read(move |c| {
            Ok(c.query_row(
                "SELECT count(*) FROM members WHERE mailbox = ?1",
                rusqlite::params![name],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    count as usize
}

fn bytes_on_disk(path: &Path) -> u64 {
    files_of(path)
        .iter()
        .filter_map(|f| std::fs::metadata(f).ok())
        .map(|m| m.len())
        .sum()
}

/// Builds the store: the folders kept through the provider as the app does, then every
/// conversation in batches, then the messages of some.
fn build(db: &MailStore, expected: &Expected) {
    let base = expected.base;
    let fake = Fake::new("me@example.com");
    fake.add(summary_of(0, base));
    db.set_window(Window::Everything).unwrap();
    for (view, label, _) in FOLDERS {
        page(&*fake, db, view, label, None, PAGE).unwrap();
    }
    let mut next = 1;
    while next < expected.size {
        let (from, to) = (next, (next + BATCH).min(expected.size));
        db.write(move |tx| {
            let folders = mailboxes(tx)?;
            for k in from..to {
                let summary = summary_of(k, base);
                let rowid = put_thread(tx, &summary, None)?;
                place(tx, rowid, &summary, &folders)?;
            }
            Ok(())
        })
        .unwrap();
        next = to;
    }
    for &k in &expected.content {
        let summary = summary_of(k, base);
        let mut row = db.thread(&summary.id).unwrap().expect("kept");
        row.fill(vec![message_of(&summary)]);
        row.html = Some(html_of(k));
        assert!(
            db.keep_content(&row).unwrap(),
            "t{k} kept with its messages"
        );
    }
}

/// The encrypted files hold none of the synthetic words in plain text.
fn check_encrypted(path: &Path) {
    let files = files_of(path);
    let total: u64 = files
        .iter()
        .filter_map(|f| std::fs::metadata(f).ok())
        .map(|m| m.len())
        .sum();
    let limit = if total <= FULL_SCAN_BYTES {
        u64::MAX
    } else {
        PARTIAL_SCAN_BYTES
    };
    let longest = MARKERS.iter().map(|m| m.len()).max().unwrap_or(1);
    for file in files {
        let Ok(handle) = std::fs::File::open(&file) else {
            continue;
        };
        let mut reader = handle.take(limit);
        let mut carry: Vec<u8> = Vec::new();
        let mut chunk = vec![0; 4 << 20];
        let mut first = true;
        loop {
            let read = reader.read(&mut chunk).unwrap();
            if read == 0 {
                break;
            }
            if first && file == path {
                assert!(!chunk[..read].starts_with(b"SQLite format 3"), "{file:?}");
            }
            first = false;
            carry.extend_from_slice(&chunk[..read]);
            for marker in MARKERS {
                assert!(
                    !carry.windows(marker.len()).any(|w| w == marker.as_bytes()),
                    "{marker:?} in plain text in {file:?}"
                );
            }
            let keep = carry.len().saturating_sub(longest - 1);
            carry.drain(..keep);
        }
    }
}

/// Opens it cold (closed, then opened anew with the same key) and shows the Inbox.
fn reopen(db: &MailStore, size: usize, report: &mut Report) -> Arc<MailStore> {
    let path = db.path().to_path_buf();
    assert!(db.flush(Instant::now() + Duration::from_secs(120)));
    db.close();
    check_encrypted(&path);
    let mut times = Vec::new();
    let mut opened = None;
    for _ in 0..COLD_OPENS {
        if let Some(previous) = opened.take() {
            MailStore::close(&previous);
        }
        let store = timed(&mut times, || {
            let store = MailStore::open_at(&path, DbKey::from_bytes([3; 32])).unwrap();
            let first = store.preview_page(View::Inbox, None, None, PAGE).unwrap();
            assert_eq!(first.rows.first().and_then(|r| r.id.as_deref()), Some("t0"));
            store
        });
        opened = Some(store);
    }
    report.add(size, "cold_open_first_page", times);
    let db = Arc::new(opened.expect("opened"));
    assert_eq!(
        db.counts().unwrap().0 as usize,
        size,
        "the same store reopened"
    );
    db
}

/// Scrolls every kept folder to its end: every conversation that belongs, once, newest
/// first, and nothing else.
fn check_folders(db: &MailStore, expected: &Expected, report: &mut Report) {
    let mut times = Vec::new();
    for (folder, (view, label, name)) in FOLDERS.into_iter().enumerate() {
        assert_eq!(
            members(db, folder),
            expected.folders[folder],
            "{name} members"
        );
        let mut cursor: Option<String> = None;
        let mut seen = HashSet::new();
        let mut last = i64::MAX;
        loop {
            let page = timed(&mut times, || {
                db.preview_page(view, label, cursor.as_deref(), SCROLL)
                    .unwrap()
            });
            for row in &page.rows {
                let k = k_of(row);
                assert!(in_folder(folder, k), "t{k} listed in {name}");
                assert!(row.timestamp_ms < last, "{name} newest first at t{k}");
                assert!(seen.insert(k), "t{k} twice in {name}");
                last = row.timestamp_ms;
            }
            if page.rows.is_empty() || page.end || page.cursor.is_none() {
                assert!(page.end, "{name} stopped at an edge, not its end");
                break;
            }
            cursor = page.cursor;
        }
        assert_eq!(seen.len(), expected.folders[folder], "{name} scrolled");
    }
    report.add(expected.size, "scroll_page_200", times);
}

/// Switches folder after folder; `load` allows one conversation starred meanwhile.
fn switch_folders(
    db: &MailStore,
    expected: &Expected,
    samples: usize,
    ordered: bool,
    load: bool,
) -> Vec<Duration> {
    let mut times = Vec::with_capacity(samples);
    for i in 0..samples {
        let folder = i % FOLDERS.len();
        let (view, label, name) = FOLDERS[folder];
        let rows = timed(&mut times, || {
            if ordered {
                db.page(view, label, None, PAGE).unwrap().rows
            } else {
                db.preview_page(view, label, None, PAGE).unwrap().rows
            }
        });
        let least = expected.folders[folder].min(PAGE);
        let most = (expected.folders[folder] + usize::from(load && folder == STARRED)).min(PAGE);
        assert!(
            (least..=most).contains(&rows.len()),
            "{name}: {} rows",
            rows.len()
        );
        assert_eq!(rows[0].id.as_deref(), Some("t0"), "{name} newest first");
    }
    times
}

fn open_conversations(
    db: &MailStore,
    expected: &Expected,
    samples: usize,
    ordered: bool,
) -> Vec<Duration> {
    let mut times = Vec::with_capacity(samples);
    for i in 0..samples {
        let k = expected.content[i % expected.content.len()];
        let id = format!("t{k}");
        let row = timed(&mut times, || {
            if ordered {
                db.thread(&id).unwrap()
            } else {
                db.preview_thread(&id).unwrap()
            }
        })
        .unwrap_or_else(|| panic!("{id} kept"));
        assert!(row.loaded, "{id} opens from the store");
        assert_eq!(
            row.html.as_deref().map(str::len),
            Some(HTML_BYTES),
            "{id} HTML"
        );
    }
    times
}

/// One kind of search: the query, how many conversations have it, and which.
struct Search {
    name: &'static str,
    query: String,
    hits: usize,
    matches: Box<dyn Fn(usize) -> bool>,
}

fn searches(expected: &Expected) -> Vec<Search> {
    let rare = expected.rare;
    let content = expected.content.clone();
    vec![
        Search {
            name: "search_rare",
            query: format!("nz{rare}x"),
            hits: 1,
            matches: Box::new(move |k| k == rare),
        },
        Search {
            name: "search_common",
            query: "quarterly".into(),
            hits: expected.quarterly,
            matches: Box::new(|k| k % 10 == 3),
        },
        Search {
            name: "search_two_words",
            query: "Quarterly REPORT".into(),
            hits: expected.quarterly_report,
            matches: Box::new(|k| k % 20 == 3),
        },
        Search {
            name: "search_people",
            query: format!(
                "with:person{SEARCHED_SENDER}@corp{}.example",
                SEARCHED_SENDER % 7
            ),
            hits: expected.sender,
            matches: Box::new(|k| k % SENDERS == SEARCHED_SENDER),
        },
        Search {
            name: "search_body",
            query: "ledgerwork".into(),
            hits: content.len(),
            matches: Box::new(move |k| content.binary_search(&k).is_ok()),
        },
        Search {
            name: "search_miss",
            query: "xyzzyabsent".into(),
            hits: 0,
            matches: Box::new(|_| false),
        },
    ]
}

fn run_search(db: &MailStore, search: &Search, samples: usize) -> Vec<Duration> {
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let rows = timed(&mut times, || {
            db.search(&search.query, SEARCH_LIMIT).unwrap()
        });
        assert_eq!(
            rows.len(),
            search.hits.min(SEARCH_LIMIT),
            "{}: {:?}",
            search.name,
            search.query
        );
        let mut last = i64::MAX;
        for row in &rows {
            let k = k_of(row);
            assert!((search.matches)(k), "{} found t{k}", search.name);
            assert!(row.timestamp_ms < last, "{} newest first", search.name);
            last = row.timestamp_ms;
        }
    }
    times
}

/// A conversation that is neither starred nor binned, to star and unstar.
fn unstarred(rng: &mut Rng, size: usize) -> usize {
    loop {
        let k = 1 + rng.below(size - 1);
        let labels = labels_of(k);
        if !labels.contains(&"STARRED") && !binned(&labels) {
            return k;
        }
    }
}

/// Reads while a background writer keeps new conversations and the user stars and unstars.
fn under_load(db: &Arc<MailStore>, expected: &Expected, samples: usize, report: &mut Report) {
    let size = expected.size;
    let base = expected.base;
    let stop = Arc::new(AtomicBool::new(false));
    let written = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();
    let _stop = StopOnDrop(stop.clone());
    let worker = {
        let (db, stop, written) = (db.clone(), stop.clone(), written.clone());
        std::thread::Builder::new()
            .name("scale-background".into())
            .spawn(move || {
                let mut rng = Rng::new(0xbac6);
                let mut next = size;
                let mut edits = 0;
                while !stop.load(Ordering::SeqCst) {
                    let (from, to) = (next, next + BACKGROUND_BATCH);
                    db.write(move |tx| {
                        let folders = mailboxes(tx)?;
                        for k in from..to {
                            let summary = background_summary(k, base);
                            let rowid = put_thread(tx, &summary, None)?;
                            place(tx, rowid, &summary, &folders)?;
                        }
                        Ok(())
                    })
                    .unwrap();
                    next = to;
                    written.fetch_add(BACKGROUND_BATCH, Ordering::SeqCst);
                    let id = format!("t{}", unstarred(&mut rng, size));
                    db.relabel_soon(&id, vec!["STARRED".into()], Vec::new());
                    db.relabel_soon(&id, Vec::new(), vec!["STARRED".into()]);
                    edits += 2;
                }
                edits
            })
            .unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(120);
    while written.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the background writer never wrote"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let common = searches(expected)
        .into_iter()
        .find(|s| s.name == "search_common")
        .unwrap();
    let preview = switch_folders(db, expected, samples, false, true);
    let ordered = switch_folders(db, expected, samples, true, true);
    let open = open_conversations(db, expected, samples, false);
    let search = run_search(db, &common, samples);
    stop.store(true, Ordering::SeqCst);
    let edits: usize = worker.join().expect("the background writer finished");
    assert!(db.flush(Instant::now() + Duration::from_secs(120)));
    let elapsed = started.elapsed();
    report.add(size, "folder_first_page_under_load", preview);
    report.add(size, "folder_page_ordered_under_load", ordered);
    report.add(size, "conversation_open_under_load", open);
    report.add(size, "search_common_under_load", search);

    // Everything written landed, in All Mail alone, and every star was taken off again.
    let written = written.load(Ordering::SeqCst);
    assert_eq!(db.counts().unwrap().0 as usize, size + written);
    assert_eq!(members(db, ALL_MAIL), expected.folders[ALL_MAIL] + written);
    for folder in [0, STARRED, 3, 4] {
        assert_eq!(
            members(db, folder),
            expected.folders[folder],
            "{}",
            FOLDERS[folder].2
        );
    }
    let newest_written = db.search(&format!("nz{size}x"), 5).unwrap();
    assert_eq!(ids(&newest_written), [format!("t{size}")]);
    if let Some(fixture) = report.fixtures.last_mut() {
        fixture["background"] = json!({
            "threads_written": written,
            "edits": edits,
            "elapsed_ms": elapsed.as_millis() as u64,
            "threads_per_s": (written as f64 / elapsed.as_secs_f64()).round(),
        });
    }
}

/// Builds a store of `size` conversations, checks it, and measures it.
fn measure(size: usize, samples: usize, report: &mut Report) {
    assert!(size >= 100, "at least 100 conversations");
    let expected = Expected::of(size, now_ms() - 60 * 60 * 1000);
    let db = MailStore::temp();
    let _cleanup = Cleanup(db.path().parent().expect("a folder").to_path_buf());
    let started = Instant::now();
    build(&db, &expected);
    assert!(db.flush(Instant::now() + Duration::from_secs(120)));
    let build_ms = started.elapsed().as_millis() as u64;
    assert_eq!(
        db.counts().unwrap(),
        (size as u64, expected.content.len() as u64)
    );
    let db_bytes = bytes_on_disk(db.path());
    report.fixtures.push(json!({
        "size": size,
        "build_ms": build_ms,
        "content_threads": expected.content.len(),
        "db_bytes": db_bytes,
        "folders": FOLDERS.iter().zip(expected.folders)
            .map(|((_, _, name), count)| ((*name).to_string(), json!(count)))
            .collect::<serde_json::Map<_, _>>(),
    }));
    eprintln!(
        "scale {size}: built in {build_ms} ms, {:.1} MB encrypted",
        db_bytes as f64 / 1e6
    );

    let db = reopen(&db, size, report);
    check_folders(&db, &expected, report);
    let preview = switch_folders(&db, &expected, samples, false, false);
    report.add(size, "folder_first_page", preview);
    let ordered = switch_folders(&db, &expected, samples, true, false);
    report.add(size, "folder_page_ordered", ordered);
    let open = open_conversations(&db, &expected, samples, false);
    report.add(size, "conversation_open", open);
    let open = open_conversations(&db, &expected, samples, true);
    report.add(size, "conversation_open_ordered", open);
    for search in searches(&expected) {
        let times = run_search(&db, &search, samples);
        report.add(size, search.name, times);
    }
    under_load(&db, &expected, samples, report);
    db.close();
}

// ---------------------------------------------------------------- reporting

struct Settings {
    sizes: Vec<usize>,
    samples: usize,
    report: Option<PathBuf>,
    baseline: Option<PathBuf>,
    next_baseline: Option<PathBuf>,
    summary: Option<PathBuf>,
    tolerance: f64,
    floor_us: f64,
    budget_scale: f64,
    fail: bool,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn env_number(name: &str, default: f64) -> f64 {
    env(name).map_or(default, |v| {
        v.trim()
            .parse()
            .unwrap_or_else(|_| panic!("{name} is not a number"))
    })
}

fn parse_size(text: &str) -> usize {
    let text = text.trim().to_ascii_lowercase();
    let (digits, scale) = match text.strip_suffix('k') {
        Some(digits) => (digits, 1_000),
        None => (text.as_str(), 1),
    };
    let size = digits
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .unwrap_or_else(|| panic!("not a size: {text:?}"));
    assert!(
        (100..=2_000_000).contains(&size),
        "size {size} out of range"
    );
    size
}

impl Settings {
    fn from_env() -> Self {
        Settings {
            sizes: env("NIMBRA_SCALE_SIZES")
                .unwrap_or_else(|| "1000,50000,250000".into())
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(parse_size)
                .collect(),
            samples: (env_number("NIMBRA_SCALE_SAMPLES", 200.0) as usize).clamp(5, 100_000),
            report: env("NIMBRA_SCALE_REPORT").map(PathBuf::from),
            baseline: env("NIMBRA_SCALE_BASELINE").map(PathBuf::from),
            next_baseline: env("NIMBRA_SCALE_NEXT_BASELINE").map(PathBuf::from),
            summary: env("NIMBRA_SCALE_SUMMARY").map(PathBuf::from),
            tolerance: env_number("NIMBRA_SCALE_TOLERANCE", 1.5),
            floor_us: env_number("NIMBRA_SCALE_FLOOR_US", 2_000.0),
            budget_scale: env_number("NIMBRA_SCALE_BUDGET_SCALE", 1.0),
            fail: env("NIMBRA_SCALE_REGRESSION").is_none_or(|v| v.trim() != "warn"),
        }
    }
}

/// The p95 ceiling for a metric in a release build, in milliseconds, at any size.
fn budget_ms(name: &str) -> Option<f64> {
    let (base, factor) = match name.strip_suffix("_under_load") {
        Some(base) => (base, 4.0),
        None => (name, 1.0),
    };
    let ms = match base {
        "cold_open_first_page" => 5_000.0,
        "folder_first_page" | "conversation_open" => 50.0,
        "folder_page_ordered" | "conversation_open_ordered" | "scroll_page_200" => 100.0,
        search if search.starts_with("search_") => 500.0,
        _ => return None,
    };
    Some(ms * factor)
}

fn profile() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

fn report_json(report: &Report, samples: usize) -> Value {
    json!({
        "schema": 1,
        "profile": profile(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "commit": env("GITHUB_SHA"),
        "samples": samples,
        "metrics": report.metrics.iter().map(Metric::json).collect::<Vec<_>>(),
        "fixtures": report.fixtures,
    })
}

fn key_of(entry: &Value) -> Option<(u64, String)> {
    Some((entry["size"].as_u64()?, entry["name"].as_str()?.to_string()))
}

/// A baseline that applies here: same build profile and system.
fn load_baseline(path: &Path) -> Option<Value> {
    let text = std::fs::read_to_string(path).ok()?;
    let baseline: Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("scale: ignoring an unreadable baseline: {error}");
            return None;
        }
    };
    if baseline["profile"] != profile() || baseline["os"] != std::env::consts::OS {
        eprintln!("scale: the baseline is from another profile or system, not compared");
        return None;
    }
    Some(baseline)
}

struct Verdict {
    lines: Vec<String>,
    failures: Vec<String>,
}

fn judge(report: &Report, baseline: Option<&Value>, settings: &Settings) -> Verdict {
    let before: HashMap<(u64, String), &Value> = baseline
        .and_then(|b| b["metrics"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|m| Some((key_of(m)?, m)))
        .collect();
    let mut lines = vec![
        "| size | metric | samples | p50 ms | p95 ms | max ms | baseline p95 ms | budget ms | |"
            .to_string(),
        "|---:|---|---:|---:|---:|---:|---:|---:|---|".to_string(),
    ];
    let mut failures = Vec::new();
    let ms = |us: f64| format!("{:.2}", us / 1000.0);
    for metric in &report.metrics {
        let mut status = "ok";
        let earlier = before.get(&(metric.size as u64, metric.name.clone()));
        let baseline_p95 = earlier.and_then(|m| m["p95_us"].as_f64());
        if let Some(earlier) = earlier {
            let (b50, b95) = (
                earlier["p50_us"].as_f64().unwrap_or(f64::MAX),
                earlier["p95_us"].as_f64().unwrap_or(f64::MAX),
            );
            let limit = |b: f64| b * settings.tolerance + settings.floor_us;
            if metric.p50_us as f64 > limit(b50) && metric.p95_us as f64 > limit(b95) {
                status = "regressed";
                failures.push(format!(
                    "{} at {}: p50 {} ms (was {}), p95 {} ms (was {})",
                    metric.name,
                    metric.size,
                    ms(metric.p50_us as f64),
                    ms(b50),
                    ms(metric.p95_us as f64),
                    ms(b95)
                ));
            }
        }
        let budget = budget_ms(&metric.name)
            .map(|b| b * settings.budget_scale)
            .filter(|b| *b > 0.0 && profile() == "release");
        let over = budget.filter(|b| metric.p95_us as f64 > b * 1000.0);
        if let Some(budget) = over {
            status = "over budget";
            failures.push(format!(
                "{} at {}: p95 {} ms over its {budget} ms budget",
                metric.name,
                metric.size,
                ms(metric.p95_us as f64)
            ));
        }
        lines.push(format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {status} |",
            metric.size,
            metric.name,
            metric.samples,
            ms(metric.p50_us as f64),
            ms(metric.p95_us as f64),
            ms(metric.max_us as f64),
            baseline_p95.map_or("-".into(), ms),
            budget.map_or("-".into(), |b| format!("{b}")),
        ));
    }
    // The store's size on disk for the same synthetic mail.
    let sizes_before: HashMap<u64, u64> = baseline
        .and_then(|b| b["fixtures"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|f| Some((f["size"].as_u64()?, f["db_bytes"].as_u64()?)))
        .collect();
    lines.push(String::new());
    lines.push("| size | build s | MB on disk | baseline MB | background threads/s |".into());
    lines.push("|---:|---:|---:|---:|---:|".into());
    for fixture in &report.fixtures {
        let size = fixture["size"].as_u64().unwrap_or(0);
        let bytes = fixture["db_bytes"].as_u64().unwrap_or(0);
        let earlier = sizes_before.get(&size).copied();
        if let Some(earlier) = earlier.filter(|b| bytes as f64 > *b as f64 * 1.25) {
            failures.push(format!(
                "the {size} store takes {bytes} bytes (was {earlier})"
            ));
        }
        lines.push(format!(
            "| {size} | {:.1} | {:.1} | {} | {} |",
            fixture["build_ms"].as_f64().unwrap_or(0.0) / 1000.0,
            bytes as f64 / 1e6,
            earlier.map_or("-".into(), |b| format!("{:.1}", b as f64 / 1e6)),
            fixture["background"]["threads_per_s"]
                .as_f64()
                .map_or("-".into(), |r| format!("{r}")),
        ));
    }
    Verdict { lines, failures }
}

/// The baseline after this run: what it had, with what was measured now in its place.
fn next_baseline(current: &Value, baseline: Option<&Value>) -> Value {
    let mut next = current.clone();
    let Some(baseline) = baseline else {
        return next;
    };
    let measured: HashSet<(u64, String)> = current["metrics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(key_of)
        .collect();
    let sizes: HashSet<u64> = current["fixtures"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f["size"].as_u64())
        .collect();
    let kept_metrics = baseline["metrics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| key_of(m).is_some_and(|k| !measured.contains(&k)))
        .cloned();
    let kept_fixtures = baseline["fixtures"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| f["size"].as_u64().is_some_and(|s| !sizes.contains(&s)))
        .cloned();
    if let Some(metrics) = next["metrics"].as_array_mut() {
        metrics.extend(kept_metrics);
    }
    if let Some(fixtures) = next["fixtures"].as_array_mut() {
        fixtures.extend(kept_fixtures);
    }
    next
}

fn write_json(path: &Path, value: &Value) {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder).unwrap();
    }
    std::fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}

// ---------------------------------------------------------------- the tests

#[test]
fn scale_1k_store_is_correct_and_reports_its_speed() {
    let mut report = Report::default();
    measure(1_000, 10, &mut report);
    let verdict = judge(&report, None, &Settings::from_env());
    eprintln!("{}", verdict.lines.join("\n"));
}

#[test]
#[ignore = "benchmark: run in release with --ignored (see the module's docs)"]
fn scale_benchmark() {
    let settings = Settings::from_env();
    let mut report = Report::default();
    for &size in &settings.sizes {
        measure(size, settings.samples, &mut report);
    }
    let current = report_json(&report, settings.samples);
    let baseline = settings.baseline.as_deref().and_then(load_baseline);
    let verdict = judge(&report, baseline.as_ref(), &settings);
    let table = verdict.lines.join("\n");
    eprintln!("{table}");
    if let Some(path) = &settings.report {
        write_json(path, &current);
    }
    if let Some(path) = &settings.next_baseline {
        write_json(path, &next_baseline(&current, baseline.as_ref()));
    }
    if let Some(path) = &settings.summary {
        let mut summary = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        let compared = if baseline.is_some() {
            "compared with the last baseline"
        } else {
            "no baseline to compare with"
        };
        writeln!(
            summary,
            "## Mail store at scale ({} {}, {compared})\n\n{table}\n",
            profile(),
            std::env::consts::OS
        )
        .unwrap();
        for failure in &verdict.failures {
            writeln!(summary, "- {failure}").unwrap();
        }
    }
    if !verdict.failures.is_empty() {
        let failures = verdict.failures.join("\n");
        if settings.fail {
            panic!("the mail store got slower or bigger:\n{failures}");
        }
        eprintln!("scale: regressions (warn only):\n{failures}");
    }
}
