use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::*;
use crate::listing::Meta;
use crate::mail::{Change, Changes, Provider};
use crate::testing::{EXPIRED, Fake};

const DAY: i64 = 24 * 60 * 60 * 1000;

/// Threads at these times, in milliseconds after a day ago (inside any window).
fn fake_with(threads: &[(&str, &[&str], i64)]) -> Arc<Fake> {
    let fake = Fake::new("me@example.com");
    let base = now_ms() - DAY;
    for (id, labels, at) in threads {
        fake.add(Fake::thread(id, labels, base + at));
    }
    fake
}

/// `count` inbox threads, `t0` the newest, a minute apart.
fn inbox(count: usize) -> Arc<Fake> {
    let fake = Fake::new("me@example.com");
    let now = now_ms();
    for n in 0..count {
        fake.add(Fake::thread(
            &format!("t{n}"),
            &["INBOX"],
            now - n as i64 * 60_000,
        ));
    }
    fake
}

impl MailStore {
    /// `search` for what was typed: nothing when it is no search.
    fn typed(&self, text: &str, count: usize) -> Result<Vec<Row>> {
        match Query::parse(text) {
            Ok(query) => self.search(&query, count, |_| None),
            Err(_) => Ok(Vec::new()),
        }
    }
}

fn ids(rows: &[Row]) -> Vec<String> {
    rows.iter().filter_map(|r| r.id.clone()).collect()
}

fn changed(fake: &Fake, threads: &[&str]) {
    *fake.changes.lock().unwrap() = Changes {
        latest: "2".into(),
        threads: threads.iter().map(|t| t.to_string()).collect(),
        ..Default::default()
    };
}

fn remove_db(db: &MailStore) {
    db.close();
    if let Some(dir) = db.path().parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn the_database_is_encrypted_with_the_systems_crypto() {
    let db = MailStore::temp();
    let provider: String = db
        .read(|c| Ok(c.query_row("PRAGMA cipher_provider", [], |r| r.get(0))?))
        .unwrap();
    // CommonCrypto on Apple's systems, OpenSSL's libcrypto elsewhere.
    let expected = if cfg!(target_vendor = "apple") {
        "commoncrypto"
    } else {
        "openssl"
    };
    assert_eq!(provider, expected);
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    fake.threads.lock().unwrap()[0].subject = "Quarterly secret words".into();
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert!(db.flush(Instant::now() + Duration::from_secs(10)));
    for file in files_of(db.path()) {
        if let Ok(raw) = std::fs::read(&file) {
            assert!(
                !String::from_utf8_lossy(&raw).contains("secret words"),
                "{file:?}"
            );
            assert!(!raw.starts_with(b"SQLite format 3"), "{file:?}");
        }
    }
    remove_db(&db);
}

/// A database written by an older SQLCipher (4.20.0, rusqlite 0.43, with the test key
/// and our raw-key PRAGMA, 301 rows over several pages) still opens with the one
/// bundled now. One that did not open would be removed and made afresh, so the table
/// being there proves the file was read, not replaced.
#[test]
fn a_database_from_an_older_sqlcipher_still_opens() {
    let dir = std::env::temp_dir().join(format!("nimbra-db-test-{}", mail::random_hex(8).unwrap()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(FILE);
    std::fs::write(
        &path,
        include_bytes!("../../testdata/mailstore-sqlcipher-4.20.db"),
    )
    .unwrap();
    let db = Arc::new(MailStore::open_at(&path, DbKey::from_bytes([3; 32])).unwrap());
    let (rows, written_by, last): (i64, String, String) = db
        .read(|c| {
            Ok(c.query_row(
                "SELECT count(*),
                        (SELECT word FROM fixture WHERE n = 0),
                        (SELECT word FROM fixture WHERE n = 300)
                 FROM fixture",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap();
    assert_eq!(rows, 301);
    assert!(written_by.starts_with("4.20.0"), "{written_by}");
    assert!(last.starts_with("row 300 x"), "{last}");
    remove_db(&db);
}

/// The bytes of page cache a connection holds.
fn cache_used(c: &Connection) -> i32 {
    let (mut used, mut most) = (0, 0);
    // SAFETY: a live connection's handle, used here on its own thread.
    unsafe {
        rusqlite::ffi::sqlite3_db_status(
            c.handle(),
            rusqlite::ffi::SQLITE_DBSTATUS_CACHE_USED,
            &mut used,
            &mut most,
            0,
        )
    };
    used
}

#[test]
fn a_quiet_database_lets_its_page_cache_go() {
    let db = MailStore::temp();
    db.write(|tx| {
        tx.execute_batch(
            "CREATE TABLE filler(text TEXT);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
             INSERT INTO filler SELECT printf('%.1000c', 'x') FROM n;",
        )?;
        Ok(())
    })
    .unwrap();
    let read = |db: &MailStore| {
        db.read(|c| {
            let before = cache_used(c);
            c.query_row("SELECT sum(length(text)) FROM filler", [], |r| {
                r.get::<_, i64>(0)
            })?;
            Ok((before, cache_used(c)))
        })
        .unwrap()
    };
    let (_, full) = read(&db);
    assert!(full > 1_000_000, "{full}");
    std::thread::sleep(QUIET * 3);
    let (after_quiet, _) = read(&db);
    assert!(after_quiet < full / 10, "{after_quiet} of {full}");
    remove_db(&db);
}

#[test]
fn a_database_with_another_key_starts_afresh() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let path = db.path().to_path_buf();
    db.close();
    drop(db);
    let other = MailStore::open_at(&path, DbKey::from_bytes([4; 32])).unwrap();
    assert_eq!(other.counts().unwrap(), (0, 0));
    remove_db(&other);
}

#[test]
fn a_first_page_is_listed_once_then_read_from_the_store() {
    let db = MailStore::temp();
    let fake = inbox(5);
    let first = page(&*fake, &db, View::Inbox, None, None, 3).unwrap();
    assert!(first.fetched);
    assert_eq!(ids(&first.rows), ["t0", "t1", "t2"]);
    assert_eq!(db.history().unwrap().as_deref(), Some("1"));
    // Offline: the store has it.
    fake.offline.store(true, Ordering::SeqCst);
    let again = page(&*fake, &db, View::Inbox, None, None, 3).unwrap();
    assert!(!again.fetched);
    assert_eq!(ids(&again.rows), ["t0", "t1", "t2"]);
    remove_db(&db);
}

#[test]
fn paging_past_the_store_asks_the_server_and_pages_on_after_a_relaunch() {
    let db = MailStore::temp();
    let fake = inbox(130);
    let first = page(&*fake, &db, View::Inbox, None, None, 30).unwrap();
    // The first listing keeps at least a whole page of the server's.
    let second = page(&*fake, &db, View::Inbox, None, first.cursor.as_deref(), 30).unwrap();
    assert_eq!(ids(&second.rows)[0], "t30");
    let mut rows = first.rows.clone();
    rows.extend(second.rows.clone());
    let mut cursor = second.cursor.clone();
    // A relaunch: the database opened again, a page past what is kept.
    let path = db.path().to_path_buf();
    db.close();
    drop(db);
    let db = Arc::new(MailStore::open_at(&path, DbKey::from_bytes([3; 32])).unwrap());
    while let Some(at) = cursor {
        let next = page(&*fake, &db, View::Inbox, None, Some(&at), 30).unwrap();
        rows.extend(next.rows);
        cursor = next.cursor.filter(|_| next.more);
    }
    let listed = ids(&rows);
    assert_eq!(listed.len(), 130);
    let unique: HashSet<&String> = listed.iter().collect();
    assert_eq!(unique.len(), 130, "no thread twice");
    // All of it is kept now: offline, it pages from the store to its end.
    fake.offline.store(true, Ordering::SeqCst);
    let kept = db.page(View::Inbox, None, None, 500).unwrap();
    assert_eq!(kept.rows.len(), 130);
    assert!(kept.end);
    remove_db(&db);
}

#[test]
fn a_change_reaches_every_kept_mailbox() {
    let db = MailStore::temp();
    let fake = fake_with(&[
        ("a", &["INBOX", "UNREAD"], 3_000),
        ("b", &["INBOX"], 2_000),
        ("c", &["Label_1"], 1_000),
    ]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    page(&*fake, &db, View::Label(0), Some("Label_1"), None, 10).unwrap();
    page(&*fake, &db, View::Done, None, None, 10).unwrap();
    page(&*fake, &db, View::Starred, None, None, 10).unwrap();
    // Elsewhere: a is read and moved to the label, b starred, c deleted for good.
    fake.relabel("a", &["Label_1"], &["INBOX", "UNREAD"])
        .unwrap();
    fake.change("b", Change::Star).unwrap();
    fake.threads.lock().unwrap().retain(|t| t.id != "c");
    changed(&fake, &["a", "b", "c"]);
    let synced = sync(&*fake, &db, &[]).unwrap();
    assert_eq!(synced.gone, ["c"]);
    let list = |view, label| ids(&db.page(view, label, None, 10).unwrap().rows);
    assert_eq!(list(View::Inbox, None), ["b"]);
    assert_eq!(list(View::Label(0), Some("Label_1")), ["a"]);
    assert_eq!(list(View::Done, None), ["a"]);
    assert_eq!(list(View::Starred, None), ["b"]);
    let a = db.thread("a").unwrap().unwrap();
    assert!(!a.unread);
    assert!(db.thread("c").unwrap().is_none());
    assert_eq!(db.history().unwrap().as_deref(), Some("2"));
    remove_db(&db);
}

#[test]
fn the_sidebar_is_counted_once_a_session_when_the_feed_brings_nothing() {
    let db = MailStore::temp();
    let fake = fake_with(&[
        ("a", &["INBOX", "UNREAD"], 2_000),
        ("b", &["Label_1", "UNREAD"], 1_000),
    ]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let ids = crate::listing::count_ids(["Label_1"]);
    // Nothing changed, but this connection never counted: an account not shown (or one
    // opened after launch) gets its labels' counts all the same.
    let first = sync(&*fake, &db, &ids).unwrap();
    let counts = first.counts.expect("counted once a session");
    assert_eq!(counts["Label_1"], (1, 1));
    assert_eq!(counts["INBOX"], (1, 1));
    // Counted now: a sync that brings nothing asks no more.
    let asked = fake.counts_asked.load(Ordering::SeqCst);
    assert!(sync(&*fake, &db, &ids).unwrap().counts.is_none());
    assert_eq!(fake.counts_asked.load(Ordering::SeqCst), asked);
    // A label not counted yet (just made) is.
    let more = crate::listing::count_ids(["Label_1", "Label_2"]);
    assert!(sync(&*fake, &db, &more).unwrap().counts.is_some());
    // A change counts again, as before.
    changed(&fake, &["b"]);
    assert!(sync(&*fake, &db, &ids).unwrap().counts.is_some());
    // None asked for: none counted.
    assert!(sync(&*fake, &db, &[]).unwrap().counts.is_none());
    remove_db(&db);
}

#[test]
fn many_changes_are_all_applied_without_listing_again() {
    let db = MailStore::temp();
    let fake = inbox(120);
    page(&*fake, &db, View::Inbox, None, None, 120).unwrap();
    let all: Vec<String> = (0..100).map(|n| format!("t{n}")).collect();
    for id in &all {
        fake.change(id, Change::Archive).unwrap();
    }
    changed(&fake, &all.iter().map(String::as_str).collect::<Vec<_>>());
    let synced = sync(&*fake, &db, &[]).unwrap();
    assert!(!synced.relisted);
    assert_eq!(synced.changed.len(), 100);
    let left = db.page(View::Inbox, None, None, 500).unwrap();
    assert_eq!(left.rows.len(), 20);
    assert_eq!(ids(&left.rows)[0], "t100");
    remove_db(&db);
}

#[test]
fn an_expired_feed_lists_again_without_dropping_what_is_kept() {
    let db = MailStore::temp();
    let fake = inbox(80);
    let mut cursor = None;
    for _ in 0..2 {
        cursor = page(&*fake, &db, View::Inbox, None, cursor.as_deref(), 40)
            .unwrap()
            .cursor;
    }
    // Archived elsewhere, long ago: the feed no longer says.
    fake.change("t1", Change::Archive).unwrap();
    fake.change("t70", Change::Archive).unwrap();
    db.write(|tx| set_value(tx, HISTORY, &EXPIRED)).unwrap();
    let synced = sync(&*fake, &db, &[]).unwrap();
    assert!(synced.relisted);
    assert_eq!(db.history().unwrap().as_deref(), Some("1"));
    let first = db.page(View::Inbox, None, None, 40).unwrap();
    assert!(!ids(&first.rows).contains(&"t1".to_string()));
    // Kept, and checked again as it is paged.
    assert_eq!(db.counts().unwrap().0, 80);
    let mut rows = Vec::new();
    let mut cursor = None;
    loop {
        let next = page(&*fake, &db, View::Inbox, None, cursor.as_deref(), 40).unwrap();
        rows.extend(next.rows);
        if !next.more {
            break;
        }
        cursor = next.cursor;
    }
    let listed = ids(&rows);
    assert_eq!(listed.len(), 78);
    assert!(!listed.contains(&"t70".to_string()));
    remove_db(&db);
}

#[test]
fn sent_names_the_recipient_and_the_inbox_the_sender() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX", "SENT"], 1_000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    // As Gmail names it in Sent.
    fake.threads.lock().unwrap()[0].sender = "Recipient".into();
    page(&*fake, &db, View::Sent, None, None, 10).unwrap();
    let sent = db.page(View::Sent, None, None, 10).unwrap();
    assert_eq!(sent.rows[0].sender, "Recipient");
    let inbox = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(inbox.rows[0].sender, "Sender a");
    remove_db(&db);
}

#[test]
fn the_accounts_own_copy_is_kept_with_its_thread() {
    let db = MailStore::temp();
    let fake = fake_with(&[("s", &["SENT"], 1_000)]);
    page(&*fake, &db, View::Sent, None, None, 10).unwrap();
    db.keep_thread("s", fake.thread("s").unwrap()).unwrap();
    assert!(db.thread("s").unwrap().unwrap().header.own_copy);
    remove_db(&db);
}

#[test]
fn a_messages_key_is_kept_with_its_thread() {
    let db = MailStore::temp();
    let fake = fake_with(&[("k", &["INBOX"], 1_000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    db.keep_thread("k", fake.thread("k").unwrap()).unwrap();
    assert_eq!(db.thread("k").unwrap().unwrap().header.key, "k-1");
    remove_db(&db);
}

#[test]
fn a_draft_saved_again_with_the_same_snippet_and_count_is_read_again() {
    let db = MailStore::temp();
    let fake = fake_with(&[("d", &["DRAFT"], 1_000)]);
    page(&*fake, &db, View::Drafts, None, None, 10).unwrap();
    db.keep_thread("d", fake.thread("d").unwrap()).unwrap();
    assert!(db.thread("d").unwrap().unwrap().loaded);
    // Saved again: only its date moves.
    fake.threads.lock().unwrap()[0].timestamp_ms = 61_000;
    changed(&fake, &["d"]);
    sync(&*fake, &db, &[]).unwrap();
    assert!(!db.thread("d").unwrap().unwrap().loaded);
    remove_db(&db);
}

#[test]
fn a_kept_conversation_shows_in_each_mailbox_what_that_mailbox_shows() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX", "TRASH"], 1_000)]);
    {
        let mut threads = fake.threads.lock().unwrap();
        threads[0].message_count = 2;
        threads[0].message_labels = vec![vec!["TRASH".into()], vec!["INBOX".into()]];
    }
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    page(&*fake, &db, View::Trash, None, None, 10).unwrap();
    // An old message in Trash, and a reply in the inbox.
    let mut old = fake.thread("a").unwrap().remove(0);
    old.message_id = "<old@x>".into();
    old.timestamp_ms = 500;
    old.bin = Some(crate::mail::Bin::Trash);
    let mut reply = fake.thread("a").unwrap().remove(0);
    reply.message_id = "<reply@x>".into();
    reply.bin = None;
    assert!(db.keep_thread("a", vec![old, reply]).unwrap());
    let inbox = db.page(View::Inbox, None, None, 10).unwrap().rows.remove(0);
    assert!(inbox.loaded);
    assert_eq!(inbox.thread, None);
    assert_eq!(inbox.header.message_id, "<reply@x>");
    assert_eq!(inbox.aside.len(), 1);
    let trash = db.page(View::Trash, None, None, 10).unwrap().rows.remove(0);
    assert!(trash.loaded);
    assert_eq!(trash.header.message_id, "<old@x>");
    assert!(trash.earlier.is_empty());
    assert_eq!(trash.aside[0].header.message_id, "<reply@x>");
    remove_db(&db);
}

#[test]
fn a_conversation_whose_reply_is_trashed_too_is_read_again() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX", "TRASH"], 1_000)]);
    {
        let mut threads = fake.threads.lock().unwrap();
        threads[0].message_count = 2;
        threads[0].message_labels = vec![vec!["TRASH".into()], vec!["INBOX".into()]];
    }
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    page(&*fake, &db, View::Trash, None, None, 10).unwrap();
    let mut old = fake.thread("a").unwrap().remove(0);
    old.timestamp_ms = 500;
    old.bin = Some(crate::mail::Bin::Trash);
    let mut reply = fake.thread("a").unwrap().remove(0);
    reply.bin = None;
    assert!(db.keep_thread("a", vec![old, reply]).unwrap());
    // The reply goes to Trash too: the kept messages, made while it was in the inbox, would
    // say it is not in Trash.
    db.relabel("a", &["TRASH"], &["INBOX"]).unwrap();
    assert!(!db.thread("a").unwrap().unwrap().loaded);
    // A change that moves nothing in or out of Trash keeps them.
    let mut old = fake.thread("a").unwrap().remove(0);
    old.timestamp_ms = 500;
    old.bin = Some(crate::mail::Bin::Trash);
    let mut reply = fake.thread("a").unwrap().remove(0);
    reply.bin = Some(crate::mail::Bin::Trash);
    assert!(db.keep_thread("a", vec![old, reply]).unwrap());
    db.relabel("a", &["STARRED"], &[]).unwrap();
    let trash = db.page(View::Trash, None, None, 10).unwrap().rows.remove(0);
    assert!(trash.loaded);
    assert!(trash.aside.is_empty());
    assert_eq!(trash.thread.as_deref(), Some("2"));
    remove_db(&db);
}

#[test]
fn a_thread_kept_with_its_messages_opens_from_the_store_until_it_changes() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert!(!db.thread("a").unwrap().unwrap().loaded);
    assert!(db.keep_thread("a", fake.thread("a").unwrap()).unwrap());
    assert!(!db.keep_thread("nothing", Vec::new()).unwrap());
    let kept = db.thread("a").unwrap().unwrap();
    assert!(kept.loaded);
    assert_eq!(kept.body[0].text, "Body of a");
    // Not the account's own copy (the fake's thread is in INBOX alone).
    assert!(!kept.header.own_copy);
    assert!(db.page(View::Inbox, None, None, 10).unwrap().rows[0].loaded);
    // A reply: the snippet changes, the messages are fetched again.
    fake.threads.lock().unwrap()[0].snippet = "A reply".into();
    changed(&fake, &["a"]);
    sync(&*fake, &db, &[]).unwrap();
    assert!(!db.thread("a").unwrap().unwrap().loaded);
    remove_db(&db);
}

#[test]
fn messages_kept_under_the_old_html_limits_are_fetched_again_once() {
    let db = MailStore::temp();
    let fake = fake_with(&[
        ("plain", &["INBOX"], 1_000),
        ("html", &["INBOX"], 2_000),
        ("cid", &["INBOX"], 3_000),
    ]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    keep_with(&db, &fake, "plain", None);
    keep_with(&db, &fake, "html", Some("<p>Shown</p>"));
    keep_with(&db, &fake, "cid", Some("<img src=\"cid:logo\">"));
    // Kept before the mark: as a store from before 0.1.67 is.
    db.write(|tx| {
        tx.execute(
            "DELETE FROM state WHERE key = ?1",
            params![HTML_LIMITS_RAISED],
        )?;
        Ok(())
    })
    .unwrap();
    let path = db.path().to_path_buf();
    db.close();
    drop(db);
    let reopen = || MailStore::open_at(&path, DbKey::from_bytes([3; 32])).unwrap();
    let db = reopen();
    let loaded = |db: &MailStore, id: &str| db.thread(id).unwrap().unwrap().loaded;
    assert!(!loaded(&db, "plain"));
    assert!(loaded(&db, "html"));
    assert!(!loaded(&db, "cid"));
    // Still found by its text until it is fetched again.
    assert_eq!(ids(&db.typed("Body of plain", 10).unwrap()), ["plain"]);
    // Once only: kept again, it stays kept.
    keep_with(&db, &fake, "plain", None);
    db.close();
    drop(db);
    let db = reopen();
    assert!(loaded(&db, "plain"));
    remove_db(&db);
}

/// Keeps a fake thread's messages, each with this HTML.
fn keep_with(db: &MailStore, fake: &Fake, id: &str, html: Option<&str>) {
    let mut messages = fake.thread(id).unwrap();
    for m in &mut messages {
        m.html = html.map(str::to_string);
    }
    assert!(db.keep_thread(id, messages).unwrap());
}

#[test]
fn search_finds_words_in_the_subject_people_and_text() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 2_000), ("b", &["INBOX"], 1_000)]);
    fake.threads.lock().unwrap()[0].subject = "Invoice for März".into();
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    db.keep_thread("b", fake.thread("b").unwrap()).unwrap();
    assert_eq!(ids(&db.typed("invoice marz", 10).unwrap()), ["a"]);
    assert_eq!(ids(&db.typed("Inv", 10).unwrap()), ["a"]);
    assert_eq!(ids(&db.typed("body", 10).unwrap()), ["b"]);
    // A word only in a Gmail-style quote, which the reader's text leaves out, is found.
    let mut quoted = fake.thread("b").unwrap();
    quoted.last_mut().unwrap().html = Some(
        "<p>Reply</p><div class='gmail_quote'><blockquote>We are quasar proud</blockquote></div>"
            .into(),
    );
    db.keep_thread("b", quoted).unwrap();
    assert_eq!(ids(&db.typed("quasar", 10).unwrap()), ["b"]);
    assert_eq!(ids(&db.typed("b@example.com", 10).unwrap()), ["b"]);
    assert_eq!(db.typed("Sender", 10).unwrap().len(), 2);
    // Words are words, never the index's syntax.
    for odd in [
        "\"",
        "a OR b",
        "subject:x",
        "*",
        "NEAR(",
        "'); DROP TABLE threads; --",
    ] {
        db.typed(odd, 10).unwrap();
    }
    assert!(db.typed("   ", 10).unwrap().is_empty());
    // A `with:` word finds the threads its address was in, as a whole address.
    assert_eq!(ids(&db.typed("with:a@example.com", 10).unwrap()), ["a"]);
    assert_eq!(ids(&db.typed("WITH:\"B@Example.com\"", 10).unwrap()), ["b"]);
    assert_eq!(
        ids(&db.typed("with:a@example.com invoice", 10).unwrap()),
        ["a"]
    );
    assert!(db.typed("with:a@example.com body", 10).unwrap().is_empty());
    assert!(db.typed("with:example.com", 10).unwrap().is_empty());
    // Search words: OR, a word left out, and the rest from each row.
    assert_eq!(ids(&db.typed("invoice OR body", 10).unwrap()), ["a", "b"]);
    assert_eq!(ids(&db.typed("sender -invoice", 10).unwrap()), ["b"]);
    assert_eq!(ids(&db.typed("subject:invoice", 10).unwrap()), ["a"]);
    assert!(db.typed("invoice is:starred", 10).unwrap().is_empty());
    assert!(db.typed("invoice in:trash", 10).unwrap().is_empty());
    // What the index cannot narrow is not guessed at.
    assert!(!can_search(&Query::parse("is:unread").unwrap()));
    assert!(!can_search(&Query::parse("invoice OR is:unread").unwrap()));
    // Whole answers: only words (and ones left out); anything a row must settle is not.
    for (typed, whole) in [
        ("invoice", true),
        ("invoice OR body", true),
        ("invoice -draft", true),
        ("from:ann", true),
        ("invoice from:ann", true),
        ("invoice is:starred", true),
        ("invoice in:inbox before:2020-01-01", true),
        ("invoice in:trash", false),
        ("invoice has:attachment", false),
        ("invoice OR is:unread", false),
    ] {
        assert_eq!(
            answers_whole(&Query::parse(typed).unwrap()),
            whole,
            "{typed}"
        );
    }
    // A shared mailbox's thread is kept, but no search finds it.
    let mut shared = Fake::thread("shared", &[mail::SHARED, "S1"], now_ms() - DAY + 3_000);
    shared.subject = "Invoice shared".into();
    fake.add(shared);
    page(&*fake, &db, View::Label(0), Some("S1"), None, 10).unwrap();
    assert_eq!(
        ids(&db.page(View::Label(0), Some("S1"), None, 10).unwrap().rows),
        ["shared"]
    );
    assert_eq!(ids(&db.typed("invoice", 10).unwrap()), ["a"]);
    // A deleted thread is not found.
    fake.threads.lock().unwrap().retain(|t| t.id != "a");
    changed(&fake, &["a"]);
    sync(&*fake, &db, &[]).unwrap();
    assert!(db.typed("invoice", 10).unwrap().is_empty());
    remove_db(&db);
}

#[test]
fn a_person_left_out_keeps_the_threads_kept_with_their_messages() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 2_000), ("b", &["INBOX"], 1_000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    db.keep_thread("a", fake.thread("a").unwrap()).unwrap();
    db.keep_thread("b", fake.thread("b").unwrap()).unwrap();
    // A whole answer (the servers are not asked), so the threads must be found here.
    assert!(answers_whole(&Query::parse("body -from:bob").unwrap()));
    assert_eq!(ids(&db.typed("body -from:bob", 10).unwrap()), ["a", "b"]);
    assert_eq!(
        ids(&db.typed("body -from:\"Sender a\"", 10).unwrap()),
        ["b"]
    );
    assert!(db.typed("body from:bob", 10).unwrap().is_empty());
    assert_eq!(
        ids(&db.typed("body -with:a@example.com", 10).unwrap()),
        ["b"]
    );
    assert_eq!(
        ids(&db.typed("body from:bob OR is:unread", 10).unwrap()),
        ids(&db.typed("body is:unread", 10).unwrap())
    );
    assert_eq!(
        ids(&db.typed("body -from:bob OR is:starred", 10).unwrap()),
        ["a", "b"]
    );
    remove_db(&db);
}

#[test]
fn a_with_search_finds_who_wrote_before_the_last_message() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    fake.threads.lock().unwrap()[0]
        .senders
        .insert(0, "ana@example.org".into());
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert_eq!(ids(&db.typed("with:ana@example.org", 10).unwrap()), ["a"]);
    remove_db(&db);
}

#[test]
fn listed_rows_go_with_the_window_and_when_kept_mail_is_cleared() {
    let db = MailStore::temp();
    db.set_window(Window::Everything).unwrap();
    let now = now_ms();
    let listed = |id: &str, at: i64, labels: &[&str]| {
        (
            id.to_string(),
            false,
            "v1".to_string(),
            Fake::thread(id, labels, at),
        )
    };
    let keys = |ids: &[&str]| -> Vec<(String, bool)> {
        ids.iter().map(|id| (id.to_string(), false)).collect()
    };
    // `listed` reads what is kept now: the writes handed over are waited for first.
    let found = |db: &MailStore, ids: &[&str]| -> Vec<bool> {
        db.read(|_| Ok(())).unwrap();
        db.listed(&keys(ids))
            .unwrap()
            .iter()
            .map(Option::is_some)
            .collect()
    };
    db.keep_listed_soon(vec![
        listed("new", now, &["INBOX"]),
        listed("old", now - 400 * DAY, &["INBOX"]),
        listed("draft", now - 800 * DAY, &["DRAFT"]),
    ]);
    assert_eq!(
        found(&db, &["new", "old", "draft", "none"]),
        [true, true, true, false]
    );
    let (version, row) = db.listed(&keys(&["new"])).unwrap().remove(0).unwrap();
    assert_eq!((version.as_str(), row.id.as_str()), ("v1", "new"));
    // A shorter window takes what is older, but drafts.
    db.set_window(Window::OneYear).unwrap();
    assert_eq!(found(&db, &["new", "old", "draft"]), [true, false, true]);
    // Older than the window: not kept in the first place.
    db.keep_listed_soon(vec![listed("older", now - 500 * DAY, &["INBOX"])]);
    assert_eq!(found(&db, &["older"]), [false]);
    db.set_window(Window::TwoYears).unwrap();
    db.clear_soon();
    assert_eq!(found(&db, &["new", "draft"]), [false, false]);
    // The window stays: what comes down again is kept to it.
    assert_eq!(db.window().unwrap(), Window::TwoYears);
    remove_db(&db);
}

#[test]
fn a_change_made_here_shows_in_every_kept_mailbox_at_once() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    page(&*fake, &db, View::Starred, None, None, 10).unwrap();
    db.relabel("a", &["STARRED"], &["INBOX"]).unwrap();
    assert!(
        db.page(View::Inbox, None, None, 10)
            .unwrap()
            .rows
            .is_empty()
    );
    let starred = db.page(View::Starred, None, None, 10).unwrap();
    assert!(starred.rows[0].starred);
    remove_db(&db);
}

#[test]
fn a_mailbox_never_listed_opens_from_the_store_once_all_mail_is_filled() {
    let db = MailStore::temp();
    let now = now_ms();
    let fake = Fake::new("me@example.com");
    for n in 0..120 {
        let labels: &[&str] = if n % 2 == 0 {
            &["INBOX", "Label_1"]
        } else {
            &["INBOX"]
        };
        fake.add(Fake::thread(&format!("t{n}"), labels, now - n * 60_000));
    }
    // Before the fill has All Mail, a label never listed is the server's to list.
    assert!(
        db.page(View::Label(0), Some("Label_1"), None, 20)
            .unwrap()
            .rows
            .is_empty()
    );
    // All Mail filled all the way: the label opens from the store, the server not asked.
    while backfill_step(&*fake, &db).unwrap() == Step::More {}
    fake.offline.store(true, Ordering::SeqCst);
    let kept = db.page(View::Label(0), Some("Label_1"), None, 500).unwrap();
    assert_eq!(kept.rows.len(), 60);
    assert!(kept.end);
    let first = page(&*fake, &db, View::Label(0), Some("Label_1"), None, 20).unwrap();
    assert_eq!(first.rows.len(), 20);
    assert!(!first.fetched);
    remove_db(&db);
}

#[test]
fn a_mailbox_adopted_while_mail_changes_lists_it_as_it_is_now() {
    let db = MailStore::temp();
    let now = now_ms();
    let fake = Fake::new("me@example.com");
    for n in 0..30 {
        fake.add(Fake::thread(
            &format!("t{n}"),
            &["Label_1"],
            now - n * 60_000,
        ));
    }
    fake.add(Fake::thread("other", &["INBOX"], now - 90 * 60_000));
    while backfill_step(&*fake, &db).unwrap() == Step::More {}
    let name = stored_name(View::Label(0), Some("Label_1")).unwrap();
    // The threads are picked on a reader...
    let picked = db
        .read(|c| adoption(c, &name, View::Label(0), Some("Label_1"), None))
        .unwrap()
        .unwrap();
    assert_eq!(picked.members.len(), 30);
    // ...then, before the write, one is moved out, one is deleted and one arrives.
    fake.relabel("t0", &["INBOX"], &["Label_1"]).unwrap();
    fake.threads.lock().unwrap().retain(|t| t.id != "t1");
    fake.add(Fake::thread("new", &["Label_1"], now + 1_000));
    changed(&fake, &["t0", "t1", "new"]);
    sync(&*fake, &db, &[]).unwrap();
    let named = name.clone();
    let adopted = db
        .write(move |tx| adopt(tx, &named, View::Label(0), Some("Label_1"), None, picked))
        .unwrap();
    assert!(adopted);
    let rows = ids(&db
        .page(View::Label(0), Some("Label_1"), None, 100)
        .unwrap()
        .rows);
    assert_eq!(rows.len(), 29);
    assert_eq!(rows[0], "new");
    assert!(!rows.iter().any(|id| id == "t0" || id == "t1"));
    remove_db(&db);
}

#[test]
fn adopting_a_mailbox_only_asks_again_the_threads_kept_since_it_was_read() {
    let db = MailStore::temp();
    let now = now_ms();
    let fake = Fake::new("me@example.com");
    for n in 0..10 {
        fake.add(Fake::thread(
            &format!("t{n}"),
            &["Label_1"],
            now - n * 60_000,
        ));
    }
    while backfill_step(&*fake, &db).unwrap() == Step::More {}
    let name = stored_name(View::Label(0), Some("Label_1")).unwrap();
    // A reader that picked none of them, and saw them kept long ago: the write lists
    // only what the reader picked and what was kept since, never reading the rest.
    db.write(|tx| {
        tx.execute("UPDATE threads SET fetched_ms = 0", [])?;
        tx.execute(
            "UPDATE threads SET fetched_ms = ?1 WHERE id = 't3'",
            [now_ms()],
        )?;
        Ok(())
    })
    .unwrap();
    let picked = Adoption {
        members: Vec::new(),
        seen_ms: Some(CLOCK_SLACK_MS + 1),
    };
    let named = name.clone();
    assert!(
        db.write(move |tx| adopt(tx, &named, View::Label(0), Some("Label_1"), None, picked))
            .unwrap()
    );
    let rows = ids(&db
        .page(View::Label(0), Some("Label_1"), None, 100)
        .unwrap()
        .rows);
    assert_eq!(rows, ["t3"]);
    remove_db(&db);
}

/// An account's mail database opened beside its record store, where its labels are kept
/// as the apps keep them.
fn with_labels(labels: Vec<mail::Label>) -> (Store, Arc<MailStore>) {
    let store = Store::temp();
    let meta = Meta {
        labels,
        ..Default::default()
    };
    store.save(listing::META, &meta).unwrap();
    let db = MailStore::for_store(&store).unwrap();
    (store, db)
}

fn remove_with_labels(store: &Store, db: &MailStore) {
    db.close();
    let _ = std::fs::remove_dir_all(store.dir());
}

#[test]
fn a_shared_mailboxs_folder_never_goes_as_far_as_all_mail() {
    let folder = mail::Label {
        shared: Some(mail::Shared {
            group: "shared/team".into(),
            name: "team".into(),
            role: None,
        }),
        ..mail::Label::new("S1", "shared/team/Projects")
    };
    let (store, db) = with_labels(vec![folder]);
    let now = now_ms();
    let fake = Fake::new("me@example.com");
    for n in 0..20 {
        fake.add(Fake::thread(&format!("t{n}"), &["INBOX"], now - n * 60_000));
    }
    // A shared mailbox's folder, older and longer than a page of the server's.
    for n in 0..80 {
        let at = now - (100 + n) * 60_000;
        fake.add(Fake::thread(&format!("s{n}"), &[mail::SHARED, "S1"], at));
    }
    while backfill_step(&*fake, &db).unwrap() == Step::More {}
    // All Mail is whole, and has none of it: the folder is not, never listed.
    let kept = db.page(View::Label(0), Some("S1"), None, 20).unwrap();
    assert!(kept.rows.is_empty());
    assert!(!kept.end);
    let first = page(&*fake, &db, View::Label(0), Some("S1"), None, 20).unwrap();
    assert!(first.fetched);
    assert_eq!(ids(&first.rows)[0], "s0");
    // Scrolled past what the server gave first, it is asked for the rest.
    let mut rows = first.rows;
    let mut cursor = first.cursor.filter(|_| first.more);
    while let Some(at) = cursor {
        let next = page(&*fake, &db, View::Label(0), Some("S1"), Some(&at), 20).unwrap();
        rows.extend(next.rows);
        cursor = next.cursor.filter(|_| next.more);
    }
    assert_eq!(rows.len(), 80);
    // The account's own mailboxes still open from the store once the fill has All Mail.
    fake.offline.store(true, Ordering::SeqCst);
    let starred = page(&*fake, &db, View::Starred, None, None, 20).unwrap();
    assert!(!starred.fetched && !starred.more);
    remove_with_labels(&store, &db);
}

#[test]
fn an_empty_label_never_listed_opens_from_the_store_once_all_mail_is_filled() {
    let fake = inbox(5);
    let opens_from_the_store = |db: &MailStore| {
        while backfill_step(&*fake, db).unwrap() == Step::More {}
        fake.offline.store(true, Ordering::SeqCst);
        let empty = page(&*fake, db, View::Label(0), Some("Label_9"), None, 20).unwrap();
        assert!(empty.rows.is_empty());
        assert!(!empty.fetched && !empty.more);
        fake.offline.store(false, Ordering::SeqCst);
    };
    // Known to be the account's own...
    let (store, db) = with_labels(vec![mail::Label::new("Label_9", "Empty")]);
    opens_from_the_store(&db);
    remove_with_labels(&store, &db);
    // ...or not known at all, with no shared mailbox's thread kept with it: as before
    // there were shared mailboxes.
    let db = MailStore::temp();
    opens_from_the_store(&db);
    remove_db(&db);
}

#[test]
fn the_fill_stops_at_its_window_and_goes_on_when_it_grows() {
    let db = MailStore::temp();
    let now = now_ms();
    let fake = Fake::new("me@example.com");
    // One thread a week, two years back, half a day off the week's boundary: the window's
    // edges (91, 182 and 365 days) fall on whole weeks, and a thread right on one would be
    // kept or not by whether the store reads the clock in the same millisecond as the test.
    for n in 0..104 {
        fake.add(Fake::thread(
            &format!("w{n}"),
            &["INBOX"],
            now - n * 7 * DAY - DAY / 2,
        ));
    }
    db.set_window(Window::ThreeMonths).unwrap();
    let mut steps = 0;
    while backfill_step(&*fake, &db).unwrap() == Step::More {
        steps += 1;
        assert!(steps < 10);
    }
    let three_months = backfill_progress(&db).unwrap();
    assert!(three_months.done);
    // Thirteen weeks: nothing older is kept.
    assert_eq!(three_months.threads, 13);
    assert_eq!(db.counts().unwrap().0, 13);
    // A longer window: the fill goes on from where it stopped.
    db.set_window(Window::OneYear).unwrap();
    assert!(!backfill_progress(&db).unwrap().done);
    while backfill_step(&*fake, &db).unwrap() == Step::More {}
    assert_eq!(backfill_progress(&db).unwrap().threads, 53);
    db.set_window(Window::Everything).unwrap();
    while backfill_step(&*fake, &db).unwrap() == Step::More {}
    let everything = backfill_progress(&db).unwrap();
    assert_eq!(everything.threads, 104);
    assert!(everything.done);
    // A shorter one again: what is older goes at once.
    db.set_window(Window::SixMonths).unwrap();
    assert_eq!(db.counts().unwrap().0, 26);
    assert!(backfill_progress(&db).unwrap().done);
    remove_db(&db);
}

#[test]
fn the_fill_keeps_every_threads_messages_newest_first_after_the_rows() {
    let db = MailStore::temp();
    let now = now_ms();
    let fake = Fake::new("me@example.com");
    for n in 0..25 {
        fake.add(Fake::thread(&format!("t{n}"), &["INBOX"], now - n * 60_000));
    }
    // The rows first: no messages yet, and search finds only what the rows say.
    assert_eq!(backfill_step(&*fake, &db).unwrap(), Step::More);
    let listed = backfill_progress(&db).unwrap();
    assert!(listed.listed && !listed.done, "{listed:?}");
    assert_eq!(listed.without_messages, 25);
    assert!(db.typed("Body", 30).unwrap().is_empty());
    // Then the messages, the newest threads' first.
    assert_eq!(backfill_step(&*fake, &db).unwrap(), Step::More);
    assert_eq!(db.counts().unwrap(), (25, backfill::THREADS_A_STEP as u64));
    assert!(db.thread("t0").unwrap().unwrap().loaded);
    assert!(!db.thread("t24").unwrap().unwrap().loaded);
    // One gone from the server meanwhile is passed over; offline, the step waits.
    locked(&fake.threads).retain(|t| t.id != "t24");
    // One the server answers with no messages (IMAP's way) is passed over too, never kept
    // as a thread without messages.
    locked(&fake.empty_threads).push("t23".into());
    fake.offline.store(true, Ordering::SeqCst);
    assert!(backfill_step(&*fake, &db).is_err());
    assert_eq!(db.counts().unwrap().1, backfill::THREADS_A_STEP as u64);
    fake.offline.store(false, Ordering::SeqCst);
    while backfill_step(&*fake, &db).unwrap() == Step::More {}
    assert_eq!(db.counts().unwrap(), (25, 23));
    assert!(!db.thread("t23").unwrap().unwrap().loaded);
    // Search finds the words in every message kept.
    assert_eq!(db.typed("Body", 30).unwrap().len(), 23);
    remove_db(&db);
}

#[test]
fn a_fill_job_runs_on_its_own_and_stops_when_told() {
    let db = MailStore::temp();
    let fake = inbox(200);
    let client: Arc<mail::Client> = fake.clone();
    let pace = Pace {
        pause: Duration::from_millis(1),
        longest_wait: Duration::from_millis(5),
    };
    db.set_window(Window::Everything).unwrap();
    let job = Backfill::start(client, db.clone(), pace);
    let deadline = Instant::now() + Duration::from_secs(20);
    while job.progress().running && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let done = job.progress();
    assert!(done.done && !done.running, "{done:?}");
    assert_eq!(done.threads, 200);
    assert_eq!(done.without_messages, 0);
    assert_eq!(db.counts().unwrap(), (200, 200));
    // Offline, it says so and keeps trying until stopped.
    let db = MailStore::temp();
    fake.offline.store(true, Ordering::SeqCst);
    let job = Backfill::start(fake.clone(), db.clone(), pace);
    while job.progress().error.is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(job.progress().error.as_deref(), Some("offline"));
    job.stop();
    while job.progress().running && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!job.progress().running);
    remove_db(&db);
}

#[test]
fn nothing_older_than_the_window_is_kept_and_scrolling_past_it_still_works() {
    let db = MailStore::temp();
    assert_eq!(db.window().unwrap(), Window::OneYear);
    let now = now_ms();
    let fake = Fake::new("me@example.com");
    for n in 0..6 {
        // Two inside the year, four older.
        let at = now - (n * 200) * DAY;
        fake.add(Fake::thread(&format!("m{n}"), &["INBOX"], at));
    }
    let first = page(&*fake, &db, View::Inbox, None, None, 3).unwrap();
    assert_eq!(ids(&first.rows), ["m0", "m1", "m2"]);
    assert_eq!(
        db.counts().unwrap().0,
        2,
        "m2 is past the year: shown, not kept"
    );
    let rest = page(&*fake, &db, View::Inbox, None, first.cursor.as_deref(), 3).unwrap();
    assert_eq!(ids(&rest.rows), ["m3", "m4", "m5"]);
    assert!(!rest.more);
    assert_eq!(db.counts().unwrap().0, 2);
    // The store alone: down to the window.
    let kept = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(ids(&kept.rows), ["m0", "m1"]);
    // A change to an old thread does not bring it in.
    fake.change("m4", Change::Star).unwrap();
    changed(&fake, &["m4"]);
    sync(&*fake, &db, &[]).unwrap();
    assert!(db.thread("m4").unwrap().is_none());
    remove_db(&db);
}

#[test]
fn a_shorter_window_prunes_rows_messages_and_search_but_never_drafts() {
    let db = MailStore::temp();
    db.set_window(Window::Everything).unwrap();
    let now = now_ms();
    let fake = Fake::new("me@example.com");
    fake.add(Fake::thread("new", &["INBOX"], now));
    fake.add(Fake::thread("old", &["INBOX"], now - 400 * DAY));
    fake.add(Fake::thread("draft", &["DRAFT"], now - 800 * DAY));
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    page(&*fake, &db, View::Drafts, None, None, 10).unwrap();
    db.keep_thread("old", fake.thread("old").unwrap()).unwrap();
    assert_eq!(db.counts().unwrap(), (3, 1));
    db.set_window(Window::OneYear).unwrap();
    assert_eq!(db.counts().unwrap(), (2, 0));
    assert!(db.thread("old").unwrap().is_none());
    assert!(db.typed("old", 10).unwrap().is_empty());
    assert_eq!(
        ids(&db.page(View::Drafts, None, None, 10).unwrap().rows),
        ["draft"]
    );
    // Inside the window, messages stay, however much they take.
    db.keep_thread("new", fake.thread("new").unwrap()).unwrap();
    db.prune().unwrap();
    assert_eq!(db.counts().unwrap(), (2, 1));
    assert!(db.thread("new").unwrap().unwrap().loaded);
    // Paging the inbox past what is kept: from the server, not kept.
    let listed = page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert_eq!(ids(&listed.rows), ["new", "old"]);
    assert!(!listed.more);
    assert_eq!(db.counts().unwrap().0, 2);
    remove_db(&db);
}

#[test]
fn drafts_are_never_pruned_by_the_window() {
    let db = MailStore::temp();
    db.set_window(Window::Everything).unwrap();
    let now = now_ms();
    let fake = Fake::new("me@example.com");
    fake.add(Fake::thread("draft", &["DRAFT"], now - 3000 * DAY));
    fake.add(Fake::thread("mail", &["INBOX"], now - 3000 * DAY));
    page(&*fake, &db, View::Drafts, None, None, 10).unwrap();
    page(&*fake, &db, View::AllMail, None, None, 10).unwrap();
    db.keep_thread("draft", fake.thread("draft").unwrap())
        .unwrap();
    db.keep_thread("mail", fake.thread("mail").unwrap())
        .unwrap();
    db.set_window(Window::ThreeMonths).unwrap();
    // Its row, its place in Drafts and All Mail, its messages and its search entry stay.
    let drafts = db.page(View::Drafts, None, None, 10).unwrap();
    assert_eq!(ids(&drafts.rows), ["draft"]);
    assert!(drafts.rows[0].loaded);
    assert_eq!(ids(&db.typed("Body", 10).unwrap()), ["draft"]);
    assert!(db.thread("mail").unwrap().is_none());
    // A sync naming an old draft keeps it too.
    fake.change("draft", Change::Star).unwrap();
    changed(&fake, &["draft"]);
    sync(&*fake, &db, &[]).unwrap();
    assert!(db.thread("draft").unwrap().unwrap().starred);
    remove_db(&db);
}

#[test]
fn a_draft_moved_to_trash_leaves_drafts_here_and_elsewhere() {
    let db = MailStore::temp();
    let fake = fake_with(&[
        ("here", &["DRAFT"], 3_000),
        ("there", &["DRAFT"], 2_000),
        ("kept", &["DRAFT"], 1_000),
    ]);
    page(&*fake, &db, View::Drafts, None, None, 10).unwrap();
    page(&*fake, &db, View::Trash, None, None, 10).unwrap();
    let list = |view| ids(&db.page(view, None, None, 10).unwrap().rows);
    assert_eq!(list(View::Drafts), ["here", "there", "kept"]);
    // Trashed here: the draft keeps its DRAFT label, as in Gmail.
    fake.change("here", Change::Trash).unwrap();
    db.relabel("here", &["TRASH"], &["INBOX"]).unwrap();
    assert_eq!(list(View::Drafts), ["there", "kept"]);
    assert_eq!(list(View::Trash), ["here"]);
    // Trashed elsewhere: the change feed says.
    fake.change("there", Change::Trash).unwrap();
    changed(&fake, &["here", "there"]);
    sync(&*fake, &db, &[]).unwrap();
    assert_eq!(list(View::Drafts), ["kept"]);
    assert_eq!(list(View::Trash), ["here", "there"]);
    // Restored: back in Drafts.
    fake.change("there", Change::Untrash).unwrap();
    changed(&fake, &["there"]);
    sync(&*fake, &db, &[]).unwrap();
    assert_eq!(list(View::Drafts), ["there", "kept"]);
    remove_db(&db);
}

#[test]
fn drafts_listed_afresh_drop_those_the_server_no_longer_has() {
    let db = MailStore::temp();
    let fake = fake_with(&[
        ("a", &["DRAFT"], 3_000),
        ("b", &["DRAFT"], 2_000),
        ("c", &["DRAFT"], 1_000),
    ]);
    page(&*fake, &db, View::Drafts, None, None, 10).unwrap();
    // Gone while the feed could not say: one discarded, one sent.
    fake.threads.lock().unwrap().retain(|t| t.id != "a");
    fake.relabel("c", &["SENT"], &["DRAFT"]).unwrap();
    db.write(|tx| set_value(tx, HISTORY, &EXPIRED)).unwrap();
    assert!(sync(&*fake, &db, &[]).unwrap().relisted);
    assert_eq!(
        ids(&db.page(View::Drafts, None, None, 10).unwrap().rows),
        ["b"]
    );
    remove_db(&db);
}

#[test]
fn a_thread_checked_again_is_kept_as_the_server_has_it_now() {
    let db = MailStore::temp();
    let fake = fake_with(&[
        ("trashed", &["DRAFT"], 3_000),
        ("discarded", &["DRAFT"], 2_000),
        ("kept", &["DRAFT"], 1_000),
    ]);
    page(&*fake, &db, View::Drafts, None, None, 10).unwrap();
    // Changed where the feed did not say (or before the store kept it).
    fake.change("trashed", Change::Trash).unwrap();
    fake.threads.lock().unwrap().retain(|t| t.id != "discarded");
    let gone = fake.draft_for_thread("trashed").err().unwrap();
    assert!(gone.is::<mail::DraftGone>());
    assert!(recheck(&*fake, &db, "trashed").unwrap().is_some());
    assert!(recheck(&*fake, &db, "discarded").unwrap().is_none());
    assert!(recheck(&*fake, &db, "kept").unwrap().is_some());
    assert_eq!(
        ids(&db.page(View::Drafts, None, None, 10).unwrap().rows),
        ["kept"]
    );
    assert!(db.thread("trashed").unwrap().is_some());
    assert!(db.thread("discarded").unwrap().is_none());
    remove_db(&db);
}

#[test]
fn a_database_with_trashed_drafts_in_drafts_takes_them_out_once_and_still_opens_in_older_versions()
{
    let db = MailStore::temp();
    let fake = fake_with(&[("trashed", &["DRAFT"], 2_000), ("kept", &["DRAFT"], 1_000)]);
    page(&*fake, &db, View::Drafts, None, None, 10).unwrap();
    // As versions before kept a draft trashed: still listed in Drafts.
    fake.change("trashed", Change::Trash).unwrap();
    let summary = fake.threads.lock().unwrap()[0].clone();
    assert_eq!(summary.id, "trashed");
    db.write(move |tx| {
        put_thread(tx, &summary, None)?;
        Ok(())
    })
    .unwrap();
    let path = db.path().to_path_buf();
    let key = DbKey::from_bytes([3; 32]);
    db.close();
    drop(db);
    {
        let old = connect(&path, &key, true).unwrap();
        old.execute(
            "DELETE FROM state WHERE key = ?1",
            params![LEFT_SPAM_AND_TRASH],
        )
        .unwrap();
        let listed: i64 = old
            .query_row(
                "SELECT count(*) FROM members WHERE mailbox = ?1",
                params![listing::record(View::Drafts, None)],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(listed, 2);
    }
    let db = MailStore::open_at(&path, key).unwrap();
    let list = |view| ids(&db.page(view, None, None, 10).unwrap().rows);
    assert_eq!(list(View::Drafts), ["kept"]);
    assert!(
        db.thread("trashed").unwrap().is_some(),
        "its row stays, for Trash"
    );
    remove_db(&db);
}

#[test]
fn changes_handed_over_without_waiting_land_in_order() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    page(&*fake, &db, View::Starred, None, None, 10).unwrap();
    let star = || (vec!["STARRED".to_string()], Vec::new());
    for n in 0..20 {
        let (add, remove) = if n % 2 == 0 {
            star()
        } else {
            (Vec::new(), star().0)
        };
        db.relabel_soon("a", add, remove);
    }
    db.relabel_soon("a", vec![], vec!["INBOX".into()]);
    db.relabel_soon("a", vec!["INBOX".into()], vec![]);
    assert!(
        db.page(View::Starred, None, None, 10)
            .unwrap()
            .rows
            .is_empty()
    );
    assert_eq!(
        ids(&db.page(View::Inbox, None, None, 10).unwrap().rows),
        ["a"]
    );
    let mut row = db.thread("a").unwrap().unwrap();
    row.fill(fake.thread("a").unwrap());
    db.keep_content_soon(row);
    assert!(db.thread("a").unwrap().unwrap().loaded);
    remove_db(&db);
}

#[test]
fn the_window_is_a_setting_of_its_own() {
    let db = MailStore::temp();
    for window in Window::ALL {
        db.set_window(window).unwrap();
        assert_eq!(db.window().unwrap(), window);
    }
    assert_eq!(Window::default(), Window::OneYear);
    assert_eq!(Window::Everything.cutoff_ms(now_ms()), None);
    remove_db(&db);
}

#[test]
fn clearing_forgets_every_thread() {
    let db = MailStore::temp();
    let fake = inbox(3);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    db.clear_soon();
    assert_eq!(db.counts().unwrap(), (0, 0));
    assert!(db.history().unwrap().is_none());
    // Listed afresh.
    assert!(
        page(&*fake, &db, View::Inbox, None, None, 10)
            .unwrap()
            .fetched
    );
    remove_db(&db);
}

fn bytes_on_disk(db: &MailStore) -> u64 {
    files_of(db.path())
        .iter()
        .filter_map(|file| std::fs::metadata(file).ok())
        .map(|meta| meta.len())
        .sum()
}

#[test]
fn clearing_gives_the_space_back() {
    let db = MailStore::temp();
    db.write(|tx| {
        let filler = "x".repeat(64 * 1024);
        for n in 0..64 {
            tx.execute(
                "INSERT INTO state (key, value) VALUES (?1, ?2)",
                params![format!("filler-{n}"), filler],
            )?;
        }
        Ok(())
    })
    .unwrap();
    let filled = bytes_on_disk(&db);
    assert!(filled > 4 * 1024 * 1024, "filled to {filled} bytes");
    db.clear_soon();
    assert!(db.flush(Instant::now() + Duration::from_secs(10)));
    let cleared = bytes_on_disk(&db);
    assert!(
        cleared < filled / 4,
        "{filled} bytes before the clear, {cleared} after"
    );
    assert_eq!(db.counts().unwrap(), (0, 0));
    remove_db(&db);
}

#[test]
fn a_shorter_window_gives_the_space_back() {
    let db = MailStore::temp();
    let fake = Fake::new("me@example.com");
    for n in 0..64 {
        fake.add(Fake::thread(
            &format!("t{n}"),
            &["INBOX"],
            now_ms() - 200 * DAY - n * 60_000,
        ));
    }
    page(&*fake, &db, View::Inbox, None, None, 100).unwrap();
    db.write(|tx| {
        let filler = vec![b'x'; 64 * 1024];
        tx.execute(
            "INSERT INTO contents (thread, snippet, message_count, data, bytes, opened_ms)
             SELECT rowid, '', 1, ?1, ?2, 0 FROM threads",
            params![filler, filler.len() as i64],
        )?;
        Ok(())
    })
    .unwrap();
    assert!(db.flush(Instant::now() + Duration::from_secs(10)));
    let filled = bytes_on_disk(&db);
    assert!(filled > 4 * 1024 * 1024, "filled to {filled} bytes");
    db.set_window(Window::ThreeMonths).unwrap();
    assert!(db.flush(Instant::now() + Duration::from_secs(10)));
    let shorter = bytes_on_disk(&db);
    assert_eq!(db.counts().unwrap(), (0, 0));
    assert!(
        shorter < filled / 4,
        "{filled} bytes before, {shorter} after"
    );
    remove_db(&db);
}

#[test]
fn kept_counts_threads_messages_and_the_oldest() {
    let db = MailStore::temp();
    assert_eq!(db.kept().unwrap(), KeptMail::default());
    let fake = inbox(3);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let kept = db.kept().unwrap();
    assert_eq!(kept.threads, 3);
    let messages: u64 = db
        .read(|c| {
            Ok(
                c.query_row("SELECT sum(message_count) FROM threads", [], |r| {
                    r.get::<_, i64>(0)
                })?,
            )
        })
        .unwrap() as u64;
    assert_eq!(kept.messages, messages);
    assert!(kept.messages >= 3);
    let oldest: i64 = db
        .read(|c| Ok(c.query_row("SELECT min(timestamp_ms) FROM threads", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(kept.oldest_ms, Some(oldest));
    db.clear_soon();
    assert_eq!(db.kept().unwrap(), KeptMail::default());
    remove_db(&db);
}

#[test]
fn mailboxes_that_are_searches_come_from_the_server_alone() {
    let db = MailStore::temp();
    let fake = inbox(3);
    let found = page(&*fake, &db, View::Search, Some("Subject t1"), None, 10).unwrap();
    assert_eq!(ids(&found.rows), ["t1"]);
    assert_eq!(db.counts().unwrap().0, 0);
    remove_db(&db);
}

#[test]
fn the_old_mailbox_records_come_in_once() {
    let store = Store::temp();
    let base = now_ms() - DAY;
    let mut rows: Vec<Row> = (0..5)
        .map(|n| Row::from_summary(Fake::thread(&format!("k{n}"), &["INBOX"], base - n)))
        .collect();
    let fake = Fake::new("me@example.com");
    for n in 0..8 {
        fake.add(Fake::thread(&format!("k{n}"), &["INBOX"], base - n));
    }
    rows[0].fill(fake.thread("k0").unwrap());
    store.save("view-0", &rows).unwrap();
    store
        .save(
            "label-Label_1",
            &vec![Row::from_summary(Fake::thread(
                "k9",
                &["Label_1"],
                base - 100,
            ))],
        )
        .unwrap();
    store.save("outbox", &vec![1u32]).unwrap();
    let mut meta = Meta {
        rows: listing::ROWS,
        ..Default::default()
    };
    meta.synced_to.insert("view-0".into(), "120".into());
    meta.synced_to.insert("label-Label_1".into(), "99".into());
    store.save(listing::META, &meta).unwrap();
    let db = MailStore::for_store(&store).unwrap();
    assert!(
        Arc::ptr_eq(&db, &MailStore::for_store(&store).unwrap()),
        "one per account"
    );
    assert_eq!(db.history().unwrap().as_deref(), Some("99"));
    let inbox = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(ids(&inbox.rows), ["k0", "k1", "k2", "k3", "k4"]);
    assert!(inbox.rows[0].loaded);
    assert_eq!(
        ids(&db
            .page(View::Label(0), Some("Label_1"), None, 10)
            .unwrap()
            .rows),
        ["k9"]
    );
    // Left as they were.
    assert_eq!(store.load::<Vec<u32>>("outbox").unwrap(), [1]);
    assert!(store.load::<Vec<Row>>("view-0").is_some());
    // Paging past them asks where the server's page after them starts.
    let more = page(&*fake, &db, View::Inbox, None, inbox.cursor.as_deref(), 10).unwrap();
    assert_eq!(ids(&more.rows), ["k5", "k6", "k7"]);
    // Only once: what the records hold later does not come in again.
    store.save("view-0", &Vec::<Row>::new()).unwrap();
    db.close();
    drop(db);
    let db = MailStore::for_store(&store).unwrap();
    assert_eq!(db.page(View::Inbox, None, None, 10).unwrap().rows.len(), 8);
    db.close();
    // Settings › clear kept mail, while the database is closed: its files go.
    let store = Arc::new(store);
    crate::accounts::clear_kept_mail(&store, &*fake);
    let db = MailStore::for_store(&store).unwrap();
    assert_eq!(db.counts().unwrap().0, 0);
    db.close();
    let _ = std::fs::remove_dir_all(store.dir());
}

#[test]
fn folders_whose_long_ids_begin_alike_are_kept_apart_and_an_old_shared_one_goes() {
    let db = MailStore::temp();
    let folder = |name: &str| {
        let hex: String = name.bytes().map(|b| format!("{b:02x}")).collect();
        format!("f{hex}")
    };
    let (one, two) = (
        folder("Shared Folders/team@lab.test/Projects"),
        folder("Shared Folders/team@lab.test/Invoices"),
    );
    let fake = fake_with(&[("p", &[one.as_str()], 2_000), ("i", &[two.as_str()], 1_000)]);
    let listed = |id: &str| {
        ids(&page(&*fake, &db, View::Label(0), Some(id), None, 10)
            .unwrap()
            .rows)
    };
    assert_eq!(listed(&one), ["p"]);
    assert_eq!(listed(&two), ["i"]);
    // Kept as an earlier version named it, by the start of its id: both folders met there.
    let old = format!("label-{}", &one[..50]);
    let renamed = old.clone();
    db.write(move |tx| {
        let name = stored_name(View::Label(0), Some(&one)).unwrap();
        tx.execute(
            "UPDATE members SET mailbox = ?1 WHERE mailbox = ?2",
            params![renamed, name],
        )?;
        tx.execute(
            "UPDATE mailboxes SET name = ?1 WHERE name = ?2",
            params![renamed, name],
        )?;
        Ok(())
    })
    .unwrap();
    let path = db.path().to_path_buf();
    db.close();
    drop(db);
    let db = Arc::new(MailStore::open_at(&path, DbKey::from_bytes([3; 32])).unwrap());
    let kept = db
        .read(|db| {
            Ok(mailboxes(db)?
                .into_iter()
                .map(|m| m.name)
                .collect::<Vec<_>>())
        })
        .unwrap();
    assert!(!kept.contains(&old), "the old one goes");
    assert!(kept.contains(&stored_name(View::Label(0), Some(&two)).unwrap()));
    remove_db(&db);
}

#[test]
fn a_short_ids_kept_mailbox_is_left_as_it_is_when_the_store_opens() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["Label_1"], 2_000)]);
    page(&*fake, &db, View::Label(0), Some("Label_1"), None, 10).unwrap();
    let name = stored_name(View::Label(0), Some("Label_1")).unwrap();
    assert_eq!(listing::old_record("Label_1"), None);
    let path = db.path().to_path_buf();
    db.close();
    drop(db);
    let db = Arc::new(MailStore::open_at(&path, DbKey::from_bytes([3; 32])).unwrap());
    // Still kept, with its thread: offline, it opens from the store.
    fake.offline.store(true, Ordering::SeqCst);
    let kept = page(&*fake, &db, View::Label(0), Some("Label_1"), None, 10).unwrap();
    assert!(!kept.fetched);
    assert_eq!(ids(&kept.rows), ["a"]);
    assert!(
        db.read(move |db| Ok(mailbox(db, &name)?.is_some()))
            .unwrap()
    );
    remove_db(&db);
}

#[test]
fn cursors_are_parsed_strictly() {
    let db = MailStore::temp();
    for bad in ["", "x", "1:", ":1", "1:2:3", "a:b"] {
        assert!(
            db.page(View::Inbox, None, Some(bad), 10).is_err(),
            "{bad:?}"
        );
    }
    remove_db(&db);
}

#[test]
fn a_threads_authenticity_is_kept_and_read_back() {
    use crate::mail::Authenticity;
    let db = MailStore::temp();
    let fake = fake_with(&[
        ("a", &["INBOX", "SENT"], 3_000),
        ("b", &["INBOX"], 2_000),
        ("c", &["INBOX"], 1_000),
    ]);
    {
        let mut threads = fake.threads.lock().unwrap();
        threads[0].authenticity = Authenticity::Pass;
        threads[0].brand_domain = Some("example.com".into());
        threads[1].authenticity = Authenticity::Fail;
    }
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let read =
        |rows: &[Row]| -> Vec<Authenticity> { rows.iter().map(|r| r.authenticity).collect() };
    let want = [
        Authenticity::Pass,
        Authenticity::Fail,
        Authenticity::Unknown,
    ];
    // From the store alone, and from its search.
    fake.offline.store(true, Ordering::SeqCst);
    assert_eq!(
        read(&db.page(View::Inbox, None, None, 10).unwrap().rows),
        want
    );
    assert_eq!(read(&db.typed("Subject", 10).unwrap()), want);
    // A row changed through the feed keeps what the server now says.
    fake.offline.store(false, Ordering::SeqCst);
    fake.threads.lock().unwrap()[1].authenticity = Authenticity::Pass;
    changed(&fake, &["b"]);
    sync(&*fake, &db, &[]).unwrap();
    let inbox = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(inbox.rows[1].authenticity, Authenticity::Pass);
    // Sent names the recipient: the sender's say does not stand for them.
    fake.threads.lock().unwrap()[0].sender = "Recipient".into();
    page(&*fake, &db, View::Sent, None, None, 10).unwrap();
    let sent = db.page(View::Sent, None, None, 10).unwrap();
    assert_eq!(sent.rows[0].authenticity, Authenticity::Unknown);
    assert_eq!(sent.rows[0].brand_domain, None);
    let inbox = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(inbox.rows[0].authenticity, Authenticity::Pass);
    assert_eq!(inbox.rows[0].brand_domain.as_deref(), Some("example.com"));
    remove_db(&db);
}

#[test]
fn a_database_from_before_authenticity_keeps_its_mail_and_lists_afresh_once() {
    use crate::mail::Authenticity;
    let db = MailStore::temp();
    let fake = inbox(3);
    {
        let mut threads = fake.threads.lock().unwrap();
        threads[0].authenticity = Authenticity::Pass;
        threads[0].brand_domain = Some("example.com".into());
    }
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let path = db.path().to_path_buf();
    db.close();
    drop(db);
    // As schema 1 kept it: no authenticity, and a brand domain read from whichever
    // Authentication-Results came first.
    let key = DbKey::from_bytes([3; 32]);
    {
        let old = connect(&path, &key, true).unwrap();
        old.execute_batch(
            "ALTER TABLE threads DROP COLUMN authenticity;
             UPDATE threads SET brand_domain = 'paypal.com';
             PRAGMA user_version = 1;",
        )
        .unwrap();
    }
    let db = MailStore::open_at(&path, key).unwrap();
    let kept = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(ids(&kept.rows), ["t0", "t1", "t2"], "nothing kept is lost");
    assert!(
        kept.rows
            .iter()
            .all(|r| r.authenticity == Authenticity::Unknown)
    );
    assert!(kept.rows.iter().all(|r| r.brand_domain.is_none()));
    assert_eq!(db.history().unwrap(), None);
    // The next sync lists the mailbox afresh, and its rows gain what the server says.
    assert!(sync(&*fake, &db, &[]).unwrap().relisted);
    let listed = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(listed.rows[0].authenticity, Authenticity::Pass);
    assert_eq!(listed.rows[0].brand_domain.as_deref(), Some("example.com"));
    assert_eq!(db.history().unwrap().as_deref(), Some("1"));
    // Once: opened again, it is not migrated again.
    let path = db.path().to_path_buf();
    db.close();
    drop(db);
    let db = MailStore::open_at(&path, DbKey::from_bytes([3; 32])).unwrap();
    assert_eq!(db.history().unwrap().as_deref(), Some("1"));
    assert_eq!(
        db.page(View::Inbox, None, None, 10).unwrap().rows[0].authenticity,
        Authenticity::Pass
    );
    remove_db(&db);
}

#[test]
fn attachment_flags_are_kept_until_the_thread_changes_and_an_older_database_gains_the_column() {
    let db = MailStore::temp();
    let fake = inbox(3);
    fake.threads.lock().unwrap()[0].has_attachments = Some(true);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let kept = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(kept.rows[0].has_attachments, Some(true));
    assert_eq!(kept.rows[1].has_attachments, None);
    // Asked apart from the rows (as for Gmail), and kept: what is known, for kept threads.
    fake.threads.lock().unwrap()[1].has_attachments = Some(false);
    fake.threads.lock().unwrap()[1].has_invite = Some(true);
    let ids: Vec<String> = ["t1", "t2", "elsewhere"].map(String::from).to_vec();
    let flags = attachment_flags(&*fake, Some(&db), View::Inbox, None, &ids, now_ms()).unwrap();
    let files = |files, invite| mail::Attached { files, invite };
    assert_eq!(
        flags,
        [
            files(Some(false), Some(true)),
            files(None, None),
            files(None, None)
        ]
    );
    let kept = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(
        kept.rows
            .iter()
            .map(|r| (r.has_attachments, r.has_invite))
            .collect::<Vec<_>>(),
        [(Some(true), None), (Some(false), Some(true)), (None, None)]
    );
    // Listed again without knowing, unchanged: what was known stays.
    fake.threads.lock().unwrap()[0].has_attachments = None;
    fake.threads.lock().unwrap()[1].has_attachments = None;
    sync(&*fake, &db, &[]).unwrap();
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert_eq!(
        db.page(View::Inbox, None, None, 10).unwrap().rows[0].has_attachments,
        Some(true)
    );
    // Changed (a new message): not known again, to be asked again.
    {
        let mut threads = fake.threads.lock().unwrap();
        threads[1].message_count = 2;
        threads[1].timestamp_ms += 1;
    }
    let changed = fake.threads.lock().unwrap()[1].clone();
    db.write(move |tx| {
        put_thread(tx, &changed, None)?;
        Ok(())
    })
    .unwrap();
    let kept = db.page(View::Inbox, None, None, 10).unwrap();
    let t1 = kept
        .rows
        .iter()
        .find(|r| r.id.as_deref() == Some("t1"))
        .unwrap();
    assert_eq!(t1.has_attachments, None);
    let path = db.path().to_path_buf();
    db.close();
    drop(db);
    // As versions before kept it: no column, schema 2 all the same.
    let key = DbKey::from_bytes([3; 32]);
    {
        let old = connect(&path, &key, true).unwrap();
        old.execute_batch(
            "ALTER TABLE threads DROP COLUMN attachments;
             ALTER TABLE threads DROP COLUMN invite;",
        )
        .unwrap();
        let version: i32 = old
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 2);
    }
    let db = MailStore::open_at(&path, key).unwrap();
    let kept = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(kept.rows.len(), 3, "nothing kept is lost");
    assert!(
        kept.rows
            .iter()
            .all(|r| r.has_attachments.is_none() && r.has_invite.is_none())
    );
    // Nothing is listed afresh for it: rows learn when they are shown and asked for.
    assert!(db.history().unwrap().is_some());
    attachment_flags(
        &*fake,
        Some(&db),
        View::Inbox,
        None,
        &["t2".to_string()],
        now_ms(),
    )
    .unwrap();
    fake.threads.lock().unwrap()[2].has_attachments = Some(true);
    attachment_flags(
        &*fake,
        Some(&db),
        View::Inbox,
        None,
        &["t2".to_string()],
        now_ms(),
    )
    .unwrap();
    let kept = db.page(View::Inbox, None, None, 10).unwrap();
    let t2 = kept
        .rows
        .iter()
        .find(|r| r.id.as_deref() == Some("t2"))
        .unwrap();
    assert_eq!(t2.has_attachments, Some(true));
    remove_db(&db);
}

/// Two conversations of messages: `a` of an unread one in the inbox (`a1`) and its read
/// answer, archived (`a2`, the newest); `b` of one in the inbox (`b1`).
fn messages() -> Arc<Fake> {
    let fake = Fake::new("me@example.com");
    let base = now_ms() - DAY;
    fake.add_message("a", "a1", &["INBOX", "UNREAD"], base + 1_000);
    fake.add_message("b", "b1", &["INBOX"], base + 2_000);
    fake.add_message("a", "a2", &[], base + 3_000);
    fake
}

fn row(thread: &str, message: &str) -> String {
    mail::message_row_id(thread, message)
}

#[test]
fn messages_are_kept_one_row_each_beside_their_conversations() {
    let db = MailStore::temp();
    let fake = messages();
    let threads = page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert_eq!(ids(&threads.rows), ["a", "b"]);
    let listed = messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert!(listed.fetched);
    assert_eq!(ids(&listed.rows), [row("b", "b1"), row("a", "a1")]);
    assert_eq!(listed.rows[1].message.as_deref(), Some("a1"));
    assert!(listed.rows[1].unread);
    assert_eq!(threads.rows[0].message, None);
    // Each list from the store, offline, as it was kept.
    fake.offline.store(true, Ordering::SeqCst);
    let again = messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert!(!again.fetched);
    assert_eq!(ids(&again.rows), [row("b", "b1"), row("a", "a1")]);
    assert_eq!(
        ids(&db.page(View::Inbox, None, None, 10).unwrap().rows),
        ["a", "b"]
    );
    // Message rows are no conversations: a search finds the conversations alone.
    assert_eq!(ids(&db.typed("Subject", 10).unwrap()), ["a", "b"]);
    remove_db(&db);
}

#[test]
fn a_search_of_messages_finds_the_kept_message_rows_alone() {
    let db = MailStore::temp();
    let fake = messages();
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let query = Query::parse("Subject").unwrap();
    let found = db.search_messages(&query, 10, |_| None).unwrap();
    // The messages listed one by one, newest first; never their conversations.
    assert_eq!(ids(&found), [row("b", "b1"), row("a", "a1")]);
    assert_eq!(found[1].message.as_deref(), Some("a1"));
    // The rest of the search is settled on each message as on a conversation.
    let unread = Query::parse("Subject is:unread").unwrap();
    assert_eq!(
        ids(&db.search_messages(&unread, 10, |_| None).unwrap()),
        [row("a", "a1")]
    );
    // A search of conversations still finds the conversations alone.
    assert_eq!(ids(&db.typed("Subject", 10).unwrap()), ["a", "b"]);
    remove_db(&db);
}

#[test]
fn a_provider_of_threads_alone_lists_its_conversations() {
    let db = MailStore::temp();
    let fake = inbox(2);
    assert!(!fake.lists_messages());
    let listed = messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert_eq!(ids(&listed.rows), ["t0", "t1"]);
    remove_db(&db);
}

#[test]
fn a_change_to_one_message_reaches_its_row_and_its_conversations() {
    let db = MailStore::temp();
    let fake = messages();
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    messages_page(&*fake, &db, View::AllMail, None, None, 10).unwrap();
    // Elsewhere: a1 archived, read; b gets a new message in the inbox.
    fake.relabel(&row("a", "a1"), &[], &["INBOX", "UNREAD"])
        .unwrap();
    fake.add_message("b", "b2", &["INBOX", "UNREAD"], now_ms() - 1_000);
    changed(&fake, &["a", "b"]);
    sync(&*fake, &db, &[]).unwrap();
    let list = |view| ids(&db.page_of(view, None, None, 10, true).unwrap().rows);
    assert_eq!(list(View::Inbox), [row("b", "b2"), row("b", "b1")]);
    assert_eq!(
        list(View::AllMail),
        [
            row("b", "b2"),
            row("a", "a2"),
            row("b", "b1"),
            row("a", "a1")
        ]
    );
    assert_eq!(
        ids(&db.page(View::Inbox, None, None, 10).unwrap().rows),
        ["b"]
    );
    // A message deleted for good goes from the lists of messages; its thread stays.
    fake.delete_thread(&row("a", "a2")).unwrap();
    changed(&fake, &["a"]);
    sync(&*fake, &db, &[]).unwrap();
    assert_eq!(
        list(View::AllMail),
        [row("b", "b2"), row("b", "b1"), row("a", "a1")]
    );
    // The whole thread gone: its messages with it.
    fake.delete_thread("a").unwrap();
    changed(&fake, &["a"]);
    let synced = sync(&*fake, &db, &[]).unwrap();
    assert_eq!(synced.gone, ["a"]);
    assert_eq!(list(View::AllMail), [row("b", "b2"), row("b", "b1")]);
    assert!(db.thread(&row("a", "a1")).unwrap().is_none());
    remove_db(&db);
}

#[test]
fn a_change_made_here_to_a_message_row_is_kept_at_once() {
    let db = MailStore::temp();
    let fake = messages();
    messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let a1 = row("a", "a1");
    fake.change(&a1, Change::Archive).unwrap();
    db.relabel(&a1, &[], &["INBOX"]).unwrap();
    let inbox = db.page_of(View::Inbox, None, None, 10, true).unwrap();
    assert_eq!(ids(&inbox.rows), [row("b", "b1")]);
    // Its conversation's other message is not changed with it.
    assert_eq!(fake.labels_of("a"), ["UNREAD"]);
    remove_db(&db);
}

#[test]
fn messages_that_cannot_be_read_never_hold_up_the_conversations_nor_drop_their_lists() {
    let db = MailStore::temp();
    let fake = messages();
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    fake.relabel("b", &[], &["INBOX"]).unwrap();
    fake.message_rows_fail.store(true, Ordering::SeqCst);
    changed(&fake, &["b"]);
    sync(&*fake, &db, &[]).unwrap();
    // The conversations are kept and the feed moves on.
    assert_eq!(
        ids(&db.page(View::Inbox, None, None, 10).unwrap().rows),
        ["a"]
    );
    assert_eq!(db.history().unwrap().as_deref(), Some("2"));
    // The list of messages keeps what it has.
    let inbox = |db: &MailStore| ids(&db.page_of(View::Inbox, None, None, 10, true).unwrap().rows);
    assert_eq!(inbox(&db), [row("b", "b1"), row("a", "a1")]);
    // The next sync reads that thread's messages again, though the feed names nothing.
    fake.message_rows_fail.store(false, Ordering::SeqCst);
    changed(&fake, &[]);
    sync(&*fake, &db, &[]).unwrap();
    let again = messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert!(!again.fetched);
    assert_eq!(ids(&again.rows), [row("a", "a1")]);
    // Then nothing is due: the sync after reads no message rows.
    let asked = fake.message_rows_asked.load(Ordering::SeqCst);
    changed(&fake, &[]);
    sync(&*fake, &db, &[]).unwrap();
    assert_eq!(fake.message_rows_asked.load(Ordering::SeqCst), asked);
    remove_db(&db);
}

#[test]
fn a_list_of_messages_is_kept_current_by_sync_without_being_listed_again() {
    let db = MailStore::temp();
    let fake = messages();
    assert!(
        messages_page(&*fake, &db, View::Inbox, None, None, 10)
            .unwrap()
            .fetched
    );
    // Elsewhere: a new conversation, a reply in another, a message archived, and one
    // deleted for good.
    let now = now_ms();
    fake.add_message("c", "c1", &["INBOX", "UNREAD"], now - 1_000);
    fake.add_message("b", "b2", &["INBOX"], now - 2_000);
    fake.relabel(&row("a", "a1"), &[], &["INBOX"]).unwrap();
    fake.delete_thread(&row("b", "b1")).unwrap();
    changed(&fake, &["a", "b", "c"]);
    sync(&*fake, &db, &[]).unwrap();
    // From the store alone, as the server lists it now.
    let listed = messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert!(!listed.fetched);
    assert_eq!(ids(&listed.rows), [row("c", "c1"), row("b", "b2")]);
    assert!(listed.rows[0].unread);
    // The whole conversation gone: its message with it.
    fake.delete_thread("c").unwrap();
    changed(&fake, &["c"]);
    sync(&*fake, &db, &[]).unwrap();
    let listed = messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert!(!listed.fetched);
    assert_eq!(ids(&listed.rows), [row("b", "b2")]);
    remove_db(&db);
}

#[test]
fn a_kept_list_follows_the_change_feed_instead_of_listing_again() {
    for messages in [false, true] {
        let db = MailStore::temp();
        let fake = self::messages();
        let list = |db: &MailStore| {
            let listed = if messages {
                messages_page(&*fake, db, View::Inbox, None, None, 10)
            } else {
                page(&*fake, db, View::Inbox, None, None, 10)
            };
            listed.unwrap()
        };
        assert!(list(&db).fetched);
        let settled = ids(&list(&db).rows);
        // On the server, not yet in the feed: each check shows the list as kept.
        fake.add_message("c", "c1", &["INBOX"], now_ms() - 1_000);
        for _ in 0..3 {
            changed(&fake, &[]);
            sync(&*fake, &db, &[]).unwrap();
            let again = list(&db);
            assert!(!again.fetched, "messages: {messages}");
            assert_eq!(ids(&again.rows), settled, "messages: {messages}");
        }
        // Once the feed names it, it is listed.
        changed(&fake, &["c"]);
        sync(&*fake, &db, &[]).unwrap();
        let fed = list(&db);
        assert!(!fed.fetched);
        let c = if messages { row("c", "c1") } else { "c".into() };
        assert_eq!(ids(&fed.rows)[0], c, "messages: {messages}");
        remove_db(&db);
    }
}

#[test]
fn a_whole_list_stays_whole_through_syncs_until_mail_past_the_window_joins_it() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["STARRED"], 1_000)]);
    assert!(
        page(&*fake, &db, View::Starred, None, None, 10)
            .unwrap()
            .fetched
    );
    changed(&fake, &[]);
    sync(&*fake, &db, &[]).unwrap();
    let again = page(&*fake, &db, View::Starred, None, None, 10).unwrap();
    assert!(!again.fetched && !again.more);
    // A conversation older than the window starred elsewhere: from the server, past it.
    fake.add(Fake::thread("old", &["STARRED"], now_ms() - 400 * DAY));
    changed(&fake, &["old"]);
    sync(&*fake, &db, &[]).unwrap();
    let paged = page(&*fake, &db, View::Starred, None, None, 10).unwrap();
    assert!(paged.fetched);
    assert_eq!(ids(&paged.rows), ["a", "old"]);
    remove_db(&db);
}

#[test]
fn the_fill_lists_as_many_rows_a_step_as_the_provider_says() {
    let db = MailStore::temp();
    let fake = Fake::new("me@example.com");
    for n in 0..120 {
        fake.add(Fake::thread(
            &format!("t{n:03}"),
            &["INBOX"],
            now_ms() - DAY + n,
        ));
    }
    // 50 a step by default: the first step lists 50.
    backfill_step(&*fake, &db).unwrap();
    assert_eq!(backfill_progress(&db).unwrap().threads, 50);
    // 500 a step (IMAP's): the rest in one.
    fake.fill_page.store(500, Ordering::SeqCst);
    backfill_step(&*fake, &db).unwrap();
    let progress = backfill_progress(&db).unwrap();
    assert_eq!(progress.threads, 120);
    assert!(progress.listed);
    remove_db(&db);
}

#[test]
fn the_fill_says_how_many_messages_it_has_listed_and_what_it_is_at() {
    let db = MailStore::temp();
    // Its 3 messages, and 60 more.
    let fake = messages();
    for n in 0..60 {
        fake.add_message(
            &format!("t{}", n / 2),
            &format!("m{n:02}"),
            &["INBOX"],
            now_ms() - DAY + n,
        );
    }
    assert_eq!(
        backfill_progress(&db).unwrap().stage(),
        Some("listing conversations")
    );
    // Conversations first: the messages' All Mail is not kept yet.
    backfill_step(&*fake, &db).unwrap();
    let progress = backfill_progress(&db).unwrap();
    assert!(progress.listed);
    assert_eq!(progress.messages, 0);
    // A list of messages kept: the fill lists them, 50 a step, and says how many so far.
    messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert_eq!(
        backfill_progress(&db).unwrap().stage(),
        Some("listing messages")
    );
    backfill_step(&*fake, &db).unwrap();
    let progress = backfill_progress(&db).unwrap();
    // 50, and any the inbox's page had listed already among them.
    assert!(
        (50..63).contains(&progress.messages),
        "{}",
        progress.messages
    );
    assert!(!progress.messages_listed);
    assert_eq!(progress.stage(), Some("listing messages"));
    backfill_step(&*fake, &db).unwrap();
    let progress = backfill_progress(&db).unwrap();
    assert_eq!(progress.messages, 63);
    assert!(progress.messages_listed);
    assert_eq!(progress.stage(), Some("downloading messages"));
    for _ in 0..20 {
        if backfill_step(&*fake, &db).unwrap() == Step::Done {
            break;
        }
    }
    assert_eq!(backfill_progress(&db).unwrap().stage(), None);
    remove_db(&db);
}

#[test]
fn a_list_of_messages_opens_from_the_store_once_the_fill_has_all_mail() {
    let db = MailStore::temp();
    let fake = messages();
    fake.add_message("c", "c1", &["STARRED"], now_ms() - DAY + 4_000);
    // The fill lists messages too once a list of them is kept.
    messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert!(!backfill_progress(&db).unwrap().messages_listed);
    for _ in 0..20 {
        if backfill_step(&*fake, &db).unwrap() == Step::Done {
            break;
        }
    }
    let progress = backfill_progress(&db).unwrap();
    assert!(progress.listed && progress.messages_listed && progress.done);
    // Another list of messages, never opened, opens offline.
    fake.offline.store(true, Ordering::SeqCst);
    let starred = messages_page(&*fake, &db, View::Starred, None, None, 10).unwrap();
    assert!(!starred.fetched);
    assert_eq!(ids(&starred.rows), [row("c", "c1")]);
    assert!(!starred.more);
    // And so does a list of conversations: each kind from its own All Mail.
    let threads = page(&*fake, &db, View::Starred, None, None, 10).unwrap();
    assert_eq!(ids(&threads.rows), ["c"]);
    remove_db(&db);
}

#[test]
fn where_each_message_costs_a_request_the_fill_never_lists_them_all() {
    let db = MailStore::temp();
    let fake = messages();
    fake.messages_cost.store(true, Ordering::SeqCst);
    assert!(
        messages_page(&*fake, &db, View::Inbox, None, None, 10)
            .unwrap()
            .fetched
    );
    for _ in 0..20 {
        if backfill_step(&*fake, &db).unwrap() == Step::Done {
            break;
        }
    }
    assert!(backfill_progress(&db).unwrap().done);
    // The messages' All Mail is not kept: another list of messages comes from the server.
    let all = all_mail_of(true);
    assert!(db.read(move |db| mailbox(db, &all)).unwrap().is_none());
    assert!(
        messages_page(&*fake, &db, View::AllMail, None, None, 10)
            .unwrap()
            .fetched
    );
    remove_db(&db);
}

#[test]
fn threads_due_for_their_messages_are_bounded() {
    let db = MailStore::temp();
    let fake = messages();
    fake.add_message("c", "c1", &["INBOX"], now_ms() - 1_000);
    messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    fake.message_rows_fail.store(true, Ordering::SeqCst);
    changed(&fake, &["a", "b", "c"]);
    sync(&*fake, &db, &[]).unwrap();
    let due = || db.value::<BTreeSet<String>>(MESSAGES_DUE).unwrap();
    assert_eq!(due().map(|due| due.len()), Some(network::MOST_DUE));
    // Failing again, the next change adds none past the most.
    changed(&fake, &["a"]);
    sync(&*fake, &db, &[]).unwrap();
    assert_eq!(due().map(|due| due.len()), Some(network::MOST_DUE));
    // Read at last: none is due.
    fake.message_rows_fail.store(false, Ordering::SeqCst);
    changed(&fake, &[]);
    sync(&*fake, &db, &[]).unwrap();
    assert_eq!(due(), None);
    remove_db(&db);
}

#[test]
fn rows_of_one_kind_are_found_through_the_index_on_their_ids() {
    let db = MailStore::temp();
    let plan = |sql: String| -> Vec<String> {
        db.read(move |c| {
            let mut statement = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
            let steps = statement
                .query_map(params![MESSAGES, past_prefix(MESSAGES)], |r| {
                    r.get::<_, String>(3)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(steps)
        })
        .unwrap()
    };
    let (threads, messages) = (rows_of(false), rows_of(true));
    for sql in [
        format!("SELECT count(*) FROM threads WHERE {threads} AND ?1 <> ?2"),
        format!(
            "SELECT count(*), sum(message_count), min(timestamp_ms) FROM threads
             WHERE {threads} AND ?1 <> ?2"
        ),
        format!("SELECT id FROM threads WHERE {messages} AND ?1 <> ?2"),
        "SELECT thread FROM members WHERE mailbox >= ?1 AND mailbox < ?2".into(),
    ] {
        let steps = plan(sql.clone());
        assert!(
            steps.iter().any(|s| s.starts_with("SEARCH"))
                && !steps.iter().any(|s| s.starts_with("SCAN")),
            "{sql}: {steps:?}"
        );
    }
    remove_db(&db);
}

#[test]
fn a_page_given_up_on_asks_the_server_no_more() {
    let db = MailStore::temp();
    let fake = inbox(3);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let given_up = crate::quota::unless(&stop, || page(&*fake, &db, View::Inbox, None, None, 10));
    assert!(given_up.is_err_and(|e| e.is::<crate::quota::Held>()));
    assert!(
        db.page(View::Inbox, None, None, 10)
            .unwrap()
            .rows
            .is_empty()
    );
    remove_db(&db);
}

#[test]
fn back_to_conversations_the_lists_of_messages_go_and_syncs_stop_reading_them() {
    let db = MailStore::temp();
    let fake = messages();
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    messages_page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    changed(&fake, &["a"]);
    sync(&*fake, &db, &[]).unwrap();
    assert_eq!(fake.message_rows_asked.load(Ordering::SeqCst), 1);
    db.forget_messages().unwrap();
    assert!(
        db.page_of(View::Inbox, None, None, 10, true)
            .unwrap()
            .rows
            .is_empty()
    );
    assert!(db.thread(&row("b", "b1")).unwrap().is_none());
    assert_eq!(
        ids(&db.page(View::Inbox, None, None, 10).unwrap().rows),
        ["a", "b"]
    );
    changed(&fake, &["a", "b"]);
    sync(&*fake, &db, &[]).unwrap();
    assert_eq!(
        fake.message_rows_asked.load(Ordering::SeqCst),
        1,
        "not asked again"
    );
    remove_db(&db);
}

#[test]
fn an_id_shaped_like_a_message_row_is_never_a_conversation() {
    // What `mail::is_message_row` says, the store says in SQL.
    for id in ["m:abc", "m:1:2", "m:", "x", "mx:1:2"] {
        let db = MailStore::temp();
        let fake = fake_with(&[(id, &["INBOX"], 1_000), ("ok", &["INBOX"], 2_000)]);
        page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
        let listed = ids(&db.page(View::Inbox, None, None, 10).unwrap().rows);
        let thread = !mail::is_message_row(id);
        assert_eq!(listed.contains(&id.to_string()), thread, "{id}");
        assert_eq!(
            ids(&db.typed("Subject", 10).unwrap()).contains(&id.to_string()),
            thread,
            "{id}"
        );
        // A feed that names it is no change to it.
        changed(&fake, &[id]);
        let synced = sync(&*fake, &db, &[]).unwrap();
        assert_eq!(synced.changed.contains(&id.to_string()), thread, "{id}");
        remove_db(&db);
    }
}

#[test]
fn a_message_row_is_checked_again_with_its_conversation() {
    let db = MailStore::temp();
    let fake = messages();
    page(&*fake, &db, View::AllMail, None, None, 10).unwrap();
    messages_page(&*fake, &db, View::AllMail, None, None, 10).unwrap();
    // Gone elsewhere, not yet in the feed.
    fake.delete_thread(&row("a", "a2")).unwrap();
    assert!(recheck(&*fake, &db, &row("a", "a2")).unwrap().is_none());
    let list = ids(&db
        .page_of(View::AllMail, None, None, 10, true)
        .unwrap()
        .rows);
    assert_eq!(list, [row("b", "b1"), row("a", "a1")]);
    assert_eq!(db.thread("a").unwrap().unwrap().message_count, 1);
    let a1 = recheck(&*fake, &db, &row("a", "a1")).unwrap().unwrap();
    assert_eq!(a1.id, row("a", "a1"));
    remove_db(&db);
}

#[test]
fn a_reload_puts_right_what_the_feed_never_named() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["Label_1"], 1_000), ("c", &["Label_1"], 3_000)]);
    page(&*fake, &db, View::Label(0), Some("Label_1"), None, 10).unwrap();
    let list = || {
        ids(&db
            .page(View::Label(0), Some("Label_1"), None, 10)
            .unwrap()
            .rows)
    };
    assert_eq!(list(), ["c", "a"]);
    // Filed and taken out on the server, and the feed names neither.
    fake.add(Fake::thread("b", &["Label_1"], now_ms() - DAY + 2_000));
    fake.relabel("c", &["INBOX"], &["Label_1"]).unwrap();
    changed(&fake, &[]);
    sync(&*fake, &db, &[]).unwrap();
    assert_eq!(list(), ["c", "a"]);
    assert!(relist_kept(&*fake, &db, View::Label(0), Some("Label_1"), false).unwrap());
    assert_eq!(list(), ["b", "a"]);
    assert!(!relist_kept(&*fake, &db, View::Label(1), Some("Label_2"), false).unwrap());
    remove_db(&db);
}

#[test]
fn a_running_write_says_where_it_was_handed_over() {
    let db = MailStore::temp();
    let (started, go) = (
        Arc::new(std::sync::Barrier::new(2)),
        std::sync::mpsc::channel::<()>(),
    );
    let (go_on, wait) = go;
    let at_writer = started.clone();
    let line = line!() + 1;
    db.write_soon(move |_| {
        at_writer.wait();
        wait.recv().ok();
        Ok(())
    });
    started.wait();
    let (from, _) = locked(&db.tickets.running).expect("a write is running");
    assert_eq!(handed_from(from), format!("tests.rs:{line}"));
    go_on.send(()).unwrap();
    db.read(|_| Ok(())).unwrap();
    assert!(locked(&db.tickets.running).is_none());
    remove_db(&db);
}

#[test]
fn an_email_is_found_by_its_message_id_from_the_list_alone() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1_000), ("b", &["INBOX"], 2_000)]);
    fake.threads.lock().unwrap()[0].message_ids = vec!["<first@x>".into(), "<second@x>".into()];
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    for asked in ["<second@x>", " second@x ", "<first@x>"] {
        assert_eq!(
            db.find_message(asked).unwrap().as_deref(),
            Some("a"),
            "{asked}"
        );
    }
    for not in ["<other@x>", "", "not one", "<SECOND@x>"] {
        assert_eq!(db.find_message(not).unwrap(), None, "{not}");
    }
    // Listed again from a cache that kept no ids: the ones kept stay.
    fake.threads.lock().unwrap()[0].message_ids.clear();
    changed(&fake, &["a"]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert_eq!(db.find_message("<first@x>").unwrap().as_deref(), Some("a"));
    remove_db(&db);
}

#[test]
fn an_email_is_found_by_its_message_id_from_the_conversation_kept() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let mut old = fake.thread("a").unwrap().remove(0);
    old.message_id = "<old@x>".into();
    old.timestamp_ms -= 1;
    let mut reply = fake.thread("a").unwrap().remove(0);
    reply.message_id = "<reply@x>".into();
    assert!(db.keep_thread("a", vec![old, reply]).unwrap());
    // The latest message's and the one before it, though the list gave neither.
    assert_eq!(db.find_message("<reply@x>").unwrap().as_deref(), Some("a"));
    assert_eq!(db.find_message("<old@x>").unwrap().as_deref(), Some("a"));
    remove_db(&db);
}

#[test]
fn a_store_from_before_message_ids_finds_the_conversations_it_kept() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let mut message = fake.thread("a").unwrap().remove(0);
    message.message_id = "<kept@x>".into();
    assert!(db.keep_thread("a", vec![message]).unwrap());
    // As an older version left it: no ids, never filled.
    db.write(|tx| {
        tx.execute("DELETE FROM message_ids", [])?;
        tx.execute(
            "DELETE FROM state WHERE key = ?1",
            params![MESSAGE_IDS_FILLED],
        )?;
        Ok(())
    })
    .unwrap();
    assert_eq!(db.find_message("<kept@x>").unwrap(), None);
    let path = db.path().to_path_buf();
    db.close();
    let db = Arc::new(MailStore::open_at(&path, DbKey::from_bytes([3; 32])).unwrap());
    assert_eq!(db.find_message("<kept@x>").unwrap().as_deref(), Some("a"));
    remove_db(&db);
}

#[test]
fn a_row_names_its_latest_message_for_a_link() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    fake.threads.lock().unwrap()[0].message_ids = vec!["<first@x>".into(), "<latest@x>".into()];
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    // Read back from the store, before its messages are.
    let row = db.page(View::Inbox, None, None, 10).unwrap().rows.remove(0);
    assert_eq!(row.message_id(), Some("<latest@x>"));
    assert_eq!(
        db.thread("a").unwrap().unwrap().message_id(),
        Some("<latest@x>")
    );
    // Once read, the latest message's own header.
    let mut message = fake.thread("a").unwrap().remove(0);
    message.message_id = "<read@x>".into();
    assert!(db.keep_thread("a", vec![message]).unwrap());
    let row = db.page(View::Inbox, None, None, 10).unwrap().rows.remove(0);
    assert_eq!(row.message_id(), Some("<read@x>"));
    remove_db(&db);
}

#[test]
fn a_row_keeps_who_it_can_name_until_the_thread_changes() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    let person = |name: &str, address: &str| crate::mail::Person {
        name: name.into(),
        address: address.into(),
    };
    fake.threads.lock().unwrap()[0].people = vec![crate::mail::Met {
        from: person("Ana", "ana@x.test"),
        to: vec![person("Ben", "ben@x.test")],
        ..Default::default()
    }];
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let row = db.page(View::Inbox, None, None, 10).unwrap().rows.remove(0);
    assert_eq!(row.cast.senders, vec![person("Ana", "ana@x.test")]);
    assert_eq!(row.cast.recipients, vec![person("Ben", "ben@x.test")]);
    // Listed again without its people (a summary made from what was kept): they stay.
    fake.threads.lock().unwrap()[0].people.clear();
    changed(&fake, &["a"]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    let row = db.page(View::Inbox, None, None, 10).unwrap().rows.remove(0);
    assert_eq!(row.cast.senders, vec![person("Ana", "ana@x.test")]);
    remove_db(&db);
}

#[test]
fn reading_a_stored_row_preserves_all_message_ids_with_latest_last() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    fake.threads.lock().unwrap()[0].message_ids =
        vec!["<first@x>".into(), "<second@x>".into(), "<latest@x>".into()];
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();

    let row = db.page(View::Inbox, None, None, 10).unwrap().rows.remove(0);
    assert_eq!(row.latest_message_id.as_deref(), Some("<latest@x>"));
    assert_eq!(row.message_ids.len(), 3);
    assert!(row.message_ids.contains(&"<first@x>".to_string()));
    assert!(row.message_ids.contains(&"<second@x>".to_string()));
    assert_eq!(
        row.message_ids.last().map(String::as_str),
        Some("<latest@x>")
    );

    let single = db.thread("a").unwrap().unwrap();
    assert_eq!(single.message_ids.len(), 3);
    assert_eq!(
        single.message_ids.last().map(String::as_str),
        Some("<latest@x>")
    );

    // Loading messages keeps the additional header message_id too.
    let mut message = fake.thread("a").unwrap().remove(0);
    message.message_id = "<loaded@x>".into();
    assert!(db.keep_thread("a", vec![message]).unwrap());
    let loaded = db.page(View::Inbox, None, None, 10).unwrap().rows.remove(0);
    assert!(loaded.message_ids.contains(&"<first@x>".to_string()));
    assert!(loaded.message_ids.contains(&"<second@x>".to_string()));
    assert!(loaded.message_ids.contains(&"<loaded@x>".to_string()));
    assert_eq!(
        loaded.message_ids.last().map(String::as_str),
        Some("<latest@x>")
    );
    remove_db(&db);
}
