use std::collections::HashSet;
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
}

#[test]
fn bounded_history_resumes_without_exhausting_or_truncating_the_mailbox() {
    let db = MailStore::temp();
    let fake = inbox(850);
    let run = |target| {
        let pace = Pace {
            pause: Duration::ZERO,
            longest_wait: Duration::from_millis(5),
        };
        let job = Backfill::start_limited(fake.clone(), db.clone(), pace, true, target);
        let deadline = Instant::now() + Duration::from_secs(10);
        while job.progress().running && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let done = job.progress();
        assert!(done.done && !done.running, "{done:?}");
        done.threads
    };
    fake.offline.store(true, Ordering::SeqCst);
    assert_eq!(run(SyncLimit::OnDemand), 0);
    fake.offline.store(false, Ordering::SeqCst);
    assert_eq!(run(SyncLimit::Recent500), 500);
    assert!(!backfill_progress(&db).unwrap().done);
    fake.offline.store(true, Ordering::SeqCst);
    assert_eq!(run(SyncLimit::Recent500), 500);
    fake.offline.store(false, Ordering::SeqCst);
    let first = page(&*fake, &db, View::AllMail, None, None, 500).unwrap();
    let next = page(
        &*fake,
        &db,
        View::AllMail,
        None,
        first.cursor.as_deref(),
        50,
    )
    .unwrap();
    assert_eq!(next.rows[0].id.as_deref(), Some("t500"));
    assert_eq!(run(SyncLimit::Recent2000), 850);
    assert!(backfill_progress(&db).unwrap().listed);
    assert_eq!(db.counts().unwrap(), (850, 0));
    assert_eq!(run(SyncLimit::OnDemand), 850);
    assert_eq!(db.counts().unwrap().0, 850);
    db.set_window_soon(Window::SixMonths);
    db.set_window_soon(Window::ThreeMonths);
    assert_eq!(db.window().unwrap(), Window::ThreeMonths);
    remove_db(&db);
}

#[test]
fn bounded_history_stops_at_an_earlier_date() {
    let db = MailStore::temp();
    let fake = fake_with(&[("new", &["INBOX"], 0), ("old", &["INBOX"], -200 * DAY)]);
    db.set_window_soon(Window::ThreeMonths);
    let job = Backfill::start_limited(
        fake,
        db.clone(),
        Pace::default(),
        true,
        SyncLimit::Recent500,
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while job.progress().running && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(job.progress().done);
    assert_eq!(job.progress().threads, 1);
    assert_eq!(
        ids(&db.page(View::AllMail, None, None, 50).unwrap().rows),
        ["new"]
    );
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
fn short_windows_trim_local_history_and_reclaim_space_when_idle() {
    let db = MailStore::temp();
    let fake = Fake::new("me@example.com");
    let now = now_ms();
    for (id, age) in [("today", 0), ("recent", 2), ("older", 10), ("old", 40)] {
        fake.add(Fake::thread(id, &["INBOX"], now - age * DAY));
    }
    fake.add(Fake::thread("draft", &["DRAFT"], now - 60 * DAY));
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    page(&*fake, &db, View::Drafts, None, None, 10).unwrap();
    db.keep_thread("old", fake.thread("old").unwrap()).unwrap();
    db.keep_thread("draft", fake.thread("draft").unwrap())
        .unwrap();
    db.write(|tx| {
        tx.execute(
            "UPDATE contents SET html = ?1 WHERE thread IN
             (SELECT rowid FROM threads WHERE labels LIKE '%INBOX%')",
            params!["x".repeat(4 * 1024 * 1024)],
        )?;
        Ok(())
    })
    .unwrap();
    let filled = bytes_on_disk(&db);
    assert!(filled > 4 * 1024 * 1024);
    for (window, days, threads) in [
        (Window::ThirtyDays, 30, 4),
        (Window::SevenDays, 7, 3),
        (Window::OneDay, 1, 2),
    ] {
        assert_eq!(window.cutoff_ms(now), Some(now - days * DAY));
        db.set_window_soon(window);
        assert_eq!(db.counts().unwrap(), (threads, 1));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while bytes_on_disk(&db) >= filled / 4 {
        assert!(
            Instant::now() < deadline,
            "cache never shrank after the writer went idle"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(db.thread("draft").unwrap().unwrap().loaded);
    assert!(db.thread("today").unwrap().is_some());
    assert_eq!(ids(&db.typed("Body", 10).unwrap()), ["draft"]);
    let online = page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert_eq!(ids(&online.rows), ["today", "recent", "older", "old"]);
    assert_eq!(db.counts().unwrap(), (2, 1));
    remove_db(&db);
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
    let ids: Vec<String> = ["t1", "t2", "elsewhere"].map(String::from).to_vec();
    let flags = attachment_flags(&*fake, Some(&db), View::Inbox, None, &ids, now_ms()).unwrap();
    assert_eq!(flags, [Some(false), None, None]);
    let kept = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(
        kept.rows
            .iter()
            .map(|r| r.has_attachments)
            .collect::<Vec<_>>(),
        [Some(true), Some(false), None]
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
        old.execute_batch("ALTER TABLE threads DROP COLUMN attachments;")
            .unwrap();
        let version: i32 = old
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 2);
    }
    let db = MailStore::open_at(&path, key).unwrap();
    let kept = db.page(View::Inbox, None, None, 10).unwrap();
    assert_eq!(kept.rows.len(), 3, "nothing kept is lost");
    assert!(kept.rows.iter().all(|r| r.has_attachments.is_none()));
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

#[test]
fn cache_budget_choices_persist_and_keep_legacy_callers_opted_out() {
    assert_eq!(CacheBudget::default(), CacheBudget::Mb500);
    assert_eq!(
        CacheBudget::ALL.map(CacheBudget::bytes),
        [
            Some(100 << 20),
            Some(500 << 20),
            Some(1 << 30),
            Some(5 << 30),
            None
        ]
    );
    let db = MailStore::temp();
    assert!(!db.read(budget::configured).unwrap());
    db.set_budget_soon(CacheBudget::Mb100);
    assert_eq!(db.budget().unwrap(), CacheBudget::Mb100);
    db.set_budget(CacheBudget::Unlimited).unwrap();
    db.clear_soon();
    assert_eq!(db.budget().unwrap(), CacheBudget::Unlimited);
    let path = db.path().to_path_buf();
    let key = db.key.clone();
    db.close();
    let reopened = MailStore::open_at(&path, key).unwrap();
    assert_eq!(reopened.budget().unwrap(), CacheBudget::Unlimited);
    remove_db(&reopened);
}

#[test]
fn total_budget_evicts_bodies_before_rows_and_repairs_search() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1000), ("b", &["INBOX"], 2000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    for id in ["a", "b"] {
        db.keep_thread(id, fake.thread(id).unwrap()).unwrap();
        let mut row = db.thread(id).unwrap().unwrap();
        row.html = Some("x".repeat(512 * 1024));
        db.keep_content(&row).unwrap();
    }
    db.write(|tx| {
        tx.execute("UPDATE contents SET opened_ms=CASE thread WHEN (SELECT rowid FROM threads WHERE id='a') THEN 1 ELSE 2 END", [])?;
        budget::enforce(tx, 800 * 1024)
    }).unwrap();
    assert_eq!(db.counts().unwrap(), (2, 1));
    assert!(!db.thread("a").unwrap().unwrap().loaded);
    assert!(db.thread("b").unwrap().unwrap().loaded);
    assert!(!db.budget_full().unwrap());
    assert_eq!(db.typed("Body", 10).unwrap().len(), 1);
    remove_db(&db);
}

#[test]
fn summary_eviction_preserves_history_drafts_pending_work_and_server_paging() {
    let db = MailStore::temp();
    let fake = fake_with(&[
        ("a", &["INBOX"], 1000),
        ("pending", &["INBOX"], 2000),
        ("draft", &["DRAFT"], 3000),
    ]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    page(&*fake, &db, View::Drafts, None, None, 10).unwrap();
    db.relabel("pending", &["STARRED"], &[]).unwrap();
    let history = db.history().unwrap();
    db.write(|tx| {
        add_mailbox(tx, "unlisted", View::Label(0), Some("unlisted"))?;
        budget::enforce(tx, 0)?;
        assert!(mailbox(tx, "unlisted")?.unwrap().edge.is_none());
        Ok(())
    })
    .unwrap();
    assert!(db.thread("a").unwrap().is_none());
    assert!(db.thread("pending").unwrap().unwrap().starred);
    assert!(db.thread("draft").unwrap().is_some());
    assert_eq!(db.history().unwrap(), history);
    assert!(db.budget_full().unwrap());
    let cached = db.page(View::Inbox, None, None, 10).unwrap();
    assert!(!cached.end);
    let online = page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert!(ids(&online.rows).contains(&"a".into()));
    db.set_budget(CacheBudget::Unlimited).unwrap();
    assert!(!db.budget_full().unwrap());
    remove_db(&db);
}

#[test]
fn configured_budget_automatically_checks_actual_database_pages_on_writes() {
    let db = MailStore::temp();
    let fake = fake_with(&[("a", &["INBOX"], 1000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    db.set_budget(CacheBudget::Mb100).unwrap();
    db.write(|tx| {
        tx.execute(
            "INSERT INTO contents (thread,snippet,message_count,data,bytes,opened_ms)
                    SELECT rowid,snippet,message_count,zeroblob(?1),?1,1 FROM threads",
            [101_i64 << 20],
        )?;
        Ok(())
    })
    .unwrap();
    assert_eq!(db.counts().unwrap(), (1, 0));
    assert!(!db.budget_full().unwrap());
    remove_db(&db);
}

#[test]
fn budget_stops_backfill_without_blocking_older_pages() {
    let db = MailStore::temp();
    let fake = inbox(131);
    let first = page(&*fake, &db, View::Inbox, None, None, 30).unwrap();
    db.write(|tx| set_value(tx, "cache_budget_full", &true))
        .unwrap();
    assert_eq!(backfill_step(&*fake, &db).unwrap(), Step::Done);
    let mut rows = first.rows;
    let mut cursor = first.cursor;
    while let Some(at) = cursor {
        let next = page(&*fake, &db, View::Inbox, None, Some(&at), 30).unwrap();
        rows.extend(next.rows);
        assert!(rows.len() <= 131);
        cursor = next.cursor;
    }
    assert_eq!(
        ids(&rows),
        (0..131).map(|i| format!("t{i}")).collect::<Vec<_>>()
    );
    assert_eq!(
        db.page(View::Inbox, None, None, 500).unwrap().rows.len(),
        50
    );
    db.set_budget(CacheBudget::Gb1).unwrap();
    assert!(!db.budget_full().unwrap());
    assert_eq!(backfill_step(&*fake, &db).unwrap(), Step::More);
    remove_db(&db);
}

#[test]
fn budget_resumes_after_a_large_reduction_in_usage() {
    let db = MailStore::temp();
    db.set_budget(CacheBudget::Mb100).unwrap();
    db.write(|tx| set_value(tx, "cache_budget_full", &true))
        .unwrap();
    assert!(!db.budget_full().unwrap());
    remove_db(&db);
}

#[test]
fn preview_reads_committed_summaries_while_a_writer_is_busy() {
    use std::sync::mpsc::channel;
    let db = MailStore::temp();
    let fake = inbox(5);
    page(&*fake, &db, View::Inbox, None, None, 5).unwrap();
    db.keep_thread("t0", fake.thread("t0").unwrap()).unwrap();
    let full = db.page(View::Inbox, None, None, 3).unwrap();
    assert!(full.rows[0].loaded);
    db.relabel_soon("t0", vec!["STARRED".into()], vec![]);
    let (started, ready) = channel();
    let (release, wait) = channel();
    db.write_soon(move |_| {
        started.send(()).unwrap();
        wait.recv_timeout(std::time::Duration::from_secs(8))?;
        Ok(())
    });
    ready.recv().unwrap();
    let preview = db.preview_page(View::Inbox, None, None, 3).unwrap();
    release.send(()).unwrap();
    assert_eq!(ids(&full.rows), ids(&preview.rows));
    assert_eq!(full.cursor, preview.cursor);
    assert!(!preview.rows[0].loaded);
    assert!(preview.rows[0].starred);
    let listed = summary_page(&*fake, &db, View::Inbox, None, None, 3).unwrap();
    assert_eq!(ids(&listed.rows), ids(&preview.rows));
    assert!(!listed.rows[0].loaded);
    assert!(db.thread("t0").unwrap().unwrap().loaded);
    remove_db(&db);
}

#[test]
#[ignore = "local encrypted mailbox benchmark"]
fn benchmark_cached_pages() {
    let db = MailStore::temp();
    let fake = inbox(500);
    for _ in 0..2 {
        page(&*fake, &db, View::Inbox, None, None, 500).unwrap();
    }
    for n in 0..500 {
        let id = format!("t{n}");
        db.keep_thread(&id, fake.thread(&id).unwrap()).unwrap();
        let mut row = db.thread(&id).unwrap().unwrap();
        row.html = Some("x".repeat(32 * 1024));
        db.keep_content(&row).unwrap();
    }
    for count in [30, 500] {
        let full = db.page(View::Inbox, None, None, count).unwrap();
        assert_eq!(full.rows.len(), count);
        assert!(full.rows.iter().all(|r| r.loaded));
        for mode in ["full", "preview"] {
            let mut times = Vec::new();
            for _ in 0..40 {
                let start = std::time::Instant::now();
                let result = if mode == "preview" {
                    db.preview_page(View::Inbox, None, None, count)
                } else {
                    db.page(View::Inbox, None, None, count)
                }
                .unwrap();
                times.push(start.elapsed());
                assert_eq!(ids(&result.rows), ids(&full.rows));
                assert_eq!(full.cursor, result.cursor);
            }
            times.sort();
            eprintln!(
                "cached {count} {mode}: p50={:?} p95={:?}",
                times[19], times[37]
            );
        }
    }
    remove_db(&db);
}

#[test]
fn preview_honours_a_local_move_before_reopening_the_folder() {
    let db = MailStore::temp();
    let fake = inbox(3);
    page(&*fake, &db, View::Inbox, None, None, 3).unwrap();
    db.relabel_soon("t0", Vec::new(), vec!["INBOX".to_string()]);
    let rows = db.preview_page(View::Inbox, None, None, 3).unwrap().rows;
    assert_eq!(ids(&rows), ["t1", "t2"]);
    remove_db(&db);
}

fn written(db: &MailStore) -> u64 {
    locked(&db.tickets.counts).0
}

/// Threads at `at`, kept directly (as an older version, or time passing, leaves them).
fn keep_rows(db: &MailStore, rows: Vec<Summary>) {
    db.write(move |tx| {
        for summary in &rows {
            put_thread(tx, summary, None)?;
        }
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_quiet_sync_prunes_once_an_hour_and_writes_nothing_between() {
    let db = MailStore::temp();
    let now = now_ms();
    db.set_window(Window::Everything).unwrap();
    let fake = fake_with(&[("a", &["INBOX"], 1_000)]);
    page(&*fake, &db, View::Inbox, None, None, 10).unwrap();
    assert!(db.thread("a").unwrap().is_some());
    // `set_window` just applied it: syncs within the hour prune nothing.
    sync(&*fake, &db, &[]).unwrap();
    db.prune().unwrap();
    assert_eq!(
        db.thread("a").unwrap().map(|r| r.id),
        Some(Some("a".into()))
    );
    let before = written(&db);
    db.prune().unwrap();
    db.prune().unwrap();
    assert_eq!(written(&db), before);
    // Rows that aged past the window meanwhile wait for the next due prune.
    keep_rows(&db, vec![Fake::thread("aged", &["INBOX"], now - 400 * DAY)]);
    db.write(|tx| set_value(tx, WINDOW, &Window::OneYear))
        .unwrap();
    // A changed window is due at once.
    db.prune().unwrap();
    assert!(db.thread("aged").unwrap().is_none());
    keep_rows(
        &db,
        vec![Fake::thread("aged2", &["INBOX"], now - 400 * DAY)],
    );
    db.prune().unwrap();
    assert!(db.thread("aged2").unwrap().is_some(), "not due yet");
    locked(&db.maintenance).window = Some((Instant::now() - PRUNE_EVERY, Window::OneYear));
    db.prune().unwrap();
    assert!(db.thread("aged2").unwrap().is_none());
    // Due, but nothing past the window: one batch that finds nothing, and the mailboxes
    // keep where they were (no listing again for nothing).
    let edges = |db: &MailStore| {
        db.read(|db| {
            let mut s = db.prepare("SELECT name, edge_ms, next_page, complete FROM mailboxes")?;
            let rows = s
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, bool>(3)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .unwrap()
    };
    let kept = edges(&db);
    locked(&db.maintenance).window = None;
    let before = written(&db);
    db.prune().unwrap();
    assert_eq!(written(&db), before + 1);
    assert_eq!(edges(&db), kept);
    assert!(db.thread("a").unwrap().is_some());
    remove_db(&db);
}

#[test]
fn expiry_goes_in_batches_oldest_first_and_never_takes_drafts() {
    let db = MailStore::temp();
    db.set_window(Window::Everything).unwrap();
    let now = now_ms();
    let mut rows: Vec<Summary> = (0..(PRUNE_BATCH * 2 + 20))
        .map(|n| Fake::thread(&format!("old{n}"), &["INBOX"], now - 400 * DAY - n * 1_000))
        .collect();
    rows.push(Fake::thread("draft", &["DRAFT"], now - 800 * DAY));
    rows.push(Fake::thread("new", &["INBOX"], now));
    keep_rows(&db, rows);
    db.write(|tx| set_value(tx, WINDOW, &Window::OneYear))
        .unwrap();
    let before = written(&db);
    db.prune().unwrap();
    // Three batches (500, 500, 20), each its own transaction; `listed` was held to its
    // size by `set_window` and is not due.
    assert_eq!(written(&db) - before, 3);
    assert_eq!(db.counts().unwrap().0, 2);
    assert!(db.thread("draft").unwrap().is_some());
    assert!(db.thread("new").unwrap().is_some());
    remove_db(&db);
}

#[test]
fn listed_rows_are_held_to_size_once_enough_came() {
    let db = MailStore::temp();
    db.set_window(Window::Everything).unwrap();
    db.prune().unwrap();
    let before = written(&db);
    let now = now_ms();
    let rows: Vec<_> = (0..(LISTED_SLACK - 1))
        .map(|n| {
            let id = format!("l{n}");
            (
                id.clone(),
                false,
                "v1".to_string(),
                Fake::thread(&id, &["INBOX"], now),
            )
        })
        .collect();
    db.keep_listed_soon(rows);
    db.prune().unwrap();
    // The rows' own write; no prune.
    assert_eq!(written(&db) - before, 1);
    db.keep_listed_soon(vec![(
        "last".into(),
        false,
        "v1".into(),
        Fake::thread("last", &["INBOX"], now),
    )]);
    db.prune().unwrap();
    assert_eq!(written(&db) - before, 3);
    assert_eq!(locked(&db.maintenance).listed, Some(0));
    remove_db(&db);
}

fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < deadline, "never: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn quick() -> Pace {
    Pace {
        pause: Duration::from_millis(1),
        longest_wait: Duration::from_millis(5),
    }
}

#[test]
fn the_fill_waits_for_foreground_requests_then_goes_on() {
    let db = MailStore::temp();
    db.set_window(Window::Everything).unwrap();
    let fake = inbox(120);
    let held = foreground();
    let nested = foreground();
    let job = Backfill::start(fake.clone(), db.clone(), quick());
    wait_until("held", || {
        job.progress().waiting == Some(Waiting::Foreground)
    });
    drop(nested);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(job.progress().waiting, Some(Waiting::Foreground));
    assert_eq!(db.counts().unwrap(), (0, 0));
    drop(held);
    wait_until("done", || !job.progress().running);
    let done = job.progress();
    assert!(done.done && done.waiting.is_none(), "{done:?}");
    assert_eq!(db.counts().unwrap(), (120, 120));
    remove_db(&db);
}

#[test]
fn the_fill_waits_while_the_user_is_active_or_the_device_constrained() {
    let db = MailStore::temp();
    db.set_window(Window::Everything).unwrap();
    let fake = inbox(120);
    let job = Backfill::start(fake.clone(), db.clone(), quick());
    job.pause();
    wait_until("paused", || job.progress().waiting == Some(Waiting::Paused));
    assert!(job.progress().paused);
    let kept = db.counts().unwrap();
    job.set_conditions(Conditions {
        network_constrained: true,
        ..Conditions::default()
    });
    job.resume();
    wait_until("network", || {
        job.progress().waiting == Some(Waiting::Network)
    });
    job.set_conditions(Conditions {
        power_constrained: true,
        ..Conditions::default()
    });
    wait_until("power", || job.progress().waiting == Some(Waiting::Power));
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(db.counts().unwrap(), kept);
    // Constraints gone, the user still at it: a few seconds' grace from the last input.
    job.user_active();
    job.set_conditions(Conditions::default());
    wait_until("active", || {
        job.progress().waiting == Some(Waiting::UserActive)
    });
    assert_eq!(db.counts().unwrap(), kept);
    let started = Instant::now();
    wait_until("done", || !job.progress().running);
    assert!(started.elapsed() >= pacing::ACTIVITY_GRACE / 2);
    assert!(job.progress().done);
    assert_eq!(db.counts().unwrap(), (120, 120));
    remove_db(&db);
}

mod scale;
