use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::fake::{self, CONTENT, Fake, HOST, ME, Trouble, message};
use super::mapping::Mailboxes;
use super::*;
use crate::fetching::serve::{self, Reply};
use crate::mail::{Bin, Change, DraftGone, HistoryExpired, Outgoing, Provider, ReplyTo};

fn names(calls: &Value) -> Vec<String> {
    calls
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c[0].as_str().unwrap().to_string())
        .collect()
}

/// A mailbox of three conversations: Ana's of two messages (the reply the newest of all),
/// Ben's, and Cleo's, read.
fn three_threads(fake: &Fake) -> (String, String, String) {
    let ana = fake.deliver(
        &message(
            "a1@x.test",
            "Ana <ana@x.test>",
            ME,
            "Lunch",
            "",
            "Shall we?",
        ),
        "inbox",
        &[],
        1_000,
    );
    fake.deliver(
        &message(
            "b1@x.test",
            "Ben <ben@x.test>",
            ME,
            "Invoice",
            "",
            "Attached.",
        ),
        "inbox",
        &[],
        2_000,
    );
    fake.deliver(
        &message(
            "c1@x.test",
            "Cleo <cleo@x.test>",
            ME,
            "Hello",
            "",
            "Hi there",
        ),
        "inbox",
        &["$seen"],
        3_000,
    );
    fake.deliver(
        &message(
            "a2@x.test",
            "Ana <ana@x.test>",
            ME,
            "Re: Lunch",
            "In-Reply-To: <a1@x.test>\r\nReferences: <a1@x.test>\r\n",
            "Noon?",
        ),
        "inbox",
        &[],
        4_000,
    );
    let model = fake.model();
    let thread = |id: &str| model.emails[id].thread.clone();
    let ana = thread(&ana);
    let ben = model
        .emails
        .values()
        .find(|m| m.message_id.contains("b1@"))
        .unwrap()
        .thread
        .clone();
    let cleo = model
        .emails
        .values()
        .find(|m| m.message_id.contains("c1@"))
        .unwrap()
        .thread
        .clone();
    (ana, ben, cleo)
}

fn mailboxes_of(fake: &Fake, thread: &str) -> Vec<Vec<String>> {
    let model = fake.model();
    let name = |id: &String| {
        model
            .mailboxes
            .iter()
            .find(|b| &b.id == id)
            .map(|b| b.name.clone())
            .unwrap_or_default()
    };
    model
        .emails
        .values()
        .filter(|m| m.thread == thread)
        .map(|m| m.mailboxes.iter().map(name).collect())
        .collect()
}

fn keywords_of(fake: &Fake, thread: &str) -> Vec<Vec<String>> {
    fake.model()
        .emails
        .values()
        .filter(|m| m.thread == thread)
        .map(|m| m.keywords.iter().cloned().collect())
        .collect()
}

// ------------------------------------------------------------------ session

#[test]
fn the_session_is_read_with_its_limits_and_every_url_must_be_https() {
    let good = json!({
        "capabilities": { CORE: { "maxObjectsInGet": 100, "maxCallsInRequest": 7 }, MAIL: {} },
        "accounts": { "u1": { "accountCapabilities": { MAIL: { "maxMailboxesPerEmail": 1 } } } },
        "primaryAccounts": { MAIL: "u1" },
        "username": "a@b.test",
        "apiUrl": "https://api.b.test/jmap/api/",
        "downloadUrl": "https://files.b.test/d/{accountId}/{blobId}/{name}?type={type}",
        "uploadUrl": "https://api.b.test/u/{accountId}/",
        "state": "x",
    });
    let session = parse_session(&good).unwrap();
    assert_eq!(session.account_id, "u1");
    assert_eq!(session.limits.get, 100);
    assert_eq!(session.limits.calls, 7);
    assert_eq!(session.limits.concurrent, 1);
    for (advertised, cap) in [(0, 1), (2, 2), (4, 4), (32, 4)] {
        let mut value = good.clone();
        value["capabilities"][CORE]["maxConcurrentRequests"] = json!(advertised);
        assert_eq!(parse_session(&value).unwrap().limits.concurrent, cap);
    }
    assert_eq!(session.max_mailboxes, Some(1));
    assert!(!session.can_send);
    assert!(session.event_source_url.is_none());
    for (field, url) in [
        ("apiUrl", "http://api.b.test/jmap/api/"),
        ("downloadUrl", "https://user:pw@files.b.test/{blobId}"),
        ("uploadUrl", "ftp://api.b.test/u/"),
        ("eventSourceUrl", "http://api.b.test/events"),
    ] {
        let mut bad = good.clone();
        bad[field] = json!(url);
        assert!(parse_session(&bad).is_err(), "{field}: {url}");
    }
    let mut no_mail = good.clone();
    no_mail["capabilities"] = json!({ CORE: {} });
    assert!(parse_session(&no_mail).is_err());
    let mut bad_id = good.clone();
    bad_id["primaryAccounts"][MAIL] = json!("../x");
    assert!(parse_session(&bad_id).is_err());
}

#[test]
fn websocket_push_requires_a_secure_api_peer_and_explicit_support() {
    let mut value = json!({
        "capabilities": {CORE: {}, MAIL: {}}, "primaryAccounts": {MAIL: "u1"},
        "apiUrl": "https://api.test/jmap", "downloadUrl": "https://api.test/d",
        "uploadUrl": "https://api.test/u", "eventSourceUrl": "https://api.test/events"
    });
    for (url, push, allowed) in [
        ("wss://api.test/ws", true, true),
        ("wss://api.test/ws", false, false),
        ("ws://api.test/ws", true, false),
        ("wss://api.test:8000/ws", true, false),
        ("wss://elsewhere.test/ws", true, false),
        ("wss://user@api.test/ws", true, false),
        ("wss://api.test/ws#fragment", true, false),
    ] {
        value["capabilities"]["urn:ietf:params:jmap:websocket"] =
            json!({"url": url, "supportsPush": push});
        let session = parse_session(&value).unwrap();
        assert_eq!(session.web_socket_url.as_deref(), allowed.then_some(url));
        assert!(session.event_source_url.is_some());
    }
}

#[test]
fn template_values_are_percent_encoded() {
    assert_eq!(
        expand(
            "https://h/d/{accountId}/{blobId}/{name}?type={type}",
            &[
                ("accountId", "u1"),
                ("blobId", "B-1"),
                ("name", "a b/c.eml"),
                ("type", "message/rfc822"),
            ]
        ),
        "https://h/d/u1/B-1/a%20b%2Fc.eml?type=message%2Frfc822"
    );
}

#[test]
fn ids_handed_back_are_checked() {
    assert!(is_id("M12") && is_id("P-F_2"));
    for bad in ["", "a/b", "a b", "../x", "#m", &"x".repeat(256)] {
        assert!(!is_id(bad), "{bad}");
    }
    let fake = Fake::start();
    let client = fake.client();
    assert!(client.thread("../etc").is_err());
    assert!(client.summary("a\"b", false).is_err());
    // A thread's id may be more than that, but never spaces or control characters.
    assert!(is_thread_id("T4.1765@mail.x.test") && is_thread_id("a/b+$c"));
    for bad in ["", "a b", "a\nb", "é", &"x".repeat(256)] {
        assert!(!is_thread_id(bad), "{bad}");
        assert!(client.summary(bad, false).is_err(), "{bad}");
    }
    // A blob's id may hold a `~` too (as Mailflare's do), and nothing else.
    assert!(is_blob_id("msg~M12") && is_blob_id("up~P-F_2") && !is_id("msg~M12"));
    for bad in [
        "",
        ".",
        "..",
        "a/b",
        "a b",
        "a\nb",
        "a.b",
        "%2e",
        "é",
        &"x".repeat(256),
    ] {
        assert!(!is_blob_id(bad), "{bad}");
        assert!(
            client
                .download_blob(bad, "m.eml", "message/rfc822")
                .is_err(),
            "{bad}"
        );
    }
}

#[test]
fn blobs_named_as_mailflare_names_them_are_read_and_uploaded() {
    // Mailflare's blob ids are a kind, a tilde and an id: `msg~…` and `up~…`.
    let fake = Fake::start();
    fake.model().mailflare_blobs = true;
    let (ana, _, _) = three_threads(&fake);
    let client = fake.client();
    assert_eq!(client.thread(&ana).unwrap().len(), 2);
    assert!(
        fake.model()
            .asked
            .iter()
            .any(|(_, _, path)| path.starts_with("/jmap/download/") && path.contains("/msg~"))
    );
    let draft = client
        .save_draft(None, &outgoing("ana@x.test", "Plan"))
        .unwrap();
    assert!(fake.model().emails[&draft.id].blob.starts_with("up~"));
    assert_eq!(client.draft(&draft.id).unwrap().subject, "Plan");
}

#[test]
fn threads_named_after_a_message_id_are_listed_synced_read_and_changed() {
    // As Mailflare names them: after the thread's first Message-ID.
    let fake = Fake::start();
    let (ana, ben, _) = three_threads(&fake);
    let named = |thread: &str| format!("{thread}.1765@mail.x.test");
    for mail in fake.model().emails.values_mut() {
        mail.thread = named(&mail.thread);
    }
    let (ana, ben) = (named(&ana), named(&ben));
    let client = fake.client();
    let (_, point) = client.profile().unwrap();
    let (rows, _) = client.threads_page(View::Inbox, None, 10, None).unwrap();
    assert!(rows.iter().any(|row| row.id == ana));

    // A reply, then what a sync reads: the changed threads' rows.
    let reply = fake.deliver(
        &message(
            "a3@x.test",
            "Ana <ana@x.test>",
            ME,
            "Re: Lunch",
            "In-Reply-To: <a1@x.test>\r\nReferences: <a1@x.test>\r\n",
            "Done.",
        ),
        "inbox",
        &[],
        5_000,
    );
    assert_eq!(fake.model().emails[&reply].thread, ana);
    let changes = client.history(&point).unwrap();
    assert!(changes.threads.contains(&ana), "{:?}", changes.threads);
    let found = client.summaries(&changes.threads, false).unwrap();
    assert!(found.iter().flatten().any(|row| row.id == ana));
    assert_eq!(client.thread(&ana).unwrap().len(), 3);
    let results = client.change_many(std::slice::from_ref(&ben), Change::Trash);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
}

#[test]
fn a_token_is_one_line_of_plain_characters() {
    assert_eq!(clean_token("  fmu1-abc  \n").unwrap(), "fmu1-abc");
    assert!(clean_token("   ").is_err());
    assert!(clean_token("a\r\nX-Evil: 1").is_err());
    assert!(clean_token(&"a".repeat(5000)).is_err());
}

#[test]
fn a_refused_token_signs_its_account_out() {
    let fake = Fake::start();
    let client = fake.client_with("wrong");
    let error = client.profile().unwrap_err();
    let signed_out = error.downcast_ref::<crate::mail::SignedOut>().unwrap();
    assert_eq!(signed_out.account, "a1");
    // Not sent again on the next look: servers lock an account that keeps failing.
    assert!(client.refusals.holding());
    assert!(client.profile().unwrap_err().is::<crate::mail::SignedOut>());
}

#[test]
fn the_token_goes_only_to_the_session_and_its_urls() {
    let fake = Fake::start();
    three_threads(&fake);
    let client = fake.client();
    let (rows, _) = client.threads_page(View::Inbox, None, 10, None).unwrap();
    client.thread(&rows[0].id).unwrap();
    let asked = fake.model().asked.clone();
    assert!(
        asked
            .iter()
            .all(|(_, host, _)| host == HOST || host == CONTENT)
    );
    assert!(
        asked
            .iter()
            .any(|(_, host, path)| host == CONTENT && path.starts_with("/jmap/download/"))
    );
}

// ------------------------------------------------------------------ mapping

fn boxes(list: Value) -> Mailboxes {
    Mailboxes::from_answer(&json!({ "list": list }))
}

#[test]
fn a_mailbox_chosen_in_settings_takes_its_role_from_the_servers() {
    let mut chosen = crate::settings::Mailboxes::default();
    chosen.set(crate::mail::Role::Archive, Some("jmap-old"));
    chosen.set(crate::mail::Role::Trash, Some("jmap-missing"));
    let mut mailboxes = boxes(json!([
        { "id": "i", "name": "Inbox", "role": "inbox" },
        { "id": "a", "name": "Archive", "role": "archive" },
        { "id": "t", "name": "Trash", "role": "trash" },
        { "id": "old", "name": "Old mail" },
    ]));
    mailboxes.choose(&chosen);
    assert_eq!(mailboxes.label_of("old").as_deref(), Some("ARCHIVE"));
    assert_eq!(mailboxes.label_of("a").as_deref(), Some("jmap-a"));
    // One not there leaves the server's.
    assert_eq!(mailboxes.mailbox_of("TRASH"), Some("t"));
    let roles = mailboxes.role_folders();
    let archive = roles.iter().find(|(r, _)| *r == crate::mail::Role::Archive);
    let archive = archive.map(|(_, l)| (l.id.as_str(), l.name.as_str()));
    assert_eq!(archive, Some(("jmap-old", "Old mail")));
}

#[test]
fn a_mailbox_with_a_role_of_the_servers_is_never_chosen_as_trash() {
    let mut chosen = crate::settings::Mailboxes::default();
    chosen.set(crate::mail::Role::Archive, Some("jmap-old"));
    chosen.set(crate::mail::Role::Trash, Some("jmap-a"));
    let mut mailboxes = boxes(json!([
        { "id": "i", "name": "Inbox", "role": "inbox" },
        { "id": "a", "name": "Archive", "role": "archive" },
        { "id": "t", "name": "Trash", "role": "trash" },
        { "id": "old", "name": "Old mail" },
    ]));
    mailboxes.choose(&chosen);
    assert_eq!(mailboxes.label_of("old").as_deref(), Some("ARCHIVE"));
    // The server's Archive is a label now, and Empty Trash never empties it.
    assert_eq!(mailboxes.mailbox_of("TRASH"), Some("t"));
}

#[test]
fn roles_are_system_labels_and_other_mailboxes_labels() {
    let mailboxes = boxes(json!([
        { "id": "i", "name": "Inbox", "role": "inbox" },
        { "id": "a", "name": "Archive", "role": "archive" },
        { "id": "s", "name": "Sent", "role": "sent" },
        { "id": "j", "name": "Spam", "role": "junk" },
        { "id": "sch", "name": "Scheduled", "role": "scheduled" },
        { "id": "w", "name": "Work" },
        { "id": "c", "name": "Clients", "parentId": "w" },
    ]));
    assert_eq!(mailboxes.label_of("i").as_deref(), Some("INBOX"));
    assert_eq!(mailboxes.label_of("j").as_deref(), Some("SPAM"));
    assert_eq!(mailboxes.label_of("a").as_deref(), Some("ARCHIVE"));
    assert_eq!(mailboxes.label_of("sch"), None);
    assert_eq!(mailboxes.hidden(), ["sch"]);
    assert_eq!(mailboxes.label_of("c").as_deref(), Some("jmap-c"));
    assert_eq!(mailboxes.mailbox_of("jmap-c"), Some("c"));
    assert_eq!(
        mailboxes.mailbox_of("jmap-i"),
        None,
        "a role is not a label"
    );
    assert_eq!(mailboxes.mailbox_of("TRASH"), None, "no Trash here");
    let labels: Vec<(String, String)> = mailboxes
        .labels()
        .into_iter()
        .map(|l| (l.id, l.name))
        .collect();
    assert_eq!(
        labels,
        [
            ("jmap-w".to_string(), "Work".to_string()),
            ("jmap-c".to_string(), "Work/Clients".to_string()),
        ]
    );
    // Keywords: unread unless seen or the user's own; starred.
    let email = |mailboxes: &[&str], keywords: &[&str]| Email {
        mailbox_ids: mailboxes.iter().map(|m| m.to_string()).collect(),
        keywords: keywords.iter().map(|k| k.to_string()).collect(),
        ..Email::default()
    };
    assert_eq!(
        mailboxes.labels_of(&email(&["i", "c", "sch"], &["$flagged"])),
        ["INBOX", "jmap-c", "UNREAD", "STARRED"]
    );
    assert_eq!(mailboxes.labels_of(&email(&["s"], &[])), ["SENT"]);
}

#[test]
fn a_mailflare_box_is_the_home_of_its_mailboxes() {
    // One box holds the account's own: its roles and folders, ids with `~`.
    let mailboxes = boxes(json!([
        { "id": "mb1", "name": "ana@example.com" },
        { "id": "mb1~inbox", "name": "Inbox", "role": "inbox", "parentId": "mb1" },
        { "id": "mb1~sent", "name": "Sent", "role": "sent", "parentId": "mb1" },
        { "id": "mb1~trash", "name": "Trash", "role": "trash", "parentId": "mb1" },
        { "id": "mb1~f~work", "name": "Work", "parentId": "mb1" },
    ]));
    assert_eq!(mailboxes.home(), Some("mb1"));
    assert_eq!(mailboxes.label_of("mb1~inbox").as_deref(), Some("INBOX"));
    assert_eq!(mailboxes.mailbox_of("TRASH"), Some("mb1~trash"));
    // The box is no label; its folders are named from it down.
    assert_eq!(mailboxes.label_of("mb1"), None);
    assert_eq!(mailboxes.mailbox_of("jmap-mb1"), None);
    let labels: Vec<(String, String)> = mailboxes
        .labels()
        .into_iter()
        .map(|l| (l.id, l.name))
        .collect();
    assert_eq!(
        labels,
        [("jmap-mb1~f~work".to_string(), "Work".to_string())]
    );
    assert_eq!(
        mailboxes.by_path("Work").map(|m| m.id.as_str()),
        Some("mb1~f~work")
    );
    assert!(mailboxes.by_path("ana@example.com").is_none());
    // A server that keeps its Inbox at the top has no home, nor one with a folder that
    // only holds an Inbox.
    let plain = boxes(json!([
        { "id": "i", "name": "Inbox", "role": "inbox" },
        { "id": "w", "name": "Work" },
    ]));
    assert_eq!(plain.home(), None);
    let nested = boxes(json!([
        { "id": "w", "name": "Work" },
        { "id": "i", "name": "Inbox", "role": "inbox", "parentId": "w" },
    ]));
    assert_eq!(nested.home(), None);
    assert_eq!(nested.label_of("w").as_deref(), Some("jmap-w"));
}

#[test]
fn mailbox_and_identity_ids_may_be_mailflares() {
    assert!(is_mailbox_id("mb1~f~work") && is_mailbox_id("M12"));
    for bad in ["", "a/b", "a.b", "a@b", "a b", "#m", &"x".repeat(256)] {
        assert!(!is_mailbox_id(bad), "{bad}");
    }
    assert!(is_identity_id("mb1~ana@example.com") && is_identity_id("I1"));
    for bad in ["", "a b", "a\nb", "é", &"x".repeat(256)] {
        assert!(!is_identity_id(bad), "{bad}");
    }
}

#[test]
fn mailboxes_are_filters_and_searches_leave_out_spam_trash_and_hidden() {
    let mailboxes = boxes(json!([
        { "id": "i", "name": "Inbox", "role": "inbox" },
        { "id": "j", "name": "Spam", "role": "junk" },
        { "id": "t", "name": "Trash", "role": "trash" },
        { "id": "sch", "name": "Scheduled", "role": "scheduled" },
        { "id": "w", "name": "Work" },
    ]));
    assert_eq!(
        mailboxes.filter(View::Inbox, None).unwrap(),
        Some(json!({ "inMailbox": "i" }))
    );
    assert_eq!(
        mailboxes.filter(View::Label(0), Some("jmap-w")).unwrap(),
        Some(json!({ "inMailbox": "w" }))
    );
    assert_eq!(
        mailboxes.filter(View::Label(0), Some("jmap-gone")).unwrap(),
        None
    );
    assert_eq!(
        mailboxes.filter(View::Sent, None).unwrap(),
        None,
        "no Sent here"
    );
    assert_eq!(mailboxes.filter(View::Promotions, None).unwrap(), None);
    let all = mailboxes.filter(View::AllMail, None).unwrap().unwrap();
    assert_eq!(
        all,
        json!({ "operator": "NOT", "conditions": [
            { "inMailbox": "sch" }, { "inMailbox": "j" }, { "inMailbox": "t" }] })
    );
    let search = mailboxes
        .filter(View::Search, Some("from:ana"))
        .unwrap()
        .unwrap();
    assert_eq!(search["operator"], "AND");
    assert_eq!(search["conditions"][0], json!({ "from": "ana" }));
    assert_eq!(
        search["conditions"][1],
        json!({ "operator": "NOT", "conditions": [
            { "inMailbox": "sch" }, { "inMailbox": "j" }, { "inMailbox": "t" }] })
    );
    // `in:anywhere` looks in Spam and Trash too; the hidden ones stay out.
    let anywhere = mailboxes
        .filter(View::Search, Some("from:ana IN:anywhere"))
        .unwrap()
        .unwrap();
    assert_eq!(anywhere["conditions"][0], json!({ "from": "ana" }));
    assert_eq!(
        anywhere["conditions"][1],
        json!({ "operator": "NOT", "conditions": [{ "inMailbox": "sch" }] })
    );
}

#[test]
fn search_words_are_jmap_conditions() {
    let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 5).unwrap();
    let mailboxes = Mailboxes::default();
    let utc = |d: chrono::NaiveDate| d.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp();
    let filter = |q: &str| {
        mailboxes
            .search(&crate::query::Query::parse(q).unwrap(), today, utc)
            .unwrap()
    };
    assert_eq!(filter("from:ana"), Some(json!({ "from": "ana" })));
    assert_eq!(
        filter("with:ana@x.test"),
        Some(json!({ "operator": "OR", "conditions": [
            { "from": "ana@x.test" }, { "to": "ana@x.test" }, { "cc": "ana@x.test" }] }))
    );
    assert_eq!(
        filter("is:unread subject:\"lunch\" noon"),
        Some(json!({ "operator": "AND", "conditions": [
            { "notKeyword": "$seen" }, { "subject": "lunch" }, { "text": "noon" }] }))
    );
    assert_eq!(
        filter("has:attachment"),
        Some(json!({ "hasAttachment": true }))
    );
    assert_eq!(
        filter("newer_than:2d"),
        Some(json!({ "after": "2026-12-03T00:00:00Z" }))
    );
    assert_eq!(filter("category:social is:important"), None);
    // A label not here: nothing is in it.
    assert_eq!(
        filter("label:work"),
        Some(json!({ "operator": "NOT", "conditions": [{}] }))
    );
    // A value that looks like JSON stays a string.
    assert_eq!(
        filter("from:\"},{\"inMailbox\":\"x"),
        Some(json!({ "operator": "AND", "conditions": [
            { "from": "},{" }, { "text": "inMailbox\":\"x" }] }))
    );
    assert!(crate::query::Query::parse("with:not-an-address").is_err());
    assert!(crate::query::Query::parse("  ").is_err());
}

// ------------------------------------------------------------------ lists

#[test]
fn a_mailbox_is_listed_as_threads_newest_first_a_page_at_a_time() {
    let fake = Fake::start();
    let (ana, ben, cleo) = three_threads(&fake);
    let client = fake.client();
    let (rows, next) = client.threads_page(View::Inbox, None, 2, None).unwrap();
    let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, [ana.as_str(), cleo.as_str()]);
    assert!(next.as_deref().unwrap().starts_with("a1:2:"));
    let first = &rows[0];
    assert_eq!(first.message_count, 2);
    assert_eq!(first.subject, "Lunch");
    assert_eq!(first.sender, "Ana");
    assert_eq!(first.sender_address, "ana@x.test");
    assert!(first.unread && !first.starred);
    assert_eq!(first.labels, ["INBOX", "UNREAD"]);
    assert_eq!(first.senders, ["ana@x.test", "ana@x.test"]);
    assert_eq!(first.has_attachments, Some(false));
    assert!(!rows[1].unread);
    let (rest, next) = client
        .threads_page(View::Inbox, None, 2, Some("2"))
        .unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].id, ben);
    assert_eq!(next, None);
    assert!(
        client
            .page_after(View::Inbox, None, 2)
            .unwrap()
            .unwrap()
            .starts_with("a1:2:")
    );
    assert_eq!(client.page_after(View::Inbox, None, 3).unwrap(), None);
    // One request a page: the query, then by back-references its threads and their mail.
    let last = fake
        .requests()
        .into_iter()
        .rev()
        .find(|calls| names(calls).len() == 4)
        .unwrap();
    assert_eq!(
        names(&last),
        ["Email/query", "Email/get", "Thread/get", "Email/get"]
    );
    assert_eq!(last[3][1]["#ids"]["path"], "/list/*/emailIds");
    assert_eq!(last[0][1]["collapseThreads"], true);
}

#[test]
fn threads_with_more_mail_than_one_get_takes_are_read_in_parts() {
    let fake = Fake::start();
    let (ana, _, _) = three_threads(&fake);
    fake.model().max_get = 2;
    let client = fake.client();
    let (rows, next) = client.threads_page(View::Inbox, None, 5, None).unwrap();
    assert_eq!(
        rows.len(),
        1,
        "a page is no longer than the server reads at once"
    );
    assert_eq!(rows[0].id, ana);
    assert_eq!(rows[0].message_count, 2);
    assert!(next.as_deref().unwrap().starts_with("a1:1:"));
    fake.model().max_get = 1;
    let client = fake.client();
    assert_eq!(client.thread(&ana).unwrap().len(), 2);
    let rows = client
        .summaries(&[ana.clone(), "T999".into()], false)
        .unwrap();
    assert_eq!(rows[0].as_ref().unwrap().message_count, 2);
    assert!(rows[1].is_none(), "a thread that is gone is none");
    let gone = client.summary("T999", false).err().unwrap();
    assert!(crate::mail::is_gone(&gone));
}

#[test]
fn searches_find_conversations_and_count_them_exactly() {
    let fake = Fake::start();
    let (ana, _, _) = three_threads(&fake);
    let client = fake.client();
    let (rows, _) = client
        .threads_page(View::Search, Some("from:ana"), 10, None)
        .unwrap();
    assert_eq!(rows.iter().map(|r| r.id.clone()).collect::<Vec<_>>(), [ana]);
    assert_eq!(
        client.search_count("from:ana").unwrap(),
        Some(SearchCount {
            results: 1,
            exact: true
        })
    );
    assert_eq!(client.search_count(" ").unwrap(), Some(SearchCount::NONE));
    assert_eq!(
        client.search_count("label:x").unwrap(),
        Some(SearchCount::NONE)
    );
    let (unread, _) = client
        .threads_page(View::Search, Some("is:unread"), 10, None)
        .unwrap();
    assert_eq!(unread.len(), 2);
}

#[test]
fn the_inbox_is_sorted_into_the_split_inbox_once_the_account_sorts_it() {
    let fake = Fake::start();
    fake.deliver(
        &message(
            "p1@x.test",
            "Ana <ana@x.test>",
            ME,
            "Dinner",
            "",
            "Free on Friday?",
        ),
        "inbox",
        &[],
        1_000,
    );
    fake.deliver(
        &message(
            "n1@x.test",
            "Paper <news@paper.test>",
            ME,
            "Top stories",
            "List-Unsubscribe: <https://paper.test/u>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
            "This week.",
        ),
        "inbox",
        &[],
        2_000,
    );
    let client = fake.client();
    client.sort_with(&Arc::new(crate::contacts::Contacts::new(ME)));
    // Its Split Inbox off: no category is listed or counted.
    assert!(
        client
            .threads_page(View::Promotions, None, 10, None)
            .unwrap()
            .0
            .is_empty()
    );
    assert!(client.counts(&["CATEGORY_PERSONAL".into()]).is_empty());

    client.sort_inbox(true);
    let subjects = |view: View| -> Vec<String> {
        let (rows, _) = client.threads_page(view, None, 10, None).unwrap();
        rows.into_iter().map(|row| row.subject).collect()
    };
    assert_eq!(subjects(View::Primary), ["Dinner"]);
    assert_eq!(subjects(View::Promotions), ["Top stories"]);
    assert_eq!(subjects(View::Other), ["Top stories"]);
    assert_eq!(subjects(View::Priority), ["Dinner"]);
    assert!(subjects(View::Updates).is_empty());
    let inbox = client.threads_page(View::Inbox, None, 10, None).unwrap().0;
    assert!(inbox[0].labels.iter().any(|l| l == "CATEGORY_PROMOTIONS"));

    let counts = client.counts(&["CATEGORY_PERSONAL".into(), "CATEGORY_PROMOTIONS".into()]);
    assert_eq!(counts.get("CATEGORY_PERSONAL"), Some(&(1, 0)));
    assert_eq!(counts.get("CATEGORY_PROMOTIONS"), Some(&(1, 0)));

    // One page of one: the token goes on to the next row of the category.
    let (first, next) = client.threads_page(View::Primary, None, 1, None).unwrap();
    assert_eq!(first[0].subject, "Dinner");
    let (rest, _) = client
        .threads_page(View::Primary, None, 1, next.as_deref())
        .unwrap();
    assert!(rest.is_empty());

    // An index another `sorting::VERSION` sorted: every mailbox is listed afresh, once.
    let (_, point) = client.profile().unwrap();
    assert!(client.history(&point).unwrap_err().is::<HistoryExpired>());
    assert!(client.history(&point).unwrap().threads.is_empty());
    // A sender put in a category: their threads are told with the next changes.
    let news = inbox[0].id.clone();
    client.choose_category("News@paper.test", Some(crate::sorting::Category::Updates));
    assert_eq!(client.history(&point).unwrap().threads, [news]);
    assert!(client.history(&point).unwrap().threads.is_empty());
}

#[test]
fn counts_are_unread_threads_and_every_draft() {
    let fake = Fake::start();
    three_threads(&fake);
    fake.deliver(
        &message("d1@x.test", ME, "z@x.test", "Draft", "", "..."),
        "drafts",
        &["$draft", "$seen"],
        5_000,
    );
    let client = fake.client();
    let counts = client.counts(&["INBOX".into(), "DRAFT".into(), "STARRED".into()]);
    assert_eq!(counts.get("INBOX"), Some(&(2, 0)));
    assert_eq!(counts.get("DRAFT"), Some(&(0, 1)));
    assert_eq!(counts.get("STARRED"), None);
}

#[test]
fn sent_rows_name_the_recipient_and_people_come_a_page_at_a_time() {
    let fake = Fake::start();
    fake.deliver(
        &message("s1@x.test", ME, "Dora <dora@x.test>", "Plans", "", "Hi"),
        "sent",
        &["$seen"],
        1_000,
    );
    let client = fake.client();
    let (rows, _) = client.threads_page(View::Sent, None, 10, None).unwrap();
    assert_eq!(rows[0].sender, "Dora");
    assert_eq!(rows[0].labels, ["SENT"]);
    let (people, next) = client.people_page(true, None).unwrap();
    assert_eq!(people.len(), 1);
    assert_eq!(people[0].to[0].address, "dora@x.test");
    assert!(people[0].sent);
    assert_eq!(next, None);
}

// ------------------------------------------------------------------ the change feed

#[test]
fn the_feed_names_changed_threads_and_new_unread_mail() {
    let fake = Fake::start();
    let (ana, ben, cleo) = three_threads(&fake);
    let client = fake.client();
    let (_, point) = client.profile().unwrap();
    // Read once, so the index knows Ben's messages before one is gone.
    client.threads_page(View::Inbox, None, 10, None).unwrap();
    let new = fake.deliver(
        &message("n1@x.test", "Nia <nia@x.test>", ME, "New", "", "!"),
        "inbox",
        &[],
        9_000,
    );
    let new_thread = fake.model().emails[&new].thread.clone();
    {
        let mut model = fake.model();
        let cleo_mail = model
            .emails
            .values()
            .find(|m| m.thread == cleo)
            .unwrap()
            .id
            .clone();
        model
            .emails
            .get_mut(&cleo_mail)
            .unwrap()
            .keywords
            .insert("$flagged".into());
        model.changed_for_test(&cleo_mail, "updated");
        let ben_mail = model
            .emails
            .values()
            .find(|m| m.thread == ben)
            .unwrap()
            .id
            .clone();
        model.emails.remove(&ben_mail);
        model.changed_for_test(&ben_mail, "destroyed");
    }
    let changes = client.history(&point).unwrap();
    for thread in [&new_thread, &cleo, &ben] {
        assert!(
            changes.threads.contains(thread),
            "{thread} in {:?}",
            changes.threads
        );
    }
    assert!(!changes.threads.contains(&ana));
    assert_eq!(changes.new_unread_inbox, [new_thread]);
    assert_ne!(changes.latest, point);
    // Nothing since.
    let again = client.history(&changes.latest).unwrap();
    assert!(again.threads.is_empty());
    assert_eq!(again.latest, changes.latest);
}

#[test]
fn the_feed_is_read_a_page_at_a_time_until_the_server_has_no_more() {
    let fake = Fake::start();
    fake.model().max_get = 2;
    let client = fake.client();
    let (_, point) = client.profile().unwrap();
    three_threads(&fake);
    let changes = client.history(&point).unwrap();
    assert_eq!(changes.threads.len(), 3);
    let pages = fake
        .requests()
        .iter()
        .filter(|calls| names(calls).first().map(String::as_str) == Some("Email/changes"))
        .count();
    assert!(pages >= 2, "{pages}");
}

#[test]
fn a_point_the_server_cannot_go_from_has_expired() {
    let fake = Fake::start();
    let client = fake.client();
    three_threads(&fake);
    {
        let mut model = fake.model();
        model.floor = model.email_state;
    }
    let error = client.history("e1").unwrap_err();
    assert!(error.is::<HistoryExpired>(), "{error:#}");
    assert!(client.history("").unwrap_err().is::<HistoryExpired>());
}

#[test]
fn a_label_renamed_elsewhere_is_fetched_again_after_a_sync() {
    let fake = Fake::start();
    let client = fake.client();
    let made = client.create_label("Travel").unwrap();
    let (_, point) = client.profile().unwrap();
    client.history(&point).unwrap();
    assert!(client.labels().unwrap().iter().any(|l| l.name == "Travel"));
    {
        let mut model = fake.model();
        let id = made.id.strip_prefix("jmap-").unwrap().to_string();
        model
            .mailboxes
            .iter_mut()
            .find(|b| b.id == id)
            .unwrap()
            .name = "Trips".into();
        model.mailbox_state += 1;
    }
    let (_, point) = client.profile().unwrap();
    client.history(&point).unwrap();
    assert!(client.mailboxes.lock().unwrap().is_none());
}

#[test]
fn the_index_keeps_threads_and_origins_in_the_store() {
    let fake = Fake::start();
    let (ana, _, _) = three_threads(&fake);
    let store = std::sync::Arc::new(Store::temp());
    let client = fake.client();
    client.keep_rows_in(&store);
    client.change(&ana, Change::Trash).unwrap();
    let again = fake.client();
    again.keep_rows_in(&store);
    again.change(&ana, Change::Untrash).unwrap();
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Inbox"]));
    let mut index = sync::Index::default();
    let many = |from: usize| -> Vec<Email> {
        (from..from + 30_000)
            .map(|n| Email {
                id: format!("M{n}"),
                thread_id: format!("T{n}"),
                ..Email::default()
            })
            .collect()
    };
    index.learn(&many(0));
    index.learn(&many(30_000));
    assert!(index.thread_of("M59999").is_some());
    assert!(index.thread_of("M0").is_none(), "the oldest went");
}

// ------------------------------------------------------------------ reading

#[test]
fn a_row_tells_an_invitation_from_the_files_beside_it() {
    let fake = Fake::start();
    let head = |id: &str, subject: &str, ty: &str| {
        format!(
            "Message-ID: <{id}@x.test>\r\nFrom: Ana <ana@x.test>\r\nTo: {ME}\r\nSubject: {subject}\r\nDate: Thu, 3 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: {ty}; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nSee you there.\r\n"
        )
    };
    let ics = "--b\r\nContent-Type: text/calendar; method=REQUEST; name=\"invite.ics\"\r\nContent-Disposition: attachment; filename=\"invite.ics\"\r\n\r\nBEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n";
    let pdf = "--b\r\nContent-Type: application/pdf; name=\"agenda.pdf\"\r\nContent-Disposition: attachment; filename=\"agenda.pdf\"\r\n\r\n%PDF-1.4\r\n";
    // Outlook's: the event a nameless calendar beside the text.
    let nameless = "--b\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n";
    let mixed = "multipart/mixed";
    fake.deliver(
        &format!("{}{ics}--b--\r\n", head("i1", "Invite", mixed)),
        "inbox",
        &[],
        1_000,
    );
    fake.deliver(
        &format!(
            "{}{ics}{pdf}--b--\r\n",
            head("i2", "Invite and agenda", mixed)
        ),
        "inbox",
        &[],
        2_000,
    );
    fake.deliver(
        &format!(
            "{}{nameless}--b--\r\n",
            head("i3", "Outlook", "multipart/alternative")
        ),
        "inbox",
        &[],
        3_000,
    );
    let before = fake.requests().len();
    let client = fake.client();
    let (rows, _) = client.threads_page(View::Inbox, None, 10, None).unwrap();
    let said = |subject: &str| {
        let row = rows.iter().find(|r| r.subject == subject).unwrap();
        (row.has_attachments, row.has_invite)
    };
    // An invitation alone: its calendar, no paperclip.
    assert_eq!(said("Invite"), (Some(false), Some(true)));
    assert_eq!(said("Invite and agenda"), (Some(true), Some(true)));
    assert_eq!(said("Outlook"), (Some(false), Some(true)));
    // Of each part, only its name and type are asked for.
    let gets: Vec<Value> = fake.requests()[before..]
        .iter()
        .flat_map(|calls| calls.as_array().unwrap().clone())
        .filter(|call| call[0] == "Email/get" && call[1]["properties"] == json!(ROW))
        .map(|call| call[1]["bodyProperties"].clone())
        .collect();
    assert!(!gets.is_empty());
    assert!(gets.iter().all(|asked| *asked == json!(["name", "type"])));
}

#[test]
fn a_thread_is_read_from_its_raw_mail_with_its_attachments() {
    let fake = Fake::start();
    let raw = "Message-ID: <f1@x.test>\r\nFrom: Ana <ana@x.test>\r\nTo: me@example.com\r\nSubject: Files\r\nDate: Thu, 3 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n--b\r\nContent-Type: text/plain; name=\"notes.txt\"\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\n\r\nthe notes\r\n--b--\r\n";
    fake.deliver(raw, "inbox", &[], 1_000);
    fake.deliver(
        &message(
            "f2@x.test",
            ME,
            "ana@x.test",
            "Re: Files",
            "In-Reply-To: <f1@x.test>\r\n",
            "Thanks",
        ),
        "sent",
        &["$seen"],
        2_000,
    );
    let client = fake.client();
    let (rows, _) = client.threads_page(View::Inbox, None, 10, None).unwrap();
    assert_eq!(rows[0].has_attachments, Some(true));
    assert_eq!(rows[0].has_invite, Some(false));
    let messages = client.thread(&rows[0].id).unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].address, "ana@x.test");
    assert!(!messages[0].own_copy && messages[1].own_copy);
    let file = &messages[0].attachments[0];
    assert_eq!(file.name, "notes.txt");
    let bytes = client
        .download(&file.message_id, &file.attachment_id)
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&bytes).trim(), "the notes");
    // The whole message, as it arrived, for a forward as an attachment.
    assert_eq!(messages[0].key, file.message_id);
    let whole = client
        .download(&messages[0].key, crate::mail::ORIGINAL)
        .unwrap();
    assert_eq!(whole, raw.as_bytes());
}

// ------------------------------------------------------------------ writes

#[test]
fn archive_leaves_the_inbox_for_archive_only_when_nothing_else_holds_it() {
    let fake = Fake::start();
    let (ana, ben, _) = three_threads(&fake);
    let client = fake.client();
    let work = client.create_label("Work").unwrap();
    client.add_label(&ben, &work.id).unwrap();
    client.change(&ana, Change::Archive).unwrap();
    client.change(&ben, Change::Archive).unwrap();
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Archive"]));
    assert_eq!(mailboxes_of(&fake, &ben), [["Work"]]);
    client.change(&ana, Change::Unarchive).unwrap();
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Inbox"]));
    let (done, _) = client.threads_page(View::Done, None, 10, None).unwrap();
    assert_eq!(done.iter().map(|r| r.id.clone()).collect::<Vec<_>>(), [ben]);
    assert!(client.writes() >= 4);
}

#[test]
fn done_and_delete_use_the_mailboxes_chosen_in_settings() {
    let fake = Fake::start();
    let (ana, ben, _) = three_threads(&fake);
    let old = fake.client().create_label("Old mail").unwrap();
    let bin = fake.client().create_label("Bin").unwrap();
    let mut chosen = crate::settings::Mailboxes::default();
    chosen.set(crate::mail::Role::Archive, Some(&old.id));
    chosen.set(crate::mail::Role::Trash, Some(&bin.id));
    let client = fake.client().with_mailboxes(chosen);
    client.change(&ana, Change::Archive).unwrap();
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Old mail"]));
    let (done, _) = client.threads_page(View::Done, None, 10, None).unwrap();
    assert_eq!(
        done.iter().map(|r| r.id.clone()).collect::<Vec<_>>(),
        std::slice::from_ref(&ana)
    );
    client.change(&ana, Change::Unarchive).unwrap();
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Inbox"]));
    client.change(&ben, Change::Trash).unwrap();
    assert!(mailboxes_of(&fake, &ben).iter().all(|m| m == &["Bin"]));
    // The server's own are labels now, and the chosen ones are not.
    let labels: Vec<String> = client
        .labels()
        .unwrap()
        .into_iter()
        .map(|l| l.name)
        .collect();
    assert!(labels.contains(&"Archive".to_string()) && labels.contains(&"Trash".to_string()));
    assert!(!labels.contains(&"Old mail".to_string()));
}

#[test]
fn back_to_the_inbox_leaves_the_users_own_messages_in_sent() {
    let fake = Fake::start();
    fake.deliver(
        &message("q1@x.test", "Ana <ana@x.test>", ME, "Q", "", "?"),
        "archive",
        &["$seen"],
        1_000,
    );
    fake.deliver(
        &message(
            "q2@x.test",
            ME,
            "ana@x.test",
            "Re: Q",
            "In-Reply-To: <q1@x.test>\r\n",
            "!",
        ),
        "sent",
        &["$seen"],
        2_000,
    );
    let thread = fake.model().emails.values().next().unwrap().thread.clone();
    fake.client().change(&thread, Change::Unarchive).unwrap();
    let mut boxes = mailboxes_of(&fake, &thread);
    boxes.sort();
    assert_eq!(boxes, [["Inbox"], ["Sent"]]);
}

#[test]
fn read_and_starred_are_keywords_on_every_message() {
    let fake = Fake::start();
    let (ana, _, _) = three_threads(&fake);
    let client = fake.client();
    client.change(&ana, Change::MarkRead).unwrap();
    client.change(&ana, Change::Star).unwrap();
    assert!(
        keywords_of(&fake, &ana)
            .iter()
            .all(|k| k == &["$flagged", "$seen"])
    );
    client.change(&ana, Change::Unstar).unwrap();
    client.change(&ana, Change::MarkUnread).unwrap();
    assert!(keywords_of(&fake, &ana).iter().all(Vec::is_empty));
    // One request to read the thread, one to change it, with patches only.
    let last = fake.requests().pop().unwrap();
    assert_eq!(names(&last), ["Email/set"]);
    let update = last[0][1]["update"].as_object().unwrap();
    assert!(
        update
            .values()
            .all(|p| p == &json!({ "keywords/$seen": null }))
    );
}

#[test]
fn trash_and_spam_remember_where_mail_was_and_put_it_back() {
    let fake = Fake::start();
    let (ana, ben, _) = three_threads(&fake);
    let client = fake.client();
    let work = client.create_label("Work").unwrap();
    client.add_label(&ana, &work.id).unwrap();
    client.change(&ana, Change::Trash).unwrap();
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Trash"]));
    let (trash, _) = client.threads_page(View::Trash, None, 10, None).unwrap();
    assert_eq!(trash[0].id, ana);
    let (all, _) = client.threads_page(View::AllMail, None, 10, None).unwrap();
    assert!(
        !all.iter().any(|r| r.id == ana),
        "All Mail leaves Trash out"
    );
    client.change(&ana, Change::Untrash).unwrap();
    for mut boxes in mailboxes_of(&fake, &ana) {
        boxes.sort();
        assert_eq!(boxes, ["Inbox", "Work"]);
    }
    client.change(&ben, Change::Spam).unwrap();
    assert_eq!(mailboxes_of(&fake, &ben), [["Spam"]]);
    assert!(keywords_of(&fake, &ben)[0].contains(&"$junk".to_string()));
    client.change(&ben, Change::NotSpam).unwrap();
    assert_eq!(mailboxes_of(&fake, &ben), [["Inbox"]]);
    assert!(keywords_of(&fake, &ben)[0].contains(&"$notjunk".to_string()));
    // Out of Trash with nothing remembered: the inbox.
    let lost = fake.deliver(
        &message("l1@x.test", "x@x.test", ME, "L", "", "."),
        "trash",
        &[],
        9_000,
    );
    let lost = fake.model().emails[&lost].thread.clone();
    client.change(&lost, Change::Untrash).unwrap();
    assert_eq!(mailboxes_of(&fake, &lost), [["Inbox"]]);
}

/// The method calls of the requests made since `before` of them.
fn requests_since(fake: &Fake, before: usize) -> Vec<Vec<String>> {
    fake.requests()[before..].iter().map(names).collect()
}

#[test]
fn a_selection_is_read_in_one_request_and_changed_in_one_more() {
    let fake = Fake::start();
    let (ana, ben, cleo) = three_threads(&fake);
    let client = fake.client();
    let work = client.create_label("Work").unwrap();
    client.add_label(&ana, &work.id).unwrap();
    let all = vec![ana.clone(), ben.clone(), cleo.clone()];
    let before = fake.requests().len();
    let results = client.change_many(&all, Change::Trash);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert_eq!(
        requests_since(&fake, before),
        [vec!["Thread/get", "Email/get"], vec!["Email/set"]]
    );
    let set = &fake.requests()[before + 1][0][1]["update"];
    assert_eq!(
        set.as_object().unwrap().len(),
        4,
        "every message of the three"
    );
    for thread in &all {
        assert!(mailboxes_of(&fake, thread).iter().all(|m| m == &["Trash"]));
    }
    // Where each was is remembered, as one at a time.
    let results = client.change_many(&all, Change::Untrash);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    for mut boxes in mailboxes_of(&fake, &ana) {
        boxes.sort();
        assert_eq!(boxes, ["Inbox", "Work"]);
    }
    assert_eq!(mailboxes_of(&fake, &ben), [["Inbox"]]);
    // A move to a label, for many.
    let before = fake.requests().len();
    let moved = client.relabel_many(&all[1..], &[work.id.as_str()], &["INBOX"]);
    assert!(moved.iter().all(Result::is_ok), "{moved:?}");
    assert_eq!(requests_since(&fake, before).len(), 2);
    assert_eq!(mailboxes_of(&fake, &ben), [["Work"]]);
    assert_eq!(mailboxes_of(&fake, &cleo), [["Work"]]);
    // Nothing to change: nothing sent past the read.
    let before = fake.requests().len();
    let again = client.relabel_many(&all[1..], &[work.id.as_str()], &["INBOX"]);
    assert!(again.iter().all(Result::is_ok));
    assert_eq!(
        requests_since(&fake, before),
        [vec!["Thread/get", "Email/get"]]
    );
}

#[test]
fn each_thread_of_a_selection_fails_alone() {
    let fake = Fake::start();
    let (ana, ben, cleo) = three_threads(&fake);
    let client = fake.client();
    {
        let mut model = fake.model();
        let ana_first = model.thread_ids_for_test(&ana)[0].clone();
        model
            .refuse_update
            .insert(ana_first, "forbidden".to_string());
        // Ben's message goes between the read and the change.
        let ben_only = model.thread_ids_for_test(&ben)[0].clone();
        model.refuse_update.insert(ben_only, "notFound".to_string());
    }
    let ids = vec![
        ana.clone(),
        "Tnothere".to_string(),
        ben.clone(),
        "not an id!".to_string(),
        cleo.clone(),
    ];
    let results = client.change_many(&ids, Change::Star);
    assert_eq!(results.len(), ids.len());
    let text = |at: usize| format!("{:#}", results[at].as_ref().unwrap_err());
    assert_eq!(text(0), "The mail server refused that: Not today.");
    // The same words as for one thread alone.
    let alone = client.change(&ana, Change::Star).unwrap_err();
    assert_eq!(format!("{alone:#}"), text(0));
    assert!(crate::mail::is_gone(results[1].as_ref().unwrap_err()));
    assert!(crate::mail::is_gone(results[2].as_ref().unwrap_err()));
    assert_eq!(text(3), "unexpected thread id");
    assert!(results[4].is_ok());
    assert!(keywords_of(&fake, &cleo)[0].contains(&"$flagged".to_string()));
}

#[test]
fn a_selection_past_the_servers_limits_goes_in_parts_and_a_failed_request_fails_each() {
    let fake = Fake::start();
    let (ana, ben, cleo) = three_threads(&fake);
    fake.model().max_set = 1;
    let client = fake.client();
    let all = vec![ana.clone(), ben.clone(), cleo.clone()];
    client.labels().unwrap();
    let before = fake.requests().len();
    let results = client.change_many(&all, Change::MarkUnread);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    // Cleo's is the only one read: one patch.
    assert_eq!(
        requests_since(&fake, before),
        [vec!["Thread/get", "Email/get"], vec!["Email/set"]]
    );
    let results = client.change_many(&all, Change::MarkRead);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert_eq!(
        requests_since(&fake, before)[3],
        ["Email/set", "Email/set", "Email/set", "Email/set"]
    );
    for thread in &all {
        assert!(
            keywords_of(&fake, thread)
                .iter()
                .all(|k| k.contains(&"$seen".to_string()))
        );
    }
    fake.model().trouble = Some(Trouble::Status(429));
    let results = client.change_many(&all, Change::Archive);
    assert_eq!(results.len(), 3);
    for result in &results {
        let error = result.as_ref().unwrap_err();
        assert!(error.is::<crate::mail::RateLimited>(), "{error:#}");
    }
    assert!(mailboxes_of(&fake, &ben).iter().all(|m| m == &["Inbox"]));
}

#[test]
fn a_thread_is_deleted_for_good() {
    let fake = Fake::start();
    let (ana, _, _) = three_threads(&fake);
    let client = fake.client();
    client.delete_thread(&ana).unwrap();
    assert!(mailboxes_of(&fake, &ana).is_empty());
    assert!(crate::mail::is_gone(
        &client.change(&ana, Change::Star).unwrap_err()
    ));
}

#[test]
fn emptying_spam_destroys_every_message_in_it_and_nothing_else() {
    let fake = Fake::start();
    let (ana, _, _) = three_threads(&fake);
    for n in 0..5 {
        fake.deliver(
            &message(&format!("s{n}@x.test"), "x@x.test", ME, "Win", "", "."),
            "junk",
            &[],
            10_000 + n,
        );
    }
    let trashed = fake.deliver(
        &message("t1@x.test", "x@x.test", ME, "Old", "", "."),
        "trash",
        &[],
        20_000,
    );
    fake.model().max_get = 2;
    let client = fake.client();
    assert_eq!(client.empty_bin(Bin::Spam).unwrap(), 5);
    let model = fake.model();
    let junk = model
        .mailboxes
        .iter()
        .find(|b| b.role.as_deref() == Some("junk"))
        .unwrap()
        .id
        .clone();
    assert!(model.emails.values().all(|e| !e.mailboxes.contains(&junk)));
    assert!(model.emails.contains_key(&trashed), "Trash is left alone");
    drop(model);
    assert!(
        !mailboxes_of(&fake, &ana).is_empty(),
        "the inbox is left alone"
    );
    assert_eq!(client.empty_bin(Bin::Spam).unwrap(), 0, "nothing left");
}

#[test]
fn a_label_goes_inside_the_inbox() {
    // A mailbox with a role can hold the user's own (Stalwart's Inbox, or folders kept under
    // INBOX on the IMAP server they came from): it is the parent, never made again.
    let fake = Fake::start();
    let client = fake.client();
    let trips = client.create_label("Inbox/Trips").unwrap();
    assert_eq!(trips.name, "Inbox/Trips");
    let again = client.create_label("inbox/trips").unwrap();
    assert_eq!(again.id, trips.id, "one there by that path is it");
    let work = client.create_label("Work").unwrap();
    client.rename_label(&work.id, "Inbox/Work").unwrap();
    let model = fake.model();
    let inbox = model
        .mailboxes
        .iter()
        .find(|b| b.role.as_deref() == Some("inbox"))
        .unwrap();
    let inside: Vec<&str> = model
        .mailboxes
        .iter()
        .filter(|b| b.parent.as_deref() == Some(inbox.id.as_str()))
        .map(|b| b.name.as_str())
        .collect();
    assert_eq!(inside, ["Trips", "Work"]);
    assert_eq!(
        model.mailboxes.iter().filter(|b| b.name == "Inbox").count(),
        1,
        "no second Inbox"
    );
    drop(model);
    let names: Vec<String> = client
        .labels()
        .unwrap()
        .into_iter()
        .map(|l| l.name)
        .collect();
    assert_eq!(names, ["Inbox/Trips", "Inbox/Work"]);
}

#[test]
fn labels_are_made_renamed_and_deleted_as_mailboxes() {
    let fake = Fake::start();
    let (ana, ben, _) = three_threads(&fake);
    let client = fake.client();
    let clients = client.create_label("Work/Clients").unwrap();
    assert_eq!(clients.name, "Work/Clients");
    let again = client.create_label(" work/clients ").unwrap();
    assert_eq!(again.id, clients.id, "one there by that path is it");
    let names: Vec<String> = client
        .labels()
        .unwrap()
        .into_iter()
        .map(|l| l.name)
        .collect();
    assert_eq!(names, ["Work", "Work/Clients"]);
    assert!(client.create_label("a//b").is_err());
    assert!(client.create_label("bad\nname").is_err());
    client
        .relabel(&ana, &[clients.id.as_str()], &["INBOX"])
        .unwrap();
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Clients"]));
    let (listed, _) = client
        .threads_page(View::Label(0), Some(&clients.id), 10, None)
        .unwrap();
    assert_eq!(listed[0].id, ana);
    client.rename_label(&clients.id, "Customers").unwrap();
    let names: Vec<String> = client
        .labels()
        .unwrap()
        .into_iter()
        .map(|l| l.name)
        .collect();
    assert_eq!(names, ["Customers", "Work"]);
    // Nested again, then the label it is in renamed: it follows its parent.
    client.rename_label(&clients.id, "Work/Customers").unwrap();
    let work_id = client
        .labels()
        .unwrap()
        .into_iter()
        .find(|l| l.name == "Work")
        .unwrap()
        .id;
    client.rename_label(&work_id, "Office").unwrap();
    let names: Vec<String> = client
        .labels()
        .unwrap()
        .into_iter()
        .map(|l| l.name)
        .collect();
    assert_eq!(names, ["Office", "Office/Customers"]);
    client.rename_label(&work_id, "Work").unwrap();
    client.rename_label(&clients.id, "Customers").unwrap();
    let work = client
        .labels()
        .unwrap()
        .into_iter()
        .find(|l| l.name == "Work")
        .unwrap();
    client.add_label(&ben, &work.id).unwrap();
    client.delete_label(&clients.id).unwrap();
    client.delete_label(&work.id).unwrap();
    assert!(client.labels().unwrap().is_empty());
    // What the label alone held is in Archive; what else held it, stays there.
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Archive"]));
    assert_eq!(mailboxes_of(&fake, &ben), [["Inbox"]]);
    let inbox_label = "INBOX";
    assert!(client.delete_label(inbox_label).is_err());
    assert!(client.add_label(&ana, "jmap-L404").is_err());
}

#[test]
fn a_server_that_keeps_mail_in_one_mailbox_moves_it_for_a_label() {
    let fake = Fake::start();
    let (ana, _, _) = three_threads(&fake);
    fake.model().max_mailboxes = Some(1);
    let client = fake.client();
    client.profile().unwrap();
    assert!(client.folders_only());
    let work = client.create_label("Work").unwrap();
    client.add_label(&ana, &work.id).unwrap();
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Work"]));
    client.remove_label(&ana, &work.id).unwrap();
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Inbox"]));
    // Done files it in Archive, and it comes back from there.
    client.change(&ana, Change::Archive).unwrap();
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Archive"]));
    client.change(&ana, Change::Unarchive).unwrap();
    assert!(mailboxes_of(&fake, &ana).iter().all(|m| m == &["Inbox"]));
    let fake = Fake::start();
    let client = fake.client();
    client.profile().unwrap();
    assert!(!client.folders_only());
}

// ------------------------------------------------------------------ drafts and sending

fn outgoing(to: &str, subject: &str) -> Outgoing {
    Outgoing {
        to: to.into(),
        subject: subject.into(),
        body: "Hello there".into(),
        ..Outgoing::default()
    }
}

#[test]
fn a_draft_is_saved_in_drafts_and_a_new_save_replaces_it() {
    let fake = Fake::start();
    let client = fake.client();
    let first = client
        .save_draft(None, &outgoing("ana@x.test", "Plan"))
        .unwrap();
    let model_drafts = || {
        let model = fake.model();
        let drafts = model.role("drafts");
        model
            .emails
            .values()
            .filter(|m| m.mailboxes.contains(&drafts))
            .map(|m| (m.id.clone(), m.keywords.iter().cloned().collect::<Vec<_>>()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        model_drafts(),
        [(first.id.clone(), vec!["$draft".into(), "$seen".into()])]
    );
    assert!(first.message_id.starts_with('<') && first.message_id.ends_with("@example.com>"));
    assert!(!first.thread_id.is_empty());
    let second = client
        .save_draft(Some(&first.id), &outgoing("ana@x.test", "Plan B"))
        .unwrap();
    assert_eq!(model_drafts().len(), 1);
    assert_eq!(model_drafts()[0].0, second.id);
    // The new one imported and the old one gone in the same request.
    let last = fake.requests().pop().unwrap();
    assert_eq!(names(&last), ["Email/import", "Email/set"]);
    assert_eq!(last[1][1]["destroy"], json!([first.id]));
    let draft = client.draft(&second.id).unwrap();
    assert_eq!(draft.subject, "Plan B");
    assert_eq!(draft.to, "ana@x.test");
    assert_eq!(
        client.draft_for_thread(&second.thread_id).unwrap().id,
        second.id
    );
    assert!(client.draft(&first.id).err().unwrap().is::<DraftGone>());
    client.delete_draft(&second.id).unwrap();
    assert!(model_drafts().is_empty());
}

#[test]
fn a_message_that_is_not_a_draft_is_never_taken_for_one() {
    let fake = Fake::start();
    let (ana, _, _) = three_threads(&fake);
    let client = fake.client();
    let mail = fake
        .model()
        .emails
        .values()
        .find(|m| m.thread == ana)
        .unwrap()
        .id
        .clone();
    assert!(client.draft(&mail).err().unwrap().is::<DraftGone>());
    assert!(client.delete_draft(&mail).is_err());
    // Saving "over" it keeps it.
    client
        .save_draft(Some(&mail), &outgoing("ana@x.test", "x"))
        .unwrap();
    assert!(fake.model().emails.contains_key(&mail));
    assert!(
        client
            .draft_for_thread(&ana)
            .err()
            .unwrap()
            .is::<DraftGone>()
    );
}

#[test]
fn a_message_is_sent_in_one_request_and_filed_in_sent() {
    let fake = Fake::start();
    let client = fake.client();
    let mut message = outgoing("ana@x.test", "Hi");
    message.cc = "ben@x.test".into();
    message.bcc = "secret@x.test".into();
    message.reply = Some(ReplyTo {
        thread_id: String::new(),
        message_id: "<a1@x.test>".into(),
        references: Vec::new(),
    });
    client.send_message(&message).unwrap();
    let model = fake.model();
    let submission = &model.submissions[0];
    assert_eq!(submission["spec"]["identityId"], "I1");
    assert_eq!(submission["spec"]["envelope"]["mailFrom"]["email"], ME);
    let rcpt: Vec<&str> = submission["spec"]["envelope"]["rcptTo"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["email"].as_str().unwrap())
        .collect();
    assert_eq!(rcpt, ["ana@x.test", "ben@x.test", "secret@x.test"]);
    let sent = &model.emails[submission["emailId"].as_str().unwrap()];
    assert_eq!(
        sent.mailboxes.iter().collect::<Vec<_>>(),
        [&model.role("sent")]
    );
    assert_eq!(sent.keywords.iter().collect::<Vec<_>>(), ["$seen"]);
    let raw = String::from_utf8_lossy(&sent.raw);
    assert!(!raw.to_ascii_lowercase().contains("bcc:"), "{raw}");
    assert!(raw.contains("From: Me <me@example.com>"), "{raw}");
    assert!(raw.contains("In-Reply-To: <a1@x.test>"));
    let request = model.requests.last().unwrap();
    assert_eq!(names(request), ["Email/import", "EmailSubmission/set"]);
    assert_eq!(request[1][1]["create"]["s"]["emailId"], "#m");
    let filed = request[1][1]["onSuccessUpdateEmail"]["#s"]
        .as_object()
        .unwrap();
    assert!(filed.contains_key("keywords/$draft"));
    drop(model);
    assert!(client.writes() > 0);
}

#[test]
fn mail_from_an_alias_goes_as_its_identity_and_identities_are_aliases() {
    let fake = Fake::start();
    let client = fake.client();
    let mut message = outgoing("ana@x.test", "Hi");
    message.from = Some(crate::mail::Person {
        name: "Team".into(),
        address: "team@example.com".into(),
    });
    client.send_message(&message).unwrap();
    assert_eq!(fake.model().submissions[0]["spec"]["identityId"], "I2");
    let aliases = client.send_as().unwrap();
    assert_eq!(aliases.len(), 1);
    assert_eq!(aliases[0].address, "team@example.com");
    assert_eq!(aliases[0].source, crate::settings::AliasSource::Jmap);
    // An address that is no identity: refused before anything is sent.
    message.from = Some(crate::mail::Person {
        name: String::new(),
        address: "stranger@else.test".into(),
    });
    let error = client.send_message(&message).unwrap_err();
    assert!(!error.is::<MayHaveArrived>());
    assert_eq!(
        crate::outbox::failed(&error),
        crate::outbox::Failed::Refused
    );
    assert_eq!(fake.model().submissions.len(), 1);
}

#[test]
fn an_answer_that_never_came_is_checked_in_sent() {
    let fake = Fake::start();
    let client = fake.client();
    client.profile().unwrap();
    fake.model().trouble = Some(Trouble::DropAnswer);
    client.send_message(&outgoing("ana@x.test", "Hi")).unwrap();
    assert_eq!(fake.model().submissions.len(), 1);
    // The server failed: not in Sent, so it may have gone, and is never sent again.
    fake.model().trouble = Some(Trouble::Status(503));
    let error = client
        .send_message(&outgoing("ana@x.test", "Again"))
        .unwrap_err();
    assert!(error.is::<MayHaveArrived>(), "{error:#}");
    assert_eq!(crate::outbox::failed(&error), crate::outbox::Failed::Unsure);
    assert_eq!(fake.model().submissions.len(), 1);
}

#[test]
fn a_saved_draft_is_sent_as_saved_without_its_bcc() {
    let fake = Fake::start();
    let client = fake.client();
    let mut message = outgoing("ana@x.test", "As saved");
    message.bcc = "hidden@x.test".into();
    let saved = client.save_draft(None, &message).unwrap();
    client.send_saved_draft(&saved.id).unwrap();
    let model = fake.model();
    let submission = &model.submissions[0];
    let rcpt = submission["spec"]["envelope"]["rcptTo"].to_string();
    assert!(rcpt.contains("hidden@x.test"));
    let sent = &model.emails[submission["emailId"].as_str().unwrap()];
    assert!(
        !String::from_utf8_lossy(&sent.raw)
            .to_ascii_lowercase()
            .contains("bcc:")
    );
    assert!(!model.emails.contains_key(&saved.id), "the draft went");
    assert_eq!(sent.message_id, saved.message_id);
}

#[test]
fn a_saved_draft_asking_for_smime_is_sealed_for_its_recipients_when_sent() {
    use crate::smime::{Encryption, Protection, Verdict};
    crate::smime::tests::imported("a1", super::fake::ME);
    let ana = crate::smime::tests::correspondent("ana-sealed@x.test");
    let fake = Fake::start();
    let client = fake.client();
    let mut message = outgoing("ana-sealed@x.test", "Sealed");
    message.protection = Protection {
        sign: true,
        encrypt: true,
        ..Protection::default()
    };
    let saved = client.save_draft(None, &message).unwrap();
    let read =
        |raw: &[u8]| crate::mime::message(raw, "k", &crate::mail::Receiver::Nobody, &ana).unwrap();
    // Saved for its writer alone: Ana cannot open the draft.
    let draft = fake.model().emails[&saved.id].raw.clone();
    assert!(String::from_utf8_lossy(&draft).contains("X-Nimbra-Protection: sign, encrypt"));
    assert_eq!(read(&draft).security.encryption, Encryption::Locked);

    client.send_saved_draft(&saved.id).unwrap();
    let model = fake.model();
    let sent = &model.emails[model.submissions[0]["emailId"].as_str().unwrap()];
    assert!(!String::from_utf8_lossy(&sent.raw).contains("X-Nimbra-Protection"));
    let opened = read(&sent.raw);
    assert_eq!(opened.security.encryption, Encryption::Decrypted);
    assert_eq!(
        opened.security.signature.map(|signature| signature.verdict),
        Some(Verdict::Trusted)
    );
    assert!(opened.snippet.contains("Hello there"));
    assert!(!model.emails.contains_key(&saved.id), "the draft went");
}

#[test]
fn drafts_deleted_here_reach_the_feed_with_their_threads() {
    use crate::mailstore::{self, MailStore};
    let fake = Fake::start();
    let client = fake.client();
    let db = MailStore::temp();
    let listed = |db: &MailStore| -> Vec<String> {
        mailstore::page(&client, db, View::AllMail, None, None, 50)
            .unwrap()
            .rows
            .iter()
            .filter_map(|r| r.id.clone())
            .collect()
    };
    assert!(listed(&db).is_empty());
    // Each save is a new message with a Message-ID of its own: a thread of its own, as
    // Fastmail threads them. The store keeps a row for each from the feed.
    let first = client
        .save_draft(None, &outgoing("ana@x.test", "Plan"))
        .unwrap();
    mailstore::sync(&client, &db, &[]).unwrap();
    assert_eq!(listed(&db), std::slice::from_ref(&first.thread_id));
    let second = client
        .save_draft(Some(&first.id), &outgoing("ana@x.test", "Plan"))
        .unwrap();
    assert_ne!(second.thread_id, first.thread_id);
    let synced = mailstore::sync(&client, &db, &[]).unwrap();
    assert!(synced.gone.contains(&first.thread_id), "{synced:?}");
    assert_eq!(listed(&db), std::slice::from_ref(&second.thread_id));
    // Sent: the message is a new one, and the draft it was written in is deleted.
    client
        .send_draft(&second.id, &outgoing("ana@x.test", "Plan"))
        .unwrap();
    let synced = mailstore::sync(&client, &db, &[]).unwrap();
    assert!(synced.gone.contains(&second.thread_id), "{synced:?}");
    let rows = listed(&db);
    assert_eq!(rows.len(), 1, "only the sent message: {rows:?}");
    assert!(!rows.contains(&second.thread_id));
    // Once the feed has named them, the index forgets them.
    assert!(client.index.lock().unwrap().thread_of(&second.id).is_none());
    assert!(client.index.lock().unwrap().thread_of(&first.id).is_none());
    db.close();
    if let Some(dir) = db.path().parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn a_reply_only_written_is_a_draft_in_its_conversation_and_one_sent_is_not() {
    let fake = Fake::start();
    let original = message("q1@x.test", "ana@x.test", ME, "Plan", "", "Shall we?");
    fake.deliver(&original, "inbox", &[], 1_000);
    let reply = |id: &str, text: &str| {
        let answers = "In-Reply-To: <q1@x.test>\r\nReferences: <q1@x.test>\r\n";
        message(id, ME, "ana@x.test", "Re: Plan", answers, text)
    };
    fake.deliver(&reply("s1@x.test", "Sent"), "sent", &["$seen"], 2_000);
    fake.deliver(
        &reply("d1@x.test", "Written"),
        "drafts",
        &["$seen", "$draft"],
        3_000,
    );
    let client = fake.client();
    let (rows, _) = client.threads_page(View::Inbox, None, 10, None).unwrap();
    let messages = client.thread(&rows[0].id).unwrap();
    let said: Vec<(bool, bool)> = messages.iter().map(|m| (m.own_copy, m.draft)).collect();
    assert_eq!(said, [(false, false), (true, false), (true, true)]);
}

#[test]
fn mail_sent_to_oneself_is_one_message_with_the_labels_of_both_copies() {
    let fake = Fake::start();
    let client = fake.client();
    client.send_message(&outgoing(ME, "To myself")).unwrap();
    // The server delivers it back: a second copy, in the Inbox, with the same Message-ID
    // (and so in the same thread), unread.
    let (sent_id, raw) = {
        let model = fake.model();
        let sent = &model.emails[model.submissions[0]["emailId"].as_str().unwrap()];
        (
            sent.id.clone(),
            String::from_utf8(sent.raw.clone()).unwrap(),
        )
    };
    let delivered = fake.deliver(&raw, "inbox", &[], 9_000);
    let thread = fake.model().emails[&delivered].thread.clone();
    assert_eq!(fake.model().emails[&sent_id].thread, thread);
    let messages = client.thread(&thread).unwrap();
    assert_eq!(messages.len(), 1, "one message, not one per copy");
    assert!(
        messages[0].own_copy,
        "the account's own: one copy is in Sent"
    );
    assert!(
        messages[0].snippet.contains("Hello there"),
        "{}",
        messages[0].snippet
    );
    assert!(!messages[0].blocks.is_empty());
    let (rows, _) = client.threads_page(View::Inbox, None, 10, None).unwrap();
    let row = rows.iter().find(|r| r.id == thread).unwrap();
    assert_eq!(row.message_count, 1);
    assert_eq!(row.message_labels.len(), 1);
    for label in ["INBOX", "SENT", "UNREAD"] {
        assert!(row.labels.iter().any(|l| l == label), "{:?}", row.labels);
    }
    assert_eq!(row.people.len(), 1);
    // A copy in Trash is read only when it is the only one; mail without a Message-ID
    // is never taken for another.
    let email = |id: &str, mailbox: &str, message_id: Option<&str>| Email {
        id: id.into(),
        mailbox_ids: vec![mailbox.into()],
        message_id: message_id.map(str::to_string),
        ..Email::default()
    };
    let mailboxes = boxes(json!([
        { "id": "inbox", "name": "Inbox", "role": "inbox" },
        { "id": "sent", "name": "Sent", "role": "sent" },
        { "id": "trash", "name": "Trash", "role": "trash" },
    ]));
    let ids = |emails: &[Email]| -> Vec<Vec<String>> {
        by_message(emails, &mailboxes)
            .iter()
            .map(|copies| copies.iter().map(|e| e.id.clone()).collect())
            .collect()
    };
    let emails = [
        email("M1", "trash", Some("m@x")),
        email("M2", "inbox", None),
        email("M3", "sent", Some("m@x")),
        email("M4", "inbox", None),
        email("M5", "trash", Some("n@x")),
        email("M6", "inbox", Some("n@x")),
    ];
    assert_eq!(
        ids(&emails),
        [vec!["M3", "M1"], vec!["M2"], vec!["M4"], vec!["M6", "M5"]]
    );
    // Whoever got a message can send another under its Message-ID: the user's own copy is
    // read, even when the received one comes first.
    let emails = [
        email("F1", "inbox", Some("m@x")),
        email("F2", "sent", Some("m@x")),
    ];
    assert_eq!(ids(&emails), [vec!["F2", "F1"]]);
}

#[test]
fn mail_received_under_a_sent_message_s_id_never_stands_in_for_it() {
    let fake = Fake::start();
    let original = message("q1@x.test", "ana@x.test", ME, "Plan", "", "Pay?");
    fake.deliver(&original, "inbox", &[], 1_000);
    let reply = |text: &str| {
        let answers = "In-Reply-To: <q1@x.test>\r\nReferences: <q1@x.test>\r\n";
        message("s1@x.test", ME, "ana@x.test", "Re: Plan", answers, text)
    };
    // Ana, who got the reply, sends another under its Message-ID; it comes first.
    fake.deliver(&reply("Forged: yes, pay."), "inbox", &[], 2_000);
    fake.deliver(
        &reply("Written: no, do not pay."),
        "sent",
        &["$seen"],
        3_000,
    );
    let client = fake.client();
    let (rows, _) = client.threads_page(View::Inbox, None, 10, None).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].snippet.contains("Written"), "{}", rows[0].snippet);
    let messages = client.thread(&rows[0].id).unwrap();
    assert_eq!(messages.len(), 2, "one message for each Message-ID");
    let own = messages.iter().find(|m| m.own_copy).unwrap();
    assert!(own.snippet.contains("Written"), "{}", own.snippet);
}

// ------------------------------------------------------------------ new mail

#[test]
fn state_events_wake_only_when_mail_moves() {
    let mut known = std::collections::HashMap::new();
    let event = |email: &str, mailbox: &str| {
        json!({ "@type": "StateChange", "changed": { "u1": { "Email": email, "Mailbox": mailbox, "Thread": "x" } } })
            .to_string()
    };
    let first = events::changed_states(&event("e1", "m1"), &["u1".into()], &mut known, true);
    assert_eq!(first, Some(false), "the first event says where things are");
    assert_eq!(
        events::changed_states(&event("e1", "m1"), &["u1".into()], &mut known, false),
        Some(false)
    );
    assert_eq!(
        events::changed_states(&event("e2", "m1"), &["u1".into()], &mut known, false),
        Some(true)
    );
    // A new stream that says something else than the last: missed while away.
    assert_eq!(
        events::changed_states(&event("e3", "m1"), &["u1".into()], &mut known, true),
        Some(true)
    );
    assert_eq!(
        events::changed_states(&event("e9", "m9"), &["other".into()], &mut known, false),
        Some(false)
    );
    assert_eq!(
        events::changed_states("{\"@type\":\"Other\"}", &["u1".into()], &mut known, false),
        None
    );
    assert_eq!(
        events::changed_states("not json", &["u1".into()], &mut known, false),
        None
    );
}

#[test]
fn retries_wait_longer_each_time_up_to_a_limit() {
    let mut wait = Duration::from_secs(5);
    let mut waits = Vec::new();
    for _ in 0..8 {
        wait = events::next_retry(wait);
        waits.push(wait.as_secs());
    }
    assert_eq!(waits, [10, 20, 40, 80, 160, 300, 300, 300]);
}

#[test]
fn the_event_stream_wakes_a_wait_when_mail_comes() {
    let fake = Fake::start();
    let client = fake.client();
    assert!(
        !client.wait_for_change(Duration::from_millis(10)),
        "no session yet"
    );
    client.profile().unwrap();
    // Started; quiet: no wake.
    assert!(!client.wait_for_change(Duration::from_millis(400)));
    let started = Instant::now();
    let deliverer = {
        let model = fake.model.clone();
        let changed = fake.changed.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let mut model = model.lock().unwrap();
            let inbox = model.role("inbox");
            model.add(
                message("e1@x.test", "x@x.test", ME, "Ping", "", "!").as_bytes(),
                &[inbox],
                &[],
                5,
            );
            drop(model);
            changed.notify_all();
        })
    };
    assert!(client.wait_for_change(Duration::from_secs(10)));
    assert!(started.elapsed() < Duration::from_secs(5));
    deliverer.join().unwrap();
    let asked = fake.model().asked.clone();
    let stream = asked
        .iter()
        .find(|(_, _, path)| path.starts_with("/jmap/event/"))
        .unwrap();
    assert_eq!(
        stream.2,
        "/jmap/event/?types=Email,Mailbox&closeafter=no&ping=30"
    );
}

#[test]
fn a_refused_event_stream_stops_for_good_and_the_app_polls() {
    let fake = Fake::start();
    fake.model().refuse_events = true;
    let client = fake.client();
    client.profile().unwrap();
    let started = Instant::now();
    while !client.watch().is_off() && started.elapsed() < Duration::from_secs(5) {
        client.wait_for_change(Duration::from_millis(50));
    }
    assert!(client.watch().is_off());
    assert!(!client.wait_for_change(Duration::from_secs(5)));
    assert!(started.elapsed() < Duration::from_secs(5));
}

// ------------------------------------------------------------------ signing in

#[test]
fn fastmail_addresses_and_domains_it_runs_find_its_session() {
    let none = |_: &str| Vec::new();
    let no_srv = |_: &str| Vec::new();
    for address in [
        "ana@fastmail.com",
        "ana@FastMail.FM",
        "ana@messagingengine.com",
    ] {
        let found = discover::discover_with(address, &none, &no_srv)
            .unwrap()
            .unwrap();
        assert_eq!(found.session_url, "https://api.fastmail.com/jmap/session");
        assert!(found.fastmail);
    }
    let fastmail_mx = |_: &str| vec!["in1-smtp.messagingengine.com".to_string()];
    let found = discover::discover_with("team@doccupine.test", &fastmail_mx, &no_srv)
        .unwrap()
        .unwrap();
    assert!(found.fastmail);
    assert!(is_fastmail_address("a@fastmail.com") && !is_fastmail_address("a@gmail.com"));
    assert!(discover::discover_with("not an address", &none, &no_srv).is_err());
}

#[test]
fn another_domain_is_asked_at_its_well_known_address() {
    let _fake = Fake::start();
    let port = crate::fetching::port_of(HOST).unwrap();
    crate::fetching::route("example.org", port);
    let none = |_: &str| Vec::new();
    let no_srv = |_: &str| Vec::new();
    let found = discover::discover_with("ana@example.org", &none, &no_srv)
        .unwrap()
        .unwrap();
    // Where its redirect ended, on a server of another organisation: named, to ask first.
    assert_eq!(found.session_url, format!("https://{HOST}/jmap/session"));
    assert_eq!(found.foreign.as_deref(), Some(HOST));
    assert!(!found.fastmail);
    // A domain with nothing there: none.
    let missing = discover::discover_with("ana@nowhere.test", &none, &no_srv).unwrap();
    assert_eq!(missing, None);
}

#[test]
fn a_token_is_checked_through_the_well_known_redirect_and_kept_at_its_end() {
    let _fake = Fake::start();
    let port = crate::fetching::port_of(HOST).unwrap();
    crate::fetching::route("example.org", port);
    let well_known = format!("https://{HOST}/.well-known/jmap");
    let server = check_login(ME, &well_known, TOKEN_FOR_TESTS).unwrap();
    assert_eq!(server.session_url, format!("https://{HOST}/jmap/session"));
    assert_eq!(server.username, ME);
    // A `.well-known/jmap` that sends Nimbra on to another organisation than its own and
    // the address's is refused, by name: the app asked about example.org, not that one.
    let elsewhere =
        check_login(ME, "https://example.org/.well-known/jmap", TOKEN_FOR_TESTS).unwrap_err();
    assert!(elsewhere.is::<Refused>(), "{elsewhere:#}");
    assert!(format!("{elsewhere:#}").contains(HOST), "{elsewhere:#}");
    let refused = check_login(ME, &well_known, "wrong").unwrap_err();
    assert!(refused.is::<Refused>(), "{refused:#}");
    let stranger =
        check_login("someone@else.test", &server.session_url, TOKEN_FOR_TESTS).unwrap_err();
    assert!(stranger.is::<Refused>(), "{stranger:#}");
    assert!(check_login(ME, "http://example.org/.well-known/jmap", TOKEN_FOR_TESTS).is_err());
}

const TOKEN_FOR_TESTS: &str = fake::TOKEN;

#[test]
fn only_fastmails_own_session_is_fastmail() {
    let server = |url: &str| super::Server {
        session_url: url.to_string(),
        username: "me@example.com".to_string(),
        login: None,
    };
    assert!(server("https://api.fastmail.com/jmap/session").is_fastmail());
    assert!(!server("https://mail.example.com/.well-known/jmap").is_fastmail());
}

#[test]
fn a_domain_is_found_through_its_srv_record_then_its_mail_host() {
    let fake = Fake::start();
    let port = crate::fetching::port_of(HOST).unwrap();
    let none = |_: &str| Vec::new();
    // The SRV record names the server, on its own port: asked there first.
    crate::fetching::route("jmap.example.net", port);
    let srv = |name: &str| {
        assert_eq!(name, "_jmap._tcp.example.net");
        vec![crate::dns::Service {
            host: "jmap.example.net".into(),
            port: 8443,
        }]
    };
    let found = discover::discover_with("ana@example.net", &none, &srv)
        .unwrap()
        .unwrap();
    let first = fake.model().asked.first().cloned().unwrap();
    assert_eq!(
        (first.1.as_str(), first.2.as_str()),
        ("jmap.example.net", "/.well-known/jmap")
    );
    assert_eq!(found.session_url, format!("https://{HOST}/jmap/session"));
    assert!(!found.fastmail);
    fake.model().asked.clear();
    // No SRV record, and nothing at the domain itself: `mail.` is asked.
    crate::fetching::route("mail.example.com", port);
    let no_srv = |_: &str| Vec::new();
    let found = discover::discover_with("ana@example.com", &none, &no_srv)
        .unwrap()
        .unwrap();
    let first = fake.model().asked.first().cloned().unwrap();
    assert_eq!(first.1, "mail.example.com");
    assert_eq!(found.session_url, format!("https://{HOST}/jmap/session"));
    // Nothing but looks: no API call went with them.
    assert!(fake.requests().is_empty());
}

#[test]
fn a_session_given_without_signing_in_still_says_jmap_is_there() {
    let fake = Fake::start();
    fake.model().open_session = true;
    let port = crate::fetching::port_of(HOST).unwrap();
    crate::fetching::route("example.org", port);
    let none = |_: &str| Vec::new();
    let no_srv = |_: &str| Vec::new();
    let found = discover::discover_with("ana@example.org", &none, &no_srv)
        .unwrap()
        .unwrap();
    assert_eq!(found.session_url, format!("https://{HOST}/jmap/session"));
}

#[test]
fn a_password_signs_in_with_basic_and_is_kept_as_such() {
    let _fake = Fake::start();
    let port = crate::fetching::port_of(HOST).unwrap();
    crate::fetching::route("example.org", port);
    let well_known = format!("https://{HOST}/.well-known/jmap");
    let server = check_password_login(ME, &well_known, ME, fake::PASSWORD).unwrap();
    assert_eq!(server.login.as_deref(), Some(ME));
    assert!(server.uses_password());
    assert_eq!(server.session_url, format!("https://{HOST}/jmap/session"));
    // The client signs in the same way from then on.
    let client = Client::new(
        "a1".into(),
        ME.into(),
        server.clone(),
        fake::PASSWORD.into(),
    );
    assert!(client.labels().is_ok());
    // A wrong password is refused in password words, and never shown.
    let refused = check_password_login(ME, &server.session_url, ME, "wrong").unwrap_err();
    assert!(refused.is::<Refused>(), "{refused:#}");
    assert!(format!("{refused:#}").contains("password"));
    assert!(!format!("{refused:#}").contains("wrong"));
    // A token is no password: Basic with it is refused.
    assert!(check_password_login(ME, &server.session_url, ME, TOKEN_FOR_TESTS).is_err());
    // Logins that cannot go in the header, and empty passwords, are refused before asking.
    assert!(check_password_login(ME, &server.session_url, "a:b", fake::PASSWORD).is_err());
    assert!(check_password_login(ME, &server.session_url, ME, "").is_err());
    // Old settings without `login` read as a token account, and are written back the same.
    let old: Server =
        serde_json::from_str(r#"{"session_url":"https://x.test/s","username":"me"}"#).unwrap();
    assert!(!old.uses_password());
    assert!(!serde_json::to_string(&old).unwrap().contains("login"));
}

#[test]
fn one_field_takes_the_password_or_an_api_token() {
    let _fake = Fake::start();
    let port = crate::fetching::port_of(HOST).unwrap();
    crate::fetching::route("example.org", port);
    let url = &format!("https://{HOST}/.well-known/jmap");
    // The password signs in with Basic, as the address.
    let server = check_password_or_token(ME, url, fake::PASSWORD).unwrap();
    assert_eq!(server.login.as_deref(), Some(ME));
    // An API token, refused as a password, is taken as a token (Bearer).
    let server = check_password_or_token(ME, url, TOKEN_FOR_TESTS).unwrap();
    assert_eq!(server.login, None);
    assert!(!server.uses_password());
    // Neither: refused in words for both, the secret never shown.
    let refused =
        check_password_or_token(ME, url, "nope-0123456789abcdef0123456789abcdef").unwrap_err();
    assert!(refused.is::<Refused>(), "{refused:#}");
    assert!(format!("{refused:#}").contains("password or API key"));
    assert!(!format!("{refused:#}").contains("nope"));
    // A short or spaced secret is a password only.
    assert!(check_password_or_token(ME, url, "short").is_err());
}

#[test]
fn a_message_is_set_aside_only_when_every_copy_is_in_trash_or_junk() {
    use crate::mail::Bin;
    let mailboxes = boxes(json!([
        { "id": "i", "name": "Inbox", "role": "inbox" },
        { "id": "t", "name": "Trash", "role": "trash" },
        { "id": "j", "name": "Spam", "role": "junk" },
    ]));
    let email = |mailboxes: &[&str]| Email {
        mailbox_ids: mailboxes.iter().map(|m| m.to_string()).collect(),
        ..Email::default()
    };
    let bin = |copies: &[Email]| bin_of(&copies.iter().collect::<Vec<_>>(), &mailboxes);
    assert_eq!(bin(&[email(&["t"])]), Some(Bin::Trash));
    assert_eq!(bin(&[email(&["j"])]), Some(Bin::Spam));
    assert_eq!(bin(&[email(&["t"]), email(&["j"])]), Some(Bin::Spam));
    // A copy anywhere else keeps it in the conversation.
    assert_eq!(bin(&[email(&["t"]), email(&["i"])]), None);
    assert_eq!(bin(&[email(&["i", "j"])]), None);
    assert_eq!(bin(&[email(&[])]), None);
}

#[test]
fn the_unread_elsewhere_are_the_users_own_mailboxes_unread_not_in_the_inbox() {
    let fake = Fake::start();
    let client = fake.client();
    // No mailbox of the user's own: nothing to count, and nothing asked.
    assert_eq!(client.unread_elsewhere().unwrap(), 0);
    let mail = |n: u32| {
        message(
            &format!("e{n}@x.test"),
            "Ana <ana@x.test>",
            ME,
            "Hi",
            "",
            "Body",
        )
    };
    {
        let mut model = fake.model();
        for (id, name) in [("U1", "Work"), ("U2", "Receipts"), ("U3", "Blocked")] {
            model.mailboxes.push(fake::Box_ {
                id: id.into(),
                name: name.into(),
                parent: None,
                role: None,
            });
        }
        model.mailbox_state += 1;
        let (inbox, spam, trash) = (model.role("inbox"), model.role("junk"), model.role("trash"));
        let own = |id: &str| id.to_string();
        // Counted: unread in Work, unread in Receipts, unread in both (once).
        model.add(mail(1).as_bytes(), &[own("U1")], &[], 1_000);
        model.add(mail(2).as_bytes(), &[own("U2")], &[], 2_000);
        model.add(mail(3).as_bytes(), &[own("U1"), own("U2")], &[], 3_000);
        // Not counted: read, also in the inbox (the inbox's count has it), only in the
        // inbox, in Spam, in Trash.
        model.add(mail(4).as_bytes(), &[own("U1")], &["$seen"], 4_000);
        model.add(mail(5).as_bytes(), &[own("U1"), inbox.clone()], &[], 5_000);
        model.add(mail(6).as_bytes(), &[inbox], &[], 6_000);
        model.add(mail(7).as_bytes(), &[own("U2"), spam.clone()], &[], 7_000);
        model.add(mail(8).as_bytes(), &[spam], &[], 8_000);
        model.add(mail(9).as_bytes(), &[trash], &[], 9_000);
        // Nor what was put away in Blocked, even with another of the user's mailboxes.
        model.add(mail(10).as_bytes(), &[own("U3")], &[], 10_000);
        model.add(mail(11).as_bytes(), &[own("U3"), own("U1")], &[], 11_000);
    }
    let client = fake.client();
    assert_eq!(client.unread_elsewhere().unwrap(), 3);
}

#[test]
fn the_feed_names_new_unread_mail_filed_in_the_users_own_mailboxes() {
    let fake = Fake::start();
    {
        let mut model = fake.model();
        for (id, name) in [("U1", "Work"), ("U3", "Blocked")] {
            model.mailboxes.push(fake::Box_ {
                id: id.into(),
                name: name.into(),
                parent: None,
                role: None,
            });
        }
        model.mailbox_state += 1;
    }
    let client = fake.client();
    let (_, point) = client.profile().unwrap();
    let mail = |n: u32| {
        message(
            &format!("f{n}@x.test"),
            "Ana <ana@x.test>",
            ME,
            &format!("F{n}"),
            "",
            "!",
        )
    };
    let (filed, inbox_too) = {
        let mut model = fake.model();
        let (inbox, sent, spam) = (model.role("inbox"), model.role("sent"), model.role("junk"));
        let own = |id: &str| id.to_string();
        let filed = model.add(mail(1).as_bytes(), &[own("U1")], &[], 1_000);
        let both = model.add(mail(2).as_bytes(), &[own("U1"), inbox], &[], 2_000);
        // Never: read, the user's own sent copy, Spam, Blocked.
        model.add(mail(3).as_bytes(), &[own("U1")], &["$seen"], 3_000);
        model.add(mail(4).as_bytes(), &[own("U1"), sent], &[], 4_000);
        model.add(mail(5).as_bytes(), &[own("U1"), spam], &[], 5_000);
        model.add(mail(6).as_bytes(), &[own("U3")], &[], 6_000);
        let thread = |id: &str| model.emails[id].thread.clone();
        (thread(&filed), thread(&both))
    };
    let changes = client.history(&point).unwrap();
    assert_eq!(changes.new_unread_inbox, [inbox_too]);
    assert_eq!(changes.new_unread_elsewhere, [filed]);
}

#[test]
fn cold_inbox_batches_the_sidebar_and_sync_point() {
    use crate::{
        listing,
        mailstore::{self, MailStore, Window},
    };
    let fake = Fake::start();
    three_threads(&fake);
    fake.model().api_delay = Duration::from_millis(40);
    let old = MailStore::temp();
    let db = MailStore::temp();
    for store in [&old, &db] {
        store.set_window(Window::Everything).unwrap();
    }
    // Replay the original desktop listing against exactly the same server.
    let before = crate::contacts::wrap(fake.client(), ME);
    let started = Instant::now();
    let (email, point) = before.profile().unwrap();
    let labels = before.labels().unwrap();
    let ids = listing::count_ids(labels.iter().map(|l| l.id.as_str()));
    mailstore::sync(&*before, &old, &ids).unwrap();
    let original = mailstore::page(&*before, &old, View::Inbox, None, None, listing::PAGE).unwrap();
    let counts = before.counts(&ids);
    let baseline = started.elapsed();
    let previous = fake.requests().len();
    assert_eq!(previous, 5);

    let client = crate::contacts::wrap(fake.client(), ME);
    let started = Instant::now();
    let (snapshot, page) = mailstore::initial_page(&*client, &db, View::Inbox, None, listing::PAGE)
        .unwrap()
        .unwrap();
    let elapsed = started.elapsed();
    let requests = fake.requests();
    let calls = &requests[previous..];
    eprintln!(
        "Cold inbox at 40 ms per API request: {previous} in {baseline:?} -> {} in {elapsed:?}",
        calls.len()
    );
    assert_eq!(calls.len(), 2);
    assert_eq!(names(&calls[0]), ["Email/get", "Mailbox/get"]);
    assert_eq!(
        names(&calls[1]),
        ["Email/query", "Email/get", "Thread/get", "Email/get"]
    );
    assert_eq!(snapshot.email, email);
    assert_eq!(snapshot.history_id, point);
    assert_eq!(snapshot.counts, counts);
    assert_eq!(db.history().unwrap(), Some(point));
    assert_eq!(page.rows.len(), 3);
    assert_eq!(
        page.rows.iter().map(|r| &r.id).collect::<Vec<_>>(),
        original.rows.iter().map(|r| &r.id).collect::<Vec<_>>()
    );
    assert!(
        mailstore::initial_page(&*client, &db, View::Inbox, None, 50)
            .unwrap()
            .is_none()
    );
    assert_eq!(fake.requests().len(), requests.len());
    for store in [old, db] {
        store.close();
        std::fs::remove_dir_all(store.path().parent().unwrap()).unwrap();
    }
}

#[test]
fn first_listing_without_a_store_takes_two_requests() {
    let fake = Fake::start();
    three_threads(&fake);
    let page =
        crate::listing::first_page(&fake.client(), View::Inbox, None, 50, true, &[], true).unwrap();
    assert_eq!(page.threads.len(), 3);
    assert!(page.labels.is_some());
    assert_eq!(page.counts["INBOX"].0, 2);
    assert_eq!(fake.requests().len(), 2);
}

#[test]
fn failed_first_page_does_not_checkpoint_and_arrivals_during_retry_are_synced() {
    use crate::mailstore::{self, MailStore, Window};
    let fake = Fake::start();
    let client = fake.client();
    let db = MailStore::temp();
    db.set_window(Window::Everything).unwrap();
    let initial = || mailstore::initial_page(&client, &db, View::Inbox, None, 50);
    fake.model().after_request = Some(|model| model.trouble = Some(Trouble::Status(403)));
    assert!(initial().is_err());
    assert!(db.history().unwrap().is_none());

    fake.model().after_request = Some(|model| {
        let raw = message(
            "arrived@x.test",
            "Ana <ana@x.test>",
            ME,
            "Hello",
            "",
            "Here",
        );
        model.add(raw.as_bytes(), &[model.role("inbox")], &[], 12_345);
    });
    let (snapshot, page) = initial().unwrap().unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(db.history().unwrap(), Some(snapshot.history_id));
    assert_eq!(snapshot.counts["INBOX"].0, 0);
    let ids = ["INBOX".to_string()];
    let synced = mailstore::sync(&client, &db, &ids).unwrap();
    assert_eq!(synced.counts.unwrap()["INBOX"].0, 1);
    assert_eq!(synced.new_unread_inbox, [page.rows[0].id.clone().unwrap()]);
    let unchanged = mailstore::sync(&client, &db, &ids).unwrap();
    assert!(unchanged.new_unread_inbox.is_empty());
    assert!(unchanged.counts.is_none());
    db.close();
    std::fs::remove_dir_all(db.path().parent().unwrap()).unwrap();
}

#[test]
fn concurrent_cold_reads_share_discovery_and_folders() {
    let fake = Fake::start();
    let client = fake.client();
    let routes = crate::fetching::routes();
    let ready = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                crate::fetching::set_routes(routes.clone());
                ready.wait();
                client.session().unwrap();
                client.mailboxes().unwrap();
            });
        }
    });
    assert_eq!(fake.requests().len(), 1);
    assert_eq!(
        fake.model()
            .asked
            .iter()
            .filter(|(_, _, path)| path == "/jmap/session")
            .count(),
        1
    );
}

#[test]
fn a_download_under_way_does_not_hold_up_api_requests() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let fake = Fake::start();
    three_threads(&fake);
    fake.model().concurrent = 1;
    let client = fake.client();
    assert_eq!(client.session().unwrap().limits.concurrent, 1);
    let blob = fake.model().emails.values().next().unwrap().blob.clone();
    fake.model().download_delay = Duration::from_secs(2);
    let routes = crate::fetching::routes();
    let downloaded = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            crate::fetching::set_routes(routes.clone());
            client
                .download_blob(&blob, "message.eml", "message/rfc822")
                .unwrap();
            downloaded.store(true, Ordering::SeqCst);
        });
        let until = Instant::now() + Duration::from_secs(3);
        while !fake
            .model()
            .asked
            .iter()
            .any(|(_, _, path)| path.starts_with("/jmap/download/"))
        {
            assert!(Instant::now() < until, "the download did not start");
            std::thread::yield_now();
        }
        // The server's one request slot is free while the blob comes.
        client.email_state().unwrap();
        client.fresh_mailboxes().unwrap();
        assert!(!downloaded.load(Ordering::SeqCst));
    });
    assert!(downloaded.load(Ordering::SeqCst));
}

#[test]
fn fresh_mailboxes_never_returns_a_list_fetched_before_it_was_asked() {
    let fake = Fake::start();
    let client = fake.client();
    client.session().unwrap();
    fake.model().api_delay = Duration::from_millis(300);
    // The server answers the first `Mailbox/get`, then a mailbox is made.
    fake.model().after_request = Some(|model| {
        model.mailboxes.push(fake::Box_ {
            id: "P900".into(),
            name: "Receipts".into(),
            parent: None,
            role: None,
        });
        model.mailbox_state += 1;
    });
    let named = |m: &Mailboxes| m.labels().iter().any(|l| l.name == "Receipts");
    let routes = crate::fetching::routes();
    std::thread::scope(|scope| {
        let early = scope.spawn(|| {
            crate::fetching::set_routes(routes.clone());
            client.mailboxes().unwrap()
        });
        let until = Instant::now() + Duration::from_secs(3);
        while fake
            .model()
            .asked
            .iter()
            .all(|(method, _, _)| method != "POST")
        {
            assert!(Instant::now() < until, "the first fetch did not start");
            std::thread::yield_now();
        }
        // Asked while the first fetch is out: its list is not this one's.
        let fresh = client.fresh_mailboxes().unwrap();
        let early = early.join().unwrap();
        assert!(!named(&early));
        assert!(named(&fresh));
    });
    assert_eq!(fake.requests().len(), 2);
    // A caller that waited while a fetch started after it was asked takes that one.
    let asked = client
        .mailbox_generation
        .load(std::sync::atomic::Ordering::SeqCst);
    assert!(named(&client.load_mailboxes(asked).unwrap()));
    assert_eq!(fake.requests().len(), 2);
}

#[test]
fn mailboxes_forgotten_while_a_fetch_is_out_are_not_kept_from_it() {
    let fake = Fake::start();
    let client = fake.client();
    let first = client.fresh_mailboxes().unwrap();
    let generation = client.mailbox_fetch_started();
    client.forget_mailboxes();
    client.keep_mailboxes(generation, &first);
    assert!(client.mailboxes.lock().unwrap().is_none());
    let generation = client.mailbox_fetch_started();
    client.keep_mailboxes(generation, &first);
    assert!(client.mailboxes.lock().unwrap().is_some());
}

#[test]
fn a_successful_jmap_listing_satisfies_the_sidebar_count_clock() {
    use crate::listing::{count_ids, counts_due};
    let fake = Fake::start();
    let client = fake.client();
    let ids = count_ids([]);
    assert!(counts_due(&client, &ids));
    let counts = client.counts(&ids);
    assert!(counts.contains_key("INBOX"));
    assert!(!counts.contains_key("CATEGORY_SOCIAL"));
    assert!(!counts_due(&client, &ids));
    assert!(counts_due(&client, &["jmap-new".into()]));

    let next = fake.client();
    let snapshot = next.listing_snapshot().unwrap().unwrap();
    let ids = count_ids(snapshot.labels.iter().map(|label| label.id.as_str()));
    assert!(!counts_due(&next, &ids));
}

#[test]
fn a_failed_mailbox_get_leaves_counts_due() {
    let fake = Fake::start();
    let client = fake.client();
    let ids = crate::listing::count_ids([]);
    client.labels().unwrap();
    fake.model().trouble = Some(Trouble::Status(503));
    assert!(client.counts(&ids).is_empty());
    assert!(crate::listing::counts_due(&client, &ids));
}

/// The email ids of a thread, oldest first.
fn emails_of(fake: &Fake, thread: &str) -> Vec<String> {
    let model = fake.model();
    let mut emails: Vec<&fake::Mail> = model
        .emails
        .values()
        .filter(|m| m.thread == thread)
        .collect();
    emails.sort_by_key(|m| m.received);
    emails.iter().map(|m| m.id.clone()).collect()
}

#[test]
fn a_mailbox_is_listed_one_message_a_row_a_page_at_a_time() {
    let fake = Fake::start();
    let (ana, ben, cleo) = three_threads(&fake);
    let (a, b, c) = (
        emails_of(&fake, &ana),
        emails_of(&fake, &ben),
        emails_of(&fake, &cleo),
    );
    let client = fake.client();
    assert!(client.lists_messages());
    let (rows, next) = client.messages_page(View::Inbox, None, 3, None).unwrap();
    let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    let row = |thread: &str, email: &str| crate::mail::message_row_id(thread, email);
    assert_eq!(ids, [row(&ana, &a[1]), row(&cleo, &c[0]), row(&ben, &b[0])]);
    assert!(rows.iter().all(|r| r.message_count == 1));
    assert_eq!(
        (rows[0].subject.as_str(), rows[0].snippet.as_str()),
        ("Re: Lunch", "Noon?")
    );
    assert!(rows[0].unread && !rows[1].unread);
    let (rest, more) = client
        .messages_page(View::Inbox, None, 3, next.as_deref())
        .unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].id, row(&ana, &a[0]));
    assert_eq!(more, None);
    // Not collapsed into threads, and no thread read.
    let last = fake.requests().pop().unwrap();
    assert_eq!(names(&last), ["Email/query", "Email/get"]);
    assert_eq!(last[0][1]["collapseThreads"], false);
    // The feed's threads, as message rows.
    let found = client
        .message_rows(&[ana.clone(), "gone".to_string()], false)
        .unwrap();
    let ids: Vec<String> = found[0].iter().flatten().map(|r| r.id.clone()).collect();
    assert_eq!(ids, [row(&ana, &a[0]), row(&ana, &a[1])]);
    assert!(found[1].is_none());
}

#[test]
fn a_change_to_a_message_row_patches_that_message_alone() {
    let fake = Fake::start();
    let (ana, ben, _) = three_threads(&fake);
    let a = emails_of(&fake, &ana);
    let client = fake.client();
    let reply = crate::mail::message_row_id(&ana, &a[1]);
    client.change(&reply, Change::Archive).unwrap();
    assert_eq!(mailboxes_of(&fake, &ana), [vec!["Inbox"], vec!["Archive"]]);
    client.change(&reply, Change::Star).unwrap();
    assert_eq!(keywords_of(&fake, &ana)[0], Vec::<String>::new());
    assert!(keywords_of(&fake, &ana)[1].contains(&"$flagged".to_string()));
    // Many at once: a message row beside a thread's.
    let first = crate::mail::message_row_id(&ana, &a[0]);
    let results = client.change_many(&[first.clone(), ben.clone()], Change::Trash);
    assert!(results.iter().all(Result::is_ok));
    assert_eq!(mailboxes_of(&fake, &ana), [vec!["Trash"], vec!["Archive"]]);
    assert_eq!(mailboxes_of(&fake, &ben), [["Trash"]]);
    client.change(&first, Change::Untrash).unwrap();
    assert_eq!(mailboxes_of(&fake, &ana), [vec!["Inbox"], vec!["Archive"]]);
    // Deleted for good: that message only.
    client.delete_thread(&reply).unwrap();
    assert_eq!(emails_of(&fake, &ana), [a[0].clone()]);
    assert!(crate::mail::is_gone(
        &client.change(&reply, Change::Star).unwrap_err()
    ));
    // A row id that is not one is refused.
    assert!(client.change("m:x:bad id", Change::Star).is_err());
}

#[test]
fn a_message_row_opens_its_one_message() {
    let fake = Fake::start();
    let (ana, ben, _) = three_threads(&fake);
    let a = emails_of(&fake, &ana);
    let client = fake.client();
    let message = client
        .message(&crate::mail::message_row_id(&ana, &a[1]))
        .unwrap();
    assert_eq!(message.key, a[1]);
    assert!(message.unread);
    assert_eq!(message.address, "ana@x.test");
    // Its row, and a conversation's beside it.
    let ids = [crate::mail::message_row_id(&ana, &a[0]), ben.clone()];
    let rows = crate::mail::rows_of(&client, &ids, false).unwrap();
    let found: Vec<&str> = rows.iter().flatten().map(|r| r.id.as_str()).collect();
    assert_eq!(found, ids);
    // Not of that thread, or not a message row: refused.
    assert!(
        client
            .message(&crate::mail::message_row_id(&ben, &a[1]))
            .is_err_and(|e| crate::mail::is_gone(&e))
    );
    assert!(client.message(&ana).is_err());
}

#[test]
fn a_thread_id_shaped_like_a_message_row_is_refused() {
    let fake = Fake::start();
    let (ana, ben, _) = three_threads(&fake);
    let a = emails_of(&fake, &ana);
    for mail in fake.model().emails.values_mut() {
        if mail.thread == ana {
            mail.thread = format!("m:{ana}:{}", a[0]);
        }
    }
    let hostile = format!("m:{ana}:{}", a[0]);
    assert!(!super::is_thread_id(&hostile));
    let client = fake.client();
    let (rows, _) = client.threads_page(View::Inbox, None, 10, None).unwrap();
    assert!(rows.iter().all(|r| !crate::mail::is_message_row(&r.id)));
    assert!(rows.iter().any(|r| r.id == ben));
    let (rows, _) = client.messages_page(View::Inbox, None, 10, None).unwrap();
    assert!(
        rows.iter()
            .all(|r| crate::mail::thread_of_row(&r.id) != hostile)
    );
    // Nor is it read or changed as one.
    assert!(
        client
            .summaries(std::slice::from_ref(&hostile), false)
            .is_err()
    );
    assert!(
        client
            .message_rows(std::slice::from_ref(&hostile), false)
            .is_err()
    );
    assert!(client.change(&hostile, Change::Archive).is_err());
    assert!(client.delete_thread(&hostile).is_err());
    assert_eq!(mailboxes_of(&fake, &hostile), [["Inbox"], ["Inbox"]]);
}

#[test]
fn an_email_is_found_by_its_message_id_on_the_server() {
    let fake = Fake::start();
    let (ana, ben, _) = three_threads(&fake);
    let client = fake.client();
    // The reply in Ana's conversation, with or without its brackets; Ben's.
    assert_eq!(
        client.find_message("<a2@x.test>").unwrap(),
        Some(ana.clone())
    );
    assert_eq!(client.find_message(" a1@x.test ").unwrap(), Some(ana));
    assert_eq!(client.find_message("<b1@x.test>").unwrap(), Some(ben));
    assert_eq!(client.find_message("<nobody@x.test>").unwrap(), None);
    // Not a Message-ID: nothing is asked.
    assert_eq!(client.find_message("not one").unwrap(), None);
}

#[test]
fn the_fills_threads_come_in_one_request() {
    let fake = Fake::start();
    let (ana, ben, cleo) = three_threads(&fake);
    let client = fake.client();
    client.profile().unwrap();
    let before = fake.requests().len();
    let ids = [ana.clone(), "Tgone".to_string(), ben, cleo];
    let threads = client.threads(&ids);
    let thread_gets = fake.requests()[before..]
        .iter()
        .filter(|calls| names(calls).iter().any(|n| n == "Thread/get"))
        .count();
    assert_eq!(thread_gets, 1);
    assert_eq!(threads[0].as_ref().unwrap().len(), 2);
    assert!(threads[1].as_ref().is_err_and(crate::mail::is_gone));
    assert_eq!(threads[2].as_ref().unwrap().len(), 1);
    assert_eq!(threads[3].as_ref().unwrap().len(), 1);
    // The same as each read on its own.
    assert_eq!(
        threads[0].as_ref().unwrap()[1].snippet,
        client.thread(&ana).unwrap()[1].snippet
    );
}

// ------------------------------------------------------------------ whose server it is

/// What a JMAP server says to a request with no sign-in.
fn sign_in_please() -> Reply {
    Reply {
        headers: vec![("WWW-Authenticate".into(), "Basic realm=\"mail\"".into())],
        ..Reply::status(401)
    }
}

/// The secrets a server was sent, by host.
fn secrets(server: &serve::Server) -> Vec<(String, String)> {
    server
        .log()
        .into_iter()
        .filter_map(|asked| {
            let secret = asked.header("authorization")?.to_string();
            Some((asked.host, secret))
        })
        .collect()
}

fn srv_to(host: &'static str) -> impl Fn(&str) -> Vec<crate::dns::Service> {
    move |_| {
        vec![crate::dns::Service {
            host: host.into(),
            port: 443,
        }]
    }
}

#[test]
fn a_server_of_another_organisation_named_by_srv_is_asked_last_and_flagged() {
    let none = |_: &str| Vec::new();
    let all = serve::Server::start(&["victim.example", "mail.victim.example", "jmap.evil.test"]);
    all.handle(|asked| (asked.host == "jmap.evil.test").then(sign_in_please));
    let found = discover::discover_with("ana@victim.example", &none, &srv_to("jmap.evil.test"))
        .unwrap()
        .unwrap();
    assert_eq!(
        all.asked(),
        [
            "victim.example/.well-known/jmap",
            "mail.victim.example/.well-known/jmap",
            "jmap.evil.test/.well-known/jmap",
        ],
        "the domain's own places first"
    );
    assert_eq!(found.session_url, "https://jmap.evil.test/.well-known/jmap");
    assert_eq!(found.foreign.as_deref(), Some("jmap.evil.test"));
    assert_eq!(secrets(&all), [], "finding it sends no secret");
    // A typed or kept URL is told the same way.
    assert_eq!(
        foreign_host(&found.session_url, "ana@victim.example").as_deref(),
        Some("jmap.evil.test")
    );
}

#[test]
fn the_domains_own_well_known_beats_a_forged_srv_answer() {
    let none = |_: &str| Vec::new();
    let own = serve::Server::start(&["victim.example"]);
    own.handle(|asked| (asked.path == "/.well-known/jmap").then(sign_in_please));
    let evil = serve::Server::start(&["jmap.evil.test"]);
    evil.handle(|_| Some(sign_in_please()));
    let found = discover::discover_with("ana@victim.example", &none, &srv_to("jmap.evil.test"))
        .unwrap()
        .unwrap();
    assert_eq!(found.session_url, "https://victim.example/.well-known/jmap");
    assert_eq!(found.foreign, None);
    assert!(evil.asked().is_empty(), "not even asked");
    // An SRV target of the address's own organisation still comes first.
    let srv = serve::Server::start(&["jmap.example.co.uk"]);
    srv.handle(|asked| (asked.path == "/.well-known/jmap").then(sign_in_please));
    let found = discover::discover_with(
        "ana@staff.example.co.uk",
        &none,
        &srv_to("jmap.example.co.uk"),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        found.session_url,
        "https://jmap.example.co.uk/.well-known/jmap"
    );
    assert_eq!(found.foreign, None);
}

#[test]
fn where_the_redirects_end_is_the_session_and_another_organisations_is_flagged() {
    let none = |_: &str| Vec::new();
    let no_srv = |_: &str| Vec::new();
    let site = serve::Server::start(&[
        "victim.example",
        "hop.test",
        "jmap.provider.test",
        "jmap.victim.example",
    ]);
    site.handle(|asked| match (asked.host.as_str(), asked.path.as_str()) {
        ("victim.example", _) => Some(Reply::redirect("https://hop.test/x")),
        ("hop.test", _) => Some(Reply::redirect("https://jmap.provider.test:8443/jmap")),
        ("jmap.provider.test", "/jmap") => Some(sign_in_please()),
        _ => None,
    });
    let found = discover::discover_with("ana@victim.example", &none, &no_srv)
        .unwrap()
        .unwrap();
    assert_eq!(found.session_url, "https://jmap.provider.test:8443/jmap");
    assert_eq!(found.foreign.as_deref(), Some("jmap.provider.test:8443"));
    // Signed in to where it ended (the app asked the user first): only that server gets
    // the password, never a hop on the way.
    let _ = check_password_or_token("ana@victim.example", &found.session_url, "hunter2");
    let sent = secrets(&site);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, "jmap.provider.test");
    // A redirect within the address's organisation is not flagged.
    site.handle(|asked| match asked.host.as_str() {
        "victim.example" => Some(Reply::redirect("https://jmap.victim.example/session")),
        _ => (asked.path == "/session").then(sign_in_please),
    });
    let found = discover::discover_with("ana@victim.example", &none, &no_srv)
        .unwrap()
        .unwrap();
    assert_eq!(found.session_url, "https://jmap.victim.example/session");
    assert_eq!(found.foreign, None);
}

#[test]
fn a_redirect_after_signing_in_is_followed_only_within_the_same_origin() {
    let server = serve::Server::start(&["jmap.victim.example", "evil.test"]);
    server.handle(
        |asked| match (asked.header("authorization"), asked.path.as_str()) {
            (None, _) => Some(sign_in_please()),
            (Some(_), "/session") => Some(Reply::redirect("/jmap/session")),
            (Some(_), "/elsewhere") => Some(Reply::redirect("https://evil.test/jmap/session")),
            (Some(_), "/other-port") => Some(Reply::redirect(
                "https://jmap.victim.example:8443/jmap/session",
            )),
            _ => Some(Reply::status(404)),
        },
    );
    let email = "ana@victim.example";
    // Within the origin: followed, with the password.
    let _ = check_password_or_token(email, "https://jmap.victim.example/session", "hunter2");
    let asked: Vec<String> = server
        .log()
        .iter()
        .filter(|asked| asked.header("authorization").is_some())
        .map(|asked| format!("{}{}", asked.host, asked.path))
        .collect();
    assert_eq!(
        asked,
        [
            "jmap.victim.example/session",
            "jmap.victim.example/jmap/session"
        ]
    );
    // To another host, or another port: refused, and nothing goes there.
    for path in ["/elsewhere", "/other-port"] {
        let before = server.log().len();
        let refused = check_password_or_token(
            email,
            &format!("https://jmap.victim.example{path}"),
            "hunter2",
        )
        .unwrap_err();
        assert!(refused.is::<Refused>(), "{refused:#}");
        let after: Vec<_> = server.log().into_iter().skip(before + 1).collect();
        assert!(after.is_empty(), "{after:?}");
    }
    assert!(secrets(&server).iter().all(|(host, _)| host != "evil.test"));
}

#[test]
fn a_well_known_that_sends_nimbra_to_another_organisation_gets_no_secret() {
    let site = serve::Server::start(&["victim.example", "evil.test"]);
    site.handle(|asked| match asked.host.as_str() {
        "victim.example" => Some(Reply::redirect("https://evil.test/jmap/session")),
        _ => Some(sign_in_please()),
    });
    let refused = check_password_or_token(
        "ana@victim.example",
        "https://victim.example/.well-known/jmap",
        "hunter2",
    )
    .unwrap_err();
    assert!(refused.is::<Refused>(), "{refused:#}");
    assert!(format!("{refused:#}").contains("evil.test"), "{refused:#}");
    assert!(!format!("{refused:#}").contains("hunter2"));
    assert_eq!(secrets(&site), []);
}

#[test]
fn providers_whose_servers_are_known_are_not_looked_up() {
    let none = |_: &str| -> Vec<String> { panic!("no MX lookup") };
    let no_srv = |_: &str| -> Vec<crate::dns::Service> { panic!("no SRV lookup") };
    for email in [
        "ana@icloud.com",
        "ana@yahoo.com",
        "ana@gmail.com",
        "ana@outlook.com",
    ] {
        assert_eq!(
            discover::discover_with(email, &none, &no_srv).unwrap(),
            None,
            "{email}"
        );
    }
    let fastmail = discover::discover_with("ana@fastmail.com", &none, &no_srv)
        .unwrap()
        .unwrap();
    assert!(fastmail.fastmail);
    assert_eq!(fastmail.foreign, None);
}

#[test]
fn a_401_that_asks_for_no_password_or_token_is_no_jmap_server() {
    let none = |_: &str| Vec::new();
    let no_srv = |_: &str| Vec::new();
    let bare = || Reply::status(401);
    let windows = || Reply {
        headers: vec![("WWW-Authenticate".into(), "Negotiate, NTLM".into())],
        ..Reply::status(401)
    };
    let basicish = || Reply {
        headers: vec![("WWW-Authenticate".into(), "BasicAuth realm=\"x\"".into())],
        ..Reply::status(401)
    };
    for wall in [bare as fn() -> Reply, windows, basicish] {
        let site = serve::Server::start(&["victim.example", "mail.victim.example"]);
        site.handle(move |_| Some(wall()));
        let found = discover::discover_with("ana@victim.example", &none, &no_srv).unwrap();
        assert_eq!(found, None);
        assert_eq!(secrets(&site), []);
    }
    // Several challenges, Bearer among them, is a JMAP server.
    let site = serve::Server::start(&["victim.example"]);
    site.handle(|_| {
        Some(Reply {
            headers: vec![(
                "WWW-Authenticate".into(),
                "Negotiate, Bearer realm=\"jmap\"".into(),
            )],
            ..Reply::status(401)
        })
    });
    let found = discover::discover_with("ana@victim.example", &none, &no_srv).unwrap();
    assert_eq!(
        found.map(|found| found.session_url).as_deref(),
        Some("https://victim.example/.well-known/jmap")
    );
}

#[test]
fn a_server_is_foreign_unless_the_addresss_organisation_has_its_name() {
    let own = [
        ("ana@example.com", "https://example.com/.well-known/jmap"),
        (
            "ana@example.com",
            "https://jmap.example.com:8443/.well-known/jmap",
        ),
        ("Ana@Staff.Example.com", "https://JMAP.example.com/session"),
        ("ana@office.lan", "https://mail.office.lan/.well-known/jmap"),
        (
            "ana@customer.example",
            "https://api.fastmail.com/jmap/session",
        ),
    ];
    for (email, url) in own {
        assert_eq!(foreign_host(url, email), None, "{email} {url}");
    }
    let foreign = [
        (
            "ana@example.com",
            "https://jmap.mallory.com/s",
            "jmap.mallory.com",
        ),
        (
            "ana@example.com",
            "https://example.com.mallory.com/s",
            "example.com.mallory.com",
        ),
        (
            "ana@example.com",
            "https://notexample.com/s",
            "notexample.com",
        ),
        (
            "ana@example.co.uk",
            "https://mallory.co.uk/s",
            "mallory.co.uk",
        ),
        (
            "ana@office.lan",
            "https://mail.other.lan/s",
            "mail.other.lan",
        ),
        (
            "ana@example.com",
            "https://jmap.mallory.com:8443/s",
            "jmap.mallory.com:8443",
        ),
        (
            "ana@example.com",
            "https://api.fastmail.com:8443/s",
            "api.fastmail.com:8443",
        ),
        ("not an address", "https://example.com/s", "example.com"),
    ];
    for (email, url, host) in foreign {
        assert_eq!(
            foreign_host(url, email).as_deref(),
            Some(host),
            "{email} {url}"
        );
    }
    assert!(foreign_host("not a url", "ana@example.com").is_some());
}

#[test]
fn done_moves_a_thread_the_server_answers_under_a_new_id() {
    let fake = Fake::start();
    fake.deliver(
        &message("m1@x.test", "Ana <ana@x.test>", ME, "Q", "", "?"),
        "inbox",
        &[],
        1_000,
    );
    fake.deliver(
        &message(
            "m2@x.test",
            ME,
            "ana@x.test",
            "Re: Q",
            "In-Reply-To: <m1@x.test>\r\n",
            "!",
        ),
        "sent",
        &["$seen"],
        2_000,
    );
    fake.deliver(
        &message(
            "m3@x.test",
            "Ana <ana@x.test>",
            ME,
            "Re: Q",
            "In-Reply-To: <m2@x.test>\r\n",
            "ok",
        ),
        "inbox",
        &[],
        3_000,
    );
    let client = fake.client();
    let (rows, _) = client.threads_page(View::Inbox, None, 10, None).unwrap();
    let old = rows[0].id.clone();
    // The server merges the thread into another and answers the old id with that one.
    {
        let mut model = fake.model();
        for email in model.emails.values_mut() {
            email.thread = "Tmerged".to_string();
        }
        model
            .renamed_threads
            .insert(old.clone(), "Tmerged".to_string());
    }
    client.change(&old, Change::Archive).unwrap();
    let mut boxes = mailboxes_of(&fake, "Tmerged");
    boxes.sort();
    assert_eq!(boxes, [["Archive"], ["Archive"], ["Sent"]]);
}

#[test]
fn a_thread_answered_under_a_new_id_is_taken_only_when_sure() {
    use super::list::renamed_thread;
    let ids = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let a = json!({ "id": "A", "emailIds": ["1"] });
    let x = json!({ "id": "X", "emailIds": ["2"] });
    let y = json!({ "id": "Y", "emailIds": ["3"] });
    // One asked for is missing and one listed was not asked for.
    assert_eq!(
        renamed_thread(&ids(&["A", "B"]), &[&a, &x], &[]),
        Some(("X".to_string(), "B".to_string()))
    );
    // Gone, as the server says.
    assert_eq!(renamed_thread(&ids(&["A", "B"]), &[&a], &ids(&["B"])), None);
    // Two missing, two new: which is which is not known.
    assert_eq!(renamed_thread(&ids(&["B", "C"]), &[&x, &y], &[]), None);
    // Missing with nothing in its place: gone, as before.
    assert_eq!(renamed_thread(&ids(&["A", "B"]), &[&a], &[]), None);
}
