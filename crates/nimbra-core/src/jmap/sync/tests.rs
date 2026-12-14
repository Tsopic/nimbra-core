use crate::jmap::fake::{Fake, message};
use crate::mail::{Change, Provider};

/// How many requests so far asked for `Mailbox/get`.
fn mailbox_gets(fake: &Fake) -> usize {
    fake.requests()
        .iter()
        .filter(|calls| {
            calls.as_array().is_some_and(|calls| {
                calls
                    .iter()
                    .any(|call| call[0].as_str() == Some("Mailbox/get"))
            })
        })
        .count()
}

fn arrive(fake: &Fake, id: &str) -> String {
    fake.deliver(
        &message(id, "ana@x.test", "me@x.test", "Hello", "", "Hi"),
        "inbox",
        &[],
        1_000,
    )
}

/// A client past its first sync (which learns the mailboxes' state), and its sync point.
fn synced(fake: &Fake) -> (crate::jmap::Client, String) {
    let client = fake.client();
    let (_, point) = client.profile().unwrap();
    let point = client.history(&point).unwrap().latest;
    (client, point)
}

fn thread_of(fake: &Fake, email: &str) -> String {
    fake.model().emails[email].thread.clone()
}

#[test]
fn counts_after_a_sync_come_with_its_feed_not_another_request() {
    let fake = Fake::start();
    let (client, point) = synced(&fake);
    arrive(&fake, "a1@x.test");
    let changes = client.history(&point).unwrap();
    assert_eq!(changes.threads.len(), 1);
    let before = mailbox_gets(&fake);
    let counts = client.counts(&["INBOX".into()]);
    assert_eq!(counts.get("INBOX"), Some(&(1, 0)));
    assert_eq!(mailbox_gets(&fake), before, "no second Mailbox/get");

    // Taken once: the next asker fetches, and sees mail that came since.
    arrive(&fake, "a2@x.test");
    let counts = client.counts(&["INBOX".into()]);
    assert_eq!(counts.get("INBOX"), Some(&(2, 0)));
    assert_eq!(mailbox_gets(&fake), before + 1);
}

#[test]
fn a_change_asked_after_the_sync_makes_the_counts_fetched_afresh() {
    let fake = Fake::start();
    let (client, point) = synced(&fake);
    let email = arrive(&fake, "a1@x.test");
    client.history(&point).unwrap();
    client
        .change(&thread_of(&fake, &email), Change::MarkRead)
        .unwrap();
    let counts = client.counts(&["INBOX".into()]);
    assert_eq!(
        counts.get("INBOX"),
        Some(&(0, 0)),
        "never the count before the read"
    );
}

#[test]
fn a_sync_of_many_pages_leaves_no_counts_for_after_it() {
    let fake = Fake::start();
    fake.model().max_get = 1;
    let (client, point) = synced(&fake);
    for id in ["a1@x.test", "a2@x.test", "a3@x.test"] {
        arrive(&fake, id);
    }
    client.history(&point).unwrap();
    let pages = fake
        .requests()
        .iter()
        .filter(|calls| calls[0][0].as_str() == Some("Email/changes"))
        .count();
    assert!(pages >= 2, "{pages}");
    let before = mailbox_gets(&fake);
    let counts = client.counts(&["INBOX".into()]);
    assert_eq!(counts.get("INBOX"), Some(&(3, 0)));
    assert_eq!(mailbox_gets(&fake), before + 1, "fetched as of now");
}

#[test]
fn a_sync_that_saw_the_mailboxes_change_reuses_the_complete_listing() {
    let fake = Fake::start();
    let (client, point) = synced(&fake);
    // Mail arriving moves the mailboxes' state too, as servers count it.
    arrive(&fake, "a1@x.test");
    client.history(&point).unwrap();
    let before = mailbox_gets(&fake);
    assert_eq!(
        client
            .mailboxes()
            .unwrap()
            .counts(&["INBOX".into()])
            .get("INBOX"),
        Some(&(1, 0))
    );
    let counts = client.counts(&["INBOX".into()]);
    assert_eq!(counts.get("INBOX"), Some(&(1, 0)));
    assert_eq!(mailbox_gets(&fake), before);
}

#[test]
fn counts_from_a_sync_are_not_taken_after_the_mailboxes_were_forgotten() {
    let fake = Fake::start();
    let (client, point) = synced(&fake);
    arrive(&fake, "a1@x.test");
    client.history(&point).unwrap();
    client.forget_mailboxes();
    let before = mailbox_gets(&fake);
    client.counts(&["INBOX".into()]);
    assert_eq!(mailbox_gets(&fake), before + 1);
}
