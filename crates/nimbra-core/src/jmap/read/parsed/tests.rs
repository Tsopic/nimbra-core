use super::*;
use crate::mail::{Bin, Receiver};

fn parsed(id: &str, body: &str) -> Message {
    let raw = crate::jmap::fake::message(
        &format!("{id}@x.test"),
        "Ana <ana@x.test>",
        "me@x.test",
        "S",
        "",
        body,
    );
    crate::mime::message(raw.as_bytes(), id, &Receiver::Imap("imap.x.test".into())).unwrap()
}

fn hit(found: Found) -> Arc<Message> {
    match found {
        Found::Hit(message) => message,
        Found::Changed => panic!("changed"),
        Found::Miss => panic!("missed"),
    }
}

#[test]
fn a_kept_message_is_found_only_for_its_account_email_and_blob() {
    let mut kept = Parsed::default();
    let mut message = parsed("M1", "Hello");
    message.unread = true;
    message.own_copy = true;
    message.bin = Some(Bin::Trash);
    kept.keep("A", "M1", "B1", &message);
    assert!(matches!(kept.find("other", "M1", "B1"), Found::Miss));
    assert!(matches!(kept.find("A", "M2", "B1"), Found::Miss));
    let found = hit(kept.find("A", "M1", "B1"));
    assert_eq!(found.key, "M1");
    assert_eq!(found.snippet, message.snippet);
    assert_eq!(found.blocks, message.blocks);
    assert_eq!(found.authenticity, message.authenticity);
    // Labels are never kept: the reader sets them from fresh metadata.
    assert!(!found.unread && !found.own_copy && found.bin.is_none());
    // Another blob of the same email is never served, and the old one is dropped.
    assert!(matches!(kept.find("A", "M1", "B2"), Found::Changed));
    assert!(matches!(kept.find("A", "M1", "B1"), Found::Miss));
    assert!(kept.kept.is_empty());
    assert_eq!(kept.bytes, 0);
}

#[test]
fn the_same_email_in_two_accounts_is_kept_apart() {
    let mut kept = Parsed::default();
    kept.keep("A", "M1", "B1", &parsed("M1", "From A"));
    kept.keep("C", "M1", "B1", &parsed("M1", "From C"));
    assert_eq!(hit(kept.find("A", "M1", "B1")).snippet, "From A");
    assert_eq!(hit(kept.find("C", "M1", "B1")).snippet, "From C");
    assert!(matches!(kept.find("C", "M1", "B2"), Found::Changed));
    assert_eq!(hit(kept.find("A", "M1", "B1")).snippet, "From A");
}

#[test]
fn nothing_without_valid_ids_or_for_another_email_is_kept() {
    let mut kept = Parsed::default();
    let message = parsed("M1", "Hi");
    kept.keep("A", "M1", "", &message);
    kept.keep("A", "M1", "bad/blob", &message);
    kept.keep("", "M1", "B1", &message);
    // A message parsed for another email is never kept under this one.
    kept.keep("A", "M2", "B1", &message);
    assert!(kept.kept.is_empty());
    assert_eq!(kept.bytes, 0);
}

#[test]
fn the_cache_is_bounded_by_count_and_keeps_the_recently_read() {
    let mut kept = Parsed::default();
    for n in 0..PARSED_KEPT + 3 {
        let id = format!("M{n}");
        kept.keep("A", &id, "B", &parsed(&id, "x"));
    }
    assert_eq!(kept.kept.len(), PARSED_KEPT);
    assert!(matches!(kept.find("A", "M0", "B"), Found::Miss));
    // Read again, M3 becomes the newest and outlives M4.
    hit(kept.find("A", "M3", "B"));
    kept.keep("A", "N1", "B", &parsed("N1", "x"));
    kept.keep("A", "N2", "B", &parsed("N2", "x"));
    hit(kept.find("A", "M3", "B"));
    assert!(matches!(kept.find("A", "M4", "B"), Found::Miss));
    assert_eq!(kept.kept.len(), PARSED_KEPT);
    assert_eq!(
        kept.bytes,
        kept.kept.iter().map(|e| e.weight).sum::<usize>()
    );
}

#[test]
fn the_cache_is_bounded_by_size_and_keeps_the_newest() {
    let mut kept = Parsed::default();
    let big = |id: &str, bytes: usize| {
        let mut message = parsed(id, "x");
        message.html = Some("h".repeat(bytes));
        message
    };
    for id in ["M1", "M2", "M3", "M4"] {
        kept.keep("A", id, "B", &big(id, PARSED_KEPT_BYTES / 3));
    }
    assert!(kept.bytes <= PARSED_KEPT_BYTES);
    assert_eq!(kept.kept.len(), 2);
    hit(kept.find("A", "M4", "B"));
    // One over the whole budget leaves the other entries intact.
    kept.keep("A", "M9", "B", &big("M9", PARSED_KEPT_BYTES + 1));
    assert_eq!(kept.kept.len(), 2);
    assert!(matches!(kept.find("A", "M9", "B"), Found::Miss));
    kept.clear();
    assert!(kept.kept.is_empty());
    assert_eq!(kept.bytes, 0);
}
