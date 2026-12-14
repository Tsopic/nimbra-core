use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex, mpsc};
use std::time::Duration;

use super::ordered_downloads;
use crate::quota::{self, Priority};

#[test]
fn downloads_overlap_but_only_one_pair_is_retained_and_consumed_in_order() {
    let barrier = Barrier::new(2);
    let active = AtomicUsize::new(0);
    let peak = AtomicUsize::new(0);
    let consumed = AtomicUsize::new(0);
    let completed = Mutex::new(Vec::new());
    let (send, receive) = mpsc::channel();
    let receive = Mutex::new(receive);
    let mut output = Vec::new();
    quota::interactive(|| {
        ordered_downloads(
            &[0, 1, 2, 3, 4, 5],
            4,
            |&item| {
                assert_eq!(quota::current(), Priority::Interactive);
                assert_eq!(consumed.load(Ordering::SeqCst), item / 2 * 2);
                peak.fetch_max(active.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                barrier.wait();
                // The second download completes first, without timing assumptions.
                if item % 2 == 0 {
                    receive
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5))
                        .unwrap();
                    completed.lock().unwrap().push(item);
                } else {
                    completed.lock().unwrap().push(item);
                    send.send(()).unwrap();
                }
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(item)
            },
            |&item, raw| {
                assert_eq!(item, raw);
                output.push(raw);
                consumed.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap();
    });
    assert_eq!(peak.load(Ordering::SeqCst), 2);
    assert_eq!(output, [0, 1, 2, 3, 4, 5]);
    assert_eq!(*completed.lock().unwrap(), [1, 0, 3, 2, 5, 4]);
}

#[test]
fn background_downloads_run_sequentially_on_the_calling_thread() {
    let caller = std::thread::current().id();
    let consumed = AtomicUsize::new(0);
    quota::background(|| {
        ordered_downloads(
            &[0, 1, 2],
            4,
            |&item| {
                assert_eq!(std::thread::current().id(), caller);
                assert_eq!(quota::current(), Priority::Background);
                assert_eq!(consumed.load(Ordering::SeqCst), item);
                Ok(item)
            },
            |_, _| {
                consumed.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap();
    });
    assert_eq!(consumed.load(Ordering::SeqCst), 3);
}

#[test]
fn errors_keep_input_precedence_and_do_not_start_the_next_pair() {
    let asked = Mutex::new(Vec::new());
    let mut consumed = Vec::new();
    let error = ordered_downloads(
        &[0, 1, 2, 3],
        4,
        |&item| -> anyhow::Result<()> {
            asked.lock().unwrap().push(item);
            anyhow::bail!("failed {item}")
        },
        |&item, _| {
            consumed.push(item);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "failed 0");
    let mut asked = asked.into_inner().unwrap();
    asked.sort();
    assert_eq!(asked, [0, 1]);
    assert!(consumed.is_empty());
}

#[test]
fn odd_tail_and_empty_threads_need_no_extra_downloads() {
    for items in [&[][..], &[0][..], &[0, 1, 2][..]] {
        let mut output = Vec::new();
        ordered_downloads(
            items,
            4,
            |&item| Ok(item),
            |_, raw| {
                output.push(raw);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(output, items);
    }
}

#[test]
fn thread_reads_preserve_mime_order_and_reuse_cached_raw_messages() {
    use crate::jmap::fake::{Fake, ME, message};

    let fake = Fake::start();
    let mut ids = Vec::new();
    for i in 0..5 {
        let raw = message(
            &format!("parallel-{i}@x.test"),
            "Ana <ana@x.test>",
            ME,
            "Thread",
            if i == 0 {
                ""
            } else {
                "In-Reply-To: <parallel-0@x.test>\r\n"
            },
            &format!("Body {i}"),
        )
        .replace("Date: Thu, 3 Dec 2026 10:00:00 +0000\r\n", "");
        ids.push(fake.deliver(&raw, "inbox", &[], 1_000 + i));
    }
    let thread = fake.model().emails[&ids[0]].thread.clone();
    let client = fake.client();
    let messages = client.read_thread(&thread).unwrap();
    assert_eq!(
        messages.iter().map(|m| &m.key).collect::<Vec<_>>(),
        ids.iter().collect::<Vec<_>>()
    );
    assert!(messages.iter().all(|m| m.unread && !m.own_copy));
    for (i, message) in messages.iter().enumerate() {
        assert_eq!(message.snippet, format!("Body {i}"));
    }
    assert_eq!(
        messages.iter().map(|m| m.timestamp_ms).collect::<Vec<_>>(),
        [1_000_000, 1_001_000, 1_002_000, 1_003_000, 1_004_000]
    );
    let downloads = || {
        fake.model()
            .asked
            .iter()
            .filter(|(method, _, path)| method == "GET" && path.starts_with("/jmap/download/"))
            .count()
    };
    let before = downloads();
    assert_eq!(before, 5);
    assert_eq!(client.read_thread(&thread).unwrap().len(), 5);
    assert_eq!(downloads(), before);
}

#[test]
fn a_server_taking_one_request_at_a_time_gets_one_download_at_a_time() {
    let caller = std::thread::current().id();
    for (priority, limit) in [(Priority::Interactive, 1), (Priority::Foreground, 2)] {
        quota::with(priority, || {
            let mut output = Vec::new();
            ordered_downloads(
                &[1, 2],
                limit,
                |&item| {
                    assert_eq!(std::thread::current().id(), caller);
                    Ok(item)
                },
                |_, value| {
                    output.push(value);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(output, [1, 2]);
        });
    }
}

fn long_thread(fake: &crate::jmap::fake::Fake, count: i64) -> (Vec<String>, String) {
    use crate::jmap::fake::{ME, message};
    let mut ids = Vec::new();
    for i in 0..count {
        let raw = message(
            &format!("long-{i}@x.test"),
            "Ana <ana@x.test>",
            ME,
            "Long",
            if i == 0 {
                ""
            } else {
                "In-Reply-To: <long-0@x.test>\r\n"
            },
            &format!("Body {i}"),
        )
        .replace("Date: Thu, 3 Dec 2026 10:00:00 +0000\r\n", "");
        ids.push(fake.deliver(&raw, "inbox", &[], 1_000 + i));
    }
    let thread = fake.model().emails[&ids[0]].thread.clone();
    (ids, thread)
}

fn download_paths(fake: &crate::jmap::fake::Fake) -> Vec<String> {
    fake.model()
        .asked
        .iter()
        .filter(|(method, _, path)| method == "GET" && path.starts_with("/jmap/download/"))
        .map(|(_, _, path)| path.clone())
        .collect()
}

#[test]
fn progressive_reads_render_newest_first_and_finish_like_a_full_read() {
    use crate::jmap::fake::Fake;
    use std::ops::ControlFlow;

    let fake = Fake::start();
    let (ids, thread) = long_thread(&fake, 7);
    let client = fake.client();
    let before = fake.requests().len();
    let mut batches = Vec::new();
    let all = client
        .read_thread_progressive(&thread, 2, &mut |batch| {
            batches.push(batch.iter().map(|m| m.key.clone()).collect::<Vec<_>>());
            ControlFlow::Continue(())
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        batches,
        [ids[5..7].to_vec(), ids[1..5].to_vec(), ids[0..1].to_vec()]
    );
    // Exactly one metadata request (with the mailboxes), and each message downloaded once.
    let thread_gets = fake.requests()[before..]
        .iter()
        .flat_map(|calls| calls.as_array().unwrap().clone())
        .filter(|call| call[0] == "Thread/get")
        .count();
    assert_eq!(thread_gets, 1);
    let mut paths = download_paths(&fake);
    assert_eq!(paths.len(), 7);
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), 7);

    let full = Fake::start();
    let (_, full_thread) = long_thread(&full, 7);
    let expected = full.client().read_thread(&full_thread).unwrap();
    let shape = |messages: &[crate::mail::Message]| {
        messages
            .iter()
            .map(|m| (m.snippet.clone(), m.timestamp_ms, m.unread, m.own_copy))
            .collect::<Vec<_>>()
    };
    assert_eq!(shape(&all[..]), shape(&expected[..]));
    assert_eq!(
        all.iter().map(|m| &m.key).collect::<Vec<_>>(),
        ids.iter().collect::<Vec<_>>()
    );
}

#[test]
fn a_cancelled_progressive_read_stops_between_batches_and_returns_nothing() {
    use crate::jmap::fake::Fake;
    use std::ops::ControlFlow;

    let fake = Fake::start();
    let (ids, thread) = long_thread(&fake, 6);
    let client = fake.client();
    let mut calls = 0;
    let result = client
        .read_thread_progressive(&thread, 2, &mut |batch| {
            calls += 1;
            assert_eq!(
                batch.iter().map(|m| &m.key).collect::<Vec<_>>(),
                [&ids[4], &ids[5]]
            );
            ControlFlow::Break(())
        })
        .unwrap();
    assert!(result.is_none());
    assert_eq!(calls, 1);
    assert_eq!(download_paths(&fake).len(), 2);
}

#[test]
fn a_progressive_read_of_a_short_thread_is_one_batch() {
    use crate::jmap::fake::Fake;
    use std::ops::ControlFlow;

    let fake = Fake::start();
    let (ids, thread) = long_thread(&fake, 3);
    let client = fake.client();
    let mut sizes = Vec::new();
    let all = client
        .read_thread_progressive(&thread, 0, &mut |batch| {
            sizes.push(batch.len());
            ControlFlow::Continue(())
        })
        .unwrap()
        .unwrap();
    // A zero first batch still reads one, then doubles.
    assert_eq!(sizes, [1, 2]);
    assert_eq!(
        all.iter().map(|m| &m.key).collect::<Vec<_>>(),
        ids.iter().collect::<Vec<_>>()
    );
    let mut whole = Vec::new();
    client
        .read_thread_progressive(&thread, 10, &mut |batch| {
            whole.push(batch.len());
            ControlFlow::Continue(())
        })
        .unwrap()
        .unwrap();
    assert_eq!(whole, [3]);
}

fn reply(fake: &crate::jmap::fake::Fake, n: i64, body: &str) -> String {
    use crate::jmap::fake::{ME, message};
    let raw = message(
        &format!("long-{n}@x.test"),
        "Ana <ana@x.test>",
        ME,
        "Long",
        "In-Reply-To: <long-0@x.test>\r\n",
        body,
    )
    .replace("Date: Thu, 3 Dec 2026 10:00:00 +0000\r\n", "");
    fake.deliver(&raw, "inbox", &[], 1_000 + n)
}

fn blob_of(fake: &crate::jmap::fake::Fake, id: &str) -> String {
    fake.model().emails[id].blob.clone()
}

#[test]
fn a_new_reply_downloads_and_parses_only_itself() {
    use crate::jmap::fake::Fake;

    let fake = Fake::start();
    let (mut ids, thread) = long_thread(&fake, 3);
    let client = fake.client();
    assert_eq!(client.read_thread(&thread).unwrap().len(), 3);
    assert_eq!(download_paths(&fake).len(), 3);
    // Past what raw content is kept: only the parsed messages are left.
    client.raw.lock().unwrap().clear();
    ids.push(reply(&fake, 3, "Body 3"));
    let messages = client.read_thread(&thread).unwrap();
    assert_eq!(
        messages.iter().map(|m| &m.key).collect::<Vec<_>>(),
        ids.iter().collect::<Vec<_>>()
    );
    assert_eq!(
        messages
            .iter()
            .map(|m| m.snippet.as_str())
            .collect::<Vec<_>>(),
        ["Body 0", "Body 1", "Body 2", "Body 3"]
    );
    assert_eq!(
        messages.iter().map(|m| m.timestamp_ms).collect::<Vec<_>>(),
        [1_000_000, 1_001_000, 1_002_000, 1_003_000]
    );
    let paths = download_paths(&fake);
    assert_eq!(paths.len(), 4);
    assert!(paths[3].contains(&format!("/{}/", blob_of(&fake, &ids[3]))));
}

#[test]
fn reused_messages_take_their_labels_from_the_latest_metadata() {
    use crate::jmap::fake::Fake;

    let fake = Fake::start();
    let (ids, thread) = long_thread(&fake, 2);
    let client = fake.client();
    let first = client.read_thread(&thread).unwrap();
    assert!(first.iter().all(|m| m.unread && m.bin.is_none()));
    let trash = fake.model().role("trash");
    {
        let mut model = fake.model();
        model
            .emails
            .get_mut(&ids[0])
            .unwrap()
            .keywords
            .insert(crate::jmap::mapping::SEEN.into());
        model.emails.get_mut(&ids[1]).unwrap().mailboxes = [trash].into_iter().collect();
    }
    client.raw.lock().unwrap().clear();
    let before = download_paths(&fake).len();
    let again = client.read_thread(&thread).unwrap();
    assert_eq!(download_paths(&fake).len(), before);
    assert!(!again[0].unread && again[0].bin.is_none());
    assert!(again[1].unread);
    assert_eq!(again[1].bin, Some(crate::mail::Bin::Trash));
}

#[test]
fn another_blob_for_the_same_email_is_read_afresh() {
    use crate::jmap::fake::{Fake, ME, message};
    use crate::mail::{ORIGINAL, Provider};

    let fake = Fake::start();
    let (ids, thread) = long_thread(&fake, 2);
    let client = fake.client();
    client.read_thread(&thread).unwrap();
    let changed = message(
        "long-1@x.test",
        "Ana <ana@x.test>",
        ME,
        "Long",
        "In-Reply-To: <long-0@x.test>\r\n",
        "Changed body",
    )
    .replace("Date: Thu, 3 Dec 2026 10:00:00 +0000\r\n", "");
    {
        let mut model = fake.model();
        model
            .blobs
            .insert("Bchanged".into(), changed.clone().into_bytes());
        let mail = model.emails.get_mut(&ids[1]).unwrap();
        mail.blob = "Bchanged".into();
        mail.raw = changed.clone().into_bytes();
    }
    // Its raw content, kept under the email's id, is dropped with the parsed message.
    let messages = client.read_thread(&thread).unwrap();
    assert_eq!(messages[0].snippet, "Body 0");
    assert_eq!(messages[1].snippet, "Changed body");
    let paths = download_paths(&fake);
    assert_eq!(paths.len(), 3);
    assert!(paths[2].contains("/Bchanged/"));
    assert_eq!(
        client.download(&ids[1], ORIGINAL).unwrap(),
        changed.as_bytes()
    );
    assert_eq!(download_paths(&fake).len(), 3);
}

#[test]
fn forgetting_rows_drops_the_parsed_messages() {
    use crate::jmap::fake::Fake;
    use crate::mail::Provider;

    let fake = Fake::start();
    let (_, thread) = long_thread(&fake, 2);
    let client = fake.client();
    client.read_thread(&thread).unwrap();
    client.forget_rows();
    client.read_thread(&thread).unwrap();
    assert_eq!(download_paths(&fake).len(), 4);
}

#[test]
fn progressive_reads_reuse_what_a_cancelled_read_parsed() {
    use crate::jmap::fake::Fake;
    use std::ops::ControlFlow;

    let fake = Fake::start();
    let (mut ids, thread) = long_thread(&fake, 6);
    let client = fake.client();
    let stopped = client
        .read_thread_progressive(&thread, 2, &mut |_| ControlFlow::Break(()))
        .unwrap();
    assert!(stopped.is_none());
    assert_eq!(download_paths(&fake).len(), 2);
    client.raw.lock().unwrap().clear();
    ids.push(reply(&fake, 6, "Body 6"));
    let mut batches = Vec::new();
    let all = client
        .read_thread_progressive(&thread, 2, &mut |batch| {
            batches.push(batch.iter().map(|m| m.key.clone()).collect::<Vec<_>>());
            ControlFlow::Continue(())
        })
        .unwrap()
        .unwrap();
    // The batches are as before: newest first, doubling.
    assert_eq!(
        batches,
        [ids[5..7].to_vec(), ids[1..5].to_vec(), ids[0..1].to_vec()]
    );
    assert_eq!(
        all.iter().map(|m| &m.key).collect::<Vec<_>>(),
        ids.iter().collect::<Vec<_>>()
    );
    // The two read before are not downloaded again: five more, each once.
    let mut paths = download_paths(&fake);
    assert_eq!(paths.len(), 7);
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), 7);
}

#[test]
fn foreground_reads_of_parsed_messages_need_no_download() {
    use crate::jmap::fake::Fake;

    let fake = Fake::start();
    let (_, thread) = long_thread(&fake, 4);
    let client = fake.client();
    quota::interactive(|| client.read_thread(&thread).unwrap());
    client.raw.lock().unwrap().clear();
    let before = download_paths(&fake).len();
    for priority in [Priority::Interactive, Priority::Foreground] {
        let read = quota::with(priority, || client.read_thread(&thread).unwrap());
        assert_eq!(read.len(), 4);
    }
    assert_eq!(download_paths(&fake).len(), before);
}
