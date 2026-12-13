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
fn a_single_available_slot_never_queues_a_companion_behind_a_slow_download() {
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
