//! Only small, bounded, metadata-only reads use the socket (`budget`), so they may be
//! replayed over HTTP. A caller that gets `None` (no socket, not small, queue full,
//! timeout, socket gone, an error reply) falls back to HTTP; that replays at most a read.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use polling::Poller;
use serde_json::Value;

mod budget;

pub(super) const LIMIT: usize = 8;
const TIMEOUT: Duration = if cfg!(test) {
    Duration::from_millis(250)
} else {
    Duration::from_secs(10)
};

#[derive(Default)]
pub(crate) struct Requests {
    slot: Mutex<Option<Slot>>,
    /// A frame went over the socket's limit (a reply larger than `budget` foresaw):
    /// reads stay on HTTP for this client, so it can tear a socket down only once.
    oversized: AtomicBool,
}

/// The active socket's queue and the poller its thread sleeps in. A retired socket
/// takes no more reads but is still woken for stop and a moved session.
struct Slot {
    sender: Option<mpsc::SyncSender<Request>>,
    wake: Arc<Poller>,
}

pub(super) struct Request {
    pub body: Value,
    pub until: Instant,
    pub answer: mpsc::SyncSender<Vec<u8>>,
}

/// The receiver and pending replies are scoped to one socket, never a reconnect.
pub(super) struct Active<'a> {
    owner: &'a Requests,
    pub queue: mpsc::Receiver<Request>,
    pending: HashMap<String, Request>,
    next_id: u64,
}

impl Requests {
    pub(super) fn activate(&self, wake: Arc<Poller>) -> Active<'_> {
        let (sender, queue) = mpsc::sync_channel(LIMIT);
        *self.slot.lock().unwrap() = Some(Slot {
            sender: Some(sender),
            wake,
        });
        Active {
            owner: self,
            queue,
            pending: HashMap::new(),
            next_id: 0,
        }
    }

    pub(crate) fn request(&self, body: &[u8]) -> Option<Vec<u8>> {
        if body.len() > super::MAX_MESSAGE {
            return None;
        }
        if self.oversized.load(Ordering::Acquire) {
            return None;
        }
        let body: Value = serde_json::from_slice(body).ok()?;
        if !budget::fits(&body) {
            return None;
        }
        let (answer, receive) = mpsc::sync_channel(1);
        let request = Request {
            body,
            until: Instant::now() + TIMEOUT,
            answer,
        };
        {
            let slot = self.slot.lock().unwrap();
            let slot = slot.as_ref()?;
            slot.sender.as_ref()?.try_send(request).ok()?;
            let _ = slot.wake.notify();
        }
        receive.recv_timeout(TIMEOUT).ok()
    }

    /// Wakes the active socket's thread, if any, to look at the watch again (stop, a
    /// moved session). Sticky: a thread not yet asleep returns from its next wait at once.
    /// The socket read a frame over its limit; it is being torn down.
    pub(super) fn oversized(&self) {
        self.oversized.store(true, Ordering::Release);
    }

    pub(crate) fn wake(&self) {
        if let Some(slot) = self.slot.lock().unwrap().as_ref() {
            let _ = slot.wake.notify();
        }
    }
}

impl Active<'_> {
    pub(super) fn next(&mut self) -> Option<String> {
        let now = Instant::now();
        let before = self.pending.len();
        self.pending.retain(|_, request| request.until > now);
        if self.pending.len() < before {
            self.retire();
            return None;
        }
        while self.pending.len() < LIMIT {
            let mut request = self.queue.try_recv().ok()?;
            if request.until <= Instant::now() {
                continue;
            }
            self.next_id += 1;
            let id = self.next_id.to_string();
            let object = request.body.as_object_mut()?;
            object.insert("@type".into(), Value::String("Request".into()));
            object.insert("requestId".into(), Value::String(id.clone()));
            let body = request.body.to_string();
            if body.len() > super::MAX_MESSAGE {
                continue;
            }
            self.pending.insert(id, request);
            return Some(body);
        }
        None
    }

    /// A read went unanswered for its whole timeout: the socket is not trusted with more.
    /// Later reads, and those already queued, go straight to HTTP; push stays.
    fn retire(&mut self) {
        if let Some(slot) = self.owner.slot.lock().unwrap().as_mut() {
            slot.sender = None;
        }
        while self.queue.try_recv().is_ok() {}
    }

    /// The socket's credentials went stale (an expired or revoked token): reconnect,
    /// which reads them again. A request-level 403 only releases that read to HTTP.
    pub(super) fn unauthorized(data: &str) -> bool {
        let Ok(body) = serde_json::from_str::<Value>(data) else {
            return false;
        };
        body["@type"] == "RequestError" && body["status"].as_u64() == Some(401)
    }

    pub(super) fn response(&mut self, data: &str) -> bool {
        let Ok(mut body) = serde_json::from_str::<Value>(data) else {
            return false;
        };
        let Some(kind) = body.get("@type").and_then(Value::as_str) else {
            return false;
        };
        if !matches!(kind, "Response" | "RequestError") {
            return false;
        }
        let Some(id) = body.get("requestId").and_then(Value::as_str) else {
            return true;
        };
        let Some(request) = self.pending.remove(id) else {
            return true;
        };
        if kind == "Response" && body.get("methodResponses").is_some_and(Value::is_array) {
            let object = body.as_object_mut().unwrap();
            object.remove("@type");
            object.remove("requestId");
            let _ = request.answer.try_send(body.to_string().into_bytes());
        }
        true
    }
}

impl Drop for Active<'_> {
    fn drop(&mut self) {
        *self.owner.slot.lock().unwrap() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poller() -> Arc<Poller> {
        Arc::new(Poller::new().unwrap())
    }

    fn sender(owner: &Requests) -> mpsc::SyncSender<Request> {
        owner
            .slot
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .sender
            .clone()
            .unwrap()
    }

    #[test]
    fn writes_mixed_batches_and_unknown_methods_never_enter_queue() {
        let owner = Requests::default();
        let active = owner.activate(poller());
        for methods in [
            vec!["Email/set"],
            vec!["Email/get", "Email/set"],
            vec!["Email/import"],
            vec!["EmailSubmission/set"],
            vec!["Mystery/get"],
            vec!["ContactCard/set"],
            vec!["CalendarEvent/set"],
        ] {
            let calls: Vec<_> = methods
                .iter()
                .map(|method| serde_json::json!([method, {}, "id"]))
                .collect();
            assert!(
                owner
                    .request(
                        &serde_json::to_vec(&serde_json::json!({"methodCalls": calls})).unwrap()
                    )
                    .is_none()
            );
            assert!(active.queue.try_recv().is_err());
        }
        assert!(owner.request(b"{}").is_none());
        assert!(
            owner
                .request(&vec![b'x'; super::super::MAX_MESSAGE + 1])
                .is_none()
        );
    }

    fn queued(until: Instant) -> (Request, mpsc::Receiver<Vec<u8>>) {
        let (answer, receiver) = mpsc::sync_channel(1);
        (
            Request {
                body: serde_json::json!({"methodCalls":[["Email/get", {}, "id"]]}),
                until,
                answer,
            },
            receiver,
        )
    }

    #[test]
    fn queue_in_flight_limits_expiry_and_disconnect_are_bounded() {
        let owner = Requests::default();
        let wake = poller();
        let mut active = owner.activate(wake.clone());
        let sender = sender(&owner);
        let mut replies = Vec::new();
        for _ in 0..LIMIT {
            let (request, reply) = queued(Instant::now() + TIMEOUT);
            sender.try_send(request).unwrap();
            replies.push(reply);
        }
        let (overflow, _) = queued(Instant::now() + TIMEOUT);
        assert!(matches!(
            sender.try_send(overflow),
            Err(mpsc::TrySendError::Full(_))
        ));
        for _ in 0..LIMIT {
            assert!(active.next().is_some());
        }
        let (extra, extra_reply) = queued(Instant::now() + TIMEOUT);
        sender.try_send(extra).unwrap();
        assert!(active.next().is_none());
        for pending in active.pending.values_mut() {
            pending.until = Instant::now();
        }
        // Unanswered reads retire the socket: nothing queued is dispatched on it,
        // every waiting caller is released to HTTP, and new reads skip it.
        assert!(active.next().is_none());
        assert!(active.pending.is_empty());
        for reply in replies {
            assert!(matches!(
                reply.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ));
        }
        assert!(matches!(
            extra_reply.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        // Retired, yet still wakeable for stop and a moved session.
        assert!(
            owner
                .slot
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .sender
                .is_none()
        );
        owner.wake();
        let mut events = polling::Events::new();
        let woke = Instant::now();
        wake.wait(&mut events, Some(Duration::from_secs(3)))
            .unwrap();
        assert!(woke.elapsed() < Duration::from_secs(1));
        let started = Instant::now();
        assert!(
            owner
                .request(
                    br#"{"methodCalls":[["Email/get",{"ids":["e1"],"properties":["id"]},"id"]]}"#
                )
                .is_none()
        );
        assert!(started.elapsed() < TIMEOUT);
        drop(active);
        assert!(owner.slot.lock().unwrap().is_none());
    }

    #[test]
    fn a_queued_read_wakes_the_socket_thread_at_once() {
        let owner = Requests::default();
        let wake = poller();
        let active = owner.activate(wake.clone());
        std::thread::scope(|scope| {
            scope.spawn(|| {
                owner.request(
                    br#"{"methodCalls":[["Email/get",{"ids":["e1"],"properties":["id"]},"id"]]}"#,
                )
            });
            let started = Instant::now();
            let mut events = polling::Events::new();
            wake.wait(&mut events, Some(Duration::from_secs(3)))
                .unwrap();
            assert!(started.elapsed() < Duration::from_secs(1));
            assert!(active.queue.recv_timeout(Duration::from_secs(1)).is_ok());
        });
    }

    #[test]
    fn expired_queued_requests_are_not_dispatched_and_caller_wait_is_bounded() {
        let owner = Requests::default();
        let mut active = owner.activate(poller());
        let (expired, reply) = queued(Instant::now());
        sender(&owner).try_send(expired).unwrap();
        assert!(active.next().is_none());
        assert!(matches!(
            reply.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        let started = Instant::now();
        assert!(
            owner
                .request(
                    br#"{"methodCalls":[["Email/get",{"ids":["e1"],"properties":["id"]},"id"]]}"#
                )
                .is_none()
        );
        assert!(started.elapsed() >= TIMEOUT);
        assert!(started.elapsed() < TIMEOUT + Duration::from_secs(1));
        assert!(active.next().is_none());
    }
}
