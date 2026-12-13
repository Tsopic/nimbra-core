use super::*;
use crate::mail::{PushStatus, PushTransport};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use tungstenite::handshake::server::{Request, Response};

fn fake(run: impl FnOnce(TcpStream) + Send + 'static) -> std::thread::JoinHandle<()> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    crate::fetching::route("socket.test", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        run(stream);
    })
}

fn accept(stream: TcpStream) -> tungstenite::WebSocket<TcpStream> {
    accept_with_token(stream, "test-secret")
}

fn accept_with_token(stream: TcpStream, token: &str) -> tungstenite::WebSocket<TcpStream> {
    accept_with_types(stream, token, serde_json::json!(["Email", "Mailbox"]))
}

fn accept_with_types(
    stream: TcpStream,
    token: &str,
    types: serde_json::Value,
) -> tungstenite::WebSocket<TcpStream> {
    stream.set_nodelay(true).unwrap();
    let mut socket =
        tungstenite::accept_hdr(stream, |request: &Request, mut response: Response| {
            assert_eq!(
                request.headers()["authorization"],
                format!("Bearer {token}")
            );
            assert_eq!(request.headers()["sec-websocket-protocol"], "jmap");
            assert_eq!(request.uri().path(), "/push");
            response
                .headers_mut()
                .insert("Sec-WebSocket-Protocol", "jmap".parse().unwrap());
            Ok(response)
        })
        .unwrap();
    let enable = socket.read().unwrap().into_text().unwrap();
    let enable: serde_json::Value = serde_json::from_str(&enable).unwrap();
    assert_eq!(enable["@type"], "WebSocketPushEnable");
    assert_eq!(enable["dataTypes"], types);
    socket
}

fn listen_fake(watch: &Watch, known: &mut HashMap<String, String>, reconnect: bool) -> Ended {
    listen(
        watch,
        "wss://socket.test/push",
        "Bearer test-secret",
        "u1",
        known,
        reconnect,
        watch.endpoint_generation(),
    )
}

#[test]
fn first_real_change_dedupes_and_answers_ping() {
    let server = fake(|stream| {
        let mut socket = accept(stream);
        socket
            .send(Message::Ping(b"alive".to_vec().into()))
            .unwrap();
        assert_eq!(
            socket.read().unwrap(),
            Message::Pong(b"alive".to_vec().into())
        );
        let state = r#"{"@type":"StateChange","changed":{"u1":{"Email":"e1"}}}"#;
        socket.send(Message::text(state)).unwrap();
        socket.send(Message::text(state)).unwrap();
        socket
            .send(Message::text(
                r#"{"@type":"StateChange","changed":{"other":{"Email":"e2"}}}"#,
            ))
            .unwrap();
        socket.close(None).unwrap();
    });
    let watch = Watch::default();
    let mut known = HashMap::new();
    assert_eq!(listen_fake(&watch, &mut known, false), Ended::Dropped);
    assert_eq!(watch.announced(), 1);
    assert_eq!(known.get("Email").map(String::as_str), Some("e1"));
    server.join().unwrap();
}

#[test]
fn reconnect_wakes_catch_up_without_a_state_event() {
    let server = fake(|stream| {
        accept(stream).close(None).unwrap();
    });
    let watch = Watch::default();
    assert_eq!(
        listen_fake(&watch, &mut HashMap::new(), true),
        Ended::Dropped
    );
    assert_eq!(watch.announced(), 1);
    server.join().unwrap();
}

#[test]
fn refused_upgrade_falls_back_but_bad_credentials_stop() {
    for (status, expected) in [
        (403, Ended::Blocked),
        (401, Ended::Refused),
        (302, Ended::Blocked),
    ] {
        let server = fake(move |mut stream| {
            let mut reader = std::io::BufReader::new(&mut stream);
            let mut line = String::new();
            loop {
                use std::io::BufRead as _;
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            write!(stream, "HTTP/1.1 {status} Refused\r\nContent-Length: 0\r\nLocation: https://elsewhere.test/\r\n\r\n").unwrap();
        });
        assert_eq!(
            listen_fake(&Watch::default(), &mut HashMap::new(), false),
            expected
        );
        server.join().unwrap();
    }
}

#[test]
fn oversized_frames_and_binary_messages_are_refused() {
    for message in [
        Message::text("x".repeat(MAX_MESSAGE + 1)),
        Message::Binary(vec![1].into()),
    ] {
        let server = fake(move |stream| {
            let mut socket = accept(stream);
            // A client may close while a large frame is still being written.
            let _ = socket.send(message);
        });
        let watch = Watch::default();
        assert_eq!(
            listen_fake(&watch, &mut HashMap::new(), false),
            Ended::Dropped
        );
        assert_eq!(watch.announced(), 0);
        server.join().unwrap();
    }
}

#[test]
fn stopping_a_silent_connection_is_bounded() {
    let watch = Arc::new(Watch::default());
    let stop = watch.clone();
    let server = fake(move |stream| {
        let mut socket = accept(stream);
        stop.stop();
        let _ = socket.read();
    });
    let started = Instant::now();
    assert_eq!(
        listen_fake(&watch, &mut HashMap::new(), false),
        Ended::Stopped
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    server.join().unwrap();
}

#[test]
fn missing_jmap_subprotocol_is_blocked() {
    let server = fake(|stream| {
        let _ = tungstenite::accept(stream).unwrap().close(None);
    });
    assert_eq!(
        listen_fake(&Watch::default(), &mut HashMap::new(), false),
        Ended::Blocked
    );
    server.join().unwrap();
}

#[test]
fn a_slow_upgrade_can_take_more_than_one_read_poll() {
    let server = fake(|stream| {
        std::thread::sleep(OPENING_POLL * 3);
        accept(stream).close(None).unwrap();
    });
    let watch = Watch::default();
    assert_eq!(
        listen_fake(&watch, &mut HashMap::new(), true),
        Ended::Dropped
    );
    assert_eq!(watch.announced(), 1);
    server.join().unwrap();
}

#[test]
fn a_silent_peer_gets_pinged_then_times_out() {
    let server = fake(|stream| {
        // Read raw bytes after the subscription so no automatic pong is queued.
        let mut socket = accept(stream);
        let mut buffer = [0; 1024];
        assert!(socket.get_mut().read(&mut buffer).unwrap() > 0);
        while let Ok(count) = socket.get_mut().read(&mut buffer) {
            if count == 0 {
                break;
            }
        }
    });
    let started = Instant::now();
    assert_eq!(
        listen_fake(&Watch::default(), &mut HashMap::new(), false),
        Ended::Dropped
    );
    assert!(started.elapsed() >= QUIET);
    assert!(started.elapsed() < Duration::from_secs(3));
    server.join().unwrap();
}

#[test]
fn a_blocked_websocket_falls_back_to_the_real_sse_loop() {
    let server = fake(|mut stream| {
        use std::io::BufRead as _;
        let mut reader = std::io::BufReader::new(&mut stream);
        let mut line = String::new();
        loop {
            line.clear();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
        }
        write!(stream, "HTTP/1.1 403 Blocked\r\nContent-Length: 0\r\n\r\n").unwrap();
    });
    check_sse_fallback("wss://socket.test/push");
    server.join().unwrap();
}

#[test]
fn an_unreachable_websocket_falls_back_to_the_real_sse_loop() {
    check_sse_fallback("wss://unrouted.example.com/push");
}

fn check_sse_fallback(socket_url: &str) {
    use crate::mail::Provider as _;
    let mail = super::super::fake::Fake::start();
    let client = mail.client();
    let (_, point) = client.profile().unwrap();
    {
        let mut session = client.session.lock().unwrap();
        Arc::make_mut(session.as_mut().unwrap()).web_socket_url = Some(socket_url.into());
    }
    assert!(!client.wait_for_change(Duration::from_millis(100)));
    let until = Instant::now() + Duration::from_secs(3);
    while !mail
        .model()
        .asked
        .iter()
        .any(|(_, _, path)| path.starts_with("/jmap/event/"))
    {
        assert!(Instant::now() < until, "SSE fallback did not connect");
        std::thread::sleep(Duration::from_millis(10));
    }
    // Let the SSE baseline finish before delivering a real change.
    assert!(!client.wait_for_change(Duration::from_millis(100)));
    mail.deliver(
        "From: sender@example.test\r\nTo: me@example.test\r\nSubject: Push\r\n\r\nMail",
        "inbox",
        &[],
        10,
    );
    assert!(client.wait_for_change(Duration::from_secs(3)));
    assert_eq!(
        client.push_status(),
        Some(PushStatus::Listening {
            via: PushTransport::EventSource,
            last_inbox: None
        })
    );
    assert_eq!(client.history(&point).unwrap().new_unread_inbox.len(), 1);
    assert!(matches!(
        client.push_status(),
        Some(PushStatus::Listening {
            via: PushTransport::EventSource,
            last_inbox: Some(_)
        })
    ));
}

#[test]
fn push_status_tracks_only_this_stream_and_this_accounts_changes() {
    let watch = Arc::new(Watch::default());
    let observer = watch.clone();
    assert_eq!(watch.status(), PushStatus::Polling);
    let server = fake(move |stream| {
        let mut socket = accept(stream);
        for account in ["other", "u1"] {
            let state =
                serde_json::json!({"@type":"StateChange", "changed":{(account):{"Mailbox":"m1"}}});
            socket.send(Message::text(state.to_string())).unwrap();
            // The pong is a barrier: the client has processed all earlier frames.
            socket
                .send(Message::Ping(b"barrier".to_vec().into()))
                .unwrap();
            while !matches!(socket.read().unwrap(), Message::Pong(_)) {}
            observer.inbox_arrived("m1");
            assert_eq!(
                observer.status(),
                PushStatus::Listening {
                    via: PushTransport::WebSocket,
                    last_inbox: None
                }
            );
        }
        socket.close(None).unwrap();
    });
    assert_eq!(
        listen_fake(&watch, &mut HashMap::new(), true),
        Ended::Dropped
    );
    server.join().unwrap();
    assert_eq!(watch.status(), PushStatus::Retrying);
    watch.stop();
    assert_eq!(watch.status(), PushStatus::Polling);
}

#[test]
fn websocket_inbox_time_needs_an_email_push_and_matching_new_mail() {
    use super::super::fake::{ACCOUNT, Fake, TOKEN};
    use crate::mail::Provider as _;
    let mail = Fake::start();
    let client = mail.client();
    let (_, point) = client.profile().unwrap();
    mail.deliver(
        "From: sender@example.test\r\nTo: me@example.test\r\nSubject: Push\r\n\r\nMail",
        "inbox",
        &[],
        10,
    );
    let email = format!("e{}", mail.model().email_state);
    let (release, wait) = std::sync::mpsc::channel();
    let server = fake(move |stream| {
        let mut socket = accept_with_token(stream, TOKEN);
        let state =
            serde_json::json!({"@type":"StateChange", "changed":{(ACCOUNT):{"Email":email}}});
        socket.send(Message::text(state.to_string())).unwrap();
        wait.recv_timeout(Duration::from_secs(3)).unwrap();
        let _ = socket.close(None);
    });
    {
        let mut session = client.session.lock().unwrap();
        Arc::make_mut(session.as_mut().unwrap()).web_socket_url =
            Some("wss://socket.test/push".into());
    }
    assert!(client.wait_for_change(Duration::from_secs(3)));
    client.watch().inbox_arrived("unrelated");
    assert_eq!(
        client.push_status(),
        Some(PushStatus::Listening {
            via: PushTransport::WebSocket,
            last_inbox: None
        })
    );
    assert_eq!(client.history(&point).unwrap().new_unread_inbox.len(), 1);
    assert!(matches!(
        client.push_status(),
        Some(PushStatus::Listening {
            via: PushTransport::WebSocket,
            last_inbox: Some(_)
        })
    ));
    release.send(()).unwrap();
    server.join().unwrap();
}

fn read_request(socket: &mut tungstenite::WebSocket<TcpStream>) -> serde_json::Value {
    loop {
        match socket.read().unwrap() {
            Message::Text(data) => {
                let request: serde_json::Value = serde_json::from_str(&data).unwrap();
                assert_eq!(request["@type"], "Request");
                assert!(request["requestId"].is_string());
                return request;
            }
            Message::Ping(_) => socket.flush().unwrap(),
            other => panic!("unexpected message: {other:?}"),
        }
    }
}

fn await_active(watch: &Watch) {
    let until = Instant::now() + Duration::from_secs(3);
    while !matches!(watch.status(), PushStatus::Listening { .. }) {
        assert!(Instant::now() < until, "socket did not activate");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn multiplexed_reads_correlate_out_of_order_replies_while_push_remains_active() {
    let watch = Watch::default();
    let server = fake(|stream| {
        let mut socket = accept(stream);
        let first = read_request(&mut socket);
        let second = read_request(&mut socket);
        assert_ne!(first["requestId"], second["requestId"]);
        socket
            .send(Message::text(
                r#"{"@type":"StateChange","changed":{"u1":{"Email":"e2"}}}"#,
            ))
            .unwrap();
        socket
            .send(Message::text(
                r#"{"@type":"Response","requestId":"unknown","methodResponses":[]}"#,
            ))
            .unwrap();
        for request in [second, first] {
            let reply = serde_json::json!({"@type":"Response", "requestId":request["requestId"],
                "methodResponses":[["Email/get", {"tag":request["methodCalls"][0][2]}, request["methodCalls"][0][2]]],
                "sessionState":"s1"});
            socket.send(Message::text(reply.to_string())).unwrap();
        }
        socket.close(None).unwrap();
    });
    std::thread::scope(|scope| {
        let workers: Vec<_> = ["a", "b"]
            .into_iter()
            .map(|tag| {
                let watch = &watch;
                scope.spawn(move || {
                    await_active(watch);
                    let request =
                        serde_json::json!({"using":[], "methodCalls":[["Email/get", {"ids":["e1"], "properties":["id"]}, tag]]});
                    let answer = watch
                        .request(&serde_json::to_vec(&request).unwrap())
                        .unwrap();
                    let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
                    assert_eq!(answer["methodResponses"][0][1]["tag"], tag);
                    assert!(answer.get("requestId").is_none());
                    assert!(answer.get("@type").is_none());
                })
            })
            .collect();
        assert_eq!(
            listen_fake(&watch, &mut HashMap::new(), false),
            Ended::Dropped
        );
        for worker in workers {
            worker.join().unwrap();
        }
    });
    assert_eq!(watch.announced(), 1);
    assert!(
        watch
            .request(br#"{"methodCalls":[["Email/get",{"ids":["e1"],"properties":["id"]},"id"]]}"#)
            .is_none()
    );
    server.join().unwrap();
}

#[test]
fn an_oversized_reply_tears_down_once_then_reads_stay_on_http() {
    const READ: &[u8] =
        br#"{"methodCalls":[["Email/get",{"ids":["e1"],"properties":["id"]},"id"]]}"#;
    let watch = Watch::default();
    let server = fake(|stream| {
        let mut socket = accept(stream);
        let request = read_request(&mut socket);
        // Larger than `budget` foresaw (a mass mailing's address lists).
        let reply = serde_json::json!({"@type":"Response", "requestId":request["requestId"],
            "methodResponses":[["Email/get", {"pad":"x".repeat(MAX_MESSAGE)}, "id"]], "sessionState":"s1"});
        let _ = socket.send(Message::text(reply.to_string()));
    });
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            await_active(&watch);
            assert!(watch.request(READ).is_none());
        });
        assert_eq!(
            listen_fake(&watch, &mut HashMap::new(), false),
            Ended::Dropped
        );
        reader.join().unwrap();
    });
    server.join().unwrap();
    // The next socket keeps push but never carries a read again.
    let server = fake(|stream| {
        let mut socket = accept(stream);
        loop {
            match socket.read() {
                Ok(Message::Text(text)) => panic!("read reached the socket: {text}"),
                Ok(_) => {}
                Err(_) => break,
            }
        }
    });
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            await_active(&watch);
            let started = Instant::now();
            assert!(watch.request(READ).is_none());
            assert!(started.elapsed() < Duration::from_millis(50));
            watch.stop();
        });
        assert_eq!(
            listen_fake(&watch, &mut HashMap::new(), true),
            Ended::Stopped
        );
        reader.join().unwrap();
    });
    server.join().unwrap();
}

/// A 401 mid-socket means its token went stale (expired or revoked): pending reads go
/// to HTTP and the socket reconnects, re-reading credentials. Only an upgrade refused
/// with 401 stops push for good.
#[test]
fn revoked_authentication_releases_pending_reads_and_reconnects() {
    let watch = Watch::default();
    let server = fake(|stream| {
        let mut socket = accept(stream);
        let request = read_request(&mut socket);
        socket
            .send(Message::text(
                serde_json::json!({"@type":"RequestError", "requestId":request["requestId"],
            "status":401, "type":"urn:ietf:params:jmap:error:unauthorized"})
                .to_string(),
            ))
            .unwrap();
    });
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            await_active(&watch);
            assert!(
                watch
                    .request(br#"{"methodCalls":[["Email/get",{"ids":["e1"],"properties":["id"]},"id"]]}"#)
                    .is_none()
            );
        });
        assert_eq!(
            listen_fake(&watch, &mut HashMap::new(), false),
            Ended::Dropped
        );
        reader.join().unwrap();
    });
    server.join().unwrap();
}

#[test]
fn collaboration_types_subscribe_and_track_only_configured_accounts_and_new_states() {
    let watch = Watch::default();
    watch.set_collaboration_types(&["ContactCard", "CalendarEvent", "Email", "Unknown"]);
    watch.set_collaboration_accounts(&[("ContactCard", "contacts")]);
    let server = fake(|stream| {
        let mut socket = accept_with_types(
            stream,
            "test-secret",
            serde_json::json!(["Email", "Mailbox", "ContactCard", "CalendarEvent"]),
        );
        for state in [
            r#"{"@type":"StateChange","changed":{"u1":{"ContactCard":"ignored"}}}"#,
            r#"{"@type":"StateChange","changed":{"contacts":{"ContactCard":"c1"},"u1":{"CalendarEvent":"v1"}}}"#,
            r#"{"@type":"StateChange","changed":{"contacts":{"ContactCard":"c1"},"u1":{"CalendarEvent":"v1"}}}"#,
            r#"{"@type":"StateChange","changed":{"contacts":{"ContactCard":"c2"}}}"#,
        ] {
            socket.send(Message::text(state)).unwrap();
        }
        socket.close(None).unwrap();
    });
    assert_eq!(
        listen_fake(&watch, &mut HashMap::new(), false),
        Ended::Dropped
    );
    assert_eq!(watch.collaboration_generation(), 2);
    assert_eq!(watch.announced(), 2);
    server.join().unwrap();
}

/// Measures warm sequential local connections, excluding upgrades/TLS/network RTT.
/// Run explicitly with --ignored --nocapture; not a performance assertion.
#[test]
#[ignore]
fn benchmark_warm_http_vs_websocket() {
    use std::io::{BufRead as _, BufReader};
    const SAMPLES: usize = 32;
    const RESPONSE: &str = r#"{"methodResponses":[["Core/echo",{},"id"]],"sessionState":"s1"}"#;
    let body = br#"{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{},"id"]]}"#;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_url = format!("http://{}/api", listener.local_addr().unwrap());
    let http_server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_nodelay(true).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(socket.try_clone().unwrap());
        for _ in 0..=SAMPLES {
            let mut size = 0;
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    size = value.trim().parse::<usize>().unwrap();
                }
            }
            let mut body = vec![0; size];
            reader.read_exact(&mut body).unwrap();
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                RESPONSE.len(),
                RESPONSE
            )
            .unwrap();
        }
    });
    let agent = ureq::AgentBuilder::new().build();
    let http_call = || {
        let answer = agent
            .post(&http_url)
            .set("Content-Type", "application/json")
            .send_bytes(body)
            .unwrap();
        let mut data = String::new();
        answer.into_reader().read_to_string(&mut data).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&data).unwrap()["sessionState"],
            "s1"
        );
    };
    http_call();
    let start = Instant::now();
    for _ in 0..SAMPLES {
        http_call();
    }
    let http = start.elapsed();
    http_server.join().unwrap();

    let watch = Watch::default();
    let server = fake(|stream| {
        let mut socket = accept(stream);
        for _ in 0..=SAMPLES {
            let request = read_request(&mut socket);
            let mut response: serde_json::Value = serde_json::from_str(RESPONSE).unwrap();
            response["@type"] = "Response".into();
            response["requestId"] = request["requestId"].clone();
            socket.send(Message::text(response.to_string())).unwrap();
        }
        socket.close(None).unwrap();
    });
    let websocket = std::thread::scope(|scope| {
        let caller = scope.spawn(|| {
            await_active(&watch);
            assert!(watch.request(body).is_some());
            let start = Instant::now();
            for _ in 0..SAMPLES {
                assert!(watch.request(body).is_some());
            }
            start.elapsed()
        });
        assert_eq!(
            listen_fake(&watch, &mut HashMap::new(), false),
            Ended::Dropped
        );
        caller.join().unwrap()
    });
    server.join().unwrap();
    eprintln!(
        "warm loopback sequential Core/echo, {SAMPLES} samples: HTTP {:.1} us/request; WS {:.1} us/request; event-driven wake; no TLS/RTT",
        http.as_micros() as f64 / SAMPLES as f64,
        websocket.as_micros() as f64 / SAMPLES as f64,
    );
}

/// A read queued after the socket has been idle past a ping must not wait for a
/// timer; run with --ignored --nocapture next to the warm benchmark.
#[test]
#[ignore]
fn benchmark_idle_then_read_latency() {
    const SAMPLES: usize = 8;
    let watch = Watch::default();
    let server = fake(|stream| {
        let mut socket = accept(stream);
        for _ in 0..SAMPLES {
            let request = read_request(&mut socket);
            let reply = serde_json::json!({"@type":"Response", "requestId":request["requestId"],
                "methodResponses":[], "sessionState":"s1"});
            socket.send(Message::text(reply.to_string())).unwrap();
        }
        socket.close(None).unwrap();
    });
    let worst = std::thread::scope(|scope| {
        let caller = scope.spawn(|| {
            await_active(&watch);
            let mut times = Vec::new();
            for _ in 0..SAMPLES {
                // Idle across ping deadlines, as an app between user actions.
                std::thread::sleep(Duration::from_millis(130));
                let start = Instant::now();
                assert!(
                    watch
                        .request(br#"{"methodCalls":[["Email/get",{"ids":["e1"],"properties":["id"]},"id"]]}"#)
                        .is_some()
                );
                times.push(start.elapsed());
            }
            times
        });
        assert_eq!(
            listen_fake(&watch, &mut HashMap::new(), false),
            Ended::Dropped
        );
        caller.join().unwrap()
    });
    server.join().unwrap();
    let mean = worst.iter().sum::<Duration>() / SAMPLES as u32;
    eprintln!(
        "idle-then-read over loopback WS, {SAMPLES} samples: mean {:.1} us, worst {:.1} us",
        mean.as_secs_f64() * 1e6,
        worst.iter().max().unwrap().as_secs_f64() * 1e6
    );
}

#[test]
fn an_idle_socket_sleeps_until_a_ping_is_due() {
    // The peer never answers pings, so the only wakes are ping and quiet deadlines
    // (QUIET / PING = 5). A 20 ms poll would wake about 25 times here.
    let server = fake(|stream| {
        let mut socket = accept(stream);
        let mut buffer = [0; 1024];
        while let Ok(count) = socket.get_mut().read(&mut buffer) {
            if count == 0 {
                break;
            }
        }
    });
    WAKES.with(|wakes| wakes.set(0));
    assert_eq!(
        listen_fake(&Watch::default(), &mut HashMap::new(), false),
        Ended::Dropped
    );
    let wakes = WAKES.with(std::cell::Cell::get);
    assert!(wakes <= 10, "{wakes} wakes in {QUIET:?}");
    server.join().unwrap();
}

#[test]
fn a_moved_session_ends_an_idle_socket_promptly() {
    let watch = Arc::new(Watch::default());
    let mover = watch.clone();
    let (moved, wait) = std::sync::mpsc::channel();
    let server = fake(move |stream| {
        let mut socket = accept(stream);
        await_active(&mover);
        // Well inside the first ping interval, so only the move can wake the client.
        std::thread::sleep(Duration::from_millis(20));
        moved.send(Instant::now()).unwrap();
        mover.publish(super::super::events::Endpoint {
            websocket: Some("wss://socket.test/elsewhere".into()),
            events: None,
            account: "u1".into(),
        });
        let _ = socket.read();
    });
    assert_eq!(
        listen_fake(&watch, &mut HashMap::new(), false),
        Ended::Moved
    );
    let since = wait.recv().unwrap().elapsed();
    assert!(since < PING, "moved after {since:?}");
    // A wait seeing the same session again is not a move.
    let generation = watch.endpoint_generation();
    watch.publish(super::super::events::Endpoint {
        websocket: Some("wss://socket.test/elsewhere".into()),
        events: None,
        account: "u1".into(),
    });
    assert_eq!(watch.endpoint_generation(), generation);
    server.join().unwrap();
}

#[test]
fn a_read_after_idle_is_sent_without_waiting_for_a_timer() {
    let watch = Watch::default();
    let server = fake(|stream| {
        let mut socket = accept(stream);
        let request = read_request(&mut socket);
        let reply = serde_json::json!({"@type":"Response", "requestId":request["requestId"],
            "methodResponses":[], "sessionState":"s1"});
        socket.send(Message::text(reply.to_string())).unwrap();
        socket.close(None).unwrap();
    });
    std::thread::scope(|scope| {
        let caller = scope.spawn(|| {
            await_active(&watch);
            std::thread::sleep(Duration::from_millis(30));
            let start = Instant::now();
            assert!(
                watch
                    .request(br#"{"methodCalls":[["Email/get",{"ids":["e1"],"properties":["id"]},"id"]]}"#)
                    .is_some()
            );
            start.elapsed()
        });
        assert_eq!(
            listen_fake(&watch, &mut HashMap::new(), false),
            Ended::Dropped
        );
        // Generous for loaded CI; the next timer here is the 100 ms test ping.
        let took = caller.join().unwrap();
        assert!(took < Duration::from_millis(60), "{took:?}");
    });
    server.join().unwrap();
}
