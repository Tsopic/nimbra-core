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
    assert_eq!(enable["dataTypes"], serde_json::json!(["Email", "Mailbox"]));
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
        std::thread::sleep(POLL * 3);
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
