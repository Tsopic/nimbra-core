use super::*;
use crate::jmap::fake::Fake;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

fn fixture() -> Value {
    json!({
        "id": "M1", "blobId": "B1",
        "headers": [
            {"name":"From", "value":" Ana <ana@example.com>"},
            {"name":"To", "value":" me@example.com"},
            {"name":"Subject", "value":" =?UTF-8?Q?Caf=C3=A9?="},
            {"name":"Message-ID", "value":" <m1@example.com>"},
            {"name":"Authentication-Results", "value":" mx.example.com; dmarc=fail header.from=example.com"},
            {"name":"Authentication-Results", "value":" mx.example.com; dmarc=pass header.from=example.com"},
            {"name":"Content-Type", "value":" multipart/mixed; boundary=old"}
        ],
        "bodyStructure": {"type":"multipart/mixed", "subParts":[
            {"type":"multipart/alternative", "subParts":[
                {"partId":"1.1", "type":"text/plain", "size":12},
                {"partId":"1.2", "type":"text/html", "size":24}
            ]},
            {"partId":"2", "blobId":"PDF2", "type":"application/pdf", "name":"../../invoice.pdf", "size":4194304}
        ]},
        "bodyValues": {
            "1.1":{"value":"Hello café", "isTruncated":false, "isEncodingProblem":false},
            "1.2":{"value":"<b>Hello café</b>", "isTruncated":false, "isEncodingProblem":false}
        }
    })
}

#[test]
fn complete_body_uses_shared_mime_security_and_keeps_attachment_metadata() {
    let value = fixture();
    let receiver = Receiver::Imap("imap.example.com".into());
    let message = message(&value, "M1", &receiver).unwrap();
    assert_eq!(message.authenticity, crate::mail::Authenticity::Fail);
    assert_eq!(message.address, "ana@example.com");
    assert_eq!(message.message_id, "<m1@example.com>");
    assert_eq!(message.snippet, "Hello café");
    assert!(message.html.unwrap().contains("<b>Hello café</b>"));
    assert_eq!(message.attachments.len(), 1);
    let attachment = &message.attachments[0];
    assert_eq!(attachment.attachment_id, "jmap:2");
    assert_eq!(attachment.size, 4 * 1024 * 1024);
    assert!(!attachment.name.contains('/'));
    let raw = headers(&value["headers"]).unwrap();
    let parsed = crate::mime::headers(format!("{raw}\r\n").as_bytes()).unwrap();
    assert_eq!(parsed.authentication.len(), 2);
    assert!(parsed.authentication[0].contains("dmarc=fail"));
    assert!(parsed.authentication[1].contains("dmarc=pass"));
}

#[test]
fn incomplete_unsupported_and_cryptographic_messages_require_original() {
    type Mutation = Box<dyn Fn(&mut Value)>;
    let mutations: Vec<Mutation> = vec![
        Box::new(|v| v["bodyValues"]["1.1"]["isTruncated"] = json!(true)),
        Box::new(|v| v["bodyValues"]["1.2"]["isEncodingProblem"] = json!(true)),
        Box::new(|v| {
            v["bodyValues"].as_object_mut().unwrap().remove("1.1");
        }),
        Box::new(|v| v["bodyStructure"]["type"] = json!("multipart/signed")),
        Box::new(|v| v["bodyStructure"]["type"] = json!("multipart/encrypted")),
        Box::new(|v| v["bodyStructure"]["subParts"][1]["type"] = json!("application/pkcs7-mime")),
        Box::new(|v| v["bodyStructure"]["subParts"][1]["type"] = json!("message/rfc822")),
        Box::new(|v| v["bodyStructure"]["subParts"][0]["type"] = json!("multipart/related")),
        Box::new(|v| v["bodyStructure"]["subParts"][0]["subParts"][0]["cid"] = json!("image")),
        Box::new(|v| v["bodyValues"]["1.2"]["value"] = json!("<img src=\"cid:image\">")),
        Box::new(|v| v["headers"][6]["value"] = json!("multipart/signed; boundary=old")),
        Box::new(|v| v["bodyStructure"]["subParts"][0]["subParts"][1]["partId"] = json!("1.1")),
    ];
    for (index, mutate) in mutations.iter().enumerate() {
        let mut value = fixture();
        mutate(&mut value);
        assert!(
            message(&value, "M1", &Receiver::Nobody).is_none(),
            "mutation {index}"
        );
    }
}

#[test]
fn raw_headers_reject_injection_but_preserve_folding() {
    for value in [
        "x\r\nFrom: attacker@example.com",
        "x\nAuthentication-Results: pass",
        "x\r\n\r\nbody",
        "x\0y",
    ] {
        assert!(headers(&json!([{"name":"Subject","value":value}])).is_none());
    }
    assert!(headers(&json!([{"name":"From: forged","value":"x"}])).is_none());
    assert_eq!(
        headers(&json!([{"name":"Subject","value":" x\r\n\ty"}])).unwrap(),
        "Subject: x\r\n\ty\r\n"
    );
}

/// The session and account are real fake-server fixtures; just this client's API and
/// blob endpoint are routed to a bounded local server with selective responses.
struct Local {
    requests: Arc<Mutex<Vec<Value>>>,
    downloads: Arc<Mutex<Vec<String>>>,
    bytes: Arc<Mutex<usize>>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Local {
    fn start(client: &Client, response: Value, count: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        crate::fetching::route("selective.test", listener.local_addr().unwrap().port());
        let mut session = (*client.session().unwrap()).clone();
        session.api_url = "https://selective.test/api".into();
        session.download_url = "https://selective.test/download/{blobId}/{name}".into();
        *client.session.lock().unwrap() = Some(Arc::new(session));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let downloads = Arc::new(Mutex::new(Vec::new()));
        let bytes = Arc::new(Mutex::new(0));
        let (r, d, b) = (requests.clone(), downloads.clone(), bytes.clone());
        let worker = std::thread::spawn(move || {
            // Nonblocking accept bounds failures too: a missing request must not hang
            // test teardown indefinitely.
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut served = 0;
            while served < count && std::time::Instant::now() < deadline {
                let (stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                };
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let path = line.split_whitespace().nth(1).unwrap().to_owned();
                let mut length = 0;
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let answer = if path == "/api" {
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    let responses: Vec<_> = request["methodCalls"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|call| {
                            if let Some(error) = response.get("error") {
                                return json!(["error", error, call[2]]);
                            }
                            let list = if call[0] == "Thread/get" {
                                let ids: Vec<_> = response
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .map(|email| email["id"].clone())
                                    .collect();
                                json!([{"id": call[1]["ids"][0], "emailIds": ids}])
                            } else {
                                response.clone()
                            };
                            json!([call[0], {"list":list}, call[2]])
                        })
                        .collect();
                    r.lock().unwrap().push(request);
                    serde_json::to_vec(&json!({"methodResponses":responses})).unwrap()
                } else {
                    d.lock().unwrap().push(path);
                    b"%PDF-attachment".to_vec()
                };
                *b.lock().unwrap() += answer.len();
                let mut stream = reader.into_inner();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", answer.len()).unwrap();
                stream.write_all(&answer).unwrap();
                served += 1;
            }
            assert_eq!(served, count, "missing local requests");
        });
        Self {
            requests,
            downloads,
            bytes,
            worker: Some(worker),
        }
    }
    fn finish(mut self) {
        self.worker.take().unwrap().join().unwrap();
    }
}

#[test]
fn batch_reads_save_blob_bytes_and_download_only_requested_attachment() {
    let fake = Fake::start();
    let client = fake.client();
    let local = Local::start(&client, json!([fixture()]), 4);
    let email = Email {
        id: "M1".into(),
        blob_id: "B1".into(),
        ..Email::default()
    };
    let copies = vec![vec![&email]];
    let messages = client
        .selective_messages(&copies, &Receiver::Nobody)
        .unwrap();
    assert_eq!(messages.len(), 1);
    assert!(
        local.downloads.lock().unwrap().is_empty(),
        "reading never downloads a blob"
    );
    assert!(
        client.raw.lock().unwrap().is_empty(),
        "rebuilt bytes never become the original"
    );
    assert!(
        *local.bytes.lock().unwrap() < 4096,
        "4MiB attachment omitted"
    );
    let attachment = &messages["M1"].attachments[0];
    assert_eq!(
        client
            .read_attachment("M1", &attachment.attachment_id)
            .unwrap(),
        b"%PDF-attachment"
    );
    assert!(
        client.read_attachment("M1", "jmap:PDF2").is_err(),
        "blob IDs cannot act as part IDs"
    );
    assert_eq!(local.downloads.lock().unwrap().len(), 1);
    assert!(local.downloads.lock().unwrap()[0].starts_with("/download/PDF2/"));
    let requests = local.requests.lock().unwrap();
    let args = &requests[0]["methodCalls"][0][1];
    assert_eq!(args["fetchTextBodyValues"], true);
    assert_eq!(args["fetchHTMLBodyValues"], true);
    assert!(
        args["properties"]
            .as_array()
            .unwrap()
            .contains(&json!("headers"))
    );
    assert_eq!(requests[1]["methodCalls"][0][1]["ids"], json!(["M1"]));
    drop(requests);
    local.finish();
}

#[test]
fn thread_body_reads_batch_messages_and_preserve_time_order_without_blobs() {
    let fake = Fake::start();
    let client = fake.client();
    client.mailboxes().unwrap();
    let mut newest = fixture();
    newest["id"] = json!("M2");
    newest["blobId"] = json!("B2");
    newest["receivedAt"] = json!("2026-12-03T11:00:00Z");
    newest["headers"][3]["value"] = json!(" <m2@example.com>");
    let mut oldest = fixture();
    oldest["receivedAt"] = json!("2026-12-03T10:00:00Z");
    let local = Local::start(&client, json!([newest, oldest]), 2);
    let messages = client.read_thread("T1").unwrap();
    assert_eq!(
        messages.iter().map(|m| m.key.as_str()).collect::<Vec<_>>(),
        ["M1", "M2"]
    );
    assert!(messages[0].timestamp_ms < messages[1].timestamp_ms);
    assert!(local.downloads.lock().unwrap().is_empty());
    let requests = local.requests.lock().unwrap();
    assert_eq!(requests.len(), 2, "metadata plus one batched body request");
    assert_eq!(requests[1]["methodCalls"][0][1]["ids"], json!(["M2", "M1"]));
    drop(requests);
    local.finish();
}

#[test]
fn truncated_body_falls_back_to_original_and_original_export_stays_exact() {
    let fake = Fake::start();
    let raw = crate::jmap::fake::message(
        "m1@example.com",
        "Ana <ana@example.com>",
        crate::jmap::fake::ME,
        "Original",
        "",
        "Complete original body",
    );
    let id = fake.deliver(&raw, "inbox", &[], 1000);
    let blob = fake.model().emails[&id].blob.clone();
    let client = fake.client();
    client.mailboxes().unwrap();
    let original_url = client.session().unwrap().download_url.clone();
    let mut value = fixture();
    value["id"] = json!(id);
    value["blobId"] = json!(blob);
    value["bodyValues"]["1.1"]["isTruncated"] = json!(true);
    let local = Local::start(&client, json!([value]), 2);
    let mut session = (*client.session().unwrap()).clone();
    session.download_url = original_url;
    *client.session.lock().unwrap() = Some(Arc::new(session));
    let messages = client.read_thread("T1").unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].snippet, "Complete original body");
    assert_eq!(
        client.read_attachment(&id, crate::mail::ORIGINAL).unwrap(),
        raw.as_bytes()
    );
    let downloads = fake
        .model()
        .asked
        .iter()
        .filter(|(method, _, path)| method == "GET" && path.starts_with("/jmap/download/"))
        .count();
    assert_eq!(downloads, 1, "raw fallback reused for original export");
    local.finish();
}

#[test]
fn automatic_prefetch_declines_large_unknown_and_overflowing_raw_sizes_before_bodies() {
    for sizes in [
        vec![json!(4_194_304)],
        vec![Value::Null],
        vec![json!(0)],
        vec![json!(u64::MAX), json!(1)],
    ] {
        let fake = Fake::start();
        let client = fake.client();
        let values: Vec<_> = sizes
            .iter()
            .enumerate()
            .map(|(i, size)| {
                let mut value = fixture();
                value["id"] = json!(format!("M{i}"));
                value["size"] = size.clone();
                value
            })
            .collect();
        let local = Local::start(&client, json!(values), 1);
        assert!(client.prefetch_within("T1", 1024).unwrap().is_none());
        assert!(local.downloads.lock().unwrap().is_empty());
        let requests = local.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let calls = requests[0]["methodCalls"].as_array().unwrap();
        assert_eq!(calls.len(), 2, "only thread metadata calls");
        assert!(
            calls[1][1]["properties"]
                .as_array()
                .unwrap()
                .contains(&json!("size"))
        );
        assert!(calls[1][1].get("fetchTextBodyValues").is_none());
        drop(requests);
        local.finish();
    }
}

#[test]
fn automatic_prefetch_admits_exact_budget_without_refetching_metadata() {
    let fake = Fake::start();
    let client = fake.client();
    client.mailboxes().unwrap();
    let mut value = fixture();
    value["size"] = json!(5_000_000);
    let local = Local::start(&client, json!([value]), 2);
    assert_eq!(
        client
            .prefetch_within("T1", 5_000_000)
            .unwrap()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(local.requests.lock().unwrap().len(), 2);
    assert!(local.downloads.lock().unwrap().is_empty());
    local.finish();
}

#[test]
fn rejected_body_projection_allows_original_fallback() {
    for kind in ["invalidArguments", "serverFail", "requestTooLarge"] {
        let fake = Fake::start();
        let client = fake.client();
        let local = Local::start(&client, json!({"error":{"type":kind}}), 1);
        let email = Email {
            id: "M1".into(),
            blob_id: "B1".into(),
            ..Email::default()
        };
        let result = client.selective_messages(&[vec![&email]], &Receiver::Nobody);
        assert!(result.unwrap().is_empty());
        assert!(local.downloads.lock().unwrap().is_empty());
        local.finish();
    }
}

#[test]
fn projection_limits_total_bytes_and_objects() {
    let large = Email {
        size: Some(6 << 20),
        ..Email::default()
    };
    let huge = Email {
        size: Some(u64::MAX),
        ..Email::default()
    };
    assert_eq!(batch_count(&[&large, &large, &large], 50), 2);
    assert_eq!(batch_count(&[&large, &large], 1), 1);
    assert_eq!(batch_count(&[&huge, &large], 50), 1);
}
