use super::*;

#[test]
fn registration_requires_consent_and_https() {
    let installation = Installation("local".into());
    assert!(create_args(&installation, "https://bridge.test/push", None, false).is_err());
    for url in [
        "http://bridge.test",
        "https://user:pass@bridge.test",
        "https://bridge.test/#secret",
        "file:///tmp/bridge",
    ] {
        assert!(create_args(&installation, url, None, true).is_err());
    }
    let args = create_args(&installation, "https://bridge.test/opaque", None, true).unwrap();
    assert!(args.get("accountId").is_none());
    assert_eq!(
        args["create"]["bridge"]["types"],
        json!(["Email", "Mailbox"])
    );
    assert!(args["create"]["bridge"].get("verificationCode").is_none());
}

#[test]
fn listing_is_scoped_and_drops_secrets() {
    let answer = json!({"list": [
        {"id":"ours", "deviceClientId":"local", "expires":null, "url":"secret", "keys":{"auth":"secret"}},
        {"id":"other", "deviceClientId":"foreign", "expires":"2027-01-01T00:00:00Z"}
    ]});
    let rows = owned(&answer, &Installation("local".into())).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "ours");
    assert!(rows[0].expires.is_none());
    assert!(!format!("{rows:?}").contains("secret"));
    assert!(owned(&json!({}), &Installation("local".into())).is_err());
}

#[test]
fn bridge_encryption_keys_are_validated_and_forwarded() {
    let mut key = [1u8; 65];
    key[0] = 4;
    let public = URL_SAFE_NO_PAD.encode(key);
    let auth = URL_SAFE_NO_PAD.encode([2u8; 16]);
    let keys = EncryptionKeys::new(public.clone(), auth.clone()).unwrap();
    let args = create_args(
        &Installation("local".into()),
        "https://bridge.test",
        Some(&keys),
        true,
    )
    .unwrap();
    assert_eq!(
        args["create"]["bridge"]["keys"],
        json!({"p256dh":public,"auth":auth})
    );
    assert!(EncryptionKeys::new("bad".into(), "bad".into()).is_err());
}

use crate::jmap::Server;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

type Requests = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// A scripted HTTP fake; the production HTTPS routing seam supplies loopback transport.
struct Fake {
    pub client: Client,
    requests: Requests,
}

impl Fake {
    pub fn new(answers: Vec<Value>) -> Self {
        Self::with_download(answers, b"keep;".to_vec())
    }

    fn with_download(answers: Vec<Value>, source: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        crate::fetching::route("subscriptions.test", listener.local_addr().unwrap().port());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        std::thread::spawn(move || {
            let mut answers = answers.into_iter();
            for mut stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let path = line.split_whitespace().nth(1).unwrap().to_string();
                let mut length = 0;
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some((key, value)) = line.split_once(':')
                        && key.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut bytes = vec![0; length];
                reader.read_exact(&mut bytes).unwrap();
                recorded.lock().unwrap().push((path.clone(), bytes.clone()));
                let body = if path == "/session" {
                    serde_json::to_vec(&json!({
                        "capabilities": {
                            "urn:ietf:params:jmap:core": {}, "urn:ietf:params:jmap:mail": {},
                            "urn:ietf:params:jmap:sieve": {}, "urn:ietf:params:jmap:vacationresponse": {},
                            "urn:ietf:params:jmap:quota": {}
                        },
                        "accounts": {"mail": {"accountCapabilities": {"urn:ietf:params:jmap:mail": {}}},
                            "ext": {"accountCapabilities": {"urn:ietf:params:jmap:sieve": {},
                                "urn:ietf:params:jmap:vacationresponse": {}, "urn:ietf:params:jmap:quota": {}}}},
                        "primaryAccounts": {"urn:ietf:params:jmap:mail": "mail", "urn:ietf:params:jmap:sieve": "ext",
                            "urn:ietf:params:jmap:vacationresponse": "ext", "urn:ietf:params:jmap:quota": "ext"},
                        "apiUrl": "https://subscriptions.test/api", "uploadUrl": "https://subscriptions.test/upload/{accountId}",
                        "downloadUrl": "https://subscriptions.test/download/{accountId}/{blobId}/{name}?type={type}",
                        "state": "state"
                    })).unwrap()
                } else if path.starts_with("/upload/") {
                    serde_json::to_vec(&json!({"accountId": "ext", "blobId": "blob1", "type": "application/sieve", "size": bytes.len()})).unwrap()
                } else if path.starts_with("/download/") {
                    source.clone()
                } else {
                    let request: Value = serde_json::from_slice(&bytes).unwrap();
                    let call = &request["methodCalls"][0];
                    assert!(call[1].get("accountId").is_none());
                    assert_eq!(request["using"], json!([CORE]));
                    let answer = answers.next().expect("unexpected API request");
                    serde_json::to_vec(&json!({"sessionState": "state", "methodResponses": [[call[0], answer, call[2]]]})).unwrap()
                };
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        Self {
            client: Client::new(
                "a1".into(),
                "test@example.com".into(),
                Server {
                    session_url: "https://subscriptions.test/session".into(),
                    ..Server::default()
                },
                "test-secret".into(),
            ),
            requests,
        }
    }

    pub fn calls(&self) -> Vec<Value> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path == "/api")
            .map(|(_, body)| {
                serde_json::from_slice::<Value>(body).unwrap()["methodCalls"][0].clone()
            })
            .collect()
    }
}

#[test]
fn lifecycle_and_foreign_ownership_guard_use_user_scoped_calls() {
    let row = json!({"id":"ours", "deviceClientId":"local", "expires":"2027-01-01T00:00:00Z"});
    let fake = Fake::new(vec![
        json!({"created":{"bridge":{"id":"ours"}}}),
        json!({"list":[row.clone()]}),
        json!({"updated":{"ours":null}}),
        json!({"list":[row]}),
        json!({"destroyed":["ours"]}),
        json!({"list":[{"id":"foreign","deviceClientId":"other","expires":"2027-01-01T00:00:00Z"}]}),
    ]);
    let installation = Installation("local".into());
    assert!(
        fake.client
            .create_push_subscription(&installation, "https://bridge.test/push", None, false)
            .is_err()
    );
    assert_eq!(
        fake.client
            .create_push_subscription(&installation, "https://bridge.test/push", None, true)
            .unwrap(),
        "ours"
    );
    fake.client
        .verify_push_subscription(&installation, "ours", "verification-secret")
        .unwrap();
    fake.client
        .revoke_push_subscription(&installation, "ours")
        .unwrap();
    assert!(
        fake.client
            .revoke_push_subscription(&installation, "foreign")
            .is_err()
    );
    let calls = fake.calls();
    assert_eq!(calls.len(), 6);
    assert_eq!(
        calls[2][1]["update"]["ours"]["verificationCode"],
        "verification-secret"
    );
    assert_eq!(calls[4][1]["destroy"], json!(["ours"]));
    assert_eq!(calls[5][0], "PushSubscription/get");
}
