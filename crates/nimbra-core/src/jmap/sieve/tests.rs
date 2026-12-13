use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::*;
use crate::jmap::{
    Server,
    settings::{Quota, VacationResponse},
};

type Requests = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// A scripted HTTP fake; the production HTTPS routing seam supplies loopback transport.
pub(super) struct Fake {
    pub client: Client,
    requests: Requests,
}

impl Fake {
    pub fn new(answers: Vec<Value>) -> Self {
        Self::with_download(answers, b"keep;".to_vec())
    }

    fn with_download(answers: Vec<Value>, source: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        crate::fetching::route("extensions.test", listener.local_addr().unwrap().port());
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
                        "apiUrl": "https://extensions.test/api", "uploadUrl": "https://extensions.test/upload/{accountId}",
                        "downloadUrl": "https://extensions.test/download/{accountId}/{blobId}/{name}?type={type}",
                        "state": "state"
                    })).unwrap()
                } else if path.starts_with("/upload/") {
                    serde_json::to_vec(&json!({"accountId": "ext", "blobId": "blob1", "type": "application/sieve", "size": bytes.len()})).unwrap()
                } else if path.starts_with("/download/") {
                    source.clone()
                } else {
                    let request: Value = serde_json::from_slice(&bytes).unwrap();
                    let call = &request["methodCalls"][0];
                    assert_eq!(call[1]["accountId"], "ext");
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
                    session_url: "https://extensions.test/session".into(),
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

fn metadata(active: bool) -> Value {
    json!({"id": "script1", "name": "Rules", "blobId": "blob1", "isActive": active})
}

#[test]
fn list_read_validate_and_blob_account_routing() {
    let fake = Fake::new(vec![
        json!({"list": [metadata(false)]}),
        json!({"list": [metadata(false)]}),
        json!({"error": null}),
        json!({"error": {"type": "invalidSieve", "description": "line 1"}}),
    ]);
    assert_eq!(fake.client.sieve_scripts().unwrap()[0].name, "Rules");
    assert_eq!(fake.client.sieve_script("script1").unwrap().source, "keep;");
    assert!(fake.client.validate_sieve("keep;").unwrap().is_valid());
    assert!(!fake.client.validate_sieve("bad syntax").unwrap().is_valid());
    let requests = fake.requests.lock().unwrap();
    assert!(
        requests
            .iter()
            .any(|(path, _)| path.starts_with("/download/ext/blob1/"))
    );
    assert_eq!(
        requests
            .iter()
            .filter(|(path, _)| path == "/upload/ext")
            .count(),
        2
    );
}

#[test]
fn lifecycle_preserves_activation_and_uses_set_extensions() {
    let fake = Fake::new(vec![
        json!({"created": {"script": {"id": "script1"}}}),
        json!({"updated": {"script1": null}}),
        json!({"updated": {"script1": {"isActive": true}}}),
        json!({"newState": "s2", "updated": {"script1": {"isActive": false}}}),
        json!({"destroyed": ["script1"]}),
    ]);
    assert!(
        !fake
            .client
            .create_sieve("Rules", "keep;")
            .unwrap()
            .is_active
    );
    fake.client
        .update_sieve("script1", "New rules", "stop;")
        .unwrap();
    fake.client.activate_sieve("script1").unwrap();
    fake.client.deactivate_sieve().unwrap();
    fake.client.delete_sieve("script1").unwrap();
    let calls = fake.calls();
    assert!(calls[0][1].get("onSuccessActivateScript").is_none());
    assert!(calls[1][1]["update"]["script1"].get("isActive").is_none());
    assert_eq!(calls[2][1]["onSuccessActivateScript"], "script1");
    assert_eq!(calls[3][1]["onSuccessDeactivateScript"], true);
    assert!(calls[4][1].get("onSuccessDeactivateScript").is_none());
}

#[test]
fn per_object_failures_and_missing_confirmations_are_errors() {
    let fake = Fake::new(vec![
        json!({"notCreated": {"script": {"type": "invalidSieve", "description": "secret"}}}),
        json!({"notUpdated": {"script1": {"type": "forbidden"}}}),
        json!({"notDestroyed": {"script1": {"type": "sieveIsActive"}}}),
        json!({"updated": {}}),
        json!({}),
    ]);
    let error = fake
        .client
        .create_sieve("Rules", "bad")
        .unwrap_err()
        .to_string();
    assert!(error.contains("invalidSieve"));
    assert!(!error.contains("secret"));
    assert!(
        fake.client
            .update_sieve("script1", "Rules", "keep;")
            .is_err()
    );
    assert!(fake.client.delete_sieve("script1").is_err());
    assert!(fake.client.activate_sieve("script1").is_err());
    assert!(fake.client.validate_sieve("keep;").is_err());
}

#[test]
fn invalid_input_is_rejected_before_network() {
    let fake = Fake::new(vec![]);
    assert!(fake.client.delete_sieve("bad/id").is_err());
    assert!(fake.client.create_sieve("", "keep;").is_err());
    assert!(fake.client.validate_sieve("").is_err());
    assert!(
        fake.client
            .validate_sieve(&"x".repeat(MAX_SOURCE + 1))
            .is_err()
    );
    assert!(fake.requests.lock().unwrap().is_empty());
}

#[test]
fn linked_blob_ids_and_non_utf8_scripts() {
    let fake = Fake::with_download(
        vec![
            json!({"created": {"script": {"id": "script1", "blobId": "linked1"}}}),
            json!({"list": [metadata(false)]}),
        ],
        vec![0xff],
    );
    assert_eq!(
        fake.client.create_sieve("Rules", "keep;").unwrap().blob_id,
        "linked1"
    );
    assert!(
        fake.client
            .sieve_script("script1")
            .unwrap_err()
            .to_string()
            .contains("UTF-8")
    );
}

#[test]
fn missing_settings_and_malformed_quota_are_errors() {
    let fake = Fake::new(vec![
        json!({"list": []}),
        json!({"list": [{"id": "q1", "used": -1}]}),
        json!({"list": [{"id": "script1", "isActive": false}]}),
        json!({"list": [], "notFound": ["script1"]}),
    ]);
    assert!(fake.client.vacation_response().is_err());
    assert!(fake.client.quotas().is_err());
    assert!(fake.client.sieve_scripts().is_err());
    assert!(fake.client.sieve_script("script1").is_err());
}

#[test]
fn vacation_get_set_clears_fields_and_handles_failures() {
    let fake = Fake::new(vec![
        json!({"list": [{"id": "singleton", "isEnabled": true, "fromDate": null,
        "toDate": null, "subject": "Away", "textBody": "Away", "htmlBody": null}]}),
        json!({"updated": {"singleton": null}}),
        json!({"notUpdated": {"singleton": {"type": "forbidden"}}}),
    ]);
    assert!(fake.client.vacation_response().unwrap().is_enabled);
    fake.client
        .set_vacation_response(&VacationResponse::default())
        .unwrap();
    assert!(
        fake.client
            .set_vacation_response(&VacationResponse::default())
            .is_err()
    );
    let calls = fake.calls();
    assert_eq!(calls[1][1]["update"]["singleton"]["isEnabled"], false);
    assert!(
        calls[1][1]["update"]["singleton"]
            .as_object()
            .unwrap()
            .contains_key("htmlBody")
    );
    assert!(calls[1][1]["update"]["singleton"]["htmlBody"].is_null());
}

#[test]
fn vacation_dates_and_quota_units_are_preserved() {
    let fake = Fake::new(vec![
        json!({"list": [{"id": "q1", "resourceType": "octets", "used": 42,
        "hardLimit": 100, "scope": "account", "name": "Mail", "types": ["Email"], "warnLimit": 80}]}),
    ]);
    let response = VacationResponse {
        from_date: Some("2026-12-01T00:00:00Z".into()),
        to_date: Some("2026-11-01T00:00:00Z".into()),
        ..VacationResponse::default()
    };
    assert!(fake.client.set_vacation_response(&response).is_err());
    let quotas: Vec<Quota> = fake.client.quotas().unwrap();
    assert_eq!(quotas[0].resource_type, "octets");
    assert_eq!(quotas[0].used, 42);
    assert_eq!(quotas[0].warn_limit, Some(80));
    assert_eq!(quotas[0].soft_limit, None);
}
