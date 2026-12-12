use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use super::*;

/// Local HTTP fake, using the crate's test-only HTTPS route. No external traffic,
/// token storage, or test substitute for Client::extension_call.
pub(crate) struct Fake {
    pub(crate) client: Client,
    calls: Arc<Mutex<Vec<Value>>>,
    replies: Arc<Mutex<VecDeque<(&'static str, Value)>>>,
    stopped: Arc<AtomicBool>,
    addr: SocketAddr,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Fake {
    pub(crate) fn new(capability: &'static str, replies: Vec<(&'static str, Value)>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let host = format!("extension-{}.test", NEXT.fetch_add(1, Ordering::Relaxed));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        crate::fetching::route(&host, addr.port());
        let replies = Arc::new(Mutex::new(VecDeque::from(replies)));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let (r, c, stop, h) = (
            replies.clone(),
            calls.clone(),
            stopped.clone(),
            host.clone(),
        );
        let thread = std::thread::spawn(move || {
            for connection in listener.incoming() {
                let mut stream = connection.unwrap();
                if stop.load(Ordering::Acquire) {
                    break;
                }
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse::<usize>().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let reply = if first.starts_with("GET ") {
                    json!({"capabilities":{super::super::CORE:{},super::super::MAIL:{}, capability:{}},
                        "primaryAccounts":{super::super::MAIL:"mail-account", capability:"extension-account"},
                        "accounts":{"mail-account":{"accountCapabilities":{super::super::MAIL:{}}},
                            "extension-account":{"accountCapabilities":{capability:{}}}},
                        "apiUrl":format!("https://{h}/api"),
                        "downloadUrl":format!("https://{h}/download/{{blobId}}"),
                        "uploadUrl":format!("https://{h}/upload"),
                        "username":"test@example.test", "state":"session1"})
                } else {
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    c.lock().unwrap().push(request.clone());
                    let method = &request["methodCalls"][0];
                    let (name, args) = r
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or(("error", json!({"type":"unknownMethod"})));
                    json!({"methodResponses":[[name,args,method[2]]],"sessionState":"session1"})
                };
                let body = serde_json::to_vec(&reply).unwrap();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        let client = Client::new(
            "test-account".into(),
            "test@example.test".into(),
            super::super::Server {
                session_url: format!("https://{host}/session"),
                ..Default::default()
            },
            "test-token".into(),
        );
        Self {
            client,
            calls,
            replies,
            stopped,
            addr,
            thread: Some(thread),
        }
    }

    pub(crate) fn calls(&self) -> Vec<Value> {
        self.calls.lock().unwrap().clone()
    }

    pub(crate) fn assert_done(&self, capability: &str) {
        assert!(
            self.replies.lock().unwrap().is_empty(),
            "unconsumed fake replies"
        );
        for request in self.calls() {
            assert!(
                request["using"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(capability))
            );
            assert_eq!(
                request["methodCalls"][0][1]["accountId"],
                "extension-account"
            );
        }
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        let result = self.thread.take().unwrap().join();
        if !std::thread::panicking() {
            result.unwrap();
        }
    }
}

fn book(writable: bool) -> Value {
    json!({"id":"book1","name":"Personal","isDefault":true,"myRights":{"mayRead":true,"mayWrite":writable}})
}

fn card(id: &str) -> Value {
    json!({"id":id,"addressBookIds":{"book1":true},"@type":"Card","version":"1.0","uid":id,
        "name":{"full":"Jane Doe"},"emails":{"work":{"address":"jane@example.test"}},
        "phones":{"mobile":{"number":"+3725555555"}},"x-custom":{"retained":true}})
}

#[test]
fn reads_real_flat_cards_with_pagination_and_distinct_primary_account() {
    let fake = Fake::new(
        CAPABILITY,
        vec![
            (
                "ContactCard/query",
                json!({"position":0,"queryState":"q1","ids":["c1"]}),
            ),
            (
                "ContactCard/get",
                json!({"list":[card("c1")],"notFound":[]}),
            ),
            (
                "ContactCard/query",
                json!({"position":1,"queryState":"q1","ids":["c2"]}),
            ),
            (
                "ContactCard/get",
                json!({"list":[card("c2")],"notFound":[]}),
            ),
            (
                "ContactCard/query",
                json!({"position":2,"queryState":"q1","ids":[]}),
            ),
        ],
    );
    let cards = fake.client.contact_cards(Some("book1"), 10).unwrap();
    assert_eq!(cards.len(), 2);
    assert_eq!(cards[0].display_name(), "Jane Doe");
    assert_eq!(cards[0].email_addresses(), ["jane@example.test"]);
    assert_eq!(cards[0].js_contact().0["x-custom"]["retained"], true);
    assert_eq!(cards[0].card["phones"]["mobile"]["number"], "+3725555555");
    let calls = fake.calls();
    assert_eq!(
        calls[0]["methodCalls"][0][1]["filter"],
        json!({"inAddressBook":"book1"})
    );
    assert_eq!(calls[2]["methodCalls"][0][1]["position"], 1);
    fake.assert_done(CAPABILITY);
}

#[test]
fn create_update_delete_use_set_and_surface_object_failures() {
    let fake = Fake::new(
        CAPABILITY,
        vec![
            ("AddressBook/get", json!({"list":[book(true)]})),
            ("ContactCard/set", json!({"created":{"new":{"id":"c1"}}})),
            ("ContactCard/set", json!({"updated":{"c1":null}})),
            (
                "ContactCard/set",
                json!({"notDestroyed":{"c1":{"type":"forbidden","description":"secret"}}}),
            ),
            ("ContactCard/set", json!({"destroyed":["c1"]})),
        ],
    );
    assert_eq!(
        fake.client
            .create_contact_card(
                "book1",
                &JsContact::new("uid1", "Jane", "jane@example.test")
            )
            .unwrap(),
        "c1"
    );
    fake.client
        .update_contact_card("c1", json!({"name/full":"Janet"}))
        .unwrap();
    let error = fake
        .client
        .delete_contact_card("c1")
        .unwrap_err()
        .to_string();
    assert!(error.contains("forbidden"));
    assert!(!error.contains("secret"));
    fake.client.delete_contact_card("c1").unwrap();
    let calls = fake.calls();
    let spec = &calls[1]["methodCalls"][0][1]["create"]["new"];
    assert_eq!(spec["@type"], "Card");
    assert_eq!(spec["addressBookIds"], json!({"book1":true}));
    assert!(spec.get("card").is_none());
    assert_eq!(
        calls[2]["methodCalls"][0][1]["update"]["c1"],
        json!({"name/full":"Janet"})
    );
    fake.assert_done(CAPABILITY);
}

#[test]
fn readonly_book_is_rejected_before_create() {
    let fake = Fake::new(
        CAPABILITY,
        vec![("AddressBook/get", json!({"list":[book(false)]}))],
    );
    assert!(
        fake.client
            .create_contact_card("book1", &JsContact::new("u", "Name", "a@b.test"))
            .unwrap_err()
            .to_string()
            .contains("forbidden")
    );
    assert_eq!(fake.calls().len(), 1);
    fake.assert_done(CAPABILITY);
}

#[test]
fn malformed_pagination_and_missing_records_fail_closed() {
    for reply in [
        json!({"position":1,"queryState":"q","ids":["c1"]}),
        json!({"position":0,"queryState":"q","ids":["c1","c1"]}),
        json!({"position":0,"queryState":"q","ids":["bad/id"]}),
        json!({"position":0,"ids":["c1"]}),
    ] {
        let fake = Fake::new(CAPABILITY, vec![("ContactCard/query", reply)]);
        assert!(fake.client.contact_cards(None, 2).is_err());
        fake.assert_done(CAPABILITY);
    }
    let fake = Fake::new(
        CAPABILITY,
        vec![
            (
                "ContactCard/query",
                json!({"position":0,"queryState":"q","ids":["c1"]}),
            ),
            ("ContactCard/get", json!({"list":[],"notFound":["c1"]})),
        ],
    );
    assert!(fake.client.contact_cards(None, 1).is_err());
    fake.assert_done(CAPABILITY);
}

#[test]
fn bounds_and_invalid_write_input_do_not_make_network_calls() {
    let fake = Fake::new(CAPABILITY, vec![]);
    assert!(fake.client.contact_cards(None, MAX_RECORDS + 1).is_err());
    assert!(fake.client.contact_cards(None, 0).unwrap().is_empty());
    assert!(
        fake.client
            .update_contact_card("invalid/id", json!({"name/full":"Name"}))
            .is_err()
    );
    assert!(
        fake.client
            .update_contact_card("c1", json!({"id":"new"}))
            .is_err()
    );
    assert!(fake.client.update_contact_card("c1", json!({})).is_err());
    assert!(
        fake.client
            .create_contact_card("book1", &JsContact(json!({"@type":"Card","uid":"u"})))
            .is_err()
    );
    assert!(fake.calls().is_empty());
}

#[test]
fn query_state_change_prevents_a_mixed_snapshot() {
    let fake = Fake::new(
        CAPABILITY,
        vec![
            (
                "ContactCard/query",
                json!({"position":0,"queryState":"q1","ids":["c1"]}),
            ),
            ("ContactCard/get", json!({"list":[card("c1")]})),
            (
                "ContactCard/query",
                json!({"position":1,"queryState":"q2","ids":["c2"]}),
            ),
        ],
    );
    assert!(
        fake.client
            .contact_cards(None, 2)
            .unwrap_err()
            .to_string()
            .contains("changed")
    );
    fake.assert_done(CAPABILITY);
}

#[test]
fn record_bound_ends_paging_and_a_server_cannot_exceed_it() {
    let fake = Fake::new(
        CAPABILITY,
        vec![
            (
                "ContactCard/query",
                json!({"position":0,"queryState":"q","ids":["c1"]}),
            ),
            ("ContactCard/get", json!({"list":[card("c1")]})),
        ],
    );
    assert_eq!(fake.client.contact_cards(None, 1).unwrap().len(), 1);
    assert_eq!(fake.calls()[0]["methodCalls"][0][1]["limit"], 1);
    fake.assert_done(CAPABILITY);
    let fake = Fake::new(
        CAPABILITY,
        vec![(
            "ContactCard/query",
            json!({"position":0,"queryState":"q","ids":["c1","c2"]}),
        )],
    );
    assert!(
        fake.client
            .contact_cards(None, 1)
            .unwrap_err()
            .to_string()
            .contains("limit")
    );
    fake.assert_done(CAPABILITY);
}

#[test]
fn list_books_preserves_rights_and_sorts() {
    let mut second = book(false);
    second["id"] = json!("book2");
    second["sortOrder"] = json!(1);
    let fake = Fake::new(
        CAPABILITY,
        vec![("AddressBook/get", json!({"list":[second,book(true)]}))],
    );
    let books = fake.client.address_books().unwrap();
    assert_eq!(books[0].id, "book1");
    assert!(books[0].my_rights.may_write);
    assert!(!books[1].my_rights.may_write);
    fake.assert_done(CAPABILITY);
}

#[test]
fn missing_name_is_safe_and_components_are_used_as_fallback() {
    let mut value = card("c1");
    value.as_object_mut().unwrap().remove("name");
    let card: ContactCard = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(card.display_name(), "");
    value["name"] =
        json!({"components":[{"kind":"given","value":"Jane"},{"kind":"surname","value":"Doe"}]});
    let card: ContactCard = serde_json::from_value(value).unwrap();
    assert_eq!(card.display_name(), "Jane Doe");
}

#[test]
fn absent_set_confirmation_is_an_error_and_update_errors_are_sanitized() {
    assert!(set_result(&json!({}), "updated", "notUpdated", "c1").is_err());
    assert!(
        set_result(
            &json!({"updated":{"c2":null}}),
            "updated",
            "notUpdated",
            "c1"
        )
        .is_err()
    );
    assert!(
        set_result(
            &json!({"notUpdated":{"c1":{"type":"invalidProperties"}}}),
            "updated",
            "notUpdated",
            "c1"
        )
        .unwrap_err()
        .to_string()
        .contains("invalidProperties")
    );
}
