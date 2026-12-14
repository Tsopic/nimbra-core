use super::*;
use crate::fetching::serve::{Reply, Server as Fake};

fn cached() -> Cached {
    Cached {
        state: "s1".into(),
        ids: vec!["a".into(), "b".into(), "c".into()],
        total: 3,
        rows: None,
    }
}
fn delta() -> Value {
    json!({"oldQueryState":"s1", "newQueryState":"s2", "removed":["b"], "added":[{"id":"d","index":0}], "total":3})
}

#[test]
fn validates_deltas_before_replacing_cached_prefix() {
    assert_eq!(apply(&cached(), &delta(), 2).unwrap().ids, ["d", "a", "c"]);
    for (field, value) in [
        ("oldQueryState", json!("stale")),
        ("newQueryState", json!("")),
        ("removed", json!(["unknown"])),
        ("removed", json!(["b", "b"])),
        ("added", json!([{"id":"a","index":0}])),
        ("added", json!([{"id":"d","index":4}])),
        ("added", json!([{"id":"d","index":1}, {"id":"e","index":0}])),
        ("total", json!(2)),
        ("total", json!(4)),
        ("hasMoreChanges", json!(true)),
    ] {
        let mut bad = delta();
        bad[field] = value;
        assert!(apply(&cached(), &bad, 2).is_none(), "{bad}");
    }
    let mut partial = cached();
    partial.total = 10;
    let mut removed = delta();
    removed["added"] = json!([]);
    removed["total"] = json!(9);
    assert!(apply(&partial, &removed, 2).is_none());
}

#[test]
fn a_cached_prefix_ignores_changes_past_it_but_never_guesses_into_it() {
    // a, b, c of 10. Changes past the prefix leave it as it is.
    let mut partial = cached();
    partial.total = 10;
    let past = json!({"oldQueryState":"s1","newQueryState":"s2","removed":["x"],
        "added":[{"id":"y","index":7}],"total":10});
    let kept = apply(&partial, &past, 2).unwrap();
    assert_eq!(kept.ids, ["a", "b", "c"]);
    assert_eq!((kept.state.as_str(), kept.total), ("s2", 10));
    // New mail at the top still fits: the page and the one past it are known.
    let top = json!({"oldQueryState":"s1","newQueryState":"s2","removed":["x"],
        "added":[{"id":"n","index":0},{"id":"y","index":7}],"total":10});
    assert_eq!(apply(&partial, &top, 2).unwrap().ids, ["n", "a", "b"]);
    // Moved within the prefix: removed, then added again where it is now.
    let moved = json!({"oldQueryState":"s1","newQueryState":"s2","removed":["c"],
        "added":[{"id":"c","index":0}],"total":10});
    assert_eq!(apply(&partial, &moved, 2).unwrap().ids, ["c", "a", "b"]);
    // A known id added without being removed is a contradiction.
    let twice = json!({"oldQueryState":"s1","newQueryState":"s2","removed":[],
        "added":[{"id":"a","index":5}],"total":11});
    assert!(apply(&partial, &twice, 2).is_none());
    // Every result cached: a removal or a gap it does not know is a contradiction.
    let mut unknown = past.clone();
    unknown["total"] = json!(3);
    assert!(apply(&cached(), &unknown, 2).is_none());
}

#[test]
fn cursor_and_safe_snippets_are_bounded() {
    assert_eq!(cursor(Some("12")).unwrap(), (12, None));
    assert_eq!(
        cursor(Some(&token("email", 12))).unwrap(),
        (12, Some("email"))
    );
    for bad in ["a1:bad:id", "a1:3:", "-1", "wat", "a1:1:bad id"] {
        assert!(cursor(Some(bad)).is_err());
    }
    assert_eq!(
        plain_snippet("<mark>Hello</mark> &amp; world").unwrap(),
        "Hello & world"
    );
    assert!(
        !plain_snippet("<script>evil()</script><b>safe</b>")
            .unwrap()
            .contains("evil")
    );
    assert_eq!(plain_snippet(&"x".repeat(1000)).unwrap().len(), 512);
    assert!(plain_snippet(&"x".repeat(17_000)).is_none());
}

fn local_client(host: &str) -> (Fake, Client) {
    let fake = Fake::start(&[host]);
    fake.reply("/session", Reply::json(200, &json!({
        "capabilities": {crate::jmap::CORE: {}, crate::jmap::MAIL: {}},
        "accounts":{"acc":{"accountCapabilities":{crate::jmap::MAIL:{}}}},
        "primaryAccounts":{crate::jmap::MAIL:"acc"},
        "apiUrl":format!("https://{host}/api"),
        "downloadUrl":format!("https://{host}/download"), "uploadUrl":format!("https://{host}/upload")
    })));
    let client = Client::new(
        format!("test-{host}"),
        "me@example.com".into(),
        crate::jmap::Server {
            session_url: format!("https://{host}/session"),
            ..Default::default()
        },
        "token".into(),
    );
    *client.mailboxes.lock().unwrap() = Some((
        0,
        std::sync::Arc::new(Mailboxes::from_answer(
            &json!({"list":[{"id":"inbox","name":"Inbox","role":"inbox"}]}),
        )),
    ));
    (fake, client)
}

/// Answers each call by its name; `bad` is what `Email/queryChanges` and `Email/changes`
/// say, merged over a delta that changes nothing.
fn answer(call: &Value, bad: &Value) -> Value {
    let name = call[0].as_str().unwrap();
    let mut out = match name {
        "Email/query" => json!({"accountId":"acc","ids":["a","b","c"],"position":0,"total":3,
            "queryState":"s1","canCalculateChanges":true}),
        "Email/get" => json!({"accountId":"acc","state":"e1","list":[
            {"id":"a","threadId":"Ta"},{"id":"b","threadId":"Tb"},{"id":"c","threadId":"Tc"}]}),
        "Thread/get" => json!({"accountId":"acc","list":[]}),
        "Email/queryChanges" => json!({"accountId":"acc","oldQueryState":"s1",
            "newQueryState":"s1","removed":[],"added":[],"total":3}),
        "Email/changes" => json!({"accountId":"acc","oldState":"e1","newState":"e1",
            "hasMoreChanges":false,"created":[],"updated":[],"destroyed":[]}),
        other => panic!("unexpected {other}"),
    };
    if name == "Email/queryChanges" || name == "Email/changes" {
        for (key, value) in bad[name].as_object().into_iter().flatten() {
            out[key] = value.clone();
        }
    }
    json!([name, out, call[2]])
}

#[test]
fn a_delta_that_cannot_vouch_for_the_page_reads_it_afresh() {
    for bad in [
        json!({}),
        json!({"Email/queryChanges": {"oldQueryState": "wrong"}}),
        json!({"Email/queryChanges": {"accountId": "other"}}),
        json!({"Email/queryChanges": {"total": 4}}),
        json!({"Email/changes": {"hasMoreChanges": true}}),
        json!({"Email/changes": {"oldState": "e0"}}),
        json!({"Email/changes": {"newState": ""}}),
        json!({"Email/changes": {"updated": "not a list"}}),
    ] {
        let (fake, client) = local_client("list-delta.example");
        let reply = bad.clone();
        fake.handle(move |request| {
            if request.path != "/api" {
                return None;
            }
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let responses: Vec<Value> = body["methodCalls"]
                .as_array()
                .unwrap()
                .iter()
                .map(|call| answer(call, &reply))
                .collect();
            Some(Reply::json(200, &json!({"methodResponses":responses})))
        });
        for _ in 0..2 {
            let (rows, next) = client.page(View::Inbox, None, 2, None).unwrap();
            assert_eq!(rows.len(), 2, "{bad}");
            assert_eq!(next.as_deref(), Some("a1:2:b"), "{bad}");
        }
        let calls: Vec<Vec<String>> = fake
            .log()
            .iter()
            .filter(|r| r.path == "/api")
            .map(|r| {
                let body: Value = serde_json::from_slice(&r.body).unwrap();
                body["methodCalls"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c[0].as_str().unwrap().to_string())
                    .collect()
            })
            .collect();
        let first: Vec<&str> = calls.iter().map(|c| c[0].as_str()).collect();
        if bad == json!({}) {
            // Nothing changed: the kept page, in one request.
            assert_eq!(first, ["Email/query", "Email/queryChanges"]);
        } else {
            assert_eq!(
                first,
                ["Email/query", "Email/queryChanges", "Email/query"],
                "{bad}"
            );
        }
    }
}

#[test]
fn missing_anchor_retries_once_at_numeric_position() {
    let (fake, client) = local_client("list-anchor.example");
    fake.handle(|request| {
        if request.path != "/api" {
            return None;
        }
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let calls = body["methodCalls"].as_array().unwrap();
        let call = &calls[0];
        let (name, args) = if call[1].get("anchor").is_some() {
            assert_eq!(call[1]["anchor"], "gone");
            assert_eq!(call[1]["anchorOffset"], 1);
            ("error", json!({"type":"anchorNotFound"}))
        } else {
            assert_eq!(call[1]["position"], 4);
            ("Email/query", json!({"ids":[], "position":4}))
        };
        let mut responses = vec![json!([name, args, call[2]])];
        for call in &calls[1..] {
            responses.push(json!([call[0], {"list":[]},call[2]]));
        }
        Some(Reply::json(200, &json!({"methodResponses":responses})))
    });
    let (rows, next) = client
        .page(View::Inbox, None, 2, Some("a1:4:gone"))
        .unwrap();
    assert!(rows.is_empty() && next.is_none());
    assert_eq!(fake.log().iter().filter(|r| r.path == "/api").count(), 2);
}

#[test]
fn cold_mailbox_page_remains_one_backreference_request_after_snapshot() {
    let fake = crate::jmap::fake::Fake::start();
    let client = fake.client();
    fake.deliver(
        &crate::jmap::fake::message(
            "cold",
            "Ana <ana@example.com>",
            "me@example.com",
            "Cold",
            "",
            "body",
        ),
        "inbox",
        &[],
        10,
    );
    client.snapshot().unwrap();
    let before = fake.requests().len();
    let (rows, next) = client.page(View::Inbox, None, 20, None).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(next.is_none());
    let requests = fake.requests();
    assert_eq!(requests.len(), before + 1);
    let methods: Vec<_> = requests[before]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c[0].as_str().unwrap())
        .collect();
    assert_eq!(
        methods,
        ["Email/query", "Email/get", "Thread/get", "Email/get"]
    );
}

#[test]
fn real_search_snippets_replace_preview_and_unsupported_keeps_it() {
    let source = crate::jmap::fake::Fake::start();
    let source_client = source.client();
    source.deliver(
        &crate::jmap::fake::message(
            "snippet",
            "ana@example.com",
            "me@example.com",
            "Subject",
            "",
            "original",
        ),
        "inbox",
        &[],
        10,
    );
    let (mut rows, _) = source_client.page(View::Inbox, None, 10, None).unwrap();
    let (fake, client) = local_client("list-snippet.example");
    let thread = rows[0].id.clone();
    let threads = HashMap::from([("email".to_string(), thread)]);
    fake.handle(|request| {
        if request.path != "/api" { return None; }
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let call = &body["methodCalls"][0];
        assert_eq!(call[0], "SearchSnippet/get");
        assert_eq!(call[1]["emailIds"], json!(["email"]));
        assert_eq!(call[1]["filter"], json!({"text":"needle"}));
        Some(Reply::json(200, &json!({"methodResponses":[["SearchSnippet/get", {"list":[{"emailId":"email","preview":"<mark>needle</mark> &amp; text"}]}, call[2]]]})))
    });
    client.search_snippets(
        &json!({"text":"needle"}),
        &["email".into()],
        &threads,
        &mut rows,
    );
    assert_eq!(rows[0].snippet, "needle & text");
    fake.handle(|request| {
        if request.path != "/api" { return None; }
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        Some(Reply::json(200, &json!({"methodResponses":[["error",{"type":"unknownMethod"},body["methodCalls"][0][2]]]})))
    });
    client.search_snippets(&json!({}), &["email".into()], &threads, &mut rows);
    assert_eq!(rows[0].snippet, "needle & text");
}

// ------------------------------------------------------------------ against the fake

use crate::jmap::fake::{Fake as Server, message};

const ME: &str = "me@example.com";

fn methods(calls: &Value) -> Vec<&str> {
    calls
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c[0].as_str().unwrap())
        .collect()
}

fn ids(rows: &[Summary]) -> Vec<&str> {
    rows.iter().map(|r| r.id.as_str()).collect()
}

fn same(left: &Summary, right: &Summary) -> bool {
    serde_json::to_value(left).unwrap() == serde_json::to_value(right).unwrap()
}

/// Ana (newest), Ben, Cleo: one message each, in the inbox. Their message ids.
fn people(server: &Server) -> [String; 3] {
    let mut out = Vec::new();
    for (i, who) in ["cleo", "ben", "ana"].iter().enumerate() {
        out.push(server.deliver(
            &message(
                &format!("{who}1@x.test"),
                &format!("{who}@x.test"),
                ME,
                &format!("From {who}"),
                "",
                "Hello",
            ),
            "inbox",
            &[],
            1_000 * (i as i64 + 1),
        ));
    }
    [out[2].clone(), out[1].clone(), out[0].clone()]
}

fn thread(server: &Server, email: &str) -> String {
    server.model().emails[email].thread.clone()
}

/// The page asked for once more, and the method calls of each request it took.
fn again(
    server: &Server,
    client: &Client,
    limit: usize,
) -> (Vec<Summary>, Option<String>, Vec<Value>) {
    let before = server.requests().len();
    let (rows, next) = client.page(View::Inbox, None, limit, None).unwrap();
    (rows, next, server.requests()[before..].to_vec())
}

#[test]
fn an_unchanged_first_page_is_one_request_and_the_same_rows() {
    let server = Server::start();
    people(&server);
    let client = server.client();
    let (first, next) = client.page(View::Inbox, None, 2, None).unwrap();
    let (rows, again_next, requests) = again(&server, &client, 2);
    assert_eq!(requests.len(), 1);
    assert_eq!(
        methods(&requests[0]),
        [
            "Email/queryChanges",
            "Email/changes",
            "Email/get",
            "Email/get"
        ]
    );
    assert_eq!(ids(&rows), ids(&first));
    assert!(rows.iter().zip(&first).all(|(a, b)| same(a, b)));
    assert_eq!(again_next, next);
    assert!(next.unwrap().starts_with("a1:2:"));
}

#[test]
fn a_read_flag_set_elsewhere_reads_only_its_thread_again() {
    let server = Server::start();
    let [ana, ben, _] = people(&server);
    let client = server.client();
    let (first, _) = client.page(View::Inbox, None, 2, None).unwrap();
    assert!(first.iter().all(|r| r.unread));
    {
        let mut model = server.model();
        model
            .emails
            .get_mut(&ben)
            .unwrap()
            .keywords
            .insert("$seen".into());
        model.changed_for_test(&ben, "updated");
    }
    let (rows, _, requests) = again(&server, &client, 2);
    assert_eq!(requests.len(), 2);
    assert_eq!(methods(&requests[1]), ["Thread/get", "Email/get"]);
    assert_eq!(requests[1][0][1]["ids"], json!([thread(&server, &ben)]));
    assert_eq!(ids(&rows), ids(&first));
    assert!(same(&rows[0], &first[0]), "Ana's row is kept as it was");
    assert_eq!(rows[0].id, thread(&server, &ana));
    assert!(!rows[1].unread && !rows[1].labels.contains(&"UNREAD".to_string()));
    // And once more: nothing changed since, so one request.
    let (rows, _, requests) = again(&server, &client, 2);
    assert_eq!(requests.len(), 1);
    assert!(!rows[1].unread);
}

#[test]
fn new_mail_and_a_reply_read_only_the_threads_they_touch() {
    let server = Server::start();
    let [ana, ben, cleo] = people(&server);
    let client = server.client();
    client.page(View::Inbox, None, 2, None).unwrap();
    // A new thread comes to the top; Ben falls off the page.
    let dan = server.deliver(
        &message("dan1@x.test", "dan@x.test", ME, "From dan", "", "Hi"),
        "inbox",
        &[],
        10_000,
    );
    let (rows, next, requests) = again(&server, &client, 2);
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1][0][1]["ids"], json!([thread(&server, &dan)]));
    assert_eq!(ids(&rows), [thread(&server, &dan), thread(&server, &ana)]);
    assert!(next.unwrap().starts_with("a1:2:"));
    // A reply in Cleo's thread brings it back to the top with both messages.
    server.deliver(
        &message(
            "cleo2@x.test",
            "cleo@x.test",
            ME,
            "Re: From cleo",
            "In-Reply-To: <cleo1@x.test>\r\nReferences: <cleo1@x.test>\r\n",
            "Again",
        ),
        "inbox",
        &[],
        20_000,
    );
    let (rows, _, requests) = again(&server, &client, 2);
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1][0][1]["ids"], json!([thread(&server, &cleo)]));
    assert_eq!(ids(&rows), [thread(&server, &cleo), thread(&server, &dan)]);
    assert_eq!(rows[0].message_count, 2);
    assert_ne!(rows[1].id, thread(&server, &ben));
}

#[test]
fn mail_leaving_the_mailbox_is_dropped_and_the_next_thread_read() {
    let server = Server::start();
    let [ana, ben, cleo] = people(&server);
    let client = server.client();
    let (first, next) = client.page(View::Inbox, None, 2, None).unwrap();
    assert!(next.is_some());
    {
        let mut model = server.model();
        let archive = model.role("archive");
        let mail = model.emails.get_mut(&ana).unwrap();
        mail.mailboxes = [archive].into_iter().collect();
        model.changed_for_test(&ana, "updated");
    }
    let (rows, next, requests) = again(&server, &client, 2);
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1][0][1]["ids"], json!([thread(&server, &cleo)]));
    assert_eq!(ids(&rows), [thread(&server, &ben), thread(&server, &cleo)]);
    assert!(same(&rows[0], &first[1]));
    assert_eq!(next, None);
}

#[test]
fn a_change_of_mailboxes_or_a_server_without_changes_reads_the_page_afresh() {
    let server = Server::start();
    people(&server);
    let client = server.client();
    client.page(View::Inbox, None, 2, None).unwrap();
    {
        let mut model = server.model();
        model.mailboxes.push(crate::jmap::fake::Box_ {
            id: "L1".into(),
            name: "Work".into(),
            parent: None,
            role: None,
        });
        model.mailbox_state += 1;
    }
    // The client learns the new mailboxes as it would after a sync.
    *client.mailboxes.lock().unwrap() = None;
    client.mailboxes().unwrap();
    let (rows, _, requests) = again(&server, &client, 2);
    assert_eq!(rows.len(), 2);
    assert_eq!(requests.len(), 1);
    assert_eq!(
        methods(&requests[0]),
        ["Email/query", "Email/get", "Thread/get", "Email/get"]
    );
    server.model().no_query_changes = true;
    let client = server.client();
    client.mailboxes().unwrap();
    for _ in 0..3 {
        let (rows, _, requests) = again(&server, &client, 2);
        assert_eq!(rows.len(), 2);
        assert_eq!(methods(&requests[0])[0], "Email/query");
    }
}

#[test]
fn more_changes_than_one_answer_reads_the_page_afresh() {
    let server = Server::start();
    people(&server);
    let client = server.client();
    client.page(View::Inbox, None, 2, None).unwrap();
    // Messages elsewhere, more of them than one `Email/changes` answer holds.
    for i in 0..1001 {
        server.model().changed_for_test(&format!("X{i}"), "updated");
    }
    let (rows, _, requests) = again(&server, &client, 2);
    assert_eq!(rows.len(), 2);
    assert_eq!(methods(&requests[0])[0], "Email/queryChanges");
    assert_eq!(methods(&requests[1])[0], "Email/query");
}

#[test]
fn a_star_set_elsewhere_is_on_the_kept_page() {
    let server = Server::start();
    let [ana, _, _] = people(&server);
    let client = server.client();
    client.page(View::Inbox, None, 2, None).unwrap();
    {
        let mut model = server.model();
        model
            .emails
            .get_mut(&ana)
            .unwrap()
            .keywords
            .insert("$flagged".into());
        model.changed_for_test(&ana, "updated");
    }
    let (rows, next, requests) = again(&server, &client, 2);
    assert_eq!(requests.len(), 2);
    assert!(rows[0].starred && rows[0].labels.contains(&"STARRED".to_string()));
    assert!(next.is_some());
}

#[test]
fn pages_are_anchored_on_their_last_message_and_fall_back_to_its_position() {
    let server = Server::start();
    let [ana, ben, cleo] = people(&server);
    let client = server.client();
    let (first, next) = client.page(View::Inbox, None, 1, None).unwrap();
    assert_eq!(ids(&first), [thread(&server, &ana)]);
    let next = next.unwrap();
    assert_eq!(next, format!("a1:1:{ana}"));
    let before = server.requests().len();
    let (second, after) = client.page(View::Inbox, None, 1, Some(&next)).unwrap();
    assert_eq!(ids(&second), [thread(&server, &ben)]);
    let query = &server.requests()[before][0][1];
    assert_eq!(
        (query["anchor"].as_str(), query["anchorOffset"].as_i64()),
        (Some(ana.as_str()), Some(1))
    );
    assert!(query.get("position").is_none());
    // New mail above does not shift what comes after the anchor.
    server.deliver(
        &message("dan1@x.test", "dan@x.test", ME, "From dan", "", "Hi"),
        "inbox",
        &[],
        10_000,
    );
    let (third, end) = client.page(View::Inbox, None, 1, after.as_deref()).unwrap();
    assert_eq!(ids(&third), [thread(&server, &cleo)]);
    assert_eq!(end, None);
    // The anchor gone, its position is used: one more request, no error.
    server.model().emails.remove(&ana);
    let before = server.requests().len();
    let (rows, _) = client.page(View::Inbox, None, 1, Some(&next)).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(server.requests().len(), before + 2);
}

#[test]
fn a_search_page_has_its_highlights_in_the_same_request() {
    let server = Server::start();
    people(&server);
    server.deliver(
        &message("hay@x.test", "hay@x.test", ME, "Hay", "", "a needle in it"),
        "inbox",
        &[],
        9_000,
    );
    let client = server.client();
    client.mailboxes().unwrap();
    let before = server.requests().len();
    let (rows, _) = client.page(View::Search, Some("needle"), 10, None).unwrap();
    assert_eq!(server.requests().len(), before + 1);
    assert_eq!(
        methods(&server.requests()[before]).last(),
        Some(&"SearchSnippet/get")
    );
    assert_eq!(rows.len(), 1);
    assert!(rows[0].snippet.starts_with("needle"), "{}", rows[0].snippet);
    // Kept with the page: nothing changed, one request and the same highlight.
    let before = server.requests().len();
    let (again, _) = client.page(View::Search, Some("needle"), 10, None).unwrap();
    assert_eq!(server.requests().len(), before + 1);
    assert_eq!(again[0].snippet, rows[0].snippet);
}

#[test]
fn fake_messages_say_their_size() {
    let server = Server::start();
    let [ana, _, _] = people(&server);
    let client = server.client();
    let size = server.model().emails[&ana].raw.len() as u64;
    let emails = client.emails(&[ana], &["id", "threadId", "size"]).unwrap();
    assert_eq!(emails[0].size, Some(size));
}

#[test]
fn only_a_first_page_asks_for_the_total() {
    let server = Server::start();
    people(&server);
    let client = server.client();
    client.mailboxes().unwrap();
    let before = server.requests().len();
    let (_, next) = client.page(View::Inbox, None, 1, None).unwrap();
    assert_eq!(server.requests()[before][0][1]["calculateTotal"], true);
    let before = server.requests().len();
    client.page(View::Inbox, None, 1, next.as_deref()).unwrap();
    assert!(
        server.requests()[before][0][1]
            .get("calculateTotal")
            .is_none()
    );
    // The first page was kept all the same.
    let (_, _, requests) = again(&server, &client, 1);
    assert_eq!(methods(&requests[0])[0], "Email/queryChanges");
}

#[test]
fn mailboxes_that_share_a_filter_keep_their_own_rows() {
    let server = Server::start();
    server.deliver(
        &message("sent1@x.test", ME, "bob@x.test", "To Bob", "", "Hi Bob"),
        "sent",
        &[],
        1_000,
    );
    let client = server.client();
    client.mailboxes().unwrap();
    // Sent shows whom it went to; Sent's label, as any label, who it is from.
    let (sent, _) = client.page(View::Sent, None, 10, None).unwrap();
    let before = server.requests().len();
    let (label, _) = client.page(View::Label(0), Some("SENT"), 10, None).unwrap();
    assert_eq!(methods(&server.requests()[before])[0], "Email/query");
    assert_eq!(sent[0].sender_address, "bob@x.test");
    assert_eq!(label[0].sender_address, ME);
    // Each is kept, and brought up to date, on its own.
    let before = server.requests().len();
    let (sent_again, _) = client.page(View::Sent, None, 10, None).unwrap();
    let (label_again, _) = client.page(View::Label(0), Some("SENT"), 10, None).unwrap();
    let requests = &server.requests()[before..];
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|r| methods(r)[0] == "Email/queryChanges")
    );
    assert!(same(&sent_again[0], &sent[0]));
    assert!(same(&label_again[0], &label[0]));
}

/// A first page kept, then the delta's request answered with `status`.
fn a_delta_refused_with(status: u16) -> (Fake, Client, anyhow::Error) {
    let (fake, client) = local_client(&format!("list-refused-{status}.example"));
    fake.handle(move |request| {
        if request.path != "/api" {
            return None;
        }
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let calls = body["methodCalls"].as_array().unwrap();
        if calls[0][0] == "Email/queryChanges" {
            return Some(Reply::json(status, &json!({})));
        }
        let responses: Vec<Value> = calls.iter().map(|c| answer(c, &json!({}))).collect();
        Some(Reply::json(200, &json!({"methodResponses":responses})))
    });
    client.page(View::Inbox, None, 2, None).unwrap();
    let Err(error) = client.page(View::Inbox, None, 2, None) else {
        panic!("the delta was refused");
    };
    (fake, client, error)
}

fn api_calls(fake: &Fake) -> Vec<String> {
    fake.log()
        .iter()
        .filter(|r| r.path == "/api")
        .map(|r| {
            let body: Value = serde_json::from_slice(&r.body).unwrap();
            body["methodCalls"][0][0].as_str().unwrap().to_string()
        })
        .collect()
}

#[test]
fn a_rate_limit_or_a_sign_out_in_a_delta_is_the_callers_and_no_full_read_follows() {
    let (fake, _, error) = a_delta_refused_with(429);
    assert!(crate::mail::retry_later(&error), "{error:#}");
    assert_eq!(api_calls(&fake), ["Email/query", "Email/queryChanges"]);
    let (fake, client, error) = a_delta_refused_with(401);
    assert!(error.is::<crate::mail::SignedOut>(), "{error:#}");
    assert_eq!(api_calls(&fake), ["Email/query", "Email/queryChanges"]);
    // The kept page stays: asked again, it is still brought up to date by a delta.
    assert!(client.page(View::Inbox, None, 2, None).is_err());
    assert_eq!(
        api_calls(&fake),
        ["Email/query", "Email/queryChanges", "Email/queryChanges"]
    );
}

#[test]
fn a_delta_the_server_cannot_compute_reads_the_page_afresh() {
    let (fake, client) = local_client("list-cannot.example");
    fake.handle(|request| {
        if request.path != "/api" {
            return None;
        }
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let calls = body["methodCalls"].as_array().unwrap();
        let responses: Vec<Value> = calls
            .iter()
            .map(|c| {
                if c[0] == "Email/queryChanges" {
                    json!(["error", {"type": "cannotCalculateChanges"}, c[2]])
                } else {
                    answer(c, &json!({}))
                }
            })
            .collect();
        Some(Reply::json(200, &json!({"methodResponses":responses})))
    });
    client.page(View::Inbox, None, 2, None).unwrap();
    let (rows, _) = client.page(View::Inbox, None, 2, None).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        api_calls(&fake),
        ["Email/query", "Email/queryChanges", "Email/query"]
    );
}
