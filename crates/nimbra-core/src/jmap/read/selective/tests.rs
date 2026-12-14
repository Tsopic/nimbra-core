use super::*;
use crate::jmap::fake::Fake;
use crate::mail::{ORIGINAL, Provider};

fn fixture(pair: bool) -> (String, Value) {
    let mut raw = "From: Ana <ana@example.com>\r\nTo: me@example.com\r\nSubject: Files\r\nMessage-ID: <files@example.com>\r\nAuthentication-Results: mx.example.com; dmarc=fail header.from=example.com\r\nAuthentication-Results: mx.example.com; dmarc=pass header.from=example.com\r\nContent-Type: multipart/mixed; boundary=files\r\n".to_string();
    let headers = raw
        .lines()
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            json!({"name":name,"value":value})
        })
        .collect::<Vec<_>>();
    raw.push_str("\r\n--files\r\n");
    let plain = json!({"partId":"opaque-plain", "type":"text/plain", "size":5});
    let body = if pair {
        raw.push_str("Content-Type: multipart/alternative; boundary=text\r\n\r\n--text\r\nContent-Type: text/plain\r\n\r\nHello\r\n--text\r\nContent-Type: text/html\r\n\r\n<b>Hello</b>\r\n--text--\r\n");
        json!({"type":"multipart/alternative","subParts":[plain,{"partId":"opaque-html","type":"text/html","size":12}]})
    } else {
        raw.push_str("Content-Type: text/plain\r\n\r\nHello\r\n");
        plain
    };
    let mut parts = vec![body];
    for (name, ch) in [("first.bin", "x"), ("second.bin", "y")] {
        raw.push_str(&format!("--files\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\r\n{}\r\n",ch.repeat(65536)));
        parts.push(json!({"name":name,"partId":ch,"disposition":"attachment","type":"application/octet-stream","size":65536}));
    }
    raw.push_str("--files--\r\n");
    (
        raw,
        json!({"headers":headers,"bodyStructure":{"type":"multipart/mixed","subParts":parts},
        "bodyValues":{"opaque-plain":{"value":"Hello","isTruncated":false,"isEncodingProblem":false},
        "opaque-html":{"value":"<b>Hello</b>","isTruncated":false,"isEncodingProblem":false}}}),
    )
}

fn downloads(fake: &Fake) -> usize {
    fake.model()
        .asked
        .iter()
        .filter(|(method, _, path)| method == "GET" && path.starts_with("/jmap/download/"))
        .count()
}

#[test]
fn the_same_numeric_attachments_open_from_a_cold_or_cached_original() {
    for pair in [false, true] {
        let fake = Fake::start();
        let client = fake.client();
        let (raw, fields) = fixture(pair);
        let id = fake.deliver(&raw, "inbox", &[], 1);
        let thread = fake.model().emails[&id].thread.clone();
        fake.model().body_parts.insert(id.clone(), fields);
        let projected = client.thread(&thread).unwrap().pop().unwrap();
        assert_eq!(downloads(&fake), 0);
        let original = crate::mime::message(raw.as_bytes(), &id, &client.receiver()).unwrap();
        assert_eq!(projected.attachments.len(), 2);
        assert_eq!(projected.attachments, original.attachments);
        assert_eq!(projected.snippet, original.snippet);
        assert_eq!(projected.html, original.html);
        assert_eq!(projected.authenticity, original.authenticity);
        assert_eq!(
            client
                .download(&id, &projected.attachments[1].attachment_id)
                .unwrap(),
            vec![b'y'; 65536]
        );
        assert_eq!(client.download(&id, ORIGINAL).unwrap(), raw.as_bytes());
        assert_eq!(
            client.thread(&thread).unwrap()[0].attachments,
            projected.attachments
        );
        assert_eq!(downloads(&fake), 1);
        assert_eq!(
            fake.requests()
                .iter()
                .flat_map(|calls| calls.as_array().unwrap())
                .filter(|call| call[1]["fetchTextBodyValues"] == true)
                .count(),
            1
        );
    }
}

#[test]
fn related_newsletters_go_straight_to_the_blob() {
    let fake = Fake::start();
    let client = fake.client();
    let (raw, mut fields) = fixture(true);
    fields["bodyStructure"]["subParts"][0]["type"] = json!("multipart/related");
    let id = fake.deliver(&raw, "inbox", &[], 1);
    let thread = fake.model().emails[&id].thread.clone();
    fake.model().body_parts.insert(id, fields);
    let _ = client.mailboxes().unwrap();
    let before = fake.requests().len();
    assert_eq!(client.thread(&thread).unwrap().len(), 1);
    assert_eq!(downloads(&fake), 1);
    let requests = fake.requests();
    assert_eq!(requests.len(), before + 1);
    let args = &requests[before][1][1];
    let props = args["properties"].as_array().unwrap();
    assert!(props.contains(&json!("bodyStructure")));
    assert!(!props.contains(&json!("bodyValues")));
    assert_eq!(
        args["bodyProperties"],
        json!(["partId", "type", "name", "disposition", "size", "cid"])
    );
}

#[test]
fn unsupported_parts_never_request_values() {
    let (_, fields) = fixture(true);
    let root = &fields["bodyStructure"];
    for kind in [
        "multipart/signed",
        "multipart/encrypted",
        "multipart/related",
        "text/plain",
    ] {
        let mut v = root.clone();
        v["type"] = json!(kind);
        assert!(Projection::plan(&v).is_none());
    }
    for (key, value) in [
        ("cid", json!("logo")),
        ("type", json!("application/pkcs7-mime")),
        ("type", json!("message/rfc822")),
        ("type", json!("text/html")),
        ("partId", json!("opaque-plain")),
        ("name", Value::Null),
        ("disposition", json!("inline")),
    ] {
        let mut v = root.clone();
        v["subParts"][1][key] = value;
        assert!(Projection::plan(&v).is_none(), "{key}");
    }
    let mut tiny = root.clone();
    tiny["subParts"][1]["size"] = json!(20);
    tiny["subParts"][2]["size"] = json!(20);
    assert!(Projection::plan(&tiny).is_none());
}

#[test]
fn untrusted_values_or_headers_require_original_mime() {
    let (_, fields) = fixture(true);
    let plan = Projection::plan(&fields["bodyStructure"]).unwrap();
    let read = |v: &Value| plan.message(v, "m", &Receiver::Imap("imap.example.com".into()));
    assert_eq!(
        read(&fields).unwrap().authenticity,
        crate::mail::Authenticity::Fail
    );
    for (key, value) in [
        ("isTruncated", json!(true)),
        ("isEncodingProblem", json!(true)),
        ("value", json!("cid:embedded")),
        ("value", Value::Null),
    ] {
        let mut bad = fields.clone();
        bad["bodyValues"]["opaque-html"][key] = value;
        assert!(read(&bad).is_none());
    }
    for value in ["x\r\nFrom: other", "x\nX: y", "x\0y", "x\r\n\r\nbody"] {
        let mut bad = fields.clone();
        bad["headers"][2]["value"] = json!(value);
        assert!(read(&bad).is_none());
    }
    let mut signed = fields;
    signed["headers"][6]["value"] = json!("multipart/signed; boundary=files");
    assert!(read(&signed).is_none());
}

#[test]
fn truncated_values_download_the_original_once() {
    let fake = Fake::start();
    let client = fake.client();
    let (raw, mut fields) = fixture(true);
    fields["bodyValues"]["opaque-html"]["isTruncated"] = json!(true);
    let id = fake.deliver(&raw, "inbox", &[], 1);
    let thread = fake.model().emails[&id].thread.clone();
    fake.model().body_parts.insert(id.clone(), fields);
    let original = crate::mime::message(raw.as_bytes(), &id, &client.receiver()).unwrap();
    let message = client.thread(&thread).unwrap().pop().unwrap();
    assert_eq!(message.attachments, original.attachments);
    assert_eq!(message.html, original.html);
    assert_eq!(client.download(&id, ORIGINAL).unwrap(), raw.as_bytes());
    assert_eq!(downloads(&fake), 1);
}

#[test]
fn file_click_loads_only_the_named_part_and_matches_the_original() {
    for pair in [false, true] {
        let fake = Fake::start();
        let client = fake.client();
        let (raw, mut fields) = fixture(pair);
        let id = fake.deliver(&raw, "inbox", &[], 1);
        let thread = fake.model().emails[&id].thread.clone();
        fields["bodyStructure"]["subParts"][2]["blobId"] = json!("second_blob");
        fake.model()
            .blobs
            .insert("second_blob".into(), vec![b'y'; 65536]);
        fake.model().body_parts.insert(id.clone(), fields);
        let row = client.thread(&thread).unwrap().pop().unwrap();
        let number = &row.attachments[1].attachment_id;
        let expected = crate::mime::attachment(raw.as_bytes(), number).unwrap();
        assert_eq!(client.download(&id, number).unwrap(), expected);
        assert_eq!(downloads(&fake), 1);
        assert!(
            fake.model()
                .asked
                .iter()
                .any(|(_, _, path)| path.contains("/second_blob/"))
        );
        assert_eq!(client.download(&id, "jmap:y").unwrap(), expected);
        assert_eq!(client.download(&id, ORIGINAL).unwrap(), raw.as_bytes());
        assert_eq!(client.download(&id, number).unwrap(), expected);
        assert_eq!(downloads(&fake), 3);
    }
}

#[test]
fn compatible_messages_share_one_body_request_and_prefetch_respects_its_budget() {
    let fake = Fake::start();
    let client = fake.client();
    let (raw, fields) = fixture(false);
    let id = fake.deliver(&raw, "inbox", &[], 1);
    let thread = fake.model().emails[&id].thread.clone();
    fake.model().body_parts.insert(id, fields.clone());
    let second = fake.deliver(
        &raw.replace("files@example.com", "other@example.com"),
        "inbox",
        &[],
        2,
    );
    fake.model().emails.get_mut(&second).unwrap().thread = thread.clone();
    fake.model().body_parts.insert(second, fields);
    let values = || {
        fake.requests()
            .iter()
            .flat_map(|calls| calls.as_array().unwrap())
            .filter(|call| call[1]["fetchTextBodyValues"] == true)
            .map(|call| call[1]["ids"].as_array().unwrap().len())
            .collect::<Vec<_>>()
    };
    assert!(client.prefetch_within(&thread, 64).unwrap().is_none());
    assert!(values().is_empty());
    assert_eq!(client.thread(&thread).unwrap().len(), 2);
    assert_eq!(values(), [2]);
    assert_eq!(downloads(&fake), 0);
}
