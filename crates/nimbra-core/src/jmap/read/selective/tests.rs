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

/// A selectively read message whose two files have blobs of their own.
fn with_blobs(fake: &Fake, pair: bool) -> (String, String, String) {
    let (raw, mut fields) = fixture(pair);
    let id = fake.deliver(&raw, "inbox", &[], 1);
    let thread = fake.model().emails[&id].thread.clone();
    for (at, blob, ch) in [(1, "first_blob", b'x'), (2, "second_blob", b'y')] {
        fields["bodyStructure"]["subParts"][at]["blobId"] = json!(blob);
        fake.model().blobs.insert(blob.into(), vec![ch; 65536]);
    }
    fake.model().body_parts.insert(id.clone(), fields);
    (raw, id, thread)
}

fn api_posts(fake: &Fake) -> usize {
    fake.model()
        .asked
        .iter()
        .filter(|(method, _, path)| method == "POST" && path.starts_with("/jmap/api/"))
        .count()
}

#[test]
fn a_file_click_after_a_selective_read_downloads_only_its_blob() {
    for pair in [false, true] {
        let fake = Fake::start();
        let client = fake.client();
        let (raw, id, thread) = with_blobs(&fake, pair);
        let row = client.thread(&thread).unwrap().pop().unwrap();
        let values = fake
            .requests()
            .iter()
            .flat_map(|calls| calls.as_array().unwrap().clone())
            .find(|call| call[1]["fetchTextBodyValues"] == true)
            .unwrap();
        assert_eq!(values[1]["bodyProperties"], json!(PART_PROPERTIES));
        assert_eq!(downloads(&fake), 0);
        let posts = api_posts(&fake);
        for (file, blob) in row.attachments.iter().zip(["first_blob", "second_blob"]) {
            let expected = crate::mime::attachment(raw.as_bytes(), &file.attachment_id).unwrap();
            assert_eq!(client.download(&id, &file.attachment_id).unwrap(), expected);
            let last = fake
                .model()
                .asked
                .iter()
                .rev()
                .find(|(method, _, path)| method == "GET" && path.starts_with("/jmap/download/"))
                .cloned()
                .unwrap();
            assert!(last.2.contains(&format!("/{blob}/")), "{last:?}");
        }
        // Exactly two blob GETs, and no API request at all.
        assert_eq!(api_posts(&fake), posts);
        assert_eq!(downloads(&fake), 2);
    }
}

#[test]
fn supplied_or_unknown_ids_never_use_the_cached_blobs() {
    let fake = Fake::start();
    let client = fake.client();
    let (_, id, thread) = with_blobs(&fake, false);
    let row = client.thread(&thread).unwrap().pop().unwrap();
    let posts = api_posts(&fake);
    // A blob id handed in as an attachment id is no attachment number.
    assert!(client.download(&id, "second_blob").is_err());
    // An attachment number of another message is resolved for that message alone.
    let other = fake.deliver(
        &crate::jmap::fake::message(
            "o@x.test",
            "Ana <ana@x.test>",
            "me@example.com",
            "O",
            "",
            "Hi",
        ),
        "inbox",
        &[],
        2,
    );
    let number = &row.attachments[1].attachment_id;
    assert!(client.download(&other, number).is_err());
    assert!(
        !fake
            .model()
            .asked
            .iter()
            .any(|(_, _, path)| path.contains("/second_blob/"))
    );
    assert!(api_posts(&fake) > posts);
}

#[test]
fn a_stale_cached_blob_falls_back_to_the_structure_then_the_original() {
    let fake = Fake::start();
    let client = fake.client();
    let (raw, id, thread) = with_blobs(&fake, true);
    let row = client.thread(&thread).unwrap().pop().unwrap();
    let number = row.attachments[1].attachment_id.clone();
    let expected = crate::mime::attachment(raw.as_bytes(), &number).unwrap();
    fake.model().blobs.remove("second_blob");
    let before = fake.requests().len();
    assert_eq!(client.download(&id, &number).unwrap(), expected);
    let methods: Vec<_> = fake.requests()[before..]
        .iter()
        .map(|calls| calls[0][0].clone())
        .collect();
    // The structure afresh (its blob is gone too), then the original's metadata.
    assert_eq!(methods, [json!("Email/get"), json!("Email/get")]);
    assert_eq!(
        fake.model()
            .asked
            .iter()
            .filter(|(_, _, path)| path.contains("/second_blob/"))
            .count(),
        2
    );
    // The original is kept now: no request for another click.
    let before = (api_posts(&fake), downloads(&fake));
    assert_eq!(client.download(&id, &number).unwrap(), expected);
    assert_eq!((api_posts(&fake), downloads(&fake)), before);
}

#[test]
fn a_rate_limited_fallback_is_not_retried() {
    use crate::jmap::fake::Trouble;
    let fake = Fake::start();
    let client = fake.client();
    let (_, id, thread) = with_blobs(&fake, false);
    let row = client.thread(&thread).unwrap().pop().unwrap();
    fake.model().blobs.remove("second_blob");
    fake.model().trouble = Some(Trouble::Status(429));
    let (posts, before) = (api_posts(&fake), downloads(&fake));
    let error = client
        .download(&id, &row.attachments[1].attachment_id)
        .unwrap_err();
    assert!(crate::mail::retry_later(&error), "{error:#}");
    assert_eq!(api_posts(&fake), posts + 1);
    // Only the stale blob was tried: no original download after the refusal.
    assert_eq!(downloads(&fake), before + 1);
}

#[test]
fn forgetting_rows_drops_the_cached_blobs() {
    let fake = Fake::start();
    let client = fake.client();
    let (_, id, thread) = with_blobs(&fake, false);
    let row = client.thread(&thread).unwrap().pop().unwrap();
    client.forget_rows();
    let posts = api_posts(&fake);
    client
        .download(&id, &row.attachments[1].attachment_id)
        .unwrap();
    assert!(api_posts(&fake) > posts);
}

#[test]
fn the_cache_is_bounded_and_keeps_the_newest() {
    let mut parts = Parts::default();
    let part = |n: usize| Part {
        attachment_id: "2".into(),
        blob_id: format!("b{n}"),
        name: "f".into(),
        mime: "application/pdf".into(),
        size: 1,
    };
    for n in 0..PARTS_KEPT + 3 {
        parts.keep(&format!("m{n}"), vec![part(n)]);
    }
    assert_eq!(parts.0.len(), PARTS_KEPT);
    assert!(parts.find("m0", "2").is_none());
    assert_eq!(
        parts.find(&format!("m{}", PARTS_KEPT + 2), "2"),
        Some(part(PARTS_KEPT + 2))
    );
    assert!(parts.find("m5", "3").is_none());
    parts.keep("m5", Vec::new());
    assert!(parts.find("m5", "2").is_none());
    parts.clear();
    assert!(parts.0.is_empty());
}

#[test]
fn a_reread_thread_reuses_selectively_read_messages() {
    for pair in [false, true] {
        let fake = Fake::start();
        let client = fake.client();
        let (raw, id, thread) = with_blobs(&fake, pair);
        let values = || {
            fake.requests()
                .iter()
                .flat_map(|calls| calls.as_array().unwrap().clone())
                .filter(|call| call[1]["fetchTextBodyValues"] == true)
                .count()
        };
        let first = client.thread(&thread).unwrap().pop().unwrap();
        assert_eq!(values(), 1);
        let again = client.thread(&thread).unwrap().pop().unwrap();
        // No second body request and no original download.
        assert_eq!(values(), 1);
        assert_eq!(downloads(&fake), 0);
        assert_eq!(again.attachments, first.attachments);
        assert_eq!(again.html, first.html);
        assert_eq!(again.snippet, first.snippet);
        // Its files still open from their own blobs, without the original.
        let number = &again.attachments[1].attachment_id;
        let expected = crate::mime::attachment(raw.as_bytes(), number).unwrap();
        assert_eq!(client.download(&id, number).unwrap(), expected);
        assert_eq!(downloads(&fake), 1);
        assert_eq!(client.download(&id, ORIGINAL).unwrap(), raw.as_bytes());
    }
}
