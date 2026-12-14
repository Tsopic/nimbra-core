//! Which reads may use the socket: only batches whose answer is sure to fit one frame.
//!
//! An answer over the socket's frame limit tears the socket (and push) down, so the
//! socket only carries small, bounded, metadata-only reads: change and query pages
//! with an explicit small bound, and gets of a few objects of small types. Email gets
//! must name metadata properties only; bodies, body structure, headers, unbounded
//! pages and `ids: null` stay on HTTP. Everything else, including every write, too.

use std::collections::HashMap;

use serde_json::{Map, Value};

/// The largest answer the socket is trusted with, well inside one frame.
const BUDGET: usize = super::super::MAX_MESSAGE * 3 / 4;
/// The largest page of ids a query or changes call may ask for.
const MAX_IDS: usize = 256;
/// The most objects one get may ask for.
const MAX_OBJECTS: usize = 50;
/// Per call: the envelope, method name, call id, state strings.
const CALL: usize = 512;
/// Per id in a page: the id, quoting, and a queryChanges `added` entry's index.
const ID: usize = 64;
/// Email properties whose size is small and bounded (RFC 8621 4.1); `preview` is at
/// most 256 characters. Not bodies, body structure, attachments or raw headers.
const EMAIL_METADATA: [&str; 20] = [
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
];
/// Types whose changes, queries and query changes may use the socket (ids only).
const PAGED: [&str; 12] = [
    "Email",
    "Mailbox",
    "Thread",
    "EmailSubmission",
    "AddressBook",
    "ContactCard",
    "Contact",
    "ContactGroup",
    "Calendar",
    "CalendarEvent",
    "SieveScript",
    "Identity",
];

/// A generous size for one object a get returns, or `None` when its objects can be
/// large (contacts with photos, events, signatures, scripts, submissions): HTTP.
fn object_size(kind: &str, args: &Map<String, Value>) -> Option<usize> {
    Some(match kind {
        "Email" => {
            let properties = args.get("properties")?.as_array()?;
            let metadata = properties.iter().all(|property| {
                property
                    .as_str()
                    .is_some_and(|property| EMAIL_METADATA.contains(&property))
            });
            let fetches = [
                "fetchTextBodyValues",
                "fetchHTMLBodyValues",
                "fetchAllBodyValues",
            ]
            .iter()
            .any(|fetch| args.get(*fetch).is_some_and(|value| value != false));
            if !metadata || fetches {
                return None;
            }
            // Address lists are the large part; a mass mailing can still exceed this,
            // which `Requests` then survives once (see `oversized`).
            3 * 1024
        }
        "Thread" => 4 * 1024,
        "Mailbox" | "SearchSnippet" => 1024,
        "AddressBook" | "Calendar" => 2 * 1024,
        "Quota" => 512,
        _ => return None,
    })
}

/// A positive integer bound of at most `most`.
fn bound(value: Option<&Value>, most: usize) -> Option<usize> {
    let value = usize::try_from(value?.as_u64()?).ok()?;
    (1..=most).contains(&value).then_some(value)
}

/// What a call in the batch can be referred to by: its name, the paths to its id
/// lists, and how many ids they hold at most.
struct Listed<'a> {
    name: &'a str,
    paths: &'static [&'static str],
    count: usize,
}

/// How many objects a get asks for: an explicit list, or a reference to an earlier
/// bounded page in the same batch. `ids: null` (every object) is refused.
fn requested(
    args: &Map<String, Value>,
    key: &str,
    listed: &HashMap<&str, Listed>,
) -> Option<usize> {
    let reference = format!("#{key}");
    match (args.get(key), args.get(&reference)) {
        (Some(Value::Array(ids)), None) => Some(ids.len()),
        (None, Some(reference)) => {
            let earlier = listed.get(reference.get("resultOf")?.as_str()?)?;
            let name = reference.get("name")?.as_str()?;
            let path = reference.get("path")?.as_str()?;
            (name == earlier.name && earlier.paths.contains(&path)).then_some(earlier.count)
        }
        _ => None,
    }
}

/// Whether the batch is a small, bounded, metadata-only read (see the module notes).
pub(super) fn fits(body: &Value) -> bool {
    let Some(calls) = body.get("methodCalls").and_then(Value::as_array) else {
        return false;
    };
    if calls.is_empty() {
        return false;
    }
    let mut listed: HashMap<&str, Listed> = HashMap::new();
    let mut total = 0;
    for call in calls {
        let Some([name, args, id]) = call.as_array().map(Vec::as_slice) else {
            return false;
        };
        let (Some(name), Some(args), Some(id)) = (name.as_str(), args.as_object(), id.as_str())
        else {
            return false;
        };
        // A repeated call id makes later references ambiguous.
        if listed.contains_key(id) {
            return false;
        }
        let Some((cost, list)) = cost(name, args, &listed) else {
            return false;
        };
        total += cost;
        if total > BUDGET {
            return false;
        }
        listed.insert(
            id,
            list.unwrap_or(Listed {
                name,
                paths: &[],
                count: 0,
            }),
        );
    }
    true
}

/// The most the call's answer may take, and what later calls may refer to.
fn cost<'a>(
    name: &'a str,
    args: &Map<String, Value>,
    listed: &HashMap<&str, Listed>,
) -> Option<(usize, Option<Listed<'a>>)> {
    if name == "Core/echo" {
        // The answer repeats the arguments.
        let size = Value::Object(args.clone()).to_string().len();
        return (size <= 4 * 1024).then_some((CALL + size, None));
    }
    let (kind, method) = name.split_once('/')?;
    let ids_key = if kind == "SearchSnippet" {
        "emailIds"
    } else {
        "ids"
    };
    // Only the get's ids may be a reference: a referenced filter or property list
    // could be anything.
    if args
        .keys()
        .any(|key| key.starts_with('#') && (method != "get" || key[1..] != *ids_key))
    {
        return None;
    }
    match method {
        "changes" | "queryChanges" | "query" if PAGED.contains(&kind) => {
            let key = if method == "query" {
                "limit"
            } else {
                "maxChanges"
            };
            let count = bound(args.get(key), MAX_IDS)?;
            let paths: &'static [&'static str] = match method {
                "changes" => &["/created", "/updated"],
                "query" => &["/ids"],
                _ => &[],
            };
            Some((CALL + count * ID, Some(Listed { name, paths, count })))
        }
        "get" => {
            let size = object_size(kind, args)?;
            let count = requested(args, ids_key, listed)?;
            (count <= MAX_OBJECTS).then_some((CALL + count * size, None))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn batch(calls: Value) -> Value {
        json!({"using": [], "methodCalls": calls})
    }

    #[test]
    fn small_metadata_reads_fit() {
        for calls in [
            json!([["Core/echo", {"hello": true}, "0"]]),
            json!([["Mailbox/changes", {"accountId": "u1", "sinceState": "m1", "maxChanges": 50}, "0"]]),
            json!([
                ["Email/query", {"filter": {"inMailbox": "inbox"}, "limit": 50}, "0"],
                ["Email/get", {"#ids": {"resultOf": "0", "name": "Email/query", "path": "/ids"},
                    "properties": ["id", "threadId", "from", "subject", "preview", "keywords"]}, "1"]
            ]),
            json!([
                ["Email/changes", {"sinceState": "e1", "maxChanges": 30}, "0"],
                ["Email/get", {"#ids": {"resultOf": "0", "name": "Email/changes", "path": "/updated"},
                    "properties": ["keywords", "mailboxIds"], "fetchTextBodyValues": false}, "1"]
            ]),
            json!([["Thread/get", {"ids": ["t1", "t2"]}, "0"]]),
            json!([["SearchSnippet/get", {"emailIds": ["e1"], "filter": {"text": "x"}}, "0"]]),
            json!([["ContactCard/queryChanges", {"sinceQueryState": "q", "maxChanges": 20}, "0"]]),
        ] {
            assert!(fits(&batch(calls.clone())), "{calls}");
        }
    }

    #[test]
    fn bodies_headers_unbounded_pages_and_large_types_stay_on_http() {
        let ids: Vec<_> = (0..MAX_OBJECTS + 1).map(|n| format!("e{n}")).collect();
        for calls in [
            // Default Email/get properties include bodies.
            json!([["Email/get", {"ids": ["e1"]}, "0"]]),
            json!([["Email/get", {"ids": ["e1"], "properties": ["id", "bodyValues"]}, "0"]]),
            json!([["Email/get", {"ids": ["e1"], "properties": ["bodyStructure"]}, "0"]]),
            json!([["Email/get", {"ids": ["e1"], "properties": ["textBody", "htmlBody"]}, "0"]]),
            json!([["Email/get", {"ids": ["e1"], "properties": ["attachments"]}, "0"]]),
            json!([["Email/get", {"ids": ["e1"], "properties": ["headers"]}, "0"]]),
            json!([["Email/get", {"ids": ["e1"], "properties": ["header:List-Id:asText"]}, "0"]]),
            json!([["Email/get", {"ids": ["e1"], "properties": ["id"], "fetchAllBodyValues": true}, "0"]]),
            json!([["Email/get", {"ids": ["e1"], "properties": ["id"], "maxBodyValueBytes": 1, "fetchHTMLBodyValues": true}, "0"]]),
            json!([["Email/get", {"ids": ids, "properties": ["id"]}, "0"]]),
            // Every mailbox, every page, unbounded changes.
            json!([["Mailbox/get", {"ids": null}, "0"]]),
            json!([["Mailbox/get", {}, "0"]]),
            json!([["Email/query", {"filter": {}}, "0"]]),
            json!([["Email/query", {"limit": MAX_IDS + 1}, "0"]]),
            json!([["Email/query", {"limit": 0}, "0"]]),
            json!([["Email/changes", {"sinceState": "e1"}, "0"]]),
            // Objects that can be large.
            json!([["ContactCard/get", {"ids": ["c1"]}, "0"]]),
            json!([["CalendarEvent/get", {"ids": ["v1"]}, "0"]]),
            json!([["Identity/get", {"ids": ["i1"]}, "0"]]),
            json!([["VacationResponse/get", {"ids": ["singleton"]}, "0"]]),
            // References: only to a bounded page of this batch, by its id list.
            json!([["Email/get", {"#ids": {"resultOf": "x", "name": "Email/query", "path": "/ids"}, "properties": ["id"]}, "0"]]),
            json!([
                ["Email/query", {"limit": 10}, "0"],
                ["Email/get", {"#ids": {"resultOf": "0", "name": "Email/query", "path": "/queryState"}, "properties": ["id"]}, "1"]
            ]),
            json!([
                ["Email/get", {"ids": ["e1"], "properties": ["threadId"]}, "0"],
                ["Thread/get", {"#ids": {"resultOf": "0", "name": "Email/get", "path": "/list/*/threadId"}}, "1"]
            ]),
            json!([
                ["Email/query", {"limit": 10}, "0"],
                ["Email/get", {"ids": ["e1"], "#properties": {"resultOf": "0", "name": "Email/query", "path": "/ids"}}, "1"]
            ]),
            json!([
                ["Email/query", {"limit": 10}, "0"],
                ["Email/query", {"limit": 10}, "0"]
            ]),
            // Large pages of objects within each call's own bound, over budget together.
            json!([
                ["Email/query", {"limit": 50}, "0"],
                ["Email/get", {"#ids": {"resultOf": "0", "name": "Email/query", "path": "/ids"}, "properties": ["id"]}, "1"],
                ["Email/query", {"limit": 50}, "2"],
                ["Email/get", {"#ids": {"resultOf": "2", "name": "Email/query", "path": "/ids"}, "properties": ["id"]}, "3"]
            ]),
            json!([["Core/echo", {"pad": "x".repeat(5000)}, "0"]]),
            // Writes and unknown methods.
            json!([["Email/set", {}, "0"]]),
            json!([["Email/import", {}, "0"]]),
            json!([["Mystery/query", {"limit": 1}, "0"]]),
        ] {
            assert!(!fits(&batch(calls.clone())), "{calls}");
        }
    }
}
