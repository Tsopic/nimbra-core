//! A JMAP server in memory, for tests: the session, the API (the methods the client uses,
//! with back-references and creation ids), upload, download from another host (as
//! Fastmail's content domain), and the event stream. Mail is kept as raw messages, read
//! with `mime.rs`; every change moves the state on and is in the change log. Each
//! connection is answered on a thread of its own, so a stream can stay open.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::{Map, Value, json};

use super::{Client, Server};

pub(crate) const HOST: &str = "jmap.test";
/// Where blobs are downloaded from: another host, as Fastmail's are.
pub(crate) const CONTENT: &str = "content.test";
pub(crate) const TOKEN: &str = "fmu1-test-token-0123456789abcdef0123";
/// The account's password, for `Basic` with `ME` as the login.
pub(crate) const PASSWORD: &str = "fake pass:word";
pub(crate) const ACCOUNT: &str = "acc1";
pub(crate) const ME: &str = "me@example.com";

#[derive(Clone, Debug)]
pub(crate) struct Box_ {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) parent: Option<String>,
    pub(crate) role: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct Mail {
    pub(crate) id: String,
    pub(crate) blob: String,
    pub(crate) thread: String,
    pub(crate) mailboxes: BTreeSet<String>,
    pub(crate) keywords: BTreeSet<String>,
    /// Seconds since 1970.
    pub(crate) received: i64,
    pub(crate) message_id: String,
    pub(crate) raw: Vec<u8>,
}

/// What the next API request meets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Trouble {
    /// Carried out, then the connection is closed before the answer.
    DropAnswer,
    /// Refused with this status, not carried out.
    Status(u16),
}

#[derive(Default)]
pub(crate) struct Model {
    pub(crate) mailboxes: Vec<Box_>,
    pub(crate) emails: BTreeMap<String, Mail>,
    pub(crate) blobs: HashMap<String, Vec<u8>>,
    /// (id, name, email)
    pub(crate) identities: Vec<(String, String, String)>,
    pub(crate) email_state: u64,
    pub(crate) mailbox_state: u64,
    /// (state, email id, "created" | "updated" | "destroyed")
    pub(crate) log: Vec<(u64, String, &'static str)>,
    /// States before this cannot be gone from.
    pub(crate) floor: u64,
    pub(crate) submissions: Vec<Value>,
    pub(crate) next: u64,
    pub(crate) trouble: Option<Trouble>,
    pub(crate) api_delay: Duration,
    /// How long each blob download takes.
    pub(crate) download_delay: Duration,
    pub(crate) after_request: Option<fn(&mut Model)>,
    /// The session's `maxConcurrentRequests`.
    pub(crate) concurrent: u64,
    /// The event stream refuses the token.
    pub(crate) refuse_events: bool,
    /// The session is given to anyone, without accounts, as Stalwart does.
    pub(crate) open_session: bool,
    pub(crate) delegated: bool,
    pub(crate) shared_submission: bool,
    pub(crate) max_get: u64,
    pub(crate) max_set: u64,
    /// Messages whose updates `Email/set` refuses, with the refusal's type.
    pub(crate) refuse_update: BTreeMap<String, String>,
    pub(crate) max_mailboxes: Option<u64>,
    /// Every API request's method calls.
    pub(crate) requests: Vec<Value>,
    /// Each query's full results at the state it was asked at (`Email/queryChanges`).
    pub(crate) query_snapshots: HashMap<String, Vec<String>>,
    /// `Email/query` says it cannot calculate changes, as some servers do.
    pub(crate) no_query_changes: bool,
    /// Optional Email/get properties for body structure and body value fixtures.
    pub(crate) body_parts: HashMap<String, Value>,
    /// Every request: method and path.
    pub(crate) asked: Vec<(String, String, String)>,
}

impl Model {
    fn new_id(&mut self, prefix: &str) -> String {
        self.next += 1;
        format!("{prefix}{}", self.next)
    }

    pub(crate) fn role(&self, role: &str) -> String {
        self.mailboxes
            .iter()
            .find(|m| m.role.as_deref() == Some(role))
            .map(|m| m.id.clone())
            .unwrap_or_default()
    }

    pub(crate) fn changed_for_test(&mut self, id: &str, kind: &'static str) {
        self.changed(id, kind);
    }

    fn changed(&mut self, id: &str, kind: &'static str) {
        self.email_state += 1;
        self.log.push((self.email_state, id.to_string(), kind));
    }

    /// Adds a message from its raw text, in these mailboxes (by id) with these keywords.
    pub(crate) fn add(
        &mut self,
        raw: &[u8],
        mailboxes: &[String],
        keywords: &[&str],
        received: i64,
    ) -> String {
        let blob = self.new_id("B");
        self.blobs.insert(blob.clone(), raw.to_vec());
        self.import(&blob, mailboxes, keywords, received)
    }

    fn import(
        &mut self,
        blob: &str,
        mailboxes: &[String],
        keywords: &[&str],
        received: i64,
    ) -> String {
        let raw = self.blobs.get(blob).cloned().unwrap_or_default();
        let headers = crate::mime::headers(&raw);
        let message_id = headers
            .as_ref()
            .map(|h| h.message_id.clone())
            .unwrap_or_default();
        let parents: Vec<String> = headers
            .as_ref()
            .map(|h| {
                h.references
                    .iter()
                    .cloned()
                    .chain(h.in_reply_to.clone())
                    .collect()
            })
            .unwrap_or_default();
        let thread = self
            .emails
            .values()
            .find(|m| {
                !m.message_id.is_empty()
                    && (parents.contains(&m.message_id) || m.message_id == message_id)
            })
            .map(|m| m.thread.clone())
            .unwrap_or_else(|| self.new_id("T"));
        let id = self.new_id("M");
        self.emails.insert(
            id.clone(),
            Mail {
                id: id.clone(),
                blob: blob.to_string(),
                thread,
                mailboxes: mailboxes.iter().cloned().collect(),
                keywords: keywords.iter().map(|k| k.to_string()).collect(),
                received,
                message_id,
                raw,
            },
        );
        self.changed(&id, "created");
        self.mailbox_state += 1;
        id
    }

    /// A thread's messages, oldest first.
    pub(crate) fn thread_ids_for_test(&self, thread: &str) -> Vec<String> {
        self.thread_ids(thread)
    }

    fn thread_ids(&self, thread: &str) -> Vec<String> {
        let mut mails: Vec<&Mail> = self
            .emails
            .values()
            .filter(|m| m.thread == thread)
            .collect();
        mails.sort_by_key(|m| (m.received, m.id.clone()));
        mails.into_iter().map(|m| m.id.clone()).collect()
    }
}

pub(crate) struct Fake {
    pub(crate) model: Arc<Mutex<Model>>,
    pub(crate) changed: Arc<Condvar>,
}

fn time(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

impl Fake {
    /// A server with Inbox, Archive, Drafts, Sent, Spam, Trash and Scheduled, and two
    /// identities, answering `HOST` and `CONTENT` on this thread.
    pub(crate) fn start() -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        crate::fetching::route(HOST, port);
        crate::fetching::route(CONTENT, port);
        let mut model = Model {
            max_get: 4096,
            max_set: 4096,
            concurrent: 4,
            max_mailboxes: Some(1000),
            ..Model::default()
        };
        for (name, role) in [
            ("Inbox", Some("inbox")),
            ("Archive", Some("archive")),
            ("Drafts", Some("drafts")),
            ("Scheduled", Some("scheduled")),
            ("Sent", Some("sent")),
            ("Spam", Some("junk")),
            ("Trash", Some("trash")),
        ] {
            let id = model.new_id("P");
            model.mailboxes.push(Box_ {
                id,
                name: name.into(),
                parent: None,
                role: role.map(str::to_string),
            });
        }
        model.identities = vec![
            ("I1".into(), "Me".into(), ME.into()),
            ("I2".into(), "Team".into(), "team@example.com".into()),
        ];
        let model = Arc::new(Mutex::new(model));
        let changed = Arc::new(Condvar::new());
        let (m, c) = (model.clone(), changed.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let (m, c) = (m.clone(), c.clone());
                std::thread::spawn(move || serve(stream, &m, &c));
            }
        });
        Fake { model, changed }
    }

    pub(crate) fn model(&self) -> MutexGuard<'_, Model> {
        self.model.lock().unwrap()
    }

    /// A client of the account, signed in with the right token.
    pub(crate) fn client(&self) -> Client {
        self.client_with(TOKEN)
    }

    pub(crate) fn client_with(&self, token: &str) -> Client {
        Client::new(
            "a1".into(),
            ME.into(),
            Server {
                session_url: format!("https://{HOST}/jmap/session"),
                #[cfg(feature = "jmap-shared")]
                shared: None,
                username: ME.into(),
                login: None,
            },
            token.into(),
        )
    }

    /// Mail arriving (or put) in a mailbox by role, unread unless `keywords` say.
    pub(crate) fn deliver(
        &self,
        raw: &str,
        role: &str,
        keywords: &[&str],
        received: i64,
    ) -> String {
        let id = {
            let mut model = self.model();
            let mailbox = model.role(role);
            model.add(raw.as_bytes(), &[mailbox], keywords, received)
        };
        self.changed.notify_all();
        id
    }

    /// The method calls of every API request so far.
    pub(crate) fn requests(&self) -> Vec<Value> {
        self.model().requests.clone()
    }
}

/// A raw message.
pub(crate) fn message(
    id: &str,
    from: &str,
    to: &str,
    subject: &str,
    extra: &str,
    body: &str,
) -> String {
    format!(
        "Message-ID: <{id}>\r\nFrom: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: Thu, 3 Dec 2026 10:00:00 +0000\r\n{extra}MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n{body}\r\n"
    )
}

// ------------------------------------------------------------------ HTTP

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn read_request(stream: &TcpStream) -> Option<Request> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut headers = Vec::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).ok()? == 0 || header.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let length = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).ok()?;
    let mut parts = line.split_whitespace();
    Some(Request {
        method: parts.next()?.to_string(),
        path: parts.next()?.to_string(),
        headers,
        body,
    })
}

fn answer(stream: &mut TcpStream, status: u16, kind: &str, body: &[u8], extra: &str) {
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

fn serve(mut stream: TcpStream, model: &Arc<Mutex<Model>>, changed: &Arc<Condvar>) {
    let Some(request) = read_request(&stream) else {
        return;
    };
    let host = request
        .header("host")
        .map(|h| h.split(':').next().unwrap_or("").to_string())
        .unwrap_or_default();
    model
        .lock()
        .unwrap()
        .asked
        .push((request.method.clone(), host.clone(), request.path.clone()));
    if request.path.starts_with("/.well-known/jmap") {
        let location = format!("https://{HOST}/jmap/session");
        return answer(
            &mut stream,
            302,
            "text/plain",
            b"",
            &format!("Location: {location}\r\n"),
        );
    }
    let basic = {
        use base64::Engine as _;
        let pair = format!("{ME}:{PASSWORD}");
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(pair)
        )
    };
    let signed_in = request.header("authorization") == Some(&format!("Bearer {TOKEN}"))
        || request.header("authorization") == Some(&basic);
    if !signed_in {
        if request.path == "/jmap/session" && model.lock().unwrap().open_session {
            let open = serde_json::json!({
                "capabilities": { super::CORE: {}, super::MAIL: {} },
                "accounts": {},
                "primaryAccounts": {},
                "username": "",
                "apiUrl": format!("https://{HOST}/jmap/api/"),
                "downloadUrl": format!("https://{CONTENT}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
                "uploadUrl": format!("https://{HOST}/jmap/upload/{{accountId}}/"),
                "state": "0",
            });
            return answer(
                &mut stream,
                200,
                "application/json",
                open.to_string().as_bytes(),
                "",
            );
        }
        return answer(&mut stream, 401, "text/plain", b"", "");
    }
    let path = request
        .path
        .split('?')
        .next()
        .unwrap_or_default()
        .to_string();
    match (request.method.as_str(), path.as_str()) {
        ("GET", "/jmap/session") => {
            let body = session(&model.lock().unwrap());
            answer(
                &mut stream,
                200,
                "application/json",
                body.to_string().as_bytes(),
                "",
            );
        }
        ("POST", "/jmap/api/") => {
            let delay = model.lock().unwrap().api_delay;
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            let trouble = model.lock().unwrap().trouble.take();
            if let Some(Trouble::Status(code)) = trouble {
                return answer(&mut stream, code, "application/json", b"{}", "");
            }
            let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
                return answer(&mut stream, 400, "application/json", b"{}", "");
            };
            let answers = {
                let mut model = model.lock().unwrap();
                let answers = api(&mut model, &body);
                if let Some(after) = model.after_request.take() {
                    after(&mut model);
                }
                answers
            };
            changed.notify_all();
            if trouble == Some(Trouble::DropAnswer) {
                return;
            }
            answer(
                &mut stream,
                200,
                "application/json",
                answers.to_string().as_bytes(),
                "",
            );
        }
        ("POST", upload) if upload.starts_with("/jmap/upload/") => {
            let mut model = model.lock().unwrap();
            let id = model.new_id("B");
            let size = request.body.len();
            model.blobs.insert(id.clone(), request.body);
            let body = json!({ "accountId": ACCOUNT, "blobId": id, "type": "message/rfc822", "size": size });
            answer(
                &mut stream,
                201,
                "application/json",
                body.to_string().as_bytes(),
                "",
            );
        }
        ("GET", download) if download.starts_with("/jmap/download/") && host == CONTENT => {
            let blob = download.split('/').nth(4).unwrap_or_default();
            let delay = model.lock().unwrap().download_delay;
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            let bytes = model.lock().unwrap().blobs.get(blob).cloned();
            match bytes {
                Some(bytes) => answer(&mut stream, 200, "message/rfc822", &bytes, ""),
                None => answer(&mut stream, 404, "text/plain", b"", ""),
            }
        }
        ("GET", "/jmap/event/") => events(stream, model, changed),
        _ => answer(&mut stream, 404, "text/plain", b"", ""),
    }
}

fn session(model: &Model) -> Value {
    let mut session = json!({
        "capabilities": {
            super::CORE: { "maxObjectsInGet": model.max_get, "maxObjectsInSet": model.max_set,
                "maxConcurrentRequests": model.concurrent, "maxCallsInRequest": 50, "maxSizeRequest": 10_000_000,
                "maxSizeUpload": 50_000_000 },
            super::MAIL: {},
            super::SUBMISSION: {},
        },
        "accounts": { ACCOUNT: { "name": ME, "isPersonal": true, "accountCapabilities": {
            super::MAIL: { "maxMailboxesPerEmail": model.max_mailboxes },
            super::SUBMISSION: {},
        } } },
        "primaryAccounts": { super::MAIL: ACCOUNT, super::SUBMISSION: ACCOUNT },
        "username": ME,
        "apiUrl": format!("https://{HOST}/jmap/api/"),
        "downloadUrl": format!("https://{CONTENT}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
        "uploadUrl": format!("https://{HOST}/jmap/upload/{{accountId}}/"),
        "eventSourceUrl": format!("https://{HOST}/jmap/event/?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
        "state": "s1",
    });
    if model.delegated {
        session["accounts"]["owner"] = session["accounts"][ACCOUNT].clone();
        session["primaryAccounts"] = json!({super::MAIL: "owner", super::SUBMISSION: "owner"});
        session["accounts"][ACCOUNT] = json!({
            "name": "team@example.com", "isReadOnly": true, "isPersonal": false,
            "accountCapabilities": {super::MAIL: {"maxMailboxesPerEmail": 1}}
        });
        if model.shared_submission {
            session["accounts"][ACCOUNT]["name"] = json!("Team Inbox");
            session["accounts"][ACCOUNT]["isReadOnly"] = json!(false);
            session["accounts"][ACCOUNT]["accountCapabilities"][super::SUBMISSION] = json!({});
        }
    }
    session
}

fn events(mut stream: TcpStream, model: &Arc<Mutex<Model>>, changed: &Arc<Condvar>) {
    if model.lock().unwrap().refuse_events {
        return answer(&mut stream, 401, "text/plain", b"", "");
    }
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    let state = |m: &Model| (m.email_state, m.mailbox_state);
    let event = |(email, mailbox): (u64, u64)| {
        format!(
            "event: state\r\ndata: {}\r\n\r\n",
            json!({ "@type": "StateChange", "changed": { ACCOUNT: {
                "Email": format!("e{email}"), "Mailbox": format!("m{mailbox}") } } })
        )
    };
    let mut guard = model.lock().unwrap();
    let mut said = state(&guard);
    if stream.write_all(event(said).as_bytes()).is_err() {
        return;
    }
    loop {
        let (next, _) = changed
            .wait_timeout(guard, Duration::from_millis(200))
            .unwrap();
        guard = next;
        let now = state(&guard);
        let line = if now != said {
            said = now;
            event(now)
        } else {
            ": ping\r\n\r\n".to_string()
        };
        if stream.write_all(line.as_bytes()).is_err() {
            return;
        }
    }
}

// ------------------------------------------------------------------ the API

/// A back-reference's result (RFC 8620 3.7), with `*` taking each item of a list and
/// flattening lists.
fn pointer(value: &Value, path: &[&str]) -> Option<Value> {
    let Some((first, rest)) = path.split_first() else {
        return Some(value.clone());
    };
    if *first == "*" {
        let items = value.as_array()?;
        let mut out = Vec::new();
        for item in items {
            match pointer(item, rest)? {
                Value::Array(list) => out.extend(list),
                other => out.push(other),
            }
        }
        return Some(Value::Array(out));
    }
    let next = match value {
        Value::Object(map) => map.get(*first)?,
        Value::Array(list) => list.get(first.parse::<usize>().ok()?)?,
        _ => return None,
    };
    pointer(next, rest)
}

fn error(kind: &str) -> (String, Value) {
    ("error".into(), json!({ "type": kind }))
}

fn api(model: &mut Model, request: &Value) -> Value {
    model.requests.push(request["methodCalls"].clone());
    let mut answers: Vec<(String, Value, String)> = Vec::new();
    let mut created: HashMap<String, String> = HashMap::new();
    for call in request["methodCalls"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let name = call[0].as_str().unwrap_or_default().to_string();
        let mut args = call[1].clone();
        let id = call[2].as_str().unwrap_or_default().to_string();
        // Back-references.
        let keys: Vec<String> = args
            .as_object()
            .map(|m| m.keys().filter(|k| k.starts_with('#')).cloned().collect())
            .unwrap_or_default();
        let mut broken = false;
        for key in keys {
            let reference = args[&key].clone();
            let from = answers.iter().find(|(n, _, i)| {
                Some(i.as_str()) == reference["resultOf"].as_str()
                    && Some(n.as_str()) == reference["name"].as_str()
            });
            let path: Vec<&str> = reference["path"]
                .as_str()
                .unwrap_or_default()
                .split('/')
                .skip(1)
                .collect();
            match from.and_then(|(_, value, _)| pointer(value, &path)) {
                Some(value) => {
                    let map = args.as_object_mut().unwrap();
                    map.remove(&key);
                    map.insert(key[1..].to_string(), value);
                }
                None => broken = true,
            }
        }
        if broken {
            let (n, v) = error("invalidResultReference");
            answers.push((n, v, id));
            continue;
        }
        for (name, value) in method(model, &name, &args, &mut created) {
            answers.push((name, value, id.clone()));
        }
    }
    json!({
        "methodResponses": answers.into_iter().map(|(n, v, i)| json!([n, v, i])).collect::<Vec<_>>(),
        "sessionState": "s1",
    })
}

fn ids_of(args: &Value, name: &str) -> Option<Vec<String>> {
    args.get(name)?.as_array().map(|ids| {
        ids.iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    })
}

fn resolve(id: &str, created: &HashMap<String, String>) -> String {
    match id.strip_prefix('#') {
        Some(creation) => created.get(creation).cloned().unwrap_or_default(),
        None => id.to_string(),
    }
}

/// The ids an `Email/query` finds, all of them, in its order.
fn query_ids(model: &Model, args: &Value) -> Vec<String> {
    let filter = args.get("filter").cloned().unwrap_or(json!({}));
    let mut mails: Vec<&Mail> = model
        .emails
        .values()
        .filter(|m| matches(m, &filter))
        .collect();
    mails.sort_by(|a, b| b.received.cmp(&a.received).then(b.id.cmp(&a.id)));
    if args["collapseThreads"].as_bool() == Some(true) {
        let mut seen = BTreeSet::new();
        mails.retain(|m| seen.insert(m.thread.clone()));
    }
    mails.into_iter().map(|m| m.id.clone()).collect()
}

/// A query's results at a state, by what it asked for.
fn query_key(state: &str, args: &Value) -> String {
    format!(
        "{state}|{}|{}|{}",
        args["filter"], args["sort"], args["collapseThreads"]
    )
}

/// The words of a filter's `text` conditions.
fn text_of(filter: &Value) -> String {
    let mut words = filter["text"].as_str().unwrap_or_default().to_string();
    for condition in filter["conditions"].as_array().into_iter().flatten() {
        let more = text_of(condition);
        if !more.is_empty() {
            if !words.is_empty() {
                words.push(' ');
            }
            words.push_str(&more);
        }
    }
    words
}

fn email_json(mail: &Mail, properties: &[String]) -> Value {
    let headers = crate::mime::headers(&mail.raw);
    let person = |p: &crate::mail::Person| json!({ "name": p.name, "email": p.address });
    let mut out = Map::new();
    for property in properties {
        let value = match property.as_str() {
            "id" => json!(mail.id),
            "threadId" => json!(mail.thread),
            "blobId" => json!(mail.blob),
            "mailboxIds" => Value::Object(
                mail.mailboxes
                    .iter()
                    .map(|m| (m.clone(), json!(true)))
                    .collect(),
            ),
            "keywords" => Value::Object(
                mail.keywords
                    .iter()
                    .map(|k| (k.clone(), json!(true)))
                    .collect(),
            ),
            "receivedAt" => json!(time(mail.received)),
            "sentAt" => json!(headers.as_ref().map(|h| time(h.timestamp_ms / 1000))),
            "from" => json!(headers.as_ref().map(|h| vec![person(&h.from)])),
            "to" => json!(
                headers
                    .as_ref()
                    .map(|h| h.to.iter().map(person).collect::<Vec<_>>())
            ),
            "cc" => json!(
                headers
                    .as_ref()
                    .map(|h| h.cc.iter().map(person).collect::<Vec<_>>())
            ),
            "subject" => json!(headers.as_ref().map(|h| h.subject.clone())),
            "preview" => json!(crate::mime::snippet(&mail.raw)),
            "size" => json!(mail.raw.len()),
            "hasAttachment" => json!(
                String::from_utf8_lossy(&mail.raw)
                    .to_ascii_lowercase()
                    .contains("content-disposition: attachment")
            ),
            "messageId" => {
                let id = mail
                    .message_id
                    .trim_start_matches('<')
                    .trim_end_matches('>');
                if id.is_empty() {
                    Value::Null
                } else {
                    json!([id])
                }
            }
            "header:Authentication-Results:asText:all" => {
                json!(
                    headers
                        .as_ref()
                        .map(|h| h.authentication.clone())
                        .unwrap_or_default()
                )
            }
            _ => continue,
        };
        out.insert(property.clone(), value);
    }
    Value::Object(out)
}

fn matches(mail: &Mail, filter: &Value) -> bool {
    if let Some(operator) = filter.get("operator").and_then(Value::as_str) {
        let conditions = filter["conditions"].as_array().cloned().unwrap_or_default();
        let each = conditions.iter().map(|c| matches(mail, c));
        return match operator {
            "AND" => each.collect::<Vec<_>>().into_iter().all(|b| b),
            "OR" => each.collect::<Vec<_>>().into_iter().any(|b| b),
            _ => !each.collect::<Vec<_>>().into_iter().any(|b| b),
        };
    }
    let text = String::from_utf8_lossy(&mail.raw).to_lowercase();
    let headers = crate::mime::headers(&mail.raw);
    let field = |name: &str| -> String {
        headers
            .as_ref()
            .map(|h| match name {
                "from" => format!("{} {}", h.from.name, h.from.address),
                "to" => {
                    h.to.iter()
                        .map(|p| p.address.clone())
                        .collect::<Vec<_>>()
                        .join(" ")
                }
                "cc" => {
                    h.cc.iter()
                        .map(|p| p.address.clone())
                        .collect::<Vec<_>>()
                        .join(" ")
                }
                "subject" => h.subject.clone(),
                _ => String::new(),
            })
            .unwrap_or_default()
            .to_lowercase()
    };
    filter.as_object().is_none_or(|conditions| {
        conditions.iter().all(|(key, value)| {
            let s = value.as_str().unwrap_or_default().to_lowercase();
            match key.as_str() {
                "inMailbox" => mail.mailboxes.contains(value.as_str().unwrap_or_default()),
                "inMailboxOtherThan" => {
                    let out = ids_of(filter, key).unwrap_or_default();
                    mail.mailboxes.iter().any(|m| !out.contains(m))
                }
                "hasKeyword" => mail.keywords.contains(value.as_str().unwrap_or_default()),
                "notKeyword" => !mail.keywords.contains(value.as_str().unwrap_or_default()),
                "text" => text.contains(&s),
                "from" | "to" | "cc" | "subject" => field(key).contains(&s),
                "bcc" => false,
                "hasAttachment" => {
                    text.contains("content-disposition: attachment")
                        == value.as_bool().unwrap_or(false)
                }
                "header" => {
                    let name = value[0].as_str().unwrap_or_default().to_lowercase();
                    let want = value[1].as_str().unwrap_or_default().to_lowercase();
                    text.lines().any(|line| {
                        line.split_once(':').is_some_and(|(n, v)| {
                            n.trim().eq_ignore_ascii_case(&name) && v.trim().contains(&want)
                        })
                    })
                }
                "after" | "before" => {
                    let at =
                        chrono::DateTime::parse_from_rfc3339(value.as_str().unwrap_or_default())
                            .map(|t| t.timestamp())
                            .unwrap_or(0);
                    if key == "after" {
                        mail.received >= at
                    } else {
                        mail.received < at
                    }
                }
                _ => false,
            }
        })
    })
}

/// Applies an `Email/set` patch (or `onSuccessUpdateEmail`'s) to a message.
fn patch(mail: &mut Mail, update: &Value) {
    for (path, value) in update.as_object().into_iter().flatten() {
        if let Some(mailbox) = path.strip_prefix("mailboxIds/") {
            if value.as_bool() == Some(true) {
                mail.mailboxes.insert(mailbox.to_string());
            } else {
                mail.mailboxes.remove(mailbox);
            }
        } else if let Some(keyword) = path.strip_prefix("keywords/") {
            if value.as_bool() == Some(true) {
                mail.keywords.insert(keyword.to_string());
            } else {
                mail.keywords.remove(keyword);
            }
        } else if path == "mailboxIds" {
            mail.mailboxes = value
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, _)| k.clone())
                .collect();
        } else if path == "keywords" {
            mail.keywords = value
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, _)| k.clone())
                .collect();
        }
    }
}

fn method(
    model: &mut Model,
    name: &str,
    args: &Value,
    created: &mut HashMap<String, String>,
) -> Vec<(String, Value)> {
    let one = |value: Value| vec![(name.to_string(), value)];
    if args["accountId"].as_str() != Some(ACCOUNT) {
        let (n, v) = error("accountNotFound");
        return vec![(n, v)];
    }
    let email_state = |m: &Model| format!("e{}", m.email_state);
    match name {
        "Mailbox/get" => {
            let all: Vec<Value> = model
                .mailboxes
                .iter()
                .filter(|b| ids_of(args, "ids").is_none_or(|ids| ids.contains(&b.id)))
                .map(|b| {
                    let mails: Vec<&Mail> = model.emails.values().filter(|m| m.mailboxes.contains(&b.id)).collect();
                    let threads: BTreeSet<&str> = mails.iter().map(|m| m.thread.as_str()).collect();
                    let unread: BTreeSet<&str> = mails
                        .iter()
                        .filter(|m| !m.keywords.contains("$seen"))
                        .map(|m| m.thread.as_str())
                        .collect();
                    json!({ "id": b.id, "name": b.name, "parentId": b.parent, "role": b.role,
                        "sortOrder": 0, "totalThreads": threads.len(), "unreadThreads": unread.len(),
                        "totalEmails": mails.len() })
                })
                .collect();
            one(
                json!({ "accountId": ACCOUNT, "state": format!("m{}", model.mailbox_state), "list": all, "notFound": [] }),
            )
        }
        "Mailbox/set" => {
            let mut out = json!({ "accountId": ACCOUNT, "created": {}, "updated": {}, "destroyed": [],
                "notCreated": {}, "notUpdated": {}, "notDestroyed": {} });
            for (creation, spec) in args["create"].as_object().cloned().unwrap_or_default() {
                let id = model.new_id("L");
                created.insert(creation.clone(), id.clone());
                model.mailboxes.push(Box_ {
                    id: id.clone(),
                    name: spec["name"].as_str().unwrap_or_default().to_string(),
                    parent: spec["parentId"].as_str().map(|p| resolve(p, created)),
                    role: spec["role"].as_str().map(str::to_string),
                });
                out["created"][&creation] = json!({ "id": id });
            }
            for (id, spec) in args["update"].as_object().cloned().unwrap_or_default() {
                let found = model.mailboxes.iter_mut().find(|b| b.id == id);
                match found {
                    Some(mailbox) => {
                        if let Some(name) = spec["name"].as_str() {
                            mailbox.name = name.to_string();
                        }
                        if spec.get("parentId").is_some() {
                            mailbox.parent = spec["parentId"].as_str().map(|p| resolve(p, created));
                        }
                        out["updated"][&id] = Value::Null;
                    }
                    None => out["notUpdated"][&id] = json!({ "type": "notFound" }),
                }
            }
            for id in ids_of(args, "destroy").unwrap_or_default() {
                if model
                    .mailboxes
                    .iter()
                    .any(|b| b.parent.as_deref() == Some(id.as_str()))
                {
                    out["notDestroyed"][&id] = json!({ "type": "mailboxHasChild" });
                    continue;
                }
                let holding: Vec<String> = model
                    .emails
                    .values()
                    .filter(|m| m.mailboxes.contains(&id))
                    .map(|m| m.id.clone())
                    .collect();
                if !holding.is_empty() && args["onDestroyRemoveEmails"].as_bool() != Some(true) {
                    out["notDestroyed"][&id] = json!({ "type": "mailboxHasEmail" });
                    continue;
                }
                for email in holding {
                    let mail = model.emails.get_mut(&email).unwrap();
                    mail.mailboxes.remove(&id);
                    if mail.mailboxes.is_empty() {
                        model.emails.remove(&email);
                        model.changed(&email, "destroyed");
                    } else {
                        model.changed(&email, "updated");
                    }
                }
                model.mailboxes.retain(|b| b.id != id);
                out["destroyed"].as_array_mut().unwrap().push(json!(id));
            }
            model.mailbox_state += 1;
            one(out)
        }
        "Email/get" => {
            let ids = ids_of(args, "ids").unwrap_or_default();
            if ids.len() as u64 > model.max_get {
                let (n, v) = error("requestTooLarge");
                return vec![(n, v)];
            }
            let properties: Vec<String> =
                ids_of(args, "properties").unwrap_or_else(|| vec!["id".into()]);
            let mut list = Vec::new();
            let mut not_found = Vec::new();
            for id in ids {
                match model.emails.get(&id) {
                    Some(mail) => {
                        let mut item = email_json(mail, &properties);
                        if let Some(fields) = model.body_parts.get(&id) {
                            for name in &properties {
                                if let Some(value) = fields.get(name) {
                                    item[name] = value.clone();
                                }
                            }
                        }
                        list.push(item);
                    }
                    None => not_found.push(id),
                }
            }
            one(
                json!({ "accountId": ACCOUNT, "state": email_state(model), "list": list, "notFound": not_found }),
            )
        }
        "Email/query" => {
            let mails = query_ids(model, args);
            let total = mails.len();
            let position = if let Some(anchor) = args["anchor"].as_str() {
                let Some(index) = mails.iter().position(|m| m == anchor) else {
                    let (name, value) = error("anchorNotFound");
                    return vec![(name, value)];
                };
                let offset = args["anchorOffset"].as_i64().unwrap_or(0);
                (index as i64).saturating_add(offset).max(0) as usize
            } else {
                args["position"].as_u64().unwrap_or(0) as usize
            };
            let limit = args["limit"].as_u64().map_or(usize::MAX, |l| l as usize);
            let ids: Vec<String> = mails.iter().skip(position).take(limit).cloned().collect();
            let state = email_state(model);
            let can = !model.no_query_changes;
            if can {
                model.query_snapshots.insert(query_key(&state, args), mails);
            }
            let mut out = json!({ "accountId": ACCOUNT, "queryState": state, "ids": ids,
                "position": position, "canCalculateChanges": can });
            if args["calculateTotal"].as_bool() == Some(true) {
                out["total"] = json!(total);
            }
            one(out)
        }
        // RFC 8620 5.6. Changes are always reported in full (`upToId` is a hint the
        // server may ignore, and must when the filter is on mutable properties).
        "Email/queryChanges" => {
            let since = args["sinceQueryState"].as_str().unwrap_or_default();
            let Some(old) = model.query_snapshots.get(&query_key(since, args)).cloned() else {
                let (n, v) = error("cannotCalculateChanges");
                return vec![(n, v)];
            };
            let now = query_ids(model, args);
            // Kept: an order-preserving common subsequence; everything else moved.
            let mut kept = BTreeSet::new();
            let mut last: Option<usize> = None;
            for id in &now {
                if let Some(at) = old.iter().position(|o| o == id)
                    && last.is_none_or(|l| at > l)
                {
                    kept.insert(id.clone());
                    last = Some(at);
                }
            }
            let removed: Vec<&String> = old.iter().filter(|id| !kept.contains(*id)).collect();
            let added: Vec<Value> = now
                .iter()
                .enumerate()
                .filter(|(_, id)| !kept.contains(*id))
                .map(|(index, id)| json!({ "id": id, "index": index }))
                .collect();
            let most = args["maxChanges"].as_u64().unwrap_or(u64::MAX) as usize;
            if removed.len() + added.len() > most {
                let (n, v) = error("tooManyChanges");
                return vec![(n, v)];
            }
            let state = email_state(model);
            let mut out = json!({ "accountId": ACCOUNT, "oldQueryState": since,
                "newQueryState": state, "removed": removed, "added": added });
            if args["calculateTotal"].as_bool() == Some(true) {
                out["total"] = json!(now.len());
            }
            model.query_snapshots.insert(query_key(&state, args), now);
            one(out)
        }
        // RFC 8621 5: a highlighted preview for a text search, the matched words marked.
        "SearchSnippet/get" => {
            let words = text_of(&args["filter"]);
            let list: Vec<Value> = ids_of(args, "emailIds")
                .unwrap_or_default()
                .into_iter()
                .filter_map(|id| {
                    let mail = model.emails.get(&id)?;
                    let preview = (!words.is_empty()).then(|| {
                        format!("<mark>{}</mark> {}", words, crate::mime::snippet(&mail.raw))
                    });
                    Some(json!({ "emailId": id, "subject": Value::Null, "preview": preview }))
                })
                .collect();
            one(json!({ "accountId": ACCOUNT, "list": list, "notFound": [] }))
        }
        "Email/set" => {
            let mut out = json!({ "accountId": ACCOUNT, "oldState": email_state(model), "updated": {},
                "destroyed": [], "notUpdated": {}, "notDestroyed": {} });
            let updates = args["update"].as_object().cloned().unwrap_or_default();
            if updates.len() as u64 > model.max_set {
                let (n, v) = error("requestTooLarge");
                return vec![(n, v)];
            }
            for (id, update) in updates {
                if let Some(kind) = model.refuse_update.get(&id) {
                    out["notUpdated"][&id] = json!({ "type": kind, "description": "Not today" });
                    continue;
                }
                match model.emails.get_mut(&id) {
                    Some(mail) => {
                        patch(mail, &update);
                        model.changed(&id, "updated");
                        out["updated"][&id] = Value::Null;
                    }
                    None => out["notUpdated"][&id] = json!({ "type": "notFound" }),
                }
            }
            for id in ids_of(args, "destroy").unwrap_or_default() {
                if model.emails.remove(&id).is_some() {
                    model.changed(&id, "destroyed");
                    out["destroyed"].as_array_mut().unwrap().push(json!(id));
                } else {
                    out["notDestroyed"][&id] = json!({ "type": "notFound" });
                }
            }
            model.mailbox_state += 1;
            out["newState"] = json!(email_state(model));
            one(out)
        }
        "Email/changes" => {
            let since: u64 = args["sinceState"]
                .as_str()
                .and_then(|s| s.strip_prefix('e'))
                .and_then(|s| s.parse().ok())
                .unwrap_or(u64::MAX);
            if since < model.floor || since > model.email_state {
                let (n, v) = error("cannotCalculateChanges");
                return vec![(n, v)];
            }
            let most = args["maxChanges"].as_u64().unwrap_or(500) as usize;
            let mut seen: Vec<String> = Vec::new();
            let mut upto = since;
            let mut more = false;
            for (state, id, _) in model.log.iter().filter(|(s, _, _)| *s > since) {
                if !seen.contains(id) {
                    if seen.len() == most {
                        more = true;
                        break;
                    }
                    seen.push(id.clone());
                }
                upto = *state;
            }
            let (mut created_ids, mut updated, mut destroyed) =
                (Vec::new(), Vec::new(), Vec::new());
            for id in seen {
                let kinds: Vec<&str> = model
                    .log
                    .iter()
                    .filter(|(s, i, _)| *s > since && *s <= upto && *i == id)
                    .map(|(_, _, k)| *k)
                    .collect();
                let made = kinds.contains(&"created");
                let gone = kinds.contains(&"destroyed");
                match (made, gone) {
                    (true, true) => {}
                    (_, true) => destroyed.push(id),
                    (true, false) => created_ids.push(id),
                    (false, false) => updated.push(id),
                }
            }
            one(
                json!({ "accountId": ACCOUNT, "oldState": format!("e{since}"),
                "newState": format!("e{upto}"), "hasMoreChanges": more,
                "created": created_ids, "updated": updated, "destroyed": destroyed }),
            )
        }
        "Email/import" => {
            let mut out = json!({
                "accountId": ACCOUNT, "created": {}, "notCreated": {}, "updated": {}, "notUpdated": {}
            });
            for (creation, spec) in args["emails"].as_object().cloned().unwrap_or_default() {
                let blob = spec["blobId"].as_str().unwrap_or_default().to_string();
                if !model.blobs.contains_key(&blob) {
                    out["notCreated"][&creation] = json!({ "type": "blobNotFound" });
                    continue;
                }
                let mailboxes: Vec<String> = spec["mailboxIds"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, _)| k.clone())
                    .collect();
                let keywords: Vec<String> = spec["keywords"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, _)| k.clone())
                    .collect();
                let keywords: Vec<&str> = keywords.iter().map(String::as_str).collect();
                let received = 2_000_000_000 + model.next as i64;
                let id = model.import(&blob, &mailboxes, &keywords, received);
                created.insert(creation.clone(), id.clone());
                let thread = model.emails[&id].thread.clone();
                out["created"][&creation] = json!({ "id": id, "blobId": blob, "threadId": thread });
            }
            one(out)
        }
        "Thread/get" => {
            let mut list = Vec::new();
            let mut not_found = Vec::new();
            for id in ids_of(args, "ids").unwrap_or_default() {
                let emails = model.thread_ids(&id);
                if emails.is_empty() {
                    not_found.push(id);
                } else {
                    list.push(json!({ "id": id, "emailIds": emails }));
                }
            }
            one(
                json!({ "accountId": ACCOUNT, "state": email_state(model), "list": list, "notFound": not_found }),
            )
        }
        "Identity/get" => {
            let list: Vec<Value> = model
                .identities
                .iter()
                .map(|(id, name, email)| json!({ "id": id, "name": name, "email": email, "mayDelete": false }))
                .collect();
            one(json!({ "accountId": ACCOUNT, "state": "i1", "list": list, "notFound": [] }))
        }
        "EmailSubmission/set" => {
            let mut out = json!({ "accountId": ACCOUNT, "created": {}, "notCreated": {} });
            let mut updates = Vec::new();
            for (creation, spec) in args["create"].as_object().cloned().unwrap_or_default() {
                let email = resolve(spec["emailId"].as_str().unwrap_or_default(), created);
                let identity = spec["identityId"].as_str().unwrap_or_default();
                if !model.emails.contains_key(&email) {
                    out["notCreated"][&creation] =
                        json!({ "type": "invalidProperties", "description": "no such email" });
                    continue;
                }
                if !model.identities.iter().any(|(id, _, _)| id == identity) {
                    out["notCreated"][&creation] =
                        json!({ "type": "forbiddenFrom", "description": "not an identity" });
                    continue;
                }
                if spec["envelope"]["rcptTo"]
                    .as_array()
                    .is_none_or(|r| r.is_empty())
                {
                    out["notCreated"][&creation] = json!({ "type": "noRecipients" });
                    continue;
                }
                let id = model.new_id("S");
                created.insert(creation.clone(), id.clone());
                // FUTURERELEASE (RFC 4865): held, and cancellable, until released.
                let held = spec["envelope"]["mailFrom"]["parameters"]
                    .get("HOLDFOR")
                    .or_else(|| spec["envelope"]["mailFrom"]["parameters"].get("HOLDUNTIL"))
                    .is_some();
                let undo = if held { "pending" } else { "final" };
                model
                    .submissions
                    .push(json!({ "id": id, "emailId": email, "spec": spec, "undoStatus": undo }));
                out["created"][&creation] = json!({ "id": id, "undoStatus": undo });
                if let Some(update) = args["onSuccessUpdateEmail"].get(format!("#{creation}")) {
                    updates.push((email, update.clone()));
                }
            }
            // Only cancelling a held submission is possible (RFC 8621 7.5).
            for (id, change) in args["update"].as_object().cloned().unwrap_or_default() {
                let Some(held) = model.submissions.iter_mut().find(|s| s["id"] == id) else {
                    out["notUpdated"][&id] = json!({ "type": "notFound" });
                    continue;
                };
                if change["undoStatus"] == "canceled" && held["undoStatus"] == "pending" {
                    held["undoStatus"] = json!("canceled");
                    out["updated"][&id] = Value::Null;
                } else {
                    out["notUpdated"][&id] = json!({ "type": "cannotUnsend" });
                }
            }
            let mut answers = one(out);
            if !updates.is_empty() {
                let mut set = json!({ "accountId": ACCOUNT, "updated": {} });
                for (email, update) in updates {
                    if let Some(mail) = model.emails.get_mut(&email) {
                        patch(mail, &update);
                        model.changed(&email, "updated");
                        set["updated"][&email] = Value::Null;
                    }
                }
                answers.push(("Email/set".into(), set));
            }
            answers
        }
        "EmailSubmission/get" => {
            let mut list = Vec::new();
            let mut not_found = Vec::new();
            for id in args["ids"].as_array().cloned().unwrap_or_default() {
                let Some(held) = model.submissions.iter().find(|s| s["id"] == id) else {
                    not_found.push(id);
                    continue;
                };
                let delivery = held.get("deliveryStatus").cloned().unwrap_or_else(|| {
                    let delivered = if held["undoStatus"] == "final" {
                        "yes"
                    } else {
                        "queued"
                    };
                    let mut each = Map::new();
                    for rcpt in held["spec"]["envelope"]["rcptTo"]
                        .as_array()
                        .into_iter()
                        .flatten()
                    {
                        if let Some(email) = rcpt["email"].as_str() {
                            each.insert(
                                email.into(),
                                json!({
                                    "delivered": delivered, "displayed": "unknown",
                                    "smtpReply": "250 2.1.5 Queued"
                                }),
                            );
                        }
                    }
                    Value::Object(each)
                });
                list.push(json!({
                    "id": held["id"], "emailId": held["emailId"],
                    "undoStatus": held["undoStatus"], "deliveryStatus": delivery
                }));
            }
            one(json!({ "accountId": ACCOUNT, "state": "s1", "list": list, "notFound": not_found }))
        }
        "EmailSubmission/query" => {
            let wanted: Vec<Value> = args["filter"]["emailIds"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let ids: Vec<Value> = model
                .submissions
                .iter()
                .filter(|s| wanted.is_empty() || wanted.contains(&s["emailId"]))
                .map(|s| s["id"].clone())
                .collect();
            one(json!({ "accountId": ACCOUNT, "queryState": "s1", "ids": ids, "position": 0 }))
        }
        _ => {
            let (n, v) = error("unknownMethod");
            vec![(n, v)]
        }
    }
}
