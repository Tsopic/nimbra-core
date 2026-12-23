//! Mail over JMAP (RFC 8620, the core, and RFC 8621, mail), for accounts whose provider
//! speaks it: Fastmail first. It gives the app the same model Gmail does.
//!
//! - Mailboxes with a role are the system labels: inbox INBOX, sent SENT, drafts DRAFT,
//!   trash TRASH, junk SPAM, archive ARCHIVE. Every mailbox without a role is a label of its
//!   own; other roles (scheduled, ...) are not shown (`mapping.rs`). A message's
//!   `mailboxIds` is a set, so a label is added and taken off as on Gmail, and taking the
//!   last one off files it in Archive. `$seen` and `$flagged` are UNREAD and STARRED.
//! - Threads are the server's (`threadId`). A mailbox is `Email/query` collapsed to threads,
//!   newest first, a page at a time (`list.rs`).
//! - The change feed is `Email/changes`: the point is the server's state string. What a
//!   message that is gone was in comes from the threads learnt as mail is read, kept in the
//!   account's encrypted store (`sync.rs`, the "jmap-index" record).
//! - A message is read raw (its blob) and parsed by `mime.rs`, as over IMAP, so the checks
//!   of what it says (its sender's authenticity, its links and images) are the same.
//! - New mail: the server's event stream wakes the app (`events.rs`).
//! - Sending: the message is built here as for SMTP, uploaded, put in Drafts and submitted
//!   in one request, which files it in Sent once it is accepted (`send.rs`).
//!
//! Security notes:
//! - The API token is kept in the keychain and sent only in the Authorization header, over
//!   HTTPS, to the session URL and to the URLs that session gave (API, upload, download,
//!   events). Those may be on other hosts (Fastmail downloads from its own content domain),
//!   so the rule is HTTPS for every one of them, and exactly those URLs. No redirect is
//!   followed with the token, but finding the session at `.well-known/jmap` (`discover.rs`):
//!   at most three, each HTTPS. The token is never logged nor put in an error.
//! - Ids handed back by the app are checked to be JMAP ids (RFC 8620 1.2) before they go
//!   into a request; ids put into a URL are percent-encoded.
//! - What the server answers is read with a cap on its size, and its text is cut to plain
//!   characters before it is shown.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::mail::{
    Change, Changes, Draft, Label, MayHaveArrived, Message, Met, Offline, Outgoing, Person,
    Provider, SavedDraft, SearchCount, SignedOut, Summary, View,
};
use crate::store::Store;

mod discover;
mod events;
mod list;
mod mapping;
mod read;
mod scheduler;
mod send;
mod shared;
mod sync;
mod websocket;
mod write;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

pub use discover::{
    Discovered, check_login, check_password_login, check_password_or_token, discover, foreign_host,
    is_fastmail_address,
};

const KEYCHAIN_SERVICE: &str = "nimbra";
const KEYCHAIN_USER: &str = "jmap-token";

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const SUBMISSION: &str = "urn:ietf:params:jmap:submission";

/// How long one API request may take.
const TIMEOUT: Duration = Duration::from_secs(30);
/// How long an upload may take (a message with its attachments).
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(180);
/// The largest session read.
const MAX_SESSION_BYTES: u64 = 1024 * 1024;
/// The largest API answer read.
const MAX_ANSWER_BYTES: u64 = 64 * 1024 * 1024;
/// The largest message read (its raw blob, with its attachments).
const MAX_BLOB_BYTES: u64 = 128 * 1024 * 1024;
/// The longest API token taken.
const MAX_TOKEN: usize = 4096;
/// The longest password taken.
const MAX_PASSWORD: usize = 1024;

/// Where a JMAP account is: its session, and the name it signs in with. Kept in the
/// settings (`AccountRef::jmap`); its API token or password is in the keychain
/// (`store_token`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    /// The session resource (RFC 8620 2), HTTPS, as discovery found it
    /// (`https://api.fastmail.com/jmap/session`).
    pub session_url: String,
    /// The session's `username`, usually the address.
    #[serde(default)]
    pub username: String,
    /// The name it signs in with a password (HTTP Basic, as Stalwart and most servers
    /// other than Fastmail take); `None`: an API token (Bearer), as Fastmail's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
}

impl Server {
    /// Whether the account signs in with a password (else an API token).
    pub fn uses_password(&self) -> bool {
        self.login.is_some()
    }

    /// The `Authorization` header for the secret kept for it (its token or password).
    pub(crate) fn authorization(&self, secret: &str) -> String {
        use base64::Engine as _;
        match &self.login {
            None => format!("Bearer {secret}"),
            Some(login) => format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{login}:{secret}"))
            ),
        }
    }

    /// The server is Fastmail's (its session is Fastmail's own), so the apps can name it.
    pub fn is_fastmail(&self) -> bool {
        self.session_url == discover::FASTMAIL_SESSION
    }
}

// ------------------------------------------------------------------ the token or password

fn keychain(account: &str) -> Result<keyring_core::Entry> {
    if account.is_empty() || !crate::mail::is_account_id(account) {
        bail!("unexpected account id");
    }
    crate::secret_store::entry(KEYCHAIN_SERVICE, &format!("{KEYCHAIN_USER}-{account}"))
        .context("opening the system keychain")
}

/// The account's saved API token or password: `None` when there is none. A keychain that cannot be
/// read (denied, locked) is an error, which is not the same as having none. Blocking
/// (Keychain).
pub fn stored_token(account: &str) -> Result<Option<String>> {
    match keychain(account)?.get_password() {
        Ok(token) => Ok(Some(token)),
        Err(keyring_core::Error::NoEntry) => Ok(None),
        Err(error) => Err(error).context("reading the token from the system keychain"),
    }
}

/// Keeps the account's API token or password in the keychain. Blocking (Keychain).
pub fn store_token(account: &str, token: &str) -> Result<()> {
    keychain(account)?
        .set_password(token)
        .context("saving the token to the system keychain")
}

/// Deletes the account's API token or password from the keychain, if there is one.
/// Blocking (Keychain).
pub fn forget_token(account: &str) {
    if let Ok(entry) = keychain(account) {
        let _ = entry.delete_credential();
    }
}

/// A token as typed or pasted: trimmed, and refused when empty, too long, or with anything
/// in it that could not go in a header.
pub fn clean_token(token: &str) -> Result<String> {
    let token = token.trim();
    if token.is_empty() {
        bail!("The token is empty.");
    }
    if token.len() > MAX_TOKEN || !token.chars().all(|c| c.is_ascii_graphic()) {
        bail!("That is not an API token.");
    }
    Ok(token.to_string())
}

/// A password as typed: kept as it is (spaces count), refused when empty, too long, or with
/// a control character in it.
pub fn clean_password(password: &str) -> Result<String> {
    if password.is_empty() {
        bail!("The password is empty.");
    }
    if password.len() > MAX_PASSWORD || password.chars().any(char::is_control) {
        bail!("That password cannot be used.");
    }
    Ok(password.to_string())
}

/// A login name for a password: trimmed, and refused when empty, too long, or with a colon
/// or control character (it goes before the password in one header, RFC 7617).
pub fn clean_login(login: &str) -> Result<String> {
    let login = login.trim();
    if login.is_empty()
        || login.len() > 320
        || login.contains(':')
        || login.chars().any(char::is_control)
    {
        bail!("That is not a user name the server can take.");
    }
    Ok(login.to_string())
}

// ------------------------------------------------------------------ the session

/// What the server said it allows at once (RFC 8620 2, `urn:ietf:params:jmap:core`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// API requests the account may have out at once (`maxConcurrentRequests`), from 1 to
    /// 4: shared by every client of the account (`scheduler`). Downloads are not counted.
    pub(crate) concurrent: usize,
    pub(crate) get: usize,
    pub(crate) set: usize,
    pub(crate) calls: usize,
    pub(crate) request_bytes: usize,
    pub(crate) upload_bytes: u64,
}

/// The session (RFC 8620 2): where the account's mail is, and what the server allows.
#[derive(Clone, Debug)]
pub(crate) struct Session {
    pub(crate) api_url: String,
    pub(crate) download_url: String,
    pub(crate) upload_url: String,
    pub(crate) event_source_url: Option<String>,
    pub(crate) web_socket_url: Option<String>,
    /// The mail account (`primaryAccounts`).
    pub(crate) account_id: String,
    pub(crate) username: String,
    pub(crate) state: String,
    pub(crate) limits: Limits,
    /// How many mailboxes a message may be in (`maxMailboxesPerEmail`); `None` for no limit.
    pub(crate) max_mailboxes: Option<u64>,
    /// The token may send (`urn:ietf:params:jmap:submission`).
    pub(crate) can_send: bool,
    /// The mail accounts the sign-in can open beside its own (`shared::Account`).
    pub(crate) shared: Vec<shared::Account>,
}

/// Whether `id` is a JMAP id (RFC 8620 1.2): 1 to 255 of `A-Za-z0-9_-`.
pub(crate) fn is_id(id: &str) -> bool {
    is_word(id, b"-_")
}

/// Whether `id` can be a blob's id: a JMAP id (`is_id`) that may also hold `~`. Mailflare
/// makes them a kind, a tilde and an id (`msg~…`, `att~…`, `up~…`). A blob's id goes
/// into the download URL, where `~` is unreserved (RFC 3986 2.3) and `expand` leaves it as
/// it is; `.` stays out, so an id can never be a `.` or `..` step in that URL's path.
pub(crate) fn is_blob_id(id: &str) -> bool {
    is_word(id, b"-_~")
}

/// Whether `id` can be a mailbox's id: a JMAP id (`is_id`) that may also hold `~`, as
/// Mailflare's do (`<box>~inbox`, `<box>~f~<folder>`). It goes into JSON and into label
/// ids, never into a URL.
pub(crate) fn is_mailbox_id(id: &str) -> bool {
    is_word(id, b"-_~")
}

/// Whether `id` can be an identity's id: as a thread's (`is_thread_id`), printable ASCII
/// without spaces. Mailflare's are a box and an address (`<box>~ana@example.com`). It
/// only goes into JSON (`EmailSubmission/set`'s `identityId`).
pub(crate) fn is_identity_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 255 && id.bytes().all(|b| b.is_ascii_graphic())
}

/// 1 to 255 ASCII letters, digits and these characters.
fn is_word(id: &str, also: &[u8]) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || also.contains(&b))
}

/// Whether `id` can be a thread's id: 1 to 255 printable ASCII characters, no spaces. A
/// thread's id only ever travels inside JSON and the mail database (never in a URL, a file
/// name or a store record's name), and not every server keeps to `is_id` for it: Mailflare
/// makes it the first message's Message-ID (`abc.123@example.com`). Everything else keeps
/// to `is_id`.
pub(crate) fn is_thread_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id.bytes().all(|b| b.is_ascii_graphic())
        // Not to be taken for a message row's (`mail::is_message_row`).
        && !crate::mail::is_message_row(id)
}

/// Refuses an id handed back that is not a JMAP id.
pub(crate) fn checked(id: &str, what: &str) -> Result<()> {
    require(is_id(id), what)
}

/// Refuses a thread's id that is not one (`is_thread_id`).
pub(crate) fn checked_thread(id: &str) -> Result<()> {
    require(is_thread_id(id), "thread")
}

fn require(valid: bool, what: &str) -> Result<()> {
    if valid {
        Ok(())
    } else {
        bail!("unexpected {what} id")
    }
}

/// A URL the session gave, with its placeholders (`{accountId}`) filled in with a plain
/// word: it must be an HTTPS URL with a host, and no user name or password in it.
fn https_only(template: &str) -> Result<()> {
    let mut filled = String::with_capacity(template.len());
    let mut inside = false;
    for c in template.chars() {
        match c {
            '{' => inside = true,
            '}' if inside => {
                inside = false;
                filled.push('x');
            }
            _ if !inside => filled.push(c),
            _ => {}
        }
    }
    let url = url::Url::parse(&filled)
        .map_err(|_| anyhow!("The server gave a URL Nimbra cannot use."))?;
    if url.scheme() != "https"
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        bail!("The server gave a URL that is not HTTPS, so Nimbra does not use it.");
    }
    Ok(())
}

/// A URL template (RFC 6570, level 1, as RFC 8620 uses it) with each `{name}` replaced by its
/// value, percent-encoded but for unreserved characters.
pub(crate) fn expand(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = template.to_string();
    for (name, value) in values {
        let encoded: String = value
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        out = out.replace(&format!("{{{name}}}"), &encoded);
    }
    out
}

/// A number the session gave, or `fallback` when it gave none (or nonsense).
fn limit(capability: &Value, name: &str, fallback: u64) -> u64 {
    capability
        .get(name)
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .unwrap_or(fallback)
}

/// The session from the server's answer. Refused when it has no mail account, or gives a
/// URL that is not HTTPS.
pub(crate) fn parse_session(value: &Value) -> Result<Session> {
    let capabilities = value
        .get("capabilities")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("That is not a JMAP server."))?;
    let core = capabilities
        .get(CORE)
        .ok_or_else(|| anyhow!("That is not a JMAP server."))?;
    if !capabilities.contains_key(MAIL) {
        bail!("That JMAP server has no mail, or the token does not allow reading it.");
    }
    let account_id = value
        .pointer(&format!(
            "/primaryAccounts/{}",
            MAIL.replace('~', "~0").replace('/', "~1")
        ))
        .and_then(Value::as_str)
        .filter(|id| is_id(id))
        .ok_or_else(|| anyhow!("That JMAP server has no mail account for this token."))?
        .to_string();
    let url = |name: &str| -> Result<String> {
        let url = value
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("That JMAP server did not say where its {name} is."))?;
        https_only(url)?;
        Ok(url.to_string())
    };
    let event_source_url = match value.get("eventSourceUrl").and_then(Value::as_str) {
        Some(url) => {
            https_only(url)?;
            Some(url.to_string())
        }
        None => None,
    };
    let account = value
        .pointer(&format!("/accounts/{account_id}"))
        .cloned()
        .unwrap_or(Value::Null);
    let mail = account
        .pointer(&format!(
            "/accountCapabilities/{}",
            MAIL.replace('~', "~0").replace('/', "~1")
        ))
        .cloned()
        .unwrap_or(Value::Null);
    let as_usize = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    let api_url = url("apiUrl")?;
    let web_socket_url = capabilities
        .get("urn:ietf:params:jmap:websocket")
        .filter(|ws| ws.get("supportsPush").and_then(Value::as_bool) == Some(true))
        .and_then(|ws| ws.get("url")?.as_str())
        .and_then(|raw| {
            let ws = url::Url::parse(raw).ok()?;
            let api = url::Url::parse(&api_url).ok()?;
            (ws.scheme() == "wss"
                && ws.host() == api.host()
                && ws.port_or_known_default() == api.port_or_known_default()
                && ws.username().is_empty()
                && ws.password().is_none()
                && ws.fragment().is_none())
            .then(|| ws.to_string())
        });
    Ok(Session {
        api_url,
        web_socket_url,
        download_url: url("downloadUrl")?,
        upload_url: url("uploadUrl")?,
        event_source_url,
        username: value
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        state: value
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        limits: Limits {
            concurrent: as_usize(limit(core, "maxConcurrentRequests", 1)).clamp(1, 4),
            get: as_usize(limit(core, "maxObjectsInGet", 500)).min(4096),
            set: as_usize(limit(core, "maxObjectsInSet", 500)).min(4096),
            calls: as_usize(limit(core, "maxCallsInRequest", 16)).min(64),
            request_bytes: as_usize(limit(core, "maxSizeRequest", 10_000_000)),
            upload_bytes: limit(core, "maxSizeUpload", 50_000_000),
        },
        max_mailboxes: mail.get("maxMailboxesPerEmail").and_then(Value::as_u64),
        can_send: capabilities.contains_key(SUBMISSION),
        shared: shared::accounts(value, &account_id),
        account_id,
    })
}

/// Reads at most `most` bytes of an answer; more is an error.
fn read_capped(response: crate::http::Response, most: u64) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    response
        .into_reader()
        .take(most + 1)
        .read_to_end(&mut body)
        .context("reading the server's answer")?;
    if body.len() as u64 > most {
        bail!("The server's answer was too large.");
    }
    Ok(body)
}

/// Fetches the session at `url` with `authorization` (`Server::authorization`), following
/// no redirect. `account` is whose it is, for `SignedOut` (empty while one is being
/// added). Blocking (network).
pub(crate) fn fetch_session(url: &str, authorization: &str, account: &str) -> Result<Session> {
    https_only(url)?;
    let answer = crate::http::direct()
        .get(url)
        .timeout(TIMEOUT)
        .set("Authorization", authorization)
        .set("Accept", "application/json")
        .call();
    read_session(answer.map_err(|error| failed(error, account))?)
}

/// The session a server answered with. Memory only.
fn read_session(response: crate::http::Response) -> Result<Session> {
    let body = read_capped(response, MAX_SESSION_BYTES)?;
    let value: Value =
        serde_json::from_slice(&body).map_err(|_| anyhow!("That is not a JMAP server."))?;
    parse_session(&value)
}

/// What a failed request means: a refused token is `SignedOut` (for `account`), a server
/// that asks to slow down `RateLimited`, a connection that never reached the server
/// `Offline`, and one that may have (it broke later, or the server failed) `Offline` with
/// `MayHaveArrived`, as Gmail's are.
fn failed(error: crate::http::Error, account: &str) -> anyhow::Error {
    match error {
        crate::http::Error::Status(401, _) => SignedOut {
            account: account.to_string(),
        }
        .into(),
        crate::http::Error::Status(429, _) => crate::mail::RateLimited.into(),
        crate::http::Error::Status(404, _) => anyhow!(crate::mail::Answered::gone(
            "That is not on the server any more."
        )),
        crate::http::Error::Status(code, response) => {
            let detail = response
                .into_string()
                .ok()
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                .and_then(|problem| {
                    problem
                        .get("detail")
                        .or_else(|| problem.get("type"))
                        .and_then(Value::as_str)
                        .map(crate::mail::sanitize)
                })
                .unwrap_or_default();
            let refused = anyhow!(Refused(if detail.is_empty() {
                format!("The mail server answered with an error ({code}).")
            } else {
                format!("The mail server answered with an error ({code}): {detail}.")
            }));
            if code >= 500 || code == 408 {
                refused.context(MayHaveArrived)
            } else {
                refused
            }
        }
        crate::http::Error::Transport(transport) if crate::http::never_left(&transport) => {
            Offline.into()
        }
        crate::http::Error::Transport(_) => anyhow::Error::new(Offline).context(MayHaveArrived),
    }
}

/// The server refused a request; its text is shown as it is.
#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// A method the server answered with an error (RFC 8620 3.6.2): its type, and what it said.
#[derive(Debug)]
pub(crate) struct MethodError {
    pub(crate) kind: String,
    pub(crate) description: String,
}

impl std::fmt::Display for MethodError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.description.is_empty() {
            write!(f, "The mail server refused that ({}).", self.kind)
        } else {
            write!(f, "The mail server refused that: {}.", self.description)
        }
    }
}

impl std::error::Error for MethodError {}

fn method_error(args: &Value) -> MethodError {
    let text = |name: &str| {
        args.get(name)
            .and_then(Value::as_str)
            .map(crate::mail::sanitize)
            .unwrap_or_default()
    };
    MethodError {
        kind: text("type"),
        description: text("description"),
    }
}

/// Whether a method was refused for this reason (`MethodError::kind`).
pub(crate) fn refused_for(error: &anyhow::Error, kind: &str) -> bool {
    error
        .downcast_ref::<MethodError>()
        .is_some_and(|e| e.kind == kind)
}

// ------------------------------------------------------------------ requests

/// Method calls sent in one request (RFC 8620 3.3). Each call's id is its place
/// (`c0`, `c1`...), so a later call can take a result of an earlier one (`back`).
#[derive(Default)]
pub(crate) struct Batch {
    calls: Vec<Value>,
}

impl Batch {
    pub(crate) fn new() -> Self {
        Batch::default()
    }

    /// Adds a call; its id.
    pub(crate) fn add(&mut self, name: &str, args: Value) -> String {
        let id = format!("c{}", self.calls.len());
        self.calls.push(json!([name, args, id]));
        id
    }

    fn len(&self) -> usize {
        self.calls.len()
    }

    /// The capabilities its calls use.
    fn using(&self) -> Vec<&'static str> {
        let submits = self.calls.iter().any(|call| {
            call.get(0).and_then(Value::as_str).is_some_and(|name| {
                name.starts_with("EmailSubmission/") || name.starts_with("Identity/")
            })
        });
        if submits {
            vec![CORE, MAIL, SUBMISSION]
        } else {
            vec![CORE, MAIL]
        }
    }
}

/// A result of an earlier call in the same request (RFC 8620 3.7): `path` of the answer
/// `name` gave to the call `call`.
pub(crate) fn back(call: &str, name: &str, path: &str) -> Value {
    json!({ "resultOf": call, "name": name, "path": path })
}

/// The server's answers to a request, by call.
pub(crate) struct Answers(Vec<(String, Value, String)>);

impl Answers {
    /// The answer named `name` to the call `id`. An error the call was answered with is
    /// the error (`MethodError`).
    pub(crate) fn of(&self, id: &str, name: &str) -> Result<&Value> {
        if let Some((_, args, _)) = self.0.iter().find(|(n, _, i)| i == id && n == "error") {
            return Err(method_error(args).into());
        }
        self.0
            .iter()
            .find(|(n, _, i)| i == id && n == name)
            .map(|(_, args, _)| args)
            .ok_or_else(|| anyhow!("The mail server did not answer {name}."))
    }
}

/// One message, as the list and the change feed read it (`Email/get`).
#[derive(Clone, Debug, Default)]
pub(crate) struct Email {
    pub(crate) id: String,
    pub(crate) thread_id: String,
    pub(crate) blob_id: String,
    pub(crate) mailbox_ids: Vec<String>,
    pub(crate) keywords: HashSet<String>,
    pub(crate) received_ms: i64,
    pub(crate) sent_ms: Option<i64>,
    pub(crate) from: Vec<Person>,
    pub(crate) to: Vec<Person>,
    pub(crate) cc: Vec<Person>,
    pub(crate) subject: String,
    pub(crate) preview: String,
    pub(crate) has_attachment: Option<bool>,
    /// Whether one of its `attachments` is a calendar invitation (`Summary::has_invite`,
    /// `mail::is_invite_file`): an `.ics` file, or a nameless calendar (RFC 8621 lists one
    /// beside the text there). `None` when not asked for. `has_attachment` leaves those out.
    pub(crate) has_invite: Option<bool>,
    /// A body that can be read without fetching the files (thread reads only).
    projection: Option<Box<read::Projection>>,
    /// Its `Authentication-Results`, topmost first.
    pub(crate) authentication: Vec<String>,
    /// Its Message-ID, without angle brackets (`messageId`), when asked for and it has one.
    pub(crate) message_id: Option<String>,
    /// What its headers say it is (`sorting::shape`): plain when they were not asked for.
    pub(crate) shape: crate::sorting::Shape,
}

/// What a list row needs of each message.
pub(crate) const ROW: &[&str] = &[
    "id",
    "threadId",
    "blobId",
    "mailboxIds",
    "keywords",
    "receivedAt",
    "sentAt",
    "from",
    "to",
    "cc",
    "subject",
    "preview",
    "hasAttachment",
    "attachments",
    "header:Authentication-Results:asText:all",
    "messageId",
    // What `sorting::shape` reads (raw, null when missing).
    "header:List-Id",
    "header:List-Post",
    "header:List-Unsubscribe",
    "header:List-Unsubscribe-Post",
    "header:List-Help",
    "header:Return-Path",
    "header:Precedence",
    "header:Auto-Submitted",
    "header:X-Auto-Response-Suppress",
    "header:Feedback-ID",
    "header:X-SES-Outgoing",
    "header:X-Mailgun-Sid",
    "header:X-SG-EID",
    "header:X-MC-User",
    "header:X-Mandrill-User",
    "header:X-PM-Message-Id",
    "header:X-SFMC-Stack",
    "header:X-MSFBL",
    "header:X-CSA-Complaints",
    "header:X-MSYS-API",
    "header:X-MarketoID",
    "header:Reply-To",
];

/// `Email/get`'s arguments `args` asking for `properties`, and of the parts they read only
/// what is used: a thread read's `bodyStructure` no blob ids, a row's `attachments` their
/// name and type alone (`Email::has_invite`).
fn email_get(mut args: Value, properties: &[&str]) -> Value {
    args["properties"] = json!(properties);
    if properties.contains(&"bodyStructure") {
        args["bodyProperties"] = json!(["partId", "type", "name", "disposition", "size", "cid"]);
    } else if properties.contains(&"attachments") {
        args["bodyProperties"] = json!(["name", "type"]);
    }
    args
}

/// A time as JMAP writes it (RFC 3339), in milliseconds.
pub(crate) fn time_ms(value: Option<&Value>) -> Option<i64> {
    let text = value?.as_str()?;
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|time| time.timestamp_millis())
}

fn people(value: Option<&Value>) -> Vec<Person> {
    value
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .take(200)
                .filter_map(|one| {
                    let address = one.get("email")?.as_str()?.trim().to_string();
                    let name = one
                        .get("name")
                        .and_then(Value::as_str)
                        .map(crate::mail::clean_header)
                        .unwrap_or_default();
                    Some(Person { name, address })
                })
                .collect()
        })
        .unwrap_or_default()
}

impl Email {
    /// A message from `Email/get`'s list; `None` without a valid id, or with a thread id
    /// asked for that is not one.
    pub(crate) fn from_json(value: &Value) -> Option<Email> {
        let id = value
            .get("id")?
            .as_str()
            .filter(|id| is_id(id))?
            .to_string();
        let text = |name: &str| {
            value
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let set = |name: &str| -> Vec<String> {
            value
                .get(name)
                .and_then(Value::as_object)
                .map(|map| {
                    map.iter()
                        .filter(|(_, on)| on.as_bool() == Some(true))
                        .map(|(key, _)| key.clone())
                        .collect()
                })
                .unwrap_or_default()
        };
        // Empty when not asked for (or null); one that is there must be one.
        let thread_id = match value.get("threadId").and_then(Value::as_str) {
            None => String::new(),
            Some(id) => Some(id).filter(|id| is_thread_id(id))?.to_string(),
        };
        // Each of its `attachments`: whether it is an invitation (`mail::is_invite_file`).
        let invites: Option<Vec<bool>> =
            value
                .get("attachments")
                .and_then(Value::as_array)
                .map(|parts| {
                    parts
                        .iter()
                        .map(|part| {
                            let field = |key| part[key].as_str().unwrap_or_default();
                            crate::mail::is_invite_file(field("name"), field("type"))
                        })
                        .collect()
                });
        Some(Email {
            id,
            thread_id,
            blob_id: text("blobId"),
            mailbox_ids: set("mailboxIds")
                .into_iter()
                .filter(|id| is_mailbox_id(id))
                .collect(),
            keywords: set("keywords")
                .into_iter()
                .map(|k| k.to_ascii_lowercase())
                .collect(),
            received_ms: time_ms(value.get("receivedAt")).unwrap_or(0),
            sent_ms: time_ms(value.get("sentAt")),
            from: people(value.get("from")),
            to: people(value.get("to")),
            cc: people(value.get("cc")),
            subject: crate::mail::one_line(&text("subject")),
            preview: crate::mail::one_line(&text("preview")),
            // Files other than an invitation's calendar (`Summary::has_attachments`).
            has_attachment: value
                .get("hasAttachment")
                .and_then(Value::as_bool)
                .map(|has| {
                    has && !invites
                        .as_ref()
                        .is_some_and(|i| !i.is_empty() && i.iter().all(|&i| i))
                }),
            has_invite: invites.map(|i| i.contains(&true)),
            projection: value
                .get("bodyStructure")
                .and_then(read::Projection::plan)
                .map(Box::new),
            authentication: value
                .get("header:Authentication-Results:asText:all")
                .and_then(Value::as_array)
                .map(|all| {
                    all.iter()
                        .filter_map(Value::as_str)
                        .take(20)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            shape: crate::sorting::shape(
                |name| value.get(format!("header:{name}")).and_then(Value::as_str),
                &value
                    .pointer("/from/0/email")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase(),
                value
                    .get("subject")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            message_id: value
                .get("messageId")
                .and_then(Value::as_array)
                .and_then(|ids| ids.first())
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(str::to_string),
        })
    }

    pub(crate) fn has(&self, keyword: &str) -> bool {
        self.keywords.contains(keyword)
    }

    pub(crate) fn is_in(&self, mailbox: &str) -> bool {
        self.mailbox_ids.iter().any(|id| id == mailbox)
    }

    /// When it shows as sent (`mail::shown_time`).
    pub(crate) fn timestamp_ms(&self) -> i64 {
        crate::mail::shown_time(self.sent_ms, self.received_ms)
    }
}

/// A thread's messages one for each Message-ID, as IMAP and Gmail show them: the copies of
/// one message (mail sent to oneself is two, one in Sent and one in the Inbox, with the
/// same Message-ID) are one message, as each provider's messages are known by it in the
/// app. Each group is a message's copies, the one to read first: the user's own
/// (`Mailboxes::own_copy`) before any other, as a Message-ID proves nothing (whoever got
/// the message can send another with the same one, which must not be read as what the user
/// wrote), then one not in Trash before one in Trash, otherwise in the order they came. One
/// without a Message-ID is its own.
pub(crate) fn by_message<'a>(
    emails: &'a [Email],
    mailboxes: &mapping::Mailboxes,
) -> Vec<Vec<&'a Email>> {
    let mut groups: Vec<Vec<&Email>> = Vec::new();
    for email in emails {
        let same = email.message_id.as_deref().and_then(|id| {
            groups
                .iter_mut()
                .find(|group| group[0].message_id.as_deref() == Some(id))
        });
        match same {
            Some(group) => group.push(email),
            None => groups.push(vec![email]),
        }
    }
    let trash = mailboxes.role_id("trash");
    let trashed = |email: &Email| trash.is_some_and(|trash| email.is_in(trash));
    for group in &mut groups {
        group.sort_by_key(|email| (!mailboxes.own_copy(email), trashed(email)));
    }
    groups
}

/// Where a message is set aside (`mail::Message::bin`): Trash when every mailbox any copy
/// of it is in is Trash, Spam when each is Trash or Junk with Junk among them. `None` when
/// a copy is anywhere else, and in a shared account, whose Trash and Spam are folders of
/// its own (`mail::Bin::of_view`).
pub(crate) fn bin_of(
    copies: &[&Email],
    mailboxes: &mapping::Mailboxes,
) -> Option<crate::mail::Bin> {
    use crate::mail::Bin;
    if mailboxes.shared.is_some() {
        return None;
    }
    let (trash, junk) = (mailboxes.role_id("trash"), mailboxes.role_id("junk"));
    let mut bins = copies
        .iter()
        .flat_map(|copy| copy.mailbox_ids.iter())
        .map(|id| {
            if Some(id.as_str()) == trash {
                Some(Bin::Trash)
            } else if Some(id.as_str()) == junk {
                Some(Bin::Spam)
            } else {
                None
            }
        })
        .peekable();
    bins.peek()?;
    let bins: Vec<Option<Bin>> = bins.collect();
    if bins.contains(&None) {
        None
    } else if bins.contains(&Some(Bin::Spam)) {
        Some(Bin::Spam)
    } else {
        Some(Bin::Trash)
    }
}

/// A failed optional request can fall back to a full read, except when the same
/// problem would affect both paths or the background operation has been paused.
fn reported<T>(found: Result<T>) -> Result<Option<T>> {
    match found {
        Ok(found) => Ok(Some(found)),
        Err(error)
            if crate::mail::retry_later(&error)
                || error
                    .chain()
                    .any(|c| c.is::<crate::mail::SignedOut>() || c.is::<crate::quota::Held>()) =>
        {
            Err(error)
        }
        Err(_) => Ok(None),
    }
}

/// The messages in a `*/get` answer's list.
pub(crate) fn emails_in(answer: &Value) -> Vec<Email> {
    answer
        .get("list")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Email::from_json).collect())
        .unwrap_or_default()
}

/// The ids in a list of an answer (`ids`, `notFound`, `destroyed`...), valid ones only.
pub(crate) fn ids_in(answer: &Value, name: &str) -> Vec<String> {
    answer
        .get(name)
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .filter_map(Value::as_str)
                .filter(|id| is_id(id))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Gone, as the app tells it (`mail::is_gone`).
pub(crate) fn gone(what: &str) -> anyhow::Error {
    anyhow!(crate::mail::Answered::gone(format!(
        "That {what} is not here any more."
    )))
}

// ------------------------------------------------------------------ the client

/// How many raw messages are kept in memory (for attachments of a thread just opened), and
/// at most how much of them.
const RAW_KEPT: usize = 40;
const RAW_KEPT_BYTES: usize = 64 * 1024 * 1024;

/// A connection to one JMAP account. Nothing is asked of the server until it is used.
pub struct Client {
    account: String,
    email: String,
    server: Server,
    /// The `Authorization` header, with the API token or password in it. Never logged,
    /// never in an error.
    authorization: String,
    /// Admits API requests within the server's limit, shared with the account's other
    /// clients (`scheduler::Scheduler::for_owner`).
    scheduler: Arc<scheduler::Scheduler>,
    /// Refused tokens or passwords in a row: no request goes until the wait after the last
    /// ends (`authorization`). Shared with the shared accounts' clients, which sign in
    /// with the same.
    refusals: Arc<crate::watching::Refusals>,
    /// Held while the session is fetched, so callers that find none fetch it once. Shared
    /// with the shared accounts' clients, as `session` is.
    loading_session: Arc<Mutex<()>>,
    /// Held while the mailboxes are fetched, so at most one `Mailbox/get` is out at a time
    /// and callers that start together share it.
    loading_mailboxes: Mutex<()>,
    session: Arc<Mutex<Option<Arc<Session>>>>,
    /// The shared account this client reads (`Client::child`); `None` for the account's
    /// own mail.
    scope: Option<shared::Account>,
    /// A client for each shared account the session lists (`Client::shared`).
    children: Mutex<Vec<Arc<Client>>>,
    /// Shared accounts no longer shared, whose ids are gone (`Client::history_since`).
    revoked: Mutex<HashSet<String>>,
    /// Shared accounts' rows read with this round's changes, by scoped thread id
    /// (`shared::history_since`, `None` when gone).
    read_ahead: Mutex<HashMap<String, Option<Summary>>>,
    /// The mailboxes, as last fetched (`mapping::Mailboxes`), with the generation of the
    /// fetch that brought them (`mailbox_generation`).
    mailboxes: Mutex<Option<(u64, Arc<mapping::Mailboxes>)>>,
    /// The mailboxes chosen in Settings for Archive, Trash and the rest
    /// (`mapping::Mailboxes::choose`). None chosen for a shared account's client.
    chosen: crate::settings::Mailboxes,
    /// Counts each start of a `Mailbox/get` and each time the mailboxes are forgotten, so a
    /// list fetched before a change is never taken for one fetched after it
    /// (`fresh_mailboxes`).
    mailbox_generation: AtomicU64,
    /// The mailboxes' state at the last sync, to tell when they changed.
    mailbox_state: Mutex<Option<String>>,
    /// The identities the account sends as, as last fetched.
    identities: Mutex<Option<Vec<send::Identity>>>,
    /// Threads learnt and where trashed mail came from, kept in the store (`sync::Index`).
    index: Mutex<sync::Index>,
    store: Mutex<Option<Arc<Store>>>,
    raw: Mutex<VecDeque<(String, Arc<Vec<u8>>)>>,
    writes: AtomicU64,
    /// When each label was last counted (`Provider::count_clock`).
    clock: crate::listing::CountClock,
    /// Shared with the event stream's thread.
    watch: Arc<events::Watch>,
    query_pages: Mutex<list::QueryPages>,
    /// The account's contacts, which sort its inbox into the Split Inbox (`sorting`).
    contacts: std::sync::OnceLock<Arc<crate::contacts::Contacts>>,
    /// Whether its Split Inbox is on: only then are its categories listed and counted
    /// (`Provider::sort_inbox`).
    split: std::sync::atomic::AtomicBool,
    /// The inbox threads each sender's mail was listed in, by address (`sorted`), so a
    /// sender put in a category (`Provider::choose_category`) has their threads told.
    senders: Mutex<HashMap<String, HashSet<String>>>,
    /// Threads sorted anew since the last look at what changed, told with it (`history`).
    told: Mutex<Vec<String>>,
}

impl Drop for Client {
    fn drop(&mut self) {
        // A shared account's client shares the stream with the account's own.
        if self.scope.is_none() {
            self.watch.stop();
        }
    }
}

impl Client {
    /// `secret` is the account's API token, or its password when `server.login` is set.
    pub fn new(account: String, email: String, server: Server, secret: String) -> Self {
        Client {
            scheduler: scheduler::Scheduler::for_owner(&account),
            refusals: Arc::default(),
            loading_session: Arc::default(),
            loading_mailboxes: Mutex::new(()),
            account,
            email,
            authorization: server.authorization(&secret),
            server,
            session: Arc::default(),
            scope: None,
            children: Mutex::default(),
            revoked: Mutex::default(),
            read_ahead: Mutex::default(),
            mailboxes: Mutex::new(None),
            chosen: crate::settings::Mailboxes::default(),
            mailbox_generation: AtomicU64::new(0),
            mailbox_state: Mutex::new(None),
            identities: Mutex::new(None),
            index: Mutex::new(sync::Index::default()),
            store: Mutex::new(None),
            raw: Mutex::new(VecDeque::new()),
            writes: AtomicU64::new(0),
            clock: crate::listing::CountClock::default(),
            watch: Arc::default(),
            query_pages: Mutex::default(),
            contacts: std::sync::OnceLock::new(),
            split: std::sync::atomic::AtomicBool::new(false),
            senders: Mutex::default(),
            told: Mutex::default(),
        }
    }

    /// With the mailboxes chosen in Settings for Archive, Trash and the rest doing those
    /// jobs (`mapping::Mailboxes::choose`).
    pub fn with_mailboxes(mut self, mailboxes: crate::settings::Mailboxes) -> Self {
        self.chosen = mailboxes;
        self
    }

    /// The session, fetched the first time (and again after the server said it changed).
    pub(crate) fn session(&self) -> Result<Arc<Session>> {
        if let Some(session) = self.session.lock().unwrap().clone() {
            return Ok(session);
        }
        let _loading = scheduler::locked(&self.loading_session);
        if let Some(session) = self.session.lock().unwrap().clone() {
            return Ok(session);
        }
        let session = fetch_session(
            &self.server.session_url,
            self.authorization()?,
            &self.account,
        );
        let session = Arc::new(self.heard(session)?);
        *self.session.lock().unwrap() = Some(session.clone());
        Ok(session)
    }

    /// The `Authorization` header, unless the server refused it a moment ago: then
    /// `SignedOut` without asking, so a wrong password is not sent on every look (servers
    /// lock an account that keeps failing).
    fn authorization(&self) -> Result<&str> {
        if self.refusals.holding() {
            return Err(SignedOut {
                account: self.account.clone(),
            }
            .into());
        }
        Ok(&self.authorization)
    }

    /// A request's answer, with what it says of the sign-in noted (`refusals`).
    fn heard<T>(&self, answer: Result<T>) -> Result<T> {
        match &answer {
            Ok(_) => self.refusals.accepted(),
            Err(error) if error.is::<SignedOut>() => self.refusals.refused(),
            Err(_) => {}
        }
        answer
    }

    /// The account's S/MIME certificates.
    fn keys(&self) -> crate::smime::Keys {
        crate::smime::Keys::of(&self.account, &self.email)
    }

    /// Whose `Authentication-Results` this account's mail is judged by: its API host's
    /// organisation (Fastmail's results are by `mx.messagingengine.com`, `mail::Receiver`).
    fn receiver(&self) -> crate::mail::Receiver {
        let host = url::Url::parse(&self.server.session_url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string))
            .unwrap_or_default();
        crate::mail::Receiver::Imap(host)
    }

    /// Sends one request of method calls and reads the answers. Blocking (network).
    pub(crate) fn call(&self, batch: &Batch) -> Result<Answers> {
        let session = self.session()?;
        if batch.len() > session.limits.calls {
            bail!("That needs more of the mail server than it allows at once.");
        }
        let body = serde_json::to_vec(&json!({
            "using": batch.using(),
            "methodCalls": batch.calls,
        }))?;
        if body.len() > session.limits.request_bytes {
            bail!("That request is larger than the mail server takes.");
        }
        let permit = self.scheduler.acquire(session.limits.concurrent)?;
        let answer = crate::http::direct()
            .post(&session.api_url)
            .timeout(TIMEOUT)
            .set("Authorization", self.authorization()?)
            .set("Content-Type", "application/json")
            .set("Accept", "application/json")
            .send_bytes(&body);
        let response = self.heard(answer.map_err(|error| failed(error, &self.account)))?;
        let body = read_capped(response, MAX_ANSWER_BYTES).context(MayHaveArrived)?;
        drop(permit);
        let value: Value = serde_json::from_slice(&body)
            .context("reading the mail server's answer")
            .context(MayHaveArrived)?;
        if value
            .get("sessionState")
            .and_then(Value::as_str)
            .is_some_and(|state| state != session.state)
        {
            // Asked again before the next request: its URLs or limits may have changed.
            let mut cached = self.session.lock().unwrap();
            if cached
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &session))
            {
                *cached = None;
            }
        }
        let answers = value
            .get("methodResponses")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("The mail server's answer could not be read."))
            .context(MayHaveArrived)?
            .iter()
            .filter_map(|answer| {
                let name = answer.get(0)?.as_str()?.to_string();
                let args = answer.get(1)?.clone();
                let id = answer.get(2)?.as_str()?.to_string();
                Some((name, args, id))
            })
            .collect();
        Ok(Answers(answers))
    }

    /// One call on its own: its answer named `name`.
    pub(crate) fn call_one(&self, name: &str, args: Value) -> Result<Value> {
        let mut batch = Batch::new();
        let id = batch.add(name, args);
        let answers = self.call(&batch)?;
        answers.of(&id, name).cloned()
    }

    /// A blob (RFC 8620 6.2), at most `MAX_BLOB_BYTES`. Blocking (network).
    pub(crate) fn download_blob(&self, blob_id: &str, name: &str, kind: &str) -> Result<Vec<u8>> {
        require(is_blob_id(blob_id), "blob")?;
        let session = self.session()?;
        let url = expand(
            &session.download_url,
            &[
                ("accountId", self.account_id()?.as_str()),
                ("blobId", blob_id),
                ("name", name),
                ("type", kind),
            ],
        );
        // No request slot: the server's limit counts API requests, and a large blob held for
        // its whole download would keep lists and syncs waiting behind it. Callers bound
        // their own downloads (`read::ordered_downloads`).
        let answer = crate::http::direct()
            .get(&url)
            .timeout(UPLOAD_TIMEOUT)
            .set("Authorization", self.authorization()?)
            .call();
        let response = self.heard(answer.map_err(|error| failed(error, &self.account)))?;
        read_capped(response, MAX_BLOB_BYTES)
    }

    /// Uploads `bytes` as a blob of type `kind` (RFC 8620 6.1); its id. Blocking (network).
    pub(crate) fn upload_blob(&self, bytes: &[u8], kind: &str) -> Result<String> {
        let session = self.session()?;
        if bytes.len() as u64 > session.limits.upload_bytes {
            bail!("That message is larger than the mail server takes.");
        }
        let url = expand(
            &session.upload_url,
            &[("accountId", self.account_id()?.as_str())],
        );
        let answer = crate::http::direct()
            .post(&url)
            .timeout(UPLOAD_TIMEOUT)
            .set("Authorization", self.authorization()?)
            .set("Content-Type", kind)
            .send_bytes(bytes);
        let response = self.heard(answer.map_err(|error| failed(error, &self.account)))?;
        let body = read_capped(response, MAX_SESSION_BYTES)?;
        let value: Value =
            serde_json::from_slice(&body).context("reading the mail server's answer")?;
        value
            .get("blobId")
            .and_then(Value::as_str)
            .filter(|id| is_blob_id(id))
            .map(str::to_string)
            .ok_or_else(|| anyhow!("The mail server did not keep the upload."))
    }

    /// The account id requests name: the shared account's for its client (`scope`), else
    /// the session's mail account.
    pub(crate) fn account_id(&self) -> Result<String> {
        match &self.scope {
            Some(shared) => Ok(shared.id.clone()),
            None => Ok(self.session()?.account_id.clone()),
        }
    }

    /// Counts a change asked of the server (`Provider::writes`).
    pub(crate) fn wrote(&self) {
        self.writes.fetch_add(1, Ordering::Relaxed);
    }
}

/// The account's own mail, and each shared account's through its client (`shared.rs`):
/// an id, label or mailbox of a shared account's goes to its client, and what that gives
/// back is made the account's (`shared::Scoped`).
impl Provider for Client {
    fn profile(&self) -> Result<(String, String)> {
        Ok((self.email.clone(), self.point_now()?))
    }

    fn listing_snapshot(&self) -> Result<Option<crate::listing::Snapshot>> {
        self.snapshot_all().map(Some)
    }

    fn send_as(&self) -> Result<Vec<crate::settings::Alias>> {
        self.identity_aliases()
    }

    fn writes(&self) -> u64 {
        self.shared_known()
            .iter()
            .fold(self.writes.load(Ordering::Relaxed), |all, child| {
                all + child.writes.load(Ordering::Relaxed)
            })
    }

    fn forget_rows(&self) {
        self.raw.lock().unwrap().clear();
        self.forget_mailboxes();
        for child in self.shared_known() {
            child.forget_rows();
        }
    }

    fn keep_rows_in(&self, store: &Arc<Store>) {
        self.take_up_index(store);
        *self.store.lock().unwrap() = Some(store.clone());
        for child in self.shared_known() {
            child.keep_rows_in(store);
        }
    }

    fn history(&self, start: &str) -> Result<Changes> {
        if self.sorted_anew() {
            return Err(crate::mail::HistoryExpired.into());
        }
        let mut changes = self.history_since(start)?;
        for thread in std::mem::take(&mut *self.told.lock().unwrap()) {
            if !changes.threads.contains(&thread) {
                changes.threads.push(thread);
            }
        }
        Ok(changes)
    }

    fn choose_category(&self, address: &str, _category: Option<crate::sorting::Category>) {
        let address = address.trim().to_lowercase();
        if let Some(threads) = self.senders.lock().unwrap().get(&address) {
            self.told.lock().unwrap().extend(threads.iter().cloned());
        }
    }

    fn wait_for_change(&self, timeout: Duration) -> bool {
        self.wait(timeout)
    }

    fn reset_watch(&self) {
        self.watch.reset();
    }

    fn threads_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        if let Some(contacts) = self.sorts(view) {
            return self.category_page(view.base(), limit, page, contacts.as_ref());
        }
        self.in_label(view, label_id, |client, label_id| {
            client.page(view, label_id, limit, page)
        })
        .map(|(rows, next)| (self.sorted(rows), next))
    }

    fn lists_messages(&self) -> bool {
        true
    }
    fn messages_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        // A category's are the inbox's in it, page by page.
        let asked = view;
        let view = if self.sorts(view).is_some() {
            View::Inbox
        } else {
            view
        };
        self.in_label(view, label_id, |client, label_id| {
            Client::messages_page(client, view, label_id, limit, page)
        })
        .map(|(rows, next)| {
            let mut rows = self.sorted(rows);
            if asked != view {
                rows.retain(|row| asked.base().holds(&row.labels, None) == Some(true));
            }
            (rows, next)
        })
    }
    fn message_rows(
        &self,
        threads: &[String],
        recipient: bool,
    ) -> Result<Vec<Option<Vec<Summary>>>> {
        let found = self.routed_many(
            threads,
            || None,
            |client, threads| client.message_rows_of(threads, recipient),
        )?;
        Ok(found
            .into_iter()
            .map(|rows| rows.map(|rows| self.sorted(rows)))
            .collect())
    }
    fn message(&self, id: &str) -> Result<Message> {
        self.routed(id, Client::read_message)
    }
    fn page_after(
        &self,
        view: View,
        label_id: Option<&str>,
        count: usize,
    ) -> Result<Option<String>> {
        if let Some(contacts) = self.sorts(view) {
            return self.category_after(view.base(), count, contacts.as_ref());
        }
        self.in_label(view, label_id, |client, label_id| {
            client.after(view, label_id, count)
        })
    }

    fn summary(&self, id: &str, recipient: bool) -> Result<Summary> {
        self.summaries(&[id.to_string()], recipient)?
            .pop()
            .flatten()
            .ok_or_else(|| gone("conversation"))
    }

    fn summaries(&self, ids: &[String], recipient: bool) -> Result<Vec<Option<Summary>>> {
        let found = self.summaries_routed(ids, recipient)?;
        Ok(found
            .into_iter()
            .map(|row| row.map(|row| self.sorted(vec![row]).remove(0)))
            .collect())
    }

    fn sort_with(&self, contacts: &Arc<crate::contacts::Contacts>) {
        let _ = self.contacts.set(contacts.clone());
    }

    fn sort_inbox(&self, on: bool) {
        self.split.store(on, Ordering::Relaxed);
    }

    fn find_message(&self, message_id: &str) -> Result<Option<String>> {
        self.find_by_message_id(message_id)
    }

    /// Conversations, counted by the server (`calculateTotal`), exactly. An empty query is
    /// 0 with no request. Blocking (network: one `Email/query`).
    fn search_count(&self, query: &str) -> Result<Option<SearchCount>> {
        self.count_search(query)
    }

    fn people_page(&self, sent: bool, page: Option<&str>) -> Result<(Vec<Met>, Option<String>)> {
        self.people(sent, page)
    }

    fn thread(&self, id: &str) -> Result<Vec<Message>> {
        self.routed(id, Client::read_thread)
    }

    /// The account's own threads together (`Client::read_threads`); a shared account's
    /// one at a time.
    fn threads(&self, ids: &[String]) -> Vec<Result<Vec<Message>>> {
        if ids.iter().any(|id| crate::scoping::split_row(id).is_some()) {
            return ids.iter().map(|id| self.thread(id)).collect();
        }
        self.read_threads(ids)
    }

    fn fill_threads(&self) -> usize {
        50
    }

    fn download(&self, message_id: &str, attachment_id: &str) -> Result<Vec<u8>> {
        let raw = self.routed(message_id, |client, id| {
            Ok(shared::Unscoped(client.raw(id)?))
        })?;
        if attachment_id == crate::mail::ORIGINAL {
            return Ok(raw.0.to_vec());
        }
        crate::mime::attachment(&raw.0, attachment_id, &self.keys())
            .ok_or_else(|| anyhow!("That attachment is not in the message any more."))
    }

    /// As labels added and removed (`write::labels_of`): in a shared account, its own
    /// Inbox, Archive, Trash and Spam.
    fn change(&self, id: &str, change: Change) -> Result<()> {
        let (add, remove) = write::labels_of(change);
        self.relabel(id, add, remove)
    }

    /// Every thread's messages read in one request, and every patch sent in one
    /// (`Client::relabel_threads`), as far as the server's limits allow: one of each for
    /// each account the threads are of.
    fn change_many(&self, ids: &[String], change: Change) -> Vec<Result<()>> {
        let (add, remove) = write::labels_of(change);
        self.relabel_many(ids, add, remove)
    }

    fn draft_for_thread(&self, thread_id: &str) -> Result<Draft> {
        self.routed(thread_id, Client::thread_draft)
    }

    fn draft(&self, id: &str) -> Result<Draft> {
        self.routed(id, Client::read_draft)
    }

    fn save_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        match id {
            Some(id) => self.routed(id, |client, id| {
                client.keep_draft(Some(id), &*self.outgoing_for(client, outgoing)?)
            }),
            None => self.keep_draft(None, outgoing),
        }
    }

    /// From the account's own, a draft kept in a shared account too, then deleted there.
    fn send_draft(&self, id: &str, outgoing: &Outgoing) -> Result<()> {
        self.send_message(outgoing)?;
        if let Err(error) = self.delete_draft(id)
            && !crate::mail::is_gone(&error)
        {
            eprintln!("nimbra: a sent message's draft was left in Drafts");
        }
        Ok(())
    }

    fn keep_as_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        self.save_draft(id, outgoing)
    }

    fn send_saved_draft(&self, id: &str) -> Result<()> {
        self.send_saved_routed(id)
    }

    fn delete_draft(&self, id: &str) -> Result<()> {
        self.routed(id, Client::destroy_draft)
    }

    fn send_message(&self, outgoing: &Outgoing) -> Result<()> {
        self.send_outgoing(outgoing)
    }

    fn delete_thread(&self, id: &str) -> Result<()> {
        self.routed(id, Client::destroy_thread)
    }

    fn empty_bin(&self, bin: crate::mail::Bin) -> Result<usize> {
        self.destroy_bin(bin)
    }

    fn labels(&self) -> Result<Vec<Label>> {
        self.all_labels()
    }

    /// The mailboxes doing Archive, Trash and the rest, as last fetched (`mapping::
    /// Mailboxes::role_folders`). Not blocking: none before the mailboxes are known, and
    /// none for a shared account's client.
    fn role_folders(&self) -> Vec<(crate::mail::Role, Label)> {
        let Some((_, mailboxes)) = self.mailboxes.lock().unwrap().clone() else {
            return Vec::new();
        };
        if self.scope.is_some() {
            return Vec::new();
        }
        mailboxes.role_folders()
    }

    /// Only where the server keeps each message in one mailbox (`maxMailboxesPerEmail` 1):
    /// Fastmail and most servers take several, so labels are labels. Not blocking: false
    /// before the session is known.
    fn folders_only(&self) -> bool {
        self.session
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|session| session.max_mailboxes == Some(1))
    }

    fn create_label(&self, name: &str) -> Result<Label> {
        self.make_label(name)
    }

    fn rename_label(&self, id: &str, name: &str) -> Result<()> {
        self.routed_label(id, |client, id| client.rename_mailbox(id, name))
    }

    fn delete_label(&self, id: &str) -> Result<()> {
        self.routed_label(id, Client::destroy_label)
    }

    fn add_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel(id, &[label_id], &[])
    }

    fn remove_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel(id, &[], &[label_id])
    }

    fn relabel(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        self.relabel_routed(id, add, remove)
    }

    fn relabel_many(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Vec<Result<()>> {
        self.relabel_many_routed(ids, add, remove)
    }

    fn counts(&self, label_ids: &[String]) -> HashMap<String, (u32, u32)> {
        let Ok((mut counts, mut settled)) = self.count_all(label_ids) else {
            return HashMap::new();
        };
        if let Ok(categories) = self.category_counts(label_ids) {
            settled.extend(categories.keys().cloned());
            counts.extend(categories);
        }
        // A complete Mailbox/get also settles ids with no corresponding mailbox
        // (including the sidebar's Gmail categories). Leave their counts absent. Those of
        // a shared account that failed are not settled.
        self.clock.counted(&settled);
        counts
    }

    fn count_clock(&self) -> Option<&crate::listing::CountClock> {
        Some(&self.clock)
    }

    /// The account's own mail alone: a shared account's unread is never in the badge.
    fn unread_elsewhere(&self) -> Result<u32> {
        self.count_elsewhere()
    }
}
