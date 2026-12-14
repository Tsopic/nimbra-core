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

pub mod address_book;
pub mod calendar;
mod capabilities;
static HTTP_BATCHES: AtomicU64 = AtomicU64::new(0);
static SOCKET_BATCHES: AtomicU64 = AtomicU64::new(0);
static BLOB_DOWNLOADS: AtomicU64 = AtomicU64::new(0);

/// Process totals only. No account identifiers, URLs or request data.
pub fn request_counts() -> (u64, u64, u64) {
    (
        HTTP_BATCHES.load(Ordering::Relaxed),
        SOCKET_BATCHES.load(Ordering::Relaxed),
        BLOB_DOWNLOADS.load(Ordering::Relaxed),
    )
}

pub use capabilities::Capabilities;
mod discover;
mod events;
mod list;
mod mapping;
pub mod oauth;
mod read;
mod scheduler;
pub mod send;
pub mod settings;
pub mod shared;
pub use shared::{Delegation, SharedMailbox};
pub mod sieve;
pub mod subscriptions;
mod sync;
mod websocket;
mod write;

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

pub use discover::{
    Discovered, check_login, check_password_login, check_password_or_token, discover,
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
    #[cfg(feature = "jmap-shared")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<Delegation>,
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

fn keychain(account: &str) -> Result<String> {
    if account.is_empty() || !crate::mail::is_account_id(account) {
        bail!("unexpected account id");
    }
    Ok(format!("{KEYCHAIN_USER}-{account}"))
}

/// The account's saved API token or password: `None` when there is none. A keychain that cannot be
/// read (denied, locked) is an error, which is not the same as having none. Blocking
/// (Keychain).
pub fn stored_token(account: &str) -> Result<Option<String>> {
    match crate::secret_store::load(KEYCHAIN_SERVICE, &keychain(account)?) {
        Ok(token) => Ok(Some(token)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(error) => Err(error).context("reading the token from the system keychain"),
    }
}

/// Keeps the account's API token or password in the keychain. Blocking (Keychain).
pub fn store_token(account: &str, token: &str) -> Result<()> {
    let _guard = oauth::REFRESH
        .lock()
        .map_err(|_| anyhow!("The sign-in is busy."))?;
    store_token_unlocked(account, token)
}

fn store_token_unlocked(account: &str, token: &str) -> Result<()> {
    crate::secret_store::save(KEYCHAIN_SERVICE, &keychain(account)?, token)
        .context("saving the token to the system keychain")
}

/// Deletes the account's API token or password from the keychain, if there is one.
/// Blocking (Keychain).
pub fn forget_token(account: &str) {
    let _guard = oauth::REFRESH
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if let Ok(entry) = keychain(account) {
        crate::secret_store::forget(KEYCHAIN_SERVICE, &entry);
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
    extension_accounts: HashMap<String, String>,
    shared_mailboxes: Vec<SharedMailbox>,
    read_only: bool,
    /// The mail account (`primaryAccounts`).
    pub(crate) account_id: String,
    pub(crate) username: String,
    pub(crate) state: String,
    pub(crate) limits: Limits,
    /// How many mailboxes a message may be in (`maxMailboxesPerEmail`); `None` for no limit.
    pub(crate) max_mailboxes: Option<u64>,
    /// The token may send (`urn:ietf:params:jmap:submission`).
    pub(crate) can_send: bool,
    max_delayed_send: u64,
    future_release: bool,
    sieve_extensions: Vec<String>,
}

impl Session {
    fn target(&self, capability: &str) -> Result<&str> {
        if capability == MAIL {
            return Ok(&self.account_id);
        }
        self.extension_accounts
            .get(capability)
            .map(String::as_str)
            .ok_or_else(|| anyhow!("This account does not support that JMAP feature."))
    }
}

/// Whether `id` is a JMAP id (RFC 8620 1.2): 1 to 255 of `A-Za-z0-9_-`.
pub(crate) fn is_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Refuses an id handed back that is not a JMAP id.
pub(crate) fn checked(id: &str, what: &str) -> Result<()> {
    if is_id(id) {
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
    let mut extension_accounts = HashMap::new();
    for capability in capabilities.keys() {
        let target = value["primaryAccounts"]
            .get(capability)
            .and_then(Value::as_str)
            .unwrap_or(&account_id);
        if is_id(target)
            && value["accounts"][target]["accountCapabilities"]
                .get(capability)
                .is_some()
        {
            extension_accounts.insert(capability.clone(), target.to_owned());
        }
    }
    let submission = &account["accountCapabilities"][SUBMISSION];
    let extension = submission["submissionExtensions"]
        .as_object()
        .or_else(|| submission["smtpExtensions"].as_object())
        .and_then(|ext| {
            ext.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("FUTURERELEASE"))
        })
        .map(|(_, value)| value);
    let future_release = capabilities.contains_key(SUBMISSION) && extension.is_some();
    let advertised = submission["maxDelayedSend"].as_u64().unwrap_or_default();
    let max_delayed_send = extension
        .and_then(|values| values.get(0))
        .and_then(|value| value.as_u64().or_else(|| value.as_str()?.parse().ok()))
        .map_or(advertised, |interval| interval.min(advertised));
    let sieve_extensions = extension_accounts
        .get(sieve::CAPABILITY)
        .and_then(|id| {
            value["accounts"][id]["accountCapabilities"][sieve::CAPABILITY]["sieveExtensions"]
                .as_array()
        })
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_ascii_lowercase)
        .collect();
    Ok(Session {
        future_release,
        max_delayed_send,
        sieve_extensions,
        api_url,
        web_socket_url,
        extension_accounts,
        shared_mailboxes: shared::mailboxes(value, &account_id),
        read_only: account["isReadOnly"].as_bool().unwrap_or(false),
        download_url: url("downloadUrl")?,
        upload_url: url("uploadUrl")?,
        event_source_url,
        account_id,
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
    })
}

/// Reads at most `most` bytes of an answer; more is an error.
fn read_capped(response: ureq::Response, most: u64) -> Result<Vec<u8>> {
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
    let response = answer.map_err(|error| failed(error, account))?;
    let body = read_capped(response, MAX_SESSION_BYTES)?;
    let value: Value =
        serde_json::from_slice(&body).map_err(|_| anyhow!("That is not a JMAP server."))?;
    parse_session(&value)
}

/// What a failed request means: a refused token is `SignedOut` (for `account`), a server
/// that asks to slow down `RateLimited`, a connection that never reached the server
/// `Offline`, and one that may have (it broke later, or the server failed) `Offline` with
/// `MayHaveArrived`, as Gmail's are.
fn failed(error: ureq::Error, account: &str) -> anyhow::Error {
    match error {
        ureq::Error::Status(401, _) => SignedOut {
            account: account.to_string(),
        }
        .into(),
        ureq::Error::Status(429, _) => crate::mail::RateLimited.into(),
        ureq::Error::Status(404, _) => anyhow!(crate::mail::Answered::gone(
            "That is not on the server any more."
        )),
        ureq::Error::Status(code, response) => {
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
        ureq::Error::Transport(transport) if crate::gmail::never_left(transport.kind()) => {
            Offline.into()
        }
        ureq::Error::Transport(_) => anyhow::Error::new(Offline).context(MayHaveArrived),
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
    pub(crate) size: Option<u64>,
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
    /// A body that can be read without fetching the files (thread reads only).
    projection: Option<Box<read::Projection>>,
    /// Its `Authentication-Results`, topmost first.
    pub(crate) authentication: Vec<String>,
    /// Its Message-ID, without angle brackets (`messageId`), when asked for and it has one.
    pub(crate) message_id: Option<String>,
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
    "header:Authentication-Results:asText:all",
    "messageId",
];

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
    /// A message from `Email/get`'s list; `None` without a valid id.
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
        Some(Email {
            id,
            thread_id: text("threadId"),
            blob_id: text("blobId"),
            size: value["size"].as_u64(),
            mailbox_ids: set("mailboxIds")
                .into_iter()
                .filter(|id| is_id(id))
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
            has_attachment: value.get("hasAttachment").and_then(Value::as_bool),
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
/// app. Each group is a message's copies, in the order they came, the one to read first:
/// not one in Trash when another is not (`trash`). One without a Message-ID is its own.
pub(crate) fn by_message<'a>(emails: &'a [Email], trash: Option<&str>) -> Vec<Vec<&'a Email>> {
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
    let trashed = |email: &Email| trash.is_some_and(|trash| email.is_in(trash));
    for group in &mut groups {
        if let Some(at) = group.iter().position(|e| !trashed(e)) {
            let first = group.remove(at);
            group.insert(0, first);
        }
    }
    groups
}

/// Where a message is set aside (`mail::Message::bin`): Trash when every mailbox any copy
/// of it is in is Trash, Spam when each is Trash or Junk with Junk among them. `None` when
/// a copy is anywhere else.
pub(crate) fn bin_of(
    copies: &[&Email],
    mailboxes: &mapping::Mailboxes,
) -> Option<crate::mail::Bin> {
    use crate::mail::Bin;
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
    authorization: Arc<Credentials>,
    /// Admits API requests within the server's limit, shared with the account's other
    /// clients (`scheduler::Scheduler::for_owner`).
    scheduler: Arc<scheduler::Scheduler>,
    /// Held while the session is fetched, so callers that find none fetch it once.
    loading_session: Mutex<()>,
    /// Held while the mailboxes are fetched, so at most one `Mailbox/get` is out at a time
    /// and callers that start together share it.
    loading_mailboxes: Mutex<()>,
    session: Mutex<Option<Arc<Session>>>,
    /// The mailboxes, as last fetched (`mapping::Mailboxes`), with the generation of the
    /// fetch that brought them (`mailbox_generation`).
    mailboxes: Mutex<Option<(u64, Arc<mapping::Mailboxes>)>>,
    /// Counts each start of a `Mailbox/get` and each time the mailboxes are forgotten, so a
    /// list fetched before a change is never taken for one fetched after it
    /// (`fresh_mailboxes`).
    mailbox_generation: AtomicU64,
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
    last_sync: Mutex<Option<std::time::SystemTime>>,
    parts: Mutex<read::Parts>,
    parsed: Mutex<read::Parsed>,
    query_pages: Mutex<list::QueryPages>,
}

struct Credentials {
    account: String,
    server: Server,
    secret: String,
}

impl Credentials {
    fn header(&self) -> Result<String> {
        let owner = self.server.owner(&self.account);
        oauth::authorization(owner, &self.server, &self.secret).map_err(|error| {
            if owner != self.account && error.is::<SignedOut>() {
                SignedOut {
                    account: self.account.clone(),
                }
                .into()
            } else {
                error
            }
        })
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.watch.stop();
    }
}

impl Client {
    /// `secret` is the account's API token, or its password when `server.login` is set.
    pub fn new(account: String, email: String, server: Server, secret: String) -> Self {
        Client {
            scheduler: scheduler::Scheduler::for_owner(server.owner(&account)),
            loading_session: Mutex::new(()),
            loading_mailboxes: Mutex::new(()),
            authorization: Arc::new(Credentials {
                account: account.clone(),
                server: server.clone(),
                secret,
            }),
            account,
            email,
            server,
            session: Mutex::new(None),
            mailboxes: Mutex::new(None),
            mailbox_generation: AtomicU64::new(0),
            identities: Mutex::new(None),
            index: Mutex::new(sync::Index::default()),
            store: Mutex::new(None),
            raw: Mutex::new(VecDeque::new()),
            writes: AtomicU64::new(0),
            clock: crate::listing::CountClock::default(),
            watch: Arc::default(),
            last_sync: Mutex::default(),
            parts: Mutex::default(),
            parsed: Mutex::default(),
            query_pages: Mutex::default(),
        }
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
        let mut session = fetch_session(
            &self.server.session_url,
            &self.authorization.header()?,
            &self.account,
        )?;
        if let Some(shared) = self.server.delegation() {
            session.select_shared(&shared.account_id)?;
            session.future_release = false;
            session.max_delayed_send = 0;
        }
        let mut subscriptions = Vec::new();
        for (capability, types) in [
            (address_book::CAPABILITY, ["AddressBook", "ContactCard"]),
            (calendar::CAPABILITY, ["Calendar", "CalendarEvent"]),
        ] {
            if let Some(id) = session.extension_accounts.get(capability) {
                subscriptions.extend(types.map(|kind| (kind, id.as_str())));
            }
        }
        let kinds: Vec<_> = subscriptions.iter().map(|(kind, _)| *kind).collect();
        self.watch.set_collaboration_accounts(&subscriptions);
        self.watch.set_collaboration_types(&kinds);
        let session = Arc::new(session);
        *self.session.lock().unwrap() = Some(session.clone());
        Ok(session)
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
        self.request(&session, batch, &batch.using())
    }

    fn request(&self, session: &Session, batch: &Batch, using: &[&str]) -> Result<Answers> {
        if self.server.delegation().is_some() {
            session.check_shared_calls(batch, using)?;
        }
        if batch.len() > session.limits.calls {
            bail!("That needs more of the mail server than it allows at once.");
        }
        let body = serde_json::to_vec(&json!({
            "using": using,
            "methodCalls": batch.calls,
        }))?;
        if body.len() > session.limits.request_bytes {
            bail!("That request is larger than the mail server takes.");
        }
        let permit = self.scheduler.acquire(session.limits.concurrent)?;
        // A reconnect or missing response may only replay idempotent reads.
        // The socket dispatcher accepts a strict allowlist of read methods.
        let body = if let Some(reply) = self.watch.request(&body) {
            SOCKET_BATCHES.fetch_add(1, Ordering::Relaxed);
            reply
        } else {
            HTTP_BATCHES.fetch_add(1, Ordering::Relaxed);
            let answer = crate::http::direct()
                .post(&session.api_url)
                .timeout(TIMEOUT)
                .set("Authorization", &self.authorization.header()?)
                .set("Content-Type", "application/json")
                .set("Accept", "application/json")
                .send_bytes(&body);
            let response = answer.map_err(|error| failed(error, &self.account))?;
            read_capped(response, MAX_ANSWER_BYTES).context(MayHaveArrived)?
        };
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
                .is_some_and(|current| std::ptr::eq(current.as_ref(), session))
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

    fn extension_call(&self, capability: &str, method: &str, mut args: Value) -> Result<Value> {
        let session = self.session()?;
        args["accountId"] = json!(session.target(capability)?);
        let mut batch = Batch::new();
        let id = batch.add(method, args);
        let answers = self.request(&session, &batch, &[CORE, MAIL, capability])?;
        answers.of(&id, method).cloned()
    }

    /// A blob (RFC 8620 6.2), at most `MAX_BLOB_BYTES`. Blocking (network).
    pub(crate) fn download_blob(&self, blob_id: &str, name: &str, kind: &str) -> Result<Vec<u8>> {
        self.download_blob_for(MAIL, blob_id, name, kind)
    }

    fn download_blob_for(
        &self,
        capability: &str,
        blob_id: &str,
        name: &str,
        kind: &str,
    ) -> Result<Vec<u8>> {
        checked(blob_id, "blob")?;
        let session = self.session()?;
        let url = expand(
            &session.download_url,
            &[
                ("accountId", session.target(capability)?),
                ("blobId", blob_id),
                ("name", name),
                ("type", kind),
            ],
        );
        // No request slot: the server's limit counts API requests, and a large blob held for
        // its whole download would keep lists and syncs waiting behind it. Callers bound
        // their own downloads (`read::ordered_downloads`).
        BLOB_DOWNLOADS.fetch_add(1, Ordering::Relaxed);
        let answer = crate::http::direct()
            .get(&url)
            .timeout(UPLOAD_TIMEOUT)
            .set("Authorization", &self.authorization.header()?)
            .call();
        let response = answer.map_err(|error| failed(error, &self.account))?;
        read_capped(response, MAX_BLOB_BYTES)
    }

    /// Uploads `bytes` as a blob of type `kind` (RFC 8620 6.1); its id. Blocking (network).
    pub(crate) fn upload_blob(&self, bytes: &[u8], kind: &str) -> Result<String> {
        self.upload_blob_for(MAIL, bytes, kind)
    }

    fn upload_blob_for(&self, capability: &str, bytes: &[u8], kind: &str) -> Result<String> {
        let session = self.session()?;
        if session.read_only {
            bail!("This account is read-only.");
        }
        if bytes.len() as u64 > session.limits.upload_bytes {
            bail!("That message is larger than the mail server takes.");
        }
        let url = expand(
            &session.upload_url,
            &[("accountId", session.target(capability)?)],
        );
        let answer = crate::http::direct()
            .post(&url)
            .timeout(UPLOAD_TIMEOUT)
            .set("Authorization", &self.authorization.header()?)
            .set("Content-Type", kind)
            .send_bytes(bytes);
        let response = answer.map_err(|error| failed(error, &self.account))?;
        let body = read_capped(response, MAX_SESSION_BYTES)?;
        let value: Value =
            serde_json::from_slice(&body).context("reading the mail server's answer")?;
        value
            .get("blobId")
            .and_then(Value::as_str)
            .filter(|id| is_id(id))
            .map(str::to_string)
            .ok_or_else(|| anyhow!("The mail server did not keep the upload."))
    }

    /// The account id requests name.
    pub(crate) fn account_id(&self) -> Result<String> {
        Ok(self.session()?.account_id.clone())
    }

    /// Counts a change asked of the server (`Provider::writes`).
    pub(crate) fn wrote(&self) {
        self.writes.fetch_add(1, Ordering::Relaxed);
    }
}

impl Provider for Client {
    fn profile(&self) -> Result<(String, String)> {
        Ok((self.email.clone(), self.email_state()?))
    }

    fn listing_snapshot(&self) -> Result<Option<crate::listing::Snapshot>> {
        self.snapshot().map(Some)
    }

    fn send_as(&self) -> Result<Vec<crate::settings::Alias>> {
        self.identity_aliases()
    }

    fn writes(&self) -> u64 {
        self.writes.load(Ordering::Relaxed)
    }

    fn forget_rows(&self) {
        self.raw.lock().unwrap().clear();
        self.parts.lock().unwrap().clear();
        self.parsed.lock().unwrap().clear();
        self.forget_mailboxes();
    }

    fn keep_rows_in(&self, store: &Arc<Store>) {
        self.take_up_index(store);
        *self.store.lock().unwrap() = Some(store.clone());
    }

    fn history(&self, start: &str) -> Result<Changes> {
        let changes = self.changes_since(start)?;
        *self.last_sync.lock().unwrap() = Some(std::time::SystemTime::now());
        Ok(changes)
    }

    fn wait_for_change(&self, timeout: Duration) -> bool {
        self.wait(timeout)
    }

    fn push_status(&self) -> Option<crate::mail::PushStatus> {
        Some(self.watch.status())
    }
    /// Last successful account change check in this session.
    fn last_sync(&self) -> Option<std::time::SystemTime> {
        *self.last_sync.lock().unwrap()
    }
    /// Reuse the live connection for JMAP-specific account windows.
    fn as_jmap(&self) -> Option<&crate::jmap::Client> {
        Some(self)
    }
    fn jmap_capabilities(&self) -> Option<crate::jmap::Capabilities> {
        self.session
            .lock()
            .unwrap()
            .as_deref()
            .map(Capabilities::from)
    }
    fn collaboration_generation(&self) -> u64 {
        self.watch.collaboration_generation()
    }
    fn prefetch_thread(&self, id: &str, bytes: u64) -> Result<Option<Vec<Message>>> {
        self.prefetch_within(id, bytes)
    }

    fn threads_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        self.page(view, label_id, limit, page)
    }

    fn page_after(
        &self,
        view: View,
        label_id: Option<&str>,
        count: usize,
    ) -> Result<Option<String>> {
        self.after(view, label_id, count)
    }

    fn summary(&self, id: &str, recipient: bool) -> Result<Summary> {
        self.rows_of(&[id.to_string()], recipient)?
            .pop()
            .flatten()
            .ok_or_else(|| gone("conversation"))
    }

    fn sync_summaries(
        &self,
        ids: &[String],
        recipients: &mut HashMap<String, (String, String)>,
    ) -> Result<Vec<Option<Summary>>> {
        for id in ids {
            checked(id, "thread")?;
        }
        let mailboxes = self.mailboxes()?;
        let found = self.threads_emails(ids, ROW)?;
        let receiver = self.receiver();
        Ok(ids
            .iter()
            .map(|id| {
                let emails = found.get(id).filter(|e| !e.is_empty())?;
                let summary = list::row(id, emails, false, &mailboxes, &receiver);
                if summary.labels.iter().any(|l| l == "SENT" || l == "DRAFT") {
                    let sent = list::row(id, emails, true, &mailboxes, &receiver);
                    recipients.insert(id.clone(), (sent.sender, sent.sender_address));
                }
                Some(summary)
            })
            .collect())
    }

    fn summaries(&self, ids: &[String], recipient: bool) -> Result<Vec<Option<Summary>>> {
        self.rows_of(ids, recipient)
    }

    /// Conversations, counted by the server (`calculateTotal`), exactly. An empty query is
    /// 0 with no request. Blocking (network: one `Email/query`).
    fn search_count(&self, query: &str) -> Result<Option<SearchCount>> {
        self.count_search(query)
    }

    fn people_page(&self, sent: bool, page: Option<&str>) -> Result<(Vec<Met>, Option<String>)> {
        self.people(sent, page)
    }

    fn thread_progressive(
        &self,
        id: &str,
        first: usize,
        on_batch: &mut dyn FnMut(&[Message]) -> std::ops::ControlFlow<()>,
    ) -> Result<Option<Vec<Message>>> {
        self.read_thread_progressive(id, first, on_batch)
    }

    fn thread(&self, id: &str) -> Result<Vec<Message>> {
        self.read_thread(id)
    }

    fn download(&self, message_id: &str, attachment_id: &str) -> Result<Vec<u8>> {
        self.read_attachment(message_id, attachment_id)
    }

    fn change(&self, id: &str, change: Change) -> Result<()> {
        self.change_thread(id, change)
    }

    /// Every thread's messages read in one request, and every patch sent in one
    /// (`Client::relabel_threads`), as far as the server's limits allow.
    fn change_many(&self, ids: &[String], change: Change) -> Vec<Result<()>> {
        self.change_threads(ids, change)
    }

    fn draft_for_thread(&self, thread_id: &str) -> Result<Draft> {
        self.thread_draft(thread_id)
    }

    fn draft(&self, id: &str) -> Result<Draft> {
        self.read_draft(id)
    }

    fn save_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        self.keep_draft(id, outgoing)
    }

    fn send_draft(&self, id: &str, outgoing: &Outgoing) -> Result<()> {
        checked(id, "draft")?;
        let _claim = self.guard_draft(id)?;
        self.send_message(outgoing)?;
        if let Err(error) = self.destroy_draft(id)
            && !crate::mail::is_gone(&error)
        {
            eprintln!("nimbra: a sent message's draft was left in Drafts");
        }
        Ok(())
    }

    fn keep_as_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        self.keep_draft(id, outgoing)
    }

    fn send_saved_draft(&self, id: &str) -> Result<()> {
        self.send_draft_as_saved(id)
    }
    fn schedule_saved_draft(&self, id: &str, at_ms: i64) -> Result<bool> {
        self.schedule_saved_draft(id, at_ms)
    }
    fn scheduled_delivery(&self, id: &str) -> Result<Option<crate::jmap::send::Submission>> {
        self.scheduled_delivery(id)
    }
    fn cancel_scheduled_draft(&self, id: &str) -> Result<bool> {
        self.cancel_scheduled_draft(id)
    }

    fn delete_draft(&self, id: &str) -> Result<()> {
        checked(id, "draft")?;
        let _claim = self.guard_draft(id)?;
        self.destroy_draft(id)
    }

    fn send_message(&self, outgoing: &Outgoing) -> Result<()> {
        self.send_outgoing(outgoing)
    }

    fn delete_thread(&self, id: &str) -> Result<()> {
        self.destroy_thread(id)
    }

    fn empty_bin(&self, bin: crate::mail::Bin) -> Result<usize> {
        self.destroy_bin(bin)
    }

    fn labels(&self) -> Result<Vec<Label>> {
        Ok(self.fresh_mailboxes()?.labels())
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
        self.rename_mailbox(id, name)
    }

    fn delete_label(&self, id: &str) -> Result<()> {
        self.destroy_label(id)
    }

    fn add_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel_thread(id, &[label_id], &[])
    }

    fn remove_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel_thread(id, &[], &[label_id])
    }

    fn relabel(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        self.relabel_thread(id, add, remove)
    }

    fn relabel_many(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Vec<Result<()>> {
        self.relabel_threads(ids, add, remove)
    }

    fn counts(&self, label_ids: &[String]) -> HashMap<String, (u32, u32)> {
        let Ok(counts) = self.count_labels(label_ids) else {
            return HashMap::new();
        };
        // A complete Mailbox/get also settles ids with no corresponding mailbox
        // (including the sidebar's Gmail categories). Leave their counts absent.
        self.clock.counted(label_ids);
        counts
    }

    fn count_clock(&self) -> Option<&crate::listing::CountClock> {
        Some(&self.clock)
    }

    fn unread_elsewhere(&self) -> Result<u32> {
        self.count_elsewhere()
    }
}
