//! Gmail access: OAuth sign-in, Keychain storage and the few REST calls the UI needs.
//!
//! Everything here is blocking and UI-agnostic; the app calls it from a background thread.
//!
//! Security notes:
//! - Sign-in is the OAuth "installed app" flow with PKCE (S256) and a random `state`,
//!   redirecting to a listener bound to 127.0.0.1 only (`SignIn`). Where there is no
//!   listener (iOS), the app's browser session comes back to its own custom-scheme redirect,
//!   which is checked as strictly (`Authorization::finish`, `oauth::code`).
//! - The refresh token lives in the OS keychain. Access tokens stay in memory.
//! - Tokens and the client secret are never logged or put into error messages.
//! - HTML mail is converted to text; no remote content is ever fetched.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::gmail_batch;
use crate::http::agent as http;
use crate::mail::*;
use crate::mailstore::MailStore;
use crate::settings::{Alias, AliasSource};
use crate::store::Store;

const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const API: &str = "https://gmail.googleapis.com/gmail/v1/users/me";
/// `API`'s path, for the calls in a batch request.
const API_PATH: &str = "/gmail/v1/users/me";
/// Media upload endpoint, for messages with attachments.
const UPLOAD: &str = "https://gmail.googleapis.com/upload/gmail/v1/users/me";
/// Sidebar unread counts stop here (20 pages of thread ids).
const COUNT_CAP: u32 = 10_000;
/// Unread conversations in the user's own labels that are not in the inbox
/// (`Provider::unread_elsewhere`), in Gmail's search words: Spam and Trash are left out of a
/// search unless asked for, and the user's own Sent and Drafts are left out here. Gmail's
/// IMAP servers take the same words (X-GM-RAW). The Blocked label is left out too
/// (`elsewhere_query`).
pub(crate) const UNREAD_ELSEWHERE: &str = "is:unread has:userlabels -in:inbox -in:sent -in:drafts";

/// `UNREAD_ELSEWHERE` without the labels named `leave_out` (the Blocked label: what is in
/// it is put away, never counted). Gmail searches a label by its name in lower case, with
/// a hyphen for each space or slash ("Spark/Blocked" is `label:spark-blocked`).
pub(crate) fn elsewhere_query<'a>(leave_out: impl IntoIterator<Item = &'a str>) -> String {
    let mut query = UNREAD_ELSEWHERE.to_string();
    for name in leave_out {
        let term: String = name
            .trim()
            .to_lowercase()
            .chars()
            .map(|c| {
                if c.is_whitespace() || c == '/' {
                    '-'
                } else {
                    c
                }
            })
            .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        if !term.is_empty() {
            query.push_str(" -label:");
            query.push_str(&term);
        }
    }
    query
}
/// Read, archive and label (no permanent delete), plus the basic profile (name and photo)
/// for the account row.
const SCOPE: &str =
    "https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/userinfo.profile";
/// Asked for only when the user first deletes something permanently: full mail access.
const FULL_SCOPE: &str = "https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/userinfo.profile https://mail.google.com/";
/// The account's address, for a client that asks for push (`Config::with_push`): the push
/// server checks with Google that a token is this address's before it forwards its mail.
const EMAIL_SCOPE: &str = "https://www.googleapis.com/auth/userinfo.email";
/// The signed-in user's basic profile (name and photo address).
const USERINFO: &str = "https://openidconnect.googleapis.com/v1/userinfo";
/// The same person in the People API, which also says whether a photo is their own or the
/// letter Google draws, and has the Workspace profile's as well.
const PEOPLE_ME: &str = "https://people.googleapis.com/v1/people/me";
/// The largest profile photo accepted.
const PHOTO_LIMIT: u64 = 2 * 1024 * 1024;

const KEYCHAIN_SERVICE: &str = "nimbra";
const KEYCHAIN_USER: &str = "gmail-refresh-token";
const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(300);
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
/// How many pages of the change feed to read before giving up and fetching afresh.
const HISTORY_PAGES: usize = 10;

/// What a request carries.
#[derive(Clone, Copy)]
enum Payload<'a> {
    None,
    Json(&'a serde_json::Value),
    Bytes(&'a [u8]),
}

/// Permanent deletion needs a permission this sign-in does not have yet.
#[derive(Debug)]
pub struct NeedsFullAccess;

impl std::fmt::Display for NeedsFullAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Deleting permanently needs one more permission from Google.")
    }
}

impl std::error::Error for NeedsFullAccess {}

// ------------------------------------------------------------------ config

#[derive(Clone)]
pub struct Config {
    client_id: String,
    /// A desktop client's secret. An iOS client has none.
    client_secret: Option<String>,
    /// The sign-in also asks for the account's address (`EMAIL_SCOPE`), which push needs.
    /// Off unless the app asks (`with_push`): the Mac app asks for what it always has.
    push: bool,
}

impl Config {
    /// Reads the OAuth client from the environment, falling back to
    /// `~/.config/nimbra/oauth.env`. Returns `None` when it is not configured. This is the
    /// desktop client, which has a secret.
    pub fn load() -> Option<Self> {
        let client_id = oauth_setting("NIMBRA_GOOGLE_CLIENT_ID")?;
        let client_secret = oauth_setting("NIMBRA_GOOGLE_CLIENT_SECRET")?;
        Some(Self {
            client_id,
            client_secret: Some(client_secret),
            push: false,
        })
    }

    /// The client the app was given: an iOS client passes no secret. `None` when the id is
    /// empty.
    pub fn new(client_id: &str, client_secret: Option<&str>) -> Option<Self> {
        let client_id = client_id.trim();
        if client_id.is_empty() {
            return None;
        }
        Some(Self {
            client_id: client_id.to_string(),
            client_secret: client_secret
                .map(str::trim)
                .filter(|secret| !secret.is_empty())
                .map(String::from),
            push: false,
        })
    }

    /// The same client, whose sign-ins also ask for the account's address, so that its
    /// mail can be pushed (`push.rs`). Only the iOS app asks for it.
    pub fn with_push(mut self) -> Self {
        self.push = true;
        self
    }

    /// What a sign-in asks for: `full` adds permanent deletion.
    fn scope(&self, full: bool) -> String {
        let scope = if full { FULL_SCOPE } else { SCOPE };
        if self.push {
            format!("{scope} {EMAIL_SCOPE}")
        } else {
            scope.to_string()
        }
    }

    /// The form fields that say which client this is.
    fn fields(&self) -> Vec<(&'static str, &str)> {
        let mut fields = vec![("client_id", self.client_id.as_str())];
        if let Some(secret) = &self.client_secret {
            fields.push(("client_secret", secret.as_str()));
        }
        fields
    }
}

/// One OAuth setting: from the environment, then `~/.config/nimbra/oauth.env`, then the
/// one a release build was made with (see `built_in`). `None` when none has it.
pub(crate) fn oauth_setting(key: &str) -> Option<String> {
    let set = |value: String| (!value.is_empty()).then_some(value);
    std::env::var(key)
        .ok()
        .and_then(set)
        .or_else(|| {
            let file = std::env::var_os("HOME")
                .map(|home| std::path::Path::new(&home).join(".config/nimbra/oauth.env"))
                .and_then(|path| std::fs::read_to_string(path).ok())?;
            file.lines().find_map(|line| {
                let (name, value) = line.split_once('=')?;
                (name.trim() == key)
                    .then(|| value.trim().trim_matches('"').to_string())
                    .and_then(set)
            })
        })
        .or_else(|| built_in(key).map(str::to_string).and_then(set))
}

/// The OAuth clients a release build carries, so that anyone can sign in without setting
/// up their own (`scripts/bundle-macos.sh` passes them in from `oauth.env` when
/// `NIMBRA_RELEASE=1`). None of them is secret: Google treats a desktop app's client secret
/// as public, as anyone can read it from the app, and the sign-in itself is protected by
/// PKCE and a loopback redirect.
fn built_in(key: &str) -> Option<&'static str> {
    match key {
        "NIMBRA_GOOGLE_CLIENT_ID" => option_env!("NIMBRA_BUILTIN_GOOGLE_CLIENT_ID"),
        "NIMBRA_GOOGLE_CLIENT_SECRET" => option_env!("NIMBRA_BUILTIN_GOOGLE_CLIENT_SECRET"),
        "NIMBRA_MICROSOFT_CLIENT_ID" => option_env!("NIMBRA_BUILTIN_MICROSOFT_CLIENT_ID"),
        _ => None,
    }
}

// ------------------------------------------------------------------ keychain

/// The name the account's sign-in is saved under in the system keychain.
fn keychain_user(account: &str) -> Result<String> {
    if !is_account_id(account) {
        bail!("unexpected account id");
    }
    Ok(if account.is_empty() {
        KEYCHAIN_USER.to_string()
    } else {
        format!("{KEYCHAIN_USER}-{account}")
    })
}

/// The saved sign-in: `None` when there is none. A keychain that cannot be read (denied,
/// locked) is an error, which is not being signed out.
pub fn stored_refresh_token(account: &str) -> Result<Option<String>> {
    match crate::secret_store::load(KEYCHAIN_SERVICE, &keychain_user(account)?) {
        Ok(token) => Ok(Some(token)),
        Err(keyring_core::Error::NoEntry) => Ok(None),
        Err(error) => Err(error).context("reading the sign-in from the system keychain"),
    }
}

fn store_refresh_token(account: &str, token: &str) -> Result<()> {
    crate::secret_store::save(KEYCHAIN_SERVICE, &keychain_user(account)?, token)
        .context("saving the sign-in to the system keychain")
}

pub fn forget_refresh_token(account: &str) {
    if let Ok(user) = keychain_user(account) {
        crate::secret_store::forget(KEYCHAIN_SERVICE, &user);
    }
}

// ------------------------------------------------------------------ oauth

pub(crate) fn random_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("no secure random source: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
    refresh_token: Option<String>,
    /// What the token is good for, space-separated.
    #[serde(default)]
    scope: Option<String>,
}

fn token_request(form: &[(&str, &str)], timeout: Duration) -> Result<TokenResponse> {
    match http().post(TOKEN_URL).timeout(timeout).send_form(form) {
        Ok(response) => response.into_json().context("reading Google's token reply"),
        Err(crate::http::Error::Status(code, response)) => {
            #[derive(Deserialize, Default)]
            struct OAuthError {
                #[serde(default)]
                error: String,
            }
            let error = response.into_json::<OAuthError>().unwrap_or_default().error;
            if error == "invalid_grant" {
                return Err(SignedOut {
                    account: String::new(),
                }
                .into());
            }
            bail!("Google rejected the sign-in ({code} {error})")
        }
        Err(_) => Err(Offline.into()),
    }
}

/// Refuses a sign-in to another account than the one it was started for.
fn check_same_account(expected: &str, signed_in: &str) -> Result<()> {
    if !expected.eq_ignore_ascii_case(signed_in) {
        bail!("That was another Google account, so nothing was changed. Choose {expected}.");
    }
    Ok(())
}

/// A sign-in asked of Google and not back yet: what the code exchange needs (the PKCE
/// verifier, the redirect) and what the redirect is checked against (`state`). Whoever
/// started it brings the code back: the loopback listener (`SignIn`), or the app's own
/// browser session with a custom-scheme redirect (`finish`, on iOS).
pub struct Authorization {
    redirect_uri: String,
    verifier: String,
    state: String,
    /// The address it has to be, when it is a sign-in to an account Nimbra already has.
    expected: Option<String>,
}

/// A sign-in in progress: the browser has been pointed at `url` and we are waiting for
/// Google to redirect back to our loopback listener.
pub struct SignIn {
    listener: TcpListener,
    authorization: Authorization,
}

impl Authorization {
    /// The URL to open in the browser, for a sign-in that comes back to `redirect_uri`.
    /// `full` also asks for permanent deletion (see `FULL_SCOPE`). `expected` is the address
    /// of the account being signed in to again: the browser is pointed at it, and no other
    /// is accepted (see `exchange`).
    pub fn start(
        config: &Config,
        redirect_uri: &str,
        full: bool,
        expected: Option<&str>,
    ) -> Result<(Self, String)> {
        let redirect_uri = redirect_uri.to_string();
        let verifier = random_token()?;
        let state = random_token()?;
        let mut url = url::Url::parse_with_params(
            AUTH_URL,
            &[
                ("client_id", config.client_id.as_str()),
                ("redirect_uri", redirect_uri.as_str()),
                ("response_type", "code"),
                ("scope", config.scope(full).as_str()),
                ("include_granted_scopes", "true"),
                ("code_challenge", pkce_challenge(&verifier).as_str()),
                ("code_challenge_method", "S256"),
                ("state", state.as_str()),
                ("access_type", "offline"),
                ("prompt", "consent"),
            ],
        )?;
        if let Some(email) = expected {
            url.query_pairs_mut().append_pair("login_hint", email);
        }
        Ok((
            Self {
                redirect_uri,
                verifier,
                state,
                expected: expected.map(String::from),
            },
            url.into(),
        ))
    }

    /// The address the browser came back to (`callback`) is read for its code, which is
    /// exchanged as `exchange` does. Blocking.
    pub fn finish(self, config: &Config, account: &str, callback: &str) -> Result<Client> {
        let code = crate::oauth::code(&self.redirect_uri, callback, &self.state, "Google")?;
        self.exchange(config, account, &code)
    }

    /// Exchanges the code and stores the refresh token in the keychain. Blocking.
    pub fn exchange(self, config: &Config, account: &str, code: &str) -> Result<Client> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", &self.verifier),
        ];
        form.extend(config.fields());
        form.push(("redirect_uri", &self.redirect_uri));
        let tokens = token_request(&form, HTTP_TIMEOUT)?;
        let refresh = tokens
            .refresh_token
            .ok_or_else(|| anyhow!("Google did not return a long-lived sign-in"))?;
        let client = Client::new(config.clone(), refresh.clone(), account.to_string());
        client.remember(tokens.access_token, tokens.expires_in, tokens.scope);
        // The browser lets any Google account be picked. Another one's sign-in saved as this
        // account's would send from it, and delete this one's mail kept here as someone
        // else's. So it is asked whose it is before anything is saved.
        if let Some(expected) = &self.expected {
            let (email, _) = client
                .profile()
                .context("Nimbra could not check which account signed in")?;
            check_same_account(expected, &email)?;
        }
        store_refresh_token(account, &refresh)?;
        Ok(client)
    }
}

impl SignIn {
    /// Starts listening and returns the URL to open in the user's browser. `full` and
    /// `expected` are as for `Authorization::start`.
    pub fn start(config: &Config, full: bool, expected: Option<&str>) -> Result<(Self, String)> {
        // Loopback only, on a port picked by the OS.
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).context("opening a local port for sign-in")?;
        listener.set_nonblocking(true)?;
        let redirect_uri = format!("http://127.0.0.1:{}", listener.local_addr()?.port());
        let (authorization, url) = Authorization::start(config, &redirect_uri, full, expected)?;
        Ok((
            Self {
                listener,
                authorization,
            },
            url,
        ))
    }

    /// Blocks until the browser comes back (or the timeout passes), exchanges the code and
    /// stores the refresh token in the keychain.
    pub fn finish(self, config: &Config, account: &str) -> Result<Client> {
        let code = self.wait_for_code()?;
        self.authorization.exchange(config, account, &code)
    }

    fn wait_for_code(&self) -> Result<String> {
        let deadline = Instant::now() + SIGN_IN_TIMEOUT;
        loop {
            if Instant::now() > deadline {
                bail!("Sign-in timed out. Please try again.");
            }
            let stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                Err(e) => return Err(e).context("waiting for the browser"),
            };
            // Anything that is not our redirect (favicon requests, stray connections,
            // a wrong `state`) is answered and ignored; we keep waiting.
            if let Some(result) = self.handle(stream) {
                return result;
            }
        }
    }

    fn handle(&self, stream: TcpStream) -> Option<Result<String>> {
        stream.set_nonblocking(false).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let mut request_line = String::new();
        // Read at most 8 KB of the request line.
        BufReader::new(std::io::Read::take(&stream, 8 * 1024))
            .read_line(&mut request_line)
            .ok()?;
        let path = request_line.split_whitespace().nth(1)?;
        let url = url::Url::parse(&format!("http://127.0.0.1{path}")).ok()?;
        let param = |name: &str| {
            url.query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };

        if url.path() != "/" || param("state").as_deref() != Some(self.authorization.state.as_str())
        {
            respond(&stream, "404 Not Found", "Not found.");
            return None;
        }
        if let Some(error) = param("error") {
            respond_page(&stream, crate::signin_page::Outcome::Cancelled);
            let reason = if error == "access_denied" {
                "Sign-in was cancelled.".to_string()
            } else {
                format!("Google reported: {}", sanitize(&error))
            };
            return Some(Err(anyhow!(reason)));
        }
        let code = param("code")?;
        respond_page(&stream, crate::signin_page::Outcome::Connected);
        Some(Ok(code))
    }
}

/// A plain answer to a request that is not the sign-in coming back.
pub(crate) fn respond(stream: &TcpStream, status: &str, message: &str) {
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>Nimbra</title>\
         <body style=\"font:16px system-ui;background:#0e0e14;color:#f5f3ef;display:grid;\
         place-items:center;height:100vh;margin:0\"><p>{message}</p>"
    );
    send(stream, status, &body);
}

/// The page the sign-in comes back to (see `signin_page`).
pub(crate) fn respond_page(stream: &TcpStream, outcome: crate::signin_page::Outcome) {
    send(stream, "200 OK", &crate::signin_page::html(outcome));
}

fn send(mut stream: &TcpStream, status: &str, body: &str) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\n\
         Content-Security-Policy: {}\r\nX-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",
        body.len(),
        crate::signin_page::POLICY,
    );
}

/// Drafts asked for in one page of `drafts.list` (Gmail's most).
const DRAFTS_PAGE: usize = 500;
/// The most pages of Drafts `draft_for_thread` reads.
const DRAFT_PAGES: usize = 20;

/// The id of the draft in `thread_id`, from Drafts read page by page with `page` (given the
/// page token, `None` for the first; it answers each draft's id and thread, and the next
/// page's token). Stops at the first match, at the last page, at a page token that is not
/// one, or after `DRAFT_PAGES` pages: then [`DraftGone`].
fn find_draft(
    thread_id: &str,
    mut page: impl FnMut(Option<&str>) -> Result<(Vec<(String, String)>, Option<String>)>,
) -> Result<String> {
    let mut token: Option<String> = None;
    for _ in 0..DRAFT_PAGES {
        let (drafts, next) = page(token.as_deref())?;
        if let Some(id) = drafts
            .into_iter()
            .find(|(_, thread)| thread == thread_id)
            .map(|(id, _)| id)
        {
            return if is_draft_id(&id) {
                Ok(id)
            } else {
                bail!("unexpected draft id")
            };
        }
        match next {
            Some(next) if next.len() <= 512 && next.chars().all(|c| c.is_ascii_graphic()) => {
                token = Some(next)
            }
            _ => break,
        }
    }
    Err(DraftGone.into())
}

// ------------------------------------------------------------------ client

pub struct Client {
    config: Config,
    /// The long-lived sign-in. Held while renewing; replaced when another process saved a
    /// newer one (`oauth::renew`).
    refresh_token: Mutex<String>,
    /// The access token and when it is over, by the wall clock: an `Instant` stands still
    /// while the Mac sleeps, and the token does not.
    access: Mutex<Option<(String, SystemTime)>>,
    /// What the access token was granted, as Google said (space-separated scopes).
    granted: Mutex<Option<String>>,
    /// No request goes on past this (`with_deadline`): the notification extension's time.
    deadline: Option<Instant>,
    /// Which account's keychain entry holds the refresh token.
    account: String,
    /// The account's address (`with_address`): who a message without a From is from, as
    /// S/MIME signs it.
    address: String,
    /// The label Done adds as it takes mail out of the inbox (`settings::Mailboxes::archive`),
    /// and Undo takes off; `None` for only the inbox's (All Mail, as on Gmail).
    archive_label: Option<String>,
    /// Threads Done gave `archive_label` that did not have it before, for Undo (and Move to
    /// Inbox) to take it off again; one that had it keeps it, as Gmail's own Move to Inbox
    /// keeps labels. Kept in memory only: after a restart, Undo leaves the label on.
    done_labelled: Mutex<std::collections::HashSet<String>>,
    /// Changes asked of Gmail, so that what was listed before one is known to be old.
    writes: AtomicU64,
    /// List rows by thread (and whether they name the recipient), each with the thread's
    /// history id then: one that has not moved is not fetched again (40 units). Memory only.
    rows: Mutex<HashMap<(String, bool), (String, Summary)>>,
    /// Where the newest of them are kept over a relaunch: the account's encrypted store.
    rows_kept_in: Mutex<Option<Arc<Store>>>,
    /// Where every one of them inside the window is kept: the account's mail store, looked
    /// in for what memory does not have (`keep_listed_in`).
    listed_in: Mutex<Option<Arc<MailStore>>>,
    /// Rows being fetched now, so that a list asking for one of them waits for that fetch
    /// instead of fetching it again (`rows_of`), and their end.
    fetching: Mutex<HashSet<(String, bool)>>,
    fetched: Condvar,
    /// The account's share of Gmail's rate limit, which every request takes its cost from
    /// first (`quota.rs`).
    quota: Arc<crate::quota::Quota>,
    /// When each label was last counted (`Provider::count_clock`).
    clock: crate::listing::CountClock,
    /// The account's people (`Provider::sort_with`), for checking what Gmail put in the
    /// inbox's People (`recheck`).
    contacts: std::sync::OnceLock<Arc<crate::contacts::Contacts>>,
    /// Whether the account's inbox categories are on (`Provider::sort_inbox`): `recheck`
    /// changes labels on Gmail, so it is off until the app says so.
    recheck_on: std::sync::atomic::AtomicBool,
    /// The threads already checked, each at its number of messages (`checked_key`), so a
    /// thread the user put back is left there: kept in the account's store (`RECHECKED`).
    rechecked: Mutex<Vec<String>>,
}

impl Client {
    pub fn new(config: Config, refresh_token: String, account: String) -> Self {
        let quota = crate::quota::of(&account);
        Self {
            quota,
            config,
            refresh_token: Mutex::new(refresh_token),
            access: Mutex::new(None),
            granted: Mutex::new(None),
            deadline: None,
            account,
            address: String::new(),
            archive_label: None,
            done_labelled: Mutex::default(),
            writes: AtomicU64::new(0),
            rows: Mutex::new(HashMap::new()),
            rows_kept_in: Mutex::new(None),
            listed_in: Mutex::new(None),
            fetching: Mutex::new(HashSet::new()),
            fetched: Condvar::new(),
            clock: crate::listing::CountClock::default(),
            contacts: std::sync::OnceLock::new(),
            recheck_on: std::sync::atomic::AtomicBool::new(false),
            rechecked: Mutex::default(),
        }
    }

    /// The same connection, whose requests (token renewals too) end by `deadline`: each
    /// waits at most until then, and none starts after. Memory only.
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// The same connection, with the account's inbox categories on or off
    /// (`Settings::has_split`): off, as it starts, what Gmail put in People is left there
    /// (`recheck`).
    pub fn with_categories(self, on: bool) -> Self {
        self.recheck_on.store(on, Ordering::Relaxed);
        self
    }

    /// The same connection, knowing the account's address (`address`).
    pub fn with_address(mut self, address: &str) -> Self {
        self.address = address.to_string();
        self
    }

    /// With Done adding one of the user's labels as it archives (`archive_label`). Gmail's
    /// own Trash, Spam, Sent and Drafts are kept whatever else is chosen.
    pub fn with_mailboxes(mut self, mailboxes: &crate::settings::Mailboxes) -> Self {
        self.archive_label = mailboxes
            .archive
            .clone()
            .filter(|label| label.starts_with("Label_") && is_label_id(label));
        self
    }

    /// The one call a change is (`one_call`), the same for every thread: Done adds the
    /// chosen archive label (`archive_label`). `None` too for Undo with one chosen, which
    /// is each thread's own (`unarchive_body`).
    fn call_of(&self, change: Change) -> Option<(&'static str, serde_json::Value)> {
        match (change, self.archive_label.as_deref()) {
            (Change::Archive, Some(label)) => Some(("modify", labels_body(&[label], &["INBOX"]))),
            (Change::Unarchive, Some(_)) => None,
            _ => one_call(change),
        }
    }

    /// Before Done with an archive label goes out: the threads (by row id, a message's
    /// row standing for its thread) whose listed rows do not have the label yet, for Undo
    /// to take it off them alone. One not listed is taken as without it.
    fn note_done(&self, ids: &[String], change: Change) {
        let Some(label) = self.archive_label.as_deref() else {
            return;
        };
        if change != Change::Archive {
            return;
        }
        let rows = self.rows.lock().unwrap();
        let mut labelled = self.done_labelled.lock().unwrap();
        for id in ids {
            let thread = message_row(id).map_or(id.as_str(), |(thread, _)| thread);
            let had = rows
                .iter()
                .any(|((t, _), (_, row))| t == thread && row.labels.iter().any(|l| l == label));
            if !had {
                labelled.insert(thread.to_string());
            }
        }
    }

    /// Undo's (or Move to Inbox's) body for a thread with an archive label chosen: back to
    /// the inbox, and the label off only where Done put it there (`done_labelled`).
    fn unarchive_body(&self, id: &str, label: &str) -> serde_json::Value {
        let thread = message_row(id).map_or(id, |(thread, _)| thread);
        if self.done_labelled.lock().unwrap().remove(thread) {
            labels_body(&["INBOX"], &[label])
        } else {
            labels_body(&["INBOX"], &[])
        }
    }

    /// The account's S/MIME certificates.
    fn keys(&self) -> crate::smime::Keys {
        crate::smime::Keys::of(&self.account, &self.address)
    }

    /// How long the next request may take (`http::within`).
    fn timeout(&self, most: Duration) -> Result<Duration> {
        crate::http::within(self.deadline, most)
    }

    fn remember(&self, access_token: String, expires_in: u64, scope: Option<String>) {
        // Refresh a minute early so a token never expires mid-request.
        let expiry = SystemTime::now() + Duration::from_secs(expires_in.saturating_sub(60));
        *self.access.lock().unwrap() = Some((access_token, expiry));
        if let Some(scope) = scope {
            *self.granted.lock().unwrap() = Some(scope);
        }
    }

    /// The account's Google profile photo, downloaded (about 128 px). It is only ever
    /// fetched from Google's own image host, over HTTPS.
    pub fn profile_photo(&self) -> Result<Photo> {
        let people = http()
            .get(PEOPLE_ME)
            .query("personFields", "photos")
            .query("sources", "READ_SOURCE_TYPE_PROFILE")
            .timeout(HTTP_TIMEOUT);
        match self.authorized(&people, Payload::None)? {
            Ok(response) => {
                let person: ProfilePhotos = response.into_json()?;
                return match own_photo(&person.photos).and_then(photo_link) {
                    Some(link) => Ok(photo_bytes(&link)?.map_or(Photo::NoPhoto, Photo::Image)),
                    None => Ok(Photo::NoPhoto),
                };
            }
            // Not turned on in the Cloud project, or not for this sign-in: the basic profile.
            Err(crate::http::Error::Status(400..=499, _)) => {}
            Err(error) => return Err(error.into()),
        }
        let response =
            self.authorized(&http().get(USERINFO).timeout(HTTP_TIMEOUT), Payload::None)?;
        let info: serde_json::Value = match response {
            Ok(response) => response.into_json()?,
            Err(crate::http::Error::Status(401 | 403, _)) => return Ok(Photo::NotAllowed),
            Err(error) => return Err(error.into()),
        };
        let link = info.get("picture").and_then(|p| p.as_str());
        let Some(link) = link.and_then(photo_link) else {
            return Ok(Photo::NoPhoto);
        };
        Ok(photo_bytes(&link)?.map_or(Photo::NoPhoto, Photo::Unchecked))
    }

    fn signed_out(&self) -> anyhow::Error {
        SignedOut {
            account: self.account.clone(),
        }
        .into()
    }

    fn cached_access(&self) -> Option<String> {
        let access = self.access.lock().unwrap();
        let (token, expiry) = access.as_ref()?;
        (SystemTime::now() < *expiry).then(|| token.clone())
    }

    /// An access token that is good for at least a minute. `SignedOut` (for this account)
    /// when Google has ended the sign-in: its refresh token is forgotten then, unless another
    /// process saved a newer one meanwhile, which is used instead (`oauth::renew`).
    fn access_token(&self) -> Result<String> {
        if let Some(token) = self.cached_access() {
            return Ok(token);
        }
        let mut refresh = self.refresh_token.lock().unwrap();
        // Renewed by another thread while this one waited.
        if let Some(token) = self.cached_access() {
            return Ok(token);
        }
        let (tokens, changed) = crate::oauth::renew(
            &refresh,
            || stored_refresh_token(&self.account),
            || forget_refresh_token(&self.account),
            |token| {
                let mut form = vec![("grant_type", "refresh_token"), ("refresh_token", token)];
                form.extend(self.config.fields());
                // Counted before each try: a second one gets only what the first left.
                token_request(&form, self.timeout(HTTP_TIMEOUT)?)
            },
        )
        .map_err(|e| {
            if e.is::<SignedOut>() {
                self.signed_out()
            } else {
                e
            }
        })?;
        if let Some(changed) = changed {
            *refresh = changed;
        }
        self.remember(tokens.access_token.clone(), tokens.expires_in, tokens.scope);
        Ok(tokens.access_token)
    }

    /// Whether the sign-in may prove the account's address to the push server: `NeedsSignIn`
    /// when it was made without it (before the app asked for push). Blocking (network when
    /// the token is renewed).
    pub(crate) fn check_push(&self) -> Result<()> {
        self.access_token()?;
        let granted = self.granted.lock().unwrap().clone();
        let has_email = granted.is_some_and(|scope| has_email_scope(&scope));
        if !has_email {
            return Err(crate::push::NeedsSignIn.into());
        }
        Ok(())
    }

    /// An access token for the push server's proof (`push.rs`), which asks Google whose it
    /// is: a separate token good only for the account's address (`userinfo.email`), asked
    /// for by a refresh grant with that one scope, so the push server never holds one that
    /// can read mail. RFC 6749 section 6 lets a refresh ask for a subset of what was granted;
    /// Google's own pages do not list `scope` for a refresh, so when Google refuses it (or
    /// answers without the address's scope) the sign-in's own token is sent instead, as
    /// before. Offline is not a refusal: it fails. Neither token is kept, logged or handed to
    /// the app. `NeedsSignIn` as `check_push`. Blocking (network).
    pub(crate) fn push_token(&self) -> Result<String> {
        self.check_push()?;
        let refresh = self.refresh_token.lock().unwrap().clone();
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("scope", EMAIL_SCOPE),
        ];
        form.extend(self.config.fields());
        match token_request(&form, self.timeout(HTTP_TIMEOUT)?) {
            Ok(reply) if reply.scope.as_deref().is_some_and(has_email_scope) => {
                Ok(reply.access_token)
            }
            Err(error) if error.is::<Offline>() => Err(error),
            // Refused (or not the address's): the sign-in's own token, renewed if need be.
            _ => self.access_token(),
        }
    }

    /// Makes a request with the access token. A refused token is renewed and the request
    /// made once more (refused, so Gmail did nothing with it). Whether the sign-in itself
    /// has ended only the renewal can say: see `access_token`.
    fn authorized(
        &self,
        request: &crate::http::Request,
        payload: Payload<'_>,
    ) -> Result<Result<crate::http::Response, crate::http::Error>> {
        let cost = crate::quota::cost_of(request.method(), request.url());
        self.authorized_as(request, payload, request.method() != "GET", cost)
    }

    /// `authorized`, saying whether the request changes anything (`write`): a batch of
    /// reads is a POST, and changes nothing. Each try first takes `cost` quota units
    /// (waiting for them when Gmail's rate limit would be passed).
    fn authorized_as(
        &self,
        request: &crate::http::Request,
        payload: Payload<'_>,
        write: bool,
        cost: u32,
    ) -> Result<Result<crate::http::Response, crate::http::Error>> {
        let mut renewed = false;
        loop {
            self.quota.take_by(cost, self.deadline)?;
            let token = self.access_token()?;
            let mut call = request
                .clone()
                .set("Authorization", &format!("Bearer {token}"));
            if self.deadline.is_some() {
                // Waiting for units and renewing the token took some of the time: what is
                // left is counted now, right before the request (the extension's requests
                // are all plain API calls, so `HTTP_TIMEOUT` is their own limit too).
                call = call.timeout(self.timeout(HTTP_TIMEOUT)?);
            }
            let result = match payload {
                Payload::None => call.call(),
                Payload::Json(value) => call.send_json(value),
                Payload::Bytes(bytes) => call.send_bytes(bytes),
            };
            if renewed || !matches!(result, Err(crate::http::Error::Status(401, _))) {
                // Whatever the answer: a write with a lost one may have been carried out.
                if write {
                    self.writes.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(result);
            }
            self.forget_access(&token);
            renewed = true;
        }
    }

    /// Drops `refused`, unless another thread has put a newer token in its place.
    fn forget_access(&self, refused: &str) {
        let mut access = self.access.lock().unwrap();
        if access.as_ref().is_some_and(|(token, _)| token == refused) {
            *access = None;
        }
    }

    fn send<T: serde::de::DeserializeOwned>(
        &self,
        request: crate::http::Request,
        body: Option<serde_json::Value>,
    ) -> Result<T> {
        // Gmail limits how many requests a user may make per minute. When it says so, the
        // account's bucket pauses every request (`quota`), and this one tries once more
        // after the pause; the app keeps trying in its own time after that.
        let mut retried = false;
        loop {
            let result = self.authorized(
                &request.clone().timeout(self.timeout(HTTP_TIMEOUT)?),
                body.as_ref().map_or(Payload::None, Payload::Json),
            )?;
            if let Err(crate::http::Error::Status(code @ (403 | 429), response)) = result {
                let asked = retry_after(response.header("Retry-After"));
                let text = response.into_string().unwrap_or_default();
                if is_rate_limited(code, &text) {
                    note_slow_down(code, &text, asked);
                    self.quota.slow_down(asked);
                }
                let pause = self.quota.paused_for();
                let in_time = self
                    .deadline
                    .is_none_or(|deadline| Instant::now() + pause < deadline);
                if !retried && pause <= MOST_WAIT && in_time && is_rate_limited(code, &text) {
                    // The next try takes its units after the pause (`authorized`).
                    retried = true;
                    continue;
                }
                return Err(api_error(code, &text));
            }
            // Gmail answers "204 No Content" (an empty body) when a filtered list has
            // nothing in it, such as no unread mail. That is an empty object, not an error.
            let text = self
                .finish(result)?
                .into_string()
                .context("reading Gmail's reply")
                .context(MayHaveArrived)?;
            let text = if text.trim().is_empty() {
                "{}"
            } else {
                text.as_str()
            };
            // Accepted, so it was carried out, whatever is wrong with the answer.
            return serde_json::from_str(text)
                .context("reading Gmail's reply")
                .context(MayHaveArrived);
        }
    }

    /// Uploads a whole RFC 5322 message with its JSON metadata in one multipart request
    /// (Gmail's media upload, needed for messages with attachments).
    fn upload<T: serde::de::DeserializeOwned>(
        &self,
        request: crate::http::Request,
        metadata: serde_json::Value,
        raw: &[u8],
    ) -> Result<T> {
        let boundary = format!("nimbra-{}", random_hex(12)?);
        let mut body = format!(
            "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n--{boundary}\r\nContent-Type: message/rfc822\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(raw);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let request = request
            .query("uploadType", "multipart")
            .timeout(Duration::from_secs(180))
            .set(
                "Content-Type",
                &format!("multipart/related; boundary={boundary}"),
            );
        let result = self.authorized(&request, Payload::Bytes(&body))?;
        self.finish(result)?
            .into_json()
            .context("reading Gmail's reply")
            .context(MayHaveArrived)
    }

    /// Turns a ureq result into the response or a readable error.
    fn finish(
        &self,
        result: Result<crate::http::Response, crate::http::Error>,
    ) -> Result<crate::http::Response> {
        match result {
            Ok(response) => Ok(response),
            // Refused with a new token as well. The sign-in just gave that token, so this
            // is Gmail's trouble, and no reason to sign out and delete anything.
            Err(crate::http::Error::Status(401, _)) => Err(anyhow!(
                "Gmail did not accept the request. Try again in a moment."
            )),
            Err(crate::http::Error::Status(code, response)) => {
                Err(api_error(code, &response.into_string().unwrap_or_default()))
            }
            Err(error) if error.never_left() => Err(Offline.into()),
            Err(_) => Err(anyhow::Error::new(Offline).context(MayHaveArrived)),
        }
    }

    /// How many changes have been asked of Gmail through this connection.
    pub fn writes(&self) -> u64 {
        self.writes.load(Ordering::Relaxed)
    }

    /// Forgets the list rows kept in memory.
    pub fn forget_rows(&self) {
        self.rows.lock().unwrap().clear();
    }

    /// Takes up the rows kept in the account's store, and keeps them there from now on.
    /// Blocking.
    pub fn keep_rows_in(&self, store: &Arc<Store>) {
        let kept: Vec<KeptRow> = store.load(ROWS).unwrap_or_default();
        let mut rows = self.rows.lock().unwrap();
        for (id, recipient, version, row) in kept {
            rows.entry((id, recipient)).or_insert((version, row));
        }
        drop(rows);
        let mut checked: Vec<String> = store.load(RECHECKED).unwrap_or_default();
        let mut rechecked = self.rechecked.lock().unwrap();
        checked.retain(|key| !rechecked.contains(key));
        checked.append(&mut rechecked);
        *rechecked = checked;
        drop(rechecked);
        *self.rows_kept_in.lock().unwrap() = Some(store.clone());
    }

    /// Looks in the account's mail store for rows memory does not have, and keeps the rows
    /// fetched there from now on (`Provider::keep_listed_in`).
    pub fn keep_listed_in(&self, db: &Arc<MailStore>) {
        *self.listed_in.lock().unwrap() = Some(db.clone());
    }

    /// The rows the mail store has of `threads` at their versions, put where `rows` has
    /// none (and in memory too). Blocking (disk).
    fn listed_rows(&self, threads: &[ListedThread], rows: &mut [Option<Summary>], recipient: bool) {
        let Some(db) = self.listed_in.lock().unwrap().clone() else {
            return;
        };
        let open: Vec<usize> = (0..threads.len()).filter(|&k| rows[k].is_none()).collect();
        let keys: Vec<(String, bool)> = open
            .iter()
            .map(|&k| (threads[k].id.clone(), recipient))
            .collect();
        // The store is a shortcut: when it cannot be read, Gmail is asked.
        let Ok(found) = db.listed(&keys) else {
            return;
        };
        for (k, found) in open.into_iter().zip(found) {
            let thread = &threads[k];
            let version = Self::row_version(&thread.history_id);
            if let Some((kept, row)) = found
                && !version.is_empty()
                && kept == version
                && row.senders.len() == row.message_count
                && !self.unchecked(&row)
            {
                self.keep_row(&thread.id, &thread.history_id, recipient, &row);
                rows[k] = Some(row);
            }
        }
    }

    /// Keeps freshly fetched rows in the mail store too, at their versions.
    fn keep_listed(&self, fetched: Vec<(String, String, Summary)>, recipient: bool) {
        let Some(db) = self.listed_in.lock().unwrap().clone() else {
            return;
        };
        let rows = fetched
            .into_iter()
            .filter_map(|(id, version, row)| {
                let version = Self::row_version(&version);
                (!version.is_empty()).then_some((id, recipient, version, row))
            })
            .collect();
        db.keep_listed_soon(rows);
    }

    /// Saves the newest rows. Blocking.
    fn save_rows(&self) {
        const KEPT_ROWS: usize = 600;
        let Some(store) = self.rows_kept_in.lock().unwrap().clone() else {
            return;
        };
        let taken = store.snapshot();
        let mut kept: Vec<KeptRow> = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .map(|((id, recipient), (version, row))| {
                (id.clone(), *recipient, version.clone(), row.clone())
            })
            .collect();
        kept.sort_by_key(|(_, _, _, row)| std::cmp::Reverse(row.timestamp_ms));
        kept.truncate(KEPT_ROWS);
        if store.save_newest(ROWS, &kept, taken).is_err() {
            eprintln!("nimbra: could not save the list rows");
        }
    }

    /// The key a list row is kept under: its history id as listed, tagged with the rows'
    /// format (a row kept in an older one, before it knew its brand say, is read again
    /// once, though its thread hasn't changed). Empty without a history id.
    fn row_version(version: &str) -> String {
        if version.is_empty() {
            String::new()
        } else {
            format!("r{}:{version}", crate::listing::ROWS)
        }
    }

    /// The row kept for a thread, if its thread has not changed since (`version`: its
    /// history id as listed; without one there is none).
    fn kept_row(&self, id: &str, version: &str, recipient: bool) -> Option<Summary> {
        let version = Self::row_version(version);
        if version.is_empty() {
            return None;
        }
        let rows = self.rows.lock().unwrap();
        let (kept, row) = rows.get(&(id.to_string(), recipient))?;
        // Kept before rows knew their senders (blocked senders need them).
        (*kept == version && row.senders.len() == row.message_count && !self.unchecked(row))
            .then(|| row.clone())
    }

    /// A kept row of a thread `recheck` would check and has not yet, at its number of
    /// messages: fetched again once, for it to be (its headers' shapes are not kept).
    fn unchecked(&self, row: &Summary) -> bool {
        if !self.recheck_on.load(Ordering::Relaxed) || row.shapes.len() == row.message_count {
            return false;
        }
        self.contacts
            .get()
            .is_some_and(|contacts| to_recheck(row, &**contacts))
            && !self.was_rechecked(&checked_key(row))
    }

    /// Keeps a row fetched for a thread at `version` (its history id as listed).
    fn keep_row(&self, id: &str, version: &str, recipient: bool, row: &Summary) {
        const MOST_ROWS: usize = 5000;
        let version = Self::row_version(version);
        if version.is_empty() {
            return;
        }
        let mut rows = self.rows.lock().unwrap();
        if rows.len() >= MOST_ROWS {
            rows.clear();
        }
        rows.insert((id.to_string(), recipient), (version, row.clone()));
    }

    /// The account's address and its current history id (the point to sync from).
    pub fn profile(&self) -> Result<(String, String)> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Profile {
            email_address: String,
            history_id: String,
        }
        let profile: Profile = self.send(http().get(&format!("{API}/profile")), None)?;
        Ok((profile.email_address, profile.history_id))
    }

    /// Asks Gmail to tell `topic` (a Pub/Sub topic, `projects/<id>/topics/<name>`) about
    /// every change to the inbox (`users.watch`, labels INBOX, include), for push. Calling
    /// it again renews it. The history id it starts from and when it ends (Unix ms: within
    /// a week, so it is renewed before then). 100 quota units. Blocking (network).
    pub fn watch(&self, topic: &str) -> Result<(String, i64)> {
        self.watch_labels(topic, false)
    }

    /// As `watch`, for every change to the mailbox except to messages in Sent, Drafts,
    /// Spam or Trash (labels SENT, DRAFT, SPAM, TRASH, exclude): the inbox and the user's
    /// own labels, those made later too. Gmail keeps one watch per mailbox, so this
    /// replaces an inbox one (and `watch` replaces this). 100 quota units. Blocking
    /// (network).
    pub fn watch_all(&self, topic: &str) -> Result<(String, i64)> {
        self.watch_labels(topic, true)
    }

    fn watch_labels(&self, topic: &str, all: bool) -> Result<(String, i64)> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Watching {
            history_id: String,
            expiration: String,
        }
        if !is_topic(topic) {
            bail!("That is not a Pub/Sub topic.");
        }
        let body = if all {
            serde_json::json!({
                "topicName": topic,
                "labelIds": ["SENT", "DRAFT", "SPAM", "TRASH"],
                "labelFilterBehavior": "exclude",
            })
        } else {
            serde_json::json!({
                "topicName": topic,
                "labelIds": ["INBOX"],
                "labelFilterBehavior": "include",
            })
        };
        let watching: Watching = self.send(http().post(&format!("{API}/watch")), Some(body))?;
        let expiration = watching
            .expiration
            .trim()
            .parse::<i64>()
            .context("reading Gmail's reply")?;
        if !is_history_id(&watching.history_id) {
            bail!("Gmail answered the watch with an unexpected history id");
        }
        Ok((watching.history_id, expiration))
    }

    /// Stops every watch of the mailbox (`users.stop`): no more changes go to the push
    /// topic. 50 quota units. Blocking (network).
    pub fn stop_watch(&self) -> Result<()> {
        let _: serde_json::Value = self.send(
            http().post(&format!("{API}/stop")),
            Some(serde_json::json!({})),
        )?;
        Ok(())
    }

    /// Everything that changed in the mailbox since `start` (a history id), in Gmail's own
    /// change feed. Fails with [`HistoryExpired`] when that point is too old to sync from
    /// (Gmail keeps about a week) or too much has changed, so the caller fetches afresh.
    pub fn history(&self, start: &str) -> Result<Changes> {
        #[derive(Deserialize, Default)]
        #[serde(rename_all = "camelCase")]
        struct Page {
            #[serde(default)]
            history: Vec<Record>,
            next_page_token: Option<String>,
            history_id: Option<String>,
        }
        #[derive(Deserialize, Default)]
        #[serde(rename_all = "camelCase")]
        struct Record {
            #[serde(default)]
            id: String,
            #[serde(default)]
            messages: Vec<Ref>,
            #[serde(default)]
            messages_added: Vec<Wrapped>,
            #[serde(default)]
            messages_deleted: Vec<Wrapped>,
            #[serde(default)]
            labels_added: Vec<Wrapped>,
            #[serde(default)]
            labels_removed: Vec<Wrapped>,
        }
        #[derive(Deserialize)]
        struct Wrapped {
            message: Ref,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Ref {
            #[serde(default)]
            thread_id: String,
            #[serde(default)]
            label_ids: Vec<String>,
        }
        if !start.chars().all(|c| c.is_ascii_digit()) || start.is_empty() {
            bail!(HistoryExpired);
        }
        let mut changes = Changes::default();
        let mut token: Option<String> = None;
        let mut saw_records = false;
        let mut max_record_id: Option<u64> = None;
        for _ in 0..HISTORY_PAGES {
            let mut request = http()
                .get(&format!("{API}/history"))
                .query("startHistoryId", start)
                .query("maxResults", "500");
            if let Some(token) = &token {
                request = request.query("pageToken", token);
            }
            let page: Page = match self.send(request, None) {
                Ok(page) => page,
                Err(error) if error.to_string().starts_with("Gmail error 404") => {
                    return Err(HistoryExpired.into());
                }
                Err(error) => return Err(error),
            };
            for record in page.history {
                saw_records = true;
                if let Ok(id) = record.id.parse::<u64>() {
                    max_record_id = Some(max_record_id.map_or(id, |prev| prev.max(id)));
                }
                for added in &record.messages_added {
                    let labels = &added.message.label_ids;
                    let has = |l: &str| labels.iter().any(|x| x == l);
                    // Any unread message landing in the inbox counts, including one you sent
                    // to yourself (it carries both SENT and INBOX). Drafts never do.
                    if has("INBOX") && has("UNREAD") && !has("DRAFT") {
                        changes
                            .new_unread_inbox
                            .push(added.message.thread_id.clone());
                    } else if filed_unread(labels) {
                        changes
                            .new_unread_elsewhere
                            .push(added.message.thread_id.clone());
                    }
                }
                let touched = record.messages.iter().chain(
                    [
                        &record.messages_added,
                        &record.messages_deleted,
                        &record.labels_added,
                        &record.labels_removed,
                    ]
                    .into_iter()
                    .flatten()
                    .map(|w| &w.message),
                );
                for message in touched {
                    let id = &message.thread_id;
                    if is_id(id) && !changes.threads.contains(id) {
                        changes.threads.push(id.clone());
                    }
                }
            }
            if let Some(latest) = page.history_id {
                changes.latest = latest;
            }
            match page.next_page_token {
                Some(next) => token = Some(next),
                None => {
                    // A thread with several new messages is named once, at its first.
                    let mut seen = std::collections::HashSet::new();
                    changes
                        .new_unread_inbox
                        .retain(|thread| seen.insert(thread.clone()));
                    // Once, and not again when it is new in the inbox too.
                    changes
                        .new_unread_elsewhere
                        .retain(|thread| seen.insert(thread.clone()));
                    if !saw_records {
                        // Do not jump ahead to a higher top-level historyId when no history
                        // records came back: Gmail's history index can briefly lag behind
                        // the mailbox historyId, and advancing past it would skip arrivals.
                        changes.latest = start.to_string();
                    } else if let Some(max_id) = max_record_id {
                        changes.latest = max_id.to_string();
                    } else if changes.latest.is_empty() {
                        changes.latest = start.to_string();
                    }
                    return Ok(changes);
                }
            }
        }
        // Too much has changed to apply piece by piece.
        Err(HistoryExpired.into())
    }

    /// The newest threads of a mailbox, with enough detail for the list.
    /// One page of a mailbox, and the token for the next page if there is one.
    pub fn threads_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        let listing = self.list(view, label_id, limit, page)?;
        let next = listing.next_page_token;
        // In Sent and Drafts the interesting person is the recipient, not you.
        let recipient = matches!(view, View::Sent | View::Drafts);
        let threads = listing.threads;

        // Rows of threads that have not moved are kept, in memory or in the mail store;
        // the others are fetched, all of them in one batch request.
        let mut rows: Vec<Option<Summary>> = threads
            .iter()
            .map(|t| self.kept_row(&t.id, &t.history_id, recipient))
            .collect();
        self.listed_rows(&threads, &mut rows, recipient);
        let changed: Vec<&ListedThread> = threads
            .iter()
            .zip(&rows)
            .filter(|(_, row)| row.is_none())
            .map(|(t, _)| t)
            .collect();
        if !changed.is_empty() {
            let mut fetched = self.rows_of(&changed, recipient)?.into_iter();
            for row in rows.iter_mut().filter(|row| row.is_none()) {
                // A thread gone since it was listed is left out of the page.
                *row = fetched.next().flatten();
            }
            self.save_rows();
        }
        Ok((rows.into_iter().flatten().collect(), next))
    }

    /// Fresh rows of listed threads, in their order (`None`: gone), kept in memory and in
    /// the mail store at the versions listed. A row another list is fetching already is
    /// waited for, not fetched again: the list and the search panel asking at once cost
    /// one fetch. Blocking (network).
    fn rows_of(&self, threads: &[&ListedThread], recipient: bool) -> Result<Vec<Option<Summary>>> {
        // Which of them this call fetches; the others are being fetched.
        let (mine, theirs): (Vec<&ListedThread>, Vec<&ListedThread>) = {
            let mut fetching = self.fetching.lock().unwrap();
            threads
                .iter()
                .partition(|t| fetching.insert((t.id.clone(), recipient)))
        };
        let mut found: HashMap<&str, Option<Summary>> = HashMap::new();
        if !mine.is_empty() {
            // Let go of them however the fetch ends, and wake whoever waits for them.
            struct Done<'a>(&'a Client, Vec<(String, bool)>);
            impl Drop for Done<'_> {
                fn drop(&mut self) {
                    let mut fetching = self.0.fetching.lock().unwrap();
                    for key in &self.1 {
                        fetching.remove(key);
                    }
                    drop(fetching);
                    self.0.fetched.notify_all();
                }
            }
            let _done = Done(
                self,
                mine.iter().map(|t| (t.id.clone(), recipient)).collect(),
            );
            let ids: Vec<String> = mine.iter().map(|t| t.id.clone()).collect();
            let rows = self.summaries(&ids, recipient)?;
            let mut kept = Vec::new();
            for (thread, row) in mine.iter().zip(rows) {
                if let Some(row) = &row {
                    self.keep_row(&thread.id, &thread.history_id, recipient, row);
                    kept.push((thread.id.clone(), thread.history_id.clone(), row.clone()));
                }
                found.insert(&thread.id, row);
            }
            self.keep_listed(kept, recipient);
        }
        if !theirs.is_empty() {
            self.wait_for_fetches(&theirs, recipient)?;
            let missed: Vec<&ListedThread> = theirs
                .iter()
                .copied()
                .filter(|t| {
                    let row = self.kept_row(&t.id, &t.history_id, recipient);
                    let hit = row.is_some();
                    found.insert(&t.id, row);
                    !hit
                })
                .collect();
            // Fetched at another version, gone, or the fetch failed: asked here.
            if !missed.is_empty() {
                let ids: Vec<String> = missed.iter().map(|t| t.id.clone()).collect();
                let rows = self.summaries(&ids, recipient)?;
                let mut kept = Vec::new();
                for (thread, row) in missed.iter().zip(rows) {
                    if let Some(row) = &row {
                        self.keep_row(&thread.id, &thread.history_id, recipient, row);
                        kept.push((thread.id.clone(), thread.history_id.clone(), row.clone()));
                    }
                    found.insert(&thread.id, row);
                }
                self.keep_listed(kept, recipient);
            }
        }
        Ok(threads
            .iter()
            .map(|t| found.remove(t.id.as_str()).flatten())
            .collect())
    }

    /// Waits until no other call is fetching these rows, at most a request's time (and
    /// never past the connection's deadline). Blocking.
    fn wait_for_fetches(&self, threads: &[&ListedThread], recipient: bool) -> Result<()> {
        let until = Instant::now() + self.timeout(HTTP_TIMEOUT)?;
        let mut fetching = self.fetching.lock().unwrap();
        while threads
            .iter()
            .any(|t| fetching.contains(&(t.id.clone(), recipient)))
        {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            fetching = self.fetched.wait_timeout(fetching, left).unwrap().0;
        }
        Ok(())
    }

    /// Fresh rows of several threads, in the order given: each its row, or `None` when the
    /// thread is gone. Gmail's batch requests carry them, one HTTP request per
    /// `MOST_CALLS` (50) threads instead of one per thread; a thread Gmail is too busy for
    /// is asked for again (three times, waiting longer each time) on its own. When Gmail
    /// does not answer a batch usably, its threads are fetched one by one as `summary`
    /// does. Fails as `summary` would: offline, signed out, or an error Gmail gave for a
    /// thread. Kept rows are not used, nor updated. Blocking (network).
    pub fn summaries(&self, ids: &[String], recipient: bool) -> Result<Vec<Option<Summary>>> {
        if ids.iter().any(|id| !is_id(id)) {
            bail!("unexpected thread id");
        }
        let mut rows = Vec::with_capacity(ids.len());
        // As many as the rate limit's bucket holds at once: 20 in the foreground, 10 in
        // the background.
        let size = crate::quota::batch_size(crate::quota::current(), THREAD_UNITS)
            .min(gmail_batch::MOST_CALLS);
        for chunk in ids.chunks(size) {
            rows.extend(self.summaries_batch(chunk, recipient)?);
        }
        self.recheck(&mut rows);
        Ok(rows)
    }

    /// `summaries` for one batch's worth of threads.
    fn summaries_batch(&self, ids: &[String], recipient: bool) -> Result<Vec<Option<Summary>>> {
        let settled = batched_rows(
            ids,
            recipient,
            |paths| self.batch(paths),
            // Some of it was too busy for Gmail.
            || self.quota.slow_down(None),
        )?;
        let open: Vec<&String> = ids
            .iter()
            .zip(&settled)
            .filter(|(_, row)| row.is_none())
            .map(|(id, _)| id)
            .collect();
        let mut fetched = self.one_by_one(&open, recipient)?;
        Ok(settled
            .into_iter()
            .map(|row| row.unwrap_or_else(|| fetched.next().flatten()))
            .collect())
    }

    /// Rows fetched one request each, a few side by side: what `summaries` falls back on.
    fn one_by_one(
        &self,
        ids: &[&String],
        recipient: bool,
    ) -> Result<std::vec::IntoIter<Option<Summary>>> {
        let mut rows: Vec<Option<Result<Option<Summary>>>> = Vec::new();
        rows.resize_with(ids.len(), || None);
        if !ids.is_empty() {
            self.access_token()?;
            let workers = 6.min(ids.len());
            let chunk = ids.len().div_ceil(workers);
            let priority = &crate::quota::context();
            std::thread::scope(|scope| {
                for (ids, out) in ids.chunks(chunk).zip(rows.chunks_mut(chunk)) {
                    scope.spawn(move || {
                        let _priority = crate::quota::enter(priority);
                        for (id, slot) in ids.iter().zip(out) {
                            *slot = Some(match self.summary(id, recipient) {
                                Ok(row) => Ok(Some(row)),
                                Err(error) if is_gone(&error) => Ok(None),
                                Err(error) => Err(error),
                            });
                        }
                    });
                }
            });
        }
        let rows: Result<Vec<Option<Summary>>> = rows.into_iter().flatten().collect();
        Ok(rows?.into_iter())
    }

    /// Sends a batch of GET calls (`gmail_batch`) for rows: `batch_calls` with reads.
    fn batch(&self, paths: &[String]) -> Result<Option<Vec<Option<gmail_batch::Reply>>>> {
        let calls: Vec<gmail_batch::Call> =
            paths.iter().cloned().map(gmail_batch::Call::get).collect();
        self.batch_calls(&calls, THREAD_UNITS, false)
    }

    /// Sends a batch of calls (`gmail_batch`), and gives each call's answer. `None` when
    /// Gmail answered, but not with a batch answer that can be read: the caller asks one
    /// by one instead. Fails when offline, signed out, or Gmail stays too busy. Each call
    /// is charged `unit` quota units, as on its own; `write` says the calls change
    /// something, so each counts in `writes`, and an answer lost on the way may have been
    /// carried out (`MayHaveArrived`).
    fn batch_calls(
        &self,
        calls: &[gmail_batch::Call],
        unit: u32,
        write: bool,
    ) -> Result<Option<Vec<Option<gmail_batch::Reply>>>> {
        let cost = (calls.len() as u32).saturating_mul(unit);
        self.batch_costing(calls, cost, unit, write)
    }

    /// `batch_calls` for calls that cost `cost` quota units in all, the dearest of them
    /// `unit`.
    fn batch_costing(
        &self,
        calls: &[gmail_batch::Call],
        cost: u32,
        unit: u32,
        write: bool,
    ) -> Result<Option<Vec<Option<gmail_batch::Reply>>>> {
        use std::io::Read as _;
        let boundary = format!("nimbra-{}", random_hex(12)?);
        let body = gmail_batch::body(&boundary, calls);
        let request = http()
            .post(gmail_batch::ENDPOINT)
            .timeout(HTTP_TIMEOUT)
            .set("Content-Type", &gmail_batch::content_type(&boundary));
        let lost = || {
            if write {
                anyhow::Error::new(Offline).context(MayHaveArrived)
            } else {
                Offline.into()
            }
        };
        // Gmail charges each call in it as on its own (a thread's metadata or a change to
        // it: 10). A batch costing more than one request may take of the bucket at once
        // takes the rest first, in pieces, so Gmail's per-minute limit is kept all the same.
        let piece = (crate::quota::batch_size(crate::quota::current(), unit) as u32)
            .saturating_mul(unit)
            .max(1);
        let mut retried = false;
        loop {
            let mut left = cost;
            while left > piece {
                self.quota.take_by(piece, self.deadline)?;
                left -= piece;
            }
            let result = self.authorized_as(&request, Payload::Bytes(&body), write, left)?;
            if write {
                // `authorized_as` counted the request: each call is a change of its own.
                self.writes
                    .fetch_add(calls.len().saturating_sub(1) as u64, Ordering::Relaxed);
            }
            match result {
                Ok(response) => {
                    let content_type = response.header("Content-Type").unwrap_or("").to_string();
                    let mut bytes = Vec::new();
                    if response
                        .into_reader()
                        .take(gmail_batch::MAX_REPLY_BYTES + 1)
                        .read_to_end(&mut bytes)
                        .is_err()
                    {
                        return Err(lost());
                    }
                    if bytes.len() as u64 > gmail_batch::MAX_REPLY_BYTES {
                        return Ok(None);
                    }
                    let Ok(text) = String::from_utf8(bytes) else {
                        return Ok(None);
                    };
                    return Ok(gmail_batch::parse(&content_type, &text, calls.len()).ok());
                }
                Err(crate::http::Error::Status(code @ (403 | 429), response)) => {
                    let asked = retry_after(response.header("Retry-After"));
                    let text = response.into_string().unwrap_or_default();
                    if !is_rate_limited(code, &text) {
                        return Ok(None);
                    }
                    note_slow_down(code, &text, asked);
                    self.quota.slow_down(asked);
                    if retried || self.quota.paused_for() > MOST_WAIT {
                        return Err(api_error(code, &text));
                    }
                    // Once more, after the pause (`authorized_as` waits it out).
                    retried = true;
                }
                // Gmail answered, but not to the batch.
                Err(crate::http::Error::Status(..)) => return Ok(None),
                // A read never left, or was lost on the way: nothing is unclear about what
                // Gmail did. A change that never left was not made either.
                Err(error) if !write || error.never_left() => {
                    return Err(Offline.into());
                }
                Err(_) => return Err(lost()),
            }
        }
    }

    /// Where the page after the first `count` threads starts, for a list that came from
    /// this Mac (and so has no page token). One request, for no thread's details.
    pub fn page_after(
        &self,
        view: View,
        label_id: Option<&str>,
        count: usize,
    ) -> Result<Option<String>> {
        Ok(self.list(view, label_id, count, None)?.next_page_token)
    }

    /// The thread with the email whose Message-ID this is (`Provider::find_message`):
    /// one `threads.list` searching `rfc822msgid:`, Spam and Trash included, asking for the
    /// thread's id alone. 10 quota units, at foreground priority. Blocking (network).
    pub fn find_message(&self, message_id: &str) -> Result<Option<String>> {
        let Some(request) = find_request(message_id) else {
            return Ok(None);
        };
        let listing: Listing = crate::quota::with(crate::quota::Priority::Foreground, || {
            self.send(request, None)
        })?;
        Ok(listing.threads.into_iter().next().map(|thread| thread.id))
    }

    /// How many threads Gmail's search finds for `query`, by the estimate `threads.list`
    /// gives with its first page (`resultSizeEstimate`): one request of one thread's id,
    /// 10 quota units, at foreground priority. `None` when Gmail gives no estimate; an
    /// empty or blank query is `Some(0)`, exact, with no request. Blocking (network).
    pub fn search_count(&self, query: &str) -> Result<Option<SearchCount>> {
        if query.trim().is_empty() {
            return Ok(Some(SearchCount::NONE));
        }
        let request = count_request(query)?;
        let listing: CountListing = crate::quota::with(crate::quota::Priority::Foreground, || {
            self.send(request, None)
        })?;
        Ok(count_of(&listing))
    }

    fn list(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<Listing> {
        let mut request = http()
            .get(&format!("{API}/threads"))
            .query("maxResults", &limit.to_string())
            // Only what a page needs (partial response): `Listing`.
            .query("fields", "threads(id,historyId),nextPageToken");
        if let Some(page) = page {
            if page.len() > 512 || !page.chars().all(|c| c.is_ascii_graphic()) {
                bail!("unexpected page token");
            }
            request = request.query("pageToken", page);
        }
        // Kept on this Mac only.
        let Some(scope) = Scope::of(view, label_id)? else {
            return Ok(Listing::default());
        };
        self.send(scope.apply(request, None), None)
    }

    /// Which threads of a run of listed rows have files attached and invitations
    /// (`Provider::attachment_flags`), as Gmail's `has:attachment` and `filename:ics` say
    /// (`listed_with`): the second only when any has files, as Gmail counts an invitation's
    /// calendar as a file, then the parts of each with both (`other_files`). A second list
    /// that fails leaves the invitations not known, to be asked again, and keeps the files.
    /// Blocking (network: 10 units a page or thread).
    pub fn attachment_flags(
        &self,
        view: View,
        label_id: Option<&str>,
        page: &[String],
        newest_ms: i64,
    ) -> Result<Vec<Attached>> {
        let files = self.listed_with("has:attachment", view, label_id, page, newest_ms)?;
        let invites = if files.contains(&Some(true)) {
            self.listed_with("filename:ics", view, label_id, page, newest_ms)
                .unwrap_or_else(|_| vec![None; page.len()])
        } else {
            files.clone()
        };
        Ok(attached(page, files, invites, |id| {
            self.other_files(id).ok()
        }))
    }

    /// Whether a thread has files attached other than an invitation's calendar
    /// (`Summary::has_attachments`), from its messages' part tree alone (`PART_TREE_DEPTH`
    /// deep: types, names and headers, no bodies); for a message row, that message.
    /// Blocking (network: 10 units, 5 for a message).
    fn other_files(&self, id: &str) -> Result<bool> {
        #[derive(Deserialize)]
        struct Thread {
            #[serde(default)]
            messages: Vec<Message>,
        }
        #[derive(Deserialize)]
        struct Message {
            payload: Option<Part>,
        }
        let tree = part_tree(PART_TREE_DEPTH);
        // One message's own parts, for a message row.
        if message_row(id).is_some() {
            let path = target(id).context("unexpected message id")?;
            let message: Message = self.send(
                http()
                    .get(&format!("{API}/{path}"))
                    .query("format", "full")
                    .query("fields", &format!("payload({tree})")),
                None,
            )?;
            return Ok(message
                .payload
                .is_some_and(|payload| other_file(&payload, false)));
        }
        if !is_id(id) {
            bail!("unexpected thread id");
        }
        let fields = format!("messages(payload({tree}))");
        let thread: Thread = self.send(
            http()
                .get(&format!("{API}/threads/{id}"))
                .query("format", "full")
                .query("fields", &fields),
            None,
        )?;
        Ok(thread
            .messages
            .iter()
            .filter_map(|m| m.payload.as_ref())
            .any(|payload| other_file(payload, false)))
    }

    /// Which threads of a run of listed rows Gmail finds with `words`: one more
    /// `threads.list` of the same mailbox, threads dated up to a day past the newest row
    /// (`newest_ms`; a day, as Gmail may read a date in its own time zone), newest first as
    /// the rows are. No earlier bound: a thread whose only file came long before its latest
    /// message would be left out. It is read until it ends or passes the rows (a thread not
    /// among them after one that is: the rows are a run of the mailbox's threads in the
    /// same order), at most `ATTACHMENT_PAGES` pages of `ATTACHMENT_PAGE`. Each of `page`
    /// (their ids, in order): `Some(true)` when listed, `Some(false)` when the list was
    /// read past the rows and it was not, else `None`. For message rows, `messages.list`
    /// (5 units) the same way.
    fn listed_with(
        &self,
        words: &str,
        view: View,
        label_id: Option<&str>,
        page: &[String],
        newest_ms: i64,
    ) -> Result<Vec<Option<bool>>> {
        let messages = page.iter().any(|id| message_row(id).is_some());
        if page
            .iter()
            .any(|id| target(id).is_none() || message_row(id).is_some() != messages)
        {
            bail!("unexpected thread id");
        }
        let Some(scope) = Scope::of(view, label_id)? else {
            return Ok(vec![None; page.len()]);
        };
        let (list, fields) = if messages {
            ("messages", "messages(id,threadId),nextPageToken")
        } else {
            ("threads", "threads(id),nextPageToken")
        };
        let before = newest_ms.div_euclid(1000) + DAY_SECONDS;
        let words = format!("{words} before:{before}");
        page_with_files(page, |token| {
            let mut request = http()
                .get(&format!("{API}/{list}"))
                .query("maxResults", &ATTACHMENT_PAGE.to_string())
                .query("fields", fields);
            if let Some(token) = token {
                request = request.query("pageToken", token);
            }
            let request = scope.apply(request, Some(&words));
            if messages {
                let listed: ListedMessages = self.send(request, None)?;
                return Ok(listed.into_rows());
            }
            self.send(request, None)
        })
    }

    pub fn summary(&self, id: &str, recipient: bool) -> Result<Summary> {
        if !is_id(id) {
            bail!("unexpected thread id");
        }
        let mut request = http().get(&format!("{API}/threads/{id}"));
        for (name, value) in METADATA {
            request = request.query(name, value);
        }
        let thread: Thread = self.send(request, None)?;
        Ok(summary_of(thread, recipient))
    }

    /// A page of the newest messages' people: in Sent, or of what came in that a person
    /// may have written (not Promotions, Social, Updates or Forums). The ids, then each
    /// message's From, To and Cc only: 5 units for the page and 5 a message.
    pub fn people_page(
        &self,
        sent: bool,
        page: Option<&str>,
    ) -> Result<(Vec<Met>, Option<String>)> {
        #[derive(Deserialize, Default)]
        #[serde(rename_all = "camelCase")]
        struct Ids {
            #[serde(default)]
            messages: Vec<Id>,
            next_page_token: Option<String>,
        }
        #[derive(Deserialize)]
        struct Id {
            id: String,
        }
        let mut request = http()
            .get(&format!("{API}/messages"))
            .query("maxResults", &PEOPLE_PAGE.to_string());
        if let Some(page) = page {
            if page.len() > 512 || !page.chars().all(|c| c.is_ascii_graphic()) {
                bail!("unexpected page token");
            }
            request = request.query("pageToken", page);
        }
        let request = if sent {
            request.query("labelIds", "SENT")
        } else {
            request.query(
                "q",
                "-in:sent -in:drafts -in:chats -category:promotions -category:social \
                 -category:updates -category:forums",
            )
        };
        let listing: Ids = self.send(request, None)?;
        let ids: Vec<&str> = listing
            .messages
            .iter()
            .map(|m| m.id.as_str())
            .filter(|id| is_id(id))
            .collect();
        self.access_token()?;
        let mut found: Vec<Option<Result<RawMessage>>> = Vec::new();
        found.resize_with(ids.len(), || None);
        let workers = 4.min(ids.len().max(1));
        let priority = &crate::quota::context();
        std::thread::scope(|scope| {
            let chunk = ids.len().div_ceil(workers).max(1);
            for (ids, out) in ids.chunks(chunk).zip(found.chunks_mut(chunk)) {
                scope.spawn(move || {
                    let _priority = crate::quota::enter(priority);
                    for (id, slot) in ids.iter().zip(out) {
                        *slot = Some(
                            self.send(
                                http()
                                    .get(&format!("{API}/messages/{id}"))
                                    .query("format", "metadata")
                                    .query("metadataHeaders", "From")
                                    .query("metadataHeaders", "To")
                                    .query("metadataHeaders", "Cc")
                                    .query("metadataHeaders", "Date"),
                                None,
                            ),
                        );
                    }
                });
            }
        });
        let mut people = Vec::new();
        let mut failed = None;
        for result in found.into_iter().flatten() {
            match result {
                Ok(message) => people.push(met(&message)),
                // Deleted since it was listed, most likely: the rest are still good.
                Err(error) => failed = Some(error),
            }
        }
        if let Some(error) = failed
            && people.is_empty()
        {
            return Err(error);
        }
        Ok((people, listing.next_page_token))
    }

    /// A page of a mailbox's messages, one row each (`Provider::messages_page`): the ids
    /// from `messages.list` (5 quota units), then each message's metadata in batch
    /// requests (`message_path`, 5 units each). A message gone since it was listed is left
    /// out. Blocking (network).
    pub fn messages_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        #[derive(Deserialize, Default)]
        #[serde(rename_all = "camelCase")]
        struct Ids {
            #[serde(default)]
            messages: Vec<Id>,
            next_page_token: Option<String>,
        }
        #[derive(Deserialize)]
        struct Id {
            id: String,
        }
        let mut request = http()
            .get(&format!("{API}/messages"))
            .query("maxResults", &limit.clamp(1, 500).to_string())
            .query("fields", "messages(id),nextPageToken");
        if let Some(page) = page {
            if page.len() > 512 || !page.chars().all(|c| c.is_ascii_graphic()) {
                bail!("unexpected page token");
            }
            request = request.query("pageToken", page);
        }
        let Some(scope) = Scope::of(view, label_id)? else {
            return Ok((Vec::new(), None));
        };
        let listing: Ids = self.send(scope.apply(request, None), None)?;
        let ids: Vec<String> = listing
            .messages
            .into_iter()
            .map(|m| m.id)
            .filter(|id| is_id(id))
            .collect();
        let recipient = matches!(view.base(), View::Sent | View::Drafts);
        let rows = self.read_batched(
            &ids,
            message_path,
            |id, body| {
                serde_json::from_str::<RawMessage>(body)
                    .ok()
                    .filter(|m| m.id == id)
                    .and_then(|m| message_summary(m, recipient))
            },
            |id| {
                let mut request = http().get(&format!("{API}/messages/{id}"));
                for (name, value) in metadata_with(MESSAGE_FIELDS) {
                    request = request.query(name, value);
                }
                Ok(message_summary(self.send(request, None)?, recipient))
            },
        )?;
        Ok((
            rows.into_iter().flatten().collect(),
            listing.next_page_token,
        ))
    }

    /// Each thread's message rows (`Provider::message_rows`), from its metadata in batch
    /// requests (10 quota units a thread, as its row). Blocking (network).
    pub fn message_rows(
        &self,
        threads: &[String],
        recipient: bool,
    ) -> Result<Vec<Option<Vec<Summary>>>> {
        if threads.iter().any(|id| !is_id(id)) {
            bail!("unexpected thread id");
        }
        self.read_batched(
            threads,
            thread_messages_path,
            |id, body| {
                serde_json::from_str::<Thread>(body)
                    .ok()
                    .filter(|t| t.id == id)
                    .map(|t| message_summaries(t, recipient))
            },
            |id| {
                let mut request = http().get(&format!("{API}/threads/{id}"));
                for (name, value) in metadata_with(THREAD_MESSAGE_FIELDS) {
                    request = request.query(name, value);
                }
                Ok(Some(message_summaries(
                    self.send(request, None)?,
                    recipient,
                )))
            },
        )
    }

    /// Reads `ids` in batch requests of `MOST_CALLS` (`batched_reads`: `path` each one's
    /// call, `read` its answer), and those the batches leave one by one (`one`). Each
    /// `None` when gone. Fails as `summaries` does. Blocking (network).
    fn read_batched<T>(
        &self,
        ids: &[String],
        path: impl Fn(&str) -> String,
        read: impl Fn(&str, &str) -> Option<T>,
        one: impl Fn(&str) -> Result<Option<T>>,
    ) -> Result<Vec<Option<T>>> {
        let size = crate::quota::batch_size(crate::quota::current(), THREAD_UNITS)
            .clamp(1, gmail_batch::MOST_CALLS.max(1));
        let mut found = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(size) {
            let settled = batched_reads(
                chunk,
                &path,
                &read,
                |paths| self.batch(paths),
                || self.quota.slow_down(None),
            )?;
            for (id, row) in chunk.iter().zip(settled) {
                found.push(match row {
                    Some(row) => row,
                    None => match one(id) {
                        Ok(row) => row,
                        Err(error) if is_gone(&error) => None,
                        Err(error) => return Err(error),
                    },
                });
            }
        }
        Ok(found)
    }

    /// One message of a message row (`Provider::message`, `id` its row's): its full
    /// content, as `thread` reads each. Blocking (network: one request).
    pub fn open_message(&self, id: &str) -> Result<Message> {
        let path = target(id)
            .filter(|_| message_row(id).is_some())
            .context("unexpected message id")?;
        let raw: RawMessage = self.send(
            http().get(&format!("{API}/{path}")).query("format", "full"),
            None,
        )?;
        let mut message = self.message(&raw);
        if let (Some(html), Some(payload)) = (message.html.as_mut(), raw.payload.as_ref())
            && !raw.is_protected()
            && html.contains("cid:")
        {
            self.inline_images(html, payload, &raw.id);
        }
        Ok(message)
    }

    /// Every message in a thread, oldest first, as plain text.
    pub fn thread(&self, id: &str) -> Result<Vec<Message>> {
        if !is_id(id) {
            bail!("unexpected thread id");
        }
        Ok(self.messages_of(&self.full_thread(id)?))
    }

    /// `thread` for several threads (`Provider::threads`), in batch requests
    /// (`read_batched`): as many in a request as the rate limit's bucket holds, rather than
    /// a request each. One gone has no messages. Paused, offline, signed out or rate
    /// limited, it fails for them all; any other failure, it asks for each thread on its
    /// own, so only the one that fails does. Blocking (network).
    pub fn threads(&self, ids: &[String]) -> Vec<Result<Vec<Message>>> {
        if ids.iter().any(|id| !is_id(id)) {
            return ids.iter().map(|id| self.thread(id)).collect();
        }
        let read = self.read_batched(
            ids,
            |id| format!("/gmail/v1/users/me/threads/{id}?format=full"),
            |id, body| {
                serde_json::from_str::<Thread>(body)
                    .ok()
                    .filter(|t| t.id == id)
            },
            |id| self.full_thread(id).map(Some),
        );
        match read {
            Ok(threads) => threads
                .into_iter()
                .map(|thread| Ok(thread.map_or_else(Vec::new, |t| self.messages_of(&t))))
                .collect(),
            Err(error) if every_thread_waits(&error) => {
                let mut errors = Errors::new(error);
                ids.iter().map(|_| Err(errors.next())).collect()
            }
            Err(_) => ids.iter().map(|id| self.thread(id)).collect(),
        }
    }

    /// A thread with its messages' full content: one request.
    fn full_thread(&self, id: &str) -> Result<Thread> {
        self.send(
            http()
                .get(&format!("{API}/threads/{id}"))
                .query("format", "full"),
            None,
        )
    }

    /// `thread`'s messages, from the thread Gmail gave.
    fn messages_of(&self, thread: &Thread) -> Vec<Message> {
        let mut messages: Vec<Message> = thread.messages.iter().map(|m| self.message(m)).collect();
        // Images embedded in the message itself (`cid:` links) are inlined as data URLs,
        // so the original view can show them without any network access.
        for (message, raw) in messages.iter_mut().zip(&thread.messages) {
            if let (Some(html), Some(payload)) = (message.html.as_mut(), raw.payload.as_ref())
                && !raw.is_protected()
                && html.contains("cid:")
            {
                self.inline_images(html, payload, &raw.id);
            }
        }
        messages
    }

    /// Replaces `cid:` image links in `html` with the image data from the message's parts.
    fn inline_images(&self, html: &mut String, payload: &Part, message_id: &str) {
        let mut budget = crate::mail::INLINE_IMAGE_BUDGET;
        let mut parts = Vec::new();
        collect_parts(payload, &mut parts);
        for part in parts {
            let Some(cid) = part
                .header("Content-ID")
                .map(|v| v.trim().trim_matches(['<', '>']).to_string())
                .filter(|cid| !cid.is_empty())
            else {
                continue;
            };
            let mime = part.mime_type.to_ascii_lowercase();
            if !matches!(
                mime.as_str(),
                "image/png" | "image/jpeg" | "image/gif" | "image/webp"
            ) {
                continue;
            }
            if !html.contains(&format!("cid:{cid}")) {
                continue;
            }
            let bytes = match decode_part(part) {
                Some(bytes) => Some(bytes),
                None => part
                    .body
                    .as_ref()
                    .and_then(|b| b.attachment_id.as_deref())
                    .and_then(|att| self.download(message_id, att).ok()),
            };
            let Some(bytes) = bytes else { continue };
            // One image too large for what is left skips it, not the smaller ones after it.
            let _ = crate::mail::inline_image(html, &cid, &mime, &bytes, &mut budget);
        }
    }

    /// One message of a thread. A signed or encrypted one (S/MIME or OpenPGP) is read from
    /// its original bytes, the only ones its signature can be checked against and its
    /// encryption undone from (with its labels from `m`); else, or when that fails, from
    /// Gmail's parts.
    fn message(&self, m: &RawMessage) -> Message {
        let opened = m.is_protected().then(|| {
            let raw = self.download(&m.id, crate::mail::ORIGINAL).ok()?;
            crate::mime::message(&raw, &m.id, &crate::mail::Receiver::Gmail, &self.keys())
        });
        match opened.flatten() {
            Some(message) => Message {
                own_copy: is_own_copy(&m.label_ids),
                draft: crate::mail::is_unsent(&m.label_ids),
                unread: m.label_ids.iter().any(|l| l == "UNREAD"),
                bin: crate::mail::Bin::of_labels(&m.label_ids),
                timestamp_ms: m.timestamp_ms(),
                ..message
            },
            None => message_of(m),
        }
    }

    /// Downloads one attachment's bytes, or with `mail::ORIGINAL` the whole message as it
    /// arrived (`format=raw`). A signed or encrypted message's attachments are its parts'
    /// places (`mime::attachment`), read from the original.
    pub fn download(&self, message_id: &str, attachment_id: &str) -> Result<Vec<u8>> {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            data: String,
        }
        #[derive(Deserialize)]
        struct Raw {
            #[serde(default)]
            raw: String,
        }
        if attachment_id == crate::mail::ORIGINAL {
            if !is_id(message_id) {
                bail!("unexpected message id");
            }
            let message: Raw = self.send(
                http().get(&format!("{API}/messages/{message_id}?format=raw")),
                None,
            )?;
            if message.raw.is_empty() {
                bail!("Gmail gave no message.");
            }
            return URL_SAFE_NO_PAD
                .decode(message.raw.trim_end_matches('='))
                .context("reading the message");
        }
        if crate::mime::is_part_index(attachment_id) {
            let raw = self.download(message_id, crate::mail::ORIGINAL)?;
            return crate::mime::attachment(&raw, attachment_id, &self.keys())
                .context("That attachment could not be read.");
        }
        if !is_id(message_id) || !is_attachment_id(attachment_id) {
            bail!("unexpected attachment id");
        }
        let body: Body = self.send(
            http().get(&format!(
                "{API}/messages/{message_id}/attachments/{attachment_id}"
            )),
            None,
        )?;
        URL_SAFE_NO_PAD
            .decode(body.data.trim_end_matches('='))
            .context("reading the attachment")
    }

    /// Applies one change to a thread. Nothing here deletes mail permanently: trash is
    /// Gmail's 30-day bin and can be undone.
    pub fn change(&self, id: &str, change: Change) -> Result<()> {
        if message_row(id).is_some() {
            return self.change_message(id, change);
        }
        if !is_id(id) {
            bail!("unexpected thread id");
        }
        // Every request carries a body: Gmail refuses a POST without one (HTTP 411).
        let (action, body) = match change {
            // Only the messages in Spam: one a conversation set aside elsewhere stays where
            // it is (a deleted one does not come back), as Gmail's own Not spam does.
            Change::NotSpam => match self.messages_in(id, "SPAM")? {
                Some(ids) => return self.modify_messages(&ids, &["INBOX"], &["SPAM"]),
                None => ("modify", labels_body(&["INBOX"], &["SPAM"])),
            },
            // Only the messages in Trash, back to the inbox: one in Spam stays there.
            Change::Untrash if let Some(ids) = self.messages_in(id, "TRASH")? => {
                for message in &ids {
                    self.send::<serde_json::Value>(
                        http().post(&format!("{API}/messages/{message}/untrash")),
                        Some(serde_json::json!({})),
                    )?;
                }
                return self.modify_messages(&ids, &["INBOX"], &[]);
            }
            Change::Untrash => {
                // Trash also takes a thread out of the inbox, and untrash does not put it
                // back: restore it to the inbox as a second step.
                self.send::<serde_json::Value>(
                    http().post(&format!("{API}/threads/{id}/untrash")),
                    Some(serde_json::json!({})),
                )?;
                ("modify", labels_body(&["INBOX"], &[]))
            }
            Change::Unarchive if let Some(label) = self.archive_label.as_deref() => {
                ("modify", self.unarchive_body(id, label))
            }
            plain => {
                self.note_done(&[id.to_string()], plain);
                self.call_of(plain).expect("a change of one call")
            }
        };
        self.send::<serde_json::Value>(
            http().post(&format!("{API}/threads/{id}/{action}")),
            Some(body),
        )?;
        Ok(())
    }

    /// `change` for one message (`id` its row's, `message_row_id`): the message's own
    /// `modify`, `trash` or `untrash`, as the thread's are. Out of Trash it goes back to
    /// the inbox, as a thread does. Blocking (network: one request, two for Restore).
    fn change_message(&self, id: &str, change: Change) -> Result<()> {
        let path = target(id).context("unexpected message id")?;
        let (action, body) = match change {
            Change::NotSpam => ("modify", labels_body(&["INBOX"], &["SPAM"])),
            Change::Untrash => {
                self.send::<serde_json::Value>(
                    http().post(&format!("{API}/{path}/untrash")),
                    Some(serde_json::json!({})),
                )?;
                ("modify", labels_body(&["INBOX"], &[]))
            }
            Change::Unarchive if let Some(label) = self.archive_label.as_deref() => {
                ("modify", self.unarchive_body(id, label))
            }
            plain => {
                self.note_done(&[id.to_string()], plain);
                self.call_of(plain).expect("a change of one call")
            }
        };
        self.send::<serde_json::Value>(http().post(&format!("{API}/{path}/{action}")), Some(body))?;
        Ok(())
    }

    /// `change` for many threads, in batch requests of `MOST_CALLS` (50) calls each: a
    /// selection of 100 is two requests where it was 100. Each thread gets its own result,
    /// in order, as `change` would give it: a thread no longer in Gmail fails as gone, one
    /// Gmail stays too busy for as `RateLimited`. When a batch request fails as a whole
    /// (offline, signed out, too busy), every thread not done yet gets that error
    /// (`mail::Errors`), and nothing more is sent. A thread Gmail gives no usable answer
    /// for, or every thread of a batch answer that cannot be read, goes on its own as
    /// `change` (the calls are all idempotent, so one that was carried out after all is
    /// only made again). Not spam and Restore look at a thread's messages first: those go
    /// one thread at a time, as `change`. Blocking (network).
    pub fn change_many(&self, ids: &[String], change: Change) -> Vec<Result<()>> {
        let Some((action, body)) = self.call_of(change) else {
            return ids.iter().map(|id| self.change(id, change)).collect();
        };
        self.note_done(ids, change);
        self.send_many(
            ids,
            |path| gmail_batch::Call::post(format!("{API_PATH}/{path}/{action}"), &body),
            |id| self.change(id, change),
        )
    }

    /// `relabel` for many threads, in batch requests as `change_many`. Blocking (network).
    pub fn relabel_many(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Vec<Result<()>> {
        if !add.iter().all(is_relabel_id) || !remove.iter().all(is_relabel_id) {
            // Refused here, before anything is sent, as `relabel` refuses them.
            return ids.iter().map(|id| self.relabel(id, add, remove)).collect();
        }
        let body = labels_body(add, remove);
        self.send_many(
            ids,
            |path| gmail_batch::Call::post(format!("{API_PATH}/{path}/modify"), &body),
            |id| self.relabel(id, add, remove),
        )
    }

    /// Sends `call` for each thread or message row in batch requests (`batched_changes`),
    /// given where it goes (`target`), and `one` for a row the batches leave to go on its
    /// own (or whose id is not one: `one` refuses it).
    fn send_many(
        &self,
        ids: &[String],
        call: impl Fn(&str) -> gmail_batch::Call,
        one: impl Fn(&str) -> Result<()>,
    ) -> Vec<Result<()>> {
        let mut results: Vec<Option<Result<()>>> = ids.iter().map(|_| None).collect();
        let targets: Vec<Option<String>> = ids.iter().map(|id| target(id)).collect();
        let batched: Vec<usize> = (0..ids.len()).filter(|&i| targets[i].is_some()).collect();
        let mut failed: Option<Errors> = None;
        for chunk in batched.chunks(gmail_batch::MOST_CALLS) {
            let calls: Vec<gmail_batch::Call> = chunk
                .iter()
                .filter_map(|&i| targets[i].as_deref().map(&call))
                .collect();
            let settled = batched_changes(
                &calls,
                |calls| self.batch_calls(calls, THREAD_UNITS, true),
                // Some of it was too busy for Gmail.
                || self.quota.slow_down(None),
                &mut failed,
            );
            for (&i, result) in chunk.iter().zip(settled) {
                results[i] = result;
            }
        }
        ids.iter()
            .zip(results)
            .map(|(id, result)| match (result, &mut failed) {
                (Some(result), _) => result,
                // Nothing more is sent once a batch failed as a whole.
                (None, Some(errors)) if target(id).is_some() => Err(errors.next()),
                (None, _) => one(id),
            })
            .collect()
    }

    /// The ids of a thread's messages labelled `label`, when only some of them are: `None`
    /// when all are, or none (the change is then the whole thread's). Blocking (network).
    fn messages_in(&self, id: &str, label: &str) -> Result<Option<Vec<String>>> {
        #[derive(Deserialize, Default)]
        struct Thread {
            #[serde(default)]
            messages: Vec<Message>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Message {
            id: String,
            #[serde(default)]
            label_ids: Vec<String>,
        }
        let thread: Thread = self.send(
            http()
                .get(&format!("{API}/threads/{id}"))
                .query("format", "minimal")
                .query("fields", "messages(id,labelIds)"),
            None,
        )?;
        Ok(some_labelled(
            thread
                .messages
                .into_iter()
                .map(|m| (m.id, m.label_ids.iter().any(|l| l == label))),
        ))
    }

    /// Whether a message in the thread was sent at or after `since_ms` (milliseconds since
    /// 1970): a draft that went from Drafts was sent then, from another device or Gmail on
    /// the web, rather than discarded. Blocking (network).
    pub fn sent_since(&self, thread_id: &str, since_ms: i64) -> Result<bool> {
        #[derive(Deserialize, Default)]
        struct Thread {
            #[serde(default)]
            messages: Vec<Message>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Message {
            #[serde(default)]
            label_ids: Vec<String>,
            #[serde(default)]
            internal_date: String,
        }
        if !is_id(thread_id) {
            bail!("unexpected thread id");
        }
        let thread: Thread = self.send(
            http()
                .get(&format!("{API}/threads/{thread_id}"))
                .query("format", "minimal")
                .query("fields", "messages(labelIds,internalDate)"),
            None,
        )?;
        Ok(sent_after(
            thread.messages.iter().map(|m| {
                (
                    m.label_ids.iter().any(|l| l == "SENT"),
                    m.internal_date.parse().unwrap_or(0),
                )
            }),
            since_ms,
        ))
    }

    /// Puts each inbox thread Gmail filed under People (Primary) that is not from a person
    /// in the category its mail says (`sorting::category`), on Gmail too, so People means
    /// the same on every account. A sender the user put in a category goes there from any
    /// of them. Each thread is checked once at its number of messages (`checked_key`): one
    /// the user moves back stays. Nothing while the account's categories are off, or for a
    /// row read without its headers (`shape_of`). Blocking (network).
    fn recheck(&self, rows: &mut [Option<Summary>]) {
        if !self.recheck_on.load(Ordering::Relaxed) {
            return;
        }
        let Some(contacts) = self.contacts.get() else {
            return;
        };
        // The rows to move, by the labels they gain and lose: one batch for each.
        let mut moves: HashMap<(&'static str, Vec<String>), Vec<usize>> = HashMap::new();
        let mut checked = Vec::new();
        for (index, row) in rows.iter().enumerate() {
            let Some(row) = row else { continue };
            if !to_recheck(row, &**contacts) {
                continue;
            }
            let key = checked_key(row);
            if self.was_rechecked(&key) {
                continue;
            }
            match recheck_move(row, &**contacts) {
                Some(change) => moves.entry(change).or_default().push(index),
                None => checked.push(key),
            }
        }
        for ((add, remove), indexes) in moves {
            let ids: Vec<String> = indexes
                .iter()
                .filter_map(|&index| rows[index].as_ref().map(|row| row.id.clone()))
                .collect();
            let removed: Vec<&str> = remove.iter().map(String::as_str).collect();
            let results = self.relabel_many(&ids, &[add], &removed);
            for (index, result) in indexes.into_iter().zip(results) {
                // One Gmail refused is tried again the next time it is read.
                if let (Some(row), Ok(())) = (rows[index].as_mut(), result) {
                    move_row(row, add, &remove);
                    checked.push(checked_key(row));
                }
            }
        }
        if !checked.is_empty() {
            self.mark_rechecked(checked);
        }
    }

    /// Puts the inbox threads from `address` (up to a page of them) in `category` on Gmail.
    /// Blocking (network).
    fn move_sender(&self, address: &str, category: crate::sorting::Category) -> Result<()> {
        #[derive(Deserialize)]
        struct Page {
            #[serde(default)]
            threads: Vec<Id>,
        }
        #[derive(Deserialize)]
        struct Id {
            id: String,
        }
        let address = address.trim().to_lowercase();
        let plain = address.contains('@')
            && address
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "@._+-".contains(c));
        if !plain {
            bail!("unexpected address");
        }
        let query = format!("in:inbox from:{address}");
        let page: Page = self.send(elsewhere_page_request(&query, None)?, None)?;
        let add = category.label();
        let remove: Vec<&str> = CATEGORY_LABELS
            .iter()
            .copied()
            .filter(|l| *l != add)
            .collect();
        let ids: Vec<String> = page
            .threads
            .into_iter()
            .map(|thread| thread.id)
            .filter(|id| is_id(id))
            .collect();
        self.relabel_many(&ids, &[add], &remove)
            .into_iter()
            .collect()
    }

    fn was_rechecked(&self, key: &str) -> bool {
        self.rechecked.lock().unwrap().iter().any(|k| k == key)
    }

    /// Remembers these threads as checked (`checked_key`), here and in the account's store.
    fn mark_rechecked(&self, keys: Vec<String>) {
        let list = {
            let mut list = self.rechecked.lock().unwrap();
            list.extend(keys);
            let extra = list.len().saturating_sub(RECHECKED_KEPT);
            list.drain(..extra);
            list.clone()
        };
        let store = self.rows_kept_in.lock().unwrap().clone();
        if let Some(store) = store {
            store.save_soon(RECHECKED, list);
        }
    }

    /// Adds and removes labels on some of a thread's messages (`messages_in`).
    fn modify_messages(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Result<()> {
        if !ids.iter().all(|id| is_id(id)) {
            bail!("unexpected message id");
        }
        self.send::<serde_json::Value>(
            http().post(&format!("{API}/messages/batchModify")),
            Some(serde_json::json!({ "ids": ids, "addLabelIds": add, "removeLabelIds": remove })),
        )?;
        Ok(())
    }

    /// Loads the draft that belongs to a thread in the Drafts mailbox, ready for editing.
    /// Drafts is read page by page until the thread's draft is found (at most
    /// `DRAFT_PAGES` pages, each through the rate limiter); [`DraftGone`] when it has none.
    pub fn draft_for_thread(&self, thread_id: &str) -> Result<Draft> {
        #[derive(Deserialize, Default)]
        #[serde(rename_all = "camelCase")]
        struct Listing {
            #[serde(default)]
            drafts: Vec<Entry>,
            next_page_token: Option<String>,
        }
        #[derive(Deserialize)]
        struct Entry {
            id: String,
            message: EntryMessage,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct EntryMessage {
            thread_id: String,
        }
        let id = find_draft(thread_id, |token| {
            let mut request = http()
                .get(&format!("{API}/drafts"))
                .query("maxResults", &DRAFTS_PAGE.to_string());
            if let Some(token) = token {
                request = request.query("pageToken", token);
            }
            let listing: Listing = self.send(request, None)?;
            let drafts = listing
                .drafts
                .into_iter()
                .map(|entry| (entry.id, entry.message.thread_id))
                .collect();
            Ok((drafts, listing.next_page_token))
        })?;
        self.draft(&id, thread_id)
    }

    /// One draft, read in full: by its id, which stays the same across saves. Its thread is
    /// the one Gmail answers (`thread_id` where it does not say). [`DraftGone`] when Drafts
    /// no longer has it.
    pub fn draft(&self, id: &str, thread_id: &str) -> Result<Draft> {
        #[derive(Deserialize)]
        struct Full {
            message: RawMessage,
        }
        if !is_draft_id(id) {
            bail!("unexpected draft id");
        }
        let id = id.to_string();
        let full: Full = self
            .send(
                http()
                    .get(&format!("{API}/drafts/{id}"))
                    .query("format", "full"),
                None,
            )
            .map_err(|error| {
                if is_gone(&error) {
                    DraftGone.into()
                } else {
                    error
                }
            })?;
        let message = &full.message;
        let thread_id = if is_id(&message.thread_id) {
            message.thread_id.as_str()
        } else {
            thread_id
        };
        // An encrypted draft is read from its original bytes, decrypted.
        if message.is_protected() {
            let raw = self.download(&message.id, crate::mail::ORIGINAL)?;
            return crate::mime::draft(&raw, &id, &message.id, thread_id, &self.keys())
                .context("That draft could not be read.");
        }
        let text = message.payload.as_ref().map(body_text).unwrap_or_default();
        let (body, quoted) = split_quote(&text);
        let in_reply_to = message.header("In-Reply-To").trim().to_string();
        let from = person(message.header("From"));
        let mut html = message
            .payload
            .as_ref()
            .and_then(|payload| find_part(payload, "text/html"))
            .and_then(decode_part)
            .filter(|bytes| bytes.len() <= crate::mail::MAX_READ_HTML_BYTES)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        if let (Some(html), Some(payload)) = (html.as_mut(), message.payload.as_ref())
            && html.contains("cid:")
        {
            self.inline_images(html, payload, &message.id);
        }
        Ok(Draft {
            id,
            thread_id: thread_id.to_string(),
            from: is_address(&from.address).then_some(from),
            to: message.header("To").trim().to_string(),
            cc: message.header("Cc").trim().to_string(),
            bcc: message.header("Bcc").trim().to_string(),
            attachments: message
                .payload
                .as_ref()
                .map(|p| attachments(p, &message.id))
                .unwrap_or_default(),
            subject: message.header("Subject").trim().to_string(),
            body,
            quoted,
            html,
            reply: is_message_id(&in_reply_to).then(|| ReplyTo {
                thread_id: thread_id.to_string(),
                references: crate::mime::answered_references(
                    crate::mail::message_ids(message.header("References")),
                    &in_reply_to,
                ),
                message_id: in_reply_to,
            }),
            protection: crate::protection::protection_of(
                message.header(crate::protection::PROTECTION_HEADER),
            ),
        })
    }

    /// Saves what is in the composer as a Gmail draft: a new one, or over an existing one.
    /// Where it is now, from Gmail's answer: a new message each time, and for a draft that
    /// is not a reply often a new thread (Gmail threads a message only with the reply
    /// headers that such a draft has none of). Over a draft that is no longer one (sent or
    /// discarded elsewhere) it fails with [`DraftGone`] (`gone_draft`).
    pub fn save_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        self.save_draft_as_asked(id, outgoing)
            .map_err(|error| match id {
                Some(_) => gone_draft(error),
                None => error,
            })
    }

    fn save_draft_as_asked(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        let extra = self.kept_files(outgoing)?;
        let raw = outgoing.to_rfc822(true, &extra, &self.keys())?;
        let thread_id = thread_of(outgoing)?;
        let id = match id {
            Some(id) if is_draft_id(id) => Some(id),
            Some(_) => bail!("unexpected draft id"),
            None => None,
        };
        let saved: Saved = if raw.len() > 1_000_000 {
            let mut message = serde_json::json!({});
            if let Some(thread_id) = &thread_id {
                message["threadId"] = thread_id.clone().into();
            }
            let request = match id {
                Some(id) => http().put(&format!("{UPLOAD}/drafts/{id}")),
                None => http().post(&format!("{UPLOAD}/drafts")),
            };
            self.upload(request, serde_json::json!({ "message": message }), &raw)?
        } else {
            let mut message = serde_json::json!({ "raw": URL_SAFE_NO_PAD.encode(&raw) });
            if let Some(thread_id) = &thread_id {
                message["threadId"] = thread_id.clone().into();
            }
            let request = match id {
                Some(id) => http().put(&format!("{API}/drafts/{id}")),
                None => http().post(&format!("{API}/drafts")),
            };
            self.send(request, Some(serde_json::json!({ "message": message })))?
        };
        saved_draft(saved)
    }

    /// Downloads the attachments a draft already had, to put them back when it is saved.
    fn kept_files(&self, outgoing: &Outgoing) -> Result<Vec<OutgoingFile>> {
        outgoing
            .kept
            .iter()
            .map(|att| {
                Ok(OutgoingFile {
                    name: att.name.clone(),
                    mime: att.mime.clone(),
                    bytes: self.download(&att.message_id, &att.attachment_id)?,
                })
            })
            .collect()
    }

    /// Sends an edited draft: saves the edits over it, then asks Gmail to send that draft,
    /// which also removes it from Drafts. Runs only when the user presses Send.
    /// Fails with [`DraftGone`], sending nothing, when the draft was sent or discarded
    /// elsewhere: sending it as a new message could send it twice.
    pub fn send_draft(&self, id: &str, outgoing: &Outgoing) -> Result<()> {
        outgoing.recipients()?;
        if outgoing.protection.any() {
            return self.send_sealed_draft(id, outgoing);
        }
        let saved = self
            .save_draft(Some(id), outgoing)
            .map_err(before_sending)?;
        // Saved just now from `outgoing`, which asks for no S/MIME: sent as it is.
        self.send_draft_as_saved(&saved.id)
    }

    /// Whether Drafts still has the draft `id`: a light request, for a composer to find out
    /// that its draft was sent or discarded elsewhere. Blocking (network).
    pub fn draft_exists(&self, id: &str) -> Result<bool> {
        if !is_draft_id(id) {
            bail!("unexpected draft id");
        }
        let found = self.send::<serde_json::Value>(
            http()
                .get(&format!("{API}/drafts/{id}"))
                .query("format", "minimal")
                .query("fields", "id"),
            None,
        );
        match found {
            Ok(_) => Ok(true),
            Err(error) if is_gone(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Keeps a message that was not sent as a draft: over the one it had or, if that is
    /// gone, as a new one.
    pub fn keep_as_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        match self.save_draft(id, outgoing) {
            Err(error) if id.is_some() && !error.is::<Offline>() => self.save_draft(None, outgoing),
            result => result,
        }
    }

    /// A draft asking for S/MIME is saved only for its writer (`smime::seal`), so it is not
    /// handed to Gmail to send as it is: it goes as a new message, sealed for its
    /// recipients, in its thread, and the draft is deleted. [`DraftGone`] as `send_draft`.
    fn send_sealed_draft(&self, id: &str, outgoing: &Outgoing) -> Result<()> {
        if !self.draft_exists(id).map_err(before_sending)? {
            return Err(before_sending(DraftGone.into()));
        }
        self.send_message(outgoing)?;
        if let Err(error) = self.delete_draft(id)
            && !is_gone(&error)
        {
            eprintln!("nimbra: a sent message's draft was left in Drafts");
        }
        Ok(())
    }

    /// Sends a draft exactly as it is saved in Gmail (scheduled sends); one asking for
    /// S/MIME sealed for its recipients first (`send_sealed_draft`).
    pub fn send_saved_draft(&self, id: &str) -> Result<()> {
        if !is_draft_id(id) {
            bail!("unexpected draft id");
        }
        let draft = self.draft(id, "").map_err(before_sending)?;
        if draft.protection.any() {
            return self.send_sealed_draft(id, &Outgoing::from(&draft));
        }
        self.send_draft_as_saved(id)
    }

    /// Asks Gmail to send draft `id` exactly as it is saved, which also removes it from
    /// Drafts.
    fn send_draft_as_saved(&self, id: &str) -> Result<()> {
        if !is_draft_id(id) {
            bail!("unexpected draft id");
        }
        self.send::<serde_json::Value>(
            http().post(&format!("{API}/drafts/send")),
            Some(serde_json::json!({ "id": id })),
        )
        .map_err(while_sending)?;
        Ok(())
    }

    /// Deletes a draft (one the composer saved on its own and the user then discarded).
    pub fn delete_draft(&self, id: &str) -> Result<()> {
        if !is_draft_id(id) {
            bail!("unexpected draft id");
        }
        let result = self.authorized(
            &http()
                .delete(&format!("{API}/drafts/{id}"))
                .timeout(HTTP_TIMEOUT),
            Payload::None,
        )?;
        self.finish(result)?;
        Ok(())
    }

    /// Sends a message. Runs only when the user presses Send (or its undo window ends).
    pub fn send_message(&self, outgoing: &Outgoing) -> Result<()> {
        let extra = self.kept_files(outgoing).map_err(before_sending)?;
        let raw = outgoing.to_rfc822(false, &extra, &self.keys())?;
        let thread_id = thread_of(outgoing)?;
        if raw.len() > 1_000_000 {
            let mut metadata = serde_json::json!({});
            if let Some(thread_id) = thread_id {
                metadata["threadId"] = thread_id.into();
            }
            self.upload::<serde_json::Value>(
                http().post(&format!("{UPLOAD}/messages/send")),
                metadata,
                &raw,
            )
            .map_err(while_sending)?;
        } else {
            let mut body = serde_json::json!({ "raw": URL_SAFE_NO_PAD.encode(&raw) });
            if let Some(thread_id) = thread_id {
                body["threadId"] = thread_id.into();
            }
            self.send::<serde_json::Value>(
                http().post(&format!("{API}/messages/send")),
                Some(body),
            )
            .map_err(while_sending)?;
        }
        Ok(())
    }

    /// Deletes everything in Trash or Spam for good (`Provider::empty_bin`): its messages,
    /// listed 500 at a time and deleted 1000 at a time. Needs full mail access. How many
    /// messages it deleted.
    pub fn empty_bin(&self, bin: Bin) -> Result<usize> {
        #[derive(Deserialize, Default)]
        #[serde(rename_all = "camelCase")]
        struct Ids {
            #[serde(default)]
            messages: Vec<Id>,
            next_page_token: Option<String>,
        }
        #[derive(Deserialize)]
        struct Id {
            id: String,
        }
        let label = match bin {
            Bin::Trash => "TRASH",
            Bin::Spam => "SPAM",
        };
        let mut ids: Vec<String> = Vec::new();
        let mut page: Option<String> = None;
        loop {
            let mut request = http()
                .get(&format!("{API}/messages"))
                .query("labelIds", label)
                .query("includeSpamTrash", "true")
                .query("maxResults", "500");
            if let Some(page) = &page {
                if page.len() > 512 || !page.chars().all(|c| c.is_ascii_graphic()) {
                    bail!("unexpected page token");
                }
                request = request.query("pageToken", page);
            }
            let listing: Ids = self.send(request, None)?;
            ids.extend(
                listing
                    .messages
                    .into_iter()
                    .map(|m| m.id)
                    .filter(|id| is_id(id)),
            );
            match listing.next_page_token {
                Some(next) if ids.len() < MOST_EMPTIED => page = Some(next),
                _ => break,
            }
        }
        let mut deleted = 0;
        for part in ids.chunks(1000) {
            match self.send::<serde_json::Value>(
                http().post(&format!("{API}/messages/batchDelete")),
                Some(serde_json::json!({ "ids": part })),
            ) {
                Err(error) if error.to_string().to_lowercase().contains("insufficient") => {
                    return Err(NeedsFullAccess.into());
                }
                other => other.map(|_| ())?,
            }
            deleted += part.len();
        }
        Ok(deleted)
    }

    /// Deletes a thread for good (it does not go to Trash). Needs full mail access.
    /// Given a message row's id (`message_row_id`), the message alone.
    pub fn delete_thread(&self, id: &str) -> Result<()> {
        let path = target(id).context("unexpected thread id")?;
        match self.send::<serde_json::Value>(http().delete(&format!("{API}/{path}")), None) {
            Err(error) if error.to_string().to_lowercase().contains("insufficient") => {
                Err(NeedsFullAccess.into())
            }
            other => other.map(|_| ()),
        }
    }

    /// Renames one of the user's labels.
    pub fn rename_label(&self, id: &str, name: &str) -> Result<()> {
        let name = clean_header(name);
        if !is_label_id(id) || name.is_empty() || name.chars().count() > 100 {
            bail!("A label name needs 1 to 100 characters.");
        }
        self.send::<serde_json::Value>(
            http().request("PATCH", &format!("{API}/labels/{id}")),
            Some(serde_json::json!({ "name": name })),
        )?;
        Ok(())
    }

    /// Gives one of the user's labels a colour (`#rrggbb`, one Gmail takes), with the text
    /// colour Gmail pairs with it, or takes its colour off (`None`). Blocking (network):
    /// one request.
    pub fn set_label_color(&self, id: &str, color: Option<&str>) -> Result<()> {
        if !is_label_id(id) {
            bail!("unexpected label id");
        }
        let color = match color {
            Some(color) => {
                let color = crate::label_colors::normalize(color)
                    .filter(|c| crate::label_colors::gmail_takes(c))
                    .context("Gmail does not take that colour.")?;
                let text = crate::label_colors::gmail_text(&color);
                serde_json::json!({ "backgroundColor": color, "textColor": text })
            }
            // A field patched to null is cleared.
            None => serde_json::Value::Null,
        };
        self.send::<serde_json::Value>(
            http().request("PATCH", &format!("{API}/labels/{id}")),
            Some(serde_json::json!({ "color": color })),
        )?;
        Ok(())
    }

    /// Deletes one of the user's labels. The mail it was on stays where it is.
    pub fn delete_label(&self, id: &str) -> Result<()> {
        if !is_label_id(id) {
            bail!("unexpected label id");
        }
        self.send::<serde_json::Value>(http().delete(&format!("{API}/labels/{id}")), None)?;
        Ok(())
    }

    /// Takes one of the user's labels off a thread.
    pub fn remove_label(&self, id: &str, label_id: &str) -> Result<()> {
        self.relabel(id, &[], &[label_id])
    }

    /// Adds and removes labels in one change (a move: add the label, leave the inbox).
    pub fn relabel(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        let path = target(id).context("unexpected id")?;
        if !add.iter().all(is_relabel_id) || !remove.iter().all(is_relabel_id) {
            bail!("unexpected id");
        }
        self.send::<serde_json::Value>(
            http().post(&format!("{API}/{path}/modify")),
            Some(labels_body(add, remove)),
        )?;
        Ok(())
    }

    /// Creates a label (shown in Gmail's label list) and returns it.
    pub fn create_label(&self, name: &str) -> Result<Label> {
        #[derive(Deserialize)]
        struct Created {
            id: String,
            name: String,
        }
        let name = clean_header(name);
        if name.is_empty() || name.chars().count() > 100 {
            bail!("A label name needs 1 to 100 characters.");
        }
        let created: Created = self.send(
            http().post(&format!("{API}/labels")),
            Some(serde_json::json!({
                "name": name,
                "labelListVisibility": "labelShow",
                "messageListVisibility": "show",
            })),
        )?;
        if !is_label_id(&created.id) {
            bail!("unexpected label id");
        }
        Ok(Label::new(created.id, created.name))
    }

    /// Adds one of the user's labels to a thread.
    pub fn add_label(&self, id: &str, label_id: &str) -> Result<()> {
        let path = target(id).context("unexpected id")?;
        if !is_label_id(label_id) {
            bail!("unexpected id");
        }
        self.send::<serde_json::Value>(
            http().post(&format!("{API}/{path}/modify")),
            Some(serde_json::json!({ "addLabelIds": [label_id] })),
        )?;
        Ok(())
    }

    /// Sidebar counts per label id, as (unread, total) threads. The inbox, Spam and every
    /// one of the user's labels count their unread threads wherever they are, as Gmail's
    /// own sidebar does (a label's unread archived threads too): the label's own
    /// `threadsUnread` (`labels.get`, 1 quota unit). The inbox's tabs count only their
    /// unread threads still in the inbox (a category's own count has archived ones too), and
    /// Drafts every thread, from the Drafts list itself (the label's own `threadsTotal`
    /// still counts a draft moved to Trash): a list of thread ids each (10 units a page).
    /// All of them go in one batch request (`gmail_batch`) per `MOST_CALLS`; a count the
    /// batch gives no usable answer for is asked on its own. A label that cannot be read is
    /// left out: the caller keeps what it had. Blocking (network: one request, and one more
    /// for each list past its first page).
    pub fn counts(&self, label_ids: &[String]) -> std::collections::HashMap<String, (u32, u32)> {
        let ids = counted(label_ids);
        if ids.is_empty() || self.access_token().is_err() {
            return Default::default();
        }
        let found = batched_counts(
            &ids,
            |calls| {
                let cost = calls
                    .iter()
                    .map(|call| crate::quota::cost_of("GET", call.path()))
                    .sum();
                self.batch_costing(calls, cost, 1, false)
            },
            |id, page| self.count_pages(|token| count_page_request(id, token), Some(page)),
            |id| self.count_one(id),
        );
        self.clock.counted(found.keys());
        found
    }

    /// One label's sidebar count on its own, as `counts` gives it (when its batch had no
    /// usable answer for it). Blocking (network).
    fn count_one(&self, label_id: &str) -> Result<(u32, u32)> {
        match count_kind(label_id) {
            CountKind::Label => {
                let label: LabelCount = self.send(label_count_request(label_id)?, None)?;
                if label.id != label_id {
                    bail!("a count of another label than asked for");
                }
                Ok((label.threads_unread, 0))
            }
            CountKind::Listed => {
                let n = self.count_pages(|token| count_page_request(label_id, token), None)?;
                Ok(if label_id == "DRAFT" { (0, n) } else { (n, 0) })
            }
        }
    }

    /// Unread threads in the user's own labels and not in the inbox, Blocked left out
    /// (`elsewhere_query`), from thread ids. Stops at COUNT_CAP. Blocking (network: the label
    /// list, 1 quota unit, and a request per 500).
    pub fn unread_elsewhere(&self) -> Result<u32> {
        let labels = self.labels()?;
        let blocked = labels
            .iter()
            .filter(|l| crate::blocking::is_label(&l.name))
            .map(|l| l.name.as_str());
        let query = elsewhere_query(blocked);
        self.count_pages(|page| elsewhere_page_request(&query, page), None)
    }

    /// The threads a paged list of ids holds, page by page (`request` builds each from its
    /// page token), from its first page or from `from`. Stops at COUNT_CAP.
    fn count_pages(
        &self,
        request: impl Fn(Option<&str>) -> Result<crate::http::Request>,
        from: Option<&str>,
    ) -> Result<u32> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Page {
            #[serde(default)]
            threads: Vec<serde::de::IgnoredAny>,
            next_page_token: Option<String>,
        }
        let mut count = 0u32;
        let mut token: Option<String> = from.map(str::to_string);
        loop {
            let page: Page = self.send(request(token.as_deref())?, None)?;
            count += page.threads.len() as u32;
            match page.next_page_token {
                Some(next) if count < COUNT_CAP => token = Some(next),
                _ => return Ok(count),
            }
        }
    }

    /// The labels the user created, by name, with their colours.
    pub fn labels(&self) -> Result<Vec<Label>> {
        let listing: LabelListing = self.send(http().get(&format!("{API}/labels")), None)?;
        Ok(user_labels(listing))
    }

    /// The addresses the account may send from: Gmail's "Send mail as" list
    /// (`settings/sendAs`, allowed by `gmail.modify`), verified ones only, with the
    /// account's own (`send_as_aliases`). Blocking (network): one request, 1 quota unit.
    pub fn send_as(&self) -> Result<Vec<Alias>> {
        let listing: SendAsListing =
            self.send(http().get(&format!("{API}/settings/sendAs")), None)?;
        Ok(send_as_aliases(listing))
    }
}

/// Gmail's `settings/sendAs` answer.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SendAsListing {
    #[serde(default)]
    send_as: Vec<SendAs>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendAs {
    send_as_email: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    is_primary: bool,
    /// "accepted" or "pending"; Gmail leaves it out for the primary address.
    #[serde(default)]
    verification_status: String,
    /// Where replies to mail from it go; empty for none.
    #[serde(default)]
    reply_to_address: String,
    /// Its signature, as HTML.
    #[serde(default)]
    signature: String,
    /// Gmail starts new mail from it.
    #[serde(default)]
    is_default: bool,
    /// The SMTP server Gmail hands its mail to; absent when Gmail sends it itself.
    #[serde(default)]
    smtp_msa: Option<SmtpMsa>,
}

#[derive(Deserialize)]
struct SmtpMsa {
    #[serde(default)]
    host: String,
}

/// The addresses a `settings/sendAs` answer lists: every verified one, with its name, in
/// Gmail's order, and the primary (the account's own: `AccountRef::set_gmail_aliases`
/// keeps what Gmail has for it apart from the aliases). Pending ones are left out: Gmail
/// would send from the account's own address instead.
fn send_as_aliases(listing: SendAsListing) -> Vec<Alias> {
    listing
        .send_as
        .into_iter()
        .filter(|entry| entry.is_primary || entry.verification_status == "accepted")
        .map(|entry| Alias {
            address: entry.send_as_email.trim().to_string(),
            name: entry.display_name.trim().to_string(),
            source: AliasSource::Gmail,
            relay: entry
                .smtp_msa
                .map(|msa| msa.host.trim().to_string())
                .unwrap_or_default(),
            reply_to: entry.reply_to_address.trim().to_string(),
            gmail_default: entry.is_default,
            gmail_signature: crate::signature::clean(&entry.signature),
        })
        .filter(|alias| is_address(&alias.address))
        .collect()
}

/// The app reaches Gmail through the provider interface; each call is the method above.
impl Provider for Client {
    fn profile(&self) -> Result<(String, String)> {
        Client::profile(self)
    }
    fn profile_photo(&self) -> Result<Photo> {
        Client::profile_photo(self)
    }
    fn send_as(&self) -> Result<Vec<Alias>> {
        Client::send_as(self)
    }
    fn writes(&self) -> u64 {
        Client::writes(self)
    }
    fn forget_rows(&self) {
        Client::forget_rows(self)
    }
    fn keep_rows_in(&self, store: &Arc<Store>) {
        Client::keep_rows_in(self, store)
    }
    fn keep_listed_in(&self, db: &Arc<MailStore>) {
        Client::keep_listed_in(self, db)
    }
    fn sort_with(&self, contacts: &Arc<crate::contacts::Contacts>) {
        let _ = self.contacts.set(contacts.clone());
    }
    fn sort_inbox(&self, on: bool) {
        self.recheck_on.store(on, Ordering::Relaxed);
    }
    /// The sender's inbox threads go to the category the user put them in, on Gmail too,
    /// as `recheck` puts their next ones (the choice itself is kept with the contacts:
    /// `contacts::Learning`). Back to automatic, they stay where they are.
    fn choose_category(&self, address: &str, category: Option<crate::sorting::Category>) {
        let Some(category) = category else {
            return;
        };
        if let Err(error) = self.move_sender(address, category) {
            eprintln!("nimbra: a sender's threads were not moved to their category: {error:#}");
        }
    }
    fn people_page(&self, sent: bool, page: Option<&str>) -> Result<(Vec<Met>, Option<String>)> {
        Client::people_page(self, sent, page)
    }
    fn history(&self, start: &str) -> Result<Changes> {
        Client::history(self, start)
    }
    fn threads_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        Client::threads_page(self, view, label_id, limit, page)
    }
    fn lists_messages(&self) -> bool {
        true
    }
    /// Each message listed is a metadata request of its own (5 quota units).
    fn lists_messages_cheaply(&self) -> bool {
        false
    }
    fn messages_page(
        &self,
        view: View,
        label_id: Option<&str>,
        limit: usize,
        page: Option<&str>,
    ) -> Result<(Vec<Summary>, Option<String>)> {
        Client::messages_page(self, view, label_id, limit, page)
    }
    fn message_rows(
        &self,
        threads: &[String],
        recipient: bool,
    ) -> Result<Vec<Option<Vec<Summary>>>> {
        Client::message_rows(self, threads, recipient)
    }
    fn message(&self, id: &str) -> Result<Message> {
        Client::open_message(self, id)
    }
    fn page_after(
        &self,
        view: View,
        label_id: Option<&str>,
        count: usize,
    ) -> Result<Option<String>> {
        Client::page_after(self, view, label_id, count)
    }
    fn find_message(&self, message_id: &str) -> Result<Option<String>> {
        Client::find_message(self, message_id)
    }
    fn search_count(&self, query: &str) -> Result<Option<SearchCount>> {
        Client::search_count(self, query)
    }
    fn summary(&self, id: &str, recipient: bool) -> Result<Summary> {
        Client::summary(self, id, recipient)
    }
    fn summaries(&self, ids: &[String], recipient: bool) -> Result<Vec<Option<Summary>>> {
        Client::summaries(self, ids, recipient)
    }
    fn attachment_flags(
        &self,
        view: View,
        label_id: Option<&str>,
        ids: &[String],
        newest_ms: i64,
    ) -> Result<Vec<Attached>> {
        Client::attachment_flags(self, view, label_id, ids, newest_ms)
    }
    fn thread(&self, id: &str) -> Result<Vec<Message>> {
        Client::thread(self, id)
    }
    fn threads(&self, ids: &[String]) -> Vec<Result<Vec<Message>>> {
        Client::threads(self, ids)
    }
    fn fill_threads(&self) -> usize {
        50
    }
    fn download(&self, message_id: &str, attachment_id: &str) -> Result<Vec<u8>> {
        Client::download(self, message_id, attachment_id)
    }
    fn change(&self, id: &str, change: Change) -> Result<()> {
        Client::change(self, id, change)
    }
    fn change_many(&self, ids: &[String], change: Change) -> Vec<Result<()>> {
        Client::change_many(self, ids, change)
    }
    fn draft_for_thread(&self, thread_id: &str) -> Result<Draft> {
        Client::draft_for_thread(self, thread_id)
    }
    fn draft(&self, id: &str) -> Result<Draft> {
        Client::draft(self, id, "")
    }
    fn save_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        Client::save_draft(self, id, outgoing)
    }
    fn send_draft(&self, id: &str, outgoing: &Outgoing) -> Result<()> {
        Client::send_draft(self, id, outgoing)
    }
    fn keep_as_draft(&self, id: Option<&str>, outgoing: &Outgoing) -> Result<SavedDraft> {
        Client::keep_as_draft(self, id, outgoing)
    }
    fn sent_since(&self, thread_id: &str, since_ms: i64) -> Result<bool> {
        Client::sent_since(self, thread_id, since_ms)
    }
    fn draft_exists(&self, id: &str) -> Result<bool> {
        Client::draft_exists(self, id)
    }
    fn send_saved_draft(&self, id: &str) -> Result<()> {
        Client::send_saved_draft(self, id)
    }
    fn delete_draft(&self, id: &str) -> Result<()> {
        Client::delete_draft(self, id)
    }
    fn send_message(&self, outgoing: &Outgoing) -> Result<()> {
        Client::send_message(self, outgoing)
    }
    fn delete_thread(&self, id: &str) -> Result<()> {
        Client::delete_thread(self, id)
    }
    fn empty_bin(&self, bin: Bin) -> Result<usize> {
        Client::empty_bin(self, bin)
    }
    fn labels(&self) -> Result<Vec<Label>> {
        Client::labels(self)
    }
    fn create_label(&self, name: &str) -> Result<Label> {
        Client::create_label(self, name)
    }
    /// Renames a label, and the labels inside it with it: Gmail keeps nesting in the names
    /// ("Finance/Taxes"), so moving "Finance" moves each of them by hand, parents first.
    fn rename_label(&self, id: &str, name: &str) -> Result<()> {
        let labels = Client::labels(self)?;
        let old = labels
            .iter()
            .find(|l| l.id == id)
            .map(|l| l.name.clone())
            .context("That label is no longer in Gmail.")?;
        let name = clean_header(name);
        if name.starts_with(&format!("{old}/")) {
            bail!("A label cannot go inside itself.");
        }
        Client::rename_label(self, id, &name)?;
        for (inside, new) in crate::listing::moved_inside(&old, &name, &labels) {
            Client::rename_label(self, &inside, &new)?;
        }
        Ok(())
    }
    fn delete_label(&self, id: &str) -> Result<()> {
        Client::delete_label(self, id)
    }
    fn keeps_label_colors(&self) -> bool {
        true
    }
    fn set_label_color(&self, id: &str, color: Option<&str>) -> Result<()> {
        Client::set_label_color(self, id, color)
    }
    fn add_label(&self, id: &str, label_id: &str) -> Result<()> {
        Client::add_label(self, id, label_id)
    }
    fn remove_label(&self, id: &str, label_id: &str) -> Result<()> {
        Client::remove_label(self, id, label_id)
    }
    fn relabel(&self, id: &str, add: &[&str], remove: &[&str]) -> Result<()> {
        Client::relabel(self, id, add, remove)
    }
    fn relabel_many(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Vec<Result<()>> {
        Client::relabel_many(self, ids, add, remove)
    }
    fn counts(&self, label_ids: &[String]) -> HashMap<String, (u32, u32)> {
        Client::counts(self, label_ids)
    }
    fn count_clock(&self) -> Option<&crate::listing::CountClock> {
        Some(&self.clock)
    }
    fn unread_elsewhere(&self) -> Result<u32> {
        Client::unread_elsewhere(self)
    }
}

/// What a list of a mailbox asks of Gmail besides the page (`Client::list`): its labels,
/// its search words, and whether Spam and Trash are in it.
struct Scope {
    labels: Vec<String>,
    words: Option<String>,
    spam_and_trash: bool,
}

impl Scope {
    /// A mailbox's, as this account's own (every account's is listed account by account).
    /// `None` for Reminders, kept on this Mac only.
    fn of(view: View, label_id: Option<&str>) -> Result<Option<Scope>> {
        let labels = |labels: &[&str]| labels.iter().map(|l| l.to_string()).collect();
        let (labels, words, spam_and_trash) = match view.base() {
            // (A base is never every account's.)
            View::Inbox | View::Every(_) => (labels(&["INBOX"]), None, false),
            View::Primary => (labels(&["INBOX", "CATEGORY_PERSONAL"]), None, false),
            View::Updates => (
                labels(&["INBOX"]),
                Some("{category:updates category:forums category:social}".to_string()),
                false,
            ),
            View::Promotions => (labels(&["INBOX", "CATEGORY_PROMOTIONS"]), None, false),
            View::Social => (labels(&["INBOX", "CATEGORY_SOCIAL"]), None, false),
            View::Priority => (
                labels(&["INBOX"]),
                Some("{category:primary category:updates}".to_string()),
                false,
            ),
            View::Other => (
                labels(&["INBOX"]),
                Some("-category:primary -category:updates".to_string()),
                false,
            ),
            // Gmail's own search syntax; the client library URL-encodes it.
            View::Search => (Vec::new(), Some(search_query(label_id)?), false),
            View::Label(_) => match label_id.filter(|id| is_label_id(id)) {
                Some(id) => (vec![id.to_string()], None, false),
                None => bail!("unknown label"),
            },
            View::Starred => (labels(&["STARRED"]), None, false),
            View::Drafts => (labels(&["DRAFT"]), None, false),
            View::Sent => (labels(&["SENT"]), None, false),
            View::Snoozed => (Vec::new(), Some("in:snoozed".to_string()), false),
            View::Reminders | View::Scheduled => return Ok(None),
            // "Done" is Gmail's archive: everything that is not somewhere else.
            View::Done => (
                Vec::new(),
                Some("-in:inbox -in:sent -in:drafts -in:chats -in:spam -in:trash".to_string()),
                false,
            ),
            View::AllMail => (Vec::new(), None, false),
            View::Important => (labels(&["IMPORTANT"]), None, false),
            View::Spam => (labels(&["SPAM"]), None, true),
            View::Trash => (labels(&["TRASH"]), None, true),
        };
        Ok(Some(Scope {
            labels,
            words,
            spam_and_trash,
        }))
    }

    /// A list request of this mailbox, with `more` search words (`has:attachment …`) after
    /// its own, if any: Gmail's search takes words side by side as all of them.
    fn apply(&self, mut request: crate::http::Request, more: Option<&str>) -> crate::http::Request {
        for label in &self.labels {
            request = request.query("labelIds", label);
        }
        let words = match (&self.words, more) {
            (Some(words), Some(more)) => Some(format!("({words}) {more}")),
            (words, more) => words.clone().or(more.map(String::from)),
        };
        if let Some(words) = words {
            request = request.query("q", &words);
        }
        if self.spam_and_trash {
            request = request.query("includeSpamTrash", "true");
        }
        request
    }
}

/// `Client::attachment_flags` without the network: each row's files and invitation from
/// the `has:attachment` and `filename:ics` lists, and for one in both whether it has files
/// other than the invitation, as `other` says (`Client::other_files`): `None` when its
/// parts could not be read, not known rather than guessed, so it is asked again.
fn attached(
    page: &[String],
    files: Vec<Option<bool>>,
    invites: Vec<Option<bool>>,
    mut other: impl FnMut(&str) -> Option<bool>,
) -> Vec<Attached> {
    page.iter()
        .zip(files.into_iter().zip(invites))
        .map(|(id, (files, invite))| Attached {
            files: if files == Some(true) && invite == Some(true) {
                other(id)
            } else {
                files
            },
            invite,
        })
        .collect()
}

/// How deep `Client::other_files` reads a message's parts: mixed, related, alternative and
/// a forward's own, with room to spare.
const PART_TREE_DEPTH: usize = 6;

/// The `fields` of a part tree `depth` parts deep: each part's type, name and headers, never
/// its body.
fn part_tree(depth: usize) -> String {
    let own = "mimeType,filename,headers";
    if depth == 0 {
        own.to_string()
    } else {
        format!("{own},parts({})", part_tree(depth - 1))
    }
}

/// Whether a message's parts (`part_tree`) hold a file other than an invitation's calendar
/// (`is_invite_file`), by the rule IMAP reads its parts with (`imap_mail::has_attachment`):
/// a part with a file name, but not an image shown in the body (with a Content-ID, inline
/// or in a multipart/related), an S/MIME or OpenPGP signature, nor PGP/MIME's `Version: 1`
/// part. `related` when it sits in one.
fn other_file(part: &Part, related: bool) -> bool {
    let mime = part.mime_type.to_ascii_lowercase();
    if mime.starts_with("multipart/") {
        let related = mime == "multipart/related";
        return part.parts.iter().any(|child| other_file(child, related));
    }
    let shown = part.header("Content-ID").is_some()
        && (related
            || part
                .header("Content-Disposition")
                .is_some_and(|d| d.trim_start().to_ascii_lowercase().starts_with("inline")));
    let signature = matches!(
        mime.as_str(),
        "application/pkcs7-signature"
            | "application/x-pkcs7-signature"
            | "application/pgp-signature"
            | "application/pgp-encrypted"
    );
    !part.filename.trim().is_empty()
        && !shown
        && !signature
        && !is_invite_file(&part.filename, &part.mime_type)
}

/// `Client::listed_with` without the network: `list` gives each page of the list after the
/// one whose token it is given (`None`: the first).
fn page_with_files(
    page: &[String],
    mut list: impl FnMut(Option<&str>) -> Result<Listing>,
) -> Result<Vec<Option<bool>>> {
    let on_page: HashSet<&str> = page.iter().map(String::as_str).collect();
    let mut found: HashSet<String> = HashSet::new();
    let (mut met_page, mut done) = (false, false);
    let mut token: Option<String> = None;
    for _ in 0..ATTACHMENT_PAGES {
        let listing = list(token.as_deref())?;
        for thread in listing.threads {
            if on_page.contains(thread.id.as_str()) {
                met_page = true;
                found.insert(thread.id);
            } else if met_page {
                // Past the page: none of the rest of it has files.
                done = true;
                break;
            }
        }
        token = listing
            .next_page_token
            .filter(|t| t.len() <= 512 && t.chars().all(|c| c.is_ascii_graphic()));
        if done || token.is_none() {
            done = true;
            break;
        }
    }
    Ok(page
        .iter()
        .map(|id| {
            if found.contains(id) {
                Some(true)
            } else {
                done.then_some(false)
            }
        })
        .collect())
}

/// Threads a page of `has:attachment` (or `filename:ics`) asks for (`Client::listed_with`).
const ATTACHMENT_PAGE: usize = 100;
/// The most pages of `has:attachment` (or `filename:ics`) read for one run of rows: past
/// them, what is not listed is left not known.
const ATTACHMENT_PAGES: usize = 2;
const DAY_SECONDS: i64 = 24 * 60 * 60;

/// Gmail's answer to drafts.create and drafts.update: the draft and its message now.
#[derive(Deserialize)]
struct Saved {
    id: String,
    #[serde(default)]
    message: SavedMessage,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SavedMessage {
    #[serde(default)]
    id: String,
    #[serde(default)]
    thread_id: String,
}

/// A failed save over a draft, as [`DraftGone`] when the draft is no longer one: Gmail
/// answers 404 once it is discarded, and 400 "Message not a draft" once it was sent.
fn gone_draft(error: anyhow::Error) -> anyhow::Error {
    let gone = error.downcast_ref::<Answered>().is_some_and(|answer| {
        answer.code == 404
            || (answer.code == 400 && answer.text.to_lowercase().contains("not a draft"))
    });
    if gone { DraftGone.into() } else { error }
}

/// Whether any of a thread's messages, as (in Sent, when in ms), was sent at or after
/// `since_ms`.
fn sent_after(messages: impl IntoIterator<Item = (bool, i64)>, since_ms: i64) -> bool {
    messages
        .into_iter()
        .any(|(sent, at)| sent && at >= since_ms)
}

/// Where a saved draft is, from Gmail's answer. Its message and thread are left empty when
/// they are not ids (the draft is still saved, and found again by its id).
fn saved_draft(saved: Saved) -> Result<SavedDraft> {
    if !is_draft_id(&saved.id) {
        bail!("unexpected draft id");
    }
    let id_or_empty = |id: String| if is_id(&id) { id } else { String::new() };
    Ok(SavedDraft {
        id: saved.id,
        message_id: id_or_empty(saved.message.id),
        thread_id: id_or_empty(saved.message.thread_id),
    })
}

/// Draft ids go into request paths. Gmail's look like `r-1234…` or `r:1234…`, so they need
/// `:` as well; anything that could change the path or query is still refused.
fn is_draft_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_:".contains(c))
}

/// The ids `Client::counts` asks about: every one that is a label id (the system mailboxes
/// and all of the user's labels), each once.
fn counted(label_ids: &[String]) -> Vec<&String> {
    let mut seen = HashSet::new();
    label_ids
        .iter()
        .filter(|id| is_label_id(id))
        .filter(|id| seen.insert(id.as_str()))
        .collect()
}

/// How a label's sidebar count is read (`Client::counts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CountKind {
    /// The label's own `threadsUnread` (`labels.get`).
    Label,
    /// The thread ids of a list (`count_page_request`): Drafts' every thread, a tab's
    /// unread threads in the inbox.
    Listed,
}

fn count_kind(label_id: &str) -> CountKind {
    if label_id == "DRAFT" || label_id.starts_with("CATEGORY_") {
        CountKind::Listed
    } else {
        CountKind::Label
    }
}

/// A label's own numbers, as much of them as `labels.get` is asked for.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LabelCount {
    id: String,
    #[serde(default)]
    threads_unread: u32,
}

/// A page of thread ids, as much of it as a count needs.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CountPage {
    #[serde(default)]
    threads: Vec<serde::de::IgnoredAny>,
    next_page_token: Option<String>,
}

/// `labels.get` of a label's id and unread threads (`CountKind::Label`).
fn label_count_request(label_id: &str) -> Result<crate::http::Request> {
    if !is_label_id(label_id) {
        bail!("unexpected label id");
    }
    Ok(http()
        .get(&format!("{API}/labels/{label_id}"))
        .query("fields", "id,threadsUnread"))
}

/// The batch call that counts `label_id` (an id `counted` took): `label_count_request`, or
/// the first page of `count_page_request`, as a path with its query.
fn count_call(label_id: &str) -> gmail_batch::Call {
    match count_kind(label_id) {
        CountKind::Label => gmail_batch::Call::get(format!(
            "{API_PATH}/labels/{label_id}?fields=id,threadsUnread"
        )),
        CountKind::Listed => {
            let mut path =
                format!("{API_PATH}/threads?maxResults=500&fields=threads/id,nextPageToken");
            for label in count_list_labels(label_id) {
                path.push_str("&labelIds=");
                path.push_str(label);
            }
            gmail_batch::Call::get(path)
        }
    }
}

/// The labels a counted list (`CountKind::Listed`) is of: Drafts, or a tab's unread
/// threads in the inbox.
fn count_list_labels(label_id: &str) -> Vec<&str> {
    match label_id {
        "DRAFT" => vec!["DRAFT"],
        "INBOX" => vec!["INBOX", "UNREAD"],
        _ => vec!["INBOX", "UNREAD", label_id],
    }
}

/// The sidebar counts of `ids` (all of them label ids, each once) from batch requests,
/// each of at most `MOST_CALLS` calls (`count_call`), sent by `batch`
/// (`Client::batch_costing`). A list with more than a page goes on from its next page with
/// `rest` (label id and page token: the threads from there). A count a batch has no usable
/// answer for (none, a refused token, or no batch answer at all) is asked on its own with
/// `one`. A label Gmail refused (gone, too busy) is left out, and once a batch fails as a
/// whole (offline, signed out, too busy) nothing more is asked: what was found is all.
fn batched_counts(
    ids: &[&String],
    mut batch: impl FnMut(&[gmail_batch::Call]) -> Result<Option<Vec<Option<gmail_batch::Reply>>>>,
    mut rest: impl FnMut(&str, &str) -> Result<u32>,
    mut one: impl FnMut(&str) -> Result<(u32, u32)>,
) -> HashMap<String, (u32, u32)> {
    let mut found = HashMap::new();
    for chunk in ids.chunks(gmail_batch::MOST_CALLS) {
        let calls: Vec<gmail_batch::Call> = chunk.iter().map(|id| count_call(id)).collect();
        let replies = match batch(&calls) {
            Ok(Some(replies)) => replies,
            Ok(None) => chunk.iter().map(|_| None).collect(),
            Err(_) => break,
        };
        for (&id, reply) in chunk.iter().zip(replies) {
            let counted = match reply {
                Some(gmail_batch::Reply { status: 200, body }) => {
                    count_of_reply(id, &body, &mut rest)
                }
                // Not answered, or a refused token: on its own, which renews it.
                Some(gmail_batch::Reply { status: 401, .. }) | None => one(id).ok(),
                // Gone, or too busy: asked again with the next count.
                Some(_) => None,
            };
            if let Some(counted) = counted {
                found.insert(id.clone(), counted);
            }
        }
    }
    found
}

/// A label's count from its call's answer in a batch (`batched_counts`). `None` when the
/// answer is not one, or is about another label.
fn count_of_reply(
    label_id: &str,
    body: &str,
    rest: &mut impl FnMut(&str, &str) -> Result<u32>,
) -> Option<(u32, u32)> {
    match count_kind(label_id) {
        CountKind::Label => {
            let label: LabelCount = serde_json::from_str(body).ok()?;
            (label.id == label_id).then_some((label.threads_unread, 0))
        }
        CountKind::Listed => {
            let page: CountPage = serde_json::from_str(body).ok()?;
            let mut n = u32::try_from(page.threads.len()).unwrap_or(u32::MAX);
            if let Some(next) = page.next_page_token
                && n < COUNT_CAP
            {
                n = n.saturating_add(rest(label_id, &next).ok()?);
            }
            Some(if label_id == "DRAFT" { (0, n) } else { (n, 0) })
        }
    }
}

/// Label ids go into request queries, so only accept the characters Gmail uses.
fn is_label_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// The longest one retry waits, whatever Gmail asked: past it, the error goes to the app,
/// which keeps trying in its own time.
const MOST_WAIT: Duration = Duration::from_secs(20);

/// How long Gmail asked to wait (`Retry-After`, in seconds; an HTTP date is not used).
fn retry_after(header: Option<&str>) -> Option<Duration> {
    let seconds: u64 = header?.trim().parse().ok()?;
    Some(Duration::from_secs(seconds.min(3_600)))
}

/// Gmail's "slow down" answers: too many requests, or the per-minute quota used up.
fn is_rate_limited(code: u16, body: &str) -> bool {
    code == 429
        || [
            "rateLimitExceeded",
            "userRateLimitExceeded",
            "Quota exceeded",
        ]
        .iter()
        .any(|marker| body.contains(marker))
}

/// Which of Gmail's limits a "slow down" answer is about, from its error body: a short
/// fixed name, never the body's own text.
fn slow_down_reason(code: u16, body: &str) -> &'static str {
    if body.contains("concurrent") {
        "too many requests at once"
    } else if body.contains("userRateLimitExceeded") {
        "the account's per-minute limit"
    } else if body.contains("rateLimitExceeded") {
        "rateLimitExceeded"
    } else if body.contains("Quota exceeded") || body.contains("quotaExceeded") {
        "the project's quota"
    } else if code == 429 {
        "429 without a reason"
    } else {
        "other"
    }
}

/// Logs that Gmail said to slow down, which limit and how long it asked to wait: what a
/// diagnostics report needs to tell the limits apart. Nothing of the mail, and not the
/// server's text.
fn note_slow_down(code: u16, body: &str, asked: Option<Duration>) {
    let reason = slow_down_reason(code, body);
    match asked {
        Some(wait) => eprintln!(
            "nimbra: Gmail asked to slow down ({code}, {reason}, wait {} s)",
            wait.as_secs()
        ),
        None => eprintln!("nimbra: Gmail asked to slow down ({code}, {reason})"),
    }
}

/// Whether a failure is the account's or the connection's (paused, offline, signed out,
/// the rate limit) rather than one thread's: the fill then waits for every thread.
fn every_thread_waits(error: &anyhow::Error) -> bool {
    error.is::<crate::quota::Held>() || error.is::<SignedOut>() || retry_later(error)
}

/// A readable error from Gmail's error body.
fn api_error(code: u16, body: &str) -> anyhow::Error {
    #[derive(Deserialize)]
    struct ApiError {
        error: ApiErrorBody,
    }
    #[derive(Deserialize)]
    struct ApiErrorBody {
        message: String,
    }
    if is_rate_limited(code, body) {
        return crate::mail::RateLimited.into();
    }
    let message = serde_json::from_str::<ApiError>(body)
        .map(|e| e.error.message)
        .unwrap_or_default();
    Answered {
        code,
        text: message.chars().take(160).collect(),
        from: Some("Gmail"),
    }
    .into()
}

/// A profile photo address, only if it is Google's image host over HTTPS, asked for at
/// 128 px (Google's size suffix, such as `=s96-c`, replaced).
fn photo_link(link: &str) -> Option<String> {
    let mut url = url::Url::parse(link).ok()?;
    let host = url.host_str()?;
    if url.scheme() != "https"
        || !(host == "googleusercontent.com" || host.ends_with(".googleusercontent.com"))
    {
        return None;
    }
    // An older link's size is a query (`?sz=50`), which would swallow the one added here.
    url.set_query(None);
    let mut text = url.to_string();
    if let Some(at) = text.rfind('=')
        && text[at..].starts_with("=s")
    {
        text.truncate(at);
    }
    Some(format!("{text}=s128-c"))
}

#[derive(Deserialize)]
struct ProfilePhotos {
    #[serde(default)]
    photos: Vec<ListedPhoto>,
}

#[derive(Deserialize)]
struct ListedPhoto {
    url: String,
    /// Drawn by Google (the letter), not given by the user.
    #[serde(default)]
    default: bool,
    #[serde(default)]
    metadata: PhotoMetadata,
}

#[derive(Deserialize, Default)]
struct PhotoMetadata {
    #[serde(default)]
    primary: bool,
}

/// The person's own photo: never a drawn one, and the primary one first (the Google and the
/// Workspace profile can each have one).
fn own_photo(photos: &[ListedPhoto]) -> Option<&str> {
    photos
        .iter()
        .filter(|photo| !photo.default)
        .max_by_key(|photo| photo.metadata.primary)
        .map(|photo| photo.url.as_str())
}

/// Downloads a photo, without the sign-in: only `photo_link`'s address, and not past
/// `PHOTO_LIMIT`.
fn photo_bytes(link: &str) -> Result<Option<Vec<u8>>> {
    use std::io::Read as _;
    let response = http().get(link).timeout(HTTP_TIMEOUT).call()?;
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(PHOTO_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    Ok((!bytes.is_empty() && bytes.len() as u64 <= PHOTO_LIMIT).then_some(bytes))
}

/// The parts that are real attachments: they have a file name and are downloaded
/// separately. Images embedded in the body are left out: inline with a Content-ID, or
/// shown by the HTML through `cid:` whatever their disposition says (Outlook names its
/// signature images `image001.png` and often gives them none).
fn attachments(payload: &Part, message_id: &str) -> Vec<Attachment> {
    let mut parts = Vec::new();
    collect_parts(payload, &mut parts);
    let html: Vec<String> = parts
        .iter()
        .filter(|part| part.mime_type.eq_ignore_ascii_case("text/html"))
        .filter_map(|part| decode_part(part))
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .collect();
    parts
        .into_iter()
        .filter(|part| !part.filename.trim().is_empty())
        .filter(|part| {
            let Some(cid) = part.header("Content-ID") else {
                return true;
            };
            let inline = part
                .header("Content-Disposition")
                .is_some_and(|d| d.trim_start().to_ascii_lowercase().starts_with("inline"));
            !(inline || crate::mail::shown_by_cid(html.iter().map(String::as_str), cid))
        })
        .filter_map(|part| {
            let body = part.body.as_ref()?;
            let attachment_id = body.attachment_id.clone().filter(|a| is_attachment_id(a))?;
            Some(Attachment {
                message_id: message_id.to_string(),
                attachment_id,
                name: safe_file_name(&part.filename),
                mime: part.mime_type.clone(),
                size: body.size,
                rfc_message_id: None,
            })
        })
        .collect()
}

fn collect_parts<'a>(part: &'a Part, out: &mut Vec<&'a Part>) {
    out.push(part);
    for child in &part.parts {
        collect_parts(child, out);
    }
}

/// Attachment ids are long URL-safe tokens.
fn is_attachment_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 1024
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Thread ids go into request paths, so only accept what Gmail actually issues.
/// Messages a page of `people_page` asks for.
const PEOPLE_PAGE: usize = 100;

/// Who a message was from and to.
fn met(message: &RawMessage) -> Met {
    Met {
        from: person(message.header("From")),
        to: people(message.header("To")),
        cc: people(message.header("Cc")),
        timestamp_ms: message.timestamp_ms(),
        sent: message.label_ids.iter().any(|l| l == "SENT"),
    }
}

/// What a list row asks of a thread (`summary_of`): its messages' metadata, only the
/// headers the row reads, and only the fields `Thread` reads (partial response).
const METADATA: &[(&str, &str)] = &[
    ("format", "metadata"),
    ("metadataHeaders", "From"),
    ("metadataHeaders", "To"),
    ("metadataHeaders", "Cc"),
    ("metadataHeaders", "Subject"),
    ("metadataHeaders", "Date"),
    ("metadataHeaders", "Authentication-Results"),
    ("metadataHeaders", "Delivered-To"),
    // Each message's, for links to it (`Summary::message_ids`).
    ("metadataHeaders", "Message-ID"),
    // What `sorting::shape` reads (`sorting::SHAPE_HEADERS`), for the inbox's People
    // to be checked (`Client::recheck`).
    ("metadataHeaders", "List-Id"),
    ("metadataHeaders", "List-Post"),
    ("metadataHeaders", "List-Unsubscribe"),
    ("metadataHeaders", "List-Unsubscribe-Post"),
    ("metadataHeaders", "List-Help"),
    ("metadataHeaders", "Return-Path"),
    ("metadataHeaders", "Precedence"),
    ("metadataHeaders", "Auto-Submitted"),
    ("metadataHeaders", "X-Auto-Response-Suppress"),
    ("metadataHeaders", "Feedback-ID"),
    ("metadataHeaders", "X-SES-Outgoing"),
    ("metadataHeaders", "X-Mailgun-Sid"),
    ("metadataHeaders", "X-SG-EID"),
    ("metadataHeaders", "X-MC-User"),
    ("metadataHeaders", "X-Mandrill-User"),
    ("metadataHeaders", "X-PM-Message-Id"),
    ("metadataHeaders", "X-SFMC-Stack"),
    ("metadataHeaders", "X-MSFBL"),
    ("metadataHeaders", "X-CSA-Complaints"),
    ("metadataHeaders", "X-MSYS-API"),
    ("metadataHeaders", "X-MarketoID"),
    ("metadataHeaders", "Reply-To"),
    (
        "fields",
        "id,messages(snippet,labelIds,internalDate,payload/headers)",
    ),
];

/// What a message row asks of a message (`messages.get`): `METADATA`'s headers, the
/// message's own fields.
const MESSAGE_FIELDS: &str = "id,threadId,snippet,labelIds,internalDate,payload/headers";
/// What message rows ask of a thread (`threads.get`): each message's `MESSAGE_FIELDS`.
const THREAD_MESSAGE_FIELDS: &str =
    "id,messages(id,threadId,snippet,labelIds,internalDate,payload/headers)";

/// `METADATA` with other fields (partial response).
fn metadata_with(fields: &'static str) -> Vec<(&'static str, &'static str)> {
    METADATA
        .iter()
        .map(|&(name, value)| (name, if name == "fields" { fields } else { value }))
        .collect()
}

/// A message's metadata call for its row (`message_summary`), as a path on Gmail's host
/// (for a batch). `id` is checked.
fn message_path(id: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(metadata_with(MESSAGE_FIELDS))
        .finish();
    format!("{API_PATH}/messages/{id}?{query}")
}

/// A thread's metadata call for its message rows, as a path on Gmail's host. `id` is
/// checked.
fn thread_messages_path(id: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(metadata_with(THREAD_MESSAGE_FIELDS))
        .finish();
    format!("{API_PATH}/threads/{id}?{query}")
}

/// One message's list row (`Provider::messages_page`): a thread's row of it alone, named
/// by `message_row_id`. `None` when Gmail's ids are not ones.
fn message_summary(message: RawMessage, recipient: bool) -> Option<Summary> {
    if !is_id(&message.id) || !is_id(&message.thread_id) {
        return None;
    }
    let id = message_row_id(&message.thread_id, &message.id);
    let mut row = summary_of(
        Thread {
            id: String::new(),
            messages: vec![message],
        },
        recipient,
    );
    row.id = id;
    Some(row)
}

/// A thread's message rows, oldest first, from its metadata (`thread_messages_path`).
fn message_summaries(thread: Thread, recipient: bool) -> Vec<Summary> {
    thread
        .messages
        .into_iter()
        .filter_map(|mut message| {
            if message.thread_id.is_empty() {
                message.thread_id = thread.id.clone();
            }
            message_summary(message, recipient)
        })
        .collect()
}

/// Where a change to a row goes: `threads/<id>`, or for a message row (`message_row`)
/// `messages/<id>`. `None` for an id that is neither.
fn target(id: &str) -> Option<String> {
    match message_row(id) {
        Some((thread, message)) => {
            (is_id(thread) && is_id(message)).then(|| format!("messages/{message}"))
        }
        None => is_id(id).then(|| format!("threads/{id}")),
    }
}

/// A thread's metadata call, as a path on Gmail's host (for a batch). `id` is checked.
fn metadata_path(id: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(METADATA)
        .finish();
    format!("{API_PATH}/threads/{id}?{query}")
}

/// Gmail's inbox categories, which a thread is moved between (`Client::recheck`).
const CATEGORY_LABELS: [&str; 5] = [
    "CATEGORY_PERSONAL",
    "CATEGORY_UPDATES",
    "CATEGORY_FORUMS",
    "CATEGORY_PROMOTIONS",
    "CATEGORY_SOCIAL",
];

/// A label `relabel` may add or take off: one of the user's, or a system one that moves a
/// thread (Inbox, Spam, Trash, an inbox category) or marks it.
fn is_relabel_id(label: &&str) -> bool {
    ["INBOX", "SPAM", "TRASH", "UNREAD", "STARRED", "IMPORTANT"].contains(label)
        || CATEGORY_LABELS.contains(label)
        || is_label_id(label)
}

/// The body of a thread's `modify`: the labels it adds and takes off.
fn labels_body(add: &[&str], remove: &[&str]) -> serde_json::Value {
    serde_json::json!({ "addLabelIds": add, "removeLabelIds": remove })
}

/// The one call to a thread a change is (`threads/{id}/{action}`, with its body), or
/// `None` for Not spam and Restore, which look at the thread's messages first (`change`).
fn one_call(change: Change) -> Option<(&'static str, serde_json::Value)> {
    let labels = |add: &[&str], remove: &[&str]| Some(("modify", labels_body(add, remove)));
    match change {
        Change::Archive => labels(&[], &["INBOX"]),
        Change::Unarchive => labels(&["INBOX"], &[]),
        Change::Star => labels(&["STARRED"], &[]),
        Change::Unstar => labels(&[], &["STARRED"]),
        Change::MarkRead => labels(&[], &["UNREAD"]),
        Change::MarkUnread => labels(&["UNREAD"], &[]),
        Change::Spam => labels(&["SPAM"], &["INBOX"]),
        Change::Trash => Some(("trash", serde_json::json!({}))),
        Change::NotSpam | Change::Untrash => None,
    }
}

/// What batch requests settle of one change per thread (`calls`, at most `MOST_CALLS`),
/// by call: its result, as `send` would give it on its own (a thread no longer in Gmail
/// fails as gone), or `None` when it is left to go on its own (Gmail gave no usable answer
/// for it). `batch` sends one (`Client::batch_calls`); `busy` is told when Gmail was too
/// busy for some calls, before they are sent again, once: still too busy, they fail as
/// `RateLimited`. A batch request that fails as a whole (offline, signed out, too busy)
/// is kept in `failed`, and every call not done yet gets its error (`mail::Errors`); once
/// `failed` holds one, nothing is sent, and every call gets it.
fn batched_changes(
    calls: &[gmail_batch::Call],
    mut batch: impl FnMut(&[gmail_batch::Call]) -> Result<Option<Vec<Option<gmail_batch::Reply>>>>,
    mut busy: impl FnMut(),
    failed: &mut Option<Errors>,
) -> Vec<Option<Result<()>>> {
    enum Slot {
        /// Not answered (or not usably): on its own, unless a batch failed.
        Open,
        /// Gmail is too busy for it.
        Busy(u16, String),
        Done(Result<()>),
    }
    let mut slots: Vec<Slot> = calls.iter().map(|_| Slot::Open).collect();
    for attempt in 0..=1 {
        if failed.is_some() {
            break;
        }
        let asked: Vec<usize> = (0..calls.len())
            .filter(|&i| !matches!(slots[i], Slot::Done(_)))
            .collect();
        if asked.is_empty() {
            break;
        }
        if attempt > 0 {
            busy();
        }
        let sent: Vec<gmail_batch::Call> = asked.iter().map(|&i| calls[i].clone()).collect();
        let replies = match batch(&sent) {
            Ok(Some(replies)) => replies,
            answer => {
                if let Err(error) = answer {
                    *failed = Some(Errors::new(error));
                }
                for &i in &asked {
                    slots[i] = Slot::Open;
                }
                break;
            }
        };
        for (&i, reply) in asked.iter().zip(replies) {
            slots[i] = match reply {
                Some(gmail_batch::Reply {
                    status: 200..=299, ..
                }) => Slot::Done(Ok(())),
                Some(gmail_batch::Reply {
                    status: status @ (403 | 429),
                    body,
                }) if is_rate_limited(status, &body) => Slot::Busy(status, body),
                // A refused token: on its own, which renews it.
                Some(gmail_batch::Reply { status: 401, .. }) | None => Slot::Open,
                // As `send` tells it (404: gone).
                Some(gmail_batch::Reply { status, body }) => {
                    Slot::Done(Err(api_error(status, &body)))
                }
            };
        }
        // Only calls Gmail was too busy for are worth another batch.
        if !slots.iter().any(|s| matches!(s, Slot::Busy(..))) {
            break;
        }
    }
    slots
        .into_iter()
        .map(|slot| match slot {
            Slot::Done(result) => Some(result),
            Slot::Busy(status, body) => Some(Err(api_error(status, &body))),
            Slot::Open => failed.as_mut().map(|errors| Err(errors.next())),
        })
        .collect()
}

/// What batch requests settle of `ids` (at most `MOST_CALLS`), by thread: its row,
/// `Some(None)` when it is gone, `None` when it is left to fetch one by one (no usable
/// answer). `batch` sends one (`Client::batch`); `busy` is told when Gmail was too busy for
/// some threads, before they are asked again, once (the account's bucket pauses, and the
/// next batch waits it out). Fails with the first error Gmail gave for a thread, or when
/// it stays too busy.
fn batched_rows(
    ids: &[String],
    recipient: bool,
    batch: impl FnMut(&[String]) -> Result<Option<Vec<Option<gmail_batch::Reply>>>>,
    busy: impl FnMut(),
) -> Result<Vec<Option<Option<Summary>>>> {
    batched_reads(
        ids,
        metadata_path,
        |id, body| match serde_json::from_str::<Thread>(body) {
            // Only the thread asked for.
            Ok(thread) if thread.id == id => Some(summary_of(thread, recipient)),
            _ => None,
        },
        batch,
        busy,
    )
}

/// `batched_rows` for any read: `path` is each id's call, `read` what its answer gives
/// (`None`: not usable, asked again on its own).
fn batched_reads<T>(
    ids: &[String],
    path: impl Fn(&str) -> String,
    read: impl Fn(&str, &str) -> Option<T>,
    mut batch: impl FnMut(&[String]) -> Result<Option<Vec<Option<gmail_batch::Reply>>>>,
    mut busy: impl FnMut(),
) -> Result<Vec<Option<Option<T>>>> {
    enum Slot<T> {
        /// Not answered yet (or not usably): asked again, else one by one.
        Open,
        /// Gmail is too busy for it.
        Busy(u16, String),
        Done(Option<Box<T>>),
    }
    let mut slots: Vec<Slot<T>> = ids.iter().map(|_| Slot::Open).collect();
    for attempt in 0..=1 {
        let asked: Vec<usize> = (0..ids.len())
            .filter(|&i| !matches!(slots[i], Slot::Done(_)))
            .collect();
        if asked.is_empty() {
            break;
        }
        if attempt > 0 {
            busy();
        }
        let paths: Vec<String> = asked.iter().map(|&i| path(&ids[i])).collect();
        let Some(replies) = batch(&paths)? else {
            break;
        };
        for (&i, reply) in asked.iter().zip(replies) {
            slots[i] = match reply {
                Some(gmail_batch::Reply { status: 200, body }) => match read(&ids[i], &body) {
                    Some(found) => Slot::Done(Some(Box::new(found))),
                    None => Slot::Open,
                },
                Some(gmail_batch::Reply { status: 404, .. }) => Slot::Done(None),
                Some(gmail_batch::Reply {
                    status: status @ (403 | 429),
                    body,
                }) if is_rate_limited(status, &body) => Slot::Busy(status, body),
                // A refused token: one by one, which renews it.
                Some(gmail_batch::Reply { status: 401, .. }) | None => Slot::Open,
                Some(gmail_batch::Reply { status, body }) => {
                    return Err(api_error(status, &body));
                }
            };
        }
        // Only threads Gmail was too busy for are worth another batch.
        if !slots.iter().any(|s| matches!(s, Slot::Busy(..))) {
            break;
        }
    }
    if let Some(Slot::Busy(status, body)) = slots.iter().find(|s| matches!(s, Slot::Busy(..))) {
        return Err(api_error(*status, body));
    }
    Ok(slots
        .into_iter()
        .map(|slot| match slot {
            Slot::Done(row) => Some(row.map(|row| *row)),
            _ => None,
        })
        .collect())
}

/// A thread's list row, from its metadata (`METADATA`).
fn summary_of(thread: Thread, recipient: bool) -> Summary {
    let first = thread.messages.first();
    let last = thread.messages.last();
    // Who the row names: the first recipient is enough for a list row.
    let named = last
        .map(|m| {
            if recipient {
                m.header("To").split(',').next().unwrap_or("")
            } else {
                m.header("From")
            }
        })
        .unwrap_or("");
    Summary {
        id: thread.id,
        sender: sender_name(named),
        sender_address: address_of(named),
        // Gmail lists a message's headers top down: the first is Google's own.
        brand_domain: last.filter(|_| !recipient).and_then(|m| {
            crate::mail::dmarc_domain(
                m.header("Authentication-Results"),
                &address_of(m.header("From")),
                &crate::mail::Receiver::Gmail,
            )
        }),
        authenticity: last
            .filter(|_| !recipient)
            .map_or_else(Default::default, |m| {
                crate::mail::authenticity(
                    m.header("Authentication-Results"),
                    &address_of(m.header("From")),
                    &crate::mail::Receiver::Gmail,
                )
            }),
        subject: first
            .map(|m| m.header("Subject").trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "(no subject)".to_string()),
        snippet: last
            .map(|m| decode_entities(&m.snippet))
            .unwrap_or_default(),
        timestamp_ms: last.map(|m| m.timestamp_ms()).unwrap_or(0),
        message_count: thread.messages.len(),
        unread: thread
            .messages
            .iter()
            .any(|m| m.label_ids.iter().any(|l| l == "UNREAD")),
        starred: thread
            .messages
            .iter()
            .any(|m| m.label_ids.iter().any(|l| l == "STARRED")),
        labels: {
            let mut labels: Vec<String> = Vec::new();
            for label in thread.messages.iter().flat_map(|m| &m.label_ids) {
                if !labels.contains(label) {
                    labels.push(label.clone());
                }
            }
            labels
        },
        message_labels: thread
            .messages
            .iter()
            .map(|m| m.label_ids.clone())
            .collect(),
        senders: thread
            .messages
            .iter()
            .map(|m| address_of(m.header("From")).to_lowercase())
            .collect(),
        message_ids: thread
            .messages
            .iter()
            .filter_map(|m| crate::mail::normal_message_id(m.header("Message-ID")))
            .collect(),
        // Not in the metadata: asked for a run of rows at a time (`Client::attachment_flags`).
        has_attachments: None,
        has_invite: None,
        people: thread.messages.iter().map(met).collect(),
        shapes: thread.messages.iter().map(shape_of).collect(),
    }
}

/// What a message's headers say it is (`sorting::shape`), when they were asked for
/// (`METADATA`): a row read without them (kept from before) has none, and is not checked.
fn shape_of(message: &RawMessage) -> Option<crate::sorting::Shape> {
    let part = message.payload.as_ref()?;
    // Return-Path is on every message Gmail delivers: without it, the headers were not asked.
    part.header("Return-Path")?;
    Some(crate::sorting::shape(
        |name| part.header(name),
        &address_of(message.header("From")),
        message.header("Subject"),
    ))
}

/// The Gmail thread a message goes into: a reply's, unless it has none (a reply written
/// from another account, whose thread is not this one's: its In-Reply-To and References
/// still thread it for whoever gets it).
fn thread_of(outgoing: &Outgoing) -> Result<Option<String>> {
    match &outgoing.reply {
        Some(reply) if reply.thread_id.is_empty() => Ok(None),
        Some(reply) if !is_id(&reply.thread_id) => bail!("unexpected thread id"),
        Some(reply) => Ok(Some(reply.thread_id.clone())),
        None => Ok(None),
    }
}

/// What Gmail charges for a thread's metadata (threads.get), in quota units.
const THREAD_UNITS: u32 = 10;

/// The messages that are labelled, when only some are (`Client::messages_in`).
fn some_labelled(messages: impl Iterator<Item = (String, bool)>) -> Option<Vec<String>> {
    let (labelled, other): (Vec<_>, Vec<_>) = messages.partition(|(_, labelled)| *labelled);
    (!labelled.is_empty() && !other.is_empty())
        .then(|| labelled.into_iter().map(|(id, _)| id).collect())
}

fn is_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Whether `scope` (space-separated, as Google answers it) has the account's address.
fn has_email_scope(scope: &str) -> bool {
    scope
        .split_whitespace()
        .any(|s| s == EMAIL_SCOPE || s == "email")
}

/// A point in the change feed: Gmail's history ids are decimal numbers.
pub(crate) fn is_history_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_digit())
}

/// A Pub/Sub topic's full name: `projects/<project>/topics/<topic>`, as Google names them.
fn is_topic(topic: &str) -> bool {
    let part = |text: &str, most: usize| {
        !text.is_empty()
            && text.len() <= most
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.~+%".contains(&b))
    };
    match topic.split('/').collect::<Vec<_>>().as_slice() {
        ["projects", project, "topics", name] => part(project, 64) && part(name, 255),
        _ => false,
    }
}

// ------------------------------------------------------------------ data

/// The store record of the list rows.
const ROWS: &str = "rows";

/// The threads `Client::recheck` checked (`checked_key`), newest last, at most
/// `RECHECKED_KEPT`.
const RECHECKED: &str = "rechecked";
const RECHECKED_KEPT: usize = 10_000;

/// A thread as `Client::recheck` checked it: a new message makes it a thread to check again.
fn checked_key(row: &Summary) -> String {
    format!("{}:{}", row.id, row.message_count)
}

/// Whether `Client::recheck` checks a thread: one in the inbox under People (Gmail's
/// Primary), or with a sender the user put in a category.
fn to_recheck(row: &Summary, knows: &impl crate::sorting::Knows) -> bool {
    let has = |l: &str| row.labels.iter().any(|x| x == l);
    has("INBOX")
        && (has(crate::sorting::Category::Primary.label())
            || row.senders.iter().any(|s| knows.chosen(s).is_some()))
}

/// The labels that put an inbox thread where `Client::recheck` would have it, and those
/// it takes off: `None` to leave it (`to_recheck`, or in its category already).
fn recheck_move(
    row: &Summary,
    knows: &impl crate::sorting::Knows,
) -> Option<(&'static str, Vec<String>)> {
    if !to_recheck(row, knows) {
        return None;
    }
    let has = |l: &str| row.labels.iter().any(|x| x == l);
    let category = crate::sorting::category(row, knows);
    let add = category.label();
    let remove: Vec<String> = row
        .labels
        .iter()
        .filter(|l| l.starts_with("CATEGORY_") && l.as_str() != add)
        .cloned()
        .collect();
    (!remove.is_empty() || !has(add)).then_some((add, remove))
}

/// Moves a row to the category `add` from those in `remove`, as Gmail did the thread.
fn move_row(row: &mut Summary, add: &str, remove: &[String]) {
    for labels in std::iter::once(&mut row.labels).chain(row.message_labels.iter_mut()) {
        let had = labels.iter().any(|l| remove.contains(l));
        labels.retain(|l| !remove.contains(l));
        if had && !labels.iter().any(|l| l == add) {
            labels.push(add.to_string());
        }
    }
    if !row.labels.iter().any(|l| l == add) {
        row.labels.push(add.to_string());
    }
}

/// A row as kept: thread, whether it names the recipient, its history id, and the row.
type KeptRow = (String, bool, String, Summary);

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Listing {
    #[serde(default)]
    threads: Vec<ListedThread>,
    next_page_token: Option<String>,
}

/// A `messages.list` page, with each message's thread.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ListedMessages {
    #[serde(default)]
    messages: Vec<ListedMessage>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListedMessage {
    id: String,
    thread_id: String,
}

impl ListedMessages {
    /// The page as `Listing` has a thread list's: each message by its row id.
    fn into_rows(self) -> Listing {
        Listing {
            threads: self
                .messages
                .into_iter()
                .map(|m| ListedThread {
                    id: message_row_id(&m.thread_id, &m.id),
                    history_id: String::new(),
                })
                .collect(),
            next_page_token: self.next_page_token,
        }
    }
}

/// A search in Gmail's own words (`Query::gmail`): neither empty nor too long.
fn search_query(query: Option<&str>) -> Result<String> {
    let query = crate::query::Query::parse(query.unwrap_or_default())?;
    if query.is_empty() {
        bail!("Type something to search for.");
    }
    Ok(query.gmail(crate::query::today(), crate::query::midnight))
}

/// The search for the email with this Message-ID (`Client::find_message`): its thread's id
/// alone, Spam and Trash included. `None` when it is not a Message-ID.
fn find_request(message_id: &str) -> Option<crate::http::Request> {
    let id = crate::mail::normal_message_id(message_id)?;
    // Gmail's search takes it without its angle brackets.
    let bare = &id[1..id.len() - 1];
    Some(
        http()
            .get(&format!("{API}/threads"))
            .query("maxResults", "1")
            .query("includeSpamTrash", "true")
            .query("fields", "threads(id)")
            .query("q", &format!("rfc822msgid:{bare}")),
    )
}

/// The request for a search's count: `threads.list` with the same `q` as the search's
/// list (`Client::list`), one thread, and only the estimate in the answer.
fn count_request(query: &str) -> Result<crate::http::Request> {
    Ok(http()
        .get(&format!("{API}/threads"))
        .query("maxResults", "1")
        .query("fields", "resultSizeEstimate")
        .query("q", &search_query(Some(query))?))
}

/// A page of the thread ids a listed sidebar count is counted from (`CountKind::Listed`,
/// `count_list_labels`). Drafts is the Drafts list's own request (`Client::list`), so a
/// draft in Trash, which keeps its DRAFT label, is no more counted than listed; a tab counts
/// its unread threads in the inbox. Without `includeSpamTrash`, Gmail leaves Spam and Trash
/// out of both.
fn count_page_request(label_id: &str, page: Option<&str>) -> Result<crate::http::Request> {
    if !is_label_id(label_id) {
        bail!("unexpected label id");
    }
    let mut request = http()
        .get(&format!("{API}/threads"))
        .query("maxResults", "500")
        .query("fields", "threads/id,nextPageToken");
    for label in count_list_labels(label_id) {
        request = request.query("labelIds", label);
    }
    paged(request, page)
}

/// A page of the thread ids `query` finds (`Client::unread_elsewhere`).
fn elsewhere_page_request(query: &str, page: Option<&str>) -> Result<crate::http::Request> {
    let request = http()
        .get(&format!("{API}/threads"))
        .query("maxResults", "500")
        .query("fields", "threads/id,nextPageToken")
        .query("q", query);
    paged(request, page)
}

/// `request` asking for the page at `page`, a token Gmail gave (checked first).
fn paged(request: crate::http::Request, page: Option<&str>) -> Result<crate::http::Request> {
    let Some(page) = page else {
        return Ok(request);
    };
    if page.len() > 512 || !page.chars().all(|c| c.is_ascii_graphic()) {
        bail!("unexpected page token");
    }
    Ok(request.query("pageToken", page))
}

/// The answer to `count_request`.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CountListing {
    result_size_estimate: Option<u64>,
}

/// Gmail's estimate, never exact (Google documents it as an estimate).
fn count_of(listing: &CountListing) -> Option<SearchCount> {
    listing.result_size_estimate.map(|estimate| SearchCount {
        results: usize::try_from(estimate).unwrap_or(usize::MAX),
        exact: false,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListedThread {
    id: String,
    /// Moves with every change to the thread, its labels included.
    #[serde(default)]
    history_id: String,
}

#[derive(Deserialize)]
struct Thread {
    id: String,
    #[serde(default)]
    messages: Vec<RawMessage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMessage {
    /// Gmail's own id for the message (not the Message-ID header).
    #[serde(default)]
    id: String,
    #[serde(default)]
    thread_id: String,
    #[serde(default)]
    snippet: String,
    #[serde(default)]
    label_ids: Vec<String>,
    #[serde(default)]
    internal_date: String,
    payload: Option<Part>,
}

impl Part {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
}

/// One message of a thread as the apps show it (`Client::thread`).
fn message_of(m: &RawMessage) -> Message {
    Message {
        key: m.id.clone(),
        from: person(m.header("From")),
        to: people(m.header("To")),
        cc: people(m.header("Cc")),
        bcc: people(m.header("Bcc")),
        reply_to: people(m.header("Reply-To")).into_iter().next(),
        attachments: m
            .payload
            .as_ref()
            .map(|p| attachments(p, &m.id))
            .unwrap_or_default(),
        unsubscribe: unsubscribe_link(m.header("List-Unsubscribe")),
        authenticity: crate::mail::authenticity(
            m.header("Authentication-Results"),
            &address_of(m.header("From")),
            &crate::mail::Receiver::Gmail,
        ),
        own_copy: is_own_copy(&m.label_ids),
        draft: crate::mail::is_unsent(&m.label_ids),
        unread: m.label_ids.iter().any(|l| l == "UNREAD"),
        bin: crate::mail::Bin::of_labels(&m.label_ids),
        delivered_to: crate::mail::delivered_to(
            &m.headers("Delivered-To"),
            &m.headers("X-Original-To"),
        ),
        sender: sender_name(m.header("From")),
        address: address_of(m.header("From")),
        message_id: m.header("Message-ID").trim().to_string(),
        references: crate::mail::capped_references(crate::mail::message_ids(
            m.header("References"),
        )),
        others: people(m.header("To"))
            .into_iter()
            .chain(people(m.header("Cc")))
            .map(|p| p.address)
            .collect(),
        snippet: decode_entities(&m.snippet),
        timestamp_ms: m.timestamp_ms(),
        blocks: m.payload.as_ref().map(body_blocks).unwrap_or_default(),
        html: m
            .payload
            .as_ref()
            .and_then(|payload| find_part(payload, "text/html"))
            .and_then(decode_part)
            // Very large bodies stay in the native reader only.
            .filter(|bytes| bytes.len() <= crate::mail::MAX_HTML_BYTES)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
        security: crate::smime::Security::default(),
        protected_subject: None,
    }
}

/// Whether a message's labels make it the account's own copy (`Message::own_copy`).
fn is_own_copy(label_ids: &[String]) -> bool {
    label_ids
        .iter()
        .any(|label| label == "SENT" || label == "DRAFT")
}

impl RawMessage {
    /// Whether it is signed or encrypted as a whole, with S/MIME or OpenPGP: told apart by
    /// its whole `Content-Type` (`protocol`), which `mimeType` leaves out.
    fn is_protected(&self) -> bool {
        self.payload.as_ref().is_some_and(|payload| {
            crate::mime::is_protected_type(
                payload.header("Content-Type").unwrap_or(&payload.mime_type),
            )
        })
    }

    /// Every value of a header, in order (topmost first).
    fn headers(&self, name: &str) -> Vec<String> {
        self.payload
            .iter()
            .flat_map(|p| &p.headers)
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.clone())
            .collect()
    }

    fn header(&self, name: &str) -> &str {
        self.payload
            .iter()
            .flat_map(|p| &p.headers)
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
            .unwrap_or("")
    }

    /// When the message is dated, as Gmail shows it (`mail::shown_time`): its Date header,
    /// else when Gmail took it in.
    fn timestamp_ms(&self) -> i64 {
        crate::mail::shown_time(
            crate::mime::date_ms(self.header("Date")),
            self.internal_date.parse().unwrap_or(0),
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Part {
    #[serde(default)]
    mime_type: String,
    #[serde(default)]
    filename: String,
    #[serde(default)]
    headers: Vec<Header>,
    body: Option<PartBody>,
    #[serde(default)]
    parts: Vec<Part>,
}

#[derive(Deserialize)]
struct Header {
    name: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PartBody {
    data: Option<String>,
    attachment_id: Option<String>,
    #[serde(default)]
    size: u64,
}

// ------------------------------------------------------------------ parsing

fn find_part<'a>(part: &'a Part, mime_type: &str) -> Option<&'a Part> {
    if part.mime_type == mime_type && part.body.as_ref().is_some_and(|b| b.data.is_some()) {
        return Some(part);
    }
    part.parts.iter().find_map(|p| find_part(p, mime_type))
}

fn decode_part(part: &Part) -> Option<Vec<u8>> {
    let data = part.body.as_ref()?.data.as_ref()?;
    URL_SAFE_NO_PAD.decode(data.trim_end_matches('=')).ok()
}

/// Prefers the plain-text alternative; otherwise converts HTML to text.
fn body_text(payload: &Part) -> String {
    if let Some(bytes) = find_part(payload, "text/plain").and_then(decode_part) {
        return String::from_utf8_lossy(&bytes).into_owned();
    }
    if let Some(bytes) = find_part(payload, "text/html").and_then(decode_part) {
        let html = String::from_utf8_lossy(&bytes);
        return html2text::from_read(html_prefix(&html).as_bytes(), 10_000).unwrap_or_default();
    }
    String::new()
}

/// As much of an HTML body as is read, as for IMAP mail.
fn html_prefix(html: &str) -> &str {
    crate::mail::prefix(html, crate::mail::MAX_READ_HTML_BYTES)
}

/// The message as styled blocks: the HTML alternative when it has one (it carries
/// the formatting), otherwise the plain text.
fn body_blocks(payload: &Part) -> Vec<crate::rich::Block> {
    if let Some(bytes) = find_part(payload, "text/html").and_then(decode_part) {
        let blocks = crate::rich::from_html(html_prefix(&String::from_utf8_lossy(&bytes)));
        if !blocks.is_empty() {
            return blocks;
        }
    }
    crate::rich::from_text(paragraphs(&body_text(payload)))
}

/// `labels.list`'s answer.
#[derive(Deserialize, Default)]
struct LabelListing {
    #[serde(default)]
    labels: Vec<RawLabel>,
}

#[derive(Deserialize)]
struct RawLabel {
    id: String,
    name: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    color: Option<RawLabelColor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLabelColor {
    #[serde(default)]
    background_color: String,
}

/// Whether a message just added is unread in one of the user's own labels and nowhere
/// Gmail keeps for itself (the inbox, Spam, Trash, Sent, Drafts): mail a filter filed away
/// (`Changes::new_unread_elsewhere`). The user's labels are the only ids that start
/// "Label_".
fn filed_unread(labels: &[String]) -> bool {
    let has = |l: &str| labels.iter().any(|x| x == l);
    has("UNREAD")
        && !["INBOX", "SPAM", "TRASH", "SENT", "DRAFT"]
            .iter()
            .any(|l| has(l))
        && labels.iter().any(|l| l.starts_with("Label_"))
}

/// The user's own labels in a listing (not Gmail's system ones), by name, each with its
/// background colour if it has one.
fn user_labels(listing: LabelListing) -> Vec<Label> {
    let mut labels: Vec<Label> = listing
        .labels
        .into_iter()
        .filter(|l| l.kind == "user" && is_label_id(&l.id))
        .map(|l| Label {
            id: l.id,
            name: l.name,
            color: l
                .color
                .and_then(|c| crate::label_colors::normalize(&c.background_color)),
            proton: None,
            shared: None,
            fixed: false,
            kind: crate::mail::LabelKind::Folder,
        })
        .collect();
    crate::listing::sort_labels(&mut labels);
    labels
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_labels_colour_is_its_background_and_system_labels_are_left_out() {
        let listing: LabelListing = serde_json::from_str(
            r##"{"labels":[
                {"id":"INBOX","name":"INBOX","type":"system"},
                {"id":"Label_2","name":"Travel","type":"user",
                 "color":{"textColor":"#ffffff","backgroundColor":"#4A86E8"}},
                {"id":"Label_1","name":"Finance","type":"user"},
                {"id":"Label_3","name":"Odd","type":"user","color":{"backgroundColor":"blue"}}
            ]}"##,
        )
        .unwrap();
        let labels = user_labels(listing);
        let named: Vec<(&str, Option<&str>)> = labels
            .iter()
            .map(|l| (l.name.as_str(), l.color.as_deref()))
            .collect();
        assert_eq!(
            named,
            [
                ("Finance", None),
                ("Odd", None),
                ("Travel", Some("#4a86e8"))
            ]
        );
    }

    #[test]
    fn counts_ask_about_every_label_once() {
        let labels: Vec<String> = (1..=30).map(|n| format!("Label_{n}")).collect();
        let mut ids = crate::listing::count_ids(labels.iter().map(String::as_str));
        ids.push("INBOX".into());
        ids.push("bad id/..".into());
        let asked: Vec<&str> = counted(&ids).into_iter().map(String::as_str).collect();
        // The eight system mailboxes and all thirty labels, no cap; each once.
        assert_eq!(asked.len(), 8 + 30);
        assert!(asked.contains(&"Label_30"));
        assert!(!asked.contains(&"bad id/.."));
    }

    #[test]
    fn labels_are_counted_from_their_own_numbers_and_tabs_and_drafts_from_lists() {
        let path = |id: &str| count_call(id).path().to_string();
        // A label's own unread threads, wherever they are: 1 quota unit.
        assert_eq!(
            path("Label_7"),
            "/gmail/v1/users/me/labels/Label_7?fields=id,threadsUnread"
        );
        assert_eq!(crate::quota::cost_of("GET", &path("Label_7")), 1);
        for id in ["INBOX", "SPAM"] {
            assert!(path(id).contains("/labels/"));
        }
        // A tab: its unread threads still in the inbox. Drafts: every thread in its list.
        assert_eq!(
            path("CATEGORY_SOCIAL"),
            "/gmail/v1/users/me/threads?maxResults=500&fields=threads/id,nextPageToken\
             &labelIds=INBOX&labelIds=UNREAD&labelIds=CATEGORY_SOCIAL"
        );
        assert!(path("DRAFT").ends_with("&labelIds=DRAFT"));
        assert_eq!(crate::quota::cost_of("GET", &path("DRAFT")), 10);
    }

    #[test]
    fn every_count_comes_in_one_batch() {
        let names: Vec<String> = ["INBOX", "DRAFT", "SPAM", "CATEGORY_UPDATES"]
            .into_iter()
            .map(String::from)
            .chain((1..=12).map(|n| format!("Label_{n}")))
            .collect();
        let ids: Vec<&String> = names.iter().collect();
        let mut batches = 0;
        let mut rest_asked = Vec::new();
        let found = batched_counts(
            &ids,
            |calls| {
                batches += 1;
                assert_eq!(calls.len(), ids.len());
                Ok(Some(
                    calls
                        .iter()
                        .zip(&ids)
                        .map(|(_, id)| match id.as_str() {
                            // A second page of drafts to come.
                            "DRAFT" => reply(
                                200,
                                r#"{"threads":[{"id":"t1"},{"id":"t2"}],"nextPageToken":"p2"}"#,
                            ),
                            "CATEGORY_UPDATES" => reply(200, r#"{"threads":[{"id":"t3"}]}"#),
                            // Gmail leaves a zero out.
                            "Label_3" => reply(200, r#"{"id":"Label_3"}"#),
                            // Gone since the labels were listed.
                            "Label_4" => reply(404, "{}"),
                            // An answer about another label is not taken.
                            "Label_5" => reply(200, r#"{"id":"Label_6","threadsUnread":9}"#),
                            id => reply(200, &format!(r#"{{"id":"{id}","threadsUnread":2}}"#)),
                        })
                        .collect(),
                ))
            },
            |id, page| {
                rest_asked.push((id.to_string(), page.to_string()));
                Ok(3)
            },
            |id| panic!("{id} asked on its own"),
        );
        assert_eq!(batches, 1);
        assert_eq!(rest_asked, [("DRAFT".to_string(), "p2".to_string())]);
        assert_eq!(found["INBOX"], (2, 0));
        assert_eq!(found["SPAM"], (2, 0));
        assert_eq!(found["DRAFT"], (0, 5));
        assert_eq!(found["CATEGORY_UPDATES"], (1, 0));
        assert_eq!(found["Label_3"], (0, 0));
        assert_eq!(found["Label_12"], (2, 0));
        assert!(!found.contains_key("Label_4") && !found.contains_key("Label_5"));
    }

    #[test]
    fn a_count_the_batch_did_not_answer_is_asked_on_its_own() {
        let names: Vec<String> = ["INBOX", "Label_1", "Label_2"]
            .into_iter()
            .map(String::from)
            .collect();
        let ids: Vec<&String> = names.iter().collect();
        let mut alone = Vec::new();
        let found = batched_counts(
            &ids,
            |_| {
                Ok(Some(vec![
                    reply(200, r#"{"id":"INBOX","threadsUnread":4}"#),
                    // A refused token, and no answer: each on its own.
                    reply(401, "{}"),
                    None,
                ]))
            },
            |_, _| unreachable!(),
            |id| {
                alone.push(id.to_string());
                Ok((1, 0))
            },
        );
        assert_eq!(alone, ["Label_1", "Label_2"]);
        assert_eq!(found.len(), 3);
        // No batch answer that can be read: all of them on their own.
        let mut alone = 0;
        let found = batched_counts(
            &ids,
            |_| Ok(None),
            |_, _| unreachable!(),
            |_| {
                alone += 1;
                Ok((0, 0))
            },
        );
        assert_eq!((alone, found.len()), (3, 3));
        // Offline: nothing more is asked, and nothing is found.
        let found = batched_counts(
            &ids,
            |_| Err(Offline.into()),
            |_, _| unreachable!(),
            |_| unreachable!(),
        );
        assert!(found.is_empty());
    }

    #[test]
    fn more_labels_than_a_batch_holds_go_in_more_batches() {
        let names: Vec<String> = (1..=120).map(|n| format!("Label_{n}")).collect();
        let ids: Vec<&String> = names.iter().collect();
        let mut sizes = Vec::new();
        let found = batched_counts(
            &ids,
            |calls| {
                sizes.push(calls.len());
                Ok(Some(
                    calls
                        .iter()
                        .map(|call| {
                            let id = call.path().split('/').nth(6).unwrap().split('?').next();
                            reply(
                                200,
                                &format!(r#"{{"id":"{}","threadsUnread":1}}"#, id.unwrap()),
                            )
                        })
                        .collect(),
                ))
            },
            |_, _| unreachable!(),
            |_| unreachable!(),
        );
        assert_eq!(sizes, [50, 50, 20]);
        assert_eq!(found.len(), 120);
    }

    #[test]
    fn send_as_lists_verified_addresses_and_the_accounts_own() {
        let listing: SendAsListing = serde_json::from_str(
            r#"{"sendAs":[
                {"sendAsEmail":"luan@gmail.com","displayName":"","replyToAddress":"me@example.com",
                 "signature":"<b>Luan</b>","isPrimary":true,"isDefault":false},
                {"sendAsEmail":"hello@work.example","displayName":" Luan at Work ",
                 "isDefault":false,"treatAsAlias":true,"verificationStatus":"accepted",
                 "smtpMsa":{"host":"smtp.work.example","port":587}},
                {"sendAsEmail":"waiting@example.com","displayName":"Waiting",
                 "verificationStatus":"pending"},
                {"sendAsEmail":"no-name@example.com","verificationStatus":"accepted",
                 "replyToAddress":" replies@example.com ","isDefault":true,
                 "signature":"<div>Best,<script>x()</script> No Name</div>"},
                {"sendAsEmail":"not an address","verificationStatus":"accepted"}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            send_as_aliases(listing),
            [
                Alias {
                    address: "luan@gmail.com".into(),
                    source: AliasSource::Gmail,
                    reply_to: "me@example.com".into(),
                    gmail_signature: crate::signature::clean("<b>Luan</b>"),
                    ..Alias::default()
                },
                Alias {
                    address: "hello@work.example".into(),
                    name: "Luan at Work".into(),
                    source: AliasSource::Gmail,
                    relay: "smtp.work.example".into(),
                    ..Alias::default()
                },
                Alias {
                    address: "no-name@example.com".into(),
                    name: String::new(),
                    source: AliasSource::Gmail,
                    reply_to: "replies@example.com".into(),
                    gmail_default: true,
                    gmail_signature: crate::signature::clean(
                        "<div>Best,<script>x()</script> No Name</div>"
                    ),
                    ..Alias::default()
                },
            ]
        );
        let signature = &send_as_aliases(
            serde_json::from_str(
                r#"{"sendAs":[{"sendAsEmail":"a@example.com","verificationStatus":"accepted",
                "signature":"<div>Best,<script>x()</script> A</div>"}]}"#,
            )
            .unwrap(),
        )[0]
        .gmail_signature;
        assert!(signature.contains("Best,") && !signature.contains("script"));
        let empty: SendAsListing = serde_json::from_str("{}").unwrap();
        assert!(send_as_aliases(empty).is_empty());
    }

    #[test]
    fn a_message_says_where_it_was_delivered() {
        let raw: RawMessage = serde_json::from_str(
            r#"{"id":"m1","threadId":"t1","payload":{"mimeType":"text/plain","headers":[
                {"name":"Delivered-To","value":"luan@gmail.com"},
                {"name":"Delivered-To","value":"hello@work.example"},
                {"name":"From","value":"Ana <ana@example.com>"},
                {"name":"To","value":"team@example.com"}
            ]}}"#,
        )
        .unwrap();
        assert_eq!(
            message_of(&raw).delivered_to,
            ["luan@gmail.com", "hello@work.example"]
        );
    }

    /// A page of a `has:attachment` list.
    fn listed(ids: &[&str], next: Option<&str>) -> Listing {
        Listing {
            threads: ids
                .iter()
                .map(|id| ListedThread {
                    id: id.to_string(),
                    history_id: String::new(),
                })
                .collect(),
            next_page_token: next.map(String::from),
        }
    }

    /// `page_with_files` over these pages of the list, and how many it read.
    fn with_files(page: &[&str], pages: &[Listing]) -> (Vec<Option<bool>>, usize) {
        let page: Vec<String> = page.iter().map(|id| id.to_string()).collect();
        let mut read = 0;
        let found = page_with_files(&page, |token| {
            assert_eq!(token.is_some(), read > 0);
            read += 1;
            Ok(Listing {
                threads: pages[read - 1]
                    .threads
                    .iter()
                    .map(|t| ListedThread {
                        id: t.id.clone(),
                        history_id: String::new(),
                    })
                    .collect(),
                next_page_token: pages[read - 1].next_page_token.clone(),
            })
        })
        .unwrap();
        (found, read)
    }

    #[test]
    fn a_row_with_an_invitation_shows_a_paperclip_only_for_other_files() {
        let (t, f) = (Some(true), Some(false));
        let page: Vec<String> = ["a", "b", "c", "d", "e"].map(String::from).to_vec();
        let mut asked = Vec::new();
        let found = attached(
            &page,
            vec![t, t, t, f, None],
            vec![t, t, f, f, None],
            |id| {
                asked.push(id.to_string());
                match id {
                    "a" => Some(false),
                    _ => None,
                }
            },
        );
        let both = |files, invite| Attached { files, invite };
        assert_eq!(
            found,
            [
                // An invitation alone: its calendar only.
                both(f, t),
                // Its parts could not be read: not known, so asked again; never a paperclip.
                both(None, t),
                both(t, f),
                both(f, f),
                both(None, None),
            ]
        );
        // Only the rows on both lists are looked at.
        assert_eq!(asked, ["a", "b"]);
        // The second list failed: the files stand, the invitations are not known.
        let found = attached(&page[..2], vec![t, f], vec![None, None], |_| unreachable!());
        assert_eq!(found, [both(t, None), both(f, None)]);
    }

    #[test]
    fn a_threads_part_tree_tells_files_from_an_invitation_without_bodies() {
        use serde_json::{Value, json};
        assert_eq!(
            part_tree(1),
            "mimeType,filename,headers,parts(mimeType,filename,headers)"
        );
        assert!(!part_tree(PART_TREE_DEPTH).contains("body"));
        let part = |json: Value| serde_json::from_value::<Part>(json).unwrap();
        let text = json!({ "mimeType": "text/plain", "filename": "" });
        let ics = json!({ "mimeType": "text/calendar", "filename": "invite.ics" });
        let nameless = json!({ "mimeType": "text/calendar", "filename": "" });
        let pdf = json!({ "mimeType": "application/pdf", "filename": "Agenda.pdf" });
        let logo = json!({ "mimeType": "image/png", "filename": "image001.png",
            "headers": [{ "name": "Content-ID", "value": "<image001.png@01DA>" }] });
        let mixed =
            |parts: Vec<Value>| part(json!({ "mimeType": "multipart/mixed", "parts": parts }));
        // An invitation alone, named or as Outlook sends it: no other files.
        assert!(!other_file(&mixed(vec![text.clone(), ics.clone()]), false));
        assert!(!other_file(
            &part(json!({ "mimeType": "multipart/alternative", "parts": [text, nameless] })),
            false
        ));
        // Beside a PDF: the PDF is one.
        assert!(other_file(&mixed(vec![ics.clone(), pdf]), false));
        // A logo the body shows, in a multipart/related: not a file.
        let related = json!({ "mimeType": "multipart/related", "parts": [
            { "mimeType": "text/html", "filename": "" }, logo] });
        assert!(!other_file(&mixed(vec![related, ics]), false));
        // An OpenPGP signature or PGP/MIME's version part is no file; what is encrypted is.
        let signature =
            json!({ "mimeType": "application/pgp-signature", "filename": "signature.asc" });
        let version = json!({ "mimeType": "application/pgp-encrypted", "filename": "version.txt" });
        let encrypted =
            json!({ "mimeType": "application/octet-stream", "filename": "encrypted.asc" });
        assert!(!other_file(
            &part(json!({ "mimeType": "multipart/signed", "parts": [text_part(), signature] })),
            false
        ));
        assert!(other_file(
            &part(json!({ "mimeType": "multipart/encrypted", "parts": [version, encrypted] })),
            false
        ));
    }

    fn text_part() -> serde_json::Value {
        serde_json::json!({ "mimeType": "text/plain", "filename": "" })
    }

    #[test]
    fn signed_or_encrypted_mail_is_read_raw_by_its_whole_content_type() {
        use serde_json::json;
        let message = |mime: &str, content_type: Option<&str>| {
            let headers = content_type
                .map(|value| json!([{ "name": "Content-Type", "value": value }]))
                .unwrap_or(json!([]));
            serde_json::from_value::<RawMessage>(json!({
                "id": "m", "threadId": "t",
                "payload": { "mimeType": mime, "filename": "", "headers": headers }
            }))
            .unwrap()
        };
        for (mime, content_type) in [
            (
                "multipart/signed",
                "multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=a",
            ),
            (
                "multipart/signed",
                "multipart/signed; protocol=\"application/pgp-signature\"; boundary=a",
            ),
            (
                "multipart/encrypted",
                "multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b",
            ),
            (
                "application/pkcs7-mime",
                "application/pkcs7-mime; smime-type=enveloped-data",
            ),
        ] {
            assert!(
                message(mime, Some(content_type)).is_protected(),
                "{content_type}"
            );
        }
        // Without its protocol, a signed message is S/MIME as it always was, read raw; of
        // another protocol, it is read as Gmail gives it.
        assert!(message("multipart/signed", Some("multipart/signed; boundary=a")).is_protected());
        assert!(message("multipart/signed", None).is_protected());
        assert!(
            !message(
                "multipart/signed",
                Some("multipart/signed; protocol=\"application/x-unknown\"; boundary=a")
            )
            .is_protected()
        );
        assert!(message("application/pkcs7-mime", None).is_protected());
        assert!(!message("multipart/mixed", Some("multipart/mixed; boundary=m")).is_protected());
    }

    #[test]
    fn a_page_s_files_come_from_one_list_read_past_the_page() {
        let (t, f) = (Some(true), Some(false));
        // Newer threads first (up to a day past the page), then the page's, then older: past
        // the page, the rest of it has none.
        let (found, read) = with_files(
            &["a", "b", "c"],
            &[listed(&["x", "a", "c", "y"], Some("p2"))],
        );
        assert_eq!((found, read), (vec![t, f, t], 1));
        // The list ends: what it did not list has none.
        let (found, _) = with_files(&["a", "b"], &[listed(&["x"], None)]);
        assert_eq!(found, vec![f, f]);
        // The page goes on onto the list's second page.
        let (found, read) = with_files(
            &["a", "b", "c"],
            &[
                listed(&["x", "a"], Some("p2")),
                listed(&["b", "q"], Some("p3")),
            ],
        );
        assert_eq!((found, read), (vec![t, t, f], 2));
        // Neither ended nor passed the page within two pages: only what was listed is
        // known; never more pages than that.
        let (found, read) = with_files(
            &["a", "b", "c"],
            &[listed(&["x", "a"], Some("p2")), listed(&["b"], Some("p3"))],
        );
        assert_eq!((found, read), (vec![t, t, None], 2));
        let (found, read) = with_files(
            &["a", "b"],
            &[listed(&["x"], Some("p2")), listed(&["y"], Some("p3"))],
        );
        assert_eq!((found, read), (vec![None, None], 2));
    }

    #[test]
    fn the_files_list_asks_the_same_mailbox_with_its_own_words_first() {
        let pairs = |view: View, label: Option<&str>, more: Option<&str>| {
            let scope = Scope::of(view, label).unwrap().unwrap();
            let request = scope.apply(http().get(&format!("{API}/threads")), more);
            let url = request.request_url().unwrap();
            url.query_pairs()
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>()
        };
        let own = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>()
        };
        let more = Some("has:attachment before:1764086400");
        // The list itself is as it was.
        assert_eq!(
            pairs(View::Inbox, None, None),
            own(&[("labelIds", "INBOX")])
        );
        assert_eq!(
            pairs(View::Primary, None, None),
            own(&[("labelIds", "INBOX"), ("labelIds", "CATEGORY_PERSONAL")])
        );
        assert_eq!(pairs(View::AllMail, None, None), own(&[]));
        assert_eq!(
            pairs(View::Spam, None, more),
            own(&[
                ("labelIds", "SPAM"),
                ("q", "has:attachment before:1764086400"),
                ("includeSpamTrash", "true")
            ])
        );
        assert_eq!(
            pairs(View::Label(0), Some("Label_12"), more),
            own(&[
                ("labelIds", "Label_12"),
                ("q", "has:attachment before:1764086400")
            ])
        );
        // A search, and Done (words of its own): theirs in brackets, then the files' words.
        assert_eq!(
            pairs(View::Done, None, more),
            own(&[(
                "q",
                "(-in:inbox -in:sent -in:drafts -in:chats -in:spam -in:trash) \
                 has:attachment before:1764086400"
            )])
        );
        let search = pairs(View::Search, Some("from:ana invoice"), more);
        assert_eq!(search.len(), 1);
        assert!(
            search[0].1.starts_with('(')
                && search[0].1.ends_with(") has:attachment before:1764086400")
        );
        assert_eq!(
            pairs(View::Search, Some("from:ana invoice"), None)[0].1,
            search_query(Some("from:ana invoice")).unwrap()
        );
        // Reminders are kept on this Mac: nothing to ask.
        assert!(Scope::of(View::Reminders, None).unwrap().is_none());
    }

    #[test]
    fn a_listed_row_does_not_know_its_files_until_its_page_says() {
        let thread: Thread = serde_json::from_str(&metadata_json("a1", "Lunch")).unwrap();
        assert_eq!(summary_of(thread, false).has_attachments, None);
    }

    #[test]
    fn the_drafts_count_is_counted_from_the_drafts_list_not_the_label() {
        let pairs = |label: &str, page: Option<&str>| {
            let request = count_page_request(label, page).unwrap();
            assert_eq!(request.method(), "GET");
            let url = request.request_url().unwrap();
            // Never `labels/DRAFT`: its threadsTotal still counts a draft moved to Trash.
            assert!(url.path().ends_with("/gmail/v1/users/me/threads"));
            assert_eq!(crate::quota::cost_of("GET", request.url()), 10);
            url.query_pairs()
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>()
        };
        let own = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>()
        };
        let head = [
            ("maxResults", "500"),
            ("fields", "threads/id,nextPageToken"),
        ];
        // The Drafts list's own label, every thread, without Spam and Trash.
        assert_eq!(
            pairs("DRAFT", Some("next")),
            own(&[
                head[0],
                head[1],
                ("labelIds", "DRAFT"),
                ("pageToken", "next")
            ])
        );
        // A tab: its unread threads still in the inbox.
        assert_eq!(
            pairs("CATEGORY_PROMOTIONS", None),
            own(&[
                head[0],
                head[1],
                ("labelIds", "INBOX"),
                ("labelIds", "UNREAD"),
                ("labelIds", "CATEGORY_PROMOTIONS"),
            ])
        );
        for (label, page) in [("DRAFT", "a b"), ("../x", "p")] {
            assert!(count_page_request(label, Some(page)).is_err());
        }
        let url = count_page_request("DRAFT", None).unwrap().url().to_string();
        assert!(!url.contains("includeSpamTrash"));
    }

    #[test]
    fn the_unread_elsewhere_are_counted_from_a_search_of_the_users_own_labels() {
        let query = elsewhere_query(["Blocked"]);
        let request = elsewhere_page_request(&query, Some("next")).unwrap();
        assert_eq!(request.method(), "GET");
        let url = request.request_url().unwrap();
        assert!(url.path().ends_with("/gmail/v1/users/me/threads"));
        assert_eq!(crate::quota::cost_of("GET", request.url()), 10);
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let want = [
            ("maxResults", "500"),
            ("fields", "threads/id,nextPageToken"),
            (
                "q",
                "is:unread has:userlabels -in:inbox -in:sent -in:drafts -label:blocked",
            ),
            ("pageToken", "next"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()));
        assert_eq!(pairs, want);
        // Spam and Trash stay out: never asked to include them.
        assert!(!request.url().contains("includeSpamTrash"));
        assert!(elsewhere_page_request(&query, Some("a b")).is_err());
    }

    #[test]
    fn the_blocked_label_is_left_out_by_its_search_name() {
        let base = "is:unread has:userlabels -in:inbox -in:sent -in:drafts";
        assert_eq!(elsewhere_query([]), base);
        assert_eq!(
            elsewhere_query(["Spark/Blocked", " Blocked "]),
            format!("{base} -label:spark-blocked -label:blocked")
        );
        // Nothing that could change the search's meaning gets in with a name.
        assert_eq!(
            elsewhere_query(["Blocked\" OR x"]),
            format!("{base} -label:blocked-or-x")
        );
    }

    #[test]
    fn an_email_is_looked_for_by_its_message_id_alone() {
        let request = find_request(" <CAF1+x@mail.gmail.com> ").unwrap();
        assert_eq!(request.method(), "GET");
        let url = request.request_url().unwrap();
        assert!(url.path().ends_with("/gmail/v1/users/me/threads"));
        assert_eq!(
            url.query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect::<Vec<_>>(),
            [
                ("maxResults", "1"),
                ("includeSpamTrash", "true"),
                ("fields", "threads(id)"),
                ("q", "rfc822msgid:CAF1+x@mail.gmail.com"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
        );
        // Not a Message-ID: nothing is asked.
        assert!(find_request("not one").is_none());
    }

    #[test]
    fn a_search_count_asks_for_the_estimate_of_the_searchs_own_query() {
        let request = count_request("  from:ana invoice ").unwrap();
        assert_eq!(request.method(), "GET");
        let url = request.request_url().unwrap();
        assert!(url.path().ends_with("/gmail/v1/users/me/threads"));
        assert_eq!(
            url.query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect::<Vec<_>>(),
            [
                ("maxResults", "1"),
                ("fields", "resultSizeEstimate"),
                ("q", "from:ana invoice"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
        );
        // The same quota as a page of the list: 10 units.
        assert_eq!(crate::quota::cost_of("GET", request.url()), 10);
        assert!(count_request("   ").is_err());
        assert!(count_request(&"a".repeat(501)).is_err());
    }

    #[test]
    fn an_empty_search_counts_nothing_without_a_request() {
        // No token and no server: any request would fail.
        let config = Config {
            push: false,
            client_id: "id.apps.googleusercontent.com".into(),
            client_secret: None,
        };
        let client = Client::new(config, String::new(), "me@example.com".into());
        for query in ["", "   ", "\t\n"] {
            assert_eq!(client.search_count(query).unwrap(), Some(SearchCount::NONE));
        }
    }

    #[test]
    fn a_search_count_is_gmails_estimate_or_none() {
        let listing: CountListing =
            serde_json::from_str(r#"{"resultSizeEstimate": 3517}"#).unwrap();
        assert_eq!(
            count_of(&listing),
            Some(SearchCount {
                results: 3517,
                exact: false
            })
        );
        let listing: CountListing = serde_json::from_str("{}").unwrap();
        assert_eq!(count_of(&listing), None);
    }

    fn html_payload(html: &str) -> Part {
        serde_json::from_value(serde_json::json!({
            "mimeType": "text/html",
            "body": { "data": URL_SAFE_NO_PAD.encode(html) },
        }))
        .unwrap()
    }

    /// A thread as `METADATA`'s partial response gives it.
    fn metadata_json(id: &str, subject: &str) -> String {
        serde_json::json!({
            "id": id,
            "messages": [{
                "snippet": "See you &amp; them",
                "labelIds": ["INBOX", "UNREAD"],
                "internalDate": "1764000000000",
                "payload": { "headers": [
                    { "name": "From", "value": "Ana <ana@example.com>" },
                    { "name": "To", "value": "me@example.com" },
                    { "name": "Subject", "value": subject },
                ]},
            }],
        })
        .to_string()
    }

    fn reply(status: u16, body: &str) -> Option<gmail_batch::Reply> {
        Some(gmail_batch::Reply {
            status,
            body: body.to_string(),
        })
    }

    const BUSY: &str = r#"{"error":{"code":429,"errors":[{"reason":"rateLimitExceeded"}]}}"#;

    #[test]
    fn a_row_reads_only_the_fields_it_asks_for() {
        let thread: Thread = serde_json::from_str(&metadata_json("a1", " Lunch ")).unwrap();
        let row = summary_of(thread, false);
        assert_eq!((row.id.as_str(), row.subject.as_str()), ("a1", "Lunch"));
        assert_eq!(
            (row.sender.as_str(), row.sender_address.as_str()),
            ("Ana", "ana@example.com")
        );
        assert_eq!(row.snippet, "See you & them");
        assert!(row.unread && !row.starred && row.message_count == 1);
        assert_eq!(row.senders, ["ana@example.com"]);
        // The path a batch asks for: the same query as `summary`, fields included.
        let path = metadata_path("a1");
        assert!(path.starts_with("/gmail/v1/users/me/threads/a1?format=metadata&"));
        assert!(path.contains("metadataHeaders=Authentication-Results"));
        assert!(path.contains(
            "fields=id%2Cmessages%28snippet%2ClabelIds%2CinternalDate%2Cpayload%2Fheaders%29"
        ));
        assert!(!path.contains([' ', '\r', '\n']));
    }

    #[test]
    fn restore_and_not_spam_take_only_the_messages_there_when_others_are_elsewhere() {
        let of = |messages: &[(&str, bool)]| {
            some_labelled(messages.iter().map(|(id, l)| (id.to_string(), *l)))
        };
        assert_eq!(
            of(&[("a", true), ("b", false), ("c", true)]),
            Some(vec!["a".to_string(), "c".to_string()])
        );
        // All there, or none: the whole thread's change.
        assert_eq!(of(&[("a", true), ("b", true)]), None);
        assert_eq!(of(&[("a", false)]), None);
        assert_eq!(of(&[]), None);
    }

    #[test]
    fn a_batch_settles_rows_and_gone_threads_and_asks_again_for_busy_ones() {
        let ids: Vec<String> = ["a1", "b2", "c3", "d4", "e5"].map(String::from).to_vec();
        let mut asked: Vec<usize> = Vec::new();
        let mut pauses = 0;
        let rows = batched_rows(
            &ids,
            false,
            |paths| {
                asked.push(paths.len());
                Ok(Some(if asked.len() == 1 {
                    vec![
                        reply(200, &metadata_json("a1", "Hi")),
                        reply(404, r#"{"error":{"code":404}}"#),
                        reply(429, BUSY),
                        // No answer, and an answer about another thread.
                        None,
                        reply(200, &metadata_json("zz", "Not asked")),
                    ]
                } else {
                    // Only the busy one and the unanswered ones are asked again.
                    assert!(paths[0].contains("/threads/c3?"));
                    vec![reply(200, &metadata_json("c3", "Later")), None, None]
                }))
            },
            || pauses += 1,
        )
        .unwrap();
        assert_eq!(asked, [5, 3]);
        assert_eq!(pauses, 1);
        assert_eq!(rows[0].as_ref().unwrap().as_ref().unwrap().subject, "Hi");
        assert!(matches!(rows[1], Some(None)));
        assert_eq!(rows[2].as_ref().unwrap().as_ref().unwrap().subject, "Later");
        // Left to fetch one by one.
        assert!(rows[3].is_none() && rows[4].is_none());
    }

    #[test]
    fn a_batch_gmail_stays_busy_for_fails_after_asking_once_more() {
        let ids = vec!["a1".to_string()];
        let mut pauses = 0;
        let error = batched_rows(
            &ids,
            false,
            |_| Ok(Some(vec![reply(429, BUSY)])),
            || pauses += 1,
        )
        .err()
        .unwrap();
        assert_eq!(pauses, 1);
        assert!(error.to_string().starts_with("Gmail is busy"));
        // A quota answer is a 403 that says so; any other 403 is an error at once.
        let quota = r#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#;
        let mut waits = 0;
        assert!(
            batched_rows(
                &ids,
                false,
                |_| Ok(Some(vec![reply(403, quota)])),
                || waits += 1
            )
            .is_err()
        );
        assert_eq!(waits, 1);
        let denied = r#"{"error":{"message":"Forbidden"}}"#;
        let error = batched_rows(
            &ids,
            false,
            |_| Ok(Some(vec![reply(403, denied)])),
            || panic!("no wait"),
        )
        .err()
        .unwrap();
        assert_eq!(error.to_string(), "Gmail error 403: Forbidden");
    }

    #[test]
    fn a_batch_that_fails_leaves_its_threads_to_fetch_one_by_one_or_fails_offline() {
        let ids: Vec<String> = ["a1", "b2"].map(String::from).to_vec();
        let no_pause = || panic!("no wait");
        // Gmail answered, but not usably: every thread one by one.
        let rows = batched_rows(&ids, false, |_| Ok(None), no_pause).unwrap();
        assert!(rows.iter().all(Option::is_none));
        // A refused token is renewed one by one; a broken row is fetched again that way.
        let rows = batched_rows(
            &ids,
            false,
            |_| Ok(Some(vec![reply(401, "{}"), reply(200, "{not json")])),
            no_pause,
        )
        .unwrap();
        assert!(rows.iter().all(Option::is_none));
        // Offline is offline: no thread is asked again.
        let error = batched_rows(&ids, false, |_| Err(Offline.into()), no_pause)
            .err()
            .unwrap();
        assert!(error.is::<Offline>());
        // An error for a thread fails it all, as `summary` would.
        let error = batched_rows(
            &ids,
            false,
            |_| {
                Ok(Some(vec![
                    reply(200, &metadata_json("a1", "Hi")),
                    reply(500, "{}"),
                ]))
            },
            no_pause,
        )
        .err()
        .unwrap();
        assert!(error.to_string().starts_with("Gmail error 500"));
    }

    fn calls(n: usize) -> Vec<gmail_batch::Call> {
        (0..n)
            .map(|i| {
                gmail_batch::Call::post(
                    format!("{API_PATH}/threads/t{i}/modify"),
                    &labels_body(&[], &["INBOX"]),
                )
            })
            .collect()
    }

    #[test]
    fn done_adds_the_chosen_archive_label_and_undo_takes_it_off() {
        let mut chosen = crate::settings::Mailboxes::default();
        chosen.set(crate::mail::Role::Archive, Some("Label_7"));
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "a".into())
            .with_mailboxes(&chosen);
        assert_eq!(
            client.call_of(Change::Archive).unwrap().1,
            serde_json::json!({ "addLabelIds": ["Label_7"], "removeLabelIds": ["INBOX"] })
        );
        // Undo takes the label off only where Done put it.
        let listed = |labels: &[&str]| crate::testing::Fake::thread("t", labels, 0);
        client
            .rows
            .lock()
            .unwrap()
            .insert(("t1".into(), false), ("1".into(), listed(&["INBOX"])));
        client.rows.lock().unwrap().insert(
            ("t2".into(), false),
            ("1".into(), listed(&["INBOX", "Label_7"])),
        );
        client.note_done(&["t1".into(), "t2".into()], Change::Archive);
        assert_eq!(client.call_of(Change::Unarchive), None);
        assert_eq!(
            client.unarchive_body("t1", "Label_7"),
            serde_json::json!({ "addLabelIds": ["INBOX"], "removeLabelIds": ["Label_7"] })
        );
        assert_eq!(
            client.unarchive_body("t2", "Label_7"),
            serde_json::json!({ "addLabelIds": ["INBOX"], "removeLabelIds": [] })
        );
        // Once: Move to Inbox later keeps it, as Gmail's own does.
        assert_eq!(
            client.unarchive_body("t1", "Label_7"),
            serde_json::json!({ "addLabelIds": ["INBOX"], "removeLabelIds": [] })
        );
        // Only one of the user's labels: Gmail's own stay Gmail's.
        chosen.set(crate::mail::Role::Archive, Some("TRASH"));
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "b".into())
            .with_mailboxes(&chosen);
        assert_eq!(client.call_of(Change::Archive), one_call(Change::Archive));
    }

    #[test]
    fn a_change_of_one_call_goes_in_a_batch_and_one_that_looks_first_does_not() {
        let (action, body) = one_call(Change::Archive).unwrap();
        assert_eq!(action, "modify");
        assert_eq!(
            body,
            serde_json::json!({ "addLabelIds": [], "removeLabelIds": ["INBOX"] })
        );
        assert_eq!(
            one_call(Change::Spam).unwrap().1,
            serde_json::json!({ "addLabelIds": ["SPAM"], "removeLabelIds": ["INBOX"] })
        );
        // Gmail refuses a POST without a body: Trash has an empty one.
        assert_eq!(
            one_call(Change::Trash).unwrap(),
            ("trash", serde_json::json!({}))
        );
        assert!(one_call(Change::NotSpam).is_none() && one_call(Change::Untrash).is_none());
        // `relabel`'s labels: the user's, and the system ones that move or mark a thread.
        assert!(is_relabel_id(&"INBOX") && is_relabel_id(&"Label_12"));
        assert!(!is_relabel_id(&"a/b") && !is_relabel_id(&""));
    }

    #[test]
    fn a_batch_of_changes_gives_each_thread_its_own_result() {
        let mut asked: Vec<usize> = Vec::new();
        let mut pauses = 0;
        let mut failed = None;
        let results = batched_changes(
            &calls(7),
            |sent| {
                asked.push(sent.len());
                Ok(Some(if asked.len() == 1 {
                    vec![
                        reply(200, r#"{"id":"t0"}"#),
                        reply(404, r#"{"error":{"code":404,"message":"Not Found"}}"#),
                        reply(429, BUSY),
                        // No answer, and a refused token: each goes on its own.
                        None,
                        reply(401, "{}"),
                        reply(403, r#"{"error":{"message":"Forbidden"}}"#),
                        reply(500, "{}"),
                    ]
                } else {
                    // Only what is not settled is sent again: the busy one first.
                    assert_eq!(sent[0], calls(7)[2]);
                    vec![reply(200, "{}"), None, None]
                }))
            },
            || pauses += 1,
            &mut failed,
        );
        assert_eq!(asked, [7, 3]);
        assert_eq!(pauses, 1);
        assert!(failed.is_none());
        assert!(matches!(results[0], Some(Ok(()))));
        let gone = results[1].as_ref().unwrap().as_ref().unwrap_err();
        assert!(is_gone(gone));
        assert!(matches!(results[2], Some(Ok(()))));
        assert!(results[3].is_none() && results[4].is_none());
        let denied = results[5].as_ref().unwrap().as_ref().unwrap_err();
        assert_eq!(denied.to_string(), "Gmail error 403: Forbidden");
        assert!(!is_gone(denied) && !denied.is::<RateLimited>());
        let broken = results[6].as_ref().unwrap().as_ref().unwrap_err();
        assert!(broken.to_string().starts_with("Gmail error 500"));
    }

    #[test]
    fn a_change_gmail_stays_busy_for_fails_rate_limited_after_one_more_batch() {
        let mut failed = None;
        let mut pauses = 0;
        let results = batched_changes(
            &calls(2),
            |sent| Ok(Some(sent.iter().map(|_| reply(429, BUSY)).collect())),
            || pauses += 1,
            &mut failed,
        );
        assert_eq!(pauses, 1);
        for result in &results {
            assert!(
                result
                    .as_ref()
                    .unwrap()
                    .as_ref()
                    .unwrap_err()
                    .is::<RateLimited>()
            );
        }
        assert!(failed.is_none());
    }

    #[test]
    fn a_batch_of_changes_that_fails_as_a_whole_fails_every_thread() {
        let no_pause = || panic!("no wait");
        // Gmail answered, but not usably: every thread on its own.
        let mut failed = None;
        let results = batched_changes(&calls(2), |_| Ok(None), no_pause, &mut failed);
        assert!(results.iter().all(Option::is_none) && failed.is_none());
        // Offline: every thread gets it, marked so the app queues them.
        let results = batched_changes(
            &calls(3),
            |_| Err(anyhow::Error::new(Offline).context(MayHaveArrived)),
            no_pause,
            &mut failed,
        );
        assert!(failed.is_some());
        for result in &results {
            let error = result.as_ref().unwrap().as_ref().unwrap_err();
            assert!(error.is::<Offline>(), "{error:#}");
        }
        // And nothing more is sent after it.
        let results = batched_changes(&calls(2), |_| panic!("nothing sent"), no_pause, &mut failed);
        assert!(
            results
                .iter()
                .all(|r| matches!(r, Some(Err(e)) if e.is::<Offline>()))
        );
        // Too busy as a whole on the second try: those threads get it, the done one not.
        let mut failed = None;
        let mut tries = 0;
        let results = batched_changes(
            &calls(2),
            |_| {
                tries += 1;
                if tries == 1 {
                    Ok(Some(vec![reply(200, "{}"), reply(429, BUSY)]))
                } else {
                    Err(RateLimited.into())
                }
            },
            || {},
            &mut failed,
        );
        assert!(matches!(results[0], Some(Ok(()))));
        assert!(matches!(&results[1], Some(Err(e)) if e.is::<RateLimited>()));
    }

    fn listed_thread(id: &str, history_id: &str) -> ListedThread {
        ListedThread {
            id: id.into(),
            history_id: history_id.into(),
        }
    }

    #[test]
    fn rows_the_mail_store_has_at_their_version_are_not_fetched_again() {
        let db = MailStore::temp();
        let client = Client::new(
            Config::new("id", None).unwrap(),
            "r".into(),
            "listed".into(),
        );
        client.keep_listed_in(&db);
        let now = crate::contacts::now_ms();
        let row = |id: &str| crate::testing::Fake::thread(id, &["INBOX"], now);
        client.keep_listed(
            vec![
                ("a".into(), "7".into(), row("a")),
                ("b".into(), "9".into(), row("b")),
                // Without a version it could never be known current.
                ("c".into(), String::new(), row("c")),
            ],
            false,
        );
        // The rows are handed to the store's writer: waited for here.
        db.read(|_| Ok(())).unwrap();
        let threads = [
            listed_thread("a", "7"),
            listed_thread("b", "10"),
            listed_thread("c", ""),
            listed_thread("d", "1"),
        ];
        let mut rows = vec![None, None, None, None];
        client.listed_rows(&threads, &mut rows, false);
        let found: Vec<bool> = rows.iter().map(Option::is_some).collect();
        // "b" moved since it was kept; "d" never was.
        assert_eq!(found, [true, false, false, false]);
        assert_eq!(rows[0].as_ref().unwrap().subject, row("a").subject);
        // Taken into memory, for the next page.
        assert!(client.kept_row("a", "7", false).is_some());
        // Named as Sent and Drafts name them, it is another row.
        let mut rows = vec![None];
        client.listed_rows(&threads[..1], &mut rows, true);
        assert!(rows[0].is_none());
        // A row memory has already is left as it is.
        let mut rows = vec![Some(row("x"))];
        client.listed_rows(&threads[..1], &mut rows, false);
        assert_eq!(rows[0].as_ref().unwrap().id, "x");
    }

    #[test]
    fn a_row_another_list_is_fetching_is_waited_for() {
        let client = Arc::new(Client::new(
            Config::new("id", None).unwrap(),
            "r".into(),
            "fetching".into(),
        ));
        client.fetching.lock().unwrap().insert(("a".into(), false));
        let other = client.clone();
        let fetch = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            let row = crate::testing::Fake::thread("a", &["INBOX"], 1);
            other.keep_row("a", "7", false, &row);
            other
                .fetching
                .lock()
                .unwrap()
                .remove(&("a".to_string(), false));
            other.fetched.notify_all();
        });
        let started = Instant::now();
        let thread = listed_thread("a", "7");
        client.wait_for_fetches(&[&thread], false).unwrap();
        assert!(started.elapsed() < HTTP_TIMEOUT);
        assert!(client.kept_row("a", "7", false).is_some());
        fetch.join().unwrap();
        // Nothing being fetched: no wait at all.
        let started = Instant::now();
        client
            .wait_for_fetches(&[&listed_thread("b", "1")], false)
            .unwrap();
        assert!(started.elapsed() < Duration::from_millis(20));
    }

    /// Requests for one 30-thread page of a mailbox whose rows are all new, before and
    /// after batching. Not a test of the network: it counts what `threads_page` sends.
    #[test]
    fn a_page_of_new_threads_takes_two_requests() {
        const PAGE: usize = 30;
        // Before: threads.list, then one threads.get per thread, each on a new TLS
        // connection: 31 requests, 31 handshakes.
        let before = 1 + PAGE;
        // After: threads.list, then batches of as many threads as the rate limit's
        // bucket holds at once (20), on one kept-alive connection: 3 requests, 1
        // handshake (none once it is warm).
        let batch = crate::quota::batch_size(crate::quota::Priority::Foreground, THREAD_UNITS)
            .min(gmail_batch::MOST_CALLS);
        let after = 1 + PAGE.div_ceil(batch);
        assert_eq!((before, after), (31, 3));
        // A sync of the most changes a sync applies takes two.
        assert_eq!(crate::listing::MOST_CHANGES.div_ceil(batch), 2);
    }

    #[test]
    fn a_message_s_labels_say_whether_it_is_the_accounts_own_copy_and_unread() {
        let message = |labels: &[&str]| {
            let raw: RawMessage = serde_json::from_value(serde_json::json!({
                "id": "18c",
                "labelIds": labels,
                "internalDate": "1764000000000",
                "payload": { "headers": [
                    { "name": "From", "value": "Me <me@example.com>" },
                ]},
            }))
            .unwrap();
            message_of(&raw)
        };
        assert!(message(&["SENT"]).own_copy);
        assert!(message(&["DRAFT"]).own_copy);
        // Mail to self has both: the sent copy is still the account's own.
        assert!(message(&["INBOX", "SENT"]).own_copy);
        assert!(!message(&["INBOX"]).own_copy);
        assert!(!message(&["INBOX", "UNREAD", "CATEGORY_PERSONAL"]).own_copy);
        assert!(!message(&[]).own_copy);
        // Unread as Gmail labels it, mail to oneself too.
        assert!(message(&["INBOX", "UNREAD"]).unread);
        assert!(message(&["INBOX", "SENT", "UNREAD"]).unread);
        assert!(!message(&["INBOX"]).unread);
        assert!(!message(&["SENT"]).unread);
        // Only what has not gone out is a draft.
        assert!(message(&["DRAFT"]).draft);
        assert!(message(&["DRAFT", "Label_7"]).draft);
        assert!(!message(&["DRAFT", "SENT"]).draft);
        assert!(!message(&["SENT"]).draft);
        assert!(!message(&["INBOX"]).draft);
    }

    #[test]
    fn a_metadata_message_gives_its_people_and_whether_it_was_sent() {
        let message: RawMessage = serde_json::from_value(serde_json::json!({
            "id": "18c",
            "labelIds": ["SENT"],
            "internalDate": "1764000000000",
            "payload": { "headers": [
                { "name": "From", "value": "Me <me@example.com>" },
                { "name": "To", "value": "\"Lima, Ana\" <ana@example.com>, bo@example.com" },
                { "name": "Cc", "value": "Cy <cy@example.com>" },
            ]},
        }))
        .unwrap();
        let met = met(&message);
        assert!(met.sent);
        assert_eq!(met.timestamp_ms, 1_764_000_000_000);
        assert_eq!(met.from.address, "me@example.com");
        let to: Vec<(&str, &str)> = met
            .to
            .iter()
            .map(|p| (p.name.as_str(), p.address.as_str()))
            .collect();
        assert_eq!(
            to,
            [("Lima, Ana", "ana@example.com"), ("", "bo@example.com")]
        );
        assert_eq!(met.cc[0].address, "cy@example.com");
    }

    #[test]
    fn html_past_the_size_cap_is_not_read() {
        let payload = html_payload(&format!(
            "{}<p>late</p>",
            " ".repeat(crate::mail::MAX_READ_HTML_BYTES)
        ));
        let blocks = body_blocks(&payload);
        assert!(blocks.iter().all(|b| !b.text.contains("late")));
    }

    #[test]
    fn html_within_the_size_cap_is_read() {
        let blocks = body_blocks(&html_payload("<p>early</p>"));
        assert_eq!(blocks[0].text, "early");
    }

    #[test]
    fn done_and_all_mail_go_message_by_message_as_gmail_does() {
        let thread = |messages: &[&[&str]]| Summary {
            id: "t".into(),
            sender: String::new(),
            sender_address: String::new(),
            brand_domain: None,
            authenticity: Default::default(),
            subject: String::new(),
            snippet: String::new(),
            timestamp_ms: 0,
            message_count: messages.len(),
            unread: false,
            starred: false,
            labels: messages
                .iter()
                .flat_map(|m| m.iter().map(|l| l.to_string()))
                .collect(),
            message_labels: messages
                .iter()
                .map(|m| m.iter().map(|l| l.to_string()).collect())
                .collect(),
            senders: Vec::new(),
            message_ids: Vec::new(),
            has_attachments: None,
            has_invite: None,
            people: Vec::new(),
            shapes: Vec::new(),
        };
        let done = |messages: &[&[&str]]| View::Done.takes(&thread(messages), None);
        assert!(done(&[&["CATEGORY_UPDATES"]]) && done(&[&[]]));
        // An archived message with your reply to it.
        assert!(done(&[&["IMPORTANT"], &["SENT"]]));
        assert!(!done(&[&["INBOX"]]) && !done(&[&["SENT"]]) && !done(&[&["TRASH"]]));
        let all = |messages: &[&[&str]]| View::AllMail.takes(&thread(messages), None);
        assert!(all(&[&["INBOX"]]) && all(&[&["SPAM"], &["SENT"]]) && !all(&[&["SPAM"]]));
        assert!(View::Done.syncs(None) && !View::Search.syncs(None));
    }

    #[test]
    fn a_saved_draft_is_where_gmails_answer_says() {
        // drafts.update over a draft that is not a reply: a new message, in a new thread.
        let answer = r#"{"id":"r-5","message":{"id":"m2","threadId":"t2","labelIds":["DRAFT"]}}"#;
        let saved = saved_draft(serde_json::from_str(answer).unwrap()).unwrap();
        assert_eq!(
            saved,
            SavedDraft {
                id: "r-5".into(),
                message_id: "m2".into(),
                thread_id: "t2".into(),
            }
        );
        // An answer without its message still has the draft; one with odd ids says none.
        let bare = saved_draft(serde_json::from_str(r#"{"id":"r-5"}"#).unwrap()).unwrap();
        assert_eq!(
            (bare.message_id.as_str(), bare.thread_id.as_str()),
            ("", "")
        );
        let odd = r#"{"id":"r-5","message":{"id":"m/2","threadId":"../t"}}"#;
        let odd = saved_draft(serde_json::from_str(odd).unwrap()).unwrap();
        assert_eq!((odd.message_id.as_str(), odd.thread_id.as_str()), ("", ""));
        // A draft id that is not one is refused.
        assert!(saved_draft(serde_json::from_str(r#"{"id":"r 5/.."}"#).unwrap()).is_err());
    }

    #[test]
    fn a_save_over_a_draft_sent_or_discarded_elsewhere_is_draft_gone() {
        let answer = |code, text: &str| -> anyhow::Error {
            Answered {
                code,
                text: text.into(),
                from: Some("Gmail"),
            }
            .into()
        };
        // Sent elsewhere: Gmail no longer takes it as a draft.
        assert!(gone_draft(answer(400, "Message not a draft")).is::<DraftGone>());
        // Discarded elsewhere.
        assert!(gone_draft(answer(404, "Requested entity was not found.")).is::<DraftGone>());
        // Anything else stays what it was: offline, or a draft Gmail refused for itself.
        assert!(!gone_draft(answer(400, "Invalid To header")).is::<DraftGone>());
        assert!(!gone_draft(answer(500, "Backend Error")).is::<DraftGone>());
        assert!(!gone_draft(Offline.into()).is::<DraftGone>());
    }

    #[test]
    fn a_draft_counts_as_sent_only_for_a_message_sent_since_its_last_save() {
        let saved_at = 1_000;
        // A new message's thread: the draft went out from another device after the save.
        assert!(sent_after([(true, 1_500)], saved_at));
        // A reply's thread: only the earlier replies were sent; the draft was discarded.
        assert!(!sent_after([(true, 200), (false, 900)], saved_at));
        assert!(!sent_after(Vec::<(bool, i64)>::new(), saved_at));
    }

    #[test]
    fn a_threads_draft_is_found_past_the_first_page_of_drafts() {
        // Two pages of Drafts, as Gmail answers them: the thread's draft is on the second.
        let pages = |asked: &mut Vec<Option<String>>, token: Option<&str>| {
            asked.push(token.map(String::from));
            Ok(match token {
                None => (
                    vec![("r-1".into(), "t1".into()), ("r-2".into(), "t2".into())],
                    Some("page2".into()),
                ),
                Some("page2") => (vec![("r-3".into(), "t3".into())], None),
                Some(_) => bail!("unknown page"),
            })
        };
        let mut asked = Vec::new();
        let found = find_draft("t3", |token| pages(&mut asked, token)).unwrap();
        assert_eq!(found, "r-3");
        assert_eq!(asked, [None, Some("page2".to_string())]);
        // The first page's draft is found without asking for the second.
        let mut asked = Vec::new();
        assert_eq!(find_draft("t1", |t| pages(&mut asked, t)).unwrap(), "r-1");
        assert_eq!(asked.len(), 1);
        // None in any page: gone, after the last page.
        let mut asked = Vec::new();
        let gone = find_draft("t9", |t| pages(&mut asked, t)).unwrap_err();
        assert!(gone.is::<DraftGone>());
        assert_eq!(asked.len(), 2);
        // A Drafts that never ends is read no further than its cap.
        let mut count = 0;
        let endless = find_draft("t9", |_| {
            count += 1;
            Ok((vec![("r-1".into(), "t1".into())], Some("more".into())))
        });
        assert!(endless.unwrap_err().is::<DraftGone>());
        assert_eq!(count, DRAFT_PAGES);
        // A failing page fails the lookup (offline is not "gone").
        let failed = find_draft("t3", |_| Err(anyhow!("offline")));
        assert!(!failed.unwrap_err().is::<DraftGone>());
    }

    #[test]
    fn mailboxes_leave_out_trash_and_spam_as_gmail_lists_them() {
        let thread = |messages: &[&[&str]]| Summary {
            id: "t".into(),
            sender: String::new(),
            sender_address: String::new(),
            brand_domain: None,
            authenticity: Default::default(),
            subject: String::new(),
            snippet: String::new(),
            timestamp_ms: 0,
            message_count: messages.len(),
            unread: false,
            starred: false,
            labels: messages
                .iter()
                .flat_map(|m| m.iter().map(|l| l.to_string()))
                .collect(),
            message_labels: messages
                .iter()
                .map(|m| m.iter().map(|l| l.to_string()).collect())
                .collect(),
            senders: Vec::new(),
            message_ids: Vec::new(),
            has_attachments: None,
            has_invite: None,
            people: Vec::new(),
            shapes: Vec::new(),
        };
        let takes = |view: View, messages: &[&[&str]]| view.takes(&thread(messages), None);
        // A draft moved to Trash keeps its DRAFT label: Gmail's Drafts no longer lists it.
        assert!(takes(View::Drafts, &[&["DRAFT"]]));
        assert!(!takes(View::Drafts, &[&["DRAFT", "TRASH"]]));
        assert!(takes(View::Trash, &[&["DRAFT", "TRASH"]]));
        assert!(!takes(View::Sent, &[&["SENT", "TRASH"]]));
        assert!(!takes(View::Starred, &[&["STARRED", "SPAM"]]));
        assert!(takes(View::Spam, &[&["STARRED", "SPAM"]]));
        // Message by message: a reply's trashed draft leaves Drafts, not its thread's Inbox.
        let reply: &[&[&str]] = &[&["INBOX"], &["DRAFT", "TRASH"]];
        assert!(takes(View::Inbox, reply) && !takes(View::Drafts, reply));
        assert!(takes(View::Drafts, &[&["INBOX"], &["DRAFT"], &["TRASH"]]));
        // Categories stay as the thread's labels say, but not from Trash.
        assert!(takes(View::Primary, &[&["CATEGORY_PERSONAL"], &["INBOX"]]));
        let label = |messages: &[&[&str]]| View::Label(0).takes(&thread(messages), Some("Label_1"));
        assert!(label(&[&["Label_1"]]) && !label(&[&["Label_1", "TRASH"]]));
    }

    #[test]
    fn a_failing_gmail_may_have_sent_it_and_a_refusing_one_has_not() {
        let unclear = |code| while_sending(api_error(code, "{}")).is::<MayHaveArrived>();
        assert!(unclear(500) && unclear(502) && unclear(503) && unclear(408));
        assert!(!unclear(400) && !unclear(403) && !unclear(404) && !unclear(429));
        assert!(is_gone(&api_error(404, "{}")) && !is_gone(&api_error(500, "404")));
        assert_eq!(api_error(418, "").to_string(), "Gmail error 418: ");
    }

    #[test]
    fn only_a_request_that_never_left_is_safe_to_send_again() {
        use crate::http::never_left;
        use std::io::ErrorKind as Io;
        use ureq::Error as E;
        assert!(never_left(&E::HostNotFound) && never_left(&E::ConnectionFailed));
        assert!(never_left(&E::Io(Io::ConnectionRefused.into())));
        assert!(never_left(&E::Timeout(ureq::Timeout::Connect)));
        assert!(!never_left(&E::Io(Io::ConnectionReset.into())));
        assert!(!never_left(&E::Timeout(ureq::Timeout::RecvResponse)));
        assert!(!never_left(&E::BodyExceedsLimit(1)));
        let unclear = anyhow::Error::new(Offline).context(MayHaveArrived);
        assert!(unclear.is::<Offline>() && unclear.is::<MayHaveArrived>());
        assert!(!before_sending(unclear).is::<MayHaveArrived>());
    }

    #[test]
    fn pkce_matches_rfc7636_example() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn random_tokens_are_long_and_distinct() {
        let (a, b) = (random_token().unwrap(), random_token().unwrap());
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
    }

    #[test]
    fn sender_names() {
        assert_eq!(
            sender_name("\"Mira Kovač\" <mira@example.com>"),
            "Mira Kovač"
        );
        assert_eq!(sender_name("Stripe <no-reply@stripe.com>"), "Stripe");
        assert_eq!(sender_name("<a@b.co>"), "a@b.co");
        assert_eq!(sender_name("a@b.co"), "a@b.co");
        assert_eq!(sender_name(""), "Unknown sender");
    }

    #[test]
    fn entities() {
        assert_eq!(
            decode_entities("Tom &amp; Jerry&#39;s &lt;3 "),
            "Tom & Jerry’s <3"
        );
    }

    #[test]
    fn a_reply_from_another_account_keeps_its_headers_but_no_thread() {
        let mut message = outgoing("a@example.com", "Re: hi");
        assert_eq!(thread_of(&message).unwrap(), None);
        message.reply = Some(crate::mail::ReplyTo {
            thread_id: "18c2f".into(),
            message_id: "<m1@example.com>".into(),
            references: Vec::new(),
        });
        assert_eq!(thread_of(&message).unwrap().as_deref(), Some("18c2f"));
        // Written from another account: no Gmail thread, still a reply for whoever gets it.
        message.reply.as_mut().unwrap().thread_id.clear();
        assert_eq!(thread_of(&message).unwrap(), None);
        let raw = String::from_utf8(
            message
                .to_rfc822(false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(raw.contains("In-Reply-To: <m1@example.com>\r\n"));
        // Anything else that is not an id is refused, as before.
        message.reply.as_mut().unwrap().thread_id = "../x".into();
        assert!(thread_of(&message).is_err());
    }

    fn outgoing(to: &str, subject: &str) -> Outgoing {
        Outgoing {
            to: to.into(),
            subject: subject.into(),
            body: "Hello\nthere".into(),
            ..Outgoing::default()
        }
    }

    #[test]
    fn attachments_and_bcc_build_a_mixed_message() {
        let mut mail = outgoing("ana@example.com", "Files");
        mail.bcc = "hidden@example.com".into();
        mail.files.push(OutgoingFile {
            name: "Plan \"Q4\".pdf".into(),
            mime: "application/pdf\r\nX-Evil: 1".into(),
            bytes: vec![1, 2, 3],
        });
        let text = String::from_utf8(
            mail.to_rfc822(false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(text.contains("Bcc: hidden@example.com\r\n"));
        assert!(text.contains("Content-Type: multipart/mixed; boundary=\"mixed-"));
        // The odd content type is replaced and the file name is quoted.
        assert!(
            text.contains(
                "Content-Type: application/octet-stream; name=\"Plan \\\"Q4\\\".pdf\"\r\n"
            )
        );
        assert!(!text.contains("X-Evil"));
        // A formatted message carries both a text and an HTML version.
        mail.html = Some("<div dir=\"ltr\"><b>Hi</b></div>".into());
        let text = String::from_utf8(
            mail.to_rfc822(false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(text.contains("Content-Type: multipart/alternative; boundary=\"alt-"));
        assert!(text.find("text/plain").unwrap() < text.find("text/html").unwrap());
        assert!(
            text.find("multipart/alternative").unwrap()
                < text.find("application/octet-stream").unwrap()
        );
        mail.files[0].bytes = vec![0; (ATTACHMENT_LIMIT + 1) as usize];
        assert!(
            mail.to_rfc822(false, &[], &crate::smime::Keys::none())
                .is_err()
        );
    }

    #[test]
    fn drafts_split_into_own_text_and_quote() {
        let (own, quoted) =
            split_quote("Hi,\n\nSee below.\n\nLuan\n\nOn Tue, Ana wrote:\n> old\n> text\n");
        assert_eq!(own, "Hi,\n\nSee below.\n\nLuan");
        assert_eq!(quoted.as_deref(), Some("On Tue, Ana wrote:\n> old\n> text"));
        let (own, quoted) = split_quote("Luan\n\n---------- Forwarded message ---------\nFrom: x");
        assert_eq!(own, "Luan");
        assert!(quoted.unwrap().starts_with("---------- Forwarded"));
        assert_eq!(split_quote("Just me"), ("Just me".to_string(), None));
    }

    #[test]
    fn an_attribution_gmail_wrapped_goes_with_the_quote() {
        let (own, quoted) = split_quote(
            "1x PLA\n16kg\n\nOn Fri, 27 Nov 2026 at 11:54, Kristina Gjokaj <kristina@example.com>\n\
             wrote:\n\n> 1x C-01\n>\n> On 27 Nov 2026 at 10:48 +0100, Kristina <k@example.com>,\n\
             > wrote:\n> > older\n",
        );
        assert_eq!(own, "1x PLA\n16kg");
        let quoted = quoted.unwrap();
        assert!(quoted.starts_with("On Fri, 27 Nov 2026 at 11:54, Kristina Gjokaj"));
        assert!(quoted.ends_with("> > older"));
        // Without a date: "Ana wrote:" alone.
        let (own, quoted) = split_quote("Yes.\n\nAna wrote:\n> Lunch?");
        assert_eq!(
            (own.as_str(), quoted.as_deref()),
            ("Yes.", Some("Ana wrote:\n> Lunch?"))
        );
        // Saved here again (the attribution on one line): unchanged.
        let (own, quoted) = split_quote("Yes.\n\nOn Tue, Ana wrote:\n> Lunch?");
        assert_eq!(
            (own.as_str(), quoted.as_deref()),
            ("Yes.", Some("On Tue, Ana wrote:\n> Lunch?"))
        );
    }

    #[test]
    fn a_draft_may_lack_a_recipient_but_a_sent_message_may_not() {
        let draft = outgoing("", "Idea");
        assert!(
            draft
                .to_rfc822(false, &[], &crate::smime::Keys::none())
                .is_err()
        );
        let text = String::from_utf8(
            draft
                .to_rfc822(true, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(!text.contains("To:") && text.contains("Subject: "));
    }

    #[test]
    fn recipients_are_validated() {
        let ok = outgoing("Ana <ana@example.com>, bob@example.org; ", "x")
            .recipients()
            .unwrap();
        assert_eq!(ok.0, ["ana@example.com", "bob@example.org"]);
        let mut mail = outgoing("", "x");
        mail.cc = "cc@example.com".into();
        assert_eq!(mail.recipients().unwrap().1, ["cc@example.com"]);
        mail.bcc = "a@b.co\r\nX-Evil: 1".into();
        assert!(mail.recipients().is_err());
        for bad in [
            "",
            "not-an-address",
            "a@b",
            "a@b.co\r\nBcc: evil@x.co",
            "a b@c.co",
            "a@b..",
            "<>",
        ] {
            assert!(
                outgoing(bad, "x").recipients().is_err(),
                "{bad:?} should be refused"
            );
        }
    }

    #[test]
    fn a_reply_keeps_the_threads_references() {
        // Issue 377: a reply deep in a thread named only its parent, so it lost the root.
        let mut mail = outgoing("ana@example.com", "Re: Inquiry");
        mail.reply = Some(ReplyTo {
            thread_id: "t".into(),
            message_id: "<C@outlook.com>".into(),
            references: vec!["<A@me.example>".into(), "<B@me.example>".into()],
        });
        let text = String::from_utf8(
            mail.to_rfc822(false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        let (headers, _) = text.split_once("\r\n\r\n").unwrap();
        assert!(headers.contains("In-Reply-To: <C@outlook.com>\r\n"));
        assert!(
            headers
                .contains("References: <A@me.example>\r\n <B@me.example>\r\n <C@outlook.com>\r\n")
        );
        assert_eq!(
            crate::mime::headers(headers.as_bytes()).unwrap().references,
            ["<A@me.example>", "<B@me.example>", "<C@outlook.com>"]
        );

        // Malformed or repeated IDs are left out, and the answered one comes last.
        let reply = mail.reply.as_mut().unwrap();
        reply.references = vec![
            "<C@outlook.com>".into(),
            "<A@me.example>".into(),
            "<a>\r\nBcc: evil@x.co".into(),
            "<A@me.example>".into(),
        ];
        assert_eq!(
            reply.references_header(),
            ["<A@me.example>", "<C@outlook.com>"]
        );

        // Without a chain it is the parent alone, as before.
        reply.references.clear();
        assert_eq!(reply.references_header(), ["<C@outlook.com>"]);

        // A very long chain keeps the root and the closest.
        reply.references = (0..300).map(|i| format!("<{i}@x>")).collect();
        let chain = reply.references_header();
        assert_eq!(chain.len(), crate::mail::MAX_REFERENCES);
        assert_eq!(chain.first().unwrap(), "<0@x>");
        assert_eq!(chain.last().unwrap(), "<C@outlook.com>");
    }

    #[test]
    fn outgoing_mail_cannot_inject_headers() {
        let mut mail = outgoing("ana@example.com", "Hi\r\nBcc: evil@example.com");
        mail.reply = Some(ReplyTo {
            thread_id: "18c2f0a9b7d3e4f1".into(),
            message_id: "<abc@mail.example.com>".into(),
            references: Vec::new(),
        });
        let text = String::from_utf8(
            mail.to_rfc822(false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        // The typed line break never becomes a real header line.
        assert!(
            !headers
                .lines()
                .any(|line| line.to_lowercase().starts_with("bcc:"))
        );
        assert!(headers.contains("To: ana@example.com\r\n"));
        assert!(headers.contains("In-Reply-To: <abc@mail.example.com>"));
        assert!(headers.contains("Subject: Hi Bcc: evil@example.com\r\n"));
        assert_eq!(body, "Hello\r\nthere\r\n");

        mail.reply.as_mut().unwrap().message_id = "<a>\r\nBcc: evil@x.co".into();
        let text = String::from_utf8(
            mail.to_rfc822(false, &[], &crate::smime::Keys::none())
                .unwrap(),
        )
        .unwrap();
        assert!(!text.contains("In-Reply-To") && !text.contains("evil@x.co"));
        assert!(
            !text
                .lines()
                .any(|line| line.to_lowercase().starts_with("bcc:"))
        );
    }

    #[test]
    fn mailboxes_hold_the_right_threads() {
        let labels = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let inbox_promo = labels(&["INBOX", "UNREAD", "CATEGORY_PROMOTIONS"]);
        assert_eq!(View::Inbox.holds(&inbox_promo, None), Some(true));
        assert_eq!(View::Promotions.holds(&inbox_promo, None), Some(true));
        assert_eq!(View::Primary.holds(&inbox_promo, None), Some(false));
        assert_eq!(View::Sent.holds(&inbox_promo, None), Some(false));
        let archived = labels(&["Label_7"]);
        assert_eq!(View::Inbox.holds(&archived, None), Some(false));
        assert_eq!(View::Label(0).holds(&archived, Some("Label_7")), Some(true));
        assert_eq!(View::Label(0).holds(&archived, None), None);
        assert_eq!(View::Done.holds(&archived, None), None);
        assert_eq!(View::Search.holds(&archived, None), None);
    }

    #[test]
    fn rate_limits_are_recognised() {
        assert!(is_rate_limited(429, ""));
        assert_eq!(
            slow_down_reason(
                403,
                r#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#
            ),
            "the account's per-minute limit"
        );
        assert_eq!(
            slow_down_reason(
                429,
                r#"{"error":{"errors":[{"reason":"rateLimitExceeded","message":"Too many concurrent requests for user"}]}}"#
            ),
            "too many requests at once"
        );
        assert_eq!(slow_down_reason(429, ""), "429 without a reason");
        assert_eq!(retry_after(Some("30")), Some(Duration::from_secs(30)));
        assert_eq!(retry_after(Some(" 5 ")), Some(Duration::from_secs(5)));
        assert_eq!(retry_after(Some("Wed, 21 Oct 2015 07:28:00 GMT")), None);
        assert_eq!(retry_after(None), None);
        assert!(is_rate_limited(
            403,
            r#"{"error":{"message":"Quota exceeded for quota metric"}}"#
        ));
        assert!(!is_rate_limited(
            403,
            r#"{"error":{"message":"Insufficient Permission"}}"#
        ));
        assert!(
            api_error(403, "Quota exceeded")
                .to_string()
                .contains("busy")
        );
        assert_eq!(
            api_error(404, r#"{"error":{"message":"Not Found"}}"#).to_string(),
            "Gmail error 404: Not Found"
        );
    }

    #[test]
    fn address_lists_respect_quotes() {
        let list = people(
            "\"Doe, Jane\" <jane@example.com>, bob@example.org, Not An Address, \"Ana\" <ana@x.co>",
        );
        let names: Vec<_> = list
            .iter()
            .map(|p| (p.name.as_str(), p.address.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("Doe, Jane", "jane@example.com"),
                ("", "bob@example.org"),
                ("Ana", "ana@x.co")
            ]
        );
    }

    #[test]
    fn unsubscribe_links_can_be_folded_and_hold_commas() {
        let github = "<mailto:unsub+AB12@reply.github.com>,\r\n <https://github.com/notifications/unsubscribe-auth/AB12>";
        assert_eq!(
            unsubscribe_link(github).as_deref(),
            Some("https://github.com/notifications/unsubscribe-auth/AB12")
        );
        assert_eq!(
            unsubscribe_link("<https://example.com/u?lists=1,2,\r\n 3>").as_deref(),
            Some("https://example.com/u?lists=1,2,3")
        );
        assert_eq!(
            unsubscribe_link("https://example.com/bare").as_deref(),
            Some("https://example.com/bare")
        );
    }

    #[test]
    fn unsubscribe_mail_follows_the_link_and_nothing_more() {
        let mail = unsubscribe_mail(
            "MAILTO:unsub+AB12@list.example.com?Subject=stop%20list+1&body=line%3A%201%0Aline%202&cc=x@evil.example&bcc=y@evil.example",
        )
        .unwrap();
        assert_eq!(mail.to, "unsub+AB12@list.example.com");
        assert_eq!(mail.subject, "stop list+1");
        assert_eq!(mail.body, "line: 1\nline 2");

        let bare = unsubscribe_mail("mailto:leave%2Bme@list.example.com").unwrap();
        assert_eq!(bare.to, "leave+me@list.example.com");
        assert_eq!(
            (bare.subject.as_str(), bare.body.as_str()),
            ("unsubscribe", "")
        );

        let tricky = unsubscribe_mail("mailto:u@list.example.com?subject=a%0D%0ABcc:%20x@y.zz");
        assert!(!tricky.unwrap().subject.contains(['\r', '\n']));
        for bad in [
            "mailto:",
            "mailto:a@list.example.com,b@evil.example",
            "mailto:a@list.example.com%2Cb@evil.example",
            "https://example.com/u",
        ] {
            assert!(unsubscribe_mail(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn unsubscribe_prefers_https_and_rejects_odd_links() {
        assert_eq!(
            unsubscribe_link(
                "<mailto:u@list.example.com?subject=stop>, <https://example.com/u?id=1>"
            )
            .as_deref(),
            Some("https://example.com/u?id=1")
        );
        assert_eq!(
            unsubscribe_link("<mailto:u@list.example.com>").as_deref(),
            Some("mailto:u@list.example.com")
        );
        assert_eq!(unsubscribe_link("<javascript:alert(1)>"), None);
        assert_eq!(unsubscribe_link(""), None);
    }

    #[test]
    fn attachment_names_are_made_safe() {
        assert_eq!(safe_file_name("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(safe_file_name(".hidden"), "hidden");
        assert_eq!(safe_file_name("  "), "attachment");
        assert_eq!(safe_file_name("Report Q4.pdf"), "Report Q4.pdf");
    }

    #[test]
    fn attachments_and_inline_images_are_told_apart() {
        let json = r#"{"mimeType":"multipart/mixed","parts":[
            {"mimeType":"text/plain","body":{"data":"SGk"}},
            {"mimeType":"image/png","filename":"logo.png","headers":[{"name":"Content-ID","value":"<logo1>"},{"name":"Content-Disposition","value":"inline"}],"body":{"attachmentId":"ANGjdJ_a","size":10}},
            {"mimeType":"application/pdf","filename":"Plan.pdf","headers":[{"name":"Content-Disposition","value":"attachment"}],"body":{"attachmentId":"ANGjdJ_b","size":4200}}]}"#;
        let part: Part = serde_json::from_str(json).unwrap();
        let found = attachments(&part, "18c2f0a9b7d3e4f1");
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].name.as_str(), found[0].size), ("Plan.pdf", 4200));
    }

    #[test]
    fn images_the_html_shows_are_not_attachments_whatever_their_disposition() {
        // Outlook's signature images: a Content-ID and a name, no disposition (or called
        // an attachment), shown by the HTML through `cid:`. One it never shows is a file.
        let html = URL_SAFE_NO_PAD.encode(
            r#"<p>Regards</p><img src="cid:image001.png@01DD8631.E3EDE0C0"><img src="cid:image002.png@01DD8631.E3EDE0C0">"#,
        );
        let json = format!(
            r#"{{"mimeType":"multipart/mixed","parts":[
            {{"mimeType":"multipart/related","parts":[
                {{"mimeType":"text/html","body":{{"data":"{html}"}}}},
                {{"mimeType":"image/png","filename":"image001.png","headers":[{{"name":"Content-ID","value":"<image001.png@01DD8631.E3EDE0C0>"}}],"body":{{"attachmentId":"ANGjdJ_1","size":2000}}}},
                {{"mimeType":"image/png","filename":"image002.png","headers":[{{"name":"Content-ID","value":"<image002.png@01DD8631.E3EDE0C0>"}},{{"name":"Content-Disposition","value":"attachment"}}],"body":{{"attachmentId":"ANGjdJ_2","size":4000}}}}]}},
            {{"mimeType":"image/png","filename":"image003.png","headers":[{{"name":"Content-ID","value":"<image003.png@01DD8631.E3EDE0C0>"}}],"body":{{"attachmentId":"ANGjdJ_3","size":1000}}}},
            {{"mimeType":"application/pdf","filename":"Invoice.pdf","headers":[{{"name":"Content-Disposition","value":"attachment"}}],"body":{{"attachmentId":"ANGjdJ_4","size":63000}}}}]}}"#
        );
        let part: Part = serde_json::from_str(&json).unwrap();
        let names: Vec<String> = attachments(&part, "18c2f0a9b7d3e4f1")
            .into_iter()
            .map(|a| a.name)
            .collect();
        assert_eq!(names, ["image003.png", "Invoice.pdf"]);
    }

    #[test]
    fn ids_are_validated() {
        assert!(is_id("18c2f0a9b7d3e4f1"));
        assert!(!is_id(""));
        assert!(!is_id("../messages"));
        assert!(!is_id("abc?x=1"));
        assert!(is_label_id("Label_12") && is_label_id("CATEGORY_UPDATES"));
        assert!(!is_label_id("a b") && !is_label_id("x&q=1") && !is_label_id(""));
        assert!(is_draft_id("r-8765432109876543210") && is_draft_id("r:8765432109876543210"));
        assert!(
            !is_draft_id("r/../x")
                && !is_draft_id("r?x=1")
                && !is_draft_id("a b")
                && !is_draft_id("")
        );
        assert_eq!(Change::Trash.inverse(), Some(Change::Untrash));
        assert_eq!(Change::MarkRead.inverse(), None);
    }

    #[test]
    fn paragraphs_drop_quotes() {
        let text =
            "Hi Luan,\n\nSounds good.\nSee you then.\n\nOn Tue, Nov 18 Mira wrote:\n> old\n> stuff";
        assert_eq!(
            paragraphs(text),
            vec!["Hi Luan,", "Sounds good.\nSee you then."]
        );
    }

    #[test]
    fn thread_json_is_parsed() {
        let json = r#"{"id":"t1","messages":[{"snippet":"Hello &amp; welcome","labelIds":["INBOX","UNREAD"],
            "internalDate":"1700000000000","payload":{"mimeType":"multipart/alternative",
            "headers":[{"name":"From","value":"Ana <ana@example.com>"},{"name":"subject","value":"Trip"}],
            "parts":[{"mimeType":"text/html","body":{"data":"PGI-SGk8L2I-"}},
                     {"mimeType":"text/plain","body":{"data":"SGkgdGhlcmUKClNlZSB5b3U="}}]}}]}"#;
        let thread: Thread = serde_json::from_str(json).unwrap();
        let message = &thread.messages[0];
        assert_eq!(message.header("From"), "Ana <ana@example.com>");
        assert_eq!(message.header("Subject"), "Trip");
        assert_eq!(message.timestamp_ms(), 1_700_000_000_000);
        let text = body_text(message.payload.as_ref().unwrap());
        assert_eq!(paragraphs(&text), vec!["Hi there", "See you"]);
    }

    #[test]
    fn html_only_mail_becomes_text() {
        let json =
            r#"{"mimeType":"text/html","body":{"data":"PHA-SGVsbG8gPGI-d29ybGQ8L2I-PC9wPg"}}"#;
        let part: Part = serde_json::from_str(json).unwrap();
        assert!(body_text(&part).contains("Hello"));
    }

    #[test]
    fn sign_in_url_has_pkce_and_loopback_redirect() {
        let config = Config {
            push: false,
            client_id: "id.apps.googleusercontent.com".into(),
            client_secret: Some("secret".into()),
        };
        let (sign_in, url) = SignIn::start(&config, false, None).unwrap();
        let url = url::Url::parse(&url).unwrap();
        let get = |k: &str| {
            url.query_pairs()
                .find(|(n, _)| n == k)
                .unwrap()
                .1
                .into_owned()
        };
        assert!(get("redirect_uri").starts_with("http://127.0.0.1:"));
        assert_eq!(get("code_challenge_method"), "S256");
        assert_eq!(
            get("code_challenge"),
            pkce_challenge(&sign_in.authorization.verifier)
        );
        assert_eq!(get("state"), sign_in.authorization.state);
        assert!(!url.as_str().contains("secret"));
        // Full mail access (permanent delete) is only asked for when it is needed.
        assert_eq!(get("scope"), SCOPE);
        assert!(SCOPE.contains("userinfo.profile"));
        let (_, full) = SignIn::start(&config, true, None).unwrap();
        assert!(full.contains("mail.google.com"));
        // Signing in again points at that account, and takes no other.
        let (_, again) = SignIn::start(&config, false, Some("a@example.com")).unwrap();
        assert!(again.contains("login_hint=a%40example.com"));
        assert!(check_same_account("a@example.com", "A@Example.com").is_ok());
        assert!(check_same_account("a@example.com", "b@example.com").is_err());
    }

    #[test]
    fn redirect_with_wrong_state_is_ignored() {
        let config = Config {
            push: false,
            client_id: "id".into(),
            client_secret: Some("secret".into()),
        };
        let (sign_in, _) = SignIn::start(&config, false, None).unwrap();
        let port = sign_in.listener.local_addr().unwrap().port();
        let state = sign_in.authorization.state.clone();
        let waiter = std::thread::spawn(move || sign_in.wait_for_code());
        let hit = |path: String| {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            let mut reply = String::new();
            let _ = std::io::Read::read_to_string(&mut s, &mut reply);
            reply
        };
        assert!(hit("/?code=evil&state=wrong".into()).starts_with("HTTP/1.1 404"));
        assert!(hit(format!("/?code=good&state={state}")).starts_with("HTTP/1.1 200"));
        assert_eq!(waiter.join().unwrap().unwrap(), "good");
    }

    #[test]
    fn profile_photos_only_come_from_google() {
        assert_eq!(
            photo_link("https://lh3.googleusercontent.com/a/abc=s96-c").as_deref(),
            Some("https://lh3.googleusercontent.com/a/abc=s128-c")
        );
        assert!(photo_link("http://lh3.googleusercontent.com/a/abc").is_none());
        assert!(photo_link("https://evil.example.com/a.png").is_none());
        assert!(photo_link("https://googleusercontent.com.evil.example/a").is_none());
        assert_eq!(
            photo_link("https://lh3.googleusercontent.com/a/photo.jpg?sz=50").as_deref(),
            Some("https://lh3.googleusercontent.com/a/photo.jpg=s128-c")
        );
    }

    #[test]
    fn the_users_own_photo_is_taken_over_the_drawn_letter() {
        let pick = |json: &str| {
            let found: ProfilePhotos = serde_json::from_str(json).unwrap();
            own_photo(&found.photos).map(String::from)
        };
        let letter = r#"{"url":"letter","default":true,"metadata":{"primary":true}}"#;
        assert_eq!(pick(&format!(r#"{{"photos":[{letter}]}}"#)), None);
        assert_eq!(
            pick(&format!(r#"{{"photos":[{letter},{{"url":"mine"}}]}}"#)).as_deref(),
            Some("mine")
        );
        let two = r#"{"photos":[{"url":"a"},{"url":"b","metadata":{"primary":true}}]}"#;
        assert_eq!(pick(two).as_deref(), Some("b"));
        assert_eq!(pick("{}"), None);
    }

    fn scope_of(url: &str) -> String {
        url::Url::parse(url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "scope")
            .unwrap()
            .1
            .into_owned()
    }

    #[test]
    fn only_a_client_that_asks_for_push_asks_for_the_address() {
        let config = Config::new("id.apps.googleusercontent.com", Some("s")).unwrap();
        for (full, scope) in [(false, SCOPE), (true, FULL_SCOPE)] {
            let (_, url) = Authorization::start(&config, "http://127.0.0.1:1", full, None).unwrap();
            assert_eq!(
                scope_of(&url),
                scope,
                "the Mac app asks for what it always has"
            );
            let push = config.clone().with_push();
            let (_, url) = Authorization::start(&push, "http://127.0.0.1:1", full, None).unwrap();
            assert_eq!(scope_of(&url), format!("{scope} {EMAIL_SCOPE}"));
        }
    }

    #[test]
    fn a_watch_is_read_and_a_topic_that_is_not_one_is_refused_before_asking() {
        assert!(is_topic("projects/777813382709/topics/gmail-push"));
        for bad in [
            "",
            "gmail-push",
            "projects//topics/x",
            "projects/p/topics/a/b",
            "projects/p/subscriptions/x",
            "projects/p/topics/x?y",
        ] {
            assert!(!is_topic(bad), "{bad}");
        }
        assert!(is_history_id("123") && !is_history_id("") && !is_history_id("12a"));
    }

    /// Google's token endpoint, which takes only the refresh token `good`.
    fn token_server(good: &'static str) -> crate::fetching::serve::Server {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com"]);
        server.handle(move |asked| {
            Some(if asked.form("refresh_token").as_deref() == Some(good) {
                Reply::json(
                    200,
                    &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
                )
            } else {
                Reply::json(400, &serde_json::json!({"error": "invalid_grant"}))
            })
        });
        server
    }

    #[test]
    fn signing_out_forgets_the_sign_in_without_ending_it_at_google() {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com"]);
        server.handle(|_| Some(Reply::json(200, &serde_json::json!({}))));
        store_refresh_token("7e03", "saved").unwrap();
        crate::accounts::sign_out("7e03");
        // Revoking would end the grant, and so the account's sign-in on every other device.
        assert!(server.log().is_empty());
        assert_eq!(stored_refresh_token("7e03").unwrap(), None);
    }

    #[test]
    fn a_refresh_token_another_process_replaced_is_used_and_kept() {
        let server = token_server("new");
        store_refresh_token("e1", "new").unwrap();
        let client = Client::new(Config::new("id", None).unwrap(), "old".into(), "e1".into());
        assert_eq!(client.access_token().unwrap(), "fresh");
        assert_eq!(stored_refresh_token("e1").unwrap().as_deref(), Some("new"));
        assert_eq!(*client.refresh_token.lock().unwrap(), "new");
        let tried: Vec<_> = server
            .log()
            .iter()
            .map(|a| a.form("refresh_token"))
            .collect();
        assert_eq!(tried, [Some("old".into()), Some("new".into())]);
    }

    #[test]
    fn a_refused_refresh_token_still_saved_signs_out_and_is_forgotten() {
        let _server = token_server("never");
        store_refresh_token("e2", "old").unwrap();
        let client = Client::new(Config::new("id", None).unwrap(), "old".into(), "e2".into());
        let error = client.access_token().unwrap_err();
        assert!(matches!(error.downcast_ref::<SignedOut>(), Some(out) if out.account == "e2"));
        assert_eq!(stored_refresh_token("e2").unwrap(), None);
    }

    #[test]
    fn a_deadline_counts_the_token_renewal_before_the_request() {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com", "gmail.googleapis.com"]);
        server.handle(|asked| {
            if asked.path == "/token" {
                std::thread::sleep(Duration::from_millis(800));
                return Some(Reply::json(
                    200,
                    &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
                ));
            }
            asked
                .path
                .starts_with("/gmail/v1/users/me/profile")
                .then(|| {
                    std::thread::sleep(Duration::from_secs(3));
                    Reply::status(500)
                })
        });
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "e3".into())
            .with_deadline(Instant::now() + Duration::from_millis(1500));
        let started = Instant::now();
        assert!(client.profile().is_err());
        // The renewal's 0.8 s came out of the request's time: it ends by the deadline,
        // not 1.5 s after the renewal.
        let took = started.elapsed();
        assert!(took < Duration::from_millis(2000), "{took:?}");
        assert_eq!(server.requests(), 2);
    }

    #[test]
    fn the_change_feed_names_a_new_thread_once() {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com", "gmail.googleapis.com"]);
        server.reply(
            "/token",
            Reply::json(
                200,
                &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
            ),
        );
        let added = |id: &str| {
            serde_json::json!({"messagesAdded": [{"message": {"threadId": id,
                "labelIds": ["INBOX", "UNREAD"]}}]})
        };
        let page = serde_json::json!({
            "history": [added("t1"), added("t2"), added("t1"), added("t3"), added("t2")],
            "historyId": "9",
        });
        server.handle(move |asked| {
            asked
                .path
                .starts_with("/gmail/v1/users/me/history?")
                .then(|| Reply::json(200, &page))
        });
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "e4".into());
        let changes = client.history("5").unwrap();
        assert_eq!(changes.new_unread_inbox, ["t1", "t2", "t3"]);
        assert!(changes.new_unread_elsewhere.is_empty());
        assert_eq!(changes.latest, "9");
    }

    #[test]
    fn mail_a_filter_files_in_a_label_is_new_elsewhere_once() {
        let labels = |ids: &[&str]| ids.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(filed_unread(&labels(&["Label_1", "UNREAD"])));
        assert!(filed_unread(&labels(&[
            "Label_1",
            "CATEGORY_UPDATES",
            "UNREAD"
        ])));
        // Read, in the inbox (counted there), or only Gmail's own.
        assert!(!filed_unread(&labels(&["Label_1"])));
        assert!(!filed_unread(&labels(&["INBOX", "Label_1", "UNREAD"])));
        assert!(!filed_unread(&labels(&["CATEGORY_UPDATES", "UNREAD"])));
        assert!(!filed_unread(&labels(&["IMPORTANT", "STARRED", "UNREAD"])));
        for away in ["SPAM", "TRASH", "SENT", "DRAFT"] {
            assert!(
                !filed_unread(&labels(&[away, "Label_1", "UNREAD"])),
                "{away}"
            );
        }

        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com", "gmail.googleapis.com"]);
        server.reply(
            "/token",
            Reply::json(
                200,
                &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
            ),
        );
        let added = |id: &str, labels: &[&str]| {
            serde_json::json!({"messagesAdded": [{"message": {"threadId": id,
                "labelIds": labels}}]})
        };
        let page = serde_json::json!({
            "history": [
                added("f1", &["Label_1", "UNREAD"]),
                added("f1", &["Label_1", "UNREAD"]),
                added("both", &["Label_2", "UNREAD"]),
                added("both", &["INBOX", "UNREAD"]),
                added("junk", &["SPAM", "Label_1", "UNREAD"]),
            ],
            "historyId": "12",
        });
        server.handle(move |asked| {
            asked
                .path
                .starts_with("/gmail/v1/users/me/history?")
                .then(|| Reply::json(200, &page))
        });
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "e5".into());
        let changes = client.history("5").unwrap();
        assert_eq!(changes.new_unread_inbox, ["both"]);
        assert_eq!(changes.new_unread_elsewhere, ["f1"]);
    }

    #[test]
    fn draft_restores_inline_cid_images_as_data_urls() {
        use crate::fetching::serve::{Reply, Server};
        use base64::Engine as _;
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com", "gmail.googleapis.com"]);
        server.reply(
            "/token",
            Reply::json(
                200,
                &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
            ),
        );
        let png = b"\x89PNG\r\n\x1a\npicture";
        let html_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(b"<p>Look</p><img src=\"cid:img1@nimbra\">");
        let img_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(png);
        let draft_reply = serde_json::json!({
            "id": "r1234",
            "message": {
                "id": "m1",
                "threadId": "t1",
                "payload": {
                    "mimeType": "multipart/related",
                    "headers": [
                        {"name": "To", "value": "ana@example.com"},
                        {"name": "Subject", "value": "Shot"}
                    ],
                    "parts": [
                        {"mimeType": "text/html", "body": {"data": html_b64}},
                        {
                            "mimeType": "image/png",
                            "headers": [
                                {"name": "Content-ID", "value": "<img1@nimbra>"},
                                {"name": "Content-Disposition", "value": "inline"}
                            ],
                            "body": {"data": img_b64}
                        }
                    ]
                }
            }
        });
        server.handle(move |asked| {
            asked
                .path
                .starts_with("/gmail/v1/users/me/drafts/r1234?")
                .then(|| Reply::json(200, &draft_reply))
        });
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "e8".into());
        let draft = client.draft("r1234", "t1").unwrap();
        let html = draft.html.expect("draft html");
        let expected = base64::engine::general_purpose::STANDARD.encode(png);
        assert!(html.contains(&format!("data:image/png;base64,{expected}")));
        assert!(!html.contains("cid:"));
        assert!(draft.attachments.is_empty());
    }

    #[test]
    fn empty_history_does_not_skip_ahead_to_a_newer_top_level_history_id() {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com", "gmail.googleapis.com"]);
        server.reply(
            "/token",
            Reply::json(
                200,
                &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
            ),
        );
        let empty = serde_json::json!({"historyId": "99"});
        server.handle(move |asked| {
            asked
                .path
                .starts_with("/gmail/v1/users/me/history?")
                .then(|| Reply::json(200, &empty))
        });
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "e6".into());
        let changes = client.history("50").unwrap();
        assert!(changes.threads.is_empty());
        assert_eq!(changes.latest, "50");
    }

    #[test]
    fn history_advances_only_to_the_highest_materialized_record_id() {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com", "gmail.googleapis.com"]);
        server.reply(
            "/token",
            Reply::json(
                200,
                &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
            ),
        );
        let page = serde_json::json!({
            "history": [
                {"id": "55", "messagesAdded": [{"message": {"threadId": "t1", "labelIds": ["INBOX", "UNREAD"]}}]},
                {"id": "60", "messagesAdded": [{"message": {"threadId": "t2", "labelIds": ["INBOX", "UNREAD"]}}]},
            ],
            "historyId": "70",
        });
        server.handle(move |asked| {
            asked
                .path
                .starts_with("/gmail/v1/users/me/history?")
                .then(|| Reply::json(200, &page))
        });
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "e7".into());
        let changes = client.history("50").unwrap();
        assert_eq!(changes.new_unread_inbox, ["t1", "t2"]);
        assert_eq!(changes.latest, "60");
    }

    /// Gmail with two messages of one thread, `t1`: `m1` in the inbox, `m2` (newer) read
    /// and starred. Batches go unanswered (500), so each message is read on its own.
    fn messages_server() -> crate::fetching::serve::Server {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com", "gmail.googleapis.com"]);
        let message = |id: &str, labels: &[&str], at: &str, from: &str, snippet: &str| {
            serde_json::json!({"id": id, "threadId": "t1", "snippet": snippet,
            "labelIds": labels, "internalDate": at,
            "payload": {"headers": [
                {"name": "From", "value": from},
                {"name": "Subject", "value": "Plans"},
            ]}})
        };
        let m1 = message(
            "m1",
            &["INBOX", "UNREAD"],
            "1000",
            "Ana <ana@example.com>",
            "first",
        );
        let m2 = message(
            "m2",
            &["INBOX", "STARRED"],
            "2000",
            "Ben <ben@example.com>",
            "second",
        );
        let thread = serde_json::json!({"id": "t1", "messages": [m1.clone(), m2.clone()]});
        server.handle(move |asked| {
            let path = asked.path.as_str();
            Some(if path == "/token" {
                Reply::json(
                    200,
                    &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
                )
            } else if path.starts_with("/batch/") {
                Reply::status(500)
            } else if path.starts_with("/gmail/v1/users/me/messages?") {
                Reply::json(
                    200,
                    &serde_json::json!({"messages": [{"id": "m2"}, {"id": "m1"}],
                    "nextPageToken": "p2"}),
                )
            } else if path.starts_with("/gmail/v1/users/me/messages/m1?") {
                Reply::json(200, &m1)
            } else if path.starts_with("/gmail/v1/users/me/messages/m2?") {
                Reply::json(200, &m2)
            } else if path.starts_with("/gmail/v1/users/me/threads/t1?") {
                Reply::json(200, &thread)
            } else if asked.method == "POST" || asked.method == "DELETE" {
                Reply::json(200, &serde_json::json!({}))
            } else {
                Reply::status(404)
            })
        });
        server
    }

    /// The fill's threads come in one batch request, each with its messages; one gone
    /// has none, and none is asked for on its own.
    #[test]
    fn the_fills_threads_come_in_one_batch() {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com", "gmail.googleapis.com"]);
        let thread = |id: &str| {
            serde_json::json!({"id": id, "messages": [{"id": format!("{id}m"), "threadId": id,
            "labelIds": ["INBOX"], "internalDate": "1000", "snippet": "Hi",
            "payload": {"mimeType": "text/plain", "headers": [
                {"name": "From", "value": "Ana <ana@example.com>"},
                {"name": "Subject", "value": "Plans"},
            ], "body": {"data": "SGVsbG8"}}}]})
        };
        let part = |n: usize, status: &str, body: String| {
            format!(
                "--b\r\nContent-Type: application/http\r\nContent-ID: <response-item{n}>\r\n\r\n\
                 HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\r\n{body}\r\n"
            )
        };
        let answer = format!(
            "{}{}{}--b--\r\n",
            part(0, "200 OK", thread("t1").to_string()),
            part(1, "404 Not Found", "{}".into()),
            part(2, "200 OK", thread("t3").to_string()),
        );
        server.handle(move |asked| {
            let path = asked.path.as_str();
            Some(if path == "/token" {
                Reply::json(
                    200,
                    &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
                )
            } else if path.starts_with("/batch/") {
                let body = String::from_utf8_lossy(&asked.body);
                assert!(body.contains("GET /gmail/v1/users/me/threads/t1?format=full"));
                Reply {
                    status: 200,
                    headers: vec![("Content-Type".into(), "multipart/mixed; boundary=b".into())],
                    body: answer.clone().into_bytes(),
                }
            } else {
                panic!("{path} asked on its own")
            })
        });
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "a".into());
        let ids = ["t1", "t2", "t3"].map(String::from);
        let threads = client.threads(&ids);
        assert_eq!(threads.len(), 3);
        let t1 = threads[0].as_ref().unwrap();
        assert_eq!(t1.len(), 1);
        assert_eq!(t1[0].from.address, "ana@example.com");
        assert!(threads[1].as_ref().unwrap().is_empty());
        assert_eq!(threads[2].as_ref().unwrap()[0].key, "t3m");
        let batches = server
            .log()
            .iter()
            .filter(|a| a.path.starts_with("/batch/"))
            .count();
        assert_eq!(batches, 1);
    }

    /// A thread Gmail cannot give fails on its own: the others in its batch are asked for
    /// one by one and come, rather than failing with it.
    #[test]
    fn one_thread_gmail_cannot_give_fails_alone() {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com", "gmail.googleapis.com"]);
        let thread = |id: &str| {
            serde_json::json!({"id": id, "messages": [{"id": format!("{id}m"), "threadId": id,
            "labelIds": ["INBOX"], "internalDate": "1000", "snippet": "Hi",
            "payload": {"mimeType": "text/plain", "headers": [
                {"name": "From", "value": "Ana <ana@example.com>"},
                {"name": "Subject", "value": "Plans"},
            ], "body": {"data": "SGVsbG8"}}}]})
        };
        let bad = r#"{"error":{"code":400,"message":"Invalid id"}}"#;
        let part = |n: usize, status: &str, body: String| {
            format!(
                "--b\r\nContent-Type: application/http\r\nContent-ID: <response-item{n}>\r\n\r\n\
                 HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\r\n{body}\r\n"
            )
        };
        let answer = format!(
            "{}{}{}--b--\r\n",
            part(0, "200 OK", thread("t1").to_string()),
            part(1, "400 Bad Request", bad.into()),
            part(2, "200 OK", thread("t3").to_string()),
        );
        server.handle(move |asked| {
            let path = asked.path.as_str();
            Some(if path == "/token" {
                Reply::json(
                    200,
                    &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
                )
            } else if path.starts_with("/batch/") {
                Reply {
                    status: 200,
                    headers: vec![("Content-Type".into(), "multipart/mixed; boundary=b".into())],
                    body: answer.clone().into_bytes(),
                }
            } else if path.starts_with("/gmail/v1/users/me/threads/t2") {
                Reply::json(400, &serde_json::from_str(bad).unwrap())
            } else {
                let id = path.trim_start_matches("/gmail/v1/users/me/threads/");
                let id = id.split('?').next().unwrap_or_default();
                Reply::json(200, &thread(id))
            })
        });
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "a".into());
        let ids = ["t1", "t2", "t3"].map(String::from);
        let threads = client.threads(&ids);
        assert_eq!(threads.len(), 3);
        assert_eq!(threads[0].as_ref().unwrap()[0].key, "t1m");
        assert!(threads[1].is_err());
        assert_eq!(threads[2].as_ref().unwrap()[0].key, "t3m");
    }

    #[test]
    fn messages_are_listed_one_row_each_with_their_own_labels() {
        let server = messages_server();
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "m1".into());
        let (rows, next) = client.messages_page(View::Inbox, None, 50, None).unwrap();
        let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["m:t1:m2", "m:t1:m1"]);
        assert_eq!(next.as_deref(), Some("p2"));
        assert!(rows.iter().all(|r| r.message_count == 1));
        assert_eq!(
            (rows[0].sender.as_str(), rows[0].snippet.as_str()),
            ("Ben", "second")
        );
        assert!(rows[0].starred && !rows[0].unread);
        assert!(rows[1].unread && !rows[1].starred);
        // The list asked for the inbox's messages, not its threads.
        let asked = server.log();
        let list = asked
            .iter()
            .find(|a| a.path.starts_with("/gmail/v1/users/me/messages?"))
            .unwrap();
        assert!(list.path.contains("labelIds=INBOX"));
        // As a row of the list.
        let row = crate::listing::Row::from_summary(rows[1].clone());
        assert_eq!(row.message.as_deref(), Some("m1"));
        assert_eq!(row.thread, None);
    }

    #[test]
    fn a_threads_message_rows_come_from_its_metadata_oldest_first() {
        let _server = messages_server();
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "m2".into());
        let rows = client
            .message_rows(&["t1".to_string(), "gone".to_string()], false)
            .unwrap();
        let ids: Vec<&str> = rows[0].iter().flatten().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["m:t1:m1", "m:t1:m2"]);
        assert!(rows[1].is_none());
    }

    #[test]
    fn a_message_rows_own_row_comes_fresh_beside_a_threads() {
        let _server = messages_server();
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "m6".into());
        let row = crate::mail::row_of(&client, "m:t1:m1", false).unwrap();
        assert_eq!(row.id, "m:t1:m1");
        assert_eq!(row.sender_address, "ana@example.com");
        assert_eq!((row.subject.as_str(), row.message_count), ("Plans", 1));
        // Not in its thread: gone, as a message deleted meanwhile.
        assert!(
            crate::mail::row_of(&client, "m:t1:m9", false).is_err_and(|e| crate::mail::is_gone(&e))
        );
        let ids = ["m:t1:m2", "m:t1:m9", "m:t1:m1"].map(String::from);
        let rows = crate::mail::rows_of(&client, &ids, false).unwrap();
        let found: Vec<Option<&str>> = rows
            .iter()
            .map(|r| r.as_ref().map(|r| r.id.as_str()))
            .collect();
        assert_eq!(found, [Some("m:t1:m2"), None, Some("m:t1:m1")]);
    }

    /// Message rows ask `messages.list` which messages have files, never their threads: a
    /// thread's file says nothing of its other messages.
    #[test]
    fn a_message_rows_files_are_its_own() {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com", "gmail.googleapis.com"]);
        server.handle(move |asked| {
            let path = asked.path.as_str();
            let listed = |ids: &[&str]| {
                let messages: Vec<_> = ids
                    .iter()
                    .map(|id| serde_json::json!({"id": id, "threadId": "t1"}))
                    .collect();
                Reply::json(200, &serde_json::json!({ "messages": messages }))
            };
            Some(if path == "/token" {
                Reply::json(
                    200,
                    &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
                )
            } else if path.starts_with("/gmail/v1/users/me/messages?") {
                if path.contains("ics") {
                    listed(&["m3"])
                } else {
                    listed(&["m3", "m1"])
                }
            } else if path.starts_with("/gmail/v1/users/me/messages/m3?") {
                // An invitation alone.
                Reply::json(
                    200,
                    &serde_json::json!({"payload": {"mimeType": "multipart/mixed", "parts": [
                        {"mimeType": "text/plain", "filename": ""},
                        {"mimeType": "text/calendar", "filename": "invite.ics"},
                    ]}}),
                )
            } else {
                panic!("{path}")
            })
        });
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "m7".into());
        let ids = ["m:t1:m3", "m:t1:m2", "m:t1:m1"].map(String::from);
        let found = client
            .attachment_flags(View::Inbox, None, &ids, 1_000)
            .unwrap();
        let files: Vec<_> = found.iter().map(|a| a.files).collect();
        let invites: Vec<_> = found.iter().map(|a| a.invite).collect();
        assert_eq!(files, [Some(false), Some(false), Some(true)]);
        assert_eq!(invites, [Some(true), Some(false), Some(false)]);
        // A search's rows: the same words, beside the files'.
        client
            .attachment_flags(View::Search, Some("from:ana"), &ids, 1_000)
            .unwrap();
        assert!(server.log().iter().any(|asked| {
            asked.path.starts_with("/gmail/v1/users/me/messages?")
                && asked.path.contains("ana")
                && asked.path.contains("attachment")
        }));
        // Rows of both kinds are no run of one list.
        let mixed = ["t1", "m:t1:m1"].map(String::from);
        assert!(
            client
                .attachment_flags(View::Inbox, None, &mixed, 1_000)
                .is_err()
        );
    }

    #[test]
    fn a_change_to_a_message_row_goes_to_the_message_alone() {
        let server = messages_server();
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "m3".into());
        Provider::change(&client, "m:t1:m1", Change::Archive).unwrap();
        Provider::change(&client, "m:t1:m1", Change::Trash).unwrap();
        Provider::change(&client, "m:t1:m1", Change::Untrash).unwrap();
        Provider::relabel(&client, "m:t1:m2", &["Label_1"], &["INBOX"]).unwrap();
        Provider::delete_thread(&client, "m:t1:m2").unwrap();
        // A thread's row still changes the whole thread.
        Provider::change(&client, "t1", Change::Star).unwrap();
        let sent: Vec<(String, String)> = server
            .log()
            .into_iter()
            .filter(|a| a.path.starts_with("/gmail/v1/users/me/"))
            .map(|a| (a.method, a.path))
            .collect();
        let me = |path: &str| format!("/gmail/v1/users/me/{path}");
        assert_eq!(
            sent,
            [
                ("POST".into(), me("messages/m1/modify")),
                ("POST".into(), me("messages/m1/trash")),
                ("POST".into(), me("messages/m1/untrash")),
                ("POST".into(), me("messages/m1/modify")),
                ("POST".into(), me("messages/m2/modify")),
                ("DELETE".into(), me("messages/m2")),
                ("POST".into(), me("threads/t1/modify")),
            ]
        );
        // A row id that is neither is refused before anything is sent.
        assert!(Provider::change(&client, "m:t1:m/1", Change::Archive).is_err());
    }

    #[test]
    fn many_changes_send_each_message_row_to_its_message() {
        let server = messages_server();
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "m4".into());
        let ids = ["m:t1:m1".to_string(), "t2".to_string()];
        // The batch goes unanswered (500): each goes on its own, where it belongs.
        let results = Provider::change_many(&client, &ids, Change::MarkRead);
        assert!(results.iter().all(Result::is_ok));
        let posted: Vec<String> = server
            .log()
            .into_iter()
            .filter(|a| a.method == "POST" && a.path.starts_with("/gmail/v1/users/me/"))
            .map(|a| a.path)
            .collect();
        assert_eq!(
            posted,
            [
                "/gmail/v1/users/me/messages/m1/modify",
                "/gmail/v1/users/me/threads/t2/modify"
            ]
        );
        let batch = server
            .log()
            .into_iter()
            .find(|a| a.path.starts_with("/batch/"))
            .unwrap();
        let body = String::from_utf8_lossy(&batch.body).to_string();
        assert!(body.contains("/gmail/v1/users/me/messages/m1/modify"));
        assert!(body.contains("/gmail/v1/users/me/threads/t2/modify"));
    }

    #[test]
    fn a_message_row_opens_its_one_message() {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["oauth2.googleapis.com", "gmail.googleapis.com"]);
        let body = URL_SAFE_NO_PAD.encode("Hello there");
        let full = serde_json::json!({"id": "m1", "threadId": "t1", "snippet": "Hello",
            "labelIds": ["INBOX"], "internalDate": "1000",
            "payload": {"mimeType": "text/plain", "headers": [
                {"name": "From", "value": "Ana <ana@example.com>"},
                {"name": "Subject", "value": "Plans"},
            ], "body": {"data": body}}});
        server.handle(move |asked| {
            Some(if asked.path == "/token" {
                Reply::json(
                    200,
                    &serde_json::json!({"access_token": "fresh", "expires_in": 3600}),
                )
            } else if asked.path == "/gmail/v1/users/me/messages/m1?format=full" {
                Reply::json(200, &full)
            } else {
                Reply::status(404)
            })
        });
        let client = Client::new(Config::new("id", None).unwrap(), "r".into(), "m5".into());
        let message = Provider::message(&client, "m:t1:m1").unwrap();
        assert_eq!(message.key, "m1");
        assert_eq!(message.address, "ana@example.com");
        assert!(Provider::message(&client, "t1").is_err());
    }
}

#[cfg(test)]
mod recheck_tests {
    use super::*;
    use crate::sorting::{Category, Knows, Shape};

    #[derive(Default)]
    struct Known {
        wrote: Vec<&'static str>,
        chosen: Vec<(&'static str, Category)>,
    }

    impl Knows for Known {
        fn is_me(&self, address: &str) -> bool {
            address == "me@example.com"
        }
        fn wrote_to(&self, address: &str) -> bool {
            self.wrote.contains(&address)
        }
        fn chosen(&self, address: &str) -> Option<Category> {
            self.chosen
                .iter()
                .find(|(a, _)| *a == address)
                .map(|(_, c)| *c)
        }
    }

    fn row(labels: &[&str], sender: &str, shape: Option<Shape>) -> Summary {
        let mut row = crate::testing::Fake::thread("t1", labels, 1);
        row.senders = vec![sender.to_string()];
        row.shapes = vec![shape];
        row.message_labels = vec![labels.iter().map(|l| l.to_string()).collect()];
        row
    }

    #[test]
    fn automated_mail_gmail_put_in_people_goes_to_notifications() {
        let known = Known::default();
        let receipt = row(
            &["INBOX", "CATEGORY_PERSONAL"],
            "intuit@notices.intuit.com",
            Some(Shape::Automated),
        );
        assert_eq!(
            recheck_move(&receipt, &known),
            Some(("CATEGORY_UPDATES", vec!["CATEGORY_PERSONAL".to_string()]))
        );
        let news = row(
            &["INBOX", "CATEGORY_PERSONAL"],
            "news@paper.example",
            Some(Shape::Bulk),
        );
        assert_eq!(
            recheck_move(&news, &known).unwrap().0,
            "CATEGORY_PROMOTIONS"
        );
    }

    #[test]
    fn people_and_unread_headers_and_other_categories_are_left_alone() {
        let known = Known {
            wrote: vec!["help@shop.example"],
            ..Known::default()
        };
        // A person.
        let person = row(
            &["INBOX", "CATEGORY_PERSONAL"],
            "ann@example.com",
            Some(Shape::Plain),
        );
        assert_eq!(recheck_move(&person, &known), None);
        // A system the account corresponds with.
        let support = row(
            &["INBOX", "CATEGORY_PERSONAL"],
            "help@shop.example",
            Some(Shape::Automated),
        );
        assert_eq!(recheck_move(&support, &known), None);
        // Headers not read (a row kept from before): not judged.
        let unread = row(&["INBOX", "CATEGORY_PERSONAL"], "x@notices.example", None);
        assert_eq!(recheck_move(&unread, &known), None);
        // Gmail's own other categories, and mail outside the inbox, stay as Gmail has them.
        let updates = row(
            &["INBOX", "CATEGORY_UPDATES"],
            "ann@example.com",
            Some(Shape::Plain),
        );
        assert_eq!(recheck_move(&updates, &known), None);
        let archived = row(
            &["CATEGORY_PERSONAL"],
            "x@notices.example",
            Some(Shape::Automated),
        );
        assert_eq!(recheck_move(&archived, &known), None);
    }

    #[test]
    fn a_sender_the_user_put_in_a_category_goes_there_from_any() {
        let known = Known {
            chosen: vec![
                ("sales@shop.example", Category::Updates),
                ("ann@example.com", Category::Primary),
            ],
            ..Known::default()
        };
        let flow = row(
            &["INBOX", "CATEGORY_PERSONAL"],
            "sales@shop.example",
            Some(Shape::Plain),
        );
        assert_eq!(recheck_move(&flow, &known).unwrap().0, "CATEGORY_UPDATES");
        let ann = row(
            &["INBOX", "CATEGORY_UPDATES"],
            "ann@example.com",
            Some(Shape::Automated),
        );
        assert_eq!(
            recheck_move(&ann, &known),
            Some(("CATEGORY_PERSONAL", vec!["CATEGORY_UPDATES".to_string()]))
        );
    }

    #[test]
    fn a_thread_is_judged_again_only_with_a_new_message() {
        let mut thread = row(&["INBOX"], "a@example.com", None);
        let first = checked_key(&thread);
        assert_eq!(first, checked_key(&thread));
        thread.message_count += 1;
        assert_ne!(first, checked_key(&thread));
    }

    #[test]
    fn a_kept_row_is_read_again_once_and_only_with_categories_on() {
        // As taken up from the store: without its headers' shapes.
        let mut kept = row(&["INBOX", "CATEGORY_PERSONAL"], "ann@example.com", None);
        kept.shapes.clear();
        let offline = || {
            let config = Config::new("id", None).unwrap();
            let client = Client::new(config, "refresh".into(), "me@example.com".into());
            client.sort_with(&Arc::new(crate::contacts::Contacts::new("me@example.com")));
            client
        };
        let client = offline();
        assert!(!client.unchecked(&kept), "off until the app turns it on");
        let client = client.with_categories(true);
        assert!(client.unchecked(&kept));
        client.mark_rechecked(vec![checked_key(&kept)]);
        assert!(!client.unchecked(&kept), "a person's thread too");
        // The next launch remembers.
        let store = Arc::new(Store::temp());
        store.save(RECHECKED, &vec![checked_key(&kept)]).unwrap();
        let next = offline().with_categories(true);
        next.keep_rows_in(&store);
        assert!(!next.unchecked(&kept));
        kept.message_count += 1;
        assert!(next.unchecked(&kept), "a new message");
    }

    #[test]
    fn metadata_asks_for_every_header_the_sorter_reads() {
        for header in crate::sorting::SHAPE_HEADERS {
            assert!(METADATA.contains(&("metadataHeaders", header)), "{header}");
        }
    }

    #[test]
    fn categories_can_be_moved_on_gmail() {
        assert!(is_relabel_id(&"CATEGORY_UPDATES"));
        assert!(is_relabel_id(&"CATEGORY_PERSONAL"));
    }
}
