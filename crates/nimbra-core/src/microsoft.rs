//! Microsoft accounts (Outlook.com, Hotmail, Live, Microsoft 365): OAuth sign-in in the
//! browser, the refresh token in the keychain, and fresh access tokens for IMAP and SMTP
//! (XOAUTH2), and for Microsoft Graph. The mail itself goes through `imap_mail.rs` like any
//! other account with its own servers, and is sent through Graph (`graph::send_mail`) when
//! the sign-in allows it, else over SMTP (`smtp.rs`).
//!
//! Everything here is blocking and UI-agnostic; the app calls it from a background thread.
//!
//! Security notes:
//! - Nimbra is a public client: there is no client secret. Sign-in is the OAuth
//!   authorization code flow with PKCE (S256) and a random `state`, redirecting to a
//!   listener on the loopback addresses only (127.0.0.1 and ::1, one port). Where there is
//!   no listener (iOS), the app's browser session comes back to its own custom-scheme
//!   redirect, checked as strictly (`Authorization::finish`, `oauth::code`).
//! - Only the expected path with the expected `state` is taken from the browser; anything
//!   else is answered with 404 and ignored.
//! - The refresh token lives in the OS keychain, under its account's id. Microsoft hands out
//!   a new one with each renewal, and the new one replaces it there. Access tokens stay in
//!   memory.
//! - Tokens are never logged or put into error messages.
//! - The address is read from the ID token without checking its signature: it came straight
//!   from Microsoft's token endpoint over TLS, and it is only used to name the account and
//!   sign in to its own mailbox, which Microsoft checks again.

use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::gmail::{oauth_setting, pkce_challenge, random_token, respond, respond_page};
use crate::mail::{Offline, SignedOut, is_account_id, is_address, sanitize};
use crate::servers::{Security, Server, Servers};

const AUTH_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";
const TOKEN_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
/// IMAP and SMTP for the mailbox, a refresh token, and the address (in the ID token).
const SCOPE: &str = "https://outlook.office.com/IMAP.AccessAsUser.All \
                     https://outlook.office.com/SMTP.Send offline_access openid email profile";
/// The account's own profile (its photo) in Microsoft Graph, and nothing else of it.
const GRAPH_SCOPE: &str = "https://graph.microsoft.com/User.Read";
/// What the sign-in page asks the user to allow: `SCOPE` and `GRAPH_SCOPE`. A token is for
/// one resource, so the code is redeemed for `SCOPE` and Graph's token is asked for apart
/// (`Tokens::graph_token`), with the same refresh token.
const PAGE_SCOPE: &str = "https://outlook.office.com/IMAP.AccessAsUser.All \
                          https://outlook.office.com/SMTP.Send offline_access openid email \
                          profile https://graph.microsoft.com/User.Read";
/// Sending mail through Microsoft Graph (`graph::send_mail`), for an account whose
/// organization turned SMTP sign-ins off (`smtp::TurnedOff`): asked for only then
/// (`Config::with_send`), as an organization that allows only what its admin approved
/// would refuse every sign-in that asks for more. Microsoft keeps the consent, so later
/// sign-ins have it too.
const SEND_SCOPE: &str = "https://graph.microsoft.com/Mail.Send";
/// Reading mail in Microsoft Graph, for push only (`Config::with_push`): Graph tells the push
/// server about new mail in the inbox, and the notification shows its sender, subject and
/// first words (`graph::message_preview`). The mail itself is still read over IMAP.
const MAIL_SCOPE: &str = "https://graph.microsoft.com/Mail.Read";
/// What `AccountRef.oauth` says for an account that signs in here.
pub const PROVIDER: &str = "microsoft";

const KEYCHAIN_SERVICE: &str = "nimbra";
const KEYCHAIN_USER: &str = "microsoft-refresh-token";
const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(300);
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);

/// The IMAP server every Microsoft mailbox reads through: whose Authentication-Results are
/// believed for its mail (`mail::Receiver::Imap`), over IMAP and over Graph alike.
pub const IMAP_HOST: &str = "outlook.office365.com";

/// Every Microsoft mailbox reads and sends through the same two servers.
pub fn servers(email: &str) -> Servers {
    Servers {
        username: email.to_string(),
        imap: Server::new(IMAP_HOST, 993, Security::Tls),
        smtp: Server::new("smtp.office365.com", 587, Security::StartTls),
    }
}

// ------------------------------------------------------------------ config

#[derive(Clone)]
pub struct Config {
    client_id: String,
    /// The sign-in page also asks for `MAIL_SCOPE`, which push needs. Off unless the app
    /// asks (`with_push`): the Mac app asks for what it always has.
    push: bool,
    /// The sign-in page also asks for `SEND_SCOPE` (`with_send`).
    send: bool,
}

impl Config {
    /// The stand-in that sample copies use to show the Microsoft button: it never signs in.
    pub const PLACEHOLDER: &str = "00000000-0000-0000-0000-000000000000";

    pub fn is_placeholder(&self) -> bool {
        self.client_id == Self::PLACEHOLDER
    }

    /// Reads the app's client id from `NIMBRA_MICROSOFT_CLIENT_ID` (the environment, then
    /// `~/.config/nimbra/oauth.env`). `None` when it is not there or not a GUID.
    pub fn load() -> Option<Self> {
        Self::new(&oauth_setting("NIMBRA_MICROSOFT_CLIENT_ID")?)
    }

    pub fn new(client_id: &str) -> Option<Self> {
        let client_id = client_id.trim();
        if !is_guid(client_id) {
            eprintln!("nimbra: NIMBRA_MICROSOFT_CLIENT_ID is not a GUID, so it is not used");
            return None;
        }
        Some(Self {
            client_id: client_id.to_ascii_lowercase(),
            push: false,
            send: false,
        })
    }

    /// The same client, whose sign-ins also ask to read mail in Microsoft Graph, so that
    /// new mail can be pushed (`push.rs`). Only the iOS app asks for it.
    pub fn with_push(mut self) -> Self {
        self.push = true;
        self
    }

    /// The same client, whose sign-ins also ask to send mail through Microsoft Graph: for
    /// signing in again to an account that cannot send over SMTP (`smtp::TurnedOff`).
    pub fn with_send(mut self) -> Self {
        self.send = true;
        self
    }

    /// What the sign-in page asks the user to allow.
    fn page_scope(&self) -> String {
        let mut scope = PAGE_SCOPE.to_string();
        for (asked, more) in [(self.push, MAIL_SCOPE), (self.send, SEND_SCOPE)] {
            if asked {
                scope.push(' ');
                scope.push_str(more);
            }
        }
        scope
    }
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, in hex digits.
fn is_guid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, len)| group.len() == len && group.chars().all(|c| c.is_ascii_hexdigit()))
}

// ------------------------------------------------------------------ keychain

/// The name the account's sign-in is saved under in the system keychain.
fn keychain_user(account: &str) -> Result<String> {
    if account.is_empty() || !is_account_id(account) {
        bail!("unexpected account id");
    }
    Ok(format!("{KEYCHAIN_USER}-{account}"))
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

// ------------------------------------------------------------------ tokens

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(deserialize_with = "seconds")]
    expires_in: u64,
    refresh_token: Option<String>,
    id_token: Option<String>,
}

/// A number of seconds, as a number or (older endpoints) as text.
fn seconds<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Seconds {
        Number(u64),
        Text(String),
    }
    match Seconds::deserialize(deserializer)? {
        Seconds::Number(n) => Ok(n),
        Seconds::Text(text) => text.trim().parse().map_err(serde::de::Error::custom),
    }
}

/// Microsoft's answer to a token request that worked. Its text is never put in an error.
fn parse_token_reply(body: &str) -> Result<TokenResponse> {
    let reply: TokenResponse = serde_json::from_str(body)
        .map_err(|_| anyhow!("Microsoft's token reply was not readable"))?;
    if reply.access_token.is_empty() {
        bail!("Microsoft did not return a sign-in");
    }
    Ok(reply)
}

/// A refused token request, as an error: `invalid_grant` (the sign-in was revoked, expired
/// or its password changed) is `SignedOut`; anything else names only Microsoft's code.
fn token_error(status: u16, body: &str) -> anyhow::Error {
    #[derive(Deserialize, Default)]
    struct OAuthError {
        #[serde(default)]
        error: String,
    }
    let error = serde_json::from_str::<OAuthError>(body)
        .unwrap_or_default()
        .error;
    if error == "invalid_grant" {
        return SignedOut {
            account: String::new(),
        }
        .into();
    }
    match sanitize(&error) {
        code if code.is_empty() => anyhow!("Microsoft refused the sign-in ({status})"),
        code => anyhow!("Microsoft refused the sign-in ({status} {code})"),
    }
}

/// A refused token request for Graph (`Tokens::graph_token`): never a sign-out, since the
/// mail's own tokens say that. A sign-in from before Nimbra asked for `User.Read` is
/// refused with one of these codes: it is `NeedsConsent`, and signing in again fixes it.
fn graph_token_error(status: u16, body: &str) -> anyhow::Error {
    #[derive(Deserialize, Default)]
    struct OAuthError {
        #[serde(default)]
        error: String,
    }
    let error = serde_json::from_str::<OAuthError>(body)
        .unwrap_or_default()
        .error;
    match error.as_str() {
        "invalid_grant"
        | "consent_required"
        | "interaction_required"
        | "invalid_scope"
        | "unauthorized_client" => NeedsConsent.into(),
        _ => anyhow!("Microsoft refused the sign-in for Microsoft Graph ({status})"),
    }
}

/// The sign-in does not allow Nimbra to read the account's profile in Microsoft Graph (it
/// was made before Nimbra asked for it): signing in again asks for it.
#[derive(Debug)]
pub struct NeedsConsent;

impl std::fmt::Display for NeedsConsent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sign in to Microsoft again to show the account's photo.")
    }
}

impl std::error::Error for NeedsConsent {}

fn token_request(form: &[(&str, &str)], timeout: Duration) -> Result<TokenResponse> {
    token_request_with(form, token_error, timeout)
}

/// A refused token request for Graph, as `graph_token_error`, but `invalid_grant` is
/// `SignedOut`, so `oauth::renew` can tell it: the caller turns it into `NeedsConsent`.
fn graph_refusal(status: u16, body: &str) -> anyhow::Error {
    match token_error(status, body) {
        error if error.is::<SignedOut>() => error,
        _ => graph_token_error(status, body),
    }
}

fn token_request_with(
    form: &[(&str, &str)],
    refused: fn(u16, &str) -> anyhow::Error,
    timeout: Duration,
) -> Result<TokenResponse> {
    let request = crate::http::agent().post(TOKEN_URL).timeout(timeout);
    match request.send_form(form) {
        Ok(response) => {
            let body = response
                .into_string()
                .map_err(|_| anyhow!(Offline).context("reading Microsoft's token reply"))?;
            parse_token_reply(&body)
        }
        Err(crate::http::Error::Status(code, response)) => {
            Err(refused(code, &response.into_string().unwrap_or_default()))
        }
        Err(_) => Err(Offline.into()),
    }
}

/// Who signed in, from the ID token (`identity_from_id_token`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedIn {
    /// The account's address, which mail is sent from: the token's `email`, else its
    /// `preferred_username`, whichever is an address.
    pub email: String,
    /// The name the mail servers are signed in to with XOAUTH2 (`Servers::username`). In a
    /// work or school account, its sign-in name (UPN, `preferred_username`): where that
    /// differs from `email` (an alias as the primary address), smtp.office365.com refuses
    /// the alias with 535 5.7.3, though IMAP takes it. Else `email`.
    pub username: String,
}

impl SignedIn {
    /// The servers it reads and sends through, signed in to as `username`.
    pub fn servers(&self) -> Servers {
        servers(&self.username)
    }
}

/// The tenant every personal Microsoft account (Outlook.com, Hotmail) signs in through:
/// its `preferred_username` is whatever the account signs in with, kept out of the login.
const CONSUMER_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

/// Who the ID token is for (`SignedIn`). Its signature is not checked (see the module
/// notes).
fn identity_from_id_token(id_token: &str) -> Result<SignedIn> {
    let unreadable = || anyhow!("Microsoft did not say which address signed in.");
    let mut parts = id_token.split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(unreadable());
    };
    let bytes = URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .map_err(|_| unreadable())?;
    #[derive(Deserialize)]
    struct Claims {
        email: Option<String>,
        preferred_username: Option<String>,
        tid: Option<String>,
    }
    let claims: Claims = serde_json::from_slice(&bytes).map_err(|_| unreadable())?;
    let address = |claim: &Option<String>| {
        claim
            .as_deref()
            .map(str::trim)
            .filter(|address| is_address(address))
            .map(str::to_string)
    };
    let upn = address(&claims.preferred_username);
    let email = address(&claims.email)
        .or_else(|| upn.clone())
        .ok_or_else(unreadable)?;
    let work = claims
        .tid
        .as_deref()
        .is_some_and(|tid| !tid.eq_ignore_ascii_case(CONSUMER_TENANT));
    let username = upn.filter(|_| work).unwrap_or_else(|| email.clone());
    Ok(SignedIn { email, username })
}

/// The token in `slot` while it is good for at least a minute more.
fn unexpired(slot: &Mutex<Option<(String, SystemTime)>>) -> Option<String> {
    let slot = slot.lock().unwrap();
    let (token, expiry) = slot.as_ref()?;
    (SystemTime::now() < *expiry).then(|| token.clone())
}

/// A Microsoft sign-in: hands out an access token for IMAP and SMTP, renewing it a minute
/// before it runs out. Shared by the account's connections (its IDLE thread too).
pub struct Tokens {
    config: Config,
    /// Which account's keychain entry holds the refresh token. Empty while the sign-in is
    /// not yet any account's (nothing is saved then).
    account: String,
    /// The long-lived sign-in. Held while renewing, so that two connections never renew at
    /// once and the one Microsoft hands back is never lost.
    refresh: Mutex<String>,
    /// The access token and when it is over, by the wall clock: an `Instant` stands still
    /// while the Mac sleeps, and the token does not.
    access: Mutex<Option<(String, SystemTime)>>,
    /// The same for Microsoft Graph (`GRAPH_SCOPE`): the account's own photo.
    graph: Mutex<Option<(String, SystemTime)>>,
    /// The same for reading mail in Graph (`MAIL_SCOPE`): push.
    mail: Mutex<Option<(String, SystemTime)>>,
    /// The same for sending mail through Graph (`SEND_SCOPE`).
    send: Mutex<Option<(String, SystemTime)>>,
    /// The sign-in does not allow sending through Graph (`send_token` was refused it), so
    /// it is not asked again before each send: only a new sign-in (new `Tokens`) can.
    no_send: AtomicBool,
    /// No renewal goes on past this (`with_deadline`): the notification extension's time.
    deadline: Option<Instant>,
}

impl Tokens {
    pub fn new(config: Config, refresh_token: String, account: String) -> Self {
        Tokens {
            config,
            account,
            refresh: Mutex::new(refresh_token),
            access: Mutex::new(None),
            graph: Mutex::new(None),
            mail: Mutex::new(None),
            send: Mutex::new(None),
            no_send: AtomicBool::new(false),
            deadline: None,
        }
    }

    /// The same sign-in, whose renewals end by `deadline` (none starts after it). Memory
    /// only.
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// The deadline renewals and Graph requests keep to (`with_deadline`).
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Renews with the refresh token in `refresh` (held), for `scope`, as `oauth::renew`
    /// does: a token another process saved meanwhile is used, and the saved one is forgotten
    /// only when `forget` and the refused one is still saved. A new refresh token Microsoft
    /// hands back replaces the old in `refresh` and in the Keychain.
    fn renew(
        &self,
        refresh: &mut String,
        scope: &str,
        refused: fn(u16, &str) -> anyhow::Error,
        forget: bool,
    ) -> Result<TokenResponse> {
        let (reply, changed) = crate::oauth::renew(
            refresh,
            || {
                if self.account.is_empty() {
                    return Ok(None);
                }
                stored_refresh_token(&self.account)
            },
            || {
                if forget {
                    forget_refresh_token(&self.account);
                }
            },
            |token| {
                token_request_with(
                    &[
                        ("client_id", &self.config.client_id),
                        ("grant_type", "refresh_token"),
                        ("refresh_token", token),
                        ("scope", scope),
                    ],
                    refused,
                    // Counted before each try: a second one gets only what the first left.
                    crate::http::within(self.deadline, HTTP_TIMEOUT)?,
                )
            },
        )?;
        if let Some(changed) = changed {
            *refresh = changed;
        }
        if let Some(new) = Self::rotate(refresh, &reply)
            && !self.account.is_empty()
            && store_refresh_token(&self.account, &new).is_err()
        {
            // The old one still works for a while; this one is kept in memory meanwhile.
            eprintln!("nimbra: could not save the renewed Microsoft sign-in");
        }
        Ok(reply)
    }

    fn remember(&self, access_token: &str, expires_in: u64) {
        // Renewed a minute early so a token never runs out mid-command.
        let expiry = SystemTime::now() + Duration::from_secs(expires_in.saturating_sub(60));
        *self.access.lock().unwrap() = Some((access_token.to_string(), expiry));
    }

    fn cached(&self) -> Option<String> {
        unexpired(&self.access)
    }

    /// Takes a renewal's new refresh token when it is another one: it replaces `refresh`
    /// and is returned, to be saved.
    fn rotate(refresh: &mut String, reply: &TokenResponse) -> Option<String> {
        let new = reply
            .refresh_token
            .as_ref()
            .filter(|new| !new.is_empty() && new.as_str() != refresh.as_str())?;
        refresh.clone_from(new);
        Some(new.clone())
    }

    /// An access token that is good for at least a minute. `SignedOut` (for this account)
    /// when Microsoft has ended the sign-in; its refresh token is forgotten then, unless
    /// another process saved a newer one meanwhile, which is used instead.
    pub fn access_token(&self) -> Result<String> {
        if let Some(token) = self.cached() {
            return Ok(token);
        }
        let mut refresh = self.refresh.lock().unwrap();
        // Renewed by another connection while this one waited.
        if let Some(token) = self.cached() {
            return Ok(token);
        }
        let reply = self
            .renew(&mut refresh, SCOPE, token_error, true)
            .map_err(|error| {
                if !error.is::<SignedOut>() {
                    return error;
                }
                SignedOut {
                    account: self.account.clone(),
                }
                .into()
            })?;
        self.remember(&reply.access_token, reply.expires_in);
        Ok(reply.access_token)
    }

    /// An access token for the account's own profile in Microsoft Graph (`GRAPH_SCOPE`),
    /// from the same sign-in. `NeedsConsent` when the sign-in does not allow it (made before
    /// Nimbra asked for it); the sign-in itself stays, and so does the mail. Blocking
    /// (network when it is renewed).
    pub fn graph_token(&self) -> Result<String> {
        self.graph_token_for(&self.graph, GRAPH_SCOPE)
    }

    /// An access token for reading mail in Microsoft Graph (`MAIL_SCOPE`), for push: its
    /// subscription and the new message's preview. `NeedsConsent` when the sign-in does not
    /// allow it (made before the app asked for push); the sign-in and the mail stay.
    /// Blocking (network when it is renewed).
    pub fn mail_token(&self) -> Result<String> {
        self.graph_token_for(&self.mail, MAIL_SCOPE)
    }

    /// An access token for sending mail through Microsoft Graph (`SEND_SCOPE`).
    /// `NeedsConsent` when the sign-in does not allow it (only one asked with `with_send`
    /// does, or a later one of the same account): the mail goes over SMTP then. Blocking
    /// (network when it is renewed).
    ///
    /// A refusal is remembered for this sign-in, so the sends after it go straight over
    /// SMTP, without a token request first.
    pub fn send_token(&self) -> Result<String> {
        if self.no_send.load(Ordering::Relaxed) {
            return Err(NeedsConsent.into());
        }
        let token = self.graph_token_for(&self.send, SEND_SCOPE);
        if token
            .as_ref()
            .is_err_and(|error| error.is::<NeedsConsent>())
        {
            self.no_send.store(true, Ordering::Relaxed);
        }
        token
    }

    /// A Graph token for `scope`, kept in `slot`. A refusal is never a sign-out (the mail's
    /// own tokens say that): `NeedsConsent`.
    fn graph_token_for(
        &self,
        slot: &Mutex<Option<(String, SystemTime)>>,
        scope: &str,
    ) -> Result<String> {
        if let Some(token) = unexpired(slot) {
            return Ok(token);
        }
        let mut refresh = self.refresh.lock().unwrap();
        if let Some(token) = unexpired(slot) {
            return Ok(token);
        }
        let reply = self
            .renew(&mut refresh, scope, graph_refusal, false)
            .map_err(|error| {
                if error.is::<SignedOut>() {
                    NeedsConsent.into()
                } else {
                    error
                }
            })?;
        let expiry = SystemTime::now() + Duration::from_secs(reply.expires_in.saturating_sub(60));
        *slot.lock().unwrap() = Some((reply.access_token.clone(), expiry));
        Ok(reply.access_token)
    }

    /// Drops an access token a server refused, unless another thread has put a newer one in
    /// its place, so the next one asked for is new.
    pub fn forget_access(&self, refused: &str) {
        for slot in [&self.access, &self.graph, &self.mail, &self.send] {
            let mut access = slot.lock().unwrap();
            if access.as_ref().is_some_and(|(token, _)| token == refused) {
                *access = None;
            }
        }
    }

    /// A sign-in of no account that holds the access token `access` for an hour, for tests
    /// elsewhere: nothing is renewed (no network) and nothing is saved (no keychain).
    #[cfg(test)]
    pub(crate) fn holding(access: &str) -> Tokens {
        let config = Config::new("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0").unwrap();
        let tokens = Tokens::new(config, "M.R-unused".into(), String::new());
        tokens.remember(access, 3600);
        tokens
    }

    /// Whether the access token `access` is still held (not dropped as refused), for tests.
    #[cfg(test)]
    pub(crate) fn holds(&self, access: &str) -> bool {
        self.cached().as_deref() == Some(access)
    }

    /// The same sign-in as `account`'s: its refresh token saved in the keychain for it.
    pub fn saved_as(&self, account: &str) -> Result<Tokens> {
        let refresh = self.refresh.lock().unwrap().clone();
        store_refresh_token(account, &refresh)?;
        Ok(Tokens {
            config: self.config.clone(),
            account: account.to_string(),
            refresh: Mutex::new(refresh),
            access: Mutex::new(self.access.lock().unwrap().clone()),
            graph: Mutex::new(self.graph.lock().unwrap().clone()),
            mail: Mutex::new(self.mail.lock().unwrap().clone()),
            send: Mutex::new(self.send.lock().unwrap().clone()),
            no_send: AtomicBool::new(self.no_send.load(Ordering::Relaxed)),
            deadline: self.deadline,
        })
    }
}

// ------------------------------------------------------------------ sign-in

/// The sign-in page's address, with everything it needs and no secret.
fn authorize_url(
    config: &Config,
    redirect_uri: &str,
    verifier: &str,
    state: &str,
    hint: Option<&str>,
) -> Result<String> {
    let mut url = url::Url::parse_with_params(
        AUTH_URL,
        &[
            ("client_id", config.client_id.as_str()),
            ("response_type", "code"),
            ("redirect_uri", redirect_uri),
            ("response_mode", "query"),
            ("scope", config.page_scope().as_str()),
            ("state", state),
            ("code_challenge", pkce_challenge(verifier).as_str()),
            ("code_challenge_method", "S256"),
            ("prompt", "select_account"),
        ],
    )?;
    if let Some(hint) = hint.filter(|h| is_address(h)) {
        url.query_pairs_mut().append_pair("login_hint", hint);
    }
    Ok(url.into())
}

/// What one request to the loopback listener was.
#[derive(Debug, PartialEq)]
enum Redirect {
    /// Not the redirect (another path, a wrong `state`, a favicon): answered 404, ignored.
    Ignore,
    Code(String),
    /// Microsoft sent the user back with an error.
    Failed(String),
}

/// Reads the redirect from an HTTP request line (`GET /?code=…&state=… HTTP/1.1`).
fn redirect(request_line: &str, state: &str) -> Redirect {
    let Some(target) = request_line
        .strip_prefix("GET ")
        .and_then(|rest| rest.split_whitespace().next())
    else {
        return Redirect::Ignore;
    };
    let Ok(url) = url::Url::parse(&format!("http://localhost{target}")) else {
        return Redirect::Ignore;
    };
    let param = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    if url.path() != "/" || param("state").as_deref() != Some(state) {
        return Redirect::Ignore;
    }
    if let Some(error) = param("error") {
        return Redirect::Failed(if error == "access_denied" {
            "Sign-in was cancelled.".to_string()
        } else {
            format!("Microsoft reported: {}", sanitize(&error))
        });
    }
    match param("code").filter(|code| !code.is_empty()) {
        Some(code) => Redirect::Code(code),
        None => Redirect::Ignore,
    }
}

/// A sign-in asked of Microsoft and not back yet: the PKCE verifier and the redirect for
/// the code exchange, and the `state` the redirect is checked against. The code comes back
/// through the loopback listeners (`SignIn`), or to the app's custom-scheme redirect from its
/// own browser session (`finish`, on iOS).
pub struct Authorization {
    redirect_uri: String,
    verifier: String,
    state: String,
}

/// A sign-in in progress: the browser has been pointed at Microsoft, and the listeners wait
/// for it to come back.
pub struct SignIn {
    /// 127.0.0.1 and, where it could be had on the same port, ::1: "localhost" can be
    /// either in the browser.
    listeners: Vec<TcpListener>,
    authorization: Authorization,
}

impl Authorization {
    /// The URL to open in the browser, for a sign-in that comes back to `redirect_uri`.
    /// `hint` (an address) is filled in on Microsoft's page.
    pub fn start(
        config: &Config,
        redirect_uri: &str,
        hint: Option<&str>,
    ) -> Result<(Self, String)> {
        let verifier = random_token()?;
        let state = random_token()?;
        let url = authorize_url(config, redirect_uri, &verifier, &state, hint)?;
        Ok((
            Self {
                redirect_uri: redirect_uri.to_string(),
                verifier,
                state,
            },
            url,
        ))
    }

    /// The address the browser came back to (`callback`) is read for its code, which is
    /// exchanged as `exchange` does. Blocking.
    pub fn finish(self, config: &Config, callback: &str) -> Result<(SignedIn, Tokens)> {
        let code = crate::oauth::code(&self.redirect_uri, callback, &self.state, "Microsoft")?;
        self.exchange(config, &code)
    }

    /// Exchanges the code. Returns who signed in and its sign-in, which is not saved
    /// anywhere yet (see `Tokens::saved_as`). Blocking.
    pub fn exchange(self, config: &Config, code: &str) -> Result<(SignedIn, Tokens)> {
        let reply = token_request(
            &[
                ("client_id", &config.client_id),
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &self.redirect_uri),
                ("code_verifier", &self.verifier),
                ("scope", SCOPE),
            ],
            HTTP_TIMEOUT,
        )?;
        let signed_in = identity_from_id_token(reply.id_token.as_deref().unwrap_or_default())?;
        let refresh = reply
            .refresh_token
            .clone()
            .filter(|r| !r.is_empty())
            .ok_or_else(|| anyhow!("Microsoft did not return a long-lived sign-in"))?;
        let tokens = Tokens::new(config.clone(), refresh, String::new());
        tokens.remember(&reply.access_token, reply.expires_in);
        Ok((signed_in, tokens))
    }
}

/// Both loopback addresses on one port picked by the OS. IPv4 alone when ::1 cannot be
/// had (no IPv6, or that port taken there after a few tries).
fn loopback() -> Result<Vec<TcpListener>> {
    for _ in 0..5 {
        let v4 = TcpListener::bind(("127.0.0.1", 0)).context("opening a local port for sign-in")?;
        let port = v4.local_addr()?.port();
        match TcpListener::bind(("::1", port)) {
            Ok(v6) => return Ok(vec![v4, v6]),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(_) => return Ok(vec![v4]),
        }
    }
    Ok(vec![
        TcpListener::bind(("127.0.0.1", 0)).context("opening a local port for sign-in")?,
    ])
}

impl SignIn {
    /// Starts listening and returns the URL to open in the browser. `hint` (an address)
    /// is filled in on Microsoft's page.
    pub fn start(config: &Config, hint: Option<&str>) -> Result<(Self, String)> {
        let listeners = loopback()?;
        for listener in &listeners {
            listener.set_nonblocking(true)?;
        }
        // The app's registration has `http://localhost`, which takes any port.
        let redirect_uri = format!("http://localhost:{}", listeners[0].local_addr()?.port());
        let (authorization, url) = Authorization::start(config, &redirect_uri, hint)?;
        Ok((
            Self {
                listeners,
                authorization,
            },
            url,
        ))
    }

    /// Blocks until the browser comes back (or the timeout passes) and exchanges the code.
    /// Returns who signed in and its sign-in, which is not saved anywhere yet (see
    /// `Tokens::saved_as`).
    pub fn finish(self, config: &Config) -> Result<(SignedIn, Tokens)> {
        let code = self.wait_for_code()?;
        self.authorization.exchange(config, &code)
    }

    fn wait_for_code(&self) -> Result<String> {
        let deadline = Instant::now() + SIGN_IN_TIMEOUT;
        loop {
            if Instant::now() > deadline {
                bail!("Sign-in timed out. Please try again.");
            }
            let mut waiting = true;
            for listener in &self.listeners {
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e).context("waiting for the browser"),
                };
                waiting = false;
                // Anything that is not our redirect is answered and ignored.
                if let Some(result) = self.handle(stream) {
                    return result;
                }
            }
            if waiting {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    fn handle(&self, stream: TcpStream) -> Option<Result<String>> {
        stream.set_nonblocking(false).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let mut request_line = String::new();
        // At most 8 KB of the request line.
        BufReader::new(std::io::Read::take(&stream, 8 * 1024))
            .read_line(&mut request_line)
            .ok()?;
        match redirect(&request_line, &self.authorization.state) {
            Redirect::Ignore => {
                respond(&stream, "404 Not Found", "Not found.");
                None
            }
            Redirect::Failed(reason) => {
                respond_page(&stream, crate::signin_page::Outcome::Cancelled);
                Some(Err(anyhow!(reason)))
            }
            Redirect::Code(code) => {
                respond_page(&stream, crate::signin_page::Outcome::Connected);
                Some(Ok(code))
            }
        }
    }
}

/// Refuses a sign-in to another account than the one it was started for.
pub fn check_same_account(expected: &str, signed_in: &str) -> Result<()> {
    if !expected.eq_ignore_ascii_case(signed_in) {
        bail!("That was another Microsoft account, so nothing was changed. Choose {expected}.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    const ID: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

    fn config() -> Config {
        Config::new(ID).unwrap()
    }

    #[test]
    fn only_a_guid_is_a_client_id() {
        assert!(is_guid(ID));
        assert!(is_guid("0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0"));
        // Kept lower case, without the spaces around it.
        assert_eq!(
            Config::new(" 0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0 ")
                .unwrap()
                .client_id,
            ID
        );
        for bad in [
            "",
            "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0-",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1fg",
            "{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0&x=1",
            "0f1e2d3c-4b5a-6978-879-6a5b4c3d2e1f0",
        ] {
            assert!(!is_guid(bad), "{bad:?}");
            assert!(Config::new(bad).is_none());
        }
    }

    #[test]
    fn the_sign_in_page_gets_every_parameter_and_no_secret() {
        let verifier = "v".repeat(43);
        let url = authorize_url(
            &config(),
            "http://localhost:51234",
            &verifier,
            "st&ate=1",
            Some("ana+x@outlook.com"),
        )
        .unwrap();
        assert!(url.starts_with(AUTH_URL));
        assert!(!url.contains(' ') && !url.contains("secret"), "{url}");
        let parsed = url::Url::parse(&url).unwrap();
        let params: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
        let get = |name: &str| {
            let found: Vec<&String> = params
                .iter()
                .filter(|(k, _)| k == name)
                .map(|(_, v)| v)
                .collect();
            assert_eq!(found.len(), 1, "{name}");
            found[0].clone()
        };
        assert_eq!(get("client_id"), ID);
        assert_eq!(get("response_type"), "code");
        assert_eq!(get("redirect_uri"), "http://localhost:51234");
        assert_eq!(get("response_mode"), "query");
        assert_eq!(get("scope"), PAGE_SCOPE);
        assert!(get("scope").contains("IMAP.AccessAsUser.All"));
        assert!(get("scope").ends_with(" https://graph.microsoft.com/User.Read"));
        // The code and every renewal are for the mail alone (one resource per token).
        assert!(!SCOPE.contains("graph.microsoft.com"));
        assert!(get("scope").contains("offline_access"));
        // Encoded, so it cannot add a parameter of its own.
        assert_eq!(get("state"), "st&ate=1");
        assert_eq!(get("code_challenge"), pkce_challenge(&verifier));
        assert_eq!(get("code_challenge_method"), "S256");
        assert_eq!(get("prompt"), "select_account");
        assert_eq!(get("login_hint"), "ana+x@outlook.com");
        assert_eq!(params.len(), 10);

        // No hint, or one that is not an address: none given.
        for hint in [None, Some("not an address&prompt=none")] {
            let url = authorize_url(&config(), "http://localhost:1", "v", "s", hint).unwrap();
            assert!(!url.contains("login_hint"), "{url}");
            assert_eq!(url.matches("prompt=").count(), 1);
        }
    }

    fn id_token(claims: &str) -> String {
        format!(
            "eyJhbGciOiJSUzI1NiJ9.{}.c2lnbmF0dXJl",
            URL_SAFE_NO_PAD.encode(claims)
        )
    }

    #[test]
    fn a_graph_token_refused_for_want_of_consent_never_signs_the_account_out() {
        for code in [
            "invalid_grant",
            "consent_required",
            "interaction_required",
            "invalid_scope",
            "unauthorized_client",
        ] {
            let error = graph_token_error(400, &format!(r#"{{"error":"{code}"}}"#));
            assert!(error.is::<NeedsConsent>(), "{code}");
            assert!(!error.is::<SignedOut>(), "{code}");
        }
        let other = graph_token_error(500, "<html>");
        assert!(!other.is::<NeedsConsent>() && !other.is::<SignedOut>());
        // The mail's own renewals still sign out on invalid_grant.
        assert!(token_error(400, r#"{"error":"invalid_grant"}"#).is::<SignedOut>());
    }

    #[test]
    fn the_address_comes_from_the_id_token() {
        let email = |token: &str| identity_from_id_token(token).map(|s| s.email);
        let both = id_token(
            r#"{"email":"Ana@Outlook.com","preferred_username":"ana@contoso.onmicrosoft.com"}"#,
        );
        assert_eq!(email(&both).unwrap(), "Ana@Outlook.com");
        let upn = id_token(r#"{"preferred_username":"ana@contoso.com","name":"Ana"}"#);
        assert_eq!(email(&upn).unwrap(), "ana@contoso.com");
        // An `email` that is not an address gives way to the user name.
        let odd = id_token(r#"{"email":"","preferred_username":"ana@contoso.com"}"#);
        assert_eq!(email(&odd).unwrap(), "ana@contoso.com");
        for garbage in [
            String::new(),
            "abc".to_string(),
            "a.b".to_string(),
            "a.!!!.c".to_string(),
            id_token("not json"),
            id_token(r#"{"name":"Ana"}"#),
            id_token(r#"{"preferred_username":"+15551234567"}"#),
            id_token(r#"{"email":"ana@outlook.com\r\nBcc: x@y.z"}"#),
            format!("{}.extra", id_token(r#"{"email":"ana@outlook.com"}"#)),
        ] {
            assert!(identity_from_id_token(&garbage).is_err(), "{garbage:?}");
        }
    }

    #[test]
    fn a_work_account_signs_in_to_the_servers_by_its_upn() {
        // An alias as the primary address: sent from, but SMTP wants the UPN.
        let alias = identity_from_id_token(&id_token(
            r#"{"email":"john.doe@contoso.edu","preferred_username":"jdoe2-c@contoso.edu","tid":"72f988bf-86f1-41af-91ab-2d7cd011db47"}"#,
        ))
        .unwrap();
        assert_eq!(alias.email, "john.doe@contoso.edu");
        assert_eq!(alias.username, "jdoe2-c@contoso.edu");
        assert_eq!(alias.servers().username, "jdoe2-c@contoso.edu");
        // A personal account keeps its address, whatever it signs in with.
        let personal = identity_from_id_token(&id_token(
            r#"{"email":"ana@outlook.com","preferred_username":"ana@gmail.com","tid":"9188040d-6c67-4c5b-b112-36a304b66dad"}"#,
        ))
        .unwrap();
        assert_eq!(personal.username, "ana@outlook.com");
        // No tenant said, or a UPN that is not an address: the address, as before.
        let untold = identity_from_id_token(&id_token(
            r#"{"email":"ana@contoso.com","preferred_username":"ana2@contoso.com"}"#,
        ))
        .unwrap();
        assert_eq!(untold.username, "ana@contoso.com");
        let phone = identity_from_id_token(&id_token(
            r#"{"email":"ana@contoso.com","preferred_username":"+15551234567","tid":"72f988bf-86f1-41af-91ab-2d7cd011db47"}"#,
        ))
        .unwrap();
        assert_eq!(phone.username, "ana@contoso.com");
    }

    #[test]
    fn token_replies_are_read_and_a_new_refresh_token_replaces_the_old() {
        let reply = parse_token_reply(
            r#"{"token_type":"Bearer","scope":"x","expires_in":3599,"ext_expires_in":3599,
                "access_token":"EwA1","refresh_token":"M.R2","id_token":"a.b.c"}"#,
        )
        .unwrap();
        assert_eq!(reply.expires_in, 3599);
        assert_eq!(reply.id_token.as_deref(), Some("a.b.c"));
        // Seconds as text, and no refresh token.
        let quoted = parse_token_reply(r#"{"access_token":"EwA2","expires_in":"3600"}"#).unwrap();
        assert_eq!(quoted.expires_in, 3600);
        assert!(quoted.refresh_token.is_none());
        for bad in ["", "{}", r#"{"access_token":"","expires_in":1}"#, "<html>"] {
            let error = parse_token_reply(bad).err().expect(bad);
            assert!(!error.to_string().contains("html"));
        }

        let tokens = Tokens::new(config(), "M.R1".into(), String::new());
        let mut refresh = tokens.refresh.lock().unwrap();
        // Rotated: the new one is handed back to be saved, and used from now on.
        assert_eq!(
            Tokens::rotate(&mut refresh, &reply).as_deref(),
            Some("M.R2")
        );
        assert_eq!(*refresh, "M.R2");
        // The same one again, or none: nothing to save.
        assert_eq!(Tokens::rotate(&mut refresh, &reply), None);
        assert_eq!(Tokens::rotate(&mut refresh, &quoted), None);
        assert_eq!(*refresh, "M.R2");
        drop(refresh);
        tokens.remember(&reply.access_token, reply.expires_in);
        tokens.remember(&quoted.access_token, quoted.expires_in);
        assert_eq!(tokens.cached().as_deref(), Some("EwA2"));
        // A refused token is dropped; a newer one is not.
        tokens.forget_access("EwA1");
        assert_eq!(tokens.cached().as_deref(), Some("EwA2"));
        tokens.forget_access("EwA2");
        assert_eq!(tokens.cached(), None);
        // One that runs out within the minute is not handed out.
        tokens.remember("EwA3", 30);
        assert_eq!(tokens.cached(), None);
    }

    #[test]
    fn an_ended_sign_in_is_signed_out_and_other_refusals_say_little() {
        let error = token_error(
            400,
            r#"{"error":"invalid_grant","error_description":"AADSTS70008: expired"}"#,
        );
        assert!(error.is::<SignedOut>());
        let error = token_error(401, r#"{"error":"invalid_client","error_description":"x"}"#);
        assert!(!error.is::<SignedOut>());
        assert_eq!(
            error.to_string(),
            "Microsoft refused the sign-in (401 invalid_client)"
        );
        let error = token_error(500, "<html>\r\nsecret</html>");
        assert_eq!(error.to_string(), "Microsoft refused the sign-in (500)");
    }

    #[test]
    fn only_the_expected_redirect_is_taken() {
        let state = "abcDEF_123-x";
        let get = |target: &str| redirect(&format!("GET {target} HTTP/1.1\r\n"), state);
        assert_eq!(
            get("/?code=M.C1&state=abcDEF_123-x"),
            Redirect::Code("M.C1".into())
        );
        // Wrong state, none, wrong path, not a GET, no code.
        for ignored in [
            "/?code=M.C1&state=other",
            "/?code=M.C1",
            "/favicon.ico",
            "/callback?code=M.C1&state=abcDEF_123-x",
            "/?state=abcDEF_123-x",
            "/?code=&state=abcDEF_123-x",
        ] {
            assert_eq!(get(ignored), Redirect::Ignore, "{ignored}");
        }
        assert_eq!(
            redirect("POST /?code=M.C1&state=abcDEF_123-x HTTP/1.1", state),
            Redirect::Ignore
        );
        assert_eq!(redirect("", state), Redirect::Ignore);
        // An error with the right state ends the wait; with another, it is ignored.
        assert_eq!(
            get("/?error=access_denied&error_description=x&state=abcDEF_123-x"),
            Redirect::Failed("Sign-in was cancelled.".into())
        );
        assert_eq!(
            get("/?error=server_error%0D%0A<b>&state=abcDEF_123-x"),
            Redirect::Failed("Microsoft reported: server_errorb".into())
        );
        assert_eq!(get("/?error=access_denied&state=nope"), Redirect::Ignore);
    }

    #[test]
    fn the_listener_waits_through_stray_requests_for_the_redirect() {
        let (pending, url) = SignIn::start(&config(), None).unwrap();
        let port: u16 = pending
            .authorization
            .redirect_uri
            .strip_prefix("http://localhost:")
            .unwrap()
            .parse()
            .unwrap();
        assert!(url.contains(&format!("localhost%3A{port}")));
        let state = pending.authorization.state.clone();
        let browser = std::thread::spawn(move || {
            let ask = |host: &str, target: &str| {
                let mut stream = TcpStream::connect((host, port)).unwrap();
                write!(stream, "GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
                let mut answer = String::new();
                stream.read_to_string(&mut answer).unwrap();
                answer
            };
            assert!(ask("127.0.0.1", "/favicon.ico").starts_with("HTTP/1.1 404"));
            assert!(ask("127.0.0.1", "/?code=x&state=wrong").starts_with("HTTP/1.1 404"));
            // Over IPv6 where this Mac has it, as a browser may try that first.
            let host = if TcpStream::connect(("::1", port)).is_ok() {
                "::1"
            } else {
                "127.0.0.1"
            };
            ask(host, &format!("/?code=M.C9&state={state}"))
        });
        assert_eq!(pending.wait_for_code().unwrap(), "M.C9");
        assert!(browser.join().unwrap().starts_with("HTTP/1.1 200"));
    }

    #[test]
    fn another_account_than_the_one_asked_for_is_refused() {
        assert!(check_same_account("Ana@Outlook.com", "ana@outlook.com").is_ok());
        assert!(check_same_account("ana@outlook.com", "bob@outlook.com").is_err());
    }

    #[test]
    fn only_a_sign_in_that_asks_to_send_through_graph_asks_for_mail_send() {
        let scope = |config: &Config| {
            let url = authorize_url(config, "http://localhost:1", "v", "s", None).unwrap();
            url::Url::parse(&url)
                .unwrap()
                .query_pairs()
                .find(|(k, _)| k == "scope")
                .unwrap()
                .1
                .into_owned()
        };
        // An organization that allows only what its admin approved refuses more.
        assert!(!scope(&config()).contains("Mail.Send"));
        assert_eq!(
            scope(&config().with_send()),
            format!("{PAGE_SCOPE} {SEND_SCOPE}")
        );
        assert_eq!(
            scope(&config().with_push().with_send()),
            format!("{PAGE_SCOPE} {MAIL_SCOPE} {SEND_SCOPE}")
        );
    }

    #[test]
    fn only_a_client_that_asks_for_push_asks_to_read_mail_in_graph() {
        let scope = |config: &Config| {
            let url = authorize_url(config, "http://localhost:1", "v", "s", None).unwrap();
            url::Url::parse(&url)
                .unwrap()
                .query_pairs()
                .find(|(k, _)| k == "scope")
                .unwrap()
                .1
                .into_owned()
        };
        assert_eq!(
            scope(&config()),
            PAGE_SCOPE,
            "the Mac app asks for what it always has"
        );
        assert_eq!(
            scope(&config().with_push()),
            format!("{PAGE_SCOPE} {MAIL_SCOPE}")
        );
    }

    /// Microsoft's token endpoint, which takes only the refresh token `good`.
    fn token_server(good: &'static str) -> crate::fetching::serve::Server {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["login.microsoftonline.com"]);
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
    fn a_refresh_token_another_process_replaced_is_used_and_kept() {
        let server = token_server("new");
        store_refresh_token("f1", "new").unwrap();
        let tokens = Tokens::new(config(), "old".into(), "f1".into());
        assert_eq!(tokens.access_token().unwrap(), "fresh");
        assert_eq!(stored_refresh_token("f1").unwrap().as_deref(), Some("new"));
        assert_eq!(*tokens.refresh.lock().unwrap(), "new");
        // Graph's tokens too, and they never sign out or forget.
        let tokens = Tokens::new(config(), "old".into(), "f1".into());
        assert_eq!(tokens.mail_token().unwrap(), "fresh");
        assert_eq!(stored_refresh_token("f1").unwrap().as_deref(), Some("new"));
        assert_eq!(server.requests(), 4);
    }

    #[test]
    fn a_refused_refresh_token_still_saved_signs_out_and_is_forgotten() {
        let _server = token_server("never");
        store_refresh_token("f2", "old").unwrap();
        let tokens = Tokens::new(config(), "old".into(), "f2".into());
        // For Graph it is only a missing consent: nothing is forgotten.
        assert!(tokens.mail_token().unwrap_err().is::<NeedsConsent>());
        assert!(tokens.send_token().unwrap_err().is::<NeedsConsent>());
        assert_eq!(stored_refresh_token("f2").unwrap().as_deref(), Some("old"));
        let error = tokens.access_token().unwrap_err();
        assert!(matches!(error.downcast_ref::<SignedOut>(), Some(out) if out.account == "f2"));
        assert_eq!(stored_refresh_token("f2").unwrap(), None);
    }

    #[test]
    fn a_sign_in_without_send_consent_is_asked_only_once() {
        let server = token_server("never");
        store_refresh_token("f4", "old").unwrap();
        let tokens = Tokens::new(config(), "old".into(), "f4".into());
        for _ in 0..3 {
            assert!(tokens.send_token().unwrap_err().is::<NeedsConsent>());
        }
        assert_eq!(server.requests(), 1);
        // Graph's other tokens are not refused for it.
        assert!(tokens.mail_token().unwrap_err().is::<NeedsConsent>());
        assert_eq!(server.requests(), 2);
        // Signing in again (asking to send) makes a new sign-in, which is asked.
        let again = Tokens::new(config().with_send(), "old".into(), "f4".into());
        assert!(again.send_token().unwrap_err().is::<NeedsConsent>());
        assert_eq!(server.requests(), 3);
    }

    #[test]
    fn a_failed_send_token_request_is_not_taken_for_a_refusal() {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["login.microsoftonline.com"]);
        let down = std::sync::Arc::new(AtomicBool::new(true));
        let still_down = down.clone();
        server.handle(move |_| {
            Some(if still_down.load(Ordering::Relaxed) {
                Reply::json(
                    503,
                    &serde_json::json!({"error": "temporarily_unavailable"}),
                )
            } else {
                Reply::json(
                    200,
                    &serde_json::json!({"access_token": "send", "expires_in": 3600}),
                )
            })
        });
        store_refresh_token("f5", "old").unwrap();
        let tokens = Tokens::new(config().with_send(), "old".into(), "f5".into());
        let error = tokens.send_token().unwrap_err();
        assert!(!error.is::<NeedsConsent>(), "{error:#}");
        down.store(false, Ordering::Relaxed);
        assert_eq!(tokens.send_token().unwrap(), "send");
    }

    #[test]
    fn a_deadline_counts_each_renewal_try() {
        use crate::fetching::serve::{Reply, Server};
        crate::testing::keychain_in_memory();
        let server = Server::start(&["login.microsoftonline.com"]);
        server.handle(|asked| {
            Some(if asked.form("refresh_token").as_deref() == Some("old") {
                std::thread::sleep(Duration::from_millis(800));
                Reply::json(400, &serde_json::json!({"error": "invalid_grant"}))
            } else {
                std::thread::sleep(Duration::from_secs(3));
                Reply::json(
                    200,
                    &serde_json::json!({"access_token": "late", "expires_in": 3600}),
                )
            })
        });
        // Another process saved a new sign-in: the second try has what the first left.
        store_refresh_token("f3", "new").unwrap();
        let tokens = Tokens::new(config(), "old".into(), "f3".into())
            .with_deadline(Instant::now() + Duration::from_millis(1500));
        let started = Instant::now();
        assert!(tokens.access_token().is_err());
        let took = started.elapsed();
        assert!(took < Duration::from_millis(2000), "{took:?}");
        assert_eq!(server.requests(), 2);
        // Out of time is not signed out: the new sign-in is still there.
        assert_eq!(stored_refresh_token("f3").unwrap().as_deref(), Some("new"));
    }
}
