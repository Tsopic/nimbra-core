//! Push for new mail (the iOS app only): the client of Nimbra's push server
//! (`push.nimbra.me`), the provider side of it (a Gmail watch, a Microsoft Graph
//! subscription), and what the notification extension reads when a push comes in. The
//! server's API is in `docs/push.md`.
//!
//! - `Device`: this device at the push server (its id and secret, made by the app): its
//!   APNs token (`register`), and each account it gets pushes for.
//! - `enable_gmail`, `enable_graph` (and `renew_*`, `disable_*`): the provider is asked to
//!   tell the push server about new mail (Gmail: `users.watch` to Nimbra's Pub/Sub topic;
//!   Graph: a subscription to the inbox), then the server is told which device to push to.
//!   With every folder (`Folders::All`), Gmail's watch covers the whole mailbox but Sent,
//!   Drafts, Spam and Trash, as the server asks, and Graph gets a second subscription, to
//!   the whole mailbox, whose pushes are silent wakes (`"p":"f"`).
//!   The server proves the account is this sign-in's with the account's access token, which
//!   it uses once and drops. Tokens go to the provider and the push server only, over
//!   https, and never to the app.
//! - `peek_gmail`, `peek_graph`: what a push is about, for the notification. They take a
//!   connection and plain values only: no settings, no store, no files (the extension has
//!   none of the app's), and every request ends by the extension's deadline.
//!
//! Security notes:
//! - The push server is reached at an allowlisted host over https only (`server_url`), with
//!   no redirect followed (`http::direct`). Tests route that host to a local server; nothing
//!   at run time can change it.
//! - Nothing here logs. Errors never carry a token, an address, an id or the device secret.

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::Deserialize;

use crate::graph::{self, Bearer, MailAccess};
use crate::mail::{self, HistoryExpired, Offline, RateLimited};
use crate::{gmail, microsoft};

/// The only hosts a push server may be at.
const ALLOWED_HOSTS: &[&str] = &["push.nimbra.me"];
/// How long one call to the push server may take.
const TIMEOUT: Duration = Duration::from_secs(15);
/// New mail named in a push notification, at most (as `notifying::NAMED`).
pub const NAMED: usize = crate::notifying::NAMED;
/// The most threads looked at for one Gmail push: blocked or read ones are skipped.
const LOOKED: usize = 2 * NAMED;
/// The longest snippet shown.
const SNIPPET: usize = 200;
/// Where a Graph subscription's `clientState` is kept, per account.
const KEYCHAIN_SERVICE: &str = "nimbra";
const KEYCHAIN_STATE: &str = "push-graph-state";

/// The sign-in does not allow push yet: it was made before the app asked for it (Gmail:
/// the account's address; Microsoft: reading mail in Graph). Signing in again asks.
#[derive(Debug)]
pub struct NeedsSignIn;

impl std::fmt::Display for NeedsSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sign in to this account again to get new mail the moment it arrives.")
    }
}

impl std::error::Error for NeedsSignIn {}

/// The push server does not know this device (it was forgotten, or never registered):
/// register it again (`Device::register`).
#[derive(Debug)]
pub struct UnknownDevice;

impl std::fmt::Display for UnknownDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The push server does not know this device.")
    }
}

impl std::error::Error for UnknownDevice {}

/// The push server refused this device's key (401): the device id and secret no longer go
/// together there. Make a new device id and secret, register it (`Device::register`), and
/// enable each account again.
#[derive(Debug)]
pub struct DeviceRejected;

impl std::fmt::Display for DeviceRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The push server did not take this device's key.")
    }
}

impl std::error::Error for DeviceRejected {}

/// The push server could not confirm with Google or Microsoft that the account is this
/// sign-in's (403). Trying the same again does not help.
#[derive(Debug)]
pub struct ProofFailed;

impl std::fmt::Display for ProofFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "The push server could not confirm this account is yours, so new mail is not pushed for it.",
        )
    }
}

impl std::error::Error for ProofFailed {}

/// Which APNs environment the app's device token is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Environment {
    Sandbox,
    Production,
}

/// How a Gmail change reaches the device: a silent push the app refreshes on
/// (`Background`), or an alert its notification extension fills in (`Alert`, which needs
/// Apple's notification filtering, as Gmail tells every inbox change).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GmailMode {
    Background,
    Alert,
}

/// Which provider pushes an account's mail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    Gmail,
    Graph,
}

/// Which new mail an account's push is for: the inbox's, or also what is filed in the
/// user's own folders and labels (the Mac's "Notify about: All folders").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Folders {
    #[default]
    Inbox,
    All,
}

impl Folders {
    /// The push server's `folders` for a registration: absent for the inbox (its default,
    /// and all an older server knows), `"all"` for every folder.
    fn insert_into(self, body: &mut serde_json::Value) {
        if self == Folders::All {
            body["folders"] = "all".into();
        }
    }
}

/// An account's push, as the app keeps it to renew it before `expires_at_ms` and to
/// disable it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub provider: Provider,
    /// When the provider stops (Unix ms): renew before then. With two Graph subscriptions,
    /// the earlier end.
    pub expires_at_ms: i64,
    /// Gmail: the history id the watch started at.
    pub cursor: Option<String>,
    /// Graph: the inbox subscription's id.
    pub subscription_id: Option<String>,
    /// What the push covers now. Gmail: what the address's one watch covers, as the push
    /// server asked (every folder when any device registered for the address wants it).
    /// Graph: every folder while there is a `folders_subscription_id`. It can be less than
    /// asked when the all-folders subscription could not be made: the next renewal tries
    /// again.
    pub folders: Folders,
    /// Graph, with every folder: the second subscription's id (to the whole mailbox).
    pub folders_subscription_id: Option<String>,
}

/// The push server's base address, when it is one this engine talks to: https, an
/// allowlisted host, the default port, and nothing else.
pub fn server_url(url: &str) -> Result<url::Url> {
    let refused = || anyhow!("That is not Nimbra's push server.");
    let url = url::Url::parse(url.trim()).map_err(|_| refused())?;
    let host = url.host_str().unwrap_or("");
    let plain = url.scheme() == "https"
        && ALLOWED_HOSTS.contains(&host)
        && url.port().is_none_or(|port| port == 443)
        && url.username().is_empty()
        && url.password().is_none()
        && (url.path() == "/" || url.path().is_empty())
        && url.query().is_none()
        && url.fragment().is_none();
    if !plain {
        return Err(refused());
    }
    Ok(url)
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` in hex digits (any case).
fn is_uuid(id: &str) -> bool {
    let groups: Vec<&str> = id.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, len)| group.len() == len && group.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A UUID v4: version 4, RFC 4122 variant.
fn is_device_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    is_uuid(id)
        && bytes[14] == b'4'
        && matches!(bytes[19].to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b')
}

/// Exactly 32 random bytes in base64url without padding: 43 characters, as the server
/// takes it (`push/src/validate.ts`: `^[A-Za-z0-9_-]{43}$`, decoding to 32 bytes; Node
/// ignores the last character's two spare bits, and so does this).
fn is_device_secret(secret: &str) -> bool {
    use base64::Engine as _;
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    const LENIENT: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_encode_padding(false)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    );
    secret.len() == 43
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && LENIENT.decode(secret).is_ok_and(|bytes| bytes.len() == 32)
}

/// What the app names an account with in a push: 1 to 128 printable ASCII characters
/// (`!` to `~`), no space and no `@`, so it can never be an address.
fn is_hint(hint: &str) -> bool {
    (1..=128).contains(&hint.len())
        && hint
            .bytes()
            .all(|b| (b'!'..=b'~').contains(&b) && b != b'@')
}

/// An address as the push server takes it (`push/src/validate.ts`, `EMAIL`): a local part
/// of 1 to 64 characters without spaces or `@<>()",;:\[]`, then two or more domain labels
/// of 1 to 64 letters, digits and inner hyphens (its regex's limit, one more than DNS's);
/// 254 characters at most.
fn is_server_address(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    let label = |label: &str| {
        let bytes = label.as_bytes();
        (1..=64).contains(&bytes.len())
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
    };
    let labels: Vec<&str> = domain.split('.').collect();
    email.len() <= 254
        && (1..=64).contains(&local.chars().count())
        && !local
            .chars()
            .any(|c| c.is_whitespace() || "@<>()\",;:\\[]".contains(c))
        && labels.len() >= 2
        && labels.iter().all(|l| label(l))
}

/// Even-length hex, 64 to 200 characters.
fn is_apns_token(token: &str) -> bool {
    (64..=200).contains(&token.len())
        && token.len().is_multiple_of(2)
        && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// An FCM registration token: 32 to 4096 of `A-Z a-z 0-9 _ : -`.
fn is_fcm_token(token: &str) -> bool {
    (32..=4096).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:-".contains(&b))
}

/// 16 to 128 base64url characters.
fn is_client_state(state: &str) -> bool {
    (16..=128).contains(&state.len())
        && state
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The most the server keeps a registration ahead: 31 days.
const MOST_AHEAD_MS: i64 = 31 * 24 * 60 * 60 * 1000;

/// `expires_at_ms` as the server takes it: in the future, and at most 31 days ahead.
fn server_expiry(expires_at_ms: i64) -> Result<i64> {
    let now = chrono::Utc::now().timestamp_millis();
    if expires_at_ms <= now {
        bail!("The provider's push has already ended. Try again.");
    }
    Ok(expires_at_ms.min(now + MOST_AHEAD_MS))
}

/// This device at the push server.
pub struct Device {
    base: url::Url,
    id: String,
    secret: String,
}

impl std::fmt::Debug for Device {
    // Never the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("push::Device")
    }
}

impl Device {
    /// The device `id` (a UUID v4) with its `secret` (32 random bytes, base64url: 43
    /// characters), as the
    /// app made them and keeps them, at the push server at `server`. Refused unless the
    /// server is an allowed one (`server_url`). Memory only.
    pub fn new(server: &str, id: &str, secret: &str) -> Result<Self> {
        let base = server_url(server)?;
        if !is_device_id(id) {
            bail!("The device id is not a UUID.");
        }
        if !is_device_secret(secret) {
            bail!("The device secret is not 32 random bytes in base64url (43 characters).");
        }
        Ok(Device {
            base,
            id: id.to_ascii_lowercase(),
            secret: secret.to_string(),
        })
    }

    /// `path` at the push server.
    fn url(&self, path: &str) -> String {
        format!("https://{}{path}", self.base.host_str().unwrap_or(""))
    }

    /// Where Graph sends a subscription's notifications, and its lifecycle notifications.
    fn graph_urls(&self) -> (String, String) {
        (self.url("/v1/graph"), self.url("/v1/graph/lifecycle"))
    }

    /// One call, signed with the device's id and secret. The answer's body (2xx), or an
    /// error that says what to do. Blocking (network).
    fn send(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
        deadline: Option<Instant>,
    ) -> Result<String> {
        let request = crate::http::direct()
            .request(method, &self.url(path))
            .timeout(crate::http::within(deadline, TIMEOUT)?)
            .set("X-Nimbra-Device", &self.id)
            .set("Authorization", &format!("Bearer {}", self.secret))
            .set("Accept", "application/json");
        match request.send_json(body) {
            Ok(response) if (200..300).contains(&response.status()) => {
                let mut text = String::new();
                std::io::Read::read_to_string(
                    &mut std::io::Read::take(response.into_reader(), 4096),
                    &mut text,
                )
                .map_err(|_| anyhow!(Offline).context("reading the push server's answer"))?;
                Ok(text)
            }
            // A redirect, not followed: nothing was sent anywhere else.
            Ok(response) => bail!(
                "The push server answered in a way Nimbra does not know ({}).",
                response.status()
            ),
            Err(crate::http::Error::Status(401, _)) => Err(DeviceRejected.into()),
            // The proof failed: Google or Microsoft said the token is not this account's.
            // (When the server could not reach them it answers 502, below.)
            Err(crate::http::Error::Status(403, _)) => Err(ProofFailed.into()),
            Err(crate::http::Error::Status(404, _)) => Err(UnknownDevice.into()),
            Err(crate::http::Error::Status(413, _)) => {
                bail!("The push server refused a request that was too large.")
            }
            Err(crate::http::Error::Status(429, _)) => Err(RateLimited.into()),
            // The server could not reach Google or Microsoft for its proof: try again later.
            Err(crate::http::Error::Status(502, _)) => {
                Err(anyhow!(Offline).context("the push server could not reach the provider"))
            }
            Err(crate::http::Error::Status(status, _)) if status >= 500 => {
                Err(anyhow!(Offline).context(format!("the push server failed ({status})")))
            }
            Err(crate::http::Error::Status(status, _)) => {
                bail!("The push server refused the request ({status}).")
            }
            Err(_) => Err(Offline.into()),
        }
    }

    /// Tells the server where to push (the app's APNs device token, for `environment`) and
    /// how Gmail changes reach it (`gmail_mode`). The server allows 30 registrations a day
    /// per device (this and each account's, together): call it only when the token, the
    /// environment or the mode changed, or about once a day, not at every launch. Blocking
    /// (network: the push server).
    pub fn register(
        &self,
        apns_token: &str,
        environment: Environment,
        gmail_mode: GmailMode,
    ) -> Result<()> {
        if !is_apns_token(apns_token) {
            bail!("That is not an APNs device token.");
        }
        let body = serde_json::json!({
            "apnsToken": apns_token.to_ascii_lowercase(),
            "env": match environment {
                Environment::Sandbox => "sandbox",
                Environment::Production => "production",
            },
            "gmailMode": match gmail_mode {
                GmailMode::Background => "background",
                GmailMode::Alert => "alert",
            },
        });
        self.send("POST", "/v1/devices", &body, None).map(drop)
    }

    /// Tells the server to push to an Android device through Firebase Cloud Messaging
    /// (`fcm_token`, its registration token). FCM pushes are data-only, so there is no
    /// environment or Gmail mode. The same 30 registrations a day as `register`: call it
    /// only when the token changed, or about once a day. Blocking (network: the push
    /// server).
    pub fn register_fcm(&self, fcm_token: &str) -> Result<()> {
        if !is_fcm_token(fcm_token) {
            bail!("That is not an FCM registration token.");
        }
        let body = serde_json::json!({
            "platform": "fcm",
            "fcmToken": fcm_token,
        });
        self.send("POST", "/v1/devices", &body, None).map(drop)
    }

    /// Forgets the device and every account it gets pushes for. One the server does not
    /// know is fine. Blocking (network: the push server).
    pub fn forget(&self) -> Result<()> {
        match self.send("DELETE", "/v1/devices", &serde_json::json!({}), None) {
            Ok(_) => Ok(()),
            Err(error) if error.is::<UnknownDevice>() => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Registers an account: the server's answer (Gmail: what the watch must cover).
    fn add_account(&self, body: serde_json::Value, deadline: Option<Instant>) -> Result<String> {
        self.send("POST", "/v1/accounts", &body, deadline)
    }

    /// Forgets one account's registration: how many devices the server still pushes that
    /// address to (Gmail; Graph always answers 0).
    fn remove_account(&self, body: serde_json::Value) -> Result<u32> {
        #[derive(Deserialize)]
        struct Left {
            remaining: u32,
        }
        let text = self.send("DELETE", "/v1/accounts", &body, None)?;
        let left: Left =
            serde_json::from_str(&text).context("The push server's answer was not readable.")?;
        Ok(left.remaining)
    }
}

// ------------------------------------------------------------------ gmail

/// What the push server says an address's Gmail watch must cover: its 200
/// `{"watch": "inbox" | "all"}`. An older server's 204 (no body) is the inbox.
fn gmail_watch(reply: &str) -> Folders {
    #[derive(Deserialize)]
    struct Reply {
        watch: Option<String>,
    }
    match serde_json::from_str::<Reply>(reply.trim()) {
        Ok(Reply { watch: Some(watch) }) if watch == "all" => Folders::All,
        _ => Folders::Inbox,
    }
}

/// Gmail's watch of the mailbox for `topic`, covering `folders`.
fn gmail_watch_for(client: &gmail::Client, topic: &str, folders: Folders) -> Result<(String, i64)> {
    match folders {
        Folders::Inbox => client.watch(topic),
        Folders::All => client.watch_all(topic),
    }
}

/// Pushes the Gmail account `email`'s new mail to this device: Gmail watches the mailbox
/// for `topic` (Nimbra's Pub/Sub topic), and the server is told to push the address's
/// changes here with `hint`, for `folders` (the inbox, or every folder). Gmail keeps one
/// watch per address, shared by every device registered for it: the server answers what
/// it must cover, and the watch is made for that (again, when it differs from `folders`).
/// Calling it again renews it, and changes `folders`. `existing`, the registration the app
/// kept for it (if any), is forgotten at the server first (best effort; Gmail's watch is
/// per mailbox and is made again here, so it is not stopped). The token the server proves
/// the address with is one good only for the address (`gmail::Client::push_token`).
/// `NeedsSignIn` when the sign-in has not the account's address (made before the app asked
/// for push). Blocking (network: Google, 100 quota units, or 200 when the watch is made
/// again, then the push server).
pub fn enable_gmail(
    device: &Device,
    client: &gmail::Client,
    email: &str,
    topic: &str,
    hint: &str,
    folders: Folders,
    existing: Option<&Registration>,
) -> Result<Registration> {
    if !is_hint(hint) {
        bail!("The push hint is not one.");
    }
    if !mail::is_address(email) || !is_server_address(email) {
        bail!("That is not an email address.");
    }
    // Checked first: a sign-in without the address could not be proven to the server.
    client.check_push()?;
    if existing.is_some() {
        let _ = device.remove_account(serde_json::json!({
            "provider": "gmail",
            "email": email,
        }));
    }
    // Watched first for what this device asks (most often what the server answers), as
    // the server takes the watch's end.
    let (mut history_id, mut expires_at_ms) = gmail_watch_for(client, topic, folders)?;
    let token = client.push_token()?;
    let mut body = serde_json::json!({
        "provider": "gmail",
        "email": email,
        "accessToken": token,
        "hint": hint,
        "expiresAt": server_expiry(expires_at_ms)?,
    });
    folders.insert_into(&mut body);
    let watch = gmail_watch(&device.add_account(body, None)?);
    if watch != folders {
        (history_id, expires_at_ms) = gmail_watch_for(client, topic, watch)?;
    }
    Ok(Registration {
        provider: Provider::Gmail,
        expires_at_ms,
        cursor: Some(history_id),
        subscription_id: None,
        folders: watch,
        folders_subscription_id: None,
    })
}

/// Stops pushing `email` to this device. When no device is left for it, Gmail's watch is
/// stopped too (`client`, when the account can still be reached; a watch left behind ends
/// by itself within a week, and the server forwards nothing of it). Blocking (network: the
/// push server, then Google).
pub fn disable_gmail(device: &Device, client: Option<&gmail::Client>, email: &str) -> Result<()> {
    let left = match device.remove_account(serde_json::json!({
        "provider": "gmail",
        "email": email,
    })) {
        Ok(left) => left,
        // Nothing is registered here any more; other devices may still use the watch.
        Err(error) if error.is::<UnknownDevice>() => return Ok(()),
        Err(error) => return Err(error),
    };
    if left == 0
        && let Some(client) = client
    {
        let _ = client.stop_watch();
    }
    Ok(())
}

// ------------------------------------------------------------------ graph

/// The Keychain item that keeps an account's Graph `clientState`s: one JSON object of
/// subscription id to its `clientState`, so a renewal always uses the state of the
/// subscription it renews, and removing the account forgets them all at once.
fn state_entry(account: &str) -> Result<keyring_core::Entry> {
    if !mail::is_account_id(account) {
        bail!("unexpected account id");
    }
    crate::secret_store::entry(KEYCHAIN_SERVICE, &format!("{KEYCHAIN_STATE}-{account}"))
        .context("opening the system keychain")
}

type States = std::collections::BTreeMap<String, String>;

fn stored_states(account: &str) -> Result<States> {
    match state_entry(account)?.get_password() {
        // Anything else there (from before states were kept per subscription) is none.
        Ok(text) => Ok(serde_json::from_str(&text).unwrap_or_default()),
        Err(keyring_core::Error::NoEntry) => Ok(States::new()),
        Err(error) => Err(error).context("reading the push key from the system keychain"),
    }
}

fn save_states(account: &str, states: &States) -> Result<()> {
    let entry = state_entry(account)?;
    if states.is_empty() {
        return match entry.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(error) => Err(error).context("forgetting the push key in the system keychain"),
        };
    }
    let text = serde_json::to_string(states).context("writing the push key")?;
    entry
        .set_password(&text)
        .context("saving the push key to the system keychain")
}

/// The `clientState` kept for the account's subscription `subscription_id`.
fn stored_state(account: &str, subscription_id: &str) -> Result<Option<String>> {
    Ok(stored_states(account)?.remove(&subscription_id.to_ascii_lowercase()))
}

/// Keeps `state` as the subscription's: only once Graph made it and the server took it.
fn keep_state(account: &str, subscription_id: &str, state: &str) -> Result<()> {
    let mut states = stored_states(account)?;
    states.insert(subscription_id.to_ascii_lowercase(), state.to_string());
    save_states(account, &states)
}

/// Forgets the subscription's `clientState` (it was ended). Best effort.
fn drop_state(account: &str, subscription_id: &str) {
    if let Ok(mut states) = stored_states(account)
        && states
            .remove(&subscription_id.to_ascii_lowercase())
            .is_some()
    {
        let _ = save_states(account, &states);
    }
}

/// Forgets what push keeps of an account in the Keychain (every Graph subscription's
/// `clientState`). Blocking (Keychain).
pub fn forget_secrets(account: &str) {
    if let Ok(entry) = state_entry(account) {
        let _ = entry.delete_credential();
    }
}

/// Ends the subscription `subscription_id` everywhere, best effort: the server forgets it,
/// Graph ends it, and its `clientState` is forgotten.
fn retire_graph(device: &Device, access: &MailAccess<'_>, account: &str, subscription_id: &str) {
    let _ = device.remove_account(serde_json::json!({
        "provider": "graph",
        "subscriptionId": subscription_id,
    }));
    let _ = graph::unsubscribe(access, subscription_id, access.0.deadline());
    drop_state(account, subscription_id);
}

/// Pushes the Microsoft account's new mail to this device: Graph is subscribed to the
/// inbox, telling the push server (with a new random `clientState`), and the server is told
/// to push it here with `hint`. With every folder (`folders`), a second subscription, to the
/// whole mailbox, is made and registered the same way; the server wakes the app silently
/// for it (`"p":"f"`), as it cannot tell which folder a message is in. Each `clientState` is
/// kept in the Keychain (for its subscription) only once both took it: when either fails,
/// nothing is kept and the subscription is ended. When only the all-folders one fails, the
/// inbox's push stands and the registration says it covers the inbox (`folders`).
/// `existing`, the registration the app kept for it (if any), is ended first (both
/// subscriptions, at the server and at Graph, best effort), so no old subscription stays
/// alive. `NeedsSignIn` when the sign-in may not read mail in Graph (made before the app
/// asked for push). Blocking (network: Microsoft, then the push server).
pub fn enable_graph(
    device: &Device,
    tokens: &microsoft::Tokens,
    account: &str,
    hint: &str,
    folders: Folders,
    existing: Option<&Registration>,
) -> Result<Registration> {
    if !is_hint(hint) {
        bail!("The push hint is not one.");
    }
    // Before anything is changed: the account id names a Keychain item.
    state_entry(account)?;
    let access = MailAccess(tokens);
    if let Some(existing) = existing {
        let ids = [&existing.subscription_id, &existing.folders_subscription_id];
        for old in ids.into_iter().flatten() {
            retire_graph(device, &access, account, old);
        }
    }
    let inbox = new_graph(device, &access, account, hint, Folders::Inbox)?;
    let every = match folders {
        Folders::All => new_graph(device, &access, account, hint, Folders::All)
            .ok()
            .map(|subscription| (subscription.id, subscription.expires_at_ms)),
        Folders::Inbox => None,
    };
    Ok(graph_registration(inbox, every))
}

/// A Graph registration of the inbox subscription and, with every folder, the other one
/// (its id and end).
fn graph_registration(inbox: graph::Subscription, every: Option<(String, i64)>) -> Registration {
    let expires_at_ms = every.as_ref().map_or(inbox.expires_at_ms, |(_, ends)| {
        inbox.expires_at_ms.min(*ends)
    });
    Registration {
        provider: Provider::Graph,
        expires_at_ms,
        cursor: None,
        subscription_id: Some(inbox.id),
        folders: if every.is_some() {
            Folders::All
        } else {
            Folders::Inbox
        },
        folders_subscription_id: every.map(|(id, _)| id),
    }
}

/// A new subscription (to the inbox, or with every folder to the whole mailbox) registered
/// at the server with a new random `clientState`, kept once both took it. When either
/// fails, nothing is kept and the subscription is ended.
fn new_graph(
    device: &Device,
    access: &MailAccess<'_>,
    account: &str,
    hint: &str,
    folders: Folders,
) -> Result<graph::Subscription> {
    let state = gmail::random_token()?;
    let (notifications, lifecycle) = device.graph_urls();
    let deadline = access.0.deadline();
    let subscription = match folders {
        Folders::Inbox => graph::subscribe(access, &notifications, &lifecycle, &state, deadline),
        Folders::All => graph::subscribe_all(access, &notifications, &lifecycle, &state, deadline),
    }?;
    let registered = register_graph(device, access, &subscription, &state, hint, folders)
        .and_then(|()| keep_state(account, &subscription.id, &state));
    if let Err(error) = registered {
        let _ = device.remove_account(serde_json::json!({
            "provider": "graph",
            "subscriptionId": subscription.id,
        }));
        let _ = graph::unsubscribe(access, &subscription.id, deadline);
        drop_state(account, &subscription.id);
        return Err(error);
    }
    Ok(subscription)
}

fn register_graph(
    device: &Device,
    access: &dyn Bearer,
    subscription: &graph::Subscription,
    state: &str,
    hint: &str,
    folders: Folders,
) -> Result<()> {
    if !is_uuid(&subscription.id) {
        bail!("Microsoft Graph answered with an unexpected subscription id");
    }
    if !is_client_state(state) {
        bail!("unexpected push key");
    }
    let expires_at = server_expiry(subscription.expires_at_ms)?;
    // The server's proof reads the subscription with it: the same `Mail.Read` token the
    // subscription was made with (Graph has no narrower one that can read a subscription).
    let token = access.token()?.ok_or(NeedsSignIn)?;
    let mut body = serde_json::json!({
        "provider": "graph",
        "subscriptionId": subscription.id,
        "clientState": state,
        "accessToken": token,
        "hint": hint,
        "expiresAt": expires_at,
    });
    folders.insert_into(&mut body);
    device.add_account(body, None).map(drop)
}

/// Makes the subscription `id` last as long as Graph allows, and tells the server, with
/// that subscription's own `clientState`. `None` when it is gone at Graph or its
/// `clientState` is not kept.
fn renew_one(
    device: &Device,
    access: &MailAccess<'_>,
    account: &str,
    hint: &str,
    folders: Folders,
    id: &str,
) -> Result<Option<graph::Subscription>> {
    let Some(state) = stored_state(account, id)? else {
        return Ok(None);
    };
    let Some(subscription) = graph::renew(access, id, access.0.deadline())? else {
        return Ok(None);
    };
    register_graph(device, access, &subscription, &state, hint, folders)?;
    Ok(Some(subscription))
}

/// Makes the account's Graph subscriptions (`kept`'s) last as long as Graph allows, and
/// tells the server, each with its own `clientState`, for `folders`: the all-folders
/// subscription is made when every folder is asked for and there is none, and ended (at the
/// server, then at Graph) when only the inbox is. An inbox subscription that is gone (or
/// whose `clientState` is not kept) is ended and everything made anew, as `enable_graph`;
/// an all-folders one is made anew alone. An all-folders one that could not be renewed for
/// now (offline, rate limited) stays as it was, its old end the registration's. Blocking
/// (network: Microsoft, then the push server).
pub fn renew_graph(
    device: &Device,
    tokens: &microsoft::Tokens,
    account: &str,
    hint: &str,
    folders: Folders,
    kept: &Registration,
) -> Result<Registration> {
    if !is_hint(hint) {
        bail!("The push hint is not one.");
    }
    let access = MailAccess(tokens);
    let inbox = match kept.subscription_id.as_deref() {
        Some(id) => renew_one(device, &access, account, hint, Folders::Inbox, id)?,
        None => None,
    };
    let Some(inbox) = inbox else {
        return enable_graph(device, tokens, account, hint, folders, Some(kept));
    };
    let made = |access: &MailAccess<'_>| {
        new_graph(device, access, account, hint, Folders::All)
            .ok()
            .map(|subscription| (subscription.id, subscription.expires_at_ms))
    };
    let every = match (folders, kept.folders_subscription_id.as_deref()) {
        (Folders::All, Some(id)) => {
            match renew_one(device, &access, account, hint, Folders::All, id) {
                Ok(Some(subscription)) => Some((subscription.id, subscription.expires_at_ms)),
                Err(error) if error.is::<Offline>() || error.is::<RateLimited>() => {
                    Some((id.to_string(), kept.expires_at_ms))
                }
                // Gone, or refused: ended, and made anew.
                Ok(None) | Err(_) => {
                    retire_graph(device, &access, account, id);
                    made(&access)
                }
            }
        }
        (Folders::All, None) => made(&access),
        (Folders::Inbox, Some(id)) => {
            retire_graph(device, &access, account, id);
            None
        }
        (Folders::Inbox, None) => None,
    };
    Ok(graph_registration(inbox, every))
}

/// Stops pushing the Microsoft account to this device: the server forgets the
/// subscription, then Graph ends it (`tokens`, when the account can still be reached; one
/// left behind ends by itself within a week, and the server forwards nothing of it), and its
/// `clientState` is forgotten. Blocking (network: the push server, then Microsoft).
pub fn disable_graph(
    device: &Device,
    tokens: Option<&microsoft::Tokens>,
    account: &str,
    subscription_id: &str,
) -> Result<()> {
    match device.remove_account(serde_json::json!({
        "provider": "graph",
        "subscriptionId": subscription_id,
    })) {
        Ok(_) => {}
        Err(error) if error.is::<UnknownDevice>() => {}
        Err(error) => return Err(error),
    }
    if let Some(tokens) = tokens {
        let _ = graph::unsubscribe(&MailAccess(tokens), subscription_id, tokens.deadline());
    }
    drop_state(account, subscription_id);
    Ok(())
}

// ------------------------------------------------------------------ peeking

/// One new thread, as a notification names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// The thread's id, as the app lists it (Gmail's; for Microsoft, the IMAP listing's).
    pub thread_id: String,
    pub sender: String,
    pub sender_address: String,
    pub subject: String,
    pub snippet: String,
    pub timestamp_ms: i64,
    /// Whether the sender is vouched for (`mail::authenticity`), for their picture.
    pub authenticity: mail::Authenticity,
}

/// What a push was about.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct News {
    /// Gmail: the change feed's point now, to peek from next time. `None` for Graph.
    pub cursor: Option<String>,
    /// The new threads to name (at most `NAMED`), without blocked ones (in the Blocked
    /// label or from a blocked sender), read ones and ones no longer in the inbox.
    pub items: Vec<Item>,
    /// How many more new threads arrived that are not named.
    pub more: usize,
    /// Gmail: the cursor was too old to read from (`cursor` is now's): nothing is named.
    pub expired: bool,
}

/// The addresses blocked, as `blocking` compares them: bare and lowercase.
fn blocklist(blocked: &[String]) -> Vec<String> {
    blocked
        .iter()
        .map(|address| mail::address_of(address).to_lowercase())
        .filter(|address| !address.is_empty())
        .collect()
}

/// The Gmail account's Blocked label id, if it has one (never made here). Blocking
/// (network: Gmail's label list, 1 quota unit).
fn blocked_label(client: &gmail::Client) -> Result<Option<String>> {
    Ok(client
        .labels()?
        .into_iter()
        .find(|l| crate::blocking::is_label(&l.name))
        .map(|l| l.id))
}

fn snippet(text: &str) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match text.char_indices().nth(SNIPPET) {
        Some((at, _)) => format!("{}…", text[..at].trim_end()),
        None => text,
    }
}

/// What changed in the Gmail inbox since `cursor` (the last history id the app or this
/// read): its new unread threads, the first `NAMED` named, skipping blocked ones (in the
/// Blocked label, or from a `blocked` sender: addresses, as `blocking::is_blocked` says)
/// and threads read or out of the inbox since. Nothing else is read and nothing is
/// written: no store, no settings, no file. A cursor too old gives now's with `expired`.
/// Blocking (network: Google, 2 quota units, 1 for the label list when there is new mail,
/// and 10 a thread looked at).
pub fn peek_gmail(client: &gmail::Client, cursor: &str, blocked: &[String]) -> Result<News> {
    let changes = if gmail::is_history_id(cursor) {
        client.history(cursor)
    } else {
        Err(HistoryExpired.into())
    };
    let changes = match changes {
        Ok(changes) => changes,
        Err(error) if error.is::<HistoryExpired>() => {
            let (_, latest) = client.profile()?;
            return Ok(News {
                cursor: Some(latest),
                expired: true,
                ..News::default()
            });
        }
        Err(error) => return Err(error),
    };
    let blocked = blocklist(blocked);
    // A thread is named once, however many of its messages arrived.
    let mut seen = std::collections::HashSet::new();
    let fresh: Vec<String> = changes
        .new_unread_inbox
        .into_iter()
        .filter(|thread| seen.insert(thread.clone()))
        .collect();
    let label = if fresh.is_empty() {
        None
    } else {
        blocked_label(client)?
    };
    let mut items = Vec::new();
    let mut looked = 0;
    for id in &fresh {
        if items.len() == NAMED || looked == LOOKED {
            break;
        }
        looked += 1;
        let row = match client.summary(id, false) {
            Ok(row) => row,
            Err(error) if mail::is_gone(&error) => continue,
            // Out of time or offline: what was found is told, the rest counted.
            Err(_) if !items.is_empty() => break,
            Err(error) => return Err(error),
        };
        let has = |label: &str| row.labels.iter().any(|l| l == label);
        if !row.unread
            || !has("INBOX")
            || crate::blocking::is_blocked(&row, &blocked, label.as_deref())
        {
            continue;
        }
        items.push(Item {
            thread_id: row.id.clone(),
            sender: row.sender.clone(),
            sender_address: row.sender_address.clone(),
            subject: row.subject.clone(),
            snippet: snippet(&row.snippet),
            timestamp_ms: row.timestamp_ms,
            authenticity: row.authenticity,
        });
    }
    Ok(News {
        cursor: Some(changes.latest),
        items,
        more: fresh.len() - looked,
        expired: false,
    })
}

/// The new message Graph told about (`message_id`) in the Microsoft account `own` (its
/// address), named for the notification: nothing when it is gone, read, no longer in the
/// inbox, the account's own (sent to itself) or a blocked sender's (`blocked`). Nothing is
/// written. Blocking (network: Microsoft Graph, two requests).
pub fn peek_graph(
    access: &dyn Bearer,
    own: &str,
    message_id: &str,
    blocked: &[String],
    deadline: Option<Instant>,
) -> Result<News> {
    let Some(preview) = graph::message_preview(access, message_id, deadline)? else {
        return Ok(News::default());
    };
    let from = preview.from_address.to_lowercase();
    let own = own.trim().eq_ignore_ascii_case(&from);
    if preview.is_read || own || blocklist(blocked).contains(&from) {
        return Ok(News::default());
    }
    if preview.folder_id != graph::inbox_id(access, deadline)? {
        return Ok(News::default());
    }
    let sender = if preview.from_name.is_empty() {
        preview.from_address.clone()
    } else {
        preview.from_name.clone()
    };
    let subject = if preview.subject.trim().is_empty() {
        "(no subject)".to_string()
    } else {
        preview.subject.clone()
    };
    Ok(News {
        cursor: None,
        items: vec![Item {
            thread_id: preview.thread_id(),
            sender,
            sender_address: preview.from_address.clone(),
            subject,
            snippet: snippet(&preview.snippet),
            timestamp_ms: preview.received_ms,
            authenticity: preview.authenticity,
        }],
        more: 0,
        expired: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetching::serve::{Asked, Reply, Server};
    use serde_json::json;

    const BASE: &str = "https://push.nimbra.me";
    const DEVICE: &str = "6f1c2b8e-3d4a-4b5c-9d6e-7f8091a2b3c4";
    const SECRET: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const GOOGLE_TOKEN: &str = "/token";
    const MS_TOKEN: &str = "/common/oauth2/v2.0/token";
    const EMAIL_GRANTED: &str = "https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/userinfo.email";

    fn device() -> Device {
        Device::new(BASE, DEVICE, SECRET).unwrap()
    }

    fn gmail_client(account: &str) -> gmail::Client {
        gmail::Client::new(
            gmail::Config::new("test.apps.googleusercontent.com", None).unwrap(),
            "refresh".into(),
            account.into(),
        )
    }

    fn tokens(account: &str) -> microsoft::Tokens {
        microsoft::Tokens::new(
            microsoft::Config::new("11111111-2222-3333-4444-555555555555").unwrap(),
            "refresh".into(),
            account.into(),
        )
    }

    /// Google, Microsoft, Graph and the push server, all from one local server.
    fn server() -> Server {
        crate::testing::keychain_in_memory();
        Server::start(&[
            "oauth2.googleapis.com",
            "gmail.googleapis.com",
            "login.microsoftonline.com",
            "graph.microsoft.com",
            "push.nimbra.me",
        ])
    }

    fn google_token(scope: &str) -> Reply {
        Reply::json(
            200,
            &json!({"access_token": "g-access", "expires_in": 3600, "scope": scope}),
        )
    }

    fn ms_token() -> Reply {
        Reply::json(
            200,
            &json!({"access_token": "m-access", "expires_in": 3600}),
        )
    }

    fn later(days: i64) -> String {
        (chrono::Utc::now() + chrono::Duration::days(days))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    }

    fn calls<'a>(log: &'a [Asked], method: &str, path: &str) -> Vec<&'a Asked> {
        log.iter()
            .filter(|a| a.method == method && a.path.starts_with(path))
            .collect()
    }

    #[test]
    fn only_https_on_an_allowed_host_is_a_push_server() {
        assert!(server_url("https://push.nimbra.me").is_ok());
        assert!(server_url("https://push.nimbra.me/").is_ok());
        for refused in [
            "http://push.nimbra.me",
            "https://evil.example.com",
            "https://push.nimbra.me.evil.com",
            "https://push.nimbra.me:8443",
            "https://user:pw@push.nimbra.me",
            "https://push.nimbra.me/elsewhere",
            "https://push.nimbra.me/?x=1",
            "ftp://push.nimbra.me",
            "push.nimbra.me",
        ] {
            assert!(server_url(refused).is_err(), "{refused}");
            assert!(Device::new(refused, DEVICE, SECRET).is_err(), "{refused}");
        }
        // The device's id is a UUID v4 and its secret 32 bytes or more of base64url.
        assert!(Device::new(BASE, "6f1c2b8e-3d4a-1b5c-9d6e-7f8091a2b3c4", SECRET).is_err());
        assert!(Device::new(BASE, "not-a-uuid", SECRET).is_err());
        assert!(Device::new(BASE, DEVICE, "short").is_err());
        assert!(Device::new(BASE, DEVICE, &format!("{SECRET}+/")).is_err());
        // Exactly 43 characters (32 bytes), as the server takes it: not 44, not 64.
        assert!(Device::new(BASE, DEVICE, &format!("{SECRET}A")).is_err());
        assert!(Device::new(BASE, DEVICE, &"A".repeat(64)).is_err());
        assert!(Device::new(BASE, DEVICE, &gmail::random_token().unwrap()).is_ok());
        assert!(format!("{:?}", device()).find(SECRET).is_none());
    }

    #[test]
    fn the_formats_the_server_takes() {
        assert!(is_hint("a1") && is_hint("x.y-z~!") && is_hint(&"h".repeat(128)));
        assert!(!is_hint("") && !is_hint(&"h".repeat(129)) && !is_hint("me@example.com"));
        // No space, no `@`, nothing outside printable ASCII.
        assert!(!is_hint("x y") && !is_hint("tab\there") && !is_hint("é") && !is_hint("\x7f"));
        assert!(is_apns_token(&"ab".repeat(32)));
        assert!(!is_apns_token(&"a".repeat(65)) && !is_apns_token(&"zz".repeat(32)));
        assert!(is_fcm_token(&format!("{}:APA91b-_x", "a".repeat(32))));
        assert!(!is_fcm_token(&"a".repeat(31)) && !is_fcm_token(&"a".repeat(4097)));
        assert!(!is_fcm_token(&format!("{} ", "a".repeat(32))));
        assert!(!is_fcm_token(&format!("{}/=", "a".repeat(32))));
        assert!(is_client_state(&gmail::random_token().unwrap()));
        assert!(!is_client_state("short") && !is_client_state(&"a/".repeat(10)));
        let now = chrono::Utc::now().timestamp_millis();
        assert!(server_expiry(now - 1).is_err());
        assert_eq!(server_expiry(now + 1000).unwrap(), now + 1000);
        assert!(server_expiry(now + 2 * MOST_AHEAD_MS).unwrap() <= now + MOST_AHEAD_MS + 1000);
    }

    /// The push server's format checks, copied from `push/src/validate.ts` (keep them the
    /// same when that file changes): what the client sends, the server must take.
    mod server_regex {
        use regex::Regex;
        pub fn uuid_v4() -> Regex {
            Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
                .unwrap()
        }
        pub fn uuid_any() -> Regex {
            Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
                .unwrap()
        }
        pub fn apns_token() -> Regex {
            Regex::new(r"(?i)^(?:[0-9a-f]{2}){32,100}$").unwrap()
        }
        pub fn fcm_token() -> Regex {
            Regex::new(r"^[A-Za-z0-9_:-]{32,4096}$").unwrap()
        }
        // JS `[^\s@<>()",;:\\[\]]`: a class can't hold a bare `[` in Rust's syntax.
        pub fn email() -> Regex {
            Regex::new(
                r#"^[^\s@<>()",;:\\\[\]]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)+$"#,
            )
            .unwrap()
        }
        pub fn device_secret() -> Regex {
            Regex::new(r"^[A-Za-z0-9_-]{43}$").unwrap()
        }
        pub fn client_state() -> Regex {
            Regex::new(r"^[A-Za-z0-9_-]{16,128}$").unwrap()
        }
        pub fn hint() -> Regex {
            Regex::new(r"^[\x21-\x3f\x41-\x7e]{1,128}$").unwrap()
        }
    }

    #[test]
    fn the_client_checks_agree_with_the_servers_regexes() {
        let agree =
            |name: &str, regex: regex::Regex, ours: &dyn Fn(&str) -> bool, samples: &[String]| {
                for sample in samples {
                    assert_eq!(ours(sample), regex.is_match(sample), "{name}: {sample:?}");
                }
            };
        let s = |list: &[&str]| list.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        agree(
            "device id",
            server_regex::uuid_v4(),
            &is_device_id,
            &s(&[
                DEVICE,
                "6F1C2B8E-3D4A-4B5C-9D6E-7F8091A2B3C4",
                "6f1c2b8e-3d4a-1b5c-9d6e-7f8091a2b3c4",
                "6f1c2b8e-3d4a-4b5c-7d6e-7f8091a2b3c4",
                "6f1c2b8e3d4a4b5c9d6e7f8091a2b3c4",
                "6f1c2b8e-3d4a-4b5c-9d6e-7f8091a2b3c",
                "",
            ]),
        );
        agree(
            "subscription id",
            server_regex::uuid_any(),
            &is_uuid,
            &s(&[
                SUB,
                "7A3B1C2D-1111-1222-0333-944455556666",
                "s-1",
                "",
                "g7a3b1c2d-1111-4222-8333-94445555666",
            ]),
        );
        agree(
            "apns token",
            server_regex::apns_token(),
            &is_apns_token,
            &[
                "ab".repeat(32),
                "AB".repeat(100),
                "ab".repeat(101),
                "ab".repeat(31),
                "a".repeat(65),
                "zz".repeat(32),
            ],
        );
        agree(
            "fcm token",
            server_regex::fcm_token(),
            &is_fcm_token,
            &[
                "a".repeat(32),
                format!("{}:APA91b_-Z9", "x".repeat(140)),
                "a".repeat(4096),
                "a".repeat(4097),
                "a".repeat(31),
                format!("{}é", "a".repeat(32)),
                format!("{}.", "a".repeat(32)),
            ],
        );
        // The server also decodes the secret to 32 bytes: any 43 base64url characters do.
        agree(
            "device secret",
            server_regex::device_secret(),
            &is_device_secret,
            &[
                SECRET.to_string(),
                gmail::random_token().unwrap(),
                "_".repeat(43),
                "A".repeat(42),
                "A".repeat(44),
                format!("{}+", "A".repeat(42)),
                format!("{}=", "A".repeat(42)),
            ],
        );
        agree(
            "client state",
            server_regex::client_state(),
            &is_client_state,
            &[
                gmail::random_token().unwrap(),
                "a".repeat(16),
                "a".repeat(128),
                "a".repeat(15),
                "a".repeat(129),
                "a/".repeat(10),
            ],
        );
        let mut hints = s(&[
            "a1",
            "x.y-z~!",
            "?",
            "A",
            "x y",
            "me@example.com",
            "é",
            "\x7f",
            "tab\t",
            "",
        ]);
        hints.push("h".repeat(128));
        hints.push("h".repeat(129));
        hints.extend((0u8..=127).map(|b| char::from(b).to_string()));
        agree("hint", server_regex::hint(), &is_hint, &hints);
        let mut addresses = s(&[
            "ana@gmail.com",
            "Ana.Lima+x@Example.co.uk",
            "a@b.c",
            "a@b",
            "a@-b.com",
            "a@b-.com",
            "a@b..com",
            "a b@c.com",
            "a\"b@c.com",
            "a(b)@c.com",
            "@b.com",
            "a@b.com.",
            "ana@xn--bcher-kva.example",
        ]);
        addresses.push(format!("{}@b.com", "a".repeat(64)));
        addresses.push(format!("{}@b.com", "a".repeat(65)));
        addresses.push(format!("a@{}.com", "b".repeat(63)));
        addresses.push(format!("a@{}.com", "b".repeat(64)));
        addresses.push(format!("a@{}.com", "b".repeat(65)));
        let email = server_regex::email();
        for address in &addresses {
            // The server's own length guard, then its regex.
            let server = address.len() <= 254 && email.is_match(address);
            assert_eq!(is_server_address(address), server, "{address:?}");
            // What the client sends, the server takes.
            if mail::is_address(address) && is_server_address(address) {
                assert!(server, "{address:?}");
            }
        }
    }

    #[test]
    fn a_device_signs_its_calls_and_sends_nothing_through_a_redirect() {
        let server = server();
        let elsewhere = Server::start(&["evil.example.com"]);
        server.reply("push.nimbra.me/v1/devices", Reply::status(204));
        device()
            .register(
                &"AB".repeat(32),
                Environment::Sandbox,
                GmailMode::Background,
            )
            .unwrap();
        let asked = &server.log()[0];
        assert_eq!(asked.method, "POST");
        assert_eq!(asked.header("x-nimbra-device"), Some(DEVICE));
        assert_eq!(
            asked.header("authorization"),
            Some(format!("Bearer {SECRET}").as_str())
        );
        assert_eq!(
            asked.json(),
            json!({"apnsToken": "ab".repeat(32), "env": "sandbox", "gmailMode": "background"})
        );
        // A redirect is not followed: the secret and the body go nowhere else.
        server.reply(
            "push.nimbra.me/v1/devices",
            Reply {
                status: 307,
                headers: vec![(
                    "Location".into(),
                    "https://evil.example.com/v1/devices".into(),
                )],
                body: Vec::new(),
            },
        );
        assert!(
            device()
                .register(&"ab".repeat(32), Environment::Production, GmailMode::Alert)
                .is_err()
        );
        assert_eq!(elsewhere.requests(), 0);
        assert!(
            device()
                .register("nothex", Environment::Sandbox, GmailMode::Alert)
                .is_err()
        );
    }

    #[test]
    fn the_servers_refusals_say_what_to_do() {
        let server = server();
        let register = || {
            device().register(
                &"ab".repeat(32),
                Environment::Sandbox,
                GmailMode::Background,
            )
        };
        // 502: the server could not reach Google or Microsoft; 500: it failed itself. Both
        // are worth trying again later, and say which.
        server.reply("push.nimbra.me/v1/devices", Reply::status(502));
        let unreachable = register().unwrap_err();
        assert!(unreachable.is::<Offline>());
        assert!(format!("{unreachable:#}").contains("could not reach the provider"));
        server.reply("push.nimbra.me/v1/devices", Reply::status(500));
        let failed = register().unwrap_err();
        assert!(failed.is::<Offline>());
        assert!(format!("{failed:#}").contains("the push server failed (500)"));
        // 401: the device's key was refused: a new device id and secret are needed.
        server.reply("push.nimbra.me/v1/devices", Reply::status(401));
        assert!(register().unwrap_err().is::<DeviceRejected>());
        // 403: the proof failed, which trying again does not change.
        server.reply("push.nimbra.me/v1/devices", Reply::status(403));
        let proof = register().unwrap_err();
        assert!(proof.is::<ProofFailed>() && !proof.is::<Offline>());
        assert!(!proof.to_string().to_lowercase().contains("try again"));
        server.reply("push.nimbra.me/v1/devices", Reply::status(429));
        assert!(register().unwrap_err().is::<RateLimited>());
        server.reply("push.nimbra.me/v1/devices", Reply::status(404));
        assert!(register().unwrap_err().is::<UnknownDevice>());
        // Forgetting a device the server does not know is done.
        assert!(device().forget().is_ok());
        for status in [413, 400] {
            server.reply("push.nimbra.me/v1/devices", Reply::status(status));
            let error = register().unwrap_err();
            assert!(
                !error.is::<Offline>()
                    && !error.is::<UnknownDevice>()
                    && !error.is::<DeviceRejected>(),
                "{status}"
            );
            assert!(!error.to_string().contains(SECRET));
        }
    }

    /// Google's token endpoint: the sign-in's token (`g-access`, granted `EMAIL_GRANTED`),
    /// and for a refresh asking for the address alone, `downscoped`'s answer.
    fn google_tokens(server: &Server, downscoped: Reply) {
        let downscoped = std::sync::Mutex::new(Some(downscoped));
        server.handle(move |asked| {
            if asked.path != GOOGLE_TOKEN {
                return None;
            }
            if asked.form("scope").as_deref() == Some(gmail_email_scope()) {
                return downscoped.lock().unwrap().take();
            }
            Some(google_token(EMAIL_GRANTED))
        });
    }

    fn gmail_email_scope() -> &'static str {
        "https://www.googleapis.com/auth/userinfo.email"
    }

    #[test]
    fn gmail_push_watches_the_inbox_then_registers_the_address() {
        let server = server();
        google_tokens(
            &server,
            Reply::json(
                200,
                &json!({"access_token": "g-email", "expires_in": 3600,
                        "scope": gmail_email_scope()}),
            ),
        );
        let expiration = chrono::Utc::now().timestamp_millis() + 7 * 86_400_000;
        server.reply(
            "/gmail/v1/users/me/watch",
            Reply::json(
                200,
                &json!({"historyId": "4242", "expiration": expiration.to_string()}),
            ),
        );
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        let topic = "projects/777813382709/topics/gmail-push";
        let client = gmail_client("a1");
        let registration = enable_gmail(
            &device(),
            &client,
            "ana@gmail.com",
            topic,
            "h1",
            Folders::Inbox,
            None,
        )
        .unwrap();
        assert_eq!(
            registration,
            Registration {
                provider: Provider::Gmail,
                expires_at_ms: expiration,
                cursor: Some("4242".into()),
                subscription_id: None,
                folders: Folders::Inbox,
                folders_subscription_id: None,
            }
        );
        let log = server.log();
        let watch = calls(&log, "POST", "/gmail/v1/users/me/watch");
        assert_eq!(watch.len(), 1);
        assert_eq!(
            watch[0].json(),
            json!({"topicName": topic, "labelIds": ["INBOX"], "labelFilterBehavior": "include"})
        );
        assert_eq!(watch[0].header("authorization"), Some("Bearer g-access"));
        let registered = calls(&log, "POST", "/v1/accounts");
        assert_eq!(registered.len(), 1);
        assert_eq!(registered[0].host, "push.nimbra.me");
        assert_eq!(
            registered[0].json(),
            json!({"provider": "gmail", "email": "ana@gmail.com", "accessToken": "g-email",
                   "hint": "h1", "expiresAt": expiration})
        );
        // The push server got a token good only for the address: asked for by a refresh
        // with that one scope, never the one that reads mail.
        let downscoped: Vec<_> = calls(&log, "POST", GOOGLE_TOKEN)
            .into_iter()
            .filter(|a| a.form("scope").is_some())
            .collect();
        assert_eq!(downscoped.len(), 1);
        assert_eq!(
            downscoped[0].form("scope").as_deref(),
            Some(gmail_email_scope())
        );
        assert_eq!(
            downscoped[0].form("grant_type").as_deref(),
            Some("refresh_token")
        );
        // The token went to Google and the push server only.
        for asked in &log {
            assert!(
                [
                    "oauth2.googleapis.com",
                    "gmail.googleapis.com",
                    "push.nimbra.me"
                ]
                .contains(&asked.host.as_str()),
                "{}",
                asked.host
            );
        }
        // A hint that could be an address, or a topic that is not one, is refused.
        assert!(
            enable_gmail(
                &device(),
                &client,
                "ana@gmail.com",
                topic,
                "ana@gmail",
                Folders::Inbox,
                None
            )
            .is_err()
        );
        assert!(
            enable_gmail(
                &device(),
                &client,
                "ana@gmail.com",
                "gmail-push",
                "h1",
                Folders::Inbox,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn a_refused_downscoped_token_falls_back_to_the_sign_ins_own() {
        let server = server();
        google_tokens(
            &server,
            Reply::json(400, &json!({"error": "invalid_scope"})),
        );
        let expiration = chrono::Utc::now().timestamp_millis() + 7 * 86_400_000;
        server.reply(
            "/gmail/v1/users/me/watch",
            Reply::json(
                200,
                &json!({"historyId": "1", "expiration": expiration.to_string()}),
            ),
        );
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        let topic = "projects/p/topics/gmail-push";
        enable_gmail(
            &device(),
            &gmail_client("a5"),
            "ana@gmail.com",
            topic,
            "h1",
            Folders::Inbox,
            None,
        )
        .unwrap();
        let registered = calls(&server.log(), "POST", "/v1/accounts")[0].json();
        assert_eq!(registered["accessToken"], "g-access");
    }

    #[test]
    fn re_enabling_gmail_forgets_the_old_registration_at_the_server_first() {
        let server = server();
        server.reply(GOOGLE_TOKEN, google_token(EMAIL_GRANTED));
        let expiration = chrono::Utc::now().timestamp_millis() + 7 * 86_400_000;
        server.reply(
            "/gmail/v1/users/me/watch",
            Reply::json(
                200,
                &json!({"historyId": "1", "expiration": expiration.to_string()}),
            ),
        );
        server.handle(|asked| {
            (asked.path == "/v1/accounts" && asked.method == "DELETE")
                .then(|| Reply::json(200, &json!({"remaining": 0})))
        });
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        let client = gmail_client("a6");
        let topic = "projects/p/topics/gmail-push";
        let old = enable_gmail(
            &device(),
            &client,
            "ana@gmail.com",
            topic,
            "h1",
            Folders::Inbox,
            None,
        )
        .unwrap();
        enable_gmail(
            &device(),
            &client,
            "ana@gmail.com",
            topic,
            "h2",
            Folders::Inbox,
            Some(&old),
        )
        .unwrap();
        let log = server.log();
        let order: Vec<(&str, &str)> = log
            .iter()
            .filter(|a| a.host != "oauth2.googleapis.com")
            .map(|a| (a.method.as_str(), a.path.as_str()))
            .collect();
        assert_eq!(
            order[2..],
            [
                ("DELETE", "/v1/accounts"),
                ("POST", "/gmail/v1/users/me/watch"),
                ("POST", "/v1/accounts"),
            ],
            "forgotten at the server, the watch made again (never stopped), registered"
        );
    }

    #[test]
    fn a_gmail_sign_in_without_the_address_needs_signing_in_again_before_any_watch() {
        let server = server();
        server.reply(
            GOOGLE_TOKEN,
            google_token("https://www.googleapis.com/auth/gmail.modify"),
        );
        let error = enable_gmail(
            &device(),
            &gmail_client("a2"),
            "ana@gmail.com",
            "projects/p/topics/gmail-push",
            "h1",
            Folders::Inbox,
            None,
        )
        .unwrap_err();
        assert!(error.is::<NeedsSignIn>());
        assert!(calls(&server.log(), "POST", "/gmail/v1/users/me/watch").is_empty());
        assert!(calls(&server.log(), "POST", "/v1/accounts").is_empty());
    }

    #[test]
    fn gmail_stops_watching_only_when_no_device_is_left() {
        let server = server();
        server.reply(GOOGLE_TOKEN, google_token(EMAIL_GRANTED));
        server.reply("/gmail/v1/users/me/stop", Reply::status(204));
        let client = gmail_client("a3");
        server.reply(
            "push.nimbra.me/v1/accounts",
            Reply::json(200, &json!({"remaining": 1})),
        );
        disable_gmail(&device(), Some(&client), "ana@gmail.com").unwrap();
        assert!(calls(&server.log(), "POST", "/gmail/v1/users/me/stop").is_empty());
        let removed = calls(&server.log(), "DELETE", "/v1/accounts")[0].json();
        assert_eq!(
            removed,
            json!({"provider": "gmail", "email": "ana@gmail.com"})
        );
        server.reply(
            "push.nimbra.me/v1/accounts",
            Reply::json(200, &json!({"remaining": 0})),
        );
        disable_gmail(&device(), Some(&client), "ana@gmail.com").unwrap();
        assert_eq!(
            calls(&server.log(), "POST", "/gmail/v1/users/me/stop").len(),
            1
        );
        // Without the account's connection the server's side is still done.
        disable_gmail(&device(), None, "ana@gmail.com").unwrap();
        assert_eq!(calls(&server.log(), "DELETE", "/v1/accounts").len(), 3);
    }

    /// Graph answering subscriptions with `id`, granted until `days` from now.
    fn graph_subscriptions(server: &Server, id: &'static str, days: i64) {
        server.handle(move |asked| {
            let subscription = json!({"id": id, "expirationDateTime": later(days)});
            match (asked.method.as_str(), asked.path.as_str()) {
                ("POST", "/v1.0/subscriptions") => Some(Reply::json(201, &subscription)),
                ("PATCH", path) if path == format!("/v1.0/subscriptions/{id}") => {
                    Some(Reply::json(200, &subscription))
                }
                ("PATCH", _) => Some(Reply::status(404)),
                ("DELETE", path) if path.starts_with("/v1.0/subscriptions/") => {
                    Some(Reply::status(204))
                }
                _ => None,
            }
        });
    }

    const SUB: &str = "7a3b1c2d-1111-4222-8333-944455556666";

    impl Registration {
        fn with_end(self, expires_at_ms: i64) -> Self {
            Registration {
                expires_at_ms,
                ..self
            }
        }
    }

    /// A Graph registration the app kept, of the inbox subscription `id` alone.
    fn kept(id: &str) -> Registration {
        Registration {
            provider: Provider::Graph,
            expires_at_ms: 0,
            cursor: None,
            subscription_id: Some(id.into()),
            folders: Folders::Inbox,
            folders_subscription_id: None,
        }
    }

    #[test]
    fn graph_push_subscribes_to_the_inbox_with_a_kept_random_client_state() {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        graph_subscriptions(&server, SUB, 7);
        let tokens = tokens("b1");
        let registration =
            enable_graph(&device(), &tokens, "b1", "h2", Folders::Inbox, None).unwrap();
        assert_eq!(registration.provider, Provider::Graph);
        assert_eq!(registration.subscription_id.as_deref(), Some(SUB));
        let now = chrono::Utc::now().timestamp_millis();
        assert!((registration.expires_at_ms - now - 7 * 86_400_000).abs() < 5_000);
        let log = server.log();
        let token = calls(&log, "POST", MS_TOKEN)[0];
        assert_eq!(
            token.form("scope").as_deref(),
            Some("https://graph.microsoft.com/Mail.Read")
        );
        let subscribed = calls(&log, "POST", "/v1.0/subscriptions")[0].json();
        assert_eq!(subscribed["changeType"], "created");
        assert_eq!(subscribed["resource"], "me/mailFolders('inbox')/messages");
        assert_eq!(
            subscribed["notificationUrl"],
            "https://push.nimbra.me/v1/graph"
        );
        assert_eq!(
            subscribed["lifecycleNotificationUrl"],
            "https://push.nimbra.me/v1/graph/lifecycle"
        );
        let asked_until = graph_ms(subscribed["expirationDateTime"].as_str().unwrap()) - now;
        assert!(asked_until > 6 * 86_400_000 && asked_until <= 7 * 86_400_000);
        let state = subscribed["clientState"].as_str().unwrap().to_string();
        assert!(state.len() >= 43, "32 random bytes or more");
        assert_eq!(
            stored_state("b1", SUB).unwrap().as_deref(),
            Some(state.as_str())
        );
        let registered = calls(&log, "POST", "/v1/accounts")[0].json();
        assert_eq!(
            registered,
            json!({"provider": "graph", "subscriptionId": SUB, "clientState": state,
                   "accessToken": "m-access", "hint": "h2",
                   "expiresAt": registration.expires_at_ms})
        );
        // A second subscription has another client state.
        enable_graph(&device(), &tokens, "b1", "h2", Folders::Inbox, None).unwrap();
        let again = calls(&server.log(), "POST", "/v1.0/subscriptions")[1].json();
        assert_ne!(again["clientState"].as_str().unwrap(), state);
    }

    fn graph_ms(time: &str) -> i64 {
        chrono::DateTime::parse_from_rfc3339(time)
            .unwrap()
            .timestamp_millis()
    }

    #[test]
    fn a_subscription_the_server_refuses_is_taken_back() {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        server.reply("push.nimbra.me/v1/accounts", Reply::status(403));
        graph_subscriptions(&server, SUB, 3);
        assert!(enable_graph(&device(), &tokens("b2"), "b2", "h", Folders::Inbox, None).is_err());
        assert_eq!(
            calls(&server.log(), "DELETE", "/v1.0/subscriptions/").len(),
            1
        );
        // Its client state was never kept: subscribe and register did not both succeed.
        assert!(stored_states("b2").unwrap().is_empty());
        // Nor when Graph refuses the subscription.
        server.handle(|asked| {
            (asked.method == "POST" && asked.path == "/v1.0/subscriptions")
                .then(|| Reply::json(400, &json!({"error": {"code": "InvalidRequest"}})))
        });
        assert!(enable_graph(&device(), &tokens("b2"), "b2", "h", Folders::Inbox, None).is_err());
        assert!(stored_states("b2").unwrap().is_empty());
    }

    #[test]
    fn graph_push_is_renewed_in_place_or_made_anew_and_disabled_everywhere() {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        graph_subscriptions(&server, SUB, 3);
        let tokens = tokens("b3");
        enable_graph(&device(), &tokens, "b3", "h3", Folders::Inbox, None).unwrap();
        let state = stored_state("b3", SUB).unwrap().unwrap();
        // Renewed in place: PATCH with a new expiry, and the server told the granted one.
        let renewed =
            renew_graph(&device(), &tokens, "b3", "h3", Folders::Inbox, &kept(SUB)).unwrap();
        assert_eq!(renewed.subscription_id.as_deref(), Some(SUB));
        let log = server.log();
        let patch = calls(&log, "PATCH", "/v1.0/subscriptions/")[0];
        assert_eq!(patch.path, format!("/v1.0/subscriptions/{SUB}"));
        assert!(patch.json()["expirationDateTime"].is_string());
        let registered = calls(&log, "POST", "/v1/accounts")[1].json();
        assert_eq!(registered["clientState"].as_str(), Some(state.as_str()));
        assert_eq!(registered["expiresAt"], renewed.expires_at_ms);
        // Gone at Graph: subscribed again.
        let gone = "0a3b1c2d-1111-4222-8333-944455556666";
        renew_graph(&device(), &tokens, "b3", "h3", Folders::Inbox, &kept(gone)).unwrap();
        assert_eq!(calls(&server.log(), "POST", "/v1.0/subscriptions").len(), 2);
        // Disabled: the server forgets it, Graph ends it, and its key is forgotten.
        server.reply(
            "push.nimbra.me/v1/accounts",
            Reply::json(200, &json!({"remaining": 0})),
        );
        disable_graph(&device(), Some(&tokens), "b3", SUB).unwrap();
        let log = server.log();
        assert_eq!(
            calls(&log, "DELETE", "/v1/accounts").last().unwrap().json(),
            json!({"provider": "graph", "subscriptionId": SUB})
        );
        assert_eq!(
            calls(&log, "DELETE", "/v1.0/subscriptions/")
                .last()
                .unwrap()
                .path,
            format!("/v1.0/subscriptions/{SUB}")
        );
        assert!(stored_states("b3").unwrap().is_empty());
    }

    /// Graph handing out a new subscription id at each POST (`ids` in turn), renewing any
    /// of them, and ending any.
    fn graph_new_subscriptions(server: &Server, ids: &'static [&'static str]) {
        let next = std::sync::atomic::AtomicUsize::new(0);
        server.handle(move |asked| {
            let path = asked.path.as_str();
            let answer = |id: &str| json!({"id": id, "expirationDateTime": later(6)});
            match asked.method.as_str() {
                "POST" if path == "/v1.0/subscriptions" => {
                    let at = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Some(Reply::json(201, &answer(ids[at])))
                }
                "PATCH" => {
                    let id = path.strip_prefix("/v1.0/subscriptions/")?;
                    Some(Reply::json(200, &answer(id)))
                }
                "DELETE" if path.starts_with("/v1.0/subscriptions/") => Some(Reply::status(204)),
                "DELETE" if path == "/v1/accounts" => {
                    Some(Reply::json(200, &json!({"remaining": 0})))
                }
                _ => None,
            }
        });
    }

    const SUB2: &str = "8b3b1c2d-1111-4222-8333-944455556666";

    #[test]
    fn re_enabling_graph_ends_the_old_subscription_everywhere_first() {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        graph_new_subscriptions(&server, &[SUB, SUB2]);
        let tokens = tokens("b5");
        let old = enable_graph(&device(), &tokens, "b5", "h", Folders::Inbox, None).unwrap();
        let again =
            enable_graph(&device(), &tokens, "b5", "h", Folders::Inbox, Some(&old)).unwrap();
        assert_eq!(again.subscription_id.as_deref(), Some(SUB2));
        let log = server.log();
        // The old one is gone at the server and at Graph before the new one is made.
        let order: Vec<(&str, &str)> = log
            .iter()
            .filter(|a| a.host != "login.microsoftonline.com")
            .map(|a| (a.method.as_str(), a.path.as_str()))
            .collect();
        let sub_path = format!("/v1.0/subscriptions/{SUB}");
        assert_eq!(
            order[2..],
            [
                ("DELETE", "/v1/accounts"),
                ("DELETE", sub_path.as_str()),
                ("POST", "/v1.0/subscriptions"),
                ("POST", "/v1/accounts"),
            ]
        );
        assert_eq!(
            calls(&log, "DELETE", "/v1/accounts")[0].json(),
            json!({"provider": "graph", "subscriptionId": SUB})
        );
        // Only the live subscription's client state is kept.
        let states = stored_states("b5").unwrap();
        assert_eq!(states.keys().collect::<Vec<_>>(), [SUB2]);
        // Removing the account forgets them all.
        forget_secrets("b5");
        assert!(stored_states("b5").unwrap().is_empty());
    }

    #[test]
    fn a_renewal_uses_the_client_state_of_the_subscription_it_renews() {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        graph_new_subscriptions(&server, &[SUB, SUB2]);
        let tokens = tokens("b6");
        enable_graph(&device(), &tokens, "b6", "h", Folders::Inbox, None).unwrap();
        let first = stored_state("b6", SUB).unwrap().unwrap();
        // A second subscription (another enable, without the first's registration):
        // each keeps its own state.
        enable_graph(&device(), &tokens, "b6", "h", Folders::Inbox, None).unwrap();
        let second = stored_state("b6", SUB2).unwrap().unwrap();
        assert_ne!(first, second);
        assert_eq!(
            stored_state("b6", SUB).unwrap().as_deref(),
            Some(first.as_str())
        );
        // Renewing the first tells the server the first's state, not the newest one.
        renew_graph(&device(), &tokens, "b6", "h", Folders::Inbox, &kept(SUB)).unwrap();
        let registered = calls(&server.log(), "POST", "/v1/accounts")
            .last()
            .unwrap()
            .json();
        assert_eq!(registered["subscriptionId"], SUB);
        assert_eq!(registered["clientState"].as_str(), Some(first.as_str()));
        // A renewal the server refuses leaves the subscription's state as it was.
        server.reply("push.nimbra.me/v1/accounts", Reply::status(403));
        assert!(renew_graph(&device(), &tokens, "b6", "h", Folders::Inbox, &kept(SUB2)).is_err());
        assert_eq!(
            stored_state("b6", SUB2).unwrap().as_deref(),
            Some(second.as_str())
        );
    }

    /// Gmail answering each watch with `history` ids in turn, and the push server each
    /// Gmail registration with `reply`.
    fn gmail_watches(server: &Server, history: &'static [&'static str], reply: Reply) {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let reply = std::sync::Mutex::new(reply);
        server.handle(
            move |asked| match (asked.method.as_str(), asked.path.as_str()) {
                ("POST", "/gmail/v1/users/me/watch") => {
                    let at = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let expiration = chrono::Utc::now().timestamp_millis() + 7 * 86_400_000;
                    Some(Reply::json(
                        200,
                        &json!({"historyId": history[at], "expiration": expiration.to_string()}),
                    ))
                }
                ("POST", "/v1/accounts") => {
                    let reply = reply.lock().unwrap();
                    Some(Reply {
                        status: reply.status,
                        headers: reply.headers.clone(),
                        body: reply.body.clone(),
                    })
                }
                _ => None,
            },
        );
    }

    const INBOX_WATCH: &[&str] = &["INBOX"];
    const ALL_WATCH: &[&str] = &["SENT", "DRAFT", "SPAM", "TRASH"];

    /// The label ids and behaviour of each watch asked for, in order.
    fn watched(server: &Server) -> Vec<(Vec<String>, String)> {
        calls(&server.log(), "POST", "/gmail/v1/users/me/watch")
            .iter()
            .map(|asked| {
                let body = asked.json();
                let labels = body["labelIds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|l| l.as_str().unwrap().to_string())
                    .collect();
                (labels, body["labelFilterBehavior"].as_str().unwrap().into())
            })
            .collect()
    }

    fn watch_of(labels: &[&str], behaviour: &str) -> (Vec<String>, String) {
        (
            labels.iter().map(|l| l.to_string()).collect(),
            behaviour.into(),
        )
    }

    #[test]
    fn gmail_push_for_every_folder_watches_all_but_sent_drafts_spam_and_trash() {
        let server = server();
        server.reply(GOOGLE_TOKEN, google_token(EMAIL_GRANTED));
        gmail_watches(&server, &["10"], Reply::json(200, &json!({"watch": "all"})));
        let topic = "projects/p/topics/gmail-push";
        let registration = enable_gmail(
            &device(),
            &gmail_client("a7"),
            "ana@gmail.com",
            topic,
            "h1",
            Folders::All,
            None,
        )
        .unwrap();
        assert_eq!(registration.folders, Folders::All);
        assert_eq!(registration.cursor.as_deref(), Some("10"));
        assert_eq!(watched(&server), [watch_of(ALL_WATCH, "exclude")]);
        let registered = calls(&server.log(), "POST", "/v1/accounts")[0].json();
        assert_eq!(registered["folders"], "all");
        assert_eq!(
            calls(&server.log(), "POST", "/gmail/v1/users/me/watch")[0].json()["topicName"],
            topic
        );
    }

    #[test]
    fn the_gmail_watch_is_made_for_what_the_server_answers() {
        // Inbox asked, but another device wants every folder: the watch covers them all.
        let server = server();
        server.reply(GOOGLE_TOKEN, google_token(EMAIL_GRANTED));
        gmail_watches(
            &server,
            &["10", "11"],
            Reply::json(200, &json!({"watch": "all"})),
        );
        let topic = "projects/p/topics/gmail-push";
        let client = gmail_client("a8");
        let registration = enable_gmail(
            &device(),
            &client,
            "ana@gmail.com",
            topic,
            "h1",
            Folders::Inbox,
            None,
        )
        .unwrap();
        assert_eq!(registration.folders, Folders::All);
        assert_eq!(registration.cursor.as_deref(), Some("11"));
        assert_eq!(
            watched(&server),
            [
                watch_of(INBOX_WATCH, "include"),
                watch_of(ALL_WATCH, "exclude")
            ]
        );
        // The inbox asked for has no `folders` (the server's default).
        let registered = calls(&server.log(), "POST", "/v1/accounts")[0].json();
        assert!(registered.get("folders").is_none());

        // Every folder asked, from an older server that answers 204: the inbox.
        let server = self::server();
        server.reply(GOOGLE_TOKEN, google_token(EMAIL_GRANTED));
        gmail_watches(&server, &["20", "21"], Reply::status(204));
        let registration = enable_gmail(
            &device(),
            &client,
            "ana@gmail.com",
            topic,
            "h1",
            Folders::All,
            None,
        )
        .unwrap();
        assert_eq!(registration.folders, Folders::Inbox);
        assert_eq!(
            watched(&server),
            [
                watch_of(ALL_WATCH, "exclude"),
                watch_of(INBOX_WATCH, "include")
            ]
        );
    }

    #[test]
    fn what_the_server_answers_a_gmail_registration_is_read_leniently() {
        assert_eq!(gmail_watch(""), Folders::Inbox);
        assert_eq!(gmail_watch("{\"watch\":\"inbox\"}"), Folders::Inbox);
        assert_eq!(gmail_watch("{\"watch\":\"all\"}"), Folders::All);
        assert_eq!(gmail_watch("{\"watch\":\"else\"}"), Folders::Inbox);
        assert_eq!(gmail_watch("not json"), Folders::Inbox);
    }

    const SUB3: &str = "9c3b1c2d-1111-4222-8333-944455556666";

    /// What each subscription asked of Graph watched, in order.
    fn subscribed_resources(server: &Server) -> Vec<String> {
        calls(&server.log(), "POST", "/v1.0/subscriptions")
            .iter()
            .map(|a| a.json()["resource"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn graph_push_for_every_folder_adds_a_subscription_to_the_whole_mailbox() {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        graph_new_subscriptions(&server, &[SUB, SUB2]);
        let tokens = tokens("b7");
        let registration =
            enable_graph(&device(), &tokens, "b7", "h7", Folders::All, None).unwrap();
        assert_eq!(registration.subscription_id.as_deref(), Some(SUB));
        assert_eq!(registration.folders_subscription_id.as_deref(), Some(SUB2));
        assert_eq!(registration.folders, Folders::All);
        assert_eq!(
            subscribed_resources(&server),
            [
                "me/mailFolders('inbox')/messages",
                "me/messages?$filter=isRead eq false"
            ]
        );
        let log = server.log();
        let registered = calls(&log, "POST", "/v1/accounts");
        assert_eq!(registered.len(), 2);
        assert!(registered[0].json().get("folders").is_none());
        let every = registered[1].json();
        assert_eq!(every["subscriptionId"], SUB2);
        assert_eq!(every["folders"], "all");
        assert_eq!(every["hint"], "h7");
        // Each with its own client state, both kept.
        let states = stored_states("b7").unwrap();
        assert_eq!(states.len(), 2);
        assert_ne!(states[SUB], states[SUB2]);
        assert_eq!(every["clientState"].as_str(), Some(states[SUB2].as_str()));
    }

    #[test]
    fn graph_refusing_the_unread_filter_subscribes_to_every_new_message() {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        let next = std::sync::atomic::AtomicUsize::new(0);
        server.handle(move |asked| {
            if asked.method != "POST" || asked.path != "/v1.0/subscriptions" {
                return None;
            }
            if asked.json()["resource"]
                .as_str()
                .unwrap()
                .contains("$filter")
            {
                return Some(Reply::json(
                    400,
                    &json!({"error": {"code": "ExtensionError"}}),
                ));
            }
            let id = [SUB, SUB2][next.fetch_add(1, std::sync::atomic::Ordering::SeqCst)];
            Some(Reply::json(
                201,
                &json!({"id": id, "expirationDateTime": later(6)}),
            ))
        });
        let registration =
            enable_graph(&device(), &tokens("b8"), "b8", "h", Folders::All, None).unwrap();
        assert_eq!(registration.folders_subscription_id.as_deref(), Some(SUB2));
        assert_eq!(
            subscribed_resources(&server),
            [
                "me/mailFolders('inbox')/messages",
                // Asked for as long as Graph allows, then for less, then without the filter.
                "me/messages?$filter=isRead eq false",
                "me/messages?$filter=isRead eq false",
                "me/messages"
            ]
        );
    }

    #[test]
    fn an_all_folders_subscription_that_fails_leaves_the_inbox_push_standing() {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        let next = std::sync::atomic::AtomicUsize::new(0);
        server.handle(
            move |asked| match (asked.method.as_str(), asked.path.as_str()) {
                ("POST", "/v1.0/subscriptions") => {
                    let id = [SUB, SUB2][next.fetch_add(1, std::sync::atomic::Ordering::SeqCst)];
                    Some(Reply::json(
                        201,
                        &json!({"id": id, "expirationDateTime": later(6)}),
                    ))
                }
                ("DELETE", path) if path.starts_with("/v1.0/subscriptions/") => {
                    Some(Reply::status(204))
                }
                // The server refuses the all-folders one's proof.
                ("POST", "/v1/accounts") if asked.json().get("folders").is_some() => {
                    Some(Reply::status(403))
                }
                ("POST", "/v1/accounts") => Some(Reply::status(204)),
                ("DELETE", "/v1/accounts") => Some(Reply::json(200, &json!({"remaining": 0}))),
                _ => None,
            },
        );
        let registration =
            enable_graph(&device(), &tokens("b9"), "b9", "h", Folders::All, None).unwrap();
        assert_eq!(registration.subscription_id.as_deref(), Some(SUB));
        assert_eq!(registration.folders, Folders::Inbox);
        assert_eq!(registration.folders_subscription_id, None);
        // The refused one is ended at Graph, and its state never kept.
        let ended: Vec<String> = calls(&server.log(), "DELETE", "/v1.0/subscriptions/")
            .iter()
            .map(|a| a.path.clone())
            .collect();
        assert_eq!(ended, [format!("/v1.0/subscriptions/{SUB2}")]);
        let states = stored_states("b9").unwrap();
        assert_eq!(states.keys().collect::<Vec<_>>(), [SUB]);
    }

    #[test]
    fn renewing_graph_adds_renews_or_ends_the_all_folders_subscription() {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        graph_new_subscriptions(&server, &[SUB, SUB2, SUB3]);
        let tokens = tokens("ba");
        let inbox = enable_graph(&device(), &tokens, "ba", "h", Folders::Inbox, None).unwrap();
        assert_eq!(inbox.folders, Folders::Inbox);

        // Every folder turned on: the inbox one renewed, the other made.
        let all = renew_graph(&device(), &tokens, "ba", "h", Folders::All, &inbox).unwrap();
        assert_eq!(all.subscription_id.as_deref(), Some(SUB));
        assert_eq!(all.folders_subscription_id.as_deref(), Some(SUB2));
        assert_eq!(all.folders, Folders::All);
        assert_eq!(calls(&server.log(), "POST", "/v1.0/subscriptions").len(), 2);

        // Renewed: both in place, each told to the server with its own state.
        let before = server.log().len();
        let renewed = renew_graph(&device(), &tokens, "ba", "h", Folders::All, &all).unwrap();
        assert_eq!(renewed, all.clone().with_end(renewed.expires_at_ms));
        let log = server.log();
        let patched: Vec<&str> = log[before..]
            .iter()
            .filter(|a| a.method == "PATCH")
            .map(|a| a.path.as_str())
            .collect();
        assert_eq!(
            patched,
            [
                format!("/v1.0/subscriptions/{SUB}"),
                format!("/v1.0/subscriptions/{SUB2}")
            ]
        );
        let told: Vec<serde_json::Value> = log[before..]
            .iter()
            .filter(|a| a.method == "POST" && a.path == "/v1/accounts")
            .map(|a| a.json())
            .collect();
        let states = stored_states("ba").unwrap();
        assert_eq!(told[1]["subscriptionId"], SUB2);
        assert_eq!(told[1]["folders"], "all");
        assert_eq!(told[1]["clientState"].as_str(), Some(states[SUB2].as_str()));
        assert!(told[0].get("folders").is_none());

        // The all-folders one gone at Graph: made anew alone.
        let gone = Registration {
            folders_subscription_id: Some("0a3b1c2d-1111-4222-8333-944455556666".into()),
            ..renewed.clone()
        };
        let anew = renew_graph(&device(), &tokens, "ba", "h", Folders::All, &gone).unwrap();
        assert_eq!(anew.subscription_id.as_deref(), Some(SUB));
        assert_eq!(anew.folders_subscription_id.as_deref(), Some(SUB3));

        // Back to the inbox: the all-folders one is forgotten at the server, then ended.
        let before = server.log().len();
        let back = renew_graph(&device(), &tokens, "ba", "h", Folders::Inbox, &anew).unwrap();
        assert_eq!(back.folders, Folders::Inbox);
        assert_eq!(back.folders_subscription_id, None);
        let log = server.log();
        let removed = calls(&log[before..], "DELETE", "/v1/accounts");
        assert_eq!(removed.len(), 1);
        assert_eq!(
            removed[0].json(),
            json!({"provider": "graph", "subscriptionId": SUB3})
        );
        assert_eq!(
            calls(&log[before..], "DELETE", "/v1.0/subscriptions/")[0].path,
            format!("/v1.0/subscriptions/{SUB3}")
        );
        let states = stored_states("ba").unwrap();
        assert!(states.contains_key(SUB) && !states.contains_key(SUB3));
    }

    #[test]
    fn an_all_folders_subscription_graph_cannot_renew_for_now_is_kept_as_it_was() {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        graph_new_subscriptions(&server, &[SUB, SUB2]);
        let tokens = tokens("bc");
        let all = enable_graph(&device(), &tokens, "bc", "h", Folders::All, None).unwrap();
        let kept = all
            .clone()
            .with_end(chrono::Utc::now().timestamp_millis() + 3_600_000);
        server.handle(|asked| match (asked.method.as_str(), asked.path.as_str()) {
            ("PATCH", path) if path.ends_with(SUB2) => Some(Reply::status(500)),
            ("PATCH", path) => {
                let id = path.strip_prefix("/v1.0/subscriptions/")?;
                Some(Reply::json(
                    200,
                    &json!({"id": id, "expirationDateTime": later(6)}),
                ))
            }
            _ => None,
        });
        let renewed = renew_graph(&device(), &tokens, "bc", "h", Folders::All, &kept).unwrap();
        assert_eq!(renewed.folders_subscription_id.as_deref(), Some(SUB2));
        assert_eq!(renewed.folders, Folders::All);
        // Its old end stands, so it is renewed again by then.
        assert_eq!(renewed.expires_at_ms, kept.expires_at_ms);
        assert!(calls(&server.log(), "DELETE", "/v1.0/subscriptions/").is_empty());
        assert!(stored_states("bc").unwrap().contains_key(SUB2));
    }

    #[test]
    fn re_enabling_graph_ends_both_old_subscriptions() {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        server.reply("push.nimbra.me/v1/accounts", Reply::status(204));
        graph_new_subscriptions(&server, &[SUB, SUB2, SUB3]);
        let tokens = tokens("bb");
        let old = enable_graph(&device(), &tokens, "bb", "h", Folders::All, None).unwrap();
        let again =
            enable_graph(&device(), &tokens, "bb", "h", Folders::Inbox, Some(&old)).unwrap();
        assert_eq!(again.subscription_id.as_deref(), Some(SUB3));
        let removed: Vec<serde_json::Value> = calls(&server.log(), "DELETE", "/v1/accounts")
            .iter()
            .map(|a| a.json()["subscriptionId"].clone())
            .collect();
        assert_eq!(removed, [json!(SUB), json!(SUB2)]);
        assert_eq!(
            stored_states("bb").unwrap().keys().collect::<Vec<_>>(),
            [SUB3]
        );
    }

    #[test]
    fn a_sign_in_that_may_not_read_mail_in_graph_needs_signing_in_again() {
        let server = server();
        server.reply(
            MS_TOKEN,
            Reply::json(400, &json!({"error": "consent_required"})),
        );
        let error =
            enable_graph(&device(), &tokens("b4"), "b4", "h", Folders::Inbox, None).unwrap_err();
        assert!(error.is::<NeedsSignIn>(), "{error:#}");
        assert!(calls(&server.log(), "POST", "/v1.0/subscriptions").is_empty());
        assert!(calls(&server.log(), "POST", "/v1/accounts").is_empty());
    }

    // ------------------------------------------------------------------ peeking

    fn metadata(id: &str, from: &str, labels: &[&str]) -> serde_json::Value {
        json!({"id": id, "messages": [{
            "id": format!("m{id}"), "threadId": id, "snippet": "See you  at\n noon",
            "labelIds": labels, "internalDate": "1764590400000",
            "payload": {"headers": [
                {"name": "From", "value": from},
                {"name": "Subject", "value": format!("About {id}")},
            ]},
        }]})
    }

    #[test]
    fn a_gmail_peek_names_new_mail_skipping_blocked_and_read_and_touches_no_file() {
        let server = server();
        server.reply(GOOGLE_TOKEN, google_token(EMAIL_GRANTED));
        let added = |id: &str| {
            json!({"messagesAdded": [{"message": {"threadId": id,
                "labelIds": ["INBOX", "UNREAD"]}}]})
        };
        server.handle(move |asked| {
            let path = asked.path.as_str();
            if path.starts_with("/gmail/v1/users/me/history?") {
                assert!(path.contains("startHistoryId=100"));
                return Some(Reply::json(
                    200,
                    &json!({"history": [added("t1"), added("t2"), added("t3"), added("t2"),
                                        added("t4"), added("t2")],
                            "historyId": "120"}),
                ));
            }
            if path.starts_with("/gmail/v1/users/me/labels") {
                return Some(Reply::json(200, &json!({"labels": []})));
            }
            let thread = path.strip_prefix("/gmail/v1/users/me/threads/")?;
            let id = thread.split('?').next()?;
            Some(Reply::json(
                200,
                &match id {
                    "t1" => metadata("t1", "Spam <spam@example.com>", &["INBOX", "UNREAD"]),
                    "t2" => metadata("t2", "Ana Lima <ana@example.com>", &["INBOX", "UNREAD"]),
                    // Read on another device meanwhile.
                    "t3" => metadata("t3", "Ben <ben@example.com>", &["INBOX"]),
                    _ => metadata(id, "Cy <cy@example.com>", &["INBOX", "UNREAD"]),
                },
            ))
        });
        let files = crate::paths::looked_up();
        let client = gmail_client("c1").with_deadline(Instant::now() + Duration::from_secs(20));
        let news = peek_gmail(&client, "100", &[" SPAM@example.com".into()]).unwrap();
        assert_eq!(crate::paths::looked_up(), files, "no file is looked for");
        assert_eq!(news.cursor.as_deref(), Some("120"));
        assert!(!news.expired);
        assert_eq!(news.more, 0);
        let named: Vec<(&str, &str, &str)> = news
            .items
            .iter()
            .map(|i| (i.thread_id.as_str(), i.sender.as_str(), i.snippet.as_str()))
            .collect();
        assert_eq!(
            named,
            [
                ("t2", "Ana Lima", "See you at noon"),
                ("t4", "Cy", "See you at noon")
            ]
        );
        assert_eq!(news.items[0].sender_address, "ana@example.com");
        assert_eq!(news.items[0].subject, "About t2");
        // A long snippet is cut, and says so.
        let long = snippet(&"word ".repeat(100));
        assert!(long.chars().count() <= SNIPPET + 1 && long.ends_with('…'));
    }

    #[test]
    fn a_gmail_peek_names_no_thread_in_the_blocked_label_nor_from_a_blocked_sender() {
        let server = server();
        server.reply(GOOGLE_TOKEN, google_token(EMAIL_GRANTED));
        let added = |id: &str| {
            json!({"messagesAdded": [{"message": {"threadId": id,
                "labelIds": ["INBOX", "UNREAD"]}}]})
        };
        server.handle(move |asked| {
            let path = asked.path.as_str();
            if path.starts_with("/gmail/v1/users/me/history?") {
                return Some(Reply::json(
                    200,
                    &json!({"history": [added("t1"), added("t2"), added("t3")],
                            "historyId": "130"}),
                ));
            }
            if path.starts_with("/gmail/v1/users/me/labels") {
                return Some(Reply::json(
                    200,
                    &json!({"labels": [
                        {"id": "INBOX", "name": "INBOX", "type": "system"},
                        {"id": "Label_1", "name": "Work", "type": "user"},
                        {"id": "Label_9", "name": "Spark/Blocked", "type": "user"},
                    ]}),
                ));
            }
            let thread = path.strip_prefix("/gmail/v1/users/me/threads/")?;
            let id = thread.split('?').next()?;
            Some(Reply::json(
                200,
                &match id {
                    // Labelled Blocked (by a filter, say), from a sender not on the list.
                    "t1" => metadata(
                        "t1",
                        "Dee <dee@example.com>",
                        &["INBOX", "UNREAD", "Label_9"],
                    ),
                    // From a sender on the list (given with a name and in capitals).
                    "t2" => metadata("t2", "Spam <spam@example.com>", &["INBOX", "UNREAD"]),
                    _ => metadata(id, "Ana Lima <ana@example.com>", &["INBOX", "UNREAD"]),
                },
            ))
        });
        let client = gmail_client("c4").with_deadline(Instant::now() + Duration::from_secs(20));
        let news = peek_gmail(&client, "100", &["Spam <SPAM@Example.com>".into()]).unwrap();
        let named: Vec<&str> = news.items.iter().map(|i| i.thread_id.as_str()).collect();
        assert_eq!(named, ["t3"]);
        assert_eq!(news.cursor.as_deref(), Some("130"));
        assert_eq!(news.more, 0);
    }

    #[test]
    fn a_gmail_peek_from_too_old_a_point_starts_from_now() {
        let server = server();
        server.reply(GOOGLE_TOKEN, google_token(EMAIL_GRANTED));
        server.handle(|asked| {
            asked
                .path
                .starts_with("/gmail/v1/users/me/history?")
                .then(|| Reply::json(404, &json!({"error": {"code": 404}})))
        });
        server.reply(
            "/gmail/v1/users/me/profile",
            Reply::json(
                200,
                &json!({"emailAddress": "a@gmail.com", "historyId": "900"}),
            ),
        );
        for cursor in ["5", "not a number"] {
            let news = peek_gmail(&gmail_client("c2"), cursor, &[]).unwrap();
            assert!(news.expired);
            assert_eq!(news.cursor.as_deref(), Some("900"));
            assert!(news.items.is_empty());
        }
    }

    #[test]
    fn a_peek_ends_by_its_deadline() {
        let _server = server();
        let client = gmail_client("c3").with_deadline(Instant::now());
        assert!(peek_gmail(&client, "1", &[]).unwrap_err().is::<Offline>());
    }

    const MESSAGE: &str = "AAMkAGI2THVSAAA=";

    fn graph_message(from: &str, read: bool, folder: &str) -> serde_json::Value {
        json!({
            "from": {"emailAddress": {"name": "Ana Lima", "address": from}},
            "subject": "Re: Trip", "bodyPreview": "Yes,\r\n Friday.", "isRead": read,
            "parentFolderId": folder, "internetMessageId": "<2@x>",
            "receivedDateTime": "2026-12-01T10:00:00Z",
            "internetMessageHeaders": [
                {"name": "Message-ID", "value": "<2@x>"},
                {"name": "In-Reply-To", "value": "<1@x>"},
                {"name": "References", "value": "<1@x> <0@x>"},
            ],
        })
    }

    fn graph_peek(message: serde_json::Value, blocked: &[String]) -> News {
        let server = server();
        server.reply(MS_TOKEN, ms_token());
        server.handle(move |asked| {
            let path = asked.path.as_str();
            if path.starts_with("/v1.0/me/messages/") {
                assert!(path.contains("$select=from,subject,bodyPreview,isRead,parentFolderId"));
                return Some(Reply::json(200, &message));
            }
            (path == "/v1.0/me/mailFolders/inbox?$select=id")
                .then(|| Reply::json(200, &json!({"id": "INBOX-ID"})))
        });
        let tokens = tokens("d1").with_deadline(Instant::now() + Duration::from_secs(20));
        let files = crate::paths::looked_up();
        let news = peek_graph(
            &MailAccess(&tokens),
            "Me@Outlook.com",
            MESSAGE,
            blocked,
            tokens.deadline(),
        )
        .unwrap();
        assert_eq!(crate::paths::looked_up(), files, "no file is looked for");
        news
    }

    #[test]
    fn a_graph_peek_names_the_message_in_the_thread_the_app_lists() {
        let news = graph_peek(graph_message("ana@example.com", false, "INBOX-ID"), &[]);
        assert_eq!(news.items.len(), 1);
        let item = &news.items[0];
        assert_eq!(item.sender, "Ana Lima");
        assert_eq!(item.subject, "Re: Trip");
        assert_eq!(item.snippet, "Yes, Friday.");
        assert_eq!(item.timestamp_ms, 1_796_119_200_000);
        // The IMAP listing's id for the same message, read from its raw header.
        let raw = b"Message-ID: <2@x>\r\nIn-Reply-To: <1@x>\r\nReferences: <1@x>\r\n <0@x>\r\n\r\n";
        let headers = crate::mime::headers(raw).unwrap();
        let listed = crate::imap_mail::thread_id_for(
            &headers.references,
            headers.in_reply_to.as_deref(),
            &headers.message_id,
        );
        assert_eq!(item.thread_id, listed);
        assert_eq!(news.cursor, None);
    }

    #[test]
    fn a_graph_peek_says_whether_microsoft_vouched_for_the_sender() {
        let news = graph_peek(graph_message("ana@example.com", false, "INBOX-ID"), &[]);
        assert_eq!(news.items[0].authenticity, mail::Authenticity::Unknown);
        let mut message = graph_message("receipts@stripe.com", false, "INBOX-ID");
        message["internetMessageHeaders"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "name": "Authentication-Results",
                "value": "spf=pass (sender IP is 1.2.3.4) smtp.mailfrom=stripe.com; dkim=pass (signature was verified) header.d=stripe.com;dmarc=pass action=none header.from=stripe.com;compauth=pass reason=100",
            }));
        let news = graph_peek(message, &[]);
        assert_eq!(news.items[0].authenticity, mail::Authenticity::Pass);
    }

    #[test]
    fn a_graph_peek_drops_read_moved_own_and_blocked_mail() {
        for (message, blocked) in [
            (graph_message("ana@example.com", true, "INBOX-ID"), vec![]),
            (
                graph_message("ana@example.com", false, "ARCHIVE-ID"),
                vec![],
            ),
            (graph_message("me@outlook.com", false, "INBOX-ID"), vec![]),
            (
                graph_message("ana@example.com", false, "INBOX-ID"),
                vec!["Ana@Example.com".to_string()],
            ),
        ] {
            assert_eq!(graph_peek(message, &blocked), News::default());
        }
    }
}
