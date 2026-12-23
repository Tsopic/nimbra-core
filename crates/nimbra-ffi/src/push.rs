//! Push for new mail (iOS): `Engine` registers this device and each account with Nimbra's
//! push server (`nimbra_core::push`, `docs/push.md`), and `PushPeek` is what the
//! Notification Service Extension reads when a push comes in.
//!
//! The app makes the device's id (a UUID v4) and secret (32 random bytes, base64url) once
//! and keeps them in its Keychain; access tokens never come out of the engine: they go to
//! Google or Microsoft and to the push server only.
//!
//! `PushPeek` opens nothing of the app's: no settings, no store, no folders (it never sets
//! them), only the sign-ins in the Keychain (`SecretStore`, shared with the app) and the
//! network, every request ending by the deadline it is given.

use std::sync::Arc;
use std::time::{Duration, Instant};

use nimbra_core::{gmail, mail, microsoft, push};

use crate::engine::{Engine, kind_of, locked, now_ms};
use crate::error::{NimbraError, Result};
use crate::secrets::{self, SecretStore};
use crate::types::{AccountKind, Authenticity, AvatarSourceId, EngineConfig, SenderPicture};

/// This device at the push server, as the app keeps it.
#[derive(Clone, Debug, uniffi::Record)]
pub struct PushServer {
    /// The server's base address: `https://push.nimbra.me` (no other is taken).
    pub url: String,
    /// A UUID v4, made once by the app.
    pub device_id: String,
    /// 32 random bytes in base64url without padding (exactly 43 characters), made once by
    /// the app. Never shown or logged. When a call fails with `DeviceRejected`, make a new
    /// id and secret.
    pub device_secret: String,
}

/// Which APNs environment the device token is for (the app's provisioning profile says).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PushEnvironment {
    Sandbox,
    Production,
}

/// How a Gmail change reaches the device: a silent push the app refreshes on
/// (`background`), or an alert the extension fills in (`alert`: needs Apple's notification
/// filtering entitlement, as Gmail tells every inbox change, reads and archives too).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum GmailPushMode {
    Background,
    Alert,
}

/// Where an account's mail is pushed to: this device, Nimbra's Pub/Sub topic for Gmail
/// (`projects/<id>/topics/gmail-push`), and the `hint` a push names the account with (1 to
/// 128 printable ASCII characters, `!` to `~`: no space and no `@`, so never an address).
#[derive(Clone, Debug, uniffi::Record)]
pub struct PushTarget {
    pub server: PushServer,
    pub gmail_topic: String,
    pub hint: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PushProvider {
    Gmail,
    Graph,
}

/// An account's push, as the app keeps it (every field): renew it (`renew_push`) before
/// `expires_at_ms`, and hand it to `disable_push`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PushRegistration {
    pub provider: PushProvider,
    /// When the provider stops telling the server (Unix ms): within a week. With two
    /// Microsoft subscriptions, the earlier end.
    pub expires_at_ms: i64,
    /// Gmail: the history id the watch started at (a cursor for `check_for_changes`).
    pub cursor: Option<String>,
    /// Microsoft: Graph's subscription id (the inbox's).
    pub subscription_id: Option<String>,
    /// Whether the push covers every folder now, not only the inbox. Gmail: what the
    /// address's one watch covers, as the push server asked (every folder when any device
    /// registered for the address wants it). Microsoft: while there is a
    /// `folders_subscription_id`. False although Preferences notify about all folders when
    /// that subscription could not be made: the next `renew_push` tries again.
    #[uniffi(default = false)]
    pub all_folders: bool,
    /// Microsoft, with every folder: the second Graph subscription's id (to the whole
    /// mailbox, whose pushes are silent wakes, `"p":"f"`).
    #[uniffi(default = None)]
    pub folders_subscription_id: Option<String>,
}

impl From<push::Registration> for PushRegistration {
    fn from(registration: push::Registration) -> Self {
        PushRegistration {
            provider: match registration.provider {
                push::Provider::Gmail => PushProvider::Gmail,
                push::Provider::Graph => PushProvider::Graph,
            },
            expires_at_ms: registration.expires_at_ms,
            cursor: registration.cursor,
            subscription_id: registration.subscription_id,
            all_folders: registration.folders == push::Folders::All,
            folders_subscription_id: registration.folders_subscription_id,
        }
    }
}

/// One new thread, for a notification.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PushItem {
    /// The thread's id as the app lists it (for Microsoft, the IMAP listing's), for the
    /// notification's thread and to open it.
    pub thread_id: String,
    pub sender: String,
    pub sender_address: String,
    pub subject: String,
    pub snippet: String,
    pub timestamp_ms: i64,
    /// Whether the sender is vouched for, which decides what picture may stand for them
    /// (`PushPictures`).
    pub authenticity: Authenticity,
}

/// What a push was about.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PushNews {
    /// Gmail: the history id now, to peek from next time (keep the larger of it and the
    /// app's own). `None` for Microsoft.
    pub cursor: Option<String>,
    /// At most 3, without blocked ones (in the Blocked label or from a blocked sender),
    /// read ones and ones no longer in the inbox.
    /// Empty: post nothing for this push.
    pub items: Vec<PushItem>,
    /// How many more new threads arrived ("N more new messages").
    pub more: u32,
    /// Gmail: the cursor was too old to read from; `cursor` is now's and nothing is named.
    pub expired: bool,
}

impl From<&PushRegistration> for push::Registration {
    fn from(registration: &PushRegistration) -> Self {
        push::Registration {
            provider: match registration.provider {
                PushProvider::Gmail => push::Provider::Gmail,
                PushProvider::Graph => push::Provider::Graph,
            },
            expires_at_ms: registration.expires_at_ms,
            cursor: registration.cursor.clone(),
            subscription_id: registration.subscription_id.clone(),
            folders: if registration.all_folders {
                push::Folders::All
            } else {
                push::Folders::Inbox
            },
            folders_subscription_id: registration.folders_subscription_id.clone(),
        }
    }
}

impl From<push::News> for PushNews {
    fn from(news: push::News) -> Self {
        PushNews {
            cursor: news.cursor,
            items: news
                .items
                .into_iter()
                .map(|item| PushItem {
                    thread_id: item.thread_id,
                    sender: item.sender,
                    sender_address: item.sender_address,
                    subject: item.subject,
                    snippet: item.snippet,
                    timestamp_ms: item.timestamp_ms,
                    authenticity: item.authenticity.into(),
                })
                .collect(),
            more: u32::try_from(news.more).unwrap_or(u32::MAX),
            expired: news.expired,
        }
    }
}

fn device(server: &PushServer) -> Result<push::Device> {
    push::Device::new(&server.url, &server.device_id, &server.device_secret)
        .map_err(|error| NimbraError::invalid(error.to_string()))
}

/// The deadline `deadline_ms` (Unix ms) as an `Instant`.
fn deadline(deadline_ms: i64) -> Instant {
    let left = deadline_ms.saturating_sub(now_ms()).max(0);
    Instant::now() + Duration::from_millis(left as u64)
}

/// The account's Gmail sign-in from the Keychain.
fn gmail_client(config: &gmail::Config, account_id: &str) -> Result<gmail::Client> {
    let token = gmail::stored_refresh_token(account_id)?.ok_or(NimbraError::SignedOut {
        account_id: Some(account_id.to_string()),
    })?;
    Ok(gmail::Client::new(
        config.clone(),
        token,
        account_id.to_string(),
    ))
}

/// The account's Microsoft sign-in from the Keychain.
fn microsoft_tokens(config: &microsoft::Config, account_id: &str) -> Result<microsoft::Tokens> {
    let token = microsoft::stored_refresh_token(account_id)?.ok_or(NimbraError::SignedOut {
        account_id: Some(account_id.to_string()),
    })?;
    Ok(microsoft::Tokens::new(
        config.clone(),
        token,
        account_id.to_string(),
    ))
}

#[uniffi::export]
impl Engine {
    /// Tells the push server where to push (`apns_token`, the device token in hex, for
    /// `environment`) and how Gmail changes reach the device (`gmail_mode`). The server
    /// allows 30 registrations a day per device (this and `enable_push`/`renew_push`
    /// together): call it only when the token, the environment or the mode changed, or
    /// about once a day, never at every launch. Network (the push server only).
    pub fn register_push_device(
        &self,
        server: PushServer,
        apns_token: String,
        environment: PushEnvironment,
        gmail_mode: GmailPushMode,
    ) -> Result<()> {
        let environment = match environment {
            PushEnvironment::Sandbox => push::Environment::Sandbox,
            PushEnvironment::Production => push::Environment::Production,
        };
        let mode = match gmail_mode {
            GmailPushMode::Background => push::GmailMode::Background,
            GmailPushMode::Alert => push::GmailMode::Alert,
        };
        Ok(device(&server)?.register(&apns_token, environment, mode)?)
    }

    /// Tells the push server to push to this Android device through Firebase Cloud
    /// Messaging (`fcm_token`, its FCM registration token): data-only pushes, so no
    /// environment or Gmail mode. Refused (`failed`) for a token that is not one. The same
    /// 30 registrations a day as `register_push_device`: call it only when the token
    /// changed, or about once a day, never at every launch. Network (the push server only).
    pub fn register_push_device_fcm(&self, server: PushServer, fcm_token: String) -> Result<()> {
        Ok(device(&server)?.register_fcm(&fcm_token)?)
    }

    /// Forgets the device at the push server, with every account pushed to it (turning push
    /// off). The providers' own watches end by themselves within a week. Network (the push
    /// server only).
    pub fn forget_push_device(&self, server: PushServer) -> Result<()> {
        Ok(device(&server)?.forget()?)
    }

    /// Pushes the account's new inbox mail to this device: Gmail watches the inbox for the
    /// target's topic, or Microsoft Graph is subscribed to it, and the push server is told
    /// which device to push to (proving the account with an access token, which it drops:
    /// for Gmail one good only for the address, for Microsoft the `Mail.Read` one). While
    /// Preferences notify about all folders (`notify_all_folders`), new mail filed in the
    /// user's own folders and labels is pushed too: Gmail's watch covers the whole mailbox
    /// but Sent, Drafts, Spam and Trash, and Microsoft gets a second subscription, to the
    /// whole mailbox, whose pushes are silent wakes (`"p":"f"`). After changing that
    /// preference, call `renew_push` for each pushed account. Pass the registration kept
    /// for the account as `existing`, if there is one: it is ended first (at the server,
    /// and Graph subscriptions at Graph, best effort), so no old one stays alive. Keep what
    /// it answers. `NeedsConsent` when the sign-in was made before the app
    /// asked for push (sign in again), `Unsupported` for an account with its own IMAP
    /// servers, `UnknownDevice` when the device is not registered (`register_push_device`),
    /// `DeviceRejected` when its key was refused (make a new device id and secret).
    /// Network (Google or Microsoft, then the push server).
    pub fn enable_push(
        &self,
        account_id: String,
        target: PushTarget,
        existing: Option<PushRegistration>,
    ) -> Result<PushRegistration> {
        self.push_to(&account_id, &target, existing.as_ref(), false)
    }

    /// Renews an account's push before it ends (`registration.expires_at_ms`, or when a
    /// renew push comes in), and after Preferences' `notify_all_folders` changed: the Gmail
    /// watch is made again for what the push server asks, the Graph subscriptions made to
    /// last longer (or anew when gone), the all-folders one made or ended as the preference
    /// says, and the server told. Keep what it answers. Network (Google or Microsoft, then
    /// the push server).
    pub fn renew_push(
        &self,
        account_id: String,
        target: PushTarget,
        registration: PushRegistration,
    ) -> Result<PushRegistration> {
        self.push_to(&account_id, &target, Some(&registration), true)
    }

    /// Stops pushing the account to this device: call it before `remove_account` and when
    /// the user turns its notifications off. The server forgets it first (that needs no
    /// sign-in); then Gmail stops watching when no device is left for the address, or the
    /// Graph subscriptions (the inbox's and the all-folders one) are ended, when the account
    /// can still be reached. Network (the push server, then Google or Microsoft).
    pub fn disable_push(
        &self,
        account_id: String,
        server: PushServer,
        registration: PushRegistration,
    ) -> Result<()> {
        let device = device(&server)?;
        let account = self
            .account(&account_id)?
            .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
        match registration.provider {
            PushProvider::Gmail => {
                let client = self
                    .google()
                    .ok()
                    .and_then(|config| gmail_client(config, &account.id).ok());
                push::disable_gmail(&device, client.as_ref(), &account.email)?;
            }
            PushProvider::Graph => {
                let id = registration
                    .subscription_id
                    .as_deref()
                    .ok_or_else(|| NimbraError::invalid("The push has no subscription."))?;
                let tokens = self
                    .microsoft()
                    .ok()
                    .and_then(|config| microsoft_tokens(config, &account.id).ok());
                if let Some(every) = registration.folders_subscription_id.as_deref() {
                    push::disable_graph(&device, tokens.as_ref(), &account.id, every)?;
                }
                push::disable_graph(&device, tokens.as_ref(), &account.id, id)?;
            }
        }
        Ok(())
    }
}

impl Engine {
    /// `enable_push` (`renew` false: anything `kept` is ended first), or `renew_push` with
    /// the registration kept.
    fn push_to(
        &self,
        account_id: &str,
        target: &PushTarget,
        kept: Option<&PushRegistration>,
        renew: bool,
    ) -> Result<PushRegistration> {
        let account = self
            .account(account_id)?
            .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
        if locked(&self.settings).is_off(account_id) {
            return Err(NimbraError::invalid(crate::engine::OFF));
        }
        let device = device(&target.server)?;
        let named = |error: anyhow::Error| NimbraError::from(error).for_account(&account.id);
        let kept: Option<push::Registration> = kept.map(Into::into);
        let folders = if self.preferences().notify_all_folders {
            push::Folders::All
        } else {
            push::Folders::Inbox
        };
        let registration = match kind_of(&account) {
            AccountKind::Gmail => {
                let client = gmail_client(self.google()?, &account.id)?;
                // Renewing is watching again; enabling also forgets a kept one first.
                let existing = kept.as_ref().filter(|_| !renew);
                push::enable_gmail(
                    &device,
                    &client,
                    &account.email,
                    &target.gmail_topic,
                    &target.hint,
                    folders,
                    existing,
                )
                .map_err(named)?
            }
            AccountKind::Microsoft => {
                let tokens = microsoft_tokens(self.microsoft()?, &account.id)?;
                let existing = kept
                    .as_ref()
                    .filter(|kept| kept.provider == push::Provider::Graph);
                let (id, hint) = (&account.id, &target.hint);
                match existing.filter(|_| renew) {
                    Some(kept) => push::renew_graph(&device, &tokens, id, hint, folders, kept),
                    None => push::enable_graph(&device, &tokens, id, hint, folders, existing),
                }
                .map_err(named)?
            }
            AccountKind::Imap | AccountKind::Jmap => return Err(NimbraError::Unsupported),
        };
        Ok(registration.into())
    }
}

/// What the Notification Service Extension reads when a push comes in: the new mail, for
/// the notification. It opens no settings, store or folder of the app's, only the sign-ins
/// in the Keychain (the app's `SecretStore`, shared with the extension) and the network.
#[derive(uniffi::Object)]
pub struct PushPeek {
    google: Option<gmail::Config>,
    microsoft: Option<microsoft::Config>,
}

#[uniffi::export]
impl PushPeek {
    /// With the app's sign-in clients (as `Engine` takes them) and its Keychain, which the
    /// engine then uses for every secret in this process. Memory only.
    #[uniffi::constructor]
    pub fn new(config: EngineConfig, secrets: Arc<dyn SecretStore>) -> Result<Arc<Self>> {
        secrets::install(secrets);
        let (google, microsoft) = crate::engine::clients(&config)?;
        Ok(Arc::new(PushPeek { google, microsoft }))
    }

    /// What changed in the Gmail account's inbox since `cursor` (the history id the app or
    /// the last peek kept), named as notifications name it, skipping blocked threads: those
    /// in the Blocked label, or from a `blocked` sender (addresses, as `blocked_senders`
    /// gives them). Every request ends by `deadline_ms` (Unix ms): after it, `offline`.
    /// Network (Google: the change feed, then when there is new mail the label list and up
    /// to 6 threads; also a token renewal).
    pub fn peek_gmail(
        &self,
        account_id: String,
        cursor: String,
        blocked: Vec<String>,
        deadline_ms: i64,
    ) -> Result<PushNews> {
        if !mail::is_account_id(&account_id) {
            return Err(NimbraError::invalid("There is no such account."));
        }
        let config = self
            .google
            .as_ref()
            .ok_or_else(|| NimbraError::invalid("Google sign-in is not set up in this app."))?;
        let client = gmail_client(config, &account_id)?.with_deadline(deadline(deadline_ms));
        Ok(push::peek_gmail(&client, &cursor, &blocked)
            .map_err(|error| NimbraError::from(error).for_account(&account_id))?
            .into())
    }

    /// The new message a Microsoft push named (`message_id`, the push's `m`), for the
    /// account `account_id` whose address is `address`: nothing when it is gone, read, no
    /// longer in the inbox, the account's own, or from a `blocked` sender. Every request
    /// ends by `deadline_ms` (Unix ms). Network (Microsoft Graph: the message and the
    /// inbox's id; also a token renewal).
    pub fn peek_graph(
        &self,
        account_id: String,
        address: String,
        message_id: String,
        blocked: Vec<String>,
        deadline_ms: i64,
    ) -> Result<PushNews> {
        if !mail::is_account_id(&account_id) || account_id.is_empty() {
            return Err(NimbraError::invalid("There is no such account."));
        }
        let config = self
            .microsoft
            .as_ref()
            .ok_or_else(|| NimbraError::invalid("Microsoft sign-in is not set up in this app."))?;
        let tokens = microsoft_tokens(config, &account_id)?.with_deadline(deadline(deadline_ms));
        let access = nimbra_core::graph::MailAccess(&tokens);
        Ok(
            push::peek_graph(&access, &address, &message_id, &blocked, tokens.deadline())
                .map_err(|error| NimbraError::from(error).for_account(&account_id))?
                .into(),
        )
    }
}

/// The senders' pictures the app keeps, for a push's notification, read where no engine is
/// open (the Notification Service Extension): from the App Group folder the app keeps them
/// in (`use_shared_folder`), only once the app has made that store, and only to read. It
/// asks no one: a sender whose picture the app has not found has none here.
#[derive(uniffi::Object)]
pub struct PushPictures {
    store: Option<nimbra_core::store::Store>,
}

#[uniffi::export]
impl PushPictures {
    /// Over the app's shared `folder` (its App Group's) and its Keychain, which the engine
    /// then uses for every secret in this process. Disk and Keychain. A store that cannot
    /// be read (not made yet, the Keychain locked) only means no pictures.
    #[uniffi::constructor]
    pub fn new(folder: String, secrets: Arc<dyn SecretStore>) -> Arc<Self> {
        secrets::install(secrets);
        let store = nimbra_core::paths::set_shared(std::path::Path::new(&folder))
            .and_then(|()| nimbra_core::store::Store::read_shared("avatars"))
            .ok();
        Arc::new(PushPictures { store })
    }

    /// The picture the app keeps of `address` from the first of `sources` (the user's,
    /// enabled, in their order) that has one, at `pixels` or the nearest size kept; as the
    /// app's avatars do, none for mail that failed its checks and a brand logo only for
    /// mail that passed. Apple Contacts are not read here. Disk, no network.
    pub fn picture(
        &self,
        address: String,
        authenticity: Authenticity,
        pixels: u32,
        sources: Vec<AvatarSourceId>,
    ) -> Option<SenderPicture> {
        let store = self.store.as_ref()?;
        let sources: Vec<nimbra_core::avatars::Source> =
            sources.into_iter().map(Into::into).collect();
        let request = nimbra_core::avatars::AvatarRequest {
            address,
            authenticity: authenticity.into(),
            pixels,
        };
        nimbra_core::avatars::kept_any_size(store, &sources, &request).map(SenderPicture::from)
    }
}

/// Keeps the senders' pictures store in `folder` instead of the engine's data folder (the
/// other stores stay there): the iOS app's App Group, so that its Notification Service
/// Extension can read the pictures (`PushPictures`). Before the `Engine` is made; the same
/// folder for the life of the process. What was kept in the data folder before is let go,
/// as it is found again. Memory only.
#[uniffi::export]
pub fn use_shared_folder(folder: String) -> Result<()> {
    nimbra_core::paths::set_shared(std::path::Path::new(&folder))
        .map_err(|error| NimbraError::invalid(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::engine;

    fn server() -> PushServer {
        PushServer {
            url: "https://push.nimbra.me".into(),
            device_id: "6f1c2b8e-3d4a-4b5c-9d6e-7f8091a2b3c4".into(),
            device_secret: "A".repeat(43),
        }
    }

    fn target() -> PushTarget {
        PushTarget {
            server: server(),
            gmail_topic: "projects/p/topics/gmail-push".into(),
            hint: "h1".into(),
        }
    }

    #[test]
    fn an_account_with_its_own_servers_has_no_push() {
        let engine = engine();
        let id = crate::engine::tests::fake_imap_account(&engine, "push-imap@example.com");
        assert!(matches!(
            engine.enable_push(id, target(), None),
            Err(NimbraError::Unsupported)
        ));
    }

    #[test]
    fn a_push_server_that_is_not_nimbras_is_refused_before_anything_is_sent() {
        let engine = engine();
        for url in ["http://push.nimbra.me", "https://example.com"] {
            let server = PushServer {
                url: url.into(),
                ..server()
            };
            assert!(matches!(
                engine.register_push_device(
                    server.clone(),
                    "ab".repeat(32),
                    PushEnvironment::Sandbox,
                    GmailPushMode::Background
                ),
                Err(NimbraError::Invalid { .. })
            ));
            assert!(matches!(
                engine.forget_push_device(server),
                Err(NimbraError::Invalid { .. })
            ));
        }
        assert!(matches!(
            engine.enable_push("ffff".into(), target(), None),
            Err(NimbraError::Invalid { .. })
        ));
    }

    #[test]
    fn a_peek_needs_a_sign_in_and_sets_no_folders() {
        let memory: Arc<dyn SecretStore> = crate::secrets::tests::memory();
        let peek = PushPeek::new(
            EngineConfig {
                google_client_id: Some("test.apps.googleusercontent.com".into()),
                google_client_secret: None,
                microsoft_client_id: None,
                push: true,
                inbox_categories: false,
            },
            memory,
        )
        .unwrap();
        // No sign-in saved for it: signed out, before any request.
        assert!(matches!(
            peek.peek_gmail("abcd".into(), "1".into(), Vec::new(), now_ms() + 20_000),
            Err(NimbraError::SignedOut { account_id: Some(id) }) if id == "abcd"
        ));
        assert!(matches!(
            peek.peek_gmail("../x".into(), "1".into(), Vec::new(), now_ms()),
            Err(NimbraError::Invalid { .. })
        ));
        assert!(matches!(
            peek.peek_graph(
                "abcd".into(),
                "a@b.c".into(),
                "m".into(),
                Vec::new(),
                now_ms()
            ),
            Err(NimbraError::Invalid { .. })
        ));
    }

    #[test]
    fn push_errors_name_the_account_to_sign_in_to_again() {
        let error = NimbraError::from(anyhow::Error::from(push::NeedsSignIn)).for_account("a1");
        assert!(matches!(error, NimbraError::NeedsConsent { account_id: Some(id) } if id == "a1"));
        assert!(matches!(
            NimbraError::from(anyhow::Error::from(push::UnknownDevice)),
            NimbraError::UnknownDevice
        ));
        // A refused device key is its own case: the app makes a new id and secret.
        let rejected = anyhow::Error::from(push::DeviceRejected).context("registering");
        assert!(matches!(
            NimbraError::from(rejected),
            NimbraError::DeviceRejected
        ));
        // A failed proof is permanent: said as it is, never "try again later".
        let NimbraError::Failed { message } =
            NimbraError::from(anyhow::Error::from(push::ProofFailed).context("adding"))
        else {
            panic!("a failed proof is a plain failure");
        };
        assert_eq!(message, push::ProofFailed.to_string());
        assert!(!message.to_lowercase().contains("try again"));
    }

    #[test]
    fn a_registration_keeps_its_folders_across_the_bridge() {
        let kept = PushRegistration {
            provider: PushProvider::Graph,
            expires_at_ms: 42,
            cursor: None,
            subscription_id: Some("s1".into()),
            all_folders: true,
            folders_subscription_id: Some("s2".into()),
        };
        let core: push::Registration = (&kept).into();
        assert_eq!(core.folders, push::Folders::All);
        assert_eq!(core.folders_subscription_id.as_deref(), Some("s2"));
        assert_eq!(PushRegistration::from(core), kept);
        let inbox = PushRegistration {
            all_folders: false,
            folders_subscription_id: None,
            ..kept
        };
        assert_eq!(
            push::Registration::from(&inbox).folders,
            push::Folders::Inbox
        );
    }

    #[test]
    fn a_device_secret_is_exactly_43_base64url_characters() {
        let engine = engine();
        for secret in ["A".repeat(42), "A".repeat(44), "A".repeat(64)] {
            let server = PushServer {
                device_secret: secret,
                ..server()
            };
            assert!(matches!(
                engine.forget_push_device(server),
                Err(NimbraError::Invalid { .. })
            ));
        }
    }
}
