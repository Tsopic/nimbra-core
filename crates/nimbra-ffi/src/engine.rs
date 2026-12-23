//! `Engine`: the accounts on this device and everything done with their mail.
//!
//! **Every method blocks.** Each may wait on the network, the disk or the Keychain, some
//! for many seconds (marked "Network" below), so Swift calls them from a background task,
//! never the main actor. The engine is safe to call from several threads at once.
//!
//! It keeps one connection and one encrypted store per account, opened on first use. It
//! keeps no timers: the app decides when to check for mail, wake snoozes, send what is due
//! and deliver a message once its undo time is over.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use nimbra_core::imap_mail::Credential;
use nimbra_core::notifying::new_important_mail;
use nimbra_core::settings::{AccountRef, Settings};
use nimbra_core::store::Store;
use nimbra_core::{
    accounts, avatars, blocking, contacts, discover, gmail, imap_mail, jmap, listing, mail,
    microsoft, paths, sending, servers, settings, signature, snooze, store,
};

use crate::error::{NimbraError, Result};
use crate::secrets::{self, SecretStore};
use crate::types::*;

/// Why an account turned off is not opened (`connect`).
pub(crate) const OFF: &str = "This account is turned off. Turn it on in Settings to use it.";

/// The account store's record of `count_unread_elsewhere`'s last number.
const UNREAD_ELSEWHERE: &str = "unread-elsewhere";

pub(crate) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| i64::try_from(since.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// One account's connection and store.
pub(crate) struct Open {
    pub(crate) client: Arc<mail::Client>,
    pub(crate) store: Arc<Store>,
}

/// A sign-in the browser has not come back from yet.
enum Pending {
    Google {
        /// The account it signs in to: a new id, or the account signed in to again.
        account: String,
        existing: bool,
        authorization: gmail::Authorization,
    },
    Microsoft {
        /// The account signed in to again, if it is one.
        existing: Option<String>,
        authorization: microsoft::Authorization,
    },
}

#[derive(uniffi::Object)]
pub struct Engine {
    google: Option<gmail::Config>,
    microsoft: Option<microsoft::Config>,
    pub(crate) settings: Mutex<Settings>,
    /// The app shows each account's inbox categories (`EngineConfig::inbox_categories`).
    pub(crate) categories_on: bool,
    pub(crate) open: Mutex<HashMap<String, Arc<Open>>>,
    pending: Mutex<HashMap<String, Pending>>,
    /// Numbers the messages handed to `queue_send` (the core's "composer").
    pub(crate) sends: Mutex<u64>,
    /// Messages that wait for the connection, by account: sent by `catch_up`.
    pub(crate) waiting: Mutex<HashMap<String, Vec<Arc<sending::Job>>>>,
    /// The messages handed out to send (`queue_send`, `unsent`), while the app holds them:
    /// one still held or out keeps its account from being turned off.
    pub(crate) in_flight: Mutex<Vec<std::sync::Weak<sending::Job>>>,
    /// Each account's catch-ups that stopped while its server answered (`outbox::Stuck`).
    pub(crate) stuck: Mutex<HashMap<String, nimbra_core::outbox::Stuck>>,
    /// Brand logos, kept once for every account (`Store::open_shared`), opened on first use.
    brands: Mutex<Option<Arc<Store>>>,
    /// Sender pictures, the same way (`avatars`).
    avatars: Mutex<Option<Arc<Store>>>,
    /// Apple Contacts as the app hands them over (`system_contacts`), opened on first use.
    pub(crate) system: Mutex<Option<Arc<nimbra_core::system_contacts::SystemBook>>>,
}

#[uniffi::export]
impl Engine {
    /// Opens the engine over the settings in `data_dir`, where it also keeps each account's
    /// encrypted store; `cache_dir` holds what can be downloaded again. Both are the app's
    /// own absolute folders (on iOS, its Application Support and Caches): there is no
    /// default, so the engine never reads or writes another app's files. One pair per
    /// process. `secrets` is the app's Keychain, which the engine then uses for every
    /// secret (`SecretStore`); without it, the system's Keychain is used as it is. Disk.
    #[uniffi::constructor]
    pub fn new(
        config: EngineConfig,
        data_dir: String,
        cache_dir: String,
        secrets: Option<Arc<dyn SecretStore>>,
    ) -> Result<Arc<Self>> {
        let (data, cache) = (data_dir.trim(), cache_dir.trim());
        if data.is_empty() || cache.is_empty() {
            return Err(NimbraError::invalid(
                "The engine needs its data and cache folders.",
            ));
        }
        paths::set(std::path::Path::new(data), std::path::Path::new(cache))
            .map_err(|e| NimbraError::invalid(e.to_string()))?;
        if let Some(store) = secrets {
            secrets::install(store);
        }
        let (google, microsoft) = clients(&config)?;
        let mut settings = settings::load();
        settings.migrate();
        Ok(Arc::new(Engine {
            google,
            microsoft,
            settings: Mutex::new(settings),
            categories_on: config.inbox_categories,
            open: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            sends: Mutex::new(0),
            waiting: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(Vec::new()),
            stuck: Mutex::new(HashMap::new()),
            brands: Mutex::new(None),
            avatars: Mutex::new(None),
            system: Mutex::new(None),
        }))
    }

    /// Writes what is waiting to be written (settings, stores), for a few seconds at most:
    /// call it when the app goes to the background. Whether everything is on disk. Disk.
    pub fn flush(&self) -> bool {
        let settings = settings::flush();
        let stores = store::flush(std::time::Instant::now() + std::time::Duration::from_secs(3));
        settings && stores
    }

    // -------------------------------------------------------------- accounts

    /// The accounts on this device, in their order. Memory only.
    pub fn accounts(&self) -> Vec<Account> {
        accounts_of(&locked(&self.settings))
    }

    /// The account new messages are from unless another is picked. Disk.
    pub fn set_default_account(&self, account_id: String) -> Result<()> {
        self.change_settings(|settings| {
            if !settings.accounts.iter().any(|a| a.id == account_id) {
                return Err(NimbraError::invalid("There is no such account."));
            }
            settings.default_account = Some(account_id);
            Ok(())
        })
    }

    /// Moves an account to another place in the list of accounts: `to` is its place after
    /// the move (0 is first; past the end is last). The order is every list of accounts'
    /// (All inboxes, From), as on the Mac; the default account stays the default. Disk.
    pub fn move_account(&self, account_id: String, to: u32) -> Result<()> {
        self.change_settings(|settings| {
            if !settings.accounts.iter().any(|a| a.id == account_id) {
                return Err(NimbraError::invalid("There is no such account."));
            }
            settings.move_account(&account_id, to as usize);
            Ok(())
        })
    }

    /// Sets what the account is called where accounts are listed ("Work"), kept as the
    /// Mac keeps it: one line, no control characters, not too long, trimmed. Empty shows
    /// the address again. Never sent with mail. Disk.
    pub fn set_account_nickname(&self, account_id: String, nickname: String) -> Result<()> {
        self.change_settings(|settings| {
            settings
                .accounts
                .iter_mut()
                .find(|a| a.id == account_id)
                .ok_or_else(|| NimbraError::invalid("There is no such account."))?
                .set_nickname(&nickname);
            Ok(())
        })
    }

    /// Sets the account's colour: one of `color_palette()`'s (`#rrggbb`, any case), or
    /// `None` for the app's own. Any other colour is taken as `None`, as on the Mac. Disk.
    pub fn set_account_color(&self, account_id: String, color: Option<String>) -> Result<()> {
        self.change_settings(|settings| {
            settings
                .accounts
                .iter_mut()
                .find(|a| a.id == account_id)
                .ok_or_else(|| NimbraError::invalid("There is no such account."))?
                .set_color(color.as_deref());
            Ok(())
        })
    }

    // -------------------------------------------------------------- aliases

    /// Adds an address the account sends from, typed in Settings, with the name it is sent
    /// with (may be empty). Refused (`invalid`, with a message to show) when it is not a
    /// plain email address, is the account's own, or is one of its aliases already (any
    /// case). It goes last. Nothing checks that the server lets the account send from it:
    /// one that does not may refuse the message or rewrite its From. Disk, no network.
    pub fn add_alias(&self, account_id: String, address: String, name: String) -> Result<()> {
        self.change_settings(|settings| {
            let account = settings
                .accounts
                .iter_mut()
                .find(|a| a.id == account_id)
                .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
            account
                .add_alias(&address, &name)
                .map_err(|refused| NimbraError::invalid(refused.to_string()))
        })
    }

    /// Takes an alias off the account (any case). A Gmail one comes back at the next
    /// `refresh_aliases` while Gmail lists it: it is removed in Gmail's settings. Disk, no
    /// network.
    pub fn remove_alias(&self, account_id: String, address: String) -> Result<()> {
        self.change_settings(|settings| {
            let account = settings
                .accounts
                .iter_mut()
                .find(|a| a.id == account_id)
                .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
            account.remove_alias(&address);
            Ok(())
        })
    }

    /// Asks the provider which other addresses the account may send from and keeps them as
    /// its aliases (Gmail: its verified "Send mail as" addresses, one request; JMAP: its
    /// identities, one request; typed ones stay, and one the provider lists too becomes
    /// the provider's). IMAP and Microsoft list none, and their typed aliases are left as
    /// they are. The account's aliases after it. Network (Gmail, JMAP), then disk.
    pub fn refresh_aliases(&self, account_id: String) -> Result<Vec<Alias>> {
        let open = self.connect(&account_id)?;
        let listed = open.client.send_as()?;
        let mut aliases = Vec::new();
        self.change_settings(|settings| {
            let account = settings
                .accounts
                .iter_mut()
                .find(|a| a.id == account_id)
                .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
            match account.kind() {
                accounts::Kind::Gmail => {
                    account.set_gmail_aliases(&listed);
                }
                accounts::Kind::Jmap => {
                    account.set_listed_aliases(&listed, settings::AliasSource::Jmap);
                }
                accounts::Kind::Microsoft | accounts::Kind::Imap => {}
            }
            let account = account.clone();
            aliases = account
                .aliases
                .iter()
                .map(|a| Alias::of(settings, &account, a))
                .collect();
            Ok(())
        })?;
        Ok(aliases)
    }

    /// The account's picture as it is shown, from what is kept alone, to show at once: the
    /// one the user chose (`set_account_picture`), else the provider's photo as last fetched
    /// (`account_photo`), else the photo on the user's own card in Apple Contacts when it
    /// lists the account's address (`set_system_contacts`), else the Gravatar of its address
    /// while the Gravatar source is on. `None` when there is none yet. Disk, no network.
    pub fn kept_account_photo(&self, account_id: String) -> Result<Option<Vec<u8>>> {
        let open = self.connect(&account_id)?;
        let card = self.card_photo(&account_id);
        Ok(accounts::shown_photo(&open.store, card, self.gravatar_on()).map(|(_, bytes)| bytes))
    }

    /// Asks the provider for the account's profile photo (Gmail's profile, Microsoft
    /// Graph's `/me/photo`), and keeps what it answered for `kept_account_photo`. When it
    /// has none, the photo on the user's own card in Apple Contacts shows (read on the
    /// device); only without one, and while the Gravatar source is on, is Gravatar asked for
    /// the account's address.
    /// The answer is what shows now: the picture the user chose (as `image`) when there is
    /// one. A Microsoft sign-in made before Nimbra asked for `User.Read` answers
    /// `notAllowed` until the user signs in again. Network (the provider, and Gravatar).
    pub fn account_photo(&self, account_id: String) -> Result<AccountPhoto> {
        let email = self
            .account(&account_id)?
            .map(|a| a.email)
            .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
        let open = self.connect(&account_id)?;
        let card = self.card_photo(&account_id);
        let photo =
            accounts::refresh_photo(&open.store, &*open.client, &email, card, self.gravatar_on())?;
        Ok(photo.into())
    }

    /// Keeps `bytes` as the account's picture ("Choose a picture…"), in place of the
    /// provider's and Gravatar's: kept in the account's encrypted store, never sent
    /// anywhere. A PNG, JPEG, GIF or WebP of 32 to 2048 pixels a side and at most 1 MB
    /// (scale it down first); anything else is refused (`invalid`). Disk.
    pub fn set_account_picture(&self, account_id: String, bytes: Vec<u8>) -> Result<ImageKind> {
        let open = self.connect(&account_id)?;
        let kind = accounts::choose_photo(&open.store, &bytes)
            .map_err(|error| NimbraError::invalid(error.to_string()))?;
        Ok(kind.into())
    }

    /// Forgets the picture chosen for the account: the provider's or Gravatar's shows
    /// again. Disk.
    pub fn clear_account_picture(&self, account_id: String) -> Result<()> {
        let open = self.connect(&account_id)?;
        accounts::clear_chosen_photo(&open.store);
        Ok(())
    }

    /// The picture chosen for the account (`set_account_picture`), to tell whether to offer
    /// removing it. `None` when none was chosen. Disk.
    pub fn chosen_account_picture(&self, account_id: String) -> Result<Option<Vec<u8>>> {
        let open = self.connect(&account_id)?;
        Ok(accounts::chosen_photo(&open.store).map(|(_, bytes)| bytes))
    }

    /// The picture of the account one of the user's own addresses is for (`address`, as a
    /// row's `senderAddress` or a message's `address`), as `kept_account_photo` gives it,
    /// in place of `sender_picture`. `held` says how the mail is held, and decides:
    /// `ownCopy` (Sent, Drafts, the outbox or send later: Gmail's `SENT` or `DRAFT` label,
    /// the IMAP Sent or Drafts mailbox) shows it with no check; `received` (the Inbox and
    /// every other mailbox, mail to self that is not the sent copy) shows it only when the
    /// message's `authenticity` is `pass`, so a forged "From: me" never wears the user's
    /// picture. `None` when the address is no account's, the mail is not vouched for, or
    /// that account has no picture kept. Disk, no network.
    pub fn own_picture(&self, address: String, held: MailHeld) -> Option<OwnPicture> {
        let id = {
            let settings = locked(&self.settings);
            accounts::own_account(&settings.accounts, &address, held.into())?
                .id
                .clone()
        };
        let open = self.connect(&id).ok()?;
        let card = self.card_photo(&id);
        let (kind, bytes) = accounts::shown_photo(&open.store, card, self.gravatar_on())?;
        Some(OwnPicture {
            account_id: id,
            bytes,
            kind: kind.into(),
        })
    }

    /// Starts a Google sign-in that comes back to `redirect_uri` (for an iOS client,
    /// `com.googleusercontent.apps.<id>:/oauth2redirect`). `account_id` signs in to that
    /// account again: no other Google account is then accepted. `full_access` also asks
    /// for deleting for good. Memory only: the browser talks to Google.
    pub fn begin_google_sign_in(
        &self,
        redirect_uri: String,
        account_id: Option<String>,
        full_access: bool,
    ) -> Result<SignInRequest> {
        let config = self.google()?;
        let (account, expected) = match account_id {
            Some(id) => {
                let email = self
                    .account(&id)?
                    .filter(|a| kind_of(a) == AccountKind::Gmail)
                    .map(|a| a.email)
                    .ok_or_else(|| NimbraError::invalid("That is not a Gmail account here."))?;
                (id, Some(email))
            }
            None => (mail::new_account_id()?, None),
        };
        let (authorization, url) =
            gmail::Authorization::start(config, &redirect_uri, full_access, expected.as_deref())?;
        let existing = expected.is_some();
        self.pend(
            url,
            Pending::Google {
                account,
                existing,
                authorization,
            },
        )
    }

    /// Finishes a Google sign-in with the address the browser came back to, and keeps the
    /// account (its sign-in in the Keychain). Network.
    pub fn finish_google_sign_in(
        &self,
        request_id: String,
        callback_url: String,
    ) -> Result<Account> {
        let Some(Pending::Google {
            account,
            existing,
            authorization,
        }) = self.take_pending(&request_id, true)
        else {
            return Err(NimbraError::invalid(
                "That sign-in is over. Please start again.",
            ));
        };
        let config = self.google()?;
        let client = authorization
            .finish(config, &account, &callback_url)
            .map_err(|e| {
                let refused = NimbraError::from(e);
                if existing {
                    refused.for_account(&account)
                } else {
                    refused
                }
            })?;
        if existing {
            // A new sign-in for the same account: the connection opens again with it.
            locked(&self.open).remove(&account);
            return self
                .accounts()
                .into_iter()
                .find(|a| a.id == account)
                .ok_or_else(|| NimbraError::invalid("That account was removed meanwhile."));
        }
        let email = match mail::Provider::profile(&client) {
            Ok((email, _)) => email,
            Err(error) => {
                gmail::forget_refresh_token(&account);
                return Err(error.into());
            }
        };
        self.keep_account(AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id: account,
            email,
            name: String::new(),
            servers: None,
            oauth: None,
            aliases: Vec::new(),
            jmap: None,
            own: Default::default(),
        })
    }

    /// Starts a Microsoft sign-in that comes back to `redirect_uri` (for iOS,
    /// `msauth.<bundle id>://auth`, as registered). `account_id` signs in to that account
    /// again. `hint` is an address to fill in. Memory only: the browser talks to Microsoft.
    pub fn begin_microsoft_sign_in(
        &self,
        redirect_uri: String,
        account_id: Option<String>,
        hint: Option<String>,
    ) -> Result<SignInRequest> {
        let config = self.microsoft()?;
        let hint = match &account_id {
            Some(id) => Some(
                self.account(id)?
                    .filter(|a| kind_of(a) == AccountKind::Microsoft)
                    .map(|a| a.email)
                    .ok_or_else(|| NimbraError::invalid("That is not a Microsoft account here."))?,
            ),
            None => hint,
        };
        let (authorization, url) =
            microsoft::Authorization::start(config, &redirect_uri, hint.as_deref())?;
        self.pend(
            url,
            Pending::Microsoft {
                existing: account_id,
                authorization,
            },
        )
    }

    /// Finishes a Microsoft sign-in, checks that the mailbox lets Nimbra in over IMAP, and
    /// keeps the account. Network.
    pub fn finish_microsoft_sign_in(
        &self,
        request_id: String,
        callback_url: String,
    ) -> Result<Account> {
        let Some(Pending::Microsoft {
            existing,
            authorization,
        }) = self.take_pending(&request_id, false)
        else {
            return Err(NimbraError::invalid(
                "That sign-in is over. Please start again.",
            ));
        };
        let config = self.microsoft()?;
        let named = |error: anyhow::Error| match &existing {
            Some(id) => NimbraError::from(error).for_account(id),
            None => NimbraError::from(error),
        };
        let (signed_in, tokens) = authorization.finish(config, &callback_url).map_err(named)?;
        let servers = signed_in.servers();
        let email = signed_in.email;
        if let Some(id) = &existing {
            let expected = self
                .account(id)?
                .map(|a| a.email)
                .ok_or_else(|| NimbraError::invalid("That account was removed meanwhile."))?;
            microsoft::check_same_account(&expected, &email)?;
        } else if self.has_email(&email) {
            return Err(already_here(&email));
        }
        let tokens = Arc::new(tokens);
        imap_mail::check_login(&servers, Credential::Microsoft(tokens.clone())).map_err(named)?;
        let id = match existing {
            Some(id) => id,
            None => mail::new_account_id()?,
        };
        tokens.saved_as(&id)?;
        if self.account(&id)?.is_some() {
            locked(&self.open).remove(&id);
            return self
                .accounts()
                .into_iter()
                .find(|a| a.id == id)
                .ok_or_else(|| NimbraError::invalid("That account was removed meanwhile."));
        }
        self.keep_account(AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id,
            email,
            name: String::new(),
            servers: Some(servers),
            oauth: Some(microsoft::PROVIDER.to_string()),
            aliases: Vec::new(),
            jmap: None,
            own: Default::default(),
        })
    }

    /// Forgets a sign-in that was started and will not be finished (the user closed the
    /// browser). Memory only.
    pub fn cancel_sign_in(&self, request_id: String) {
        locked(&self.pending).remove(&request_id);
    }

    /// Finds an address's servers: the well-known providers, then autoconfig and MX
    /// records. Network.
    pub fn discover_servers(&self, email: String) -> Result<Discovery> {
        Ok(discover::discover(&email)?.into())
    }

    /// Adds an account with its own servers (found with `discover_servers`, or typed in),
    /// after checking that both servers take the password. Network.
    pub fn add_imap_account(
        &self,
        email: String,
        servers: MailServers,
        password: String,
    ) -> Result<Account> {
        let email = email.trim().to_string();
        if !mail::is_address(&email) {
            return Err(NimbraError::invalid("That is not an email address."));
        }
        if self.has_email(&email) {
            return Err(already_here(&email));
        }
        let servers = servers::Servers::from(&servers);
        let password = servers.normalize_password(&password);
        if password.is_empty() {
            return Err(NimbraError::invalid("The password is empty."));
        }
        servers
            .check()
            .map_err(|e| NimbraError::invalid(e.to_string()))?;
        check_password(&servers, &password)?;
        let id = mail::new_account_id()?;
        servers::store_password(&id, &password)?;
        self.keep_account(AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id,
            email,
            name: String::new(),
            servers: Some(servers),
            oauth: None,
            aliases: Vec::new(),
            jmap: None,
            own: Default::default(),
        })
    }

    /// Finds where an address's JMAP session is: Fastmail's for its own domains and for a
    /// domain whose mail Fastmail runs (its MX records), else the first place a server
    /// answers (asked without any token or password): where the domain's `_jmap._tcp` SRV
    /// record points within the address's own organisation (where the app's DNS resolver
    /// answers SRV), the domain's own `.well-known/jmap`, `mail.{domain}`'s, and last an SRV
    /// target of another organisation. A provider whose servers are known
    /// (`known_servers`: iCloud, Yahoo) is `None` without a lookup. A session of another
    /// organisation has `foreign_host`: show it and get the user's agreement before
    /// `add_jmap_account` or `add_jmap_password_account` sends anything there. `None` when
    /// there is none to be found: then IMAP is the way in (`discover_servers`). Network (MX
    /// and SRV lookups, then an HTTPS request to each place in turn; none for Fastmail's
    /// own domains and the known providers).
    pub fn discover_jmap(&self, email: String) -> Result<Option<JmapDiscovery>> {
        Ok(jmap::discover(&email)?.map(JmapDiscovery::from))
    }

    /// Adds a JMAP account (Fastmail's, say) with an API token, at `session_url` (as
    /// `discover_jmap` found it, or typed in: HTTPS only). The token goes to that server: when
    /// it is of another organisation than the address (`JmapDiscovery::foreign_host`, or
    /// `jmap_foreign_host` for a typed URL), the app shows its name and gets the user's
    /// agreement first. A `.well-known/jmap` URL that redirects to another organisation is
    /// `invalid` with nothing sent, and after signing in only redirects within the same
    /// origin are followed. Checks first that the token opens
    /// the session, may read and send mail, and sends as `email`; a refused token is
    /// `invalid` with what to do, and nothing is kept. The token is kept in the Keychain,
    /// never in the settings. An existing Fastmail account added over IMAP stays as it is.
    /// Network (the session and two requests), then Keychain and disk.
    pub fn add_jmap_account(
        &self,
        email: String,
        session_url: String,
        token: String,
    ) -> Result<Account> {
        let email = email.trim().to_string();
        if !mail::is_address(&email) {
            return Err(NimbraError::invalid("That is not an email address."));
        }
        if self.has_email(&email) {
            return Err(already_here(&email));
        }
        let token = jmap::clean_token(&token).map_err(|e| NimbraError::invalid(e.to_string()))?;
        let server = jmap::check_login(&email, &session_url, &token).map_err(jmap_refused)?;
        self.keep_jmap_account(email, server, &token)
    }

    /// Adds a JMAP account that signs in with its password (Stalwart's, and most servers'
    /// other than Fastmail; an app password works too), at `session_url` as
    /// `discover_jmap` found it. The password goes to that server: as for `add_jmap_account`,
    /// one of another organisation (`JmapDiscovery::foreign_host`, `jmap_foreign_host`) is
    /// shown to the user and agreed to first. `login` is the user name; when `None` the
    /// address signs in, and a password refused that looks like an API token is tried as
    /// one (Stalwart's API keys), so one field takes either. Checks
    /// it as `add_jmap_account` does; a refused password is `invalid` with what to do, and
    /// nothing is kept. The password is kept in the Keychain, never in the settings.
    /// Network (the session and two requests), then Keychain and disk.
    pub fn add_jmap_password_account(
        &self,
        email: String,
        session_url: String,
        password: String,
        login: Option<String>,
    ) -> Result<Account> {
        let email = email.trim().to_string();
        if !mail::is_address(&email) {
            return Err(NimbraError::invalid("That is not an email address."));
        }
        if self.has_email(&email) {
            return Err(already_here(&email));
        }
        let server = match login.filter(|login| !login.trim().is_empty()) {
            Some(login) => jmap::check_password_login(&email, &session_url, &login, &password),
            None => jmap::check_password_or_token(&email, &session_url, &password),
        }
        .map_err(jmap_refused)?;
        self.keep_jmap_account(email, server, &password)
    }

    /// Signs in to a JMAP account again with a new API token, or its password for an account
    /// that signs in with one (`Account::jmap_password`), after the old one was revoked,
    /// expired or changed (`SignedOut`). Checks it as adding the account does, then keeps
    /// it in the Keychain in place of the old one; the account keeps its id, its stored mail, its
    /// signatures and whatever waits to be sent. A refused token is `invalid`, and the old
    /// one is kept. Not for other kinds of account. Network, then Keychain and disk.
    pub fn update_jmap_token(&self, account_id: String, token: String) -> Result<Account> {
        let account = self
            .account(&account_id)?
            .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
        let Some(server) = account.jmap.clone() else {
            return Err(NimbraError::invalid(
                "That account does not sign in with an API token.",
            ));
        };
        // A password is kept as typed; a token trimmed (`clean_token`).
        let (server, secret) = match &server.login {
            Some(login) if !login.eq_ignore_ascii_case(&account.email) => (
                jmap::check_password_login(&account.email, &server.session_url, login, &token)
                    .map_err(jmap_refused)?,
                token,
            ),
            // Another server than Fastmail's takes the password or an API key, whichever
            // the account was added with.
            Some(_) | None if !server.is_fastmail() => (
                jmap::check_password_or_token(&account.email, &server.session_url, &token)
                    .map_err(jmap_refused)?,
                token,
            ),
            _ => {
                let token =
                    jmap::clean_token(&token).map_err(|e| NimbraError::invalid(e.to_string()))?;
                (
                    jmap::check_login(&account.email, &server.session_url, &token)
                        .map_err(jmap_refused)?,
                    token,
                )
            }
        };
        jmap::store_token(&account_id, &secret)?;
        self.change_settings(|settings| {
            if let Some(kept) = settings.accounts.iter_mut().find(|a| a.id == account_id) {
                kept.jmap = Some(server);
            }
            Ok(())
        })?;
        // The connection opens again with it; the store stays as it is.
        locked(&self.open).remove(&account_id);
        self.accounts()
            .into_iter()
            .find(|a| a.id == account_id)
            .ok_or_else(|| NimbraError::invalid("That account was removed meanwhile."))
    }

    /// Signs in to an account with its own servers again, with a new password (it was
    /// changed, or the server stopped taking the old one: `SignedOut`). Checks that both
    /// servers take it, as `add_imap_account` does, then keeps it in the Keychain in place
    /// of the old one; the account keeps its id, its stored mail, its signatures and
    /// whatever waits to be sent. A refused password is `SignedOut` for this account, and
    /// the old one is kept. Not for Gmail or Microsoft accounts, which sign in again in
    /// the browser. Network.
    pub fn update_imap_password(&self, account_id: String, password: String) -> Result<Account> {
        let account = self
            .account(&account_id)?
            .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
        let servers = match (&account.servers, kind_of(&account)) {
            (Some(servers), AccountKind::Imap) => servers.clone(),
            _ => {
                return Err(NimbraError::invalid(
                    "That account signs in with its provider, not a password.",
                ));
            }
        };
        let password = servers.normalize_password(&password);
        if password.is_empty() {
            return Err(NimbraError::invalid("The password is empty."));
        }
        check_password(&servers, &password).map_err(|e| e.for_account(&account_id))?;
        servers::store_password(&account_id, &password)?;
        // The connection opens again with it; the store stays as it is.
        locked(&self.open).remove(&account_id);
        self.accounts()
            .into_iter()
            .find(|a| a.id == account_id)
            .ok_or_else(|| NimbraError::invalid("That account was removed meanwhile."))
    }

    /// Removes an account from this device: its sign-in, its stored mail and its
    /// signatures, and with the last account Apple Contacts as handed over
    /// (`set_system_contacts`). A Google sign-in is ended at Google first
    /// (`accounts::sign_out`). Disk and Keychain; network (Google, best effort).
    pub fn remove_account(&self, account_id: String) -> Result<()> {
        if self.account(&account_id)?.is_none() {
            return Err(NimbraError::invalid("There is no such account."));
        }
        locked(&self.open).remove(&account_id);
        // As signing out on the Mac: whoever signs in next must not send its mail.
        for job in locked(&self.waiting)
            .remove(&account_id)
            .unwrap_or_default()
        {
            job.forget();
        }
        accounts::sign_out(&account_id);
        self.change_settings(|settings| {
            accounts::remove(settings, &account_id);
            Ok(())
        })?;
        if self.accounts().is_empty() {
            self.clear_system_contacts()?;
        }
        Ok(())
    }

    // -------------------------------------------------------------- mailboxes

    /// The account's own labels (IMAP: its folders), each with its colour. Network.
    pub fn labels(&self, account_id: String) -> Result<Vec<Label>> {
        let open = self.connect(&account_id)?;
        let mut labels = open.client.labels()?;
        listing::sort_labels(&mut labels);
        Self::keep_labels(&open, |kept| *kept = labels.clone())?;
        Ok(labels
            .into_iter()
            .map(|label| self.label_out(&account_id, label))
            .collect())
    }

    /// Gives one of the account's labels a colour (`#rrggbb`, one of `color_palette()`), or
    /// takes it off (`None`), as the Mac does: on the server where it keeps label colours
    /// (Gmail: the label shows it in Gmail too), else on this device. The label after it,
    /// to show in place of the one shown. Network (Gmail), else disk.
    pub fn set_label_color(
        &self,
        account_id: String,
        label_id: String,
        color: Option<String>,
    ) -> Result<Label> {
        let color = match color {
            Some(color) => Some(
                nimbra_core::label_colors::normalize(&color)
                    .ok_or_else(|| NimbraError::invalid("That is not a colour."))?,
            ),
            None => None,
        };
        let open = self.connect(&account_id)?;
        let meta: listing::Meta = open.store.load(listing::META).unwrap_or_default();
        let mut label = meta
            .labels
            .iter()
            .find(|l| l.id == label_id)
            .cloned()
            .ok_or(NimbraError::NotFound)?;
        if open.client.keeps_label_colors() {
            open.client.set_label_color(&label_id, color.as_deref())?;
            label.color = color.clone();
            let kept = label.clone();
            Self::keep_labels(&open, move |labels| {
                for l in labels.iter_mut().filter(|l| l.id == kept.id) {
                    l.color = kept.color.clone();
                }
            })?;
            // Kept on the server now: one picked on this device before would hide it.
            self.change_settings(|settings| {
                settings.set_label_color(&account_id, &label_id, None);
                Ok(())
            })?;
        } else {
            self.change_settings(|settings| {
                settings.set_label_color(&account_id, &label_id, color.as_deref());
                Ok(())
            })?;
        }
        Ok(self.label_out(&account_id, label))
    }

    /// Whether the account keeps each message in one folder (Zoho, or an IMAP server seen
    /// to move a message it was asked to copy): its labels are folders a thread moves to,
    /// so offer Move to rather than adding labels. Opens the account; no network of its own.
    pub fn folders_only(&self, account_id: String) -> Result<bool> {
        Ok(self.connect(&account_id)?.client.folders_only())
    }

    /// Whether the account keeps tags beside its folders (an IMAP server that keeps its own
    /// keywords; never Gmail, Proton Mail Bridge or an account that `folders_only`): its
    /// `labels` then include tags (`Label::tag`), added and removed with `relabel` and the
    /// like without moving anything, and made with `create_tag`. Offer them as labels and
    /// its folders in Move to. Opens the account; no network of its own (`false` until its
    /// inbox was first opened).
    pub fn keeps_tags(&self, account_id: String) -> Result<bool> {
        Ok(self.connect(&account_id)?.client.keeps_tags())
    }

    /// Unread and total threads for these labels ("INBOX", "STARRED", label ids). Network.
    ///
    /// For a Gmail account, Gmail counts each label over all mail, as the Mac shows it:
    /// a Split Inbox category (`CATEGORY_PERSONAL`, `CATEGORY_UPDATES`,
    /// `CATEGORY_PROMOTIONS`, `CATEGORY_SOCIAL`) counts its threads archived out of the
    /// inbox too, so a category's unread number can be more than its list in the inbox
    /// shows. "INBOX" counts only the inbox.
    ///
    /// An account sorted on this device counts the same labels, over its inbox. A category
    /// that is several labels' is their sum: Notifications `CATEGORY_UPDATES`,
    /// `CATEGORY_FORUMS` and `CATEGORY_SOCIAL`; `Priority` `CATEGORY_PERSONAL` and
    /// `CATEGORY_UPDATES`; `Other` `CATEGORY_FORUMS`, `CATEGORY_PROMOTIONS` and
    /// `CATEGORY_SOCIAL`.
    pub fn counts(&self, account_id: String, label_ids: Vec<String>) -> Result<Vec<LabelCount>> {
        let open = self.connect(&account_id)?;
        let counts = open.client.counts(&label_ids);
        Ok(label_ids
            .into_iter()
            .filter_map(|id| {
                let (unread, total) = *counts.get(&id)?;
                Some(LabelCount {
                    label_id: id,
                    unread,
                    total,
                })
            })
            .collect())
    }

    /// Searches the account's mail with Gmail-style search words (`from:`, `in:`, `before:`,
    /// `-`, `OR`...), which every kind of account answers in its own way (`nimbra_core::query`).
    /// Network.
    pub fn search(
        &self,
        account_id: String,
        query: String,
        page: Option<String>,
        limit: u32,
    ) -> Result<ThreadPage> {
        let query = query.trim();
        if query.is_empty() {
            return Ok(ThreadPage {
                threads: Vec::new(),
                next_page: None,
            });
        }
        let open = self.connect(&account_id)?;
        let limit = limit.clamp(1, 100) as usize;
        let (threads, next_page) =
            open.client
                .threads_page(mail::View::Search, Some(query), limit, page.as_deref())?;
        Ok(ThreadPage {
            threads: self.shown_rows(
                Some(&account_id),
                mail::View::Search,
                threads.iter().map(ThreadRow::from).collect(),
            ),
            next_page,
        })
    }

    /// One thread's row, fresh; for a message's row id (`messages_page`), that message's
    /// row. Network.
    pub fn thread_summary(&self, account_id: String, thread_id: String) -> Result<ThreadRow> {
        let open = self.connect(&account_id)?;
        Ok((&mail::row_of(&*open.client, &thread_id, false)?).into())
    }

    /// Several threads' rows, fresh, in the order given: each its row, or `None` when the
    /// thread is gone from the account. For what a notification is about, to tell whether
    /// it was read or left the inbox elsewhere when the inbox kept does not list it (it
    /// keeps only its newest threads). Gmail asks in batches of 50; other accounts, one
    /// thread at a time. A message's row id (`messages_page`) gives that message's row.
    /// Network.
    pub fn thread_summaries(
        &self,
        account_id: String,
        thread_ids: Vec<String>,
    ) -> Result<Vec<Option<ThreadRow>>> {
        if thread_ids.is_empty() {
            return Ok(Vec::new());
        }
        let open = self.connect(&account_id)?;
        let rows = mail::rows_of(&*open.client, &thread_ids, false)?;
        Ok(rows
            .iter()
            .map(|row| row.as_ref().map(ThreadRow::from))
            .collect())
    }

    /// What changed since `cursor` (`None`: start from now), and what to notify about, as
    /// the Mac decides: blocked mail (in the Blocked label, or from a blocked sender) is put
    /// away first and never notifies, the first few new threads are named and the rest
    /// counted. New mail filed in the user's own folders and labels is screened the same
    /// way while Preferences notify about it or count it on the badge, and notifies with
    /// the inbox's while they notify about all folders (`new_unread_elsewhere`). On the
    /// first look (no cursor) the account is swept: the Blocked label's newest senders are
    /// learnt, and blocked mail left in the inbox meanwhile (also mail that arrived already
    /// read) is put away. `SyncResult::notify` is false for an account muted on its own
    /// (`mute_account`) or in a muted Space, and for one turned off. For an account that
    /// notifies only about important mail (`set_important_only`), only that is named and
    /// counted. Network.
    pub fn check_for_changes(
        &self,
        account_id: String,
        cursor: Option<String>,
    ) -> Result<SyncResult> {
        let open = self.connect(&account_id)?;
        let preferences = self.preferences();
        // As the Mac: silent for a muted account or Space, and for one turned off.
        let notify = {
            let settings = locked(&self.settings);
            settings.notifies_account(&account_id) && !settings.is_off(&account_id)
        };
        let notify_filed = notify && preferences.notify_all_folders;
        let only = self.notifies_only(&account_id);
        let screen_filed = notify_filed || (preferences.badge && preferences.badge_all_folders);
        let fresh = |expired: bool| -> Result<SyncResult> {
            let (_, latest) = open.client.profile()?;
            Ok(SyncResult {
                cursor: latest,
                changed_threads: Vec::new(),
                new_unread_inbox: Vec::new(),
                new_unread_elsewhere: Vec::new(),
                named: Vec::new(),
                more_new: 0,
                notify,
                expired,
            })
        };
        let Some(cursor) = cursor.filter(|c| !c.is_empty()) else {
            blocking::sweep(&*open.client, &open.store);
            return fresh(false);
        };
        match open.client.history(&cursor) {
            Ok(changes) => {
                // As the Mac's `news_of`: filed mail is screened for blocked senders when it
                // notifies or counts, and named with the inbox's when it notifies.
                let inbox = changes.new_unread_inbox;
                let filed: Vec<String> = if screen_filed {
                    changes
                        .new_unread_elsewhere
                        .into_iter()
                        .filter(|t| !inbox.contains(t))
                        .collect()
                } else {
                    Vec::new()
                };
                let news = if notify_filed {
                    let all = inbox.iter().chain(&filed).cloned().collect();
                    new_important_mail(&*open.client, Some(&open.store), all, only)
                } else {
                    if !filed.is_empty() {
                        blocking::screen(&*open.client, &open.store, filed);
                    }
                    new_important_mail(&*open.client, Some(&open.store), inbox.clone(), only)
                };
                let (new_unread_inbox, new_unread_elsewhere) =
                    news.fresh.into_iter().partition(|t| inbox.contains(t));
                Ok(SyncResult {
                    cursor: changes.latest,
                    changed_threads: changes.threads,
                    new_unread_inbox,
                    new_unread_elsewhere,
                    named: news.named.iter().map(ThreadRow::from).collect(),
                    more_new: news.more as u32,
                    notify,
                    expired: false,
                })
            }
            Err(error) if error.is::<mail::HistoryExpired>() => fresh(true),
            Err(error) => Err(error.into()),
        }
    }

    /// The app icon's number: unread threads in every account's inbox, as last counted
    /// (each account once), and while Preferences count all folders
    /// (`badge_all_folders`) each account's unread in its own folders and labels as
    /// `count_unread_elsewhere` last counted it; 0 when the badge is off. As on the Mac,
    /// accounts turned off or muted (`mute_account`) do not count, nor those of a Space
    /// muted or kept off the badge (`hide_space_from_badge`). Disk.
    pub fn badge_count(&self) -> Result<u32> {
        let preferences = self.preferences();
        if !preferences.badge {
            return Ok(0);
        }
        let mut unread = HashMap::new();
        let mut elsewhere = HashMap::new();
        let accounts = {
            let settings = locked(&self.settings);
            let mut accounts = accounts_of(&settings);
            accounts.retain(|a| crate::account_settings::badges(&settings, &a.id));
            accounts
        };
        for account in accounts {
            // One that cannot be opened (signed out, or removed meanwhile) does not count.
            let Ok(open) = self.connect(&account.id) else {
                continue;
            };
            let meta: listing::Meta = open.store.load(listing::META).unwrap_or_default();
            let count = meta.counts.get("INBOX").map_or(0, |(unread, _)| *unread);
            if let Some(filed) = open.store.load::<u32>(UNREAD_ELSEWHERE) {
                elsewhere.insert(account.id.clone(), filed);
            }
            unread.insert(account.id, count);
        }
        let count = if preferences.badge_all_folders {
            settings::BadgeCount::AllFolders
        } else {
            settings::BadgeCount::Inbox
        };
        Ok(nimbra_core::notifying::badge(
            count,
            "",
            unread.get("").copied(),
            &unread,
            &elsewhere,
            |_| true,
        ))
    }

    /// Asks the server how many unread conversations the account has in the user's own
    /// folders and labels that are not also in the inbox (never Spam, Trash, Sent, Drafts,
    /// Archive or All Mail), and keeps the number for `badge_count`. For the badge while
    /// Preferences count all folders: call it with `check_for_changes` then. Network
    /// (one request on Gmail and JMAP; a STATUS for each folder on IMAP), then disk.
    pub fn count_unread_elsewhere(&self, account_id: String) -> Result<u32> {
        let open = self.connect(&account_id)?;
        let unread = open.client.unread_elsewhere()?;
        open.store.save(UNREAD_ELSEWHERE, &unread)?;
        Ok(unread)
    }

    /// When an opened thread counts as read (Preferences): at once (0), after a moment, or
    /// only when the user says so (`None`). Memory only.
    pub fn mark_read_after_ms(&self) -> Option<u32> {
        let choice = locked(&self.settings).mark_read;
        nimbra_core::notifying::mark_read_after(choice).map(|after| after.as_millis() as u32)
    }

    // -------------------------------------------------------------- reading

    /// An attachment's content; with the attachment id `nimbra-original` (the file a
    /// forward as an attachment keeps), the whole message as it arrived. Network.
    pub fn download_attachment(
        &self,
        account_id: String,
        message_id: String,
        attachment_id: String,
    ) -> Result<Vec<u8>> {
        let open = self.connect(&account_id)?;
        Ok(open.client.download(&message_id, &attachment_id)?)
    }

    // -------------------------------------------------------------- actions

    /// Done, star, read and the like. Offline, it waits in the account's queue and is made
    /// once the server can be reached (`catch_up`), as on the Mac. Network.
    pub fn apply(
        &self,
        account_id: String,
        thread_id: String,
        action: ThreadAction,
    ) -> Result<ActionOutcome> {
        let open = self.connect(&account_id)?;
        match open.client.change(&thread_id, action.change()) {
            Ok(()) => {
                if action.changes_counts() {
                    Self::recount_inbox(&open);
                }
                Ok(ActionOutcome::Done)
            }
            // Offline, or the server too busy for it now: it waits, as on the Mac.
            Err(error) if mail::retry_later(&error) => {
                nimbra_core::outbox::queue(&open.store, &thread_id, action.change())?;
                Ok(ActionOutcome::Queued)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// `apply` for many threads at once (a selection): sent in a few requests where the
    /// server can, with one outcome for each thread, in order. Those that could not go out
    /// for the connection wait in the queue together. Send a few hundred at most at a
    /// time, so the app can show progress and stop between batches. Network.
    pub fn apply_many(
        &self,
        account_id: String,
        thread_ids: Vec<String>,
        action: ThreadAction,
    ) -> Result<Vec<ThreadOutcome>> {
        let open = self.connect(&account_id)?;
        let change = action.change();
        let results = open.client.change_many(&thread_ids, change);
        let mut waiting = Vec::new();
        let outcomes: Vec<ThreadOutcome> = thread_ids
            .iter()
            .zip(results)
            .map(|(id, result)| match result {
                Ok(()) => ThreadOutcome::Done,
                // Offline, or the server too busy for it now: it waits.
                Err(error) if mail::retry_later(&error) => {
                    waiting.push((id.clone(), change.into()));
                    ThreadOutcome::Queued
                }
                Err(error) => ThreadOutcome::Failed {
                    reason: NimbraError::from(error).to_string(),
                },
            })
            .collect();
        if !waiting.is_empty() {
            nimbra_core::outbox::queue_all(&open.store, waiting)?;
        }
        if action.changes_counts() && outcomes.contains(&ThreadOutcome::Done) {
            Self::recount_inbox(&open);
        }
        Ok(outcomes)
    }

    /// `relabel` for many threads at once, one outcome for each, in order. Network.
    pub fn relabel_many(
        &self,
        account_id: String,
        thread_ids: Vec<String>,
        add: Vec<String>,
        remove: Vec<String>,
    ) -> Result<Vec<ThreadOutcome>> {
        let open = self.connect(&account_id)?;
        let add: Vec<&str> = add.iter().map(String::as_str).collect();
        let remove: Vec<&str> = remove.iter().map(String::as_str).collect();
        let outcomes: Vec<ThreadOutcome> = open
            .client
            .relabel_many(&thread_ids, &add, &remove)
            .into_iter()
            .map(|result| match result {
                Ok(()) => ThreadOutcome::Done,
                Err(error) => ThreadOutcome::Failed {
                    reason: NimbraError::from(error).to_string(),
                },
            })
            .collect();
        if Self::moves_inbox(&add, &remove) && outcomes.contains(&ThreadOutcome::Done) {
            Self::recount_inbox(&open);
        }
        Ok(outcomes)
    }

    /// Adds and removes labels in one change (a move: add the label, remove "INBOX").
    /// Network.
    pub fn relabel(
        &self,
        account_id: String,
        thread_id: String,
        add: Vec<String>,
        remove: Vec<String>,
    ) -> Result<()> {
        let open = self.connect(&account_id)?;
        let add: Vec<&str> = add.iter().map(String::as_str).collect();
        let remove: Vec<&str> = remove.iter().map(String::as_str).collect();
        open.client.relabel(&thread_id, &add, &remove)?;
        if Self::moves_inbox(&add, &remove) {
            Self::recount_inbox(&open);
        }
        Ok(())
    }

    /// A new label, unless one is already called that (in any case): then that one, as on
    /// the Mac. A path ("Parent/Child") makes it inside Parent, on every kind of account.
    /// Network (disk when it exists).
    pub fn create_label(&self, account_id: String, name: String) -> Result<Label> {
        let name = name.trim();
        if name.is_empty() {
            return Err(NimbraError::invalid("A label needs a name."));
        }
        let open = self.connect(&account_id)?;
        let meta: listing::Meta = open.store.load(listing::META).unwrap_or_default();
        // A tag by that name is another thing (`create_tag`): a folder is made beside it.
        let folders: Vec<_> = meta
            .labels
            .iter()
            .filter(|l| !l.is_tag())
            .cloned()
            .collect();
        if let Some(existing) = listing::label_named(&folders, name) {
            return Ok(self.label_out(&account_id, existing.clone()));
        }
        let label = open.client.create_label(name)?;
        let made = label.clone();
        Self::keep_labels(&open, move |kept| kept.push(made))?;
        Ok(self.label_out(&account_id, label))
    }

    /// A new tag (`Label::tag`), unless the account already has one that is the same tag
    /// on the server (a name that differs only in the case of its letters, as the engine
    /// tells them apart): then that one. Only on an account that `keeps_tags`; an error
    /// elsewhere. Nothing reaches the server until a thread gets it (`relabel`). Disk.
    pub fn create_tag(&self, account_id: String, name: String) -> Result<Label> {
        let name = name.trim();
        if name.is_empty() {
            return Err(NimbraError::invalid("A tag needs a name."));
        }
        let open = self.connect(&account_id)?;
        // The engine knows when two names are one tag (its id is its keyword's): the same
        // tag comes back with the id it has.
        let label = open.client.create_tag(name)?;
        let made = label.clone();
        Self::keep_labels(&open, move |kept| {
            if !kept.iter().any(|l| l.id == made.id) {
                kept.push(made);
            }
        })?;
        Ok(self.label_out(&account_id, label))
    }

    /// Renames a label by its path: "Parent/Child" moves it inside Parent (made when it is
    /// not there), a path without "/" to the top. The labels inside it move along, on every
    /// kind of account. The labels are read again after, as those inside are renamed (and
    /// an IMAP folder's id is its name): call `labels` or `mailboxes` for the new ones.
    /// Network.
    pub fn rename_label(&self, account_id: String, label_id: String, name: String) -> Result<()> {
        let name = name.trim().to_string();
        let open = self.connect(&account_id)?;
        let before: listing::Meta = open.store.load(listing::META).unwrap_or_default();
        open.client.rename_label(&label_id, &name)?;
        match open.client.labels() {
            Ok(mut labels) => {
                listing::sort_labels(&mut labels);
                if let Some(old) = before.labels.iter().find(|l| l.id == label_id) {
                    self.move_label_colors(&account_id, &before.labels, &labels, old, &name)?;
                }
                Self::keep_labels(&open, |kept| *kept = labels)
            }
            // Renamed all the same: the kept ones are put right on the next listing.
            Err(_) => Self::keep_labels(&open, |kept| {
                for label in kept.iter_mut().filter(|l| l.id == label_id) {
                    label.name = name.clone();
                }
            }),
        }
    }

    /// Deletes a label; the mail stays. Network.
    pub fn delete_label(&self, account_id: String, label_id: String) -> Result<()> {
        let open = self.connect(&account_id)?;
        open.client.delete_label(&label_id)?;
        Self::keep_labels(&open, |kept| kept.retain(|l| l.id != label_id))
    }

    /// Deletes a thread for good (Gmail may need `NeedsFullAccess` first). Network.
    pub fn delete_thread(&self, account_id: String, thread_id: String) -> Result<()> {
        let open = self.connect(&account_id)?;
        open.client.delete_thread(&thread_id)?;
        Self::recount_inbox(&open);
        Ok(())
    }

    /// Empty Trash or Empty Spam: deletes everything in the account's `bin` for good, every
    /// page of it, not only what a list has shown, as the Mac does (ask first). How many
    /// it deleted: messages where the provider deletes messages (Gmail, IMAP, JMAP),
    /// conversations elsewhere; 0 when it was empty. List the bin again after
    /// (`refresh_mailbox`), also after a failure, which leaves the rest where it is. A
    /// Gmail sign-in without full access fails with `NeedsFullAccess`. Network, and long
    /// for a big folder (Gmail: a request for each 500 messages listed and each 1000
    /// deleted).
    pub fn empty_bin(&self, account_id: String, bin: MessageBin) -> Result<u32> {
        let open = self.connect(&account_id)?;
        let bin = match bin {
            MessageBin::Trash => mail::Bin::Trash,
            MessageBin::Spam => mail::Bin::Spam,
        };
        let deleted = open.client.empty_bin(bin)?;
        Ok(u32::try_from(deleted).unwrap_or(u32::MAX))
    }

    /// Puts a thread away until `until_ms`, kept with its account as the macOS app keeps it:
    /// out of the inbox now, back unread when the time comes (`wake_due`).
    /// `only_if_no_reply` makes it a reminder. A message's row id (`messages_page`) puts its
    /// whole conversation away, as on the Mac: Snoozed lists conversations, and all of its
    /// rows leave the inbox. Network (disk when it is already out).
    pub fn snooze(
        &self,
        account_id: String,
        thread_id: String,
        until_ms: i64,
        only_if_no_reply: bool,
    ) -> Result<()> {
        let open = self.connect(&account_id)?;
        let thread_id = mail::thread_of_row(&thread_id).to_string();
        let row = match listing::find_kept(&open.store, &thread_id) {
            Some(row) => row,
            None => listing::Row::from_summary(open.client.summary(&thread_id, false)?),
        };
        let item = snooze::Snooze::new(&row, until_ms, only_if_no_reply);
        open.store
            .update(snooze::LIST, |list: &mut Vec<snooze::Snooze>| {
                snooze::put(list, std::slice::from_ref(&item))
            })?;
        if row.labels.iter().any(|label| label == "INBOX") {
            open.client.change(&thread_id, mail::Change::Archive)?;
            Self::recount_inbox(&open);
        }
        Ok(())
    }

    /// Snoozed threads and reminders, soonest first. Disk.
    pub fn snoozed(&self, account_id: String) -> Result<Vec<SnoozedThread>> {
        let open = self.connect(&account_id)?;
        let mut list = snooze::list(&open.store);
        list.sort_by_key(|item| item.until_ms);
        Ok(list.iter().map(SnoozedThread::from).collect())
    }

    /// Cancels a snooze (Undo): out of the list, and the thread back in the inbox. Takes a
    /// message's row id as `snooze` does. Network.
    pub fn unsnooze(&self, account_id: String, thread_id: String) -> Result<()> {
        let open = self.connect(&account_id)?;
        let thread_id = mail::thread_of_row(&thread_id).to_string();
        let mut had = false;
        open.store
            .update(snooze::LIST, |list: &mut Vec<snooze::Snooze>| {
                had = list.iter().any(|s| s.thread_id == thread_id);
                snooze::forget(list, std::slice::from_ref(&thread_id));
            })?;
        if had {
            open.client.change(&thread_id, mail::Change::Unarchive)?;
            Self::recount_inbox(&open);
        }
        Ok(())
    }

    /// Brings back the snoozes due by now, each through its own account. The ones that came
    /// back (to notify about: "Back from snooze", or for a reminder "No reply yet"). One
    /// that could not be checked (offline) stays for next time. Network.
    pub fn wake_due(&self, account_id: String) -> Result<Vec<SnoozedThread>> {
        let open = self.connect(&account_id)?;
        let mut back = Vec::new();
        for item in snooze::due(&snooze::list(&open.store), now_ms()) {
            let owner = item
                .mail
                .account
                .clone()
                .unwrap_or_else(|| account_id.clone());
            let Ok(theirs) = self.connect(&owner) else {
                continue;
            };
            if matches!(
                snooze::wake_kept(&open.store, &*theirs.client, &item),
                Ok(true)
            ) {
                Self::recount_inbox(&theirs);
                back.push(SnoozedThread::from(&item));
            }
        }
        Ok(back)
    }

    /// Blocks a sender, as the Mac does: on the account's list from now on, their threads
    /// in the inbox put away in the Blocked label (made when there is none), and
    /// `thread_id` (theirs, open in `from`) moved there as Move to does (for a message's row
    /// id, that message). Their mail never notifies. Network.
    pub fn block_sender(
        &self,
        account_id: String,
        address: String,
        thread_id: Option<String>,
        from: Mailbox,
    ) -> Result<()> {
        let address = mail::address_of(&address).to_lowercase();
        if !mail::is_address(&address) {
            return Err(NimbraError::invalid("That is not an email address."));
        }
        let open = self.connect(&account_id)?;
        let (label, _) = blocking::block(&*open.client, &open.store, &address)?;
        if let Some(thread_id) = thread_id {
            self.move_to_label(account_id, thread_id, label, from)?;
        }
        Ok(())
    }

    /// Unblocks a sender: off the list, never learnt again from their mail still in the
    /// Blocked label, and `thread_id` (theirs) out of the Blocked label and back in the
    /// inbox. Their other threads stay in the label. The list is saved once the thread has
    /// moved: offline, it fails and the sender stays blocked. For a message's row id its
    /// whole conversation moves: one message of it left in the label would keep all of it
    /// hidden. Network (disk without a thread).
    pub fn unblock_sender(
        &self,
        account_id: String,
        address: String,
        thread_id: Option<String>,
    ) -> Result<()> {
        let open = self.connect(&account_id)?;
        let thread = thread_id.as_deref().map(mail::thread_of_row);
        blocking::unblock(&*open.client, &open.store, &address, thread)?;
        Ok(())
    }

    /// Move to Inbox from `from`: out of Spam (not spam) or Trash (restored), else out of
    /// the archive. From the Blocked label (or for a thread kept as carrying it), the thread
    /// also leaves that label, and its sender (the latest message from someone other than
    /// the user) is unblocked as `unblock_sender` does: off the block list, and never learnt
    /// again from their mail still in the label. Otherwise the thread would stay hidden from
    /// the inbox and the next sweep would put it back. Offline, a plain move waits as
    /// `apply` does; one out of the Blocked label fails as offline and leaves the block list
    /// as it was. A message's row id moves that message alone, but out of the Blocked label
    /// its whole conversation, as `unblock_sender`. Network.
    pub fn move_to_inbox(
        &self,
        account_id: String,
        thread_id: String,
        from: Mailbox,
    ) -> Result<ActionOutcome> {
        let (view, label) = from.view();
        let change = listing::to_inbox(view);
        let open = self.connect(&account_id)?;
        let thread = mail::thread_of_row(&thread_id);
        let Some(blocked) = blocking::label_to_leave(&open.store, view, label, thread) else {
            return self.apply(account_id, thread_id, ThreadAction::from_change(change));
        };
        blocking::release(&*open.client, &open.store, thread, change, &blocked)?;
        Self::recount_inbox(&open);
        Ok(ActionOutcome::Done)
    }

    /// Move to a label from `from`: the label added and, from an inbox (one account's, All
    /// inboxes or a Split Inbox category), out of the inbox: a move, not a copy, as on the
    /// Mac. Network.
    pub fn move_to_label(
        &self,
        account_id: String,
        thread_id: String,
        label_id: String,
        from: Mailbox,
    ) -> Result<()> {
        let open = self.connect(&account_id)?;
        let (view, _) = from.view();
        let leaves: &[&str] = if listing::inbox_like(view) {
            &["INBOX"]
        } else {
            &[]
        };
        open.client
            .relabel(&thread_id, &[label_id.as_str()], leaves)?;
        if !leaves.is_empty() {
            Self::recount_inbox(&open);
        }
        Ok(())
    }

    /// Disk.
    pub fn blocked_senders(&self, account_id: String) -> Result<Vec<String>> {
        let open = self.connect(&account_id)?;
        Ok(blocking::load(&open.store).senders)
    }

    // -------------------------------------------------------------- drafts and sending

    /// The draft in a thread (Drafts lists threads), or in a message row's thread. Network.
    pub fn draft_for_thread(&self, account_id: String, thread_id: String) -> Result<DraftMessage> {
        let open = self.connect(&account_id)?;
        let thread = mail::thread_of_row(&thread_id);
        Ok(open.client.draft_for_thread(thread)?.into())
    }

    /// A draft by its id, which stays the same across saves (its thread may not: see
    /// `SavedDraft`). `NotFound` when Drafts no longer has it. Network.
    pub fn draft(&self, account_id: String, draft_id: String) -> Result<DraftMessage> {
        let open = self.connect(&account_id)?;
        Ok(open.client.draft(&draft_id)?.into())
    }

    /// Saves a draft, new or over `draft_id`. Where it is now: its id, and the thread
    /// Drafts lists it in. Network.
    pub fn save_draft(
        &self,
        account_id: String,
        draft_id: Option<String>,
        message: OutgoingMessage,
    ) -> Result<SavedDraft> {
        let open = self.connect(&account_id)?;
        let outgoing = self.outgoing(&account_id, &message);
        Ok(open
            .client
            .save_draft(draft_id.as_deref(), &outgoing)?
            .into())
    }

    /// Whether a draft being edited is still in the account's Drafts, to ask now and then
    /// while its message is open (it may have been sent or discarded on another device),
    /// as the Mac does: `saved`, `deleted`, or `sentElsewhere` when it is gone and a message
    /// in its thread (`thread_id`, as its last save gave it) was sent at or after
    /// `saved_at_ms`, its last save. Gone either way, the next save makes a new draft
    /// (`save_draft` with no id); say which. Only Gmail tells a sent one apart: elsewhere
    /// a gone draft is `deleted`. An error (offline, say) tells nothing: ask again later.
    /// Network.
    pub fn draft_state(
        &self,
        account_id: String,
        draft_id: String,
        thread_id: Option<String>,
        saved_at_ms: i64,
    ) -> Result<DraftState> {
        let open = self.connect(&account_id)?;
        if open.client.draft_exists(&draft_id)? {
            return Ok(DraftState::Saved);
        }
        let sent = thread_id
            .filter(|thread| !thread.is_empty())
            .is_some_and(|thread| {
                open.client
                    .sent_since(&thread, saved_at_ms)
                    .unwrap_or(false)
            });
        Ok(if sent {
            DraftState::SentElsewhere
        } else {
            DraftState::Deleted
        })
    }

    /// Network.
    pub fn delete_draft(&self, account_id: String, draft_id: String) -> Result<()> {
        let open = self.connect(&account_id)?;
        open.client.delete_draft(&draft_id)?;
        Ok(())
    }

    // -------------------------------------------------------------- contacts

    /// Address suggestions for what is typed, best first, as the Mac ranks them: what every
    /// account on the device learnt of the people it writes with, the account the message
    /// is written from (`account_id`) counting double, and Apple Contacts
    /// (`set_system_contacts`), which count for more and give the name shown. Each address
    /// once. Never the user's own addresses, nor anyone already in the field (`present`).
    /// Disk, no network.
    pub fn suggest_contacts(
        &self,
        account_id: String,
        query: String,
        present: Vec<String>,
    ) -> Result<Vec<Person>> {
        let accounts = self.accounts();
        let mine: Vec<String> = accounts.iter().map(|a| a.email.to_lowercase()).collect();
        let present: Vec<String> = present.iter().map(|a| a.trim().to_lowercase()).collect();
        let open: Vec<(String, Arc<Open>)> = accounts
            .into_iter()
            .filter_map(|a| Some((a.id.clone(), self.connect(&a.id).ok()?)))
            .collect();
        let books = open
            .iter()
            .filter_map(|(id, open)| Some((id.as_str(), open.client.contacts()?.as_ref())));
        let saved = self.saved_matches(query.trim(), contacts::SHOWN);
        Ok(contacts::rank_with(
            query.trim(),
            &account_id,
            saved,
            books,
            std::iter::empty(),
            &mine,
            &present,
        )
        .iter()
        .map(Person::from)
        .collect())
    }

    /// Pause `contact_scan_pause_seconds` before each step, as the Mac does, and stop when it
    /// says there is no more; what was learnt is kept, so the scan resumes where it was.
    /// Learns a little more about who the account writes with (one page of Sent or of the
    /// mail that came in). Whether there is more to learn. Network.
    pub fn learn_contacts(&self, account_id: String) -> Result<bool> {
        let open = self.connect(&account_id)?;
        match open.client.contacts() {
            Some(book) => Ok(book.scan_step(&*open.client)?),
            None => Ok(false),
        }
    }

    // -------------------------------------------------------------- signatures

    /// The account's signatures, and which one is its default. Memory only.
    pub fn signatures(&self, account_id: String) -> Vec<SignatureInfo> {
        let settings = locked(&self.settings);
        let default = settings
            .default_signature(&account_id)
            .map(|s| s.id.clone());
        settings
            .signatures_of(&account_id)
            .map(|s| SignatureInfo {
                id: s.id.clone(),
                account_id: s.account.clone(),
                name: s.name.clone(),
                html: s.html.clone(),
                is_default: default.as_deref() == Some(s.id.as_str()),
            })
            .collect()
    }

    /// A new, empty signature for the account. Its id. Disk.
    pub fn add_signature(&self, account_id: String) -> Result<String> {
        let mut made = None;
        self.change_settings(|settings| {
            made = settings.add_signature(&account_id);
            Ok(())
        })?;
        made.ok_or_else(|| NimbraError::invalid("A signature could not be added."))
    }

    /// Changes a signature. Its HTML is cleaned before it is kept (`signature::clean`).
    /// Disk.
    pub fn update_signature(&self, signature_id: String, name: String, html: String) -> Result<()> {
        let html = signature::clean(&html);
        self.change_settings(|settings| {
            let kept = settings
                .signatures
                .iter_mut()
                .find(|s| s.id == signature_id)
                .ok_or_else(|| NimbraError::invalid("There is no such signature."))?;
            kept.name = name.trim().to_string();
            kept.html = html;
            Ok(())
        })
    }

    /// Deletes a signature, and its place as any default. Disk.
    pub fn delete_signature(&self, signature_id: String) -> Result<()> {
        self.change_settings(|settings| {
            settings.delete_signature(&signature_id);
            Ok(())
        })
    }

    /// The signature a message from `from` starts with: the alias's own when one was
    /// chosen (`set_alias_signature`), else the account's default. `from`: the alias's
    /// address, or `None` (or the account's own address) for the account's. Memory only.
    pub fn signature_for(&self, account_id: String, from: Option<String>) -> Option<SignatureInfo> {
        let settings = locked(&self.settings);
        let signature = settings.default_signature_from(&account_id, from.as_deref())?;
        Some(SignatureInfo {
            id: signature.id.clone(),
            account_id: signature.account.clone(),
            name: signature.name.clone(),
            html: signature.full_html(),
            is_default: settings
                .default_signature(&account_id)
                .is_some_and(|d| d.id == signature.id),
        })
    }

    /// What was chosen for the alias `address` (`set_alias_signature`): its account's
    /// default, or its own signature or none. A chosen signature that is gone or no longer
    /// the account's reads as following the account, as `signature_for` uses it. Memory
    /// only.
    pub fn alias_signature(&self, account_id: String, address: String) -> AliasSignatureChoice {
        let settings = locked(&self.settings);
        let follows = AliasSignatureChoice {
            follows_account: true,
            signature_id: None,
        };
        match settings.alias_signature_choice(&account_id, &address) {
            None => follows,
            Some(settings::AliasSignature::None) => AliasSignatureChoice {
                follows_account: false,
                signature_id: None,
            },
            Some(settings::AliasSignature::Own(id)) => {
                if settings.signatures_of(&account_id).any(|s| s.id == id) {
                    AliasSignatureChoice {
                        follows_account: false,
                        signature_id: Some(id.to_string()),
                    }
                } else {
                    follows
                }
            }
        }
    }

    /// The signature mail from the alias `address` starts with: `follow_account` for its
    /// account's default, else `signature_id` (`None`: no signature). Disk.
    pub fn set_alias_signature(
        &self,
        account_id: String,
        address: String,
        follow_account: bool,
        signature_id: Option<String>,
    ) -> Result<()> {
        self.change_settings(|settings| {
            settings.set_alias_signature(
                &account_id,
                &address,
                (!follow_account).then_some(signature_id.as_deref()),
            );
            Ok(())
        })
    }

    /// Makes the signature Gmail keeps for `address` one of the account's, named after it:
    /// for an alias, the alias's own (`Alias.gmail_signature`); for the account's own
    /// address, the account's default (`Account.gmail_signature`). Its id. Disk.
    pub fn import_gmail_signature(&self, account_id: String, address: String) -> Result<String> {
        let mut made = None;
        self.change_settings(|settings| {
            let html = settings
                .accounts
                .iter()
                .find(|a| a.id == account_id)
                .and_then(|a| {
                    if a.email.trim().eq_ignore_ascii_case(address.trim()) {
                        Some(a.own.gmail_signature.clone())
                    } else {
                        a.alias(&address).map(|a| a.gmail_signature.clone())
                    }
                })
                .unwrap_or_default();
            made = settings.import_gmail_signature(&account_id, &address, &html);
            Ok(())
        })?;
        made.ok_or_else(|| NimbraError::invalid("The signature could not be imported."))
    }

    /// `None`: no signature by default. Disk.
    pub fn set_default_signature(
        &self,
        account_id: String,
        signature_id: Option<String>,
    ) -> Result<()> {
        self.change_settings(|settings| {
            settings.set_default_signature(&account_id, signature_id.as_deref());
            Ok(())
        })
    }

    // -------------------------------------------------------------- brand logos

    /// Deprecated: `sender_picture` gives the same logo as a bitmap (`AvatarSourceId.business`),
    /// with the user's other sources and their order.
    ///
    /// The brand logo of a domain (a row's `brand_domain`): an SVG of at most 32 KB, or
    /// `None` when the domain has none to show (no enforced DMARC policy, no BIMI record,
    /// or a logo that is not one). Kept once for every account, a found logo for a week
    /// and that there is none for a day, so the brand's server learns that it was asked,
    /// not when or how often its mail was read. Errors (offline, a resolver that does not
    /// answer TXT) are not kept: ask again later. The SVG comes from the sender's server:
    /// draw it as an image only, never in a web view. DNS and network on a miss (the TXT
    /// lookups go to `DnsResolver::txt` when the app set one), else disk.
    pub fn brand_logo(&self, domain: String) -> Result<Option<Vec<u8>>> {
        let store = self.brands()?;
        Ok(nimbra_core::bimi::logo(&store, &domain)?)
    }

    // -------------------------------------------------------------- sender pictures

    /// Where sender pictures come from, in the order they are asked, each on or off: every
    /// source once (one this version has not been told about yet at its default place).
    /// Memory only.
    pub fn avatar_sources(&self) -> Vec<AvatarSource> {
        AvatarSource::all_from(&locked(&self.settings))
    }

    /// Sets the order of the sources of sender pictures and which are on, and saves it. A
    /// source repeated counts once, at its first place; one left out keeps its default
    /// place and switch (only `business` is on by default). Pictures kept stay kept, as
    /// they are kept per source. Disk.
    pub fn set_avatar_sources(&self, sources: Vec<AvatarSource>) -> Result<()> {
        let settings: Vec<_> = sources.iter().map(AvatarSource::setting).collect();
        self.change_settings(|kept| {
            kept.set_avatar_sources(&settings);
            Ok(())
        })
    }

    /// The picture of whoever sent mail from `address`, from the first source that has one
    /// in the user's order (`avatar_sources`), at `pixels` (the size drawn, in pixels): kept
    /// for every account, a picture for a week and that a source has none for a day.
    /// `None` when no source has one, `authenticity` is `fail`, or `address` is not one;
    /// `business` is asked only on `pass`, the rest unless it is `fail`. `apple` is the thumbnail of a card with the
    /// address in Apple Contacts (`set_system_contacts`), read from there each time. An
    /// error only when nothing was found and a source could not be asked now (offline, a
    /// server error): ask again later. Network (DNS, Gravatar, the brand's and the sender's
    /// web servers) on a miss, else disk.
    pub fn sender_picture(
        &self,
        address: String,
        authenticity: Authenticity,
        pixels: u32,
    ) -> Result<Option<SenderPicture>> {
        let request = avatars::AvatarRequest {
            address,
            authenticity: authenticity.into(),
            pixels,
        };
        let sources = locked(&self.settings).avatar_order();
        let store = self.avatars()?;
        let book = self.system_book().ok();
        let contacts = book.as_deref().map(|b| b as &dyn avatars::ContactPhotos);
        Ok(avatars::picture_with(&store, &sources, &request, contacts)?.map(SenderPicture::from))
    }

    /// The pictures `sender_picture` would give from what is kept alone, one for each
    /// request in order (at most 1000; `None` past them): to draw the faces already known in
    /// the first frame, then ask `sender_picture` for the `None`s. `None` also while a
    /// source before the one with a picture has not been asked yet. No network: disk (and
    /// the Keychain the first time).
    pub fn cached_sender_pictures(
        &self,
        requests: Vec<SenderPictureRequest>,
    ) -> Vec<Option<SenderPicture>> {
        const MOST: usize = 1000;
        let sources = locked(&self.settings).avatar_order();
        let Ok(store) = self.avatars() else {
            return vec![None; requests.len()];
        };
        let book = self.system_book().ok();
        let contacts = book.as_deref().map(|b| b as &dyn avatars::ContactPhotos);
        requests
            .iter()
            .enumerate()
            .map(|(index, request)| {
                (index < MOST)
                    .then(|| avatars::cached_with(&store, &sources, &request.into(), contacts))
                    .flatten()
                    .map(SenderPicture::from)
            })
            .collect()
    }

    /// Forgets every sender picture and brand logo kept, and that a source had none, so
    /// each is asked for again (Settings › Privacy, with `clear_kept_mail`). Disk (and the
    /// Keychain the first time).
    pub fn clear_avatar_cache(&self) -> Result<()> {
        avatars::clear(&*self.avatars()?);
        avatars::clear(&*self.brands()?);
        Ok(())
    }

    // -------------------------------------------------------------- privacy

    /// Clears the mail kept on this device for every account, as the Mac's Settings ›
    /// Privacy does for its account (`accounts::clear_kept_mail`): the lists, threads and
    /// everything else each account's store holds, also the snoozes and reminders kept on
    /// the device, changes and messages waiting for the connection, the blocked senders,
    /// the addresses learnt for suggestions and the profile photo; and Apple Contacts as
    /// handed over (`set_system_contacts`: hand them over again if they are still on). The
    /// mail on the server,
    /// the sign-ins, the settings and the brand logos stay; mailboxes are downloaded again
    /// as they are opened. An account whose store cannot be opened (signed out) is left
    /// out. Disk (and the Keychain for a store not opened yet).
    pub fn clear_kept_mail(&self) {
        for account in self.accounts() {
            // Those turned off too: what they keep is mail on this device as well.
            if let Ok(open) = self.connect_even_off(&account.id) {
                Self::clear_kept(&open);
            }
        }
        let _ = self.clear_system_contacts();
    }

    /// What each account takes on this device, in the accounts' order, for Settings ›
    /// Storage: its encrypted store (the lists, threads and bodies kept, the profile
    /// photo, snoozes, what waits for the connection, the addresses learnt). Sender
    /// pictures and brand logos are every account's and not counted. Waits first (up to
    /// ten seconds) for what was handed over to be written, so a clear just made shows as
    /// freed. An account whose store cannot be opened counts 0. Disk (and the Keychain for
    /// a store not opened yet).
    pub fn storage(&self) -> Vec<AccountStorage> {
        store::flush(std::time::Instant::now() + std::time::Duration::from_secs(10));
        self.accounts()
            .into_iter()
            .map(|account| {
                let open = locked(&self.open).get(&account.id).cloned();
                let bytes = match open {
                    Some(open) => open.store.size_on_disk(),
                    None => Store::open_quietly(&account.id)
                        .map(|store| store.size_on_disk())
                        .unwrap_or(0),
                };
                AccountStorage {
                    account_id: account.id,
                    bytes,
                }
            })
            .collect()
    }

    /// `clear_kept_mail` for one account: its lists, threads and everything else its store
    /// holds, also its snoozes and reminders kept on this device, changes and messages
    /// waiting for the connection, its blocked senders, the addresses it learnt and its
    /// profile photo (a picture the user chose stays). The mail on the server, the sign-in
    /// and the settings stay; its mailboxes are downloaded again as they are opened. Ask
    /// `storage` again after for the space freed. A signed-out account fails with
    /// `SignedOut`. Disk.
    pub fn clear_account_mail(&self, account_id: String) -> Result<()> {
        let open = self.connect_even_off(&account_id)?;
        Self::clear_kept(&open);
        Ok(())
    }

    // -------------------------------------------------------------- preferences

    /// The preferences, as set. Memory only.
    pub fn preferences(&self) -> Preferences {
        Preferences::from(&*locked(&self.settings))
    }

    /// Changes the preferences and saves them. Disk.
    pub fn set_preferences(&self, preferences: Preferences) -> Result<()> {
        self.change_settings(|settings| {
            preferences.apply_to(settings);
            Ok(())
        })
    }
}

/// The sign-in clients `config` names, asking for push when it says so.
pub(crate) fn clients(
    config: &EngineConfig,
) -> Result<(Option<gmail::Config>, Option<microsoft::Config>)> {
    let google = match config.google_client_id.as_deref() {
        Some(id) => Some(
            gmail::Config::new(id, config.google_client_secret.as_deref())
                .ok_or_else(|| NimbraError::invalid("The Google client id is empty."))?,
        ),
        None => None,
    };
    let microsoft = match config.microsoft_client_id.as_deref() {
        Some(id) => Some(
            microsoft::Config::new(id)
                .ok_or_else(|| NimbraError::invalid("The Microsoft client id is not a GUID."))?,
        ),
        None => None,
    };
    if config.push {
        return Ok((
            google.map(gmail::Config::with_push),
            microsoft.map(microsoft::Config::with_push),
        ));
    }
    Ok((google, microsoft))
}

/// Checks that both servers take the password (`accounts::check_password`), incoming
/// first. A certificate for other names says which server and the name to offer
/// (`NimbraError::CertificateName`). Network.
fn check_password(servers: &servers::Servers, password: &str) -> Result<()> {
    imap_mail::check_login(servers, Credential::Password(password.to_string()))
        .map_err(|error| certificate_name(servers, error, true))?;
    nimbra_core::smtp::check_login(
        &servers.smtp,
        servers.smtp_username(),
        &servers::Secret::Password(password.to_string()),
    )
    .map_err(|error| certificate_name(servers, error, false))
}

/// `error` from checking the incoming (`incoming`) or outgoing server, with the name to
/// offer when its certificate is for other names, as the Mac's `certificate_fix` finds
/// it: the first of `tls::names_to_try` whose server answers with its certificate checked
/// (TLS from the start), or whose name is found (STARTTLS, which needs the protocol to
/// reach). Only a name of the same organisation as the server or the address
/// (`tls::same_organisation`): anyone on the way can answer with a certificate for a name
/// of their own, and the apps sign in to the name offered at one tap. No password goes there. Network (for that error only).
fn certificate_name(
    servers: &servers::Servers,
    error: anyhow::Error,
    incoming: bool,
) -> NimbraError {
    use std::net::ToSocketAddrs as _;
    let Some(nimbra_core::tls::CertificateProblem::OtherName { host, names }) =
        error.downcast_ref::<nimbra_core::tls::CertificateProblem>()
    else {
        return error.into();
    };
    let (server, kind) = if incoming {
        (&servers.imap, "imap")
    } else {
        (&servers.smtp, "smtp")
    };
    let suggested = nimbra_core::tls::names_to_try(names, host, kind)
        .into_iter()
        .filter(|name| nimbra_core::tls::same_organisation(name, host, &servers.username))
        .find(|name| match server.security {
            servers::Security::Tls => nimbra_core::tls::connect(name, server.port).is_ok(),
            servers::Security::StartTls => (name.as_str(), server.port)
                .to_socket_addrs()
                .is_ok_and(|mut found| found.next().is_some()),
        });
    NimbraError::CertificateName {
        incoming,
        host: host.clone(),
        names: names.clone(),
        suggested,
    }
}

/// A JMAP sign-in the server refused, or one that cannot be used: its reason, to show.
fn jmap_refused(error: anyhow::Error) -> NimbraError {
    if error.is::<jmap::Refused>() {
        NimbraError::invalid(error.to_string())
    } else {
        error.into()
    }
}

fn already_here(email: &str) -> NimbraError {
    NimbraError::invalid(format!("{email} is already here."))
}

/// The accounts in `settings`, in their order, as `Engine::accounts` lists them.
pub(crate) fn accounts_of(settings: &Settings) -> Vec<Account> {
    let default = settings.default_account().map(String::from);
    settings
        .accounts
        .iter()
        .map(|account| Account {
            id: account.id.clone(),
            email: account.email.clone(),
            kind: kind_of(account),
            is_default: default.as_deref() == Some(account.id.as_str()),
            aliases: account
                .aliases
                .iter()
                .map(|a| Alias::of(settings, account, a))
                .collect(),
            fastmail: account.jmap.as_ref().is_some_and(|s| s.is_fastmail()),
            jmap_password: account.jmap.as_ref().is_some_and(|s| s.uses_password()),
            reply_to: account.own.reply_to.clone(),
            gmail_signature: !account.own.gmail_signature.is_empty()
                && !settings.has_signature_html(&account.id, &account.own.gmail_signature),
            nickname: account.nickname.clone(),
            color: account.color.clone(),
            space: settings.space_of(&account.id).to_string(),
            off: settings.is_off(&account.id),
            muted: settings.muted_accounts.contains(&account.id),
            always_bcc: settings.always_bcc_of(&account.id).to_vec(),
            shared_mailboxes: account
                .shared_mailboxes
                .iter()
                .map(|m| m.address.clone())
                .collect(),
        })
        .collect()
}

pub(crate) fn kind_of(account: &AccountRef) -> AccountKind {
    account.kind().into()
}

impl Engine {
    /// The accounts the app lists in the Space shown (`space_accounts`), in their order:
    /// every account that is on when there are no Spaces.
    pub(crate) fn listed_accounts(&self) -> Vec<Account> {
        let settings = locked(&self.settings);
        let listed = crate::spaces::listed_ids(&settings);
        let mut accounts = accounts_of(&settings);
        accounts.retain(|a| listed.contains(&a.id));
        accounts
    }

    /// `message` as it is sent from `account_id`: with the Reply-To of the alias it is from
    /// (`AccountRef::reply_to`) when it names none. Memory only.
    pub(crate) fn outgoing(&self, account_id: &str, message: &OutgoingMessage) -> mail::Outgoing {
        let mut outgoing = mail::Outgoing::from(message);
        if outgoing.reply_to.is_none() {
            let settings = locked(&self.settings);
            outgoing.reply_to = settings
                .accounts
                .iter()
                .find(|a| a.id == account_id)
                .and_then(|a| a.reply_to(outgoing.from.as_ref()));
        }
        outgoing
    }

    /// Clears what one account keeps on the device (`clear_kept_mail`).
    fn clear_kept(open: &Open) {
        accounts::clear_kept_mail(&open.store, &*open.client);
    }

    /// The store brand logos are kept in, opened on first use. Disk and Keychain.
    fn brands(&self) -> Result<Arc<Store>> {
        Self::shared(&self.brands, "brands")
    }

    /// Whether the user has the Gravatar source of pictures on (`avatar_sources`).
    fn gravatar_on(&self) -> bool {
        locked(&self.settings)
            .avatar_order()
            .contains(&avatars::Source::Gravatar)
    }

    /// The store sender pictures are kept in, opened on first use. Disk and Keychain.
    fn avatars(&self) -> Result<Arc<Store>> {
        Self::shared(&self.avatars, "avatars")
    }

    fn shared(slot: &Mutex<Option<Arc<Store>>>, name: &str) -> Result<Arc<Store>> {
        let mut kept = locked(slot);
        if let Some(store) = kept.as_ref() {
            return Ok(store.clone());
        }
        let store = Arc::new(Store::open_shared(name)?);
        *kept = Some(store.clone());
        Ok(store)
    }

    pub(crate) fn google(&self) -> Result<&gmail::Config> {
        self.google
            .as_ref()
            .ok_or_else(|| NimbraError::invalid("Google sign-in is not set up in this app."))
    }

    pub(crate) fn microsoft(&self) -> Result<&microsoft::Config> {
        self.microsoft
            .as_ref()
            .ok_or_else(|| NimbraError::invalid("Microsoft sign-in is not set up in this app."))
    }

    pub(crate) fn account(&self, id: &str) -> Result<Option<AccountRef>> {
        Ok(locked(&self.settings)
            .accounts
            .iter()
            .find(|a| a.id == id)
            .cloned())
    }

    fn has_email(&self, email: &str) -> bool {
        // Not `accounts::duplicate_of`: it skips an id, and the first account's is "".
        locked(&self.settings)
            .accounts
            .iter()
            .any(|a| a.email.eq_ignore_ascii_case(email))
    }

    /// After a change the server took that can change the inbox (read, Done, a move): the
    /// inbox's unread and total as the server counts them now, kept for `badge_count` and
    /// `cached_counts`, which otherwise hold the last listing's until the next refresh.
    /// Only once the inbox was listed; a count that fails keeps the last one. Network (one
    /// request), then disk.
    pub(crate) fn recount_inbox(open: &Open) {
        if open.store.load::<listing::Meta>(listing::META).is_none() {
            return;
        }
        let Some(&inbox) = open.client.counts(&["INBOX".to_string()]).get("INBOX") else {
            return;
        };
        // The action was made: a count that cannot be kept is caught up by the next listing.
        let _ = open
            .store
            .update(listing::META, |meta: &mut listing::Meta| {
                meta.counts.insert("INBOX".to_string(), inbox);
            });
    }

    /// Whether a relabel takes threads into or out of the inbox.
    fn moves_inbox(add: &[&str], remove: &[&str]) -> bool {
        add.contains(&"INBOX") || remove.contains(&"INBOX")
    }

    /// Changes the account's kept labels (sorted, as they are listed) as the server has
    /// them now. Disk.
    fn keep_labels(open: &Open, change: impl FnOnce(&mut Vec<mail::Label>)) -> Result<()> {
        open.store
            .update(listing::META, |meta: &mut listing::Meta| {
                change(&mut meta.labels);
                listing::sort_labels(&mut meta.labels);
            })?;
        Ok(())
    }

    /// A label as the apps show it: with the colour picked on this device for it, else
    /// the one its server keeps (as the Mac's `label_color_of`). Memory only.
    pub(crate) fn label_out(&self, account_id: &str, label: mail::Label) -> Label {
        let picked = locked(&self.settings)
            .label_color(account_id, &label.id)
            .map(str::to_string);
        let mut out = Label::from(label);
        if picked.is_some() {
            out.color = picked;
        }
        out
    }

    /// The colours kept on this device for an account's labels follow a rename of
    /// `renamed_label` to `new` to the ids they are listed under now (`after`): an IMAP
    /// folder's id is its name, so it and every folder inside it has a new one, and a tag's
    /// is its keyword's. Only labels of its kind move (`Label::kind`). As the Mac does.
    /// Disk.
    fn move_label_colors(
        &self,
        account_id: &str,
        before: &[mail::Label],
        after: &[mail::Label],
        renamed_label: &mail::Label,
        new: &str,
    ) -> Result<()> {
        // A folder's colour moves to folders, a tag's to the tag: an IMAP account may have
        // a folder and a tag by one name, and only the one renamed moves.
        let (old, kind) = (renamed_label.name.as_str(), renamed_label.kind);
        let renamed = |name: &str| -> Option<String> {
            if name == old {
                Some(new.to_string())
            } else {
                name.strip_prefix(old)
                    .filter(|rest| rest.starts_with('/'))
                    .map(|rest| format!("{new}{rest}"))
            }
        };
        self.change_settings(|settings| {
            let moved: Vec<(String, String, String)> = before
                .iter()
                .filter(|label| label.kind == kind)
                .filter_map(|label| {
                    let color = settings.label_color(account_id, &label.id)?.to_string();
                    let name = renamed(&label.name)?;
                    let to = after
                        .iter()
                        .find(|l| l.name == name && l.kind == label.kind)?;
                    (to.id != label.id).then(|| (label.id.clone(), to.id.clone(), color))
                })
                .collect();
            // Every old id off first: a new id may be one an old one had.
            for (from, _, _) in &moved {
                settings.set_label_color(account_id, from, None);
            }
            for (_, to, color) in &moved {
                settings.set_label_color(account_id, to, Some(color));
            }
            Ok(())
        })
    }

    /// Changes the settings and saves them, unless `change` refuses.
    pub(crate) fn change_settings(
        &self,
        change: impl FnOnce(&mut Settings) -> Result<()>,
    ) -> Result<()> {
        let mut settings = locked(&self.settings);
        change(&mut settings)?;
        settings::save(&settings)?;
        Ok(())
    }

    /// Keeps a checked JMAP account: its secret (token or password) in the Keychain, the
    /// rest in the settings. Keychain and disk.
    fn keep_jmap_account(
        &self,
        email: String,
        server: jmap::Server,
        secret: &str,
    ) -> Result<Account> {
        let id = mail::new_account_id()?;
        jmap::store_token(&id, secret)?;
        self.keep_account(AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id,
            email,
            name: String::new(),
            servers: None,
            oauth: None,
            aliases: Vec::new(),
            jmap: Some(server),
            own: Default::default(),
        })
    }

    /// Keeps a new account, unless its address is here already (two adds of the same
    /// address can both pass `has_email` while their servers are asked): then the sign-in
    /// just saved for it is forgotten.
    fn keep_account(&self, mut account: AccountRef) -> Result<Account> {
        let id = account.id.clone();
        let mut duplicate = false;
        self.change_settings(|settings| {
            duplicate = settings
                .accounts
                .iter()
                .any(|a| a.email.eq_ignore_ascii_case(&account.email));
            if duplicate {
                return Err(already_here(&account.email));
            }
            // A new account joins the Space shown, as on the Mac.
            if settings.spaces_on() {
                account.space = Some(settings.active_space_id().to_string());
            }
            settings.accounts.push(account);
            Ok(())
        })
        .inspect_err(|_| {
            if duplicate {
                accounts::forget_secrets_and_mail(&id);
            }
        })?;
        self.accounts()
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| NimbraError::invalid("The account could not be kept."))
    }

    fn pend(&self, url: String, pending: Pending) -> Result<SignInRequest> {
        let id = mail::random_hex(16)?;
        let mut all = locked(&self.pending);
        // Only the newest few are kept: a browser that never came back is forgotten.
        if all.len() >= 8 {
            all.clear();
        }
        all.insert(id.clone(), pending);
        Ok(SignInRequest { id, url })
    }

    fn take_pending(&self, id: &str, google: bool) -> Option<Pending> {
        let mut all = locked(&self.pending);
        let is_google = matches!(all.get(id)?, Pending::Google { .. });
        if is_google != google {
            return None;
        }
        all.remove(id)
    }

    /// The account's connection and store, opened on first use with its sign-in from the
    /// Keychain. An account turned off is refused (`invalid`): it is not checked, listed or
    /// sent from until it is on again.
    pub(crate) fn connect(&self, account_id: &str) -> Result<Arc<Open>> {
        if locked(&self.settings).is_off(account_id) {
            return Err(NimbraError::invalid(OFF));
        }
        self.connect_even_off(account_id)
    }

    /// `connect`, also for an account turned off: only to clear what it keeps.
    pub(crate) fn connect_even_off(&self, account_id: &str) -> Result<Arc<Open>> {
        if let Some(open) = locked(&self.open).get(account_id) {
            return Ok(open.clone());
        }
        let account = self
            .account(account_id)?
            .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
        let signed_out = || NimbraError::SignedOut {
            account_id: Some(account.id.clone()),
        };
        // As the Mac connects: the sign-in or password from the Keychain (`accounts`).
        let client: Arc<mail::Client> = match kind_of(&account) {
            AccountKind::Gmail => {
                let token = gmail::stored_refresh_token(&account.id)?.ok_or_else(signed_out)?;
                accounts::gmail_connection(self.google()?.clone(), token, &account)
            }
            AccountKind::Jmap => {
                let token = jmap::stored_token(&account.id)?.ok_or_else(signed_out)?;
                accounts::jmap_connection(&account, Some(token)).ok_or_else(signed_out)?
            }
            AccountKind::Microsoft | AccountKind::Imap => {
                let microsoft = if accounts::is_microsoft(&account) {
                    Some(self.microsoft()?)
                } else {
                    None
                };
                let credential =
                    accounts::stored_credential(&account.id, microsoft)?.ok_or_else(signed_out)?;
                accounts::imap_connection(&account, Some(credential)).ok_or_else(signed_out)?
            }
        };
        let store = Arc::new(Store::open(&account.id)?);
        client.keep_rows_in(&store);
        // Another thread may have opened it meanwhile: theirs is kept.
        let open = Arc::new(Open { client, store });
        let open = locked(&self.open)
            .entry(account.id.clone())
            .or_insert(open)
            .clone();
        self.tell_sorting(&account.id, &open);
        Ok(open)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One engine per test process, in a fresh temporary folder: the folders are set once per
    /// process, and no test may touch the Mac app's own files or Keychain.
    pub(crate) fn engine() -> Arc<Engine> {
        static ENGINE: std::sync::OnceLock<Arc<Engine>> = std::sync::OnceLock::new();
        ENGINE
            .get_or_init(|| {
                let dir = std::env::temp_dir()
                    .join(format!("nimbra-ffi-test-{}", mail::random_hex(8).unwrap()));
                let memory: Arc<dyn SecretStore> = crate::secrets::tests::memory();
                Engine::new(
                    EngineConfig {
                        google_client_id: Some("test.apps.googleusercontent.com".into()),
                        google_client_secret: None,
                        microsoft_client_id: None,
                        push: false,
                        inbox_categories: true,
                    },
                    dir.join("data").to_string_lossy().into_owned(),
                    dir.join("cache").to_string_lossy().into_owned(),
                    Some(memory),
                )
                .unwrap()
            })
            .clone()
    }

    /// An engine of its own over `settings`, for a test whose accounts must hold still while
    /// it runs: the shared engine's come and go with the other tests running alongside. It
    /// shares the process's folders and in-memory Keychain (set up by `engine()`), so it is
    /// for what is memory only: nothing that saves the settings, which would write over the
    /// shared engine's file.
    pub(crate) fn engine_over(settings: Settings) -> Engine {
        let shared = engine();
        Engine {
            google: shared.google.clone(),
            microsoft: shared.microsoft.clone(),
            settings: Mutex::new(settings),
            categories_on: false,
            open: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            sends: Mutex::new(0),
            waiting: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(Vec::new()),
            stuck: Mutex::new(HashMap::new()),
            brands: Mutex::new(None),
            avatars: Mutex::new(None),
            system: Mutex::new(None),
        }
    }

    /// An account with its own IMAP servers (never connected), as `fake_imap_account` keeps.
    pub(crate) fn imap_account(id: &str, email: &str) -> AccountRef {
        AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id: id.to_string(),
            email: email.to_string(),
            name: String::new(),
            servers: Some(servers::Servers {
                username: email.to_string(),
                imap: servers::Server::new("imap.example.com", 993, servers::Security::Tls),
                smtp: servers::Server::new("smtp.example.com", 587, servers::Security::StartTls),
            }),
            oauth: None,
            aliases: Vec::new(),
            jmap: None,
            own: Default::default(),
        }
    }

    /// Held by the tests that change the preferences, which every test shares, and by those
    /// whose outcome depends on one of them.
    pub(crate) static PREFERENCES: Mutex<()> = Mutex::new(());

    #[test]
    fn the_engine_keeps_preferences_in_its_own_folder() {
        // The engine is shared: other tests' accounts come and go meanwhile.
        let _held = locked(&PREFERENCES);
        let engine = engine();
        let mut preferences = engine.preferences();
        preferences.undo_send_seconds = 10;
        assert!(!preferences.attachments_above, "under the text at first");
        preferences.attachments_above = true;
        preferences.load_images = !preferences.load_images;
        engine.set_preferences(preferences.clone()).unwrap();
        assert_eq!(engine.preferences(), preferences);
        assert!(engine.flush());
        let saved = paths::data_dir().unwrap().join("settings.json");
        assert!(saved.exists(), "{saved:?}");
    }

    #[test]
    fn the_folders_are_required_and_set_once() {
        let _ = engine();
        let config = || EngineConfig {
            google_client_id: None,
            google_client_secret: None,
            microsoft_client_id: None,
            push: false,
            inbox_categories: false,
        };
        assert!(Engine::new(config(), String::new(), "/tmp".into(), None).is_err());
        assert!(Engine::new(config(), "/elsewhere".into(), "/elsewhere/c".into(), None).is_err());
    }

    #[test]
    fn a_google_sign_in_points_at_google_with_pkce_and_no_secret() {
        let engine = engine();
        let request = engine
            .begin_google_sign_in(
                "com.googleusercontent.apps.test:/oauth2redirect".into(),
                None,
                false,
            )
            .unwrap();
        let url = url_of(&request.url);
        assert_eq!(url.host_str(), Some("accounts.google.com"));
        let param = |name: &str| {
            url.query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        assert_eq!(param("code_challenge_method").as_deref(), Some("S256"));
        assert!(param("state").is_some_and(|state| state.len() >= 32));
        assert!(param("client_secret").is_none());
        // A callback with another state is refused, and the sign-in is then over.
        let wrong = "com.googleusercontent.apps.test:/oauth2redirect?state=nope&code=c";
        assert!(
            engine
                .finish_google_sign_in(request.id.clone(), wrong.into())
                .is_err()
        );
        assert!(
            engine
                .finish_google_sign_in(request.id, wrong.into())
                .is_err()
        );
    }

    #[test]
    fn unknown_accounts_are_refused_without_the_network() {
        let engine = engine();
        assert!(matches!(
            engine.refresh_mailbox("nobody".into(), Mailbox::Inbox),
            Err(NimbraError::Invalid { .. })
        ));
        assert!(engine.remove_account("nobody".into()).is_err());
        assert!(
            engine
                .begin_microsoft_sign_in("msauth.x://auth".into(), None, None)
                .is_err()
        );
    }

    /// An account on the test engine whose connection is a fake server, and that server.
    pub(crate) fn fake_account(
        engine: &Engine,
        email: &str,
    ) -> (String, Arc<nimbra_core::testing::Fake>) {
        let fake = nimbra_core::testing::Fake::new(email);
        let id = mail::new_account_id().unwrap();
        engine
            .change_settings(|settings| {
                settings.accounts.push(AccountRef {
                    space: None,
                    shared_mailboxes: Vec::new(),
                    mailboxes: Default::default(),
                    nickname: String::new(),
                    color: None,
                    id: id.clone(),
                    email: email.to_string(),
                    name: String::new(),
                    servers: None,
                    oauth: None,
                    aliases: Vec::new(),
                    jmap: None,
                    own: Default::default(),
                });
                Ok(())
            })
            .unwrap();
        let client: Arc<mail::Client> = fake.clone();
        locked(&engine.open).insert(
            id.clone(),
            Arc::new(Open {
                client,
                store: Arc::new(Store::temp()),
            }),
        );
        (id, fake)
    }

    /// An account with its own IMAP servers, kept in the settings only (never connected).
    pub(crate) fn fake_imap_account(engine: &Engine, email: &str) -> String {
        let id = mail::new_account_id().unwrap();
        engine
            .change_settings(|settings| {
                settings.accounts.push(imap_account(&id, email));
                Ok(())
            })
            .unwrap();
        id
    }

    #[test]
    fn thread_summaries_say_which_are_read_moved_or_gone() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "notified@example.com");
        fake.add(nimbra_core::testing::Fake::thread(
            "new",
            &["INBOX", "UNREAD"],
            3,
        ));
        fake.add(nimbra_core::testing::Fake::thread("read", &["INBOX"], 2));
        fake.add(nimbra_core::testing::Fake::thread(
            "archived",
            &["UNREAD"],
            1,
        ));
        let ids = ["new", "read", "archived", "deleted"]
            .map(String::from)
            .to_vec();
        let rows = engine.thread_summaries(id.clone(), ids).unwrap();
        let seen: Vec<_> = rows
            .iter()
            .map(|row| {
                row.as_ref().map(|r| {
                    (
                        r.id.as_str(),
                        r.unread,
                        r.labels.contains(&"INBOX".to_string()),
                    )
                })
            })
            .collect();
        assert_eq!(
            seen,
            [
                Some(("new", true, true)),
                Some(("read", false, true)),
                Some(("archived", true, false)),
                None,
            ]
        );
        assert!(engine.thread_summaries(id, Vec::new()).unwrap().is_empty());
    }

    #[test]
    fn a_mailbox_is_kept_and_opens_from_the_device() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "lists@example.com");
        fake.add(nimbra_core::testing::Fake::thread(
            "a",
            &["INBOX", "UNREAD"],
            2,
        ));
        fake.add(nimbra_core::testing::Fake::thread("b", &["INBOX"], 1));
        assert!(
            engine
                .cached_threads(id.clone(), Mailbox::Inbox)
                .unwrap()
                .is_empty()
        );
        let page = engine.refresh_mailbox(id.clone(), Mailbox::Inbox).unwrap();
        let ids: Vec<_> = page.threads.iter().map(|t| t.id.clone()).collect();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(
            page.threads[0].sender_address.as_deref(),
            Some("a@example.com"),
            "the row knows its sender's address before the thread is read"
        );
        assert_eq!(
            engine.cached_threads(id.clone(), Mailbox::Inbox).unwrap(),
            page.threads
        );
        // Read once, then it opens offline.
        let thread = engine.read_thread(id.clone(), "a".into()).unwrap();
        fake.offline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let kept = engine
            .cached_thread(id.clone(), "a".into())
            .unwrap()
            .unwrap();
        assert_eq!(kept.messages.last().unwrap().text, thread.messages[0].text);
        assert!(matches!(
            engine.refresh_mailbox(id.clone(), Mailbox::Inbox),
            Err(NimbraError::Offline)
        ));
        let entries = engine.mailboxes(id.clone()).unwrap();
        assert_eq!(entries[0].section, MailboxSection::Split);
        assert_eq!(
            entries[1].mailbox,
            Mailbox::Split {
                category: SplitCategory::Primary
            }
        );
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn every_accounts_trash_mixes_accounts_and_labels_have_none() {
        let engine = engine();
        let (first, one) = fake_account(&engine, "one@example.com");
        let (second, two) = fake_account(&engine, "two@example.com");
        one.add(nimbra_core::testing::Fake::thread("x", &["TRASH"], 1));
        two.add(nimbra_core::testing::Fake::thread("y", &["TRASH"], 5));
        two.add(nimbra_core::testing::Fake::thread("z", &["INBOX"], 9));
        let all = engine.every_mailbox(Mailbox::Trash, 0).unwrap();
        // Other tests' accounts may be listed too: only these two's threads are checked.
        let rows: Vec<_> = all
            .threads
            .iter()
            .filter(|t| ["x", "y", "z"].contains(&t.id.as_str()))
            .map(|t| (t.id.clone(), t.account_id.clone().unwrap()))
            .collect();
        assert_eq!(rows, [("y".into(), second), ("x".into(), first)]);
        assert!(matches!(
            engine.every_mailbox(Mailbox::Label { id: "L1".into() }, 0),
            Err(NimbraError::Invalid { .. })
        ));
    }

    #[test]
    fn all_inboxes_mixes_accounts_newest_first() {
        let engine = engine();
        let (first, one) = fake_account(&engine, "one@example.com");
        let (second, two) = fake_account(&engine, "two@example.com");
        one.add(nimbra_core::testing::Fake::thread("x", &["INBOX"], 1));
        two.add(nimbra_core::testing::Fake::thread(
            "y",
            &["INBOX", "UNREAD"],
            5,
        ));
        let all = engine.all_inboxes(0).unwrap();
        let rows: Vec<_> = all
            .threads
            .iter()
            .filter(|t| t.id == "x" || t.id == "y")
            .map(|t| (t.id.clone(), t.account_id.clone().unwrap()))
            .collect();
        assert_eq!(
            rows,
            [("y".into(), second.clone()), ("x".into(), first.clone())]
        );
        assert!(
            all.unread
                .iter()
                .any(|u| u.label_id == second && u.unread == 1)
        );
        engine.remove_account(first).unwrap();
        engine.remove_account(second).unwrap();
    }

    #[test]
    fn a_snooze_leaves_the_inbox_lists_under_snoozed_and_comes_back_unread() {
        use nimbra_core::testing::Fake;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "snooze@example.com");
        fake.add(Fake::thread("s1", &["INBOX"], 5));
        fake.add(Fake::thread("s2", &["INBOX"], 4));
        engine.refresh_mailbox(id.clone(), Mailbox::Inbox).unwrap();
        engine.snooze(id.clone(), "s1".into(), 1, false).unwrap();
        engine
            .snooze(id.clone(), "s2".into(), i64::MAX, true)
            .unwrap();
        assert!(!fake.labels_of("s1").contains(&"INBOX".to_string()));
        let snoozed = engine
            .refresh_mailbox(id.clone(), Mailbox::Snoozed)
            .unwrap();
        assert_eq!(
            snoozed
                .threads
                .iter()
                .map(|t| t.id.as_str())
                .collect::<Vec<_>>(),
            ["s1"]
        );
        let reminders = engine
            .refresh_mailbox(id.clone(), Mailbox::Reminders)
            .unwrap();
        assert_eq!(reminders.threads[0].id, "s2");
        let back = engine.wake_due(id.clone()).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].thread_id, "s1");
        let labels = fake.labels_of("s1");
        assert!(labels.contains(&"INBOX".into()) && labels.contains(&"UNREAD".into()));
        assert_eq!(engine.snoozed(id.clone()).unwrap().len(), 1);
        engine.unsnooze(id.clone(), "s2".into()).unwrap();
        assert!(engine.snoozed(id.clone()).unwrap().is_empty());
        assert!(fake.labels_of("s2").contains(&"INBOX".to_string()));
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_message_waits_for_the_connection_and_a_change_made_offline_is_made_later() {
        use nimbra_core::testing::Fake;
        use std::sync::atomic::Ordering;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "send@example.com");
        fake.add(Fake::thread("t", &["INBOX"], 1));
        let message = OutgoingMessage {
            to: "ana@example.com".into(),
            cc: String::new(),
            bcc: String::new(),
            subject: "Hello".into(),
            body: "Hi Ana".into(),
            html: None,
            files: Vec::new(),
            kept: Vec::new(),
            reply: None,
            from: None,
            reply_to: None,
            protection: None,
        };
        // Undo before it leaves: nothing goes.
        let undone = engine
            .queue_send(id.clone(), message.clone(), None)
            .unwrap();
        assert!(undone.deliver_at_ms() >= now_ms());
        assert!(undone.undo());
        assert_eq!(undone.deliver(), SendOutcome::NotWaiting);
        // Offline: it waits, and so does a Done.
        fake.offline.store(true, Ordering::SeqCst);
        let send = engine
            .queue_send(id.clone(), message.clone(), None)
            .unwrap();
        assert_eq!(send.deliver(), SendOutcome::WaitingForConnection);
        engine.wait_for_connection(send.clone());
        let outcome = engine
            .apply(id.clone(), "t".into(), ThreadAction::Done)
            .unwrap();
        assert_eq!(outcome, ActionOutcome::Queued);
        let pending = engine.pending_work(id.clone()).unwrap();
        assert_eq!((pending.queued_changes, pending.waiting_messages), (1, 1));
        assert!(pending.next_deadline_ms.is_some());
        assert!(matches!(
            engine.catch_up(id.clone()),
            Err(NimbraError::Offline)
        ));
        // Back online.
        fake.offline.store(false, Ordering::SeqCst);
        let done = engine.catch_up(id.clone()).unwrap();
        assert_eq!((done.changes, done.sent), (1, 1));
        assert!(done.done);
        assert!(!fake.labels_of("t").contains(&"INBOX".to_string()));
        assert_eq!(fake.sent.lock().unwrap().len(), 1, "sent once, not twice");
        assert_eq!(
            engine.pending_work(id.clone()).unwrap().next_deadline_ms,
            None
        );
        // Send later, due at once.
        let later = engine
            .schedule_send(id.clone(), message.clone(), None, 1)
            .unwrap();
        assert_eq!(
            engine.scheduled_sends(id.clone()).unwrap()[0].draft_id,
            later.draft_id
        );
        assert_eq!(engine.send_due(id.clone()).unwrap(), [later.draft_id]);
        assert_eq!(fake.sent.lock().unwrap().len(), 2);
        // Nothing to send is refused before it is kept.
        let empty = OutgoingMessage {
            subject: String::new(),
            body: String::new(),
            ..message
        };
        assert!(matches!(
            engine.queue_send(id.clone(), empty, None),
            Err(NimbraError::Invalid { .. })
        ));
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_send_says_what_became_of_its_copy_in_sent_and_files_the_kept_ones_later() {
        use std::sync::atomic::Ordering;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "copies@example.com");
        let message = OutgoingMessage {
            to: "ana@example.com".into(),
            cc: String::new(),
            bcc: String::new(),
            subject: "Hello".into(),
            body: "Hi Ana".into(),
            html: None,
            files: Vec::new(),
            kept: Vec::new(),
            reply: None,
            from: None,
            reply_to: None,
            protection: None,
        };
        assert_eq!(engine.file_sent_copies(id.clone()).unwrap(), None);
        // Filed by the provider.
        let send = engine
            .queue_send(id.clone(), message.clone(), None)
            .unwrap();
        assert_eq!(send.sent_copy(), None);
        assert_eq!(send.deliver(), SendOutcome::Sent);
        assert_eq!(send.sent_copy(), Some(SentCopy::ProviderManaged));
        // Sent, its copy kept on the device until Sent takes it.
        fake.sent_copy_missing.store(true, Ordering::SeqCst);
        let send = engine
            .queue_send(id.clone(), message.clone(), None)
            .unwrap();
        assert_eq!(send.deliver(), SendOutcome::Sent);
        assert_eq!(send.sent_copy(), Some(SentCopy::SavedLocally));
        // The same for one that waited for the connection.
        fake.offline.store(true, Ordering::SeqCst);
        let waiting = engine
            .queue_send(id.clone(), message.clone(), None)
            .unwrap();
        assert_eq!(waiting.deliver(), SendOutcome::WaitingForConnection);
        engine.wait_for_connection(waiting.clone());
        fake.offline.store(false, Ordering::SeqCst);
        let done = engine.catch_up(id.clone()).unwrap();
        assert_eq!(done.sent, 1);
        assert_eq!(done.sent_copy, Some(SentCopy::SavedLocally));
        assert_eq!(fake.sent.lock().unwrap().len(), 3);
        // Filing them sends nothing again.
        assert_eq!(
            engine.file_sent_copies(id.clone()).unwrap(),
            Some(SentCopy::SavedLocally)
        );
        fake.sent_copy_missing.store(false, Ordering::SeqCst);
        assert_eq!(
            engine.file_sent_copies(id.clone()).unwrap(),
            Some(SentCopy::Confirmed)
        );
        assert_eq!(engine.file_sent_copies(id.clone()).unwrap(), None);
        assert_eq!(fake.sent.lock().unwrap().len(), 3, "never sent again");
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_scheduled_send_whose_answer_never_came_is_reported_and_never_sent_again() {
        use std::sync::atomic::Ordering;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "unsure@example.com");
        let message = |subject: &str| OutgoingMessage {
            to: "ana@example.com".into(),
            cc: String::new(),
            bcc: String::new(),
            subject: subject.into(),
            body: "Hi Ana".into(),
            html: None,
            files: Vec::new(),
            kept: Vec::new(),
            reply: None,
            from: None,
            reply_to: None,
            protection: None,
        };
        let sent = engine
            .schedule_send(id.clone(), message("Sent"), None, 1)
            .unwrap();
        let later = engine
            .schedule_send(id.clone(), message("Later"), None, i64::MAX)
            .unwrap();
        assert_eq!(
            engine.send_due_with_report(id.clone()).unwrap(),
            [ScheduledReport {
                draft_id: sent.draft_id,
                subject: "Sent".into(),
                outcome: ScheduledOutcome::Sent {
                    sent_copy: SentCopy::ProviderManaged,
                },
            }]
        );
        // The server takes the next one, but its answer never comes.
        fake.send_answer_lost.store(true, Ordering::SeqCst);
        let unsure = engine
            .schedule_send(id.clone(), message("Unsure"), None, 1)
            .unwrap();
        assert_eq!(
            engine.send_due_with_report(id.clone()).unwrap(),
            [ScheduledReport {
                draft_id: unsure.draft_id.clone(),
                subject: "Unsure".into(),
                outcome: ScheduledOutcome::Unknown,
            }]
        );
        assert_eq!(fake.sent.lock().unwrap().len(), 2);
        // Off the list, never tried again; the one not due stays.
        let left = engine.scheduled_sends(id.clone()).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].draft_id, later.draft_id);
        fake.send_answer_lost.store(false, Ordering::SeqCst);
        assert!(engine.send_due_with_report(id.clone()).unwrap().is_empty());
        assert_eq!(fake.sent.lock().unwrap().len(), 2, "sent once, not twice");
        // `send_due` leaves out what it cannot say was sent.
        fake.send_answer_lost.store(true, Ordering::SeqCst);
        engine
            .schedule_send(id.clone(), message("Unsure too"), None, 1)
            .unwrap();
        assert!(engine.send_due(id.clone()).unwrap().is_empty());
        assert_eq!(engine.scheduled_sends(id.clone()).unwrap().len(), 1);
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn an_action_on_many_threads_says_what_became_of_each_and_queues_those_offline() {
        use nimbra_core::testing::Fake;
        use std::sync::atomic::Ordering;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "many@example.com");
        fake.add(Fake::thread("a", &["INBOX"], 1));
        fake.add(Fake::thread("b", &["INBOX"], 2));
        let outcomes = engine
            .apply_many(
                id.clone(),
                vec!["a".into(), "gone".into()],
                ThreadAction::Done,
            )
            .unwrap();
        assert_eq!(outcomes[0], ThreadOutcome::Done);
        assert!(matches!(outcomes[1], ThreadOutcome::Failed { .. }));
        assert!(!fake.labels_of("a").contains(&"INBOX".to_string()));
        // Offline: each waits, in one queue.
        fake.offline.store(true, Ordering::SeqCst);
        let outcomes = engine
            .apply_many(id.clone(), vec!["b".into()], ThreadAction::Done)
            .unwrap();
        assert_eq!(outcomes, [ThreadOutcome::Queued]);
        assert_eq!(engine.pending_work(id.clone()).unwrap().queued_changes, 1);
        fake.offline.store(false, Ordering::SeqCst);
        assert_eq!(engine.catch_up(id.clone()).unwrap().changes, 1);
        assert!(!fake.labels_of("b").contains(&"INBOX".to_string()));
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_change_the_server_is_too_busy_for_is_queued_like_one_made_offline() {
        use nimbra_core::testing::Fake;
        use std::sync::atomic::Ordering;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "busy@example.com");
        fake.add(Fake::thread("a", &["INBOX"], 1));
        fake.add(Fake::thread("b", &["INBOX"], 2));
        fake.busy.store(true, Ordering::SeqCst);
        assert_eq!(
            engine
                .apply(id.clone(), "a".into(), ThreadAction::Done)
                .unwrap(),
            ActionOutcome::Queued
        );
        let outcomes = engine
            .apply_many(id.clone(), vec!["b".into()], ThreadAction::Done)
            .unwrap();
        assert_eq!(outcomes, [ThreadOutcome::Queued]);
        assert_eq!(engine.pending_work(id.clone()).unwrap().queued_changes, 2);
        fake.busy.store(false, Ordering::SeqCst);
        assert_eq!(engine.catch_up(id.clone()).unwrap().changes, 2);
        assert!(!fake.labels_of("a").contains(&"INBOX".to_string()));
        assert!(!fake.labels_of("b").contains(&"INBOX".to_string()));
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_reply_answers_the_latest_message_once_and_quotes_it() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "answer@example.com");
        fake.add(nimbra_core::testing::Fake::thread("r", &["INBOX"], 5));
        let start = engine
            .start_answer(id.clone(), "r".into(), AnswerKind::ReplyAll, "Tue".into())
            .unwrap();
        assert_eq!(start.subject, "Re: Subject r");
        assert_eq!(start.to, ["r@example.com"], "never to the account itself");
        assert_eq!(start.from, "answer@example.com");
        assert_eq!(
            start.reply.as_ref().map(|r| r.thread_id.as_str()),
            Some("r")
        );
        let forward = engine
            .start_answer(id.clone(), "r".into(), AnswerKind::Forward, String::new())
            .unwrap();
        assert!(
            forward
                .quoted
                .unwrap()
                .starts_with("---------- Forwarded message")
        );
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn an_aliases_reply_to_and_signature_follow_it() {
        let engine = engine();
        let (id, _fake) = fake_account(&engine, "luan@example.com");
        let first = engine.add_signature(id.clone()).unwrap();
        let own = engine.add_signature(id.clone()).unwrap();
        engine
            .change_settings(|settings| {
                let account = settings.accounts.iter_mut().find(|a| a.id == id).unwrap();
                account.set_listed_aliases(
                    &[settings::Alias {
                        address: "team@example.com".into(),
                        reply_to: "desk@example.com".into(),
                        gmail_signature: "<div>Team</div>".into(),
                        ..settings::Alias::default()
                    }],
                    settings::AliasSource::Gmail,
                );
                Ok(())
            })
            .unwrap();
        let alias_of = |engine: &Engine| {
            engine
                .accounts()
                .into_iter()
                .find(|a| a.id == id)
                .unwrap()
                .aliases[0]
                .clone()
        };
        let alias = alias_of(&engine);
        assert_eq!(alias.reply_to, "desk@example.com");
        assert!(alias.gmail_signature);
        let message = |from: Option<&str>| OutgoingMessage {
            to: "ana@example.com".into(),
            cc: String::new(),
            bcc: String::new(),
            subject: "Hello".into(),
            body: "Hi".into(),
            html: None,
            files: Vec::new(),
            kept: Vec::new(),
            reply: None,
            from: from.map(|address| Person {
                name: String::new(),
                address: address.into(),
            }),
            reply_to: None,
            protection: None,
        };
        let sent = engine.outgoing(&id, &message(Some("team@example.com")));
        assert_eq!(sent.reply_to.unwrap().address, "desk@example.com");
        assert_eq!(engine.outgoing(&id, &message(None)).reply_to, None);
        // Its own signature, else the account's.
        let signature = |from: &str| {
            engine
                .signature_for(id.clone(), Some(from.into()))
                .map(|s| s.id)
        };
        assert_eq!(signature("team@example.com"), Some(first.clone()));
        let follows = AliasSignatureChoice {
            follows_account: true,
            signature_id: None,
        };
        assert_eq!(
            engine.alias_signature(id.clone(), "team@example.com".into()),
            follows
        );
        // Its own, even when it is the account's default too.
        engine
            .set_alias_signature(
                id.clone(),
                "team@example.com".into(),
                false,
                Some(first.clone()),
            )
            .unwrap();
        assert_eq!(
            engine.alias_signature(id.clone(), "TEAM@example.com".into()),
            AliasSignatureChoice {
                follows_account: false,
                signature_id: Some(first.clone())
            }
        );
        engine
            .set_alias_signature(
                id.clone(),
                "team@example.com".into(),
                false,
                Some(own.clone()),
            )
            .unwrap();
        assert_eq!(signature("team@example.com"), Some(own));
        assert_eq!(signature("luan@example.com"), Some(first.clone()));
        engine
            .set_alias_signature(id.clone(), "team@example.com".into(), false, None)
            .unwrap();
        assert_eq!(signature("team@example.com"), None);
        assert_eq!(
            engine.alias_signature(id.clone(), "team@example.com".into()),
            AliasSignatureChoice {
                follows_account: false,
                signature_id: None
            }
        );
        // Gmail's, imported: the alias's own, and no longer offered.
        let imported = engine
            .import_gmail_signature(id.clone(), "team@example.com".into())
            .unwrap();
        assert_eq!(signature("team@example.com"), Some(imported));
        assert!(!alias_of(&engine).gmail_signature);
    }

    #[test]
    fn aliases_are_added_checked_listed_and_removed() {
        let engine = engine();
        let (id, _fake) = fake_account(&engine, "alias@example.com");
        let aliases = |engine: &Engine| {
            engine
                .accounts()
                .into_iter()
                .find(|a| a.id == id)
                .unwrap()
                .aliases
        };
        assert!(aliases(&engine).is_empty());
        engine
            .add_alias(
                id.clone(),
                " hello@work.example ".into(),
                "Ana at Work".into(),
            )
            .unwrap();
        for refused in ["HELLO@work.example", "alias@example.com", "not an address"] {
            assert!(matches!(
                engine.add_alias(id.clone(), refused.into(), String::new()),
                Err(NimbraError::Invalid { .. })
            ));
        }
        assert!(
            engine
                .add_alias("nobody".into(), "x@example.com".into(), String::new())
                .is_err()
        );
        let typed = vec![Alias {
            address: "hello@work.example".into(),
            name: "Ana at Work".into(),
            from_gmail: false,
            from_server: false,
            relay: String::new(),
            reply_to: String::new(),
            gmail_default: false,
            gmail_signature: false,
            unaligned: false,
        }];
        assert_eq!(aliases(&engine), typed);
        // The fake lists none: the typed one stays.
        assert_eq!(engine.refresh_aliases(id.clone()).unwrap(), typed);
        engine
            .remove_alias(id.clone(), "HELLO@WORK.example".into())
            .unwrap();
        assert!(aliases(&engine).is_empty());
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn labels_are_made_once_by_name_and_listed_as_they_change() {
        let engine = engine();
        let (id, _fake) = fake_account(&engine, "labels@example.com");
        let made = engine.create_label(id.clone(), "Travel".into()).unwrap();
        let again = engine.create_label(id.clone(), " travel ".into()).unwrap();
        assert_eq!(made, again, "a label by that name is that label");
        engine.create_label(id.clone(), "Bills".into()).unwrap();
        let names = |engine: &Engine| -> Vec<String> {
            engine
                .mailboxes(id.clone())
                .unwrap()
                .into_iter()
                .filter_map(|entry| entry.name)
                .collect()
        };
        assert_eq!(names(&engine), ["Bills", "Travel"]);
        engine
            .rename_label(id.clone(), made.id.clone(), "Trips".into())
            .unwrap();
        engine.delete_label(id.clone(), made.id.clone()).unwrap();
        assert_eq!(names(&engine), ["Bills"]);
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn tags_are_made_once_by_name_beside_folders_where_the_account_keeps_them() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "tags@example.com");
        assert!(!engine.keeps_tags(id.clone()).unwrap());
        assert!(engine.create_tag(id.clone(), "Later".into()).is_err());
        fake.keeps_tags
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(engine.keeps_tags(id.clone()).unwrap());
        let tag = engine.create_tag(id.clone(), "Work".into()).unwrap();
        assert!(tag.tag);
        assert_eq!(
            tag.id, "k776f726b",
            "an IMAP account's id: k and the keyword in hex"
        );
        let again = engine.create_tag(id.clone(), " work ".into()).unwrap();
        assert_eq!(tag, again, "a tag by that name is that tag");
        assert_eq!(*locked(&fake.tags_asked), ["Later", "Work", "work"]);
        assert!(matches!(
            engine.create_tag(id.clone(), "  ".into()),
            Err(NimbraError::Invalid { .. })
        ));
        // A folder by the same name is another thing: made beside the tag.
        let folder = engine.create_label(id.clone(), "Work".into()).unwrap();
        assert!(!folder.tag);
        assert_ne!(folder.id, tag.id);
        // Listed: folders, then tags.
        let listed: Vec<(String, bool)> = engine
            .labels(id.clone())
            .unwrap()
            .into_iter()
            .map(|l| (l.name, l.tag))
            .collect();
        assert_eq!(
            listed,
            [("Work".to_string(), false), ("Work".to_string(), true)]
        );
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_label_says_whether_it_is_a_tag() {
        let tag = Label::from(mail::Label::tag("k776f726b", "work"));
        assert!(tag.tag);
        let folder = Label::from(mail::Label::new("f576f726b", "Work"));
        assert!(!folder.tag);
    }

    #[test]
    fn a_watch_wakes_on_a_change_and_stops_when_cancelled() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "watch@example.com");
        let watch = engine.watch(id.clone()).unwrap();
        fake.changed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(watch.wait(5), WatchOutcome::Changed);
        watch.cancel();
        assert_eq!(watch.wait(60), WatchOutcome::Cancelled);
        assert!((10..=3600).contains(&engine.check_interval_seconds()));
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_watch_cancelled_before_it_waits_returns_at_once_every_time() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "early@example.com");
        let watch = engine.watch(id.clone()).unwrap();
        watch.cancel();
        // Even with a change to say: cancelled comes first.
        fake.changed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let began = std::time::Instant::now();
        assert_eq!(watch.wait(3600), WatchOutcome::Cancelled);
        assert_eq!(watch.wait(3600), WatchOutcome::Cancelled);
        assert!(began.elapsed() < std::time::Duration::from_millis(500));
        // A new watch waits again.
        assert_eq!(
            engine.watch(id.clone()).unwrap().wait(5),
            WatchOutcome::Changed
        );
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_password_is_updated_only_for_an_account_with_its_own_servers() {
        let engine = engine();
        let refused = |result: Result<Account>| match result {
            Err(NimbraError::Invalid { .. }) => {}
            other => panic!("expected Invalid, got {other:?}"),
        };
        refused(engine.update_imap_password("nobody".into(), "secret".into()));
        // A Gmail account signs in again in the browser.
        let (gmail, _fake) = fake_account(&engine, "pw-gmail@example.com");
        refused(engine.update_imap_password(gmail.clone(), "secret".into()));
        engine.remove_account(gmail).unwrap();
        let id = mail::new_account_id().unwrap();
        let servers = servers::Servers {
            username: "pw@example.com".into(),
            imap: servers::Server::new("imap.example.com", 993, servers::Security::Tls),
            smtp: servers::Server::new("smtp.example.com", 465, servers::Security::Tls),
        };
        engine
            .change_settings(|settings| {
                settings.accounts.push(AccountRef {
                    space: None,
                    shared_mailboxes: Vec::new(),
                    mailboxes: Default::default(),
                    nickname: String::new(),
                    color: None,
                    id: id.clone(),
                    email: "pw@example.com".into(),
                    name: String::new(),
                    servers: Some(servers),
                    oauth: None,
                    aliases: Vec::new(),
                    jmap: None,
                    own: Default::default(),
                });
                Ok(())
            })
            .unwrap();
        refused(engine.update_imap_password(id.clone(), String::new()));
        engine.remove_account(id).unwrap();
    }

    fn gmail_servers(email: &str) -> MailServers {
        (&servers::gmail(email)).into()
    }

    #[test]
    fn an_address_already_here_is_refused_before_any_server_is_asked() {
        let engine = engine();
        let (google, _fake) = fake_account(&engine, "twice@example.com");
        for typed in ["twice@example.com", " Twice@Example.COM "] {
            match engine.add_imap_account(
                typed.into(),
                gmail_servers("twice@example.com"),
                "abcd efgh ijkl mnop".into(),
            ) {
                Err(NimbraError::Invalid { message }) => {
                    assert!(message.contains("already here"), "{message}")
                }
                other => panic!("expected Invalid, got {other:?}"),
            }
        }
        engine.remove_account(google).unwrap();
    }

    #[test]
    fn the_same_address_is_kept_once_however_many_adds_finish() {
        let engine = engine();
        let account = |id: String| AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id,
            email: "race@example.com".into(),
            name: String::new(),
            servers: Some(servers::gmail("race@example.com")),
            oauth: None,
            aliases: Vec::new(),
            jmap: None,
            own: Default::default(),
        };
        let first = engine
            .keep_account(account(mail::new_account_id().unwrap()))
            .unwrap();
        let second = engine.keep_account(account(mail::new_account_id().unwrap()));
        assert!(
            matches!(second, Err(NimbraError::Invalid { .. })),
            "{second:?}"
        );
        let kept = engine
            .accounts()
            .into_iter()
            .filter(|a| a.email == "race@example.com")
            .count();
        assert_eq!(kept, 1);
        engine.remove_account(first.id).unwrap();
    }

    #[test]
    fn a_pasted_line_break_alone_is_an_empty_password() {
        let engine = engine();
        match engine.add_imap_account(
            "blank@gmail.com".into(),
            gmail_servers("blank@gmail.com"),
            " \n".into(),
        ) {
            Err(NimbraError::Invalid { message }) => {
                assert!(message.contains("empty"), "{message}")
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    /// Against the local test servers (docs/testing.md): `cargo test -p nimbra-ffi --
    /// --ignored live`, with NIMBRA_TEST_CA set.
    #[test]
    #[ignore]
    fn live_a_new_password_is_checked_with_both_servers_and_keeps_the_store() {
        let engine = engine();
        let user = format!("pw{}@example.org", std::process::id());
        let servers = MailServers {
            username: user.clone(),
            imap: MailServer {
                host: "localhost".into(),
                port: 10993,
                security: ServerSecurity::Tls,
            },
            smtp: MailServer {
                host: "localhost".into(),
                port: 10587,
                security: ServerSecurity::StartTls,
            },
        };
        let account = engine
            .add_imap_account(user.clone(), servers, "pass".into())
            .unwrap();
        let open = engine.connect(&account.id).unwrap();
        open.store.save("kept", &1u32).unwrap();
        // A refused password names the account and leaves the old one.
        assert!(matches!(
            engine.update_imap_password(account.id.clone(), "wrong".into()),
            Err(NimbraError::SignedOut { account_id: Some(id) }) if id == account.id
        ));
        assert_eq!(
            servers::stored_password(&account.id).unwrap().as_deref(),
            Some("pass")
        );
        let updated = engine
            .update_imap_password(account.id.clone(), "pass".into())
            .unwrap();
        assert_eq!(updated, account);
        let reopened = engine.connect(&account.id).unwrap();
        assert!(!Arc::ptr_eq(&open, &reopened), "the connection opens again");
        assert_eq!(
            reopened.store.load::<u32>("kept"),
            Some(1),
            "the store stays"
        );
        engine.remove_account(account.id).unwrap();
    }

    #[test]
    fn new_mail_from_a_blocked_sender_never_notifies_and_only_a_few_are_named() {
        use nimbra_core::testing::Fake;
        // What notifies and the badge follow the preferences, which other tests change.
        let _held = locked(&PREFERENCES);
        let engine = engine();
        let (id, fake) = fake_account(&engine, "notify@example.com");
        let first = engine.check_for_changes(id.clone(), None).unwrap();
        engine
            .block_sender(id.clone(), "n4@example.com".into(), None, Mailbox::Inbox)
            .unwrap();
        for i in 0..5 {
            fake.add(Fake::thread(&format!("n{i}"), &["INBOX", "UNREAD"], i));
        }
        *fake.changes.lock().unwrap() = nimbra_core::mail::Changes {
            latest: "9".into(),
            threads: (0..5).map(|i| format!("n{i}")).collect(),
            new_unread_inbox: (0..5).map(|i| format!("n{i}")).collect(),
            ..Default::default()
        };
        let news = engine
            .check_for_changes(id.clone(), Some(first.cursor))
            .unwrap();
        assert_eq!(news.new_unread_inbox.len(), 4);
        assert_eq!((news.named.len(), news.more_new), (3, 1));
        assert!(!news.new_unread_inbox.contains(&"n4".to_string()));
        engine.refresh_mailbox(id.clone(), Mailbox::Inbox).unwrap();
        assert!(engine.badge_count().unwrap() >= 4);
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn moves_and_blocks_follow_the_macs_rules() {
        use nimbra_core::testing::Fake;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "moves@example.com");
        fake.add(Fake::thread("m1", &["INBOX", "STARRED"], 3));
        fake.add(Fake::thread("m2", &["INBOX", "STARRED"], 2));
        fake.add(Fake::thread("m3", &["TRASH"], 1));
        fake.add(Fake::thread("m4", &["INBOX"], 4));
        let label = engine.create_label(id.clone(), "Projects".into()).unwrap();
        engine
            .move_to_label(id.clone(), "m1".into(), label.id.clone(), Mailbox::Inbox)
            .unwrap();
        engine
            .move_to_label(id.clone(), "m2".into(), label.id.clone(), Mailbox::Starred)
            .unwrap();
        assert!(
            !fake.labels_of("m1").contains(&"INBOX".to_string()),
            "a move from the inbox"
        );
        assert!(
            fake.labels_of("m2").contains(&"INBOX".to_string()),
            "from Starred it stays"
        );
        engine
            .move_to_inbox(id.clone(), "m3".into(), Mailbox::Trash)
            .unwrap();
        assert!(!fake.labels_of("m3").contains(&"TRASH".to_string()));
        engine
            .block_sender(
                id.clone(),
                "m4@example.com".into(),
                Some("m4".into()),
                Mailbox::Inbox,
            )
            .unwrap();
        assert!(!fake.labels_of("m4").contains(&"INBOX".to_string()));
        assert_eq!(
            engine.blocked_senders(id.clone()).unwrap(),
            ["m4@example.com"]
        );
        engine
            .unblock_sender(id.clone(), "m4@example.com".into(), Some("m4".into()))
            .unwrap();
        assert!(fake.labels_of("m4").contains(&"INBOX".to_string()));
        assert!(engine.blocked_senders(id.clone()).unwrap().is_empty());
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn move_to_inbox_from_the_blocked_label_unblocks_the_sender() {
        use nimbra_core::testing::Fake;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "release@example.com");
        let blocked = engine.create_label(id.clone(), "Blocked".into()).unwrap();
        fake.add(Fake::thread("b1", &[blocked.id.as_str()], 1));
        engine
            .block_sender(id.clone(), "b1@example.com".into(), None, Mailbox::Inbox)
            .unwrap();
        assert_eq!(
            engine.blocked_senders(id.clone()).unwrap(),
            ["b1@example.com"]
        );
        engine
            .move_to_inbox(
                id.clone(),
                "b1".into(),
                Mailbox::Label {
                    id: blocked.id.clone(),
                },
            )
            .unwrap();
        assert_eq!(fake.labels_of("b1"), ["INBOX"]);
        assert!(engine.blocked_senders(id.clone()).unwrap().is_empty());
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn reply_all_keeps_cc_and_on_my_own_message_bcc() {
        use nimbra_core::testing::Fake;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "cc@example.com");
        fake.add(Fake::thread("theirs", &["INBOX"], 2));
        fake.add(Fake::thread("mine", &["INBOX"], 1));
        engine.refresh_mailbox(id.clone(), Mailbox::Inbox).unwrap();
        let open = engine.connect(&id).unwrap();
        let person = |address: &str| mail::Person {
            name: String::new(),
            address: address.into(),
        };
        // Someone else's message, with a Cc.
        let mut theirs = mail::Provider::thread(&*fake, "theirs").unwrap();
        theirs[0].cc = vec![person("carla@example.com")];
        listing::keep_thread(&open.store, "theirs", theirs).unwrap();
        // My own message: to Ana, Bcc to Ben.
        let mut mine = mail::Provider::thread(&*fake, "mine").unwrap();
        mine[0].from = person("cc@example.com");
        mine[0].address = "cc@example.com".into();
        mine[0].to = vec![person("ana@example.com")];
        mine[0].bcc = vec![person("ben@example.com")];
        listing::keep_thread(&open.store, "mine", mine).unwrap();

        let all = engine
            .start_answer(
                id.clone(),
                "theirs".into(),
                AnswerKind::ReplyAll,
                String::new(),
            )
            .unwrap();
        assert_eq!(all.to, ["theirs@example.com"]);
        assert_eq!(all.cc, ["carla@example.com"]);
        assert!(all.bcc.is_empty());
        let one = engine
            .start_answer(
                id.clone(),
                "theirs".into(),
                AnswerKind::Reply,
                String::new(),
            )
            .unwrap();
        assert!(
            one.cc.is_empty() && one.bcc.is_empty(),
            "a reply is to the sender only"
        );
        let own = engine
            .start_answer(
                id.clone(),
                "mine".into(),
                AnswerKind::ReplyAll,
                String::new(),
            )
            .unwrap();
        assert_eq!(own.to, ["ana@example.com"]);
        assert_eq!(own.bcc, ["ben@example.com"]);
        // The kept thread shows who it went to unseen.
        let kept = engine
            .cached_thread(id.clone(), "mine".into())
            .unwrap()
            .unwrap();
        assert_eq!(kept.messages[0].bcc[0].address, "ben@example.com");
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn accounts_move_and_the_default_stays() {
        let engine = engine();
        let (a, _) = fake_account(&engine, "order-a@example.com");
        let (b, _) = fake_account(&engine, "order-b@example.com");
        let (c, _) = fake_account(&engine, "order-c@example.com");
        // One of its own as the default: without one chosen it is the first account, which
        // other tests running alongside add and remove (`Settings::move_account` is
        // checked for pinning that one in the core).
        engine.set_default_account(b.clone()).unwrap();
        let default = Some(b.clone());
        // Other tests' accounts come and go meanwhile: only these three are checked.
        let order = |engine: &Engine| -> Vec<String> {
            engine
                .accounts()
                .into_iter()
                .map(|x| x.id)
                .filter(|x| [&a, &b, &c].contains(&x))
                .collect()
        };
        assert_eq!(order(&engine), [a.clone(), b.clone(), c.clone()]);
        engine.move_account(c.clone(), 0).unwrap();
        assert_eq!(engine.accounts()[0].id, c);
        assert_eq!(order(&engine), [c.clone(), a.clone(), b.clone()]);
        engine.move_account(c.clone(), u32::MAX).unwrap();
        assert_eq!(order(&engine), [a.clone(), b.clone(), c.clone()]);
        assert_eq!(
            engine
                .accounts()
                .into_iter()
                .find(|x| x.is_default)
                .map(|x| x.id),
            default
        );
        assert!(matches!(
            engine.move_account("nobody".into(), 0),
            Err(NimbraError::Invalid { .. })
        ));
        for id in [a, b, c] {
            engine.remove_account(id).unwrap();
        }
    }

    #[test]
    fn a_chosen_picture_shows_on_the_account_and_on_its_own_mail() {
        let engine = engine();
        let (id, _fake) = fake_account(&engine, "Pic@Example.com");
        // A PNG's header, as far as telling its kind and size needs.
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        png.extend_from_slice(&64u32.to_be_bytes());
        png.extend_from_slice(&64u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
        assert!(matches!(
            engine.set_account_picture(id.clone(), b"not a picture".to_vec()),
            Err(NimbraError::Invalid { .. })
        ));
        assert_eq!(
            engine.own_picture("pic@example.com".into(), MailHeld::OwnCopy),
            None
        );
        assert_eq!(
            engine.set_account_picture(id.clone(), png.clone()).unwrap(),
            ImageKind::Png
        );
        assert_eq!(
            engine.chosen_account_picture(id.clone()).unwrap(),
            Some(png.clone())
        );
        assert_eq!(
            engine.kept_account_photo(id.clone()).unwrap(),
            Some(png.clone())
        );
        assert_eq!(
            engine.own_picture(" PIC@example.com ".into(), MailHeld::OwnCopy),
            Some(OwnPicture {
                account_id: id.clone(),
                bytes: png.clone(),
                kind: ImageKind::Png,
            })
        );
        assert_eq!(
            engine.own_picture("someone@example.com".into(), MailHeld::OwnCopy),
            None
        );
        // Received from the user's own address: only with a pass.
        let received = |authenticity| MailHeld::Received { authenticity };
        for unvouched in [Authenticity::Unknown, Authenticity::Fail] {
            assert_eq!(
                engine.own_picture("pic@example.com".into(), received(unvouched)),
                None
            );
        }
        assert_eq!(
            engine
                .own_picture("pic@example.com".into(), received(Authenticity::Pass))
                .map(|p| p.account_id),
            Some(id.clone())
        );
        // The provider has none, and the chosen one is what shows.
        assert_eq!(
            engine.account_photo(id.clone()).unwrap(),
            AccountPhoto::Image { bytes: png }
        );
        engine.clear_account_picture(id.clone()).unwrap();
        assert_eq!(engine.chosen_account_picture(id.clone()).unwrap(), None);
        assert_eq!(
            engine.own_picture("pic@example.com".into(), MailHeld::OwnCopy),
            None
        );
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_photo_is_kept_as_answered_and_clearing_kept_mail_lists_afresh() {
        use nimbra_core::testing::Fake;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "photo@example.com");
        let open = engine.connect(&id).unwrap();
        let png = b"\x89PNG\r\n\x1a\nphoto".to_vec();
        open.store.save(accounts::PHOTO, &png).unwrap();
        assert_eq!(
            engine.kept_account_photo(id.clone()).unwrap().as_deref(),
            Some(&png[..])
        );
        // The fake, as IMAP, has none: the kept one goes.
        assert_eq!(
            engine.account_photo(id.clone()).unwrap(),
            AccountPhoto::NoPhoto
        );
        assert_eq!(engine.kept_account_photo(id.clone()).unwrap(), None);

        let mut branded = Fake::thread("brand", &["INBOX"], 1);
        branded.brand_domain = Some("example.com".into());
        branded.authenticity = mail::Authenticity::Pass;
        fake.add(branded);
        let page = engine.refresh_mailbox(id.clone(), Mailbox::Inbox).unwrap();
        assert_eq!(page.threads[0].brand_domain.as_deref(), Some("example.com"));
        assert_eq!(page.threads[0].authenticity, Authenticity::Pass);
        assert!(
            !engine
                .cached_threads(id.clone(), Mailbox::Inbox)
                .unwrap()
                .is_empty()
        );
        Engine::clear_kept(&open);
        assert!(store::flush_store(
            &open.store,
            std::time::Instant::now() + std::time::Duration::from_secs(5)
        ));
        assert!(
            engine
                .cached_threads(id.clone(), Mailbox::Inbox)
                .unwrap()
                .is_empty()
        );
        // Listed again from the server.
        assert_eq!(
            engine
                .refresh_mailbox(id.clone(), Mailbox::Inbox)
                .unwrap()
                .threads
                .len(),
            1
        );
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_brand_logo_is_asked_for_a_domain_only() {
        let engine = engine();
        for bad in ["", "localhost", "a b.com", "example.com/logo"] {
            assert!(engine.brand_logo(bad.into()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn avatar_sources_keep_their_order_and_switches_every_source_once() {
        let engine = engine();
        let source = |id, enabled| AvatarSource { id, enabled };
        assert_eq!(
            engine.avatar_sources(),
            [
                source(AvatarSourceId::Apple, true),
                source(AvatarSourceId::Business, true),
                source(AvatarSourceId::Gravatar, false),
                source(AvatarSourceId::Website, false),
                source(AvatarSourceId::Google, false),
            ]
        );
        engine
            .set_avatar_sources(vec![
                source(AvatarSourceId::Website, false),
                source(AvatarSourceId::Gravatar, true),
                source(AvatarSourceId::Website, true),
            ])
            .unwrap();
        // Apple and Business, left out, keep their default places: first.
        assert_eq!(
            engine.avatar_sources(),
            [
                source(AvatarSourceId::Apple, true),
                source(AvatarSourceId::Business, true),
                source(AvatarSourceId::Website, false),
                source(AvatarSourceId::Google, false),
                source(AvatarSourceId::Gravatar, true),
            ]
        );
        assert_eq!(
            locked(&engine.settings).avatar_sources[2],
            settings::AvatarSourceSetting {
                id: "website".into(),
                enabled: false
            }
        );
        engine.set_avatar_sources(Vec::new()).unwrap();
        assert_eq!(engine.avatar_sources().len(), 5);
    }

    #[test]
    fn sender_pictures_from_the_cache_alone_answer_every_request_without_the_network() {
        let engine = engine();
        engine.clear_avatar_cache().unwrap();
        let request = |address: &str| SenderPictureRequest {
            address: address.into(),
            authenticity: Authenticity::Unknown,
            pixels: 64,
        };
        let asked: Vec<_> = (0..1005)
            .map(|n| request(&format!("person{n}@example.com")))
            .chain([request("not an address")])
            .collect();
        let found = engine.cached_sender_pictures(asked);
        assert_eq!(found.len(), 1006);
        assert!(found.iter().all(Option::is_none));
        assert!(engine.cached_sender_pictures(Vec::new()).is_empty());
    }

    #[test]
    fn a_sender_that_failed_authentication_or_is_no_address_has_no_picture() {
        let engine = engine();
        for (address, authenticity) in [
            ("ana@example.com", Authenticity::Fail),
            ("not an address", Authenticity::Pass),
            ("", Authenticity::Unknown),
        ] {
            assert_eq!(
                engine
                    .sender_picture(address.into(), authenticity, 64)
                    .unwrap(),
                None,
                "{address}"
            );
        }
    }

    #[test]
    fn an_account_keeps_a_nickname_and_a_colour_from_the_palette() {
        let engine = engine();
        let id = fake_imap_account(&engine, "nicknamed@example.com");
        let shown = |engine: &Engine| {
            engine
                .accounts()
                .into_iter()
                .find(|a| a.id == id)
                .map(|a| (a.nickname, a.color))
                .unwrap()
        };
        assert_eq!(shown(&engine), (String::new(), None));
        engine
            .set_account_nickname(id.clone(), "  Work\nstuff ".into())
            .unwrap();
        engine
            .set_account_color(id.clone(), Some("#FB4C2F".into()))
            .unwrap();
        assert_eq!(
            shown(&engine),
            ("Work stuff".into(), Some("#fb4c2f".into()))
        );
        // A colour off the palette is none, as on the Mac.
        engine
            .set_account_color(id.clone(), Some("#123456".into()))
            .unwrap();
        engine
            .set_account_nickname(id.clone(), "  ".into())
            .unwrap();
        assert_eq!(shown(&engine), (String::new(), None));
        assert!(color_palette_has("#16a766"));
        assert!(matches!(
            engine.set_account_nickname("nobody".into(), "x".into()),
            Err(NimbraError::Invalid { .. })
        ));
    }

    fn color_palette_has(hex: &str) -> bool {
        crate::color_palette().iter().any(|c| c.hex == hex)
    }

    #[test]
    fn a_label_colour_is_kept_on_the_device_where_the_server_keeps_none() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "colours@example.com");
        locked(&fake.labels).push(mail::Label::new("L1", "Work"));
        assert_eq!(engine.labels(id.clone()).unwrap()[0].color, None);
        let label = engine
            .set_label_color(id.clone(), "L1".into(), Some("#16A766".into()))
            .unwrap();
        assert_eq!(label.color.as_deref(), Some("#16a766"));
        assert_eq!(
            engine.labels(id.clone()).unwrap()[0].color.as_deref(),
            Some("#16a766")
        );
        let entry = engine
            .mailboxes(id.clone())
            .unwrap()
            .into_iter()
            .find(|e| e.mailbox == Mailbox::Label { id: "L1".into() })
            .unwrap();
        assert_eq!(entry.color.as_deref(), Some("#16a766"));
        // Nothing went to the server: it keeps no colours.
        assert_eq!(locked(&fake.labels)[0].color, None);
        let label = engine
            .set_label_color(id.clone(), "L1".into(), None)
            .unwrap();
        assert_eq!(label.color, None);
        assert!(matches!(
            engine.set_label_color(id.clone(), "L1".into(), Some("red".into())),
            Err(NimbraError::Invalid { .. })
        ));
        assert!(matches!(
            engine.set_label_color(id, "gone".into(), None),
            Err(NimbraError::NotFound)
        ));
    }

    #[test]
    fn a_shared_mailboxs_folders_are_not_listed_among_the_labels() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "shared@example.com");
        let team = mail::Shared {
            group: "shared/team".into(),
            name: "team".into(),
            role: None,
        };
        let drafts = mail::Shared {
            role: Some(mail::Role::Drafts),
            ..team.clone()
        };
        locked(&fake.labels).push(mail::Label {
            shared: Some(drafts),
            ..mail::Label::new("S0", "shared/team/Drafts")
        });
        // More of them than the labels listed: none takes an own label's place.
        for i in 1..=listing::LABELS_SHOWN {
            locked(&fake.labels).push(mail::Label {
                shared: Some(team.clone()),
                ..mail::Label::new(format!("S{i}"), format!("shared/team/{i}"))
            });
        }
        locked(&fake.labels).push(mail::Label::new("L1", "Work"));
        let labels = engine.labels(id.clone()).unwrap();
        let shared = |id: &str| labels.iter().find(|l| l.id == id).unwrap().shared.clone();
        assert_eq!(
            shared("S0"),
            Some(SharedPlace {
                group: "shared/team".into(),
                name: "team".into(),
                role: Some(SharedRole::Drafts),
            })
        );
        assert_eq!(shared("S1").and_then(|place| place.role), None);
        assert_eq!(shared("L1"), None);
        let listed: Vec<Mailbox> = engine
            .mailboxes(id)
            .unwrap()
            .into_iter()
            .filter(|e| e.section == MailboxSection::Labels)
            .map(|e| e.mailbox)
            .collect();
        assert_eq!(listed, [Mailbox::Label { id: "L1".into() }]);
    }

    #[test]
    fn many_folders_never_hide_the_tags() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "many@example.com");
        for i in 0..listing::LABELS_SHOWN + 5 {
            locked(&fake.labels).push(mail::Label::new(format!("F{i:02}"), format!("F{i:02}")));
        }
        locked(&fake.labels).push(mail::Label::tag("k6c61746572", "later"));
        engine.labels(id.clone()).unwrap();
        let listed: Vec<Mailbox> = engine
            .mailboxes(id)
            .unwrap()
            .into_iter()
            .filter(|e| e.section == MailboxSection::Labels)
            .map(|e| e.mailbox)
            .collect();
        assert_eq!(listed.len(), listing::LABELS_SHOWN + 1);
        assert_eq!(
            listed.last(),
            Some(&Mailbox::Label {
                id: "k6c61746572".into()
            })
        );
    }

    /// A tag renamed beside a folder of the same name: the tag's colour goes to the tag,
    /// the folder keeps its own.
    #[test]
    fn a_renamed_tag_takes_its_own_colour_not_a_folders() {
        let engine = engine();
        let id = fake_imap_account(&engine, "tagcolour@example.com");
        let before = [
            mail::Label::new("fA", "Work"),
            mail::Label::new("fB", "Job"),
            mail::Label::tag("kA", "Work"),
        ];
        let after = [
            mail::Label::new("fA", "Work"),
            mail::Label::new("fB", "Job"),
            mail::Label::tag("kB", "Job"),
        ];
        engine
            .change_settings(|settings| {
                settings.set_label_color(&id, "fA", Some("#fb4c2f"));
                settings.set_label_color(&id, "fB", Some("#999999"));
                settings.set_label_color(&id, "kA", Some("#4a86e8"));
                Ok(())
            })
            .unwrap();
        engine
            .move_label_colors(&id, &before, &after, &before[2], "Job")
            .unwrap();
        let settings = locked(&engine.settings);
        assert_eq!(settings.label_color(&id, "kB"), Some("#4a86e8"));
        assert_eq!(settings.label_color(&id, "kA"), None);
        assert_eq!(settings.label_color(&id, "fB"), Some("#999999"));
    }

    #[test]
    fn a_renamed_folder_keeps_its_colour_and_so_do_those_inside_it() {
        let engine = engine();
        let id = fake_imap_account(&engine, "renamed@example.com");
        let before = [
            mail::Label::new("Finance", "Finance"),
            mail::Label::new("Finance/Bonds", "Finance/Bonds"),
            mail::Label::new("Other", "Other"),
        ];
        let after = [
            mail::Label::new("Money", "Money"),
            mail::Label::new("Money/Bonds", "Money/Bonds"),
            mail::Label::new("Other", "Other"),
        ];
        engine
            .change_settings(|settings| {
                settings.set_label_color(&id, "Finance", Some("#fb4c2f"));
                settings.set_label_color(&id, "Finance/Bonds", Some("#4a86e8"));
                settings.set_label_color(&id, "Other", Some("#999999"));
                Ok(())
            })
            .unwrap();
        engine
            .move_label_colors(&id, &before, &after, &before[0], "Money")
            .unwrap();
        let settings = locked(&engine.settings);
        assert_eq!(settings.label_color(&id, "Money"), Some("#fb4c2f"));
        assert_eq!(settings.label_color(&id, "Money/Bonds"), Some("#4a86e8"));
        assert_eq!(settings.label_color(&id, "Other"), Some("#999999"));
        assert_eq!(settings.label_color(&id, "Finance"), None);
    }

    #[test]
    fn emptying_trash_deletes_all_of_it_and_nothing_else() {
        use nimbra_core::testing::Fake;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "bins@example.com");
        fake.add(Fake::thread("t1", &["TRASH"], 1));
        fake.add(Fake::thread("t2", &["TRASH"], 2));
        fake.add(Fake::thread("s1", &["SPAM"], 3));
        fake.add(Fake::thread("i1", &["INBOX"], 4));
        assert_eq!(engine.empty_bin(id.clone(), MessageBin::Trash).unwrap(), 2);
        let left: Vec<String> = locked(&fake.threads).iter().map(|t| t.id.clone()).collect();
        assert_eq!(left, ["s1", "i1"]);
        assert_eq!(engine.empty_bin(id.clone(), MessageBin::Trash).unwrap(), 0);
        assert_eq!(engine.empty_bin(id, MessageBin::Spam).unwrap(), 1);
    }

    #[test]
    fn a_change_the_server_took_recounts_the_inbox_for_the_badge() {
        use nimbra_core::testing::Fake;
        use std::sync::atomic::Ordering;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "badge@example.com");
        for (thread, at) in [("r1", 1), ("r2", 2), ("r3", 3)] {
            fake.add(Fake::thread(thread, &["INBOX", "UNREAD"], at));
        }
        let inbox = |engine: &Engine| {
            engine
                .cached_counts(id.clone())
                .unwrap()
                .into_iter()
                .find(|c| c.label_id == "INBOX")
                .map(|c| (c.unread, c.total))
        };
        // Not listed yet: nothing is asked for or kept.
        engine
            .apply(id.clone(), "r1".into(), ThreadAction::Star)
            .unwrap();
        engine
            .apply(id.clone(), "r1".into(), ThreadAction::Unstar)
            .unwrap();
        engine.refresh_mailbox(id.clone(), Mailbox::Inbox).unwrap();
        assert_eq!(inbox(&engine), Some((3, 3)));

        let asked = fake.counts_asked.load(Ordering::SeqCst);
        engine
            .apply(id.clone(), "r1".into(), ThreadAction::Star)
            .unwrap();
        assert_eq!(
            fake.counts_asked.load(Ordering::SeqCst),
            asked,
            "a star counts nothing"
        );
        engine
            .apply(id.clone(), "r1".into(), ThreadAction::MarkRead)
            .unwrap();
        assert_eq!(inbox(&engine), Some((2, 3)));
        engine
            .apply(id.clone(), "r2".into(), ThreadAction::Done)
            .unwrap();
        assert_eq!(inbox(&engine), Some((1, 2)));
        engine
            .apply_many(id.clone(), vec!["r3".into()], ThreadAction::Done)
            .unwrap();
        assert_eq!(inbox(&engine), Some((0, 1)));
        engine
            .relabel(id.clone(), "r2".into(), vec!["INBOX".into()], vec![])
            .unwrap();
        // Back in the inbox, still unread.
        assert_eq!(inbox(&engine), Some((1, 2)));
        engine
            .snooze(id.clone(), "r2".into(), i64::MAX, false)
            .unwrap();
        assert_eq!(inbox(&engine), Some((0, 1)));
        engine.unsnooze(id.clone(), "r2".into()).unwrap();
        assert_eq!(inbox(&engine), Some((1, 2)));
        engine
            .move_to_label(id.clone(), "r2".into(), "L1".into(), Mailbox::Inbox)
            .unwrap();
        assert_eq!(inbox(&engine), Some((0, 1)));
        engine
            .move_to_inbox(id.clone(), "r2".into(), Mailbox::Label { id: "L1".into() })
            .unwrap();
        assert_eq!(inbox(&engine), Some((1, 2)));

        // Made offline: recounted once it goes out.
        fake.offline.store(true, Ordering::SeqCst);
        let outcome = engine
            .apply(id.clone(), "r1".into(), ThreadAction::MarkUnread)
            .unwrap();
        assert_eq!(outcome, ActionOutcome::Queued);
        assert_eq!(inbox(&engine), Some((1, 2)));
        fake.offline.store(false, Ordering::SeqCst);
        assert_eq!(engine.catch_up(id.clone()).unwrap().changes, 1);
        assert_eq!(inbox(&engine), Some((2, 2)));
    }

    #[test]
    fn the_badge_counts_own_folders_only_when_asked_to() {
        use nimbra_core::testing::Fake;
        let _held = locked(&PREFERENCES);
        let engine = engine();
        let (id, fake) = fake_account(&engine, "filed@example.com");
        locked(&fake.labels).push(mail::Label::new("L1", "Receipts"));
        fake.add(Fake::thread("f1", &["L1", "UNREAD"], 1));
        fake.add(Fake::thread("f2", &["L1", "INBOX", "UNREAD"], 2));
        assert_eq!(engine.count_unread_elsewhere(id.clone()).unwrap(), 1);
        let open = engine.connect(&id).unwrap();
        assert_eq!(open.store.load::<u32>(UNREAD_ELSEWHERE), Some(1));

        let before = engine.preferences();
        let mut preferences = before.clone();
        preferences.badge = true;
        preferences.badge_all_folders = true;
        engine.set_preferences(preferences.clone()).unwrap();
        assert!(engine.preferences().badge_all_folders);
        assert_eq!(
            locked(&engine.settings).badge_count,
            settings::BadgeCount::AllFolders
        );
        assert!(engine.badge_count().unwrap() >= 1);
        preferences.badge = false;
        engine.set_preferences(preferences).unwrap();
        assert_eq!(engine.badge_count().unwrap(), 0);
        engine.set_preferences(before).unwrap();
    }

    #[test]
    fn new_mail_in_own_folders_notifies_only_when_asked_to() {
        use nimbra_core::testing::Fake;
        let _held = locked(&PREFERENCES);
        let engine = engine();
        let (id, fake) = fake_account(&engine, "notify-filed@example.com");
        fake.add(Fake::thread("a", &["INBOX", "UNREAD"], 1));
        fake.add(Fake::thread("b", &["L1", "UNREAD"], 2));
        let arrive = || {
            *locked(&fake.changes) = mail::Changes {
                latest: "2".into(),
                threads: vec!["a".into(), "b".into()],
                new_unread_inbox: vec!["a".into()],
                new_unread_elsewhere: vec!["b".into(), "a".into()],
            };
        };
        let before = engine.preferences();
        let mut preferences = before.clone();
        preferences.notifications = true;
        preferences.notify_all_folders = false;
        engine.set_preferences(preferences.clone()).unwrap();
        arrive();
        let synced = engine
            .check_for_changes(id.clone(), Some("1".into()))
            .unwrap();
        assert_eq!(synced.new_unread_inbox, ["a"]);
        assert!(synced.new_unread_elsewhere.is_empty());
        assert_eq!(synced.named.len(), 1);

        preferences.notify_all_folders = true;
        engine.set_preferences(preferences).unwrap();
        arrive();
        let synced = engine.check_for_changes(id, Some("2".into())).unwrap();
        assert_eq!(synced.new_unread_inbox, ["a"]);
        assert_eq!(synced.new_unread_elsewhere, ["b"]);
        let named: Vec<&str> = synced.named.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(named, ["a", "b"]);
        engine.set_preferences(before).unwrap();
    }

    #[test]
    fn a_draft_discarded_elsewhere_is_told_apart_from_one_still_saved() {
        let engine = engine();
        let (id, _fake) = fake_account(&engine, "drafts-state@example.com");
        let saved = engine
            .save_draft(
                id.clone(),
                None,
                OutgoingMessage {
                    to: "ana@example.com".into(),
                    cc: String::new(),
                    bcc: String::new(),
                    subject: "Draft".into(),
                    body: "Hi".into(),
                    html: None,
                    files: Vec::new(),
                    kept: Vec::new(),
                    reply: None,
                    from: None,
                    reply_to: None,
                    protection: None,
                },
            )
            .unwrap();
        let state = |engine: &Engine| {
            engine
                .draft_state(
                    id.clone(),
                    saved.id.clone(),
                    Some(saved.thread_id.clone()),
                    now_ms(),
                )
                .unwrap()
        };
        assert_eq!(state(&engine), DraftState::Saved);
        engine.delete_draft(id.clone(), saved.id.clone()).unwrap();
        // The fake, as IMAP and JMAP, never says it was sent elsewhere.
        assert_eq!(state(&engine), DraftState::Deleted);
    }

    #[test]
    fn an_account_measures_what_it_keeps_and_clearing_it_frees_that() {
        let engine = engine();
        let (id, _fake) = fake_account(&engine, "storage@example.com");
        let open = engine.connect(&id).unwrap();
        open.store.save("big", &vec![7u8; 64 * 1024]).unwrap();
        let bytes = |engine: &Engine| {
            engine
                .storage()
                .into_iter()
                .find(|a| a.account_id == id)
                .map(|a| a.bytes)
                .unwrap()
        };
        assert!(bytes(&engine) >= 64 * 1024, "{}", bytes(&engine));
        engine.clear_account_mail(id.clone()).unwrap();
        assert!(bytes(&engine) < 64 * 1024, "{}", bytes(&engine));
        assert!(open.store.load::<Vec<u8>>("big").is_none());
        assert!(matches!(
            engine.clear_account_mail("nobody".into()),
            Err(NimbraError::Invalid { .. })
        ));
    }

    #[test]
    fn a_certificate_for_other_names_says_which_server_and_what_to_offer() {
        let servers = servers::Servers {
            username: "me@alias.example".into(),
            imap: servers::Server::new("mail.alias.example", 143, servers::Security::StartTls),
            smtp: servers::Server::new("mail.alias.example", 587, servers::Security::StartTls),
        };
        let problem = || {
            anyhow::Error::new(nimbra_core::tls::CertificateProblem::OtherName {
                host: "mail.alias.example".into(),
                names: vec!["*.hosting.invalid".into()],
            })
        };
        match certificate_name(&servers, problem(), false) {
            NimbraError::CertificateName {
                incoming,
                host,
                names,
                suggested,
            } => {
                assert!(!incoming);
                assert_eq!(host, "mail.alias.example");
                assert_eq!(names, ["*.hosting.invalid"]);
                // No name under .invalid is ever found.
                assert_eq!(suggested, None);
            }
            other => panic!("{other:?}"),
        }
        // One of someone else's that is found (`localhost` stands in for it) is named, but
        // never offered: at one tap it would get the password.
        let foreign = anyhow::Error::new(nimbra_core::tls::CertificateProblem::OtherName {
            host: "mail.alias.example".into(),
            names: vec!["localhost".into()],
        });
        assert!(matches!(
            certificate_name(&servers, foreign, true),
            NimbraError::CertificateName { names, suggested: None, .. } if names == ["localhost"]
        ));
        let error = certificate_name(&servers, problem(), true);
        assert!(error.to_string().contains("*.hosting.invalid"), "{error}");
        // Anything else is as it was.
        assert!(matches!(
            certificate_name(&servers, anyhow::anyhow!("nope"), true),
            NimbraError::Failed { .. }
        ));
    }

    fn url_of(text: &str) -> url::Url {
        url::Url::parse(text).unwrap()
    }
}
