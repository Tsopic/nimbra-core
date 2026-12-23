//! A backup of what someone set up in Nimbra, in one JSON file they keep: to bring it back
//! on this device or another (Settings › General › Backup).
//!
//! It holds the preferences, and for each account how it is reached (`Connection`: Gmail,
//! its servers, or its JMAP server) and what is set up for it (its name, the addresses
//! typed for it, its signatures, its label colours and the order of its labels), kept by
//! the account's address: account ids are made on each device, so another device knows the
//! same account by another id. It never holds a sign-in (passwords and tokens stay in the
//! keychain), mail, or what belongs to one device (window and column sizes, recent
//! searches, the version that ran last, a certificate trusted on it). What only one app
//! keeps (the Mac app's shortcuts, say) goes in `app`, as that app wrote it, for that app
//! to read and check.
//!
//! A file to import is not trusted: it is read only up to a size, every value is checked
//! and held to what Settings itself allows, signatures are cleaned as typed ones are, and
//! anything unknown is passed over. Importing replaces the preferences, and what is set up
//! for each account in the file that is on this device. An account in the file that is not
//! here is added, signed out, from its connection (`Plan::added`): signing in to it is all
//! that is left. One the file has no connection for (a file made before they were kept, or
//! one whose connection is not valid) is named (`Plan::missing`): add it, then import
//! again.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use anyhow::Result;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};

use crate::servers::Servers;
use crate::settings::{
    AccountRef, AliasSource, AvatarSourceSetting, BadgeCount, CustomColors, MarkRead, NotifyAbout,
    PicturePlacement, PictureSize, SIGNATURES_PER_ACCOUNT, Settings, Signature, SignaturePicture,
    Space, TextSize, ThemeChoice, ThemeColors, ZOOM_STEPS,
};

/// What the file says it is, so another JSON file is never taken for one.
pub const KIND: &str = "nimbra-settings";
/// The file's format. A file in a newer one is refused (`BackupError::Newer`): it may mean
/// something this version would get wrong.
pub const FORMAT: u32 = 1;
/// The largest file read: twenty signatures for each of a few dozen accounts fit well.
pub const MAX_BYTES: usize = 8 * 1024 * 1024;
/// The name a backup is offered under.
pub const FILE_NAME: &str = "Nimbra Settings.json";

/// Accounts read from a file; any more are passed over.
const MAX_ACCOUNTS: usize = 100;
/// Typed addresses read for an account.
const MAX_ALIASES: usize = 100;
/// The most Spaces read from a file.
const MAX_SPACES: usize = 50;
/// The longest Space id kept from a file.
const MAX_SPACE_ID: usize = 32;
/// Label colours, or labels in a sidebar order, read for an account.
const MAX_LABELS: usize = 2000;
/// Names in one list (folded sections, hidden mailboxes, an order).
const MAX_LIST: usize = 500;
/// The longest name or id kept from a list, in characters.
const MAX_NAME: usize = 512;
/// The sidebar sections whose order belongs to no one account.
const SHARED_ORDERS: [&str; 3] = ["split", "mailbox", "labels:every"];

/// Why a file could not be imported. Its text is shown as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupError {
    TooLarge,
    NotABackup,
    /// Made by a newer version, in a format this one does not know.
    Newer,
    /// It says it is a backup, but it could not be read.
    Damaged,
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BackupError::TooLarge => "This file is too large to be a Nimbra settings backup.",
            BackupError::NotABackup => "This file is not a Nimbra settings backup.",
            BackupError::Newer => {
                "This backup was made by a newer version of Nimbra. Update Nimbra, then import \
                 it again."
            }
            BackupError::Damaged => "This backup could not be read. It may be damaged.",
        })
    }
}

impl std::error::Error for BackupError {}

/// A backup, as the file has it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Backup {
    kind: String,
    format: u32,
    #[serde(default)]
    pub preferences: Preferences,
    #[serde(default)]
    pub accounts: Vec<AccountBackup>,
    /// The Spaces accounts are grouped into, in order (`Settings::spaces`). Empty: none, or a
    /// file made before Spaces; importing it leaves this device's Spaces as they are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spaces: Vec<SpaceBackup>,
    /// What only one app keeps, by name, as that app wrote it: the app reads and checks it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub app: BTreeMap<String, serde_json::Value>,
}

/// How an account is reached, without its sign-in: what adding it again needs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Connection {
    /// A Google account, signed in to with Google.
    Gmail,
    /// Its own IMAP and SMTP servers (Gmail's too, with an app password), signed in to
    /// with a password, or with Microsoft (`oauth`).
    Servers {
        servers: Servers,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oauth: Option<String>,
    },
    /// A JMAP server, signed in to with an API token or a password.
    Jmap { server: crate::jmap::Server },
}

/// The sign-ins `Connection::Servers` may name.
const OAUTH: &[&str] = &["microsoft"];
/// The longest user name or login kept from a file.
const MAX_LOGIN: usize = 320;

impl Connection {
    /// How `account` is reached. A certificate trusted on this device stays on it.
    fn of(account: &AccountRef) -> Connection {
        if let Some(server) = &account.jmap {
            return Connection::Jmap {
                server: server.clone(),
            };
        }
        match &account.servers {
            Some(servers) => {
                let mut servers = servers.clone();
                servers.imap.certificate = None;
                servers.smtp.certificate = None;
                Connection::Servers {
                    servers,
                    oauth: account.oauth.clone(),
                }
            }
            None => Connection::Gmail,
        }
    }

    /// This connection from a file, held to what adding an account allows: plain server
    /// names and ports, a known sign-in, a JMAP session over HTTPS with no credentials in
    /// its address. `None`: not one to add an account with.
    fn checked(&self) -> Option<Connection> {
        let login_ok =
            |login: &str| login.len() <= MAX_LOGIN && !login.chars().any(char::is_control);
        match self {
            Connection::Gmail => Some(Connection::Gmail),
            Connection::Servers { servers, oauth } => {
                let mut servers = servers.clone();
                servers.imap = crate::servers::Server::new(
                    &servers.imap.host,
                    servers.imap.port,
                    servers.imap.security,
                );
                servers.smtp = crate::servers::Server::new(
                    &servers.smtp.host,
                    servers.smtp.port,
                    servers.smtp.security,
                );
                servers.username = servers.username.trim().to_string();
                if servers.check().is_err() || !login_ok(&servers.username) {
                    return None;
                }
                if oauth.as_deref().is_some_and(|o| !OAUTH.contains(&o)) {
                    return None;
                }
                Some(Connection::Servers {
                    servers,
                    oauth: oauth.clone(),
                })
            }
            Connection::Jmap { server } => {
                let url = url::Url::parse(server.session_url.trim()).ok()?;
                let plain = url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none();
                let logins_ok = login_ok(&server.username)
                    && server
                        .login
                        .as_deref()
                        .is_none_or(|l| !l.is_empty() && login_ok(l));
                (plain && logins_ok).then(|| Connection::Jmap {
                    server: crate::jmap::Server {
                        session_url: url.to_string(),
                        username: server.username.clone(),
                        login: server.login.clone(),
                    },
                })
            }
        }
    }

    /// A new account, signed out, for `email` reached this way.
    fn account(&self, id: String, email: &str) -> AccountRef {
        let (servers, oauth, jmap) = match self.clone() {
            Connection::Gmail => (None, None, None),
            Connection::Servers { servers, oauth } => (Some(servers), oauth, None),
            Connection::Jmap { server } => (None, None, Some(server)),
        };
        AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            id,
            email: email.to_string(),
            name: String::new(),
            servers,
            oauth,
            aliases: Vec::new(),
            jmap,
            own: Default::default(),
            nickname: String::new(),
            color: None,
        }
    }
}

/// A Space (`settings::Space`), whether its accounts' new mail is silent, and whether their
/// unread is kept off the app's badge.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SpaceBackup {
    /// Its id, which the file's accounts name it by (`AccountBackup::space`).
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub muted: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub off_badge: bool,
}

/// What is set up for one account.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountBackup {
    /// Its address: how the account is found again.
    pub email: String,
    /// How it is reached, to add it where it is not (`None` in a file made before these
    /// were kept, or when the file's cannot be read).
    #[serde(deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub connection: Option<Connection>,
    /// The name its mail goes out with (`AccountRef::name`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// What it is called where accounts are listed (`AccountRef::nickname`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub nickname: String,
    /// Its colour (`AccountRef::color`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Older backups leave the local choice alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notifications_muted: Option<bool>,
    /// The default account.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub default: bool,
    /// The addresses typed for it in Settings (those a server lists come back from it).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<AliasBackup>,
    /// The addresses of the shared mailboxes a Microsoft account opens
    /// (`AccountRef::shared_mailboxes`). Importing adds those it does not open yet, and
    /// keeps those it does.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shared_mailboxes: Vec<String>,
    /// The folders it uses for Archive, Trash and the rest (`AccountRef::mailboxes`).
    #[serde(default, skip_serializing_if = "crate::settings::Mailboxes::is_empty")]
    pub mailboxes: crate::settings::Mailboxes,
    /// Its inbox categories (`Settings::inbox_categories`). Older backups leave the local
    /// choice alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inbox_categories: Option<crate::settings::CategoryStyle>,
    /// Whether it notifies only for important mail (`Settings::important_only`). Written only
    /// when on: a phone, which has no such setting, never turns it off on a Mac.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub important_only: Option<bool>,
    /// Its signatures, shared ones too. Their ids hold only within the file.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<SignatureBackup>,
    /// Its default signature: an id in the file (its own or a shared one), or "" for none.
    /// `None`: never chosen, so its first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_signature: Option<String>,
    /// The signature each address it sends from starts with, when it is not the default:
    /// an id in the file, or "" for none.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub alias_signatures: BTreeMap<String, String>,
    /// Colours picked for its labels, by label id.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub label_colors: BTreeMap<String, String>,
    /// Its labels in the order they were dragged to in the sidebar. None (a phone keeps no
    /// order): the importing device keeps its own.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sidebar_labels: Vec<String>,
    /// The Space it is in, by the file's id (`Backup::spaces`). None: the first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AliasBackup {
    pub address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SignatureBackup {
    pub id: String,
    pub name: String,
    pub html: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
    /// The kept pictures its text shows (`signature::pictures`), each in base64 as it was
    /// kept: another device keeps the same bytes (`signature_pictures::adopt`), so the
    /// text's `nimbra-sig:` addresses hold there too.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pictures: Vec<String>,
    /// A picture kept the old way (`Signature::picture`), from earlier versions' files.
    #[serde(deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub picture: Option<PictureBackup>,
}

/// The most pictures a signature's backup brings back.
const PICTURES_PER_SIGNATURE: usize = 10;

/// A kept picture as a file carries it: its bytes in base64.
fn encode_picture(id: &str) -> Option<String> {
    use base64::Engine as _;
    let (_, bytes) = crate::signature_pictures::load(id)?;
    Some(base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// A picture's bytes from a file, or `None` when they could not be a kept picture's.
fn decode_picture(data: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    if data.len() > crate::signature_pictures::MAX_BYTES.div_ceil(3) * 4 + 4 {
        return None;
    }
    base64::engine::general_purpose::STANDARD
        .decode(data.trim())
        .ok()
}

impl SignatureBackup {
    /// Keeps the file's pictures on this device. One that is not a picture this app would
    /// have kept is left out, and the text's picture of it shows nothing.
    fn restore_pictures(&self) {
        self.restore_pictures_with(|bytes| {
            crate::signature_pictures::adopt(bytes);
        });
    }

    fn restore_pictures_with(&self, mut keep: impl FnMut(&[u8])) {
        let pictures = self.pictures.iter().take(PICTURES_PER_SIGNATURE);
        pictures
            .filter_map(|data| decode_picture(data))
            .for_each(|bytes| keep(&bytes));
    }
}

/// A signature's picture kept the old way, carried in the file itself: another device
/// keeps it again (`signature_pictures::add`, which checks and prepares it as a chosen
/// file is).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PictureBackup {
    /// The picture as it was kept, in base64.
    pub data: String,
    pub alt: String,
    pub placement: PicturePlacement,
    pub size: PictureSize,
}

impl PictureBackup {
    /// The picture kept on this device, or `None` when the file's is not one.
    fn restore(&self) -> Option<SignaturePicture> {
        let kept = crate::signature_pictures::add(&decode_picture(&self.data)?).ok()?;
        Some(SignaturePicture {
            id: kept.id,
            width: kept.width,
            height: kept.height,
            alt: self.alt.trim().chars().take(200).collect(),
            placement: self.placement,
            size: self.size,
        })
    }
}

/// Reads a value, or `None` when it is missing or not understood (a choice from a newer
/// version, say), which leaves the setting as it is.
fn lenient<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).ok())
}

/// The preferences a backup carries, each copied as it is to and from `Settings`; checked
/// after (`Preferences::put`).
macro_rules! preferences {
    ($($field:ident: $ty:ty),* $(,)?) => {
        /// The preferences that belong to no one account. A value missing from the file, or
        /// not understood, leaves the setting as it is.
        #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
        #[serde(default)]
        pub struct Preferences {
            $(
                #[serde(deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
                pub $field: Option<$ty>,
            )*
            /// The order of the sidebar sections that are no one account's (`SHARED_ORDERS`).
            #[serde(deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
            pub sidebar_order: Option<BTreeMap<String, Vec<String>>>,
        }

        impl Preferences {
            fn of(settings: &Settings) -> Self {
                let sidebar_order = SHARED_ORDERS
                    .iter()
                    .filter_map(|key| {
                        settings.sidebar_order.get(*key).map(|order| (key.to_string(), order.clone()))
                    })
                    .collect();
                Self {
                    $($field: Some(settings.$field.clone()),)*
                    sidebar_order: Some(sidebar_order),
                }
            }

            fn copy(&self, settings: &mut Settings) {
                $(if let Some(value) = &self.$field {
                    settings.$field = value.clone();
                })*
            }
        }
    };
}

preferences! {
    notifications: bool,
    notify_about: NotifyAbout,
    notify_sound: bool,
    notification_pictures: bool,
    dock_badge: bool,
    badge_count: BadgeCount,
    original_view: bool,
    load_images: bool,
    reader_images: bool,
    images_from: Vec<String>,
    dark_emails: bool,
    theme: ThemeChoice,
    theme_colors: ThemeColors,
    custom_colors: Option<CustomColors>,
    interface_zoom: u16,
    language: Option<String>,
    reader_text: TextSize,
    newest_first: bool,
    subject_own_line: bool,
    deduplicate_mail: bool,
    duplicate_unread: crate::settings::DuplicateUnread,
    collapsed: Vec<String>,
    sidebar_hidden: Vec<String>,
    sidebar_auto_hide: bool,
    mark_read: MarkRead,
    space_next_unread: bool,
    attachments_above: bool,
    check_every: u32,
    undo_send: u32,
    quote_replies: bool,
    done_after_answer: bool,
    attachment_reminder: bool,
    compose_in_window: bool,
    keep_mail: crate::mailstore::Window,
    avatar_sources: Vec<AvatarSourceSetting>,
    secure_dns: bool,
    usage_counts: bool,
    auto_update: bool,
}

impl Preferences {
    /// Puts these preferences in `settings`, each held to what Settings offers.
    fn put(&self, settings: &mut Settings) {
        self.copy(settings);
        settings.check_every = settings.check_every.clamp(10, 3600);
        settings.undo_send = settings.undo_send.min(30);
        settings.interface_zoom = ZOOM_STEPS
            .into_iter()
            .min_by_key(|step| step.abs_diff(settings.interface_zoom))
            .unwrap_or(100);
        settings.avatar_sources = crate::avatars::normalize(&settings.avatar_sources);
        // A locale id ("de", "pt-BR"), or the system's: never anything else from a file.
        settings.language = settings.language.take().filter(|id| {
            (2..=16).contains(&id.len())
                && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
        settings.collapsed = names(&settings.collapsed, MAX_LIST);
        settings.sidebar_hidden = names(&settings.sidebar_hidden, MAX_LIST);
        if let Some(orders) = &self.sidebar_order {
            for key in SHARED_ORDERS {
                set_order(settings, key, orders.get(key).map(Vec::as_slice));
            }
        }
    }
}

/// A list of names as kept: none empty, too long or with control characters, each once,
/// at most `max`.
fn names(list: &[String], max: usize) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for name in list {
        let fits = !name.is_empty()
            && name.chars().count() <= MAX_NAME
            && !name.chars().any(char::is_control);
        if fits && !kept.contains(name) {
            kept.push(name.clone());
            if kept.len() == max {
                break;
            }
        }
    }
    kept
}

/// Sets a sidebar section's order (`None` or empty: as it comes).
fn set_order(settings: &mut Settings, key: &str, order: Option<&[String]>) {
    match order.map(|order| names(order, MAX_LABELS)) {
        Some(order) if !order.is_empty() => {
            settings.sidebar_order.insert(key.to_string(), order);
        }
        _ => {
            settings.sidebar_order.remove(key);
        }
    }
}

fn labels_key(account: &str) -> String {
    format!("labels:{account}")
}

/// What an import does: which of the file's accounts are on this device, which it adds,
/// and which it cannot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// The file's accounts that are here, as the file writes them: what is set up for them
    /// is replaced.
    pub accounts: Vec<String>,
    /// The file's accounts that are not here and are added, signed out, with what is set up
    /// for them: each needs signing in to.
    pub added: Vec<String>,
    /// The file's accounts that are not here and that it cannot add (it has no connection
    /// for them): nothing of theirs comes back until they are added and the file is
    /// imported again (shared signatures go to another account).
    pub missing: Vec<String>,
}

/// The file's bytes for `settings`, with `app` (what only the app keeps, by name). Accounts
/// turned off go in as the others do, but not that they are off: that is this device's, as
/// the account shown is, and an import turns no account on or off (it could otherwise turn
/// off the one shown, or every one).
pub fn export(settings: &Settings, app: BTreeMap<String, serde_json::Value>) -> Result<Vec<u8>> {
    // The one chosen, even while it is off.
    let default = settings
        .default_account
        .as_deref()
        .filter(|id| settings.accounts.iter().any(|a| a.id == *id))
        .or_else(|| settings.default_account());
    let first = settings.accounts.first().map(|a| a.id.as_str());
    let accounts = settings
        .accounts
        .iter()
        .map(|account| {
            let id = account.id.as_str();
            // A shared signature whose account was removed is every account's still: it
            // goes with the first.
            let owns = |signature: &Signature| {
                signature.account == id
                    || (signature.shared
                        && Some(id) == first
                        && !settings.accounts.iter().any(|a| a.id == signature.account))
            };
            AccountBackup {
                email: account.email.clone(),
                connection: Some(Connection::of(account)),
                name: account.name.clone(),
                nickname: account.nickname.clone(),
                color: account.color.clone(),
                notifications_muted: Some(settings.muted_accounts.contains(id)),
                default: Some(id) == default,
                aliases: account
                    .aliases
                    .iter()
                    .filter(|alias| alias.source == AliasSource::Typed)
                    .map(|alias| AliasBackup {
                        address: alias.address.clone(),
                        name: alias.name.clone(),
                    })
                    .collect(),
                shared_mailboxes: account
                    .shared_mailboxes
                    .iter()
                    .map(|mailbox| mailbox.address.clone())
                    .collect(),
                mailboxes: account.mailboxes.clone(),
                inbox_categories: settings.inbox_categories.get(id).copied(),
                important_only: settings.important_only.contains(id).then_some(true),
                signatures: settings
                    .signatures
                    .iter()
                    .filter(|signature| owns(signature))
                    .map(|signature| SignatureBackup {
                        id: signature.id.clone(),
                        name: signature.name.clone(),
                        html: signature.full_html(),
                        shared: signature.shared,
                        pictures: signature
                            .pictures()
                            .iter()
                            .filter_map(|id| encode_picture(id))
                            .collect(),
                        picture: None,
                    })
                    .collect(),
                default_signature: settings.default_signature.get(id).cloned(),
                alias_signatures: settings
                    .alias_signature
                    .get(id)
                    .map(|chosen| chosen.iter().map(|(a, s)| (a.clone(), s.clone())).collect())
                    .unwrap_or_default(),
                label_colors: settings
                    .label_colors
                    .get(id)
                    .map(|colors| colors.iter().map(|(l, c)| (l.clone(), c.clone())).collect())
                    .unwrap_or_default(),
                sidebar_labels: settings
                    .sidebar_order
                    .get(&labels_key(id))
                    .cloned()
                    .unwrap_or_default(),
                space: settings
                    .spaces_on()
                    .then(|| settings.space_of(id).to_string()),
            }
        })
        .collect();
    let spaces = if settings.spaces_on() {
        settings
            .spaces
            .iter()
            .map(|space| SpaceBackup {
                id: space.id.clone(),
                name: space.name.clone(),
                icon: space.icon.clone(),
                color: space.color.clone(),
                muted: settings.muted_spaces.contains(&space.id),
                off_badge: settings.unbadged_spaces.contains(&space.id),
            })
            .collect()
    } else {
        Vec::new()
    };
    let backup = Backup {
        kind: KIND.into(),
        format: FORMAT,
        preferences: Preferences::of(settings),
        accounts,
        spaces,
        app,
    };
    Ok(serde_json::to_vec_pretty(&backup)?)
}

/// What a file says it is, read before the rest.
#[derive(Deserialize)]
struct Header {
    kind: Option<String>,
    format: Option<u32>,
}

impl Backup {
    /// The backup in a file's bytes, or why it is not one this version can import.
    pub fn read(bytes: &[u8]) -> Result<Backup, BackupError> {
        if bytes.len() > MAX_BYTES {
            return Err(BackupError::TooLarge);
        }
        let header: Header = serde_json::from_slice(bytes).map_err(|_| BackupError::NotABackup)?;
        if header.kind.as_deref() != Some(KIND) {
            return Err(BackupError::NotABackup);
        }
        match header.format {
            Some(format) if format > FORMAT => return Err(BackupError::Newer),
            Some(_) => {}
            None => return Err(BackupError::Damaged),
        }
        let mut backup: Backup = serde_json::from_slice(bytes).map_err(|_| BackupError::Damaged)?;
        // Each address once: a file edited by hand could list one twice.
        let mut seen = std::collections::HashSet::new();
        backup.accounts.retain(|a| {
            let email = a.email.trim();
            crate::mail::is_address(email) && seen.insert(email.to_lowercase())
        });
        backup.accounts.truncate(MAX_ACCOUNTS);
        Ok(backup)
    }

    /// The account on this device with the file account's address, any case.
    fn local<'a>(settings: &'a Settings, account: &AccountBackup) -> Option<&'a str> {
        let email = account.email.trim();
        settings
            .accounts
            .iter()
            .find(|a| a.email.trim().eq_ignore_ascii_case(email))
            .map(|a| a.id.as_str())
    }

    /// What `apply` would do to `settings`.
    pub fn plan(&self, settings: &Settings) -> Plan {
        let mut plan = Plan::default();
        for account in &self.accounts {
            let email = account.email.trim().to_string();
            if Self::local(settings, account).is_some() {
                plan.accounts.push(email);
            } else if account
                .connection
                .as_ref()
                .and_then(Connection::checked)
                .is_some()
            {
                plan.added.push(email);
            } else {
                plan.missing.push(email);
            }
        }
        plan
    }

    /// Replaces the preferences in `settings`, and what is set up for each of the file's
    /// accounts that is here. The file's accounts that are not here are added first,
    /// signed out, where the file has their connection. Accounts here that the file does
    /// not have keep theirs.
    pub fn apply(&self, settings: &mut Settings) -> Plan {
        let mut plan = self.plan(settings);
        for account in &self.accounts {
            if Self::local(settings, account).is_some() {
                continue;
            }
            let Some(connection) = account.connection.as_ref().and_then(Connection::checked) else {
                continue;
            };
            let email = account.email.trim();
            match crate::mail::new_account_id() {
                Ok(id) => settings.accounts.push(connection.account(id, email)),
                // No id to give it: named as one to add, as if the file had no connection.
                Err(_) => {
                    plan.added.retain(|a| a != email);
                    plan.missing.push(email.to_string());
                }
            }
        }
        self.preferences.put(settings);
        let spaces = self.put_spaces(settings);
        let matched: Vec<(&AccountBackup, String)> = self
            .accounts
            .iter()
            .filter_map(|a| Self::local(settings, a).map(|id| (a, id.to_string())))
            .collect();
        // Shared signatures of accounts not here are every account's: they go to one that is.
        let heir = matched
            .first()
            .map(|(_, id)| id.clone())
            .or_else(|| settings.default_account().map(str::to_string));

        // What was set up for the accounts here goes first, so nothing is doubled.
        for (_, id) in &matched {
            let theirs: Vec<String> = settings
                .signatures
                .iter()
                .filter(|s| s.account == *id)
                .map(|s| s.id.clone())
                .collect();
            for signature in theirs {
                settings.delete_signature(&signature);
            }
            settings.default_signature.remove(id);
            settings.alias_signature.remove(id);
            settings.forget_label_colors(id);
        }

        // Signatures, under new ids: `ids` turns the file's into them.
        let mut ids: HashMap<&str, String> = HashMap::new();
        for account in &self.accounts {
            let owner = match Self::local(settings, account) {
                Some(id) => Some(id.to_string()),
                None => heir.clone(),
            };
            let Some(owner) = owner else {
                continue;
            };
            let here = Self::local(settings, account).is_some();
            let mut added = 0;
            for signature in &account.signatures {
                if (!here && !signature.shared)
                    || added == SIGNATURES_PER_ACCOUNT
                    || ids.contains_key(signature.id.as_str())
                {
                    continue;
                }
                let id = settings.new_signature_id();
                signature.restore_pictures();
                let mut restored = Signature {
                    id: id.clone(),
                    account: owner.clone(),
                    name: crate::signature::clean_name(&signature.name),
                    html: crate::signature::clean(&signature.html),
                    shared: signature.shared,
                    picture: signature.picture.as_ref().and_then(PictureBackup::restore),
                };
                restored.inline_picture();
                settings.signatures.push(restored);
                ids.insert(signature.id.as_str(), id);
                added += 1;
            }
        }

        for (account, id) in &matched {
            if let Some(muted) = account.notifications_muted {
                if muted {
                    settings.muted_accounts.insert(id.clone());
                } else {
                    settings.muted_accounts.remove(id);
                }
            }
            if let Some(style) = account.inbox_categories {
                settings.inbox_categories.insert(id.clone(), style);
            }
            if let Some(only) = account.important_only {
                if only {
                    settings.important_only.insert(id.clone());
                } else {
                    settings.important_only.remove(id);
                }
            }
            if let Some(local) = settings.accounts.iter_mut().find(|a| a.id == *id) {
                if let Some(spaces) = &spaces {
                    local.space = account.space.as_ref().and_then(|s| spaces.get(s)).cloned();
                }
                local.set_name(&account.name);
                local.set_nickname(&account.nickname);
                local.set_color(account.color.as_deref());
                local.aliases.retain(|a| a.source != AliasSource::Typed);
                for alias in account.aliases.iter().take(MAX_ALIASES) {
                    // One that is not an address, or is there already, is passed over.
                    let _ = local.add_alias(&alias.address, &alias.name);
                }
                // One that is not an address, is there already or is too many, or an account
                // that is not Microsoft's, is passed over.
                for address in account
                    .shared_mailboxes
                    .iter()
                    .take(crate::settings::MOST_SHARED_MAILBOXES)
                {
                    let _ = local.add_shared_mailbox(address);
                }
                if !account.mailboxes.is_empty() {
                    local.mailboxes = account.mailboxes.clone();
                }
            }
            match account.default_signature.as_deref() {
                Some("") => settings.set_default_signature(id, None),
                Some(chosen) => {
                    if let Some(new) = ids.get(chosen) {
                        settings.set_default_signature(id, Some(new));
                    }
                }
                None => {}
            }
            for (address, chosen) in account.alias_signatures.iter().take(MAX_ALIASES) {
                if !crate::mail::is_address(address.trim()) {
                    continue;
                }
                match chosen.as_str() {
                    "" => settings.set_alias_signature(id, address, Some(None)),
                    chosen => {
                        if let Some(new) = ids.get(chosen) {
                            settings.set_alias_signature(id, address, Some(Some(new)));
                        }
                    }
                }
            }
            for (label, color) in account.label_colors.iter().take(MAX_LABELS) {
                if !names(std::slice::from_ref(label), 1).is_empty() {
                    settings.set_label_color(id, label, Some(color));
                }
            }
            // A file without an order (a phone's, which keeps none) leaves this one's.
            if !account.sidebar_labels.is_empty() {
                set_order(settings, &labels_key(id), Some(&account.sidebar_labels));
            }
            if account.default {
                settings.default_account = Some(id.clone());
            }
        }
        settings.migrate_spaces();
        plan
    }

    /// Replaces this device's Spaces with the file's, when it has two or more: their names,
    /// icons, colours, order, mutes and which are off the badge. The Space shown stays when it is still one. Returns
    /// the file's Space ids turned into this device's, or None when the file has no Spaces
    /// (this device's are left as they are).
    fn put_spaces(&self, settings: &mut Settings) -> Option<HashMap<String, String>> {
        let mut ids: HashMap<String, String> = HashMap::new();
        let mut spaces: Vec<Space> = Vec::new();
        let mut muted = std::collections::BTreeSet::new();
        let mut unbadged = std::collections::BTreeSet::new();
        for space in self.spaces.iter().take(MAX_SPACES) {
            if ids.contains_key(&space.id) {
                continue;
            }
            // The file's id where it is a plain one, so importing again keeps the Space shown.
            let id = Some(space.id.as_str())
                .filter(|id| {
                    !id.is_empty()
                        && id.len() <= MAX_SPACE_ID
                        && id.chars().all(|c| c.is_ascii_alphanumeric())
                        && !spaces.iter().any(|s| s.id == *id)
                })
                .map(str::to_string)
                .unwrap_or_else(|| {
                    let mut id = settings.new_space_id();
                    while spaces.iter().any(|s| s.id == id) {
                        id = settings.new_space_id();
                    }
                    id
                });
            if space.muted {
                muted.insert(id.clone());
            }
            if space.off_badge {
                unbadged.insert(id.clone());
            }
            let name = crate::settings::space_name(&space.name);
            spaces.push(Space {
                id: id.clone(),
                name: if name.is_empty() {
                    "Space".into()
                } else {
                    name
                },
                icon: crate::settings::space_icon(space.icon.clone()),
                color: crate::settings::space_color(space.color.clone()),
            });
            ids.insert(space.id.clone(), id);
        }
        if spaces.len() < 2 {
            return None;
        }
        settings.spaces = spaces;
        settings.muted_spaces = muted;
        settings.unbadged_spaces = unbadged;
        Some(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::servers::Security;
    use crate::settings::Alias;

    fn account(id: &str, email: &str) -> AccountRef {
        AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id: id.into(),
            email: email.into(),
            name: String::new(),
            servers: None,
            oauth: None,
            aliases: Vec::new(),
            jmap: None,
            own: Default::default(),
        }
    }

    /// Settings with two accounts, each set up a little.
    fn set_up() -> Settings {
        let mut settings = Settings {
            accounts: vec![
                account("", "ana@example.com"),
                account("b1", "bo@example.com"),
            ],
            ..Settings::default()
        };
        settings.theme = ThemeChoice::Dark;
        settings.custom_colors = Some(Default::default());
        settings.theme_colors = ThemeColors::Nord;
        settings.check_every = 300;
        settings.recent_searches = vec!["invoice".into()];
        settings.sidebar_width = 300.;
        settings.accounts[0].set_name("Ana Ruiz");
        settings.accounts[0]
            .add_alias("ana@work.example", "Ana at work")
            .unwrap();
        settings.accounts[0].aliases.push(Alias {
            address: "ana@gmail.example".into(),
            source: AliasSource::Gmail,
            ..Alias::default()
        });
        let own = settings.add_signature("").unwrap();
        settings.signatures.last_mut().unwrap().html = "<p>Ana</p>".into();
        let shared = settings.add_signature("").unwrap();
        settings.set_signature_shared(&shared, true, "");
        settings.set_default_signature("", Some(&own));
        settings.set_default_signature("b1", Some(&shared));
        settings.set_alias_signature("", "ana@work.example", Some(None));
        settings.set_label_color("b1", "Work", Some("#AA0000"));
        settings
            .sidebar_order
            .insert("labels:b1".into(), vec!["Work".into(), "Home".into()]);
        settings
            .sidebar_order
            .insert("mailbox".into(), vec!["sent".into(), "inbox".into()]);
        settings.default_account = Some("b1".into());
        settings
    }

    fn round_trip(from: &Settings, into: &mut Settings) -> Plan {
        let bytes = export(from, BTreeMap::new()).unwrap();
        Backup::read(&bytes).unwrap().apply(into)
    }

    #[test]
    fn an_accounts_nickname_and_colour_come_back() {
        let mut from = set_up();
        from.accounts[0].set_nickname("Work");
        from.accounts[0].set_color(Some("#4A86E8"));
        let mut into = Settings {
            accounts: vec![
                account("x1", "ana@example.com"),
                account("x2", "bo@example.com"),
            ],
            ..Settings::default()
        };
        into.accounts[1].set_nickname("Old");
        round_trip(&from, &mut into);
        assert_eq!(into.accounts[0].nickname, "Work");
        assert_eq!(into.accounts[0].color.as_deref(), Some("#4a86e8"));
        // The file's account had none: that is what it is set to.
        assert_eq!(into.accounts[1].nickname, "");
        assert_eq!(into.accounts[1].color, None);
    }

    #[test]
    fn a_microsoft_accounts_shared_mailboxes_come_back_by_address() {
        let microsoft = |id: &str| AccountRef {
            servers: Some(crate::microsoft::servers("me@contoso.com")),
            oauth: Some(crate::microsoft::PROVIDER.into()),
            ..account(id, "me@contoso.com")
        };
        let mut from = Settings {
            accounts: vec![microsoft("a1")],
            ..Settings::default()
        };
        from.accounts[0]
            .add_shared_mailbox("support@contoso.com")
            .unwrap();
        let mut into = Settings {
            accounts: vec![microsoft("b1")],
            ..Settings::default()
        };
        into.accounts[0]
            .add_shared_mailbox("billing@contoso.com")
            .unwrap();
        round_trip(&from, &mut into);
        let kept: Vec<&str> = into.accounts[0]
            .shared_mailboxes
            .iter()
            .map(|m| m.address.as_str())
            .collect();
        // Added to those it opens: none is taken away, nor its mail with it.
        assert_eq!(kept, ["billing@contoso.com", "support@contoso.com"]);
        // Ids are the device's own: the file holds addresses alone.
        let file = String::from_utf8(export(&from, BTreeMap::new()).unwrap()).unwrap();
        assert!(!file.contains(&from.accounts[0].shared_mailboxes[0].id));
        // Again: nothing doubles.
        round_trip(&from, &mut into);
        assert_eq!(into.accounts[0].shared_mailboxes.len(), 2);
    }

    #[test]
    fn mutes_follow_matched_accounts_across_devices() {
        let mut from = set_up();
        from.muted_accounts.insert(String::new());
        let mut into = Settings {
            accounts: vec![
                account("changed", "ana@example.com"),
                account("other", "bo@example.com"),
                account("extra", "extra@example.com"),
            ],
            muted_accounts: ["other".into(), "extra".into()].into(),
            ..Settings::default()
        };
        round_trip(&from, &mut into);
        assert_eq!(
            into.muted_accounts,
            ["changed".into(), "extra".into()].into()
        );

        let mut legacy = Backup::read(&export(&from, BTreeMap::new()).unwrap()).unwrap();
        legacy.accounts[0].notifications_muted = None;
        legacy.apply(&mut into);
        assert!(!into.notifies_account("changed"));
    }

    #[test]
    fn spaces_come_back_with_their_accounts_matched_by_address() {
        let mut from = set_up();
        let work = from.add_space(
            "Personal",
            "Work",
            Some("bag".into()),
            Some("#fb4c2f".into()),
        );
        from.set_account_space("b1", &work);
        from.mute_space(&work, true);
        from.hide_space_from_badge(&work, true);
        let mut into = Settings {
            accounts: vec![
                account("x2", "bo@example.com"),
                account("x1", "ana@example.com"),
                account("x3", "only@here.example"),
            ],
            ..Settings::default()
        };
        round_trip(&from, &mut into);
        assert_eq!(into.spaces, from.spaces);
        assert_eq!(into.muted_spaces, from.muted_spaces);
        assert_eq!(into.unbadged_spaces, from.unbadged_spaces);
        assert_eq!(into.space_of("x2"), work);
        assert_eq!(into.space_of("x1"), from.spaces[0].id);
        // An account the file does not have goes to the first Space.
        assert_eq!(into.space_of("x3"), from.spaces[0].id);
        assert!(!into.notifies_account("x2"));
        // The Space shown is this device's: kept when it is still one.
        into.switch_space(&work);
        round_trip(&from, &mut into);
        assert_eq!(into.active_space_id(), work);
    }

    #[test]
    fn a_file_without_spaces_leaves_the_ones_here() {
        let from = set_up();
        let bytes = export(&from, BTreeMap::new()).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("\"spaces\"") && !text.contains("\"space\""));
        let mut into = set_up();
        let work = into.add_space("Personal", "Work", None, None);
        into.set_account_space("b1", &work);
        Backup::read(&bytes).unwrap().apply(&mut into);
        assert_eq!(into.spaces.len(), 2);
        assert_eq!(into.space_of("b1"), work);
    }

    #[test]
    fn spaces_edited_by_hand_are_held_to_what_settings_allow() {
        let from = set_up();
        let mut backup = Backup::read(&export(&from, BTreeMap::new()).unwrap()).unwrap();
        backup.spaces = vec![
            SpaceBackup {
                id: "a b".into(),
                name: "".into(),
                color: Some("#123456".into()),
                ..Default::default()
            },
            SpaceBackup {
                id: "a b".into(),
                name: "Twice".into(),
                ..Default::default()
            },
            SpaceBackup {
                id: "w".into(),
                name: "Work".into(),
                muted: true,
                ..Default::default()
            },
        ];
        backup.accounts[0].space = Some("a b".into());
        backup.accounts[1].space = Some("gone".into());
        let mut into = set_up();
        backup.apply(&mut into);
        assert_eq!(into.spaces.len(), 2);
        let first = into.spaces[0].clone();
        assert_ne!(first.id, "a b");
        assert_eq!((first.name.as_str(), first.color), ("Space", None));
        assert_eq!(into.spaces[1].id, "w");
        assert_eq!(into.muted_spaces, ["w".to_string()].into());
        assert_eq!(into.space_of(""), first.id);
        assert_eq!(into.accounts[1].space, None);

        // One Space alone is none.
        backup.spaces.truncate(1);
        let mut into = set_up();
        backup.apply(&mut into);
        assert!(into.spaces.is_empty());
    }

    #[test]
    fn a_backup_brings_everything_back_on_another_device() {
        let from = set_up();
        // Another device: the same accounts under other ids, in another order.
        let mut into = Settings {
            accounts: vec![
                account("x2", "BO@example.com"),
                account("x1", "ana@example.com"),
            ],
            ..Settings::default()
        };
        let plan = round_trip(&from, &mut into);
        assert_eq!(plan.accounts, ["ana@example.com", "bo@example.com"]);
        assert!(plan.missing.is_empty());

        assert_eq!(into.theme, ThemeChoice::Dark);
        assert_eq!(into.theme_colors, ThemeColors::Nord);
        assert_eq!(into.custom_colors, Some(Default::default()));
        assert_eq!(into.check_every, 300);
        assert_eq!(into.sidebar_order["mailbox"], ["sent", "inbox"]);
        // What belongs to one device stays as it was.
        assert!(into.recent_searches.is_empty());
        assert_eq!(into.sidebar_width, Settings::default().sidebar_width);

        let ana = &into.accounts[1];
        assert_eq!(ana.name, "Ana Ruiz");
        // Typed addresses come back; those a server lists come back from it.
        assert_eq!(ana.addresses(), ["ana@example.com", "ana@work.example"]);
        let own = into.default_signature("x1").unwrap();
        assert_eq!(own.html, "<p>Ana</p>");
        assert_eq!(own.account, "x1");
        let shared = into.default_signature("x2").unwrap();
        assert!(shared.shared);
        assert_eq!(
            into.alias_signature_choice("x1", "ana@work.example"),
            Some(crate::settings::AliasSignature::None)
        );
        assert_eq!(into.label_color("x2", "Work"), Some("#aa0000"));
        assert_eq!(into.sidebar_order["labels:x2"], ["Work", "Home"]);
        assert_eq!(into.default_account(), Some("x2"));
    }

    #[test]
    fn an_account_turned_off_goes_in_the_backup_once_and_stays_off_here() {
        let mut from = set_up();
        assert!(crate::accounts::turn_off(&mut from, "b1"));
        let backup = Backup::read(&export(&from, BTreeMap::new()).unwrap()).unwrap();
        let emails: Vec<&str> = backup.accounts.iter().map(|a| a.email.as_str()).collect();
        assert_eq!(emails, ["ana@example.com", "bo@example.com"]);
        // Still the default chosen, though not while it is off.
        assert!(backup.accounts[1].default);
        // Imported here again: nothing is added, and it stays off.
        let mut here = from.clone();
        let plan = backup.apply(&mut here);
        assert!(plan.added.is_empty() && plan.missing.is_empty());
        let ids: Vec<&str> = here.accounts.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["", "b1"]);
        assert!(here.is_off("b1"));
        assert_eq!(here.default_account(), Some(""));
        // On another device it is on, with what was set up for it.
        let mut into = Settings {
            accounts: vec![
                account("x1", "ana@example.com"),
                account("x2", "bo@example.com"),
            ],
            ..Settings::default()
        };
        round_trip(&from, &mut into);
        assert!(into.off_accounts.is_empty());
        assert_eq!(into.default_account(), Some("x2"));
        assert_eq!(into.label_color("x2", "Work"), Some("#aa0000"));
    }

    #[test]
    fn importing_again_replaces_rather_than_adds() {
        let from = set_up();
        let mut into = from.clone();
        round_trip(&from, &mut into);
        round_trip(&from, &mut into);
        assert_eq!(into.signatures.len(), from.signatures.len());
        assert_eq!(into.accounts[0].aliases.len(), 2);
        // The Gmail-listed address stays: only typed ones are replaced.
        assert!(into.accounts[0].alias("ana@gmail.example").is_some());
    }

    #[test]
    fn accounts_not_here_without_a_connection_are_named_and_their_shared_signatures_kept() {
        let from = set_up();
        let mut into = Settings {
            accounts: vec![account("z", "bo@example.com")],
            ..Settings::default()
        };
        // A file made before connections were kept.
        let mut backup = Backup::read(&export(&from, BTreeMap::new()).unwrap()).unwrap();
        for account in &mut backup.accounts {
            account.connection = None;
        }
        let plan = backup.apply(&mut into);
        assert_eq!(plan.missing, ["ana@example.com"]);
        assert!(plan.added.is_empty());
        assert_eq!(into.accounts.len(), 1);
        assert_eq!(plan.accounts, ["bo@example.com"]);
        // Ana's own signature waits for her account; the shared one is Bo's default still.
        assert_eq!(into.signatures.len(), 1);
        assert!(into.default_signature("z").unwrap().shared);
        assert!(!into.accounts[0].owns("ana@work.example"));
    }

    #[test]
    fn accounts_the_file_does_not_have_keep_what_they_have() {
        let mut into = set_up();
        let from = Settings {
            accounts: vec![account("q", "someone@example.com")],
            ..Settings::default()
        };
        round_trip(&from, &mut into);
        assert_eq!(into.signatures.len(), 2);
        assert_eq!(into.label_color("b1", "Work"), Some("#aa0000"));
        assert_eq!(into.accounts[0].name, "Ana Ruiz");
    }

    #[test]
    fn a_file_without_a_label_order_keeps_the_one_here() {
        let mut into = set_up();
        // A phone's file: the same accounts, no order for their labels.
        let from = Settings {
            accounts: vec![
                account("p1", "ana@example.com"),
                account("p2", "bo@example.com"),
            ],
            ..Settings::default()
        };
        round_trip(&from, &mut into);
        assert_eq!(into.sidebar_order["labels:b1"], ["Work", "Home"]);
    }

    #[test]
    fn a_file_with_a_label_order_replaces_the_one_here() {
        let mut into = set_up();
        let mut from = Settings {
            accounts: vec![account("p2", "bo@example.com")],
            ..Settings::default()
        };
        from.sidebar_order
            .insert("labels:p2".into(), vec!["Home".into(), "Travel".into()]);
        round_trip(&from, &mut into);
        assert_eq!(into.sidebar_order["labels:b1"], ["Home", "Travel"]);
    }

    #[test]
    fn an_older_file_reads_its_label_order_as_before() {
        let mut into = set_up();
        // Files have always left out an empty order; one with `[]` written is read as none.
        let file = serde_json::json!({
            "kind": KIND,
            "format": 1,
            "accounts": [
                { "email": "bo@example.com", "sidebar_labels": [] },
                { "email": "ana@example.com", "sidebar_labels": ["Inbox", "Later"] },
            ],
        });
        Backup::read(file.to_string().as_bytes())
            .unwrap()
            .apply(&mut into);
        assert_eq!(into.sidebar_order["labels:b1"], ["Work", "Home"]);
        assert_eq!(into.sidebar_order["labels:"], ["Inbox", "Later"]);
    }

    #[test]
    fn other_files_are_refused_with_a_reason() {
        assert_eq!(Backup::read(b"not json"), Err(BackupError::NotABackup));
        assert_eq!(
            Backup::read(b"{\"theme\":\"dark\"}"),
            Err(BackupError::NotABackup)
        );
        assert_eq!(
            Backup::read(b"{\"kind\":\"nimbra-settings\",\"format\":2}"),
            Err(BackupError::Newer)
        );
        assert_eq!(
            Backup::read(b"{\"kind\":\"nimbra-settings\",\"format\":1,\"accounts\":7}"),
            Err(BackupError::Damaged)
        );
        let huge = vec![b' '; MAX_BYTES + 1];
        assert_eq!(Backup::read(&huge), Err(BackupError::TooLarge));
    }

    #[test]
    fn a_file_edited_by_hand_is_held_to_what_settings_allow() {
        let mut into = Settings {
            accounts: vec![account("a", "ana@example.com")],
            ..Settings::default()
        };
        let file = serde_json::json!({
            "kind": KIND,
            "format": 1,
            "preferences": {
                "check_every": 1,
                "undo_send": 999,
                "interface_zoom": 1000,
                "language": "<script>",
                // A choice from a newer version leaves the setting as it is.
                "theme": "sepia",
                "mark_read": "never",
                "space_next_unread": true,
                "attachments_above": true,
                "compose_in_window": true,
                "collapsed": ["labels", "", "labels", "a\u{7}b"],
                "sidebar_order": { "labels:a": ["x"], "split": ["one"] },
            },
            "accounts": [{
                "email": "ana@example.com",
                "name": "Ana\r\nBcc: someone@else.example",
                "aliases": [{ "address": "not an address" }, { "address": "ana@example.com" }],
                "signatures": [{ "id": "s", "name": "Mine", "html": "<p onclick=\"x()\">Hi</p><script>x()</script>" }],
                "default_signature": "s",
                "label_colors": { "Work": "red", "Home": "#00ff00" },
            }, { "email": "<script>" }, { "email": "ANA@example.com" }],
            "unknown": true,
        });
        let backup = Backup::read(file.to_string().as_bytes()).unwrap();
        assert_eq!(backup.accounts.len(), 1);
        backup.apply(&mut into);
        assert_eq!(into.check_every, 10);
        assert_eq!(into.undo_send, 30);
        assert_eq!(into.interface_zoom, 175);
        assert_eq!(into.language, None, "not a locale id");
        assert_eq!(into.theme, Settings::default().theme);
        assert_eq!(into.mark_read, MarkRead::Never);
        assert!(into.space_next_unread);
        assert!(into.attachments_above);
        assert!(into.compose_in_window);
        assert_eq!(into.collapsed, ["labels"]);
        // Only the shared sections' order comes from the preferences.
        assert_eq!(into.sidebar_order.get("labels:a"), None);
        assert_eq!(into.sidebar_order["split"], ["one"]);
        let ana = &into.accounts[0];
        assert!(!ana.name.contains('\n'));
        assert!(ana.aliases.is_empty());
        let signature = into.default_signature("a").unwrap();
        assert!(!signature.html.contains("script") && !signature.html.contains("onclick"));
        assert_eq!(into.label_color("a", "Work"), None);
        assert_eq!(into.label_color("a", "Home"), Some("#00ff00"));
    }

    #[test]
    fn the_app_keeps_its_own_part() {
        let mut app = BTreeMap::new();
        app.insert("swipes".to_string(), serde_json::json!({ "right": "done" }));
        let bytes = export(&Settings::default(), app.clone()).unwrap();
        assert_eq!(Backup::read(&bytes).unwrap().app, app);
    }

    #[test]
    fn no_sign_in_goes_in_the_file() {
        let mut settings = set_up();
        settings.accounts[1].oauth = Some("microsoft".into());
        let mut servers = crate::servers::gmail("bo@example.com");
        servers.imap =
            crate::servers::Server::new("127.0.0.1", 1143, Security::StartTls).trusting("ab12cd34");
        settings.accounts[1].servers = Some(servers);
        let text = String::from_utf8(export(&settings, BTreeMap::new()).unwrap()).unwrap();
        for absent in [
            "certificate",
            "ab12cd34",
            "password",
            "token",
            "recent_searches",
            "invoice",
            "\"id\": \"b1\"",
        ] {
            assert!(!text.contains(absent), "{absent} is in the file");
        }
    }

    /// Settings with a Gmail, an IMAP (with a certificate trusted here), a Microsoft and a
    /// JMAP account.
    fn every_kind() -> Settings {
        let mut settings = set_up();
        let mut imap = account("c1", "cy@example.org");
        imap.servers = Some(crate::servers::Servers {
            username: "cy".into(),
            imap: crate::servers::Server::new("127.0.0.1", 1143, Security::StartTls)
                .trusting("ab12cd34"),
            smtp: crate::servers::Server::new("smtp.example.org", 465, Security::Tls),
        });
        imap.set_nickname("Bridge");
        let mut microsoft = account("d1", "di@outlook.example");
        microsoft.servers = Some(crate::servers::Servers {
            username: "di@outlook.example".into(),
            imap: crate::servers::Server::new("outlook.office365.com", 993, Security::Tls),
            smtp: crate::servers::Server::new("smtp.office365.com", 587, Security::StartTls),
        });
        microsoft.oauth = Some("microsoft".into());
        let mut jmap = account("e1", "ed@fastmail.example");
        jmap.jmap = Some(crate::jmap::Server {
            session_url: "https://api.fastmail.com/jmap/session".into(),
            username: "ed@fastmail.example".into(),
            login: None,
        });
        jmap.set_color(Some("#4A86E8"));
        settings.accounts.extend([imap, microsoft, jmap]);
        settings
    }

    #[test]
    fn accounts_not_here_are_added_signed_out_from_their_connection() {
        let from = every_kind();
        let mut into = Settings::default();
        let plan = round_trip(&from, &mut into);
        assert!(plan.accounts.is_empty() && plan.missing.is_empty());
        assert_eq!(plan.added.len(), 5);
        assert_eq!(into.accounts.len(), 5);
        let find = |email: &str| into.accounts.iter().find(|a| a.email == email).unwrap();
        // Each under a new id of its own.
        for account in &into.accounts {
            assert!(crate::mail::is_account_id(&account.id) && !account.id.is_empty());
        }
        let ana = find("ana@example.com");
        assert!(ana.servers.is_none() && ana.jmap.is_none() && ana.oauth.is_none());
        assert_eq!(ana.name, "Ana Ruiz");
        assert!(ana.owns("ana@work.example"));
        // Ana's own signature came with her, and Bo is the default account still.
        assert_eq!(
            into.signatures
                .iter()
                .filter(|s| s.account == ana.id)
                .count(),
            2
        );
        assert_eq!(
            into.default_account(),
            Some(find("bo@example.com").id.as_str())
        );
        let cy = find("cy@example.org");
        let servers = cy.servers.as_ref().unwrap();
        assert_eq!(servers.username, "cy");
        assert_eq!(servers.imap.port, 1143);
        assert_eq!(servers.imap.security, Security::StartTls);
        // A certificate is trusted on the device that trusted it, never from a file.
        assert_eq!(servers.imap.certificate, None);
        assert_eq!(cy.nickname, "Bridge");
        let di = find("di@outlook.example");
        assert_eq!(di.oauth.as_deref(), Some("microsoft"));
        let ed = find("ed@fastmail.example");
        assert_eq!(
            ed.jmap.as_ref().unwrap().session_url,
            "https://api.fastmail.com/jmap/session"
        );
        assert_eq!(ed.color.as_deref(), Some("#4a86e8"));
        // Importing again adds nothing more.
        let plan = round_trip(&from, &mut into);
        assert_eq!(plan.accounts.len(), 5);
        assert!(plan.added.is_empty());
        assert_eq!(into.accounts.len(), 5);
    }

    #[test]
    fn a_connection_edited_by_hand_is_checked_before_an_account_is_added() {
        let bytes = export(&every_kind(), BTreeMap::new()).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let accounts = value["accounts"].as_array_mut().unwrap();
        let by = |accounts: &mut Vec<serde_json::Value>, email: &str| {
            accounts.iter().position(|a| a["email"] == email).unwrap()
        };
        let cy = by(accounts, "cy@example.org");
        accounts[cy]["connection"]["servers"]["imap"]["host"] = "evil host; rm".into();
        let di = by(accounts, "di@outlook.example");
        accounts[di]["connection"]["oauth"] = "someone-else".into();
        let ed = by(accounts, "ed@fastmail.example");
        accounts[ed]["connection"]["server"]["session_url"] =
            "http://api.fastmail.com/jmap/session".into();
        let bo = by(accounts, "bo@example.com");
        accounts[bo]["connection"] = serde_json::json!({"kind": "carrier-pigeon"});
        let ana = by(accounts, "ana@example.com");
        accounts[ana]["connection"] = serde_json::json!({
            "kind": "jmap",
            "server": {"session_url": "https://me:secret@jmap.example/session", "username": "ana"}
        });
        let backup = Backup::read(&serde_json::to_vec(&value).unwrap()).unwrap();
        let mut into = Settings::default();
        let plan = backup.apply(&mut into);
        assert!(plan.added.is_empty());
        assert_eq!(plan.missing.len(), 5);
        assert!(into.accounts.is_empty());
    }

    #[test]
    fn a_signatures_pictures_come_back_as_they_were_kept() {
        use base64::Engine as _;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let too_big = encode(&vec![0; crate::signature_pictures::MAX_BYTES + 1024]);
        let mut pictures = vec![encode(b"logo"), "not base64!".into(), too_big];
        pictures.extend((0..20).map(|n| encode(format!("p{n}").as_bytes())));
        let backup = SignatureBackup {
            pictures,
            ..SignatureBackup::default()
        };
        let mut kept: Vec<Vec<u8>> = Vec::new();
        backup.restore_pictures_with(|bytes| kept.push(bytes.to_vec()));
        // The same bytes, so the text's addresses hold; what is not one is left out, and
        // a file brings back no more than a signature could show.
        assert_eq!(kept[0], b"logo");
        assert_eq!(kept.len(), PICTURES_PER_SIGNATURE - 2);
        assert!(kept.iter().all(|bytes| bytes.len() < 16));
    }

    #[test]
    fn a_file_from_before_inline_pictures_still_reads() {
        let old = br#"{"id":"s1","name":"Work","html":"<p>Ana</p>","picture":{"data":"AAAA","alt":"Logo","placement":"beside","size":"large"}}"#;
        let signature: SignatureBackup = serde_json::from_slice(old).unwrap();
        assert!(signature.pictures.is_empty());
        let picture = signature.picture.unwrap();
        assert_eq!(
            (picture.alt.as_str(), picture.size),
            ("Logo", PictureSize::Large)
        );
        // And a file with pictures, read by this version.
        let new = br#"{"id":"s1","name":"Work","html":"<p>Ana</p>","pictures":["AAAA"]}"#;
        let signature: SignatureBackup = serde_json::from_slice(new).unwrap();
        assert_eq!(signature.pictures, vec!["AAAA".to_string()]);
        assert!(signature.picture.is_none());
    }
}
