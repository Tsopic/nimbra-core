//! Preferences, kept in a small JSON file next to the mail store (not in it: they are not
//! mail, and they stay when you sign out).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// The one plain-text signature of earlier versions, one line per line. Read only to
    /// make it each account's first signature (`migrate`), then emptied.
    pub signature: String,
    /// Every account's signatures, in the order they were made. Their HTML is always
    /// `signature::clean`ed before it is kept here.
    pub signatures: Vec<Signature>,
    /// Each account's default signature, by account id: a signature's id, or "" for none.
    /// An account not in here (or whose default was deleted) starts with its first one.
    pub default_signature: std::collections::HashMap<String, String>,
    /// The signature an alias's mail starts with, when it is not its account's default: by
    /// account id, then by the alias's address in lower case, a signature's id or "" for
    /// none. An alias not in here follows its account (`default_signature_from`).
    pub alias_signature:
        std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    /// Notify about new mail in the inbox.
    pub notifications: bool,
    /// Local account ids whose new mail stays silent, even in All inboxes.
    #[serde(skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub muted_accounts: std::collections::BTreeSet<String>,
    /// Local account ids turned off (`accounts::turn_off`): still listed in `accounts`, with
    /// their sign-ins and kept mail, but nothing checks, lists or sends from them until they
    /// are turned on again (`on_accounts`). An older version passes over the field and has
    /// them all on.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub off_accounts: std::collections::BTreeSet<String>,
    /// By local account id, the inbox categories an account was set to show
    /// (`categories`). One not in it has its default.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub inbox_categories: std::collections::BTreeMap<String, CategoryStyle>,
    /// Local account ids whose inbox notifies only for its important categories
    /// (`notifies_only`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub important_only: std::collections::BTreeSet<String>,
    /// The Gmail accounts, by id, whose inbox is also sorted on Gmail itself
    /// (`mail::Provider::sort_inbox`), which changes the user's own Gmail: none unless
    /// turned on. The mobile apps' (the desktop app keeps its own beside its settings), for
    /// this device alone: never in a backup.
    pub sort_on_gmail: std::collections::BTreeSet<String>,
    /// Which new mail notifies: the inboxes', or the user's own folders' and labels' too.
    pub notify_about: NotifyAbout,
    /// Open mail in its original formatting (the web view) rather than the reader.
    pub original_view: bool,
    /// Show remote images in the original view.
    pub load_images: bool,
    /// Show images in the reader (the Mac app's native view). Off, the reader leaves every
    /// image out (and fetches none) for plain reading; a strip offers them per conversation.
    pub reader_images: bool,
    /// Senders whose remote images load although `load_images` is off: addresses and
    /// domains in lower case (`remote_images`), for messages that passed DMARC.
    pub images_from: Vec<String>,
    /// In dark theme, give light emails a dark page in the original view.
    pub dark_emails: bool,
    /// Light, dark, or follow the system.
    pub theme: ThemeChoice,
    /// The colours of the light and dark themes.
    pub theme_colors: ThemeColors,
    /// The user's own colours (`ThemeColors::Custom`); None until first made.
    pub custom_colors: Option<CustomColors>,
    /// The Gmail accounts signed in on this Mac (ids and addresses; the sign-ins themselves
    /// are in the keychain).
    pub accounts: Vec<AccountRef>,
    /// The account shown.
    pub active: String,
    /// The account that is yours by default: its profile at the bottom of the sidebar, and
    /// new messages are from it. `None`, or one signed out since: the first account.
    pub default_account: Option<String>,
    /// The Spaces accounts are grouped into, in the order they are shown. Empty: none, and
    /// every account is in the one implicit Space. Never just one (`migrate`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spaces: Vec<Space>,
    /// The Space shown, by id. Empty or unknown: the first (`active_space_id`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub active_space: String,
    /// Space ids whose accounts' new mail stays silent (`notifies_account`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub muted_spaces: std::collections::BTreeSet<String>,
    /// Space ids whose accounts' unread stays off the app's badge, though their new mail
    /// still notifies (`badges_account`). A muted Space is off it anyway.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub unbadged_spaces: std::collections::BTreeSet<String>,
    /// Sidebar sections folded away ("split", "mailbox", "labels").
    pub collapsed: Vec<String>,
    /// The sidebar's order, by section ("split", "mailbox", "labels:<account>"): mailbox
    /// names or label ids, as dragged (`keyboard::Sidebar::section`).
    pub sidebar_order: std::collections::HashMap<String, Vec<String>>,
    /// Mailboxes hidden from the sidebar, by name (`keyboard::view_name`).
    pub sidebar_hidden: Vec<String>,
    /// The sidebar was left in auto-hide (⌘B).
    pub sidebar_auto_hide: bool,
    /// The sidebar's width, as its right edge was dragged to (docked and floating alike).
    pub sidebar_width: f32,
    /// The mail list's width, as its right edge was dragged to (the Mac app).
    pub list_width: f32,
    /// A conversation shows its latest message first and the older ones under it, newest
    /// to oldest, rather than oldest first and the latest last.
    pub newest_first: bool,
    /// A list row shows the subject and the start of the email on lines of their own,
    /// rather than side by side. On unless it was turned off (settings kept before it too).
    pub subject_own_line: bool,
    /// Lists group messages into conversations, one row a thread. Off, each message is a
    /// row of its own (`Provider::messages_page`), as Gmail's "Conversation view: off". On
    /// unless it was turned off (settings kept before it too).
    pub conversations: bool,
    /// Combine identical messages across accounts into one row in All inboxes. On unless
    /// turned off (settings kept before it too).
    pub deduplicate_mail: bool,
    /// When duplicate copies across accounts share one row, whether it counts as unread
    /// while any copy is unread or as read once any copy is read.
    pub duplicate_unread: DuplicateUnread,
    /// The last few searches, newest first.
    pub recent_searches: Vec<String>,
    /// When an opened thread counts as read.
    pub mark_read: MarkRead,
    /// Space, at the bottom of a message, opens the next unread conversation (desktop app).
    /// Off unless turned on.
    pub space_next_unread: bool,
    /// A message's attachments show between its sender and its text, rather than under its
    /// text. Off unless turned on.
    pub attachments_above: bool,
    /// How often to check Gmail for new mail, in seconds.
    pub check_every: u32,
    /// How long a sent message can still be taken back, in seconds (0: sent at once).
    pub undo_send: u32,
    /// Replies and forwards include the original message (folded behind •••).
    pub quote_replies: bool,
    /// A conversation is marked done once a reply to it, or a forward of it, has been
    /// sent. Off unless chosen.
    pub done_after_answer: bool,
    /// Before a message goes (or is scheduled), it asks when what was written mentions an
    /// attachment and none is attached. On unless turned off.
    pub attachment_reminder: bool,
    /// New messages, replies and forwards open in a window of their own rather than in the
    /// main window (desktop app). Off unless turned on.
    pub compose_in_window: bool,
    /// New-mail notifications play a sound.
    pub notify_sound: bool,
    /// The first screen's hello has played (it plays once, ever).
    #[serde(default)]
    pub welcomed: bool,
    /// The Dock icon shows the inbox's unread count.
    pub dock_badge: bool,
    /// What the Dock icon's count counts: the inboxes' unread, or the user's own folders'
    /// and labels' too.
    pub badge_count: BadgeCount,
    /// The size of mail text in the reader (the Mac app sizes its list and HTML view by it too).
    pub reader_text: TextSize,
    /// Count launches anonymously (`usage.rs`).
    pub usage_counts: bool,
    /// Look for new versions of Nimbra and get them ready (`update.rs`).
    pub auto_update: bool,
    /// The version of Nimbra that ran last, so the first run of a new one can open its
    /// release notes. Empty until a version that keeps it has run.
    #[serde(default)]
    pub last_version: String,
    /// How large the whole interface is drawn, in percent (`ZOOM_STEPS`); read it through
    /// `zoom`, which keeps it to a step.
    #[serde(default = "full_size")]
    pub interface_zoom: u16,
    /// The language the app speaks, by its locale id ("de", "pt-BR"); None follows the
    /// system's. An id the app does not know reads as None there, so a newer version's
    /// languages never break an older one.
    #[serde(default)]
    pub language: Option<String>,
    /// "Keep mail on this Mac for": how long an account's mail database keeps mail and how
    /// far back the background fill goes (`MailStore::set_window` with it), for every
    /// account without one of its own in `keep_mail_for`. One year unless chosen (settings
    /// kept before it too).
    pub keep_mail: crate::mailstore::Window,
    /// "Keep mail on this Mac for", chosen for one account: by account id. Read and change
    /// it through `keep_mail_of` and `set_keep_mail_of`.
    pub keep_mail_for: std::collections::HashMap<String, crate::mailstore::Window>,
    /// What new mail from an account asks for by default, signed and/or encrypted with its
    /// S/MIME certificate: by account id, only those that chose it. Read and change it
    /// through `smime_of` and `set_smime_of`.
    pub smime: std::collections::HashMap<String, crate::smime::Protection>,
    /// The same with its OpenPGP key: by account id, only those that chose it. Read and
    /// change it through `openpgp_of` and `set_openpgp_of`. An account with both uses
    /// OpenPGP's when it asks for anything (`protection_of`).
    pub openpgp: std::collections::HashMap<String, crate::protection::Protection>,
    /// Which standard an account with both an S/MIME certificate and an OpenPGP key chose,
    /// kept even while neither asks for anything: by account id, only those that chose.
    /// Read and change it through `scheme_of` and `set_scheme_of`.
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub scheme: std::collections::HashMap<String, crate::protection::Scheme>,
    /// "Always Bcc": addresses every message an account sends gets as Bcc, its aliases'
    /// too, by account id, only accounts with some. Read and change it through
    /// `always_bcc_of` and `set_always_bcc_of`. An older version passes over the field.
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub always_bcc: std::collections::HashMap<String, Vec<String>>,
    /// Where sender pictures come from, in the order they are asked (`avatars::Source`), each
    /// on or off. Always whole (`avatars::normalize`): read it as is, change it through
    /// `set_avatar_sources`.
    pub avatar_sources: Vec<AvatarSourceSetting>,
    /// New-mail notifications show the sender's picture. On unless turned off.
    pub notification_pictures: bool,
    /// The buttons on new-mail notifications, in `NotificationAction::ALL`'s order: Archive
    /// and Mark as Read unless chosen. Change it through `set_notification_action`; one a
    /// newer version added reads as missing.
    #[serde(deserialize_with = "known_actions")]
    pub notification_actions: Vec<NotificationAction>,
    /// The buttons a conversation's row in the list shows under the pointer, in
    /// `RowButton::ALL`'s order and at most `MAX_ROW_BUTTONS`: Done, Snooze and Remind me
    /// unless chosen. Change it through `set_row_button`; one a newer version added reads as
    /// missing.
    #[serde(deserialize_with = "known_row_buttons")]
    pub row_buttons: Vec<RowButton>,
    /// Picture lookups ask 1.1.1.1 over HTTPS rather than the network's resolver. On
    /// unless turned off.
    pub secure_dns: bool,
    /// Colours picked for labels whose server keeps none (all but Gmail's): by account id,
    /// then label id, a `#rrggbb` (`label_colors`). Read and change them through
    /// `label_color` and `set_label_color`.
    pub label_colors: std::collections::HashMap<String, std::collections::HashMap<String, String>>,
    /// Colours picked for people's avatars where no picture shows (their initials): by
    /// address in lower case, one of `label_colors::PALETTE`. The user's own addresses too.
    /// Read and change them through `avatar_color` and `set_avatar_color`.
    pub avatar_colors: std::collections::HashMap<String, String>,
}

/// One source of sender pictures, as kept: its id (`avatars::Source::id`) and whether it is
/// asked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvatarSourceSetting {
    pub id: String,
    pub enabled: bool,
}

/// The interface sizes on offer, in percent. The app may offer fewer where the larger ones
/// would not fit the screen.
pub const ZOOM_STEPS: [u16; 6] = [90, 100, 110, 125, 150, 175];

fn full_size() -> u16 {
    100
}

impl Settings {
    /// The interface's scale (1 is its own size): the step nearest to what was saved, so a
    /// value edited by hand can't draw it at a size it was never laid out for.
    pub fn zoom(&self) -> f32 {
        let step = ZOOM_STEPS
            .into_iter()
            .min_by_key(|step| step.abs_diff(self.interface_zoom))
            .unwrap_or(100);
        f32::from(step) / 100.
    }
}

/// One of an account's signatures.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Signature {
    /// Random, and never reused.
    pub id: String,
    /// The account it belongs to (its id; the first account's is ""). A shared one keeps
    /// the account it was made in, and is every account's as well.
    pub account: String,
    pub name: String,
    pub html: String,
    /// Every account's: it is among each account's signatures, and a change to it shows
    /// in all of them.
    #[serde(default)]
    pub shared: bool,
    /// A picture kept the old way, beside or above the text, from settings and backups
    /// of earlier versions. `migrate` puts it into `html` (`inline_picture`), where the
    /// signature's pictures are now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<SignaturePicture>,
}

impl Settings {
    /// Deletes the kept signature pictures no signature uses any more (taken out or
    /// changed in an earlier run). For the app to call once as it starts, so a picture a
    /// message being written still shows is never gone.
    pub fn forget_unused_pictures(&self) {
        let used: Vec<String> = self
            .signatures
            .iter()
            .flat_map(Signature::pictures)
            .collect();
        let used: Vec<&str> = used.iter().map(String::as_str).collect();
        crate::signature_pictures::forget_unused(&used);
    }
}

impl Signature {
    /// The signature as a message carries it: its HTML, with a picture kept the old way
    /// put in (`signature::inline_picture`) if `migrate` has not done it yet.
    pub fn full_html(&self) -> String {
        match &self.picture {
            Some(picture) => crate::signature::inline_picture(&self.html, picture),
            None => self.html.clone(),
        }
    }

    /// The ids of the kept pictures the signature uses (`signature_pictures`).
    pub fn pictures(&self) -> Vec<String> {
        let mut ids = crate::signature::pictures(&self.html);
        if let Some(picture) = &self.picture
            && !ids.contains(&picture.id)
        {
            ids.push(picture.id.clone());
        }
        ids
    }

    /// Puts a picture kept the old way into the HTML (`signature::inline_picture`), where
    /// the text editor places, moves and sizes it.
    pub fn inline_picture(&mut self) {
        if let Some(picture) = self.picture.take() {
            self.html = crate::signature::inline_picture(&self.html, &picture);
        }
    }
}

/// A signature's picture: one kept by `signature_pictures`, and how it is laid out.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignaturePicture {
    /// The kept picture (`signature_pictures::Kept::id`).
    pub id: String,
    /// Its size in pixels, as kept.
    pub width: u32,
    pub height: u32,
    /// What it shows, for those who cannot see it and for the text part of a message.
    #[serde(default)]
    pub alt: String,
    #[serde(default)]
    pub placement: PicturePlacement,
    #[serde(default)]
    pub size: PictureSize,
}

/// Where a signature's picture goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PicturePlacement {
    /// To the left of the text, as tall as it is shown (`PictureSize`) and centred on it.
    #[default]
    Beside,
    /// On a line of its own above the text.
    Above,
}

/// How tall a signature's picture kept the old way is shown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PictureSize {
    Small,
    #[default]
    Medium,
    Large,
}

impl PictureSize {
    /// Its height, in CSS pixels (never more than the picture's own, `picture_size`).
    pub fn height(self) -> u32 {
        match self {
            Self::Small => 40,
            Self::Medium => 64,
            Self::Large => 96,
        }
    }
}

/// How an account's inbox is divided (`listing::split_mailboxes`). Gmail's are its own
/// categories; another account's are sorted on this device (`sorting`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CategoryStyle {
    /// The inbox alone.
    Off,
    /// People, Notifications and Newsletters.
    Categories,
    /// Important and Other. Saved as "importantother".
    ImportantOther,
}

/// Which new mail notifies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyAbout {
    /// Unread mail arriving in an inbox (`mail::Changes::new_unread_inbox`).
    #[default]
    Inbox,
    /// And in the user's own folders and labels (`mail::Changes::new_unread_elsewhere`).
    /// Saved as "allfolders".
    AllFolders,
}

/// A button on new-mail notifications (`Settings::notification_actions`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotificationAction {
    Archive,
    /// Saved as "markread".
    MarkRead,
    /// Moves the message to Trash.
    Trash,
}

impl NotificationAction {
    /// Every button, in the order notifications show them.
    pub const ALL: [Self; 3] = [Self::Archive, Self::MarkRead, Self::Trash];
}

/// The notification buttons kept, without any this version does not know (a newer one's)
/// or twice, in `NotificationAction::ALL`'s order.
fn known_actions<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<NotificationAction>, D::Error> {
    let kept: Vec<serde_json::Value> = Deserialize::deserialize(deserializer)?;
    let kept: Vec<NotificationAction> = kept
        .into_iter()
        .filter_map(|value| serde_json::from_value(value).ok())
        .collect();
    Ok(NotificationAction::ALL
        .into_iter()
        .filter(|action| kept.contains(action))
        .collect())
}

/// A button on a conversation's row in the list (`Settings::row_buttons`), acting on that
/// conversation alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RowButton {
    /// Mark done (Move to inbox where it is done already).
    Done,
    Snooze,
    /// Remind me if there is no reply.
    Remind,
    /// Mark as read or unread, whichever it is not.
    Read,
    /// Star or unstar.
    Star,
    /// Move to Trash.
    Trash,
    /// Report spam.
    Spam,
}

impl RowButton {
    /// Every button, in the order a row shows them.
    pub const ALL: [Self; 7] = [
        Self::Done,
        Self::Snooze,
        Self::Remind,
        Self::Read,
        Self::Star,
        Self::Trash,
        Self::Spam,
    ];
}

/// The most buttons a row shows: more would cover its sender and subject.
pub const MAX_ROW_BUTTONS: usize = 4;

/// The row buttons kept, without any this version does not know (a newer one's) or twice,
/// in `RowButton::ALL`'s order, at most `MAX_ROW_BUTTONS`.
fn known_row_buttons<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<RowButton>, D::Error> {
    let kept: Vec<serde_json::Value> = Deserialize::deserialize(deserializer)?;
    let kept: Vec<RowButton> = kept
        .into_iter()
        .filter_map(|value| serde_json::from_value(value).ok())
        .collect();
    Ok(RowButton::ALL
        .into_iter()
        .filter(|button| kept.contains(button))
        .take(MAX_ROW_BUTTONS)
        .collect())
}

/// What the Dock icon's count counts (`notifying::badge`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BadgeCount {
    /// Unread conversations in every account's inbox.
    #[default]
    Inbox,
    /// And the unread in the user's own folders and labels that are not in the inbox
    /// (`mail::Provider::unread_elsewhere`). Saved as "allfolders".
    AllFolders,
}

/// How a combined row of duplicate copies counts as unread (`Settings::duplicate_unread`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DuplicateUnread {
    /// A combined row is unread while any copy is unread.
    #[default]
    AnyUnread,
    /// A combined row is read once any copy is read.
    AnyRead,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MarkRead {
    /// As soon as it is opened.
    Open,
    /// After it has been open for two seconds.
    Delay,
    /// Only with Mark as read (or U).
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextSize {
    Small,
    Default,
    Medium,
    Large,
    /// Saved as "extralarge".
    ExtraLarge,
    Huge,
    Largest,
}

impl TextSize {
    /// Every size, smallest first.
    pub const ALL: [TextSize; 7] = [
        TextSize::Small,
        TextSize::Default,
        TextSize::Medium,
        TextSize::Large,
        TextSize::ExtraLarge,
        TextSize::Huge,
        TextSize::Largest,
    ];

    /// Body text size and line height in the reader, in points.
    pub fn metrics(self) -> (f32, f32) {
        match self {
            TextSize::Small => (13.5, 23.),
            TextSize::Default => (15., 26.),
            TextSize::Medium => (16., 27.5),
            TextSize::Large => (17., 29.),
            TextSize::ExtraLarge => (19., 32.),
            TextSize::Huge => (21., 35.),
            TextSize::Largest => (24., 39.),
        }
    }

    /// Where it is in `ALL`.
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|s| *s == self).unwrap_or(1)
    }

    /// The size `by` steps up (or down, negative), stopping at either end.
    pub fn step(self, by: isize) -> TextSize {
        let to = (self.index() as isize + by).clamp(0, Self::ALL.len() as isize - 1);
        Self::ALL[to as usize]
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AccountRef {
    pub id: String,
    pub email: String,
    /// The name mail from the account's own address goes out with ("John Smith" in
    /// `John Smith <john@smith.com>`), as typed in Settings; empty sends the bare address.
    /// Not used for Gmail, which adds the name set in its own settings (`sent_from`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// For an IMAP or Microsoft account: its IMAP and SMTP servers (its password is in
    /// the keychain). None for Gmail, which is all an older settings file has, and for JMAP.
    /// Read the account's kind with `kind()` (`accounts::Kind`), never from this alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub servers: Option<crate::servers::Servers>,
    /// For an account with servers that signs in with its provider rather than a password:
    /// "microsoft" (its sign-in is in the keychain). None for a password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth: Option<String>,
    /// Other addresses the account sends from ("send as"), in the order they are offered.
    /// The account's own address is never one of them, and each is here once (any case).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<Alias>,
    /// For a JMAP account: where its session is and the name it signs in with (its API
    /// token is in the keychain). None for every other kind. A settings file keeps JMAP
    /// accounts apart from the others (`FileOut`), so that an older version, which would
    /// take an account without servers for Gmail, never sees them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jmap: Option<crate::jmap::Server>,
    /// What Gmail's "Send mail as" keeps for the account's own address (Gmail only):
    /// replaced at every refresh, as its aliases are.
    #[serde(default, skip_serializing_if = "OwnSendAs::is_empty")]
    pub own: OwnSendAs,
    /// What the user calls the account ("Work"), shown instead of its address where
    /// accounts are listed (the sidebar); empty shows the address. Never sent: mail goes
    /// out with `name`. Set with `set_nickname`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nickname: String,
    /// The account's colour (`#rrggbb`, one of `label_colors::PALETTE`), which tints what is
    /// selected while it is shown; None for the app's own. Set with `set_color`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// For a Microsoft account: the shared mailboxes it opens beside its own (a Microsoft
    /// 365 mailbox it has Full Access to), each read over IMAP with the account's own
    /// sign-in (`delegated`), in the order they were added. Empty for every other kind.
    /// Set with `add_shared_mailbox` and `remove_shared_mailbox`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_mailboxes: Vec<SharedMailbox>,
    /// The Space the account is in, by id (`Settings::spaces`). None or one that is gone:
    /// the first Space. Set with `Settings::set_account_space`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    /// The folders it uses for Archive, Trash, Spam, Sent and Drafts in place of those its
    /// server marks (`Mailboxes`). Set with `Mailboxes::set`.
    #[serde(default, skip_serializing_if = "Mailboxes::is_empty")]
    pub mailboxes: Mailboxes,
}

/// A named group of accounts (`Settings::spaces`). A scope, not a partition: each account
/// keeps its own store and connection; the Space shown decides which accounts are listed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Space {
    /// Random (`mail::new_account_id`'s kind), and never reused.
    pub id: String,
    pub name: String,
    /// The app's name for its icon; None for the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Its colour (`#rrggbb`, one of `label_colors::PALETTE`); None for the app's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

/// The longest a Space's name is kept, in characters.
pub const SPACE_NAME_CHARS: usize = 40;
/// The longest a Space's icon name is kept, in characters.
const SPACE_ICON_CHARS: usize = 64;

/// A Space's colour as kept: one of `label_colors::PALETTE`, else None.
pub(crate) fn space_color(color: Option<String>) -> Option<String> {
    color
        .as_deref()
        .and_then(crate::label_colors::normalize)
        .filter(|c| crate::label_colors::PALETTE.iter().any(|(_, p)| p == c))
}

/// A Space's icon name as kept: one line, not too long; empty is None.
pub(crate) fn space_icon(icon: Option<String>) -> Option<String> {
    let icon: String = crate::mail::clean_header(icon.as_deref()?)
        .chars()
        .take(SPACE_ICON_CHARS)
        .collect::<String>()
        .trim()
        .to_string();
    (!icon.is_empty()).then_some(icon)
}

/// A Space's name as kept: one line, no control characters, not too long, trimmed.
pub(crate) fn space_name(name: &str) -> String {
    crate::mail::clean_header(name)
        .chars()
        .take(SPACE_NAME_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

/// The folders an account uses for its Archive, Trash, Spam, Sent and Drafts in place of
/// those its server marks for them (`AccountRef::mailboxes`): each one of its folders by
/// its label id while that folder is an ordinary label (`mail::Client::role_folders`), or
/// `None` for the server's own. A folder that is not there (any more) leaves the server's
/// own in its place. Gmail takes only Archive: a label that Done adds as it takes mail out
/// of the inbox; its Trash, Spam, Sent and Drafts are Gmail's own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mailboxes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spam: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drafts: Option<String>,
}

impl Mailboxes {
    /// The roles that can be given another folder, in the order Settings lists them.
    pub const ROLES: [crate::mail::Role; 5] = [
        crate::mail::Role::Archive,
        crate::mail::Role::Trash,
        crate::mail::Role::Spam,
        crate::mail::Role::Sent,
        crate::mail::Role::Drafts,
    ];

    pub fn is_empty(&self) -> bool {
        Self::ROLES.iter().all(|role| self.get(*role).is_none())
    }

    /// The folder chosen for `role`; `None` for the server's own (always for the inbox).
    pub fn get(&self, role: crate::mail::Role) -> Option<&str> {
        self.slot(role).and_then(|slot| slot.as_deref())
    }

    /// Chooses `label` (a label id) for `role`, or the server's own with `None`. A folder
    /// chosen for another role is taken off it: one folder does one job.
    pub fn set(&mut self, role: crate::mail::Role, label: Option<&str>) {
        let label = label.map(str::trim).filter(|l| !l.is_empty());
        if let Some(label) = label {
            for other in Self::ROLES {
                if let Some(slot) = self.slot_mut(other)
                    && slot.as_deref() == Some(label)
                {
                    *slot = None;
                }
            }
        }
        if let Some(slot) = self.slot_mut(role) {
            *slot = label.map(str::to_string);
        }
    }

    fn slot(&self, role: crate::mail::Role) -> Option<&Option<String>> {
        use crate::mail::Role as R;
        match role {
            R::Archive => Some(&self.archive),
            R::Trash => Some(&self.trash),
            R::Spam => Some(&self.spam),
            R::Sent => Some(&self.sent),
            R::Drafts => Some(&self.drafts),
            R::Inbox => None,
        }
    }

    fn slot_mut(&mut self, role: crate::mail::Role) -> Option<&mut Option<String>> {
        use crate::mail::Role as R;
        match role {
            R::Archive => Some(&mut self.archive),
            R::Trash => Some(&mut self.trash),
            R::Spam => Some(&mut self.spam),
            R::Sent => Some(&mut self.sent),
            R::Drafts => Some(&mut self.drafts),
            R::Inbox => None,
        }
    }
}

/// A shared mailbox a Microsoft account opens beside its own (`AccountRef::shared_mailboxes`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedMailbox {
    /// Its id (`mail::new_account_id`'s kind): what its mail's ids, labels and kept index
    /// go by, inside its account's store. Never shown.
    pub id: String,
    /// Its address (`mail::is_address`), which the IMAP server is signed in to as.
    pub address: String,
}

/// The most shared mailboxes an account opens: each is a connection of its own, and
/// Microsoft limits how many one user may hold.
pub const MOST_SHARED_MAILBOXES: usize = 10;

/// Why a shared mailbox was not added (`AccountRef::add_shared_mailbox`). Its text is
/// shown as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedMailboxRefused {
    /// Not a plain email address.
    NotAnAddress,
    /// The account's own address, or one of its aliases.
    OwnAddress,
    /// Added already, in any case.
    AlreadyThere,
    /// The account does not sign in with Microsoft.
    NotMicrosoft,
    /// It has `MOST_SHARED_MAILBOXES` already.
    TooMany,
    /// The system gave no random id for it (`mail::new_account_id`).
    NoId,
}

impl std::fmt::Display for SharedMailboxRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SharedMailboxRefused::NotAnAddress => "That is not an email address.",
            SharedMailboxRefused::OwnAddress => {
                "That is this account’s own address. Add a mailbox shared with it."
            }
            SharedMailboxRefused::AlreadyThere => "That shared mailbox is already there.",
            SharedMailboxRefused::NotMicrosoft => {
                "Only a Microsoft account can open a shared mailbox this way."
            }
            SharedMailboxRefused::TooMany => {
                "This account has as many shared mailboxes as it can open."
            }
            SharedMailboxRefused::NoId => "Nimbra could not add it. Try again.",
        })
    }
}

impl std::error::Error for SharedMailboxRefused {}

/// What Gmail keeps for an account's own address in "Send mail as", as `Alias` has for
/// the others.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnSendAs {
    /// Where replies to mail from it go (a bare address, sent as Reply-To); empty for the
    /// address itself.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    /// Its signature in Gmail, `signature::clean`ed; empty for none. Offered to import
    /// (`Settings::import_gmail_signature`), never used as it is.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gmail_signature: String,
}

impl OwnSendAs {
    pub fn is_empty(&self) -> bool {
        self.reply_to.is_empty() && self.gmail_signature.is_empty()
    }
}

/// The signature chosen for an alias (`Settings::alias_signature_choice`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasSignature<'a> {
    /// No signature.
    None,
    /// The signature with this id.
    Own(&'a str),
}

/// Another address an account sends from. Mail sent from it carries it (and its name) in
/// From; the SMTP envelope stays the account's own address. It uses its account's
/// default signature unless it has one of its own (`Settings::alias_signature`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alias {
    /// A bare address (`mail::is_address`).
    pub address: String,
    /// The name it is sent with; empty for none.
    #[serde(default)]
    pub name: String,
    pub source: AliasSource,
    /// For a Gmail alias: the SMTP server Gmail hands its mail to (Gmail's `smtpMsa`),
    /// which signs it for the alias's domain. Empty when Gmail sends it itself.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub relay: String,
    /// Where replies to mail from it go (a bare address, sent as Reply-To); empty for the
    /// alias itself. Gmail's "Reply-to address".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reply_to: String,
    /// Gmail starts new mail from it (Gmail's default "Send mail as" address).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gmail_default: bool,
    /// The signature Gmail keeps for it, `signature::clean`ed; empty for none. Offered to
    /// import (`Settings::import_gmail_signature`), never used as it is.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gmail_signature: String,
}

/// Where an alias came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AliasSource {
    /// Typed in Settings: it changes only there.
    #[default]
    Typed,
    /// Listed by Gmail's "Send mail as" (verified): replaced at every refresh
    /// (`AccountRef::set_gmail_aliases`).
    Gmail,
    /// One of a JMAP account's identities (`Identity/get`): replaced at every refresh
    /// (`AccountRef::set_listed_aliases`). Only JMAP accounts have them, and those are kept
    /// where an older version does not read them (`FileOut`).
    Jmap,
}

/// Why an alias was not added (`AccountRef::add_alias`). Its text is shown as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasRefused {
    /// Not a plain email address.
    NotAnAddress,
    /// The account's own address.
    OwnAddress,
    /// One of its aliases already, in any case.
    AlreadyThere,
}

impl std::fmt::Display for AliasRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            AliasRefused::NotAnAddress => "That is not an email address.",
            AliasRefused::OwnAddress => "That is the account’s own address.",
            AliasRefused::AlreadyThere => "That address is already there.",
        })
    }
}

impl std::error::Error for AliasRefused {}

/// The longest name kept for an alias, in characters.
const ALIAS_NAME_CHARS: usize = 100;

/// A listed reply-to address as it is kept: a plain address other than the one it is for
/// (`address`), else empty.
fn listed_reply_to(reply_to: &str, address: &str) -> String {
    let reply_to = reply_to.trim();
    if crate::mail::is_address(reply_to) && !reply_to.eq_ignore_ascii_case(address) {
        reply_to.to_string()
    } else {
        String::new()
    }
}

/// A name for an alias as it is kept: one line, no control characters, not too long.
fn alias_name(name: &str) -> String {
    crate::mail::clean_header(name)
        .chars()
        .take(ALIAS_NAME_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

impl AccountRef {
    /// Every address the account sends from: its own first, then its aliases in order.
    pub fn addresses(&self) -> Vec<&str> {
        std::iter::once(self.email.as_str())
            .chain(self.aliases.iter().map(|a| a.address.as_str()))
            .collect()
    }

    /// Whether `address` is the account's own or one of its aliases, in any case.
    pub fn owns(&self, address: &str) -> bool {
        let address = address.trim();
        !address.is_empty()
            && self
                .addresses()
                .iter()
                .any(|own| own.trim().eq_ignore_ascii_case(address))
    }

    /// Sets the name mail from the account's own address goes out with, kept as an
    /// alias's name is: one line, no control characters, not too long, trimmed.
    pub fn set_name(&mut self, name: &str) {
        self.name = alias_name(name);
    }

    /// Sets what the account is called where accounts are listed, kept as its name is (one
    /// line, no control characters, not too long, trimmed); empty shows the address.
    pub fn set_nickname(&mut self, nickname: &str) {
        self.nickname = alias_name(nickname);
    }

    /// The account as listed: its nickname, else its address.
    pub fn shown_name(&self) -> &str {
        if self.nickname.is_empty() {
            &self.email
        } else {
            &self.nickname
        }
    }

    /// Sets the account's colour: one of `label_colors::PALETTE`, or None for the app's
    /// own. Anything else is taken as None.
    pub fn set_color(&mut self, color: Option<&str>) {
        self.color = color
            .and_then(crate::label_colors::normalize)
            .filter(|c| crate::label_colors::PALETTE.iter().any(|(_, p)| p == c));
    }

    /// Who a message is from, for `Outgoing::from`: the alias it was written from
    /// (`alias`), else the account's own address with its name. `None` (the bare
    /// address, as the provider sends it) when there is no name, and always for Gmail,
    /// which puts the name from its own settings on mail from the account's address.
    pub fn sent_from(&self, alias: Option<&crate::mail::Person>) -> Option<crate::mail::Person> {
        if let Some(alias) = alias {
            return Some(alias.clone());
        }
        (!self.name.is_empty() && self.kind() != crate::accounts::Kind::Gmail).then(|| {
            crate::mail::Person {
                name: self.name.clone(),
                address: self.email.clone(),
            }
        })
    }

    /// The shared mailbox with this address, in any case.
    pub fn shared_mailbox(&self, address: &str) -> Option<&SharedMailbox> {
        let address = address.trim();
        self.shared_mailboxes
            .iter()
            .find(|m| m.address.eq_ignore_ascii_case(address))
    }

    /// Adds a shared mailbox for a Microsoft account to open beside its own, with a new id,
    /// and gives it back. Refused when it is not a plain address, is the account's own
    /// address or one of its aliases, is there already (any case), when the account is not
    /// a Microsoft one, or has `MOST_SHARED_MAILBOXES`. Nothing is asked of the server: the
    /// app checks it first (`accounts::check_shared_mailbox`).
    pub fn add_shared_mailbox(
        &mut self,
        address: &str,
    ) -> Result<&SharedMailbox, SharedMailboxRefused> {
        let address = address.trim();
        if self.kind() != crate::accounts::Kind::Microsoft {
            return Err(SharedMailboxRefused::NotMicrosoft);
        }
        if !crate::mail::is_address(address) {
            return Err(SharedMailboxRefused::NotAnAddress);
        }
        if self.email.trim().eq_ignore_ascii_case(address) || self.alias(address).is_some() {
            return Err(SharedMailboxRefused::OwnAddress);
        }
        if self.shared_mailbox(address).is_some() {
            return Err(SharedMailboxRefused::AlreadyThere);
        }
        if self.shared_mailboxes.len() >= MOST_SHARED_MAILBOXES {
            return Err(SharedMailboxRefused::TooMany);
        }
        let id = loop {
            // Never the account's own id, nor another's here (a 48-bit id: once in a while).
            let id = crate::mail::new_account_id().map_err(|_| SharedMailboxRefused::NoId)?;
            if id != self.id && self.shared_mailboxes.iter().all(|m| m.id != id) {
                break id;
            }
        };
        self.shared_mailboxes.push(SharedMailbox {
            id,
            address: address.to_string(),
        });
        Ok(self.shared_mailboxes.last().expect("just added"))
    }

    /// Takes a shared mailbox away (any case). Whether there was one. What was kept of its
    /// mail goes when the account's next connection (`accounts::imap_connection`) takes up
    /// its store, or with the account's store.
    pub fn remove_shared_mailbox(&mut self, address: &str) -> bool {
        let address = address.trim();
        let before = self.shared_mailboxes.len();
        self.shared_mailboxes
            .retain(|m| !m.address.eq_ignore_ascii_case(address));
        self.shared_mailboxes.len() != before
    }

    /// The alias with this address, in any case.
    pub fn alias(&self, address: &str) -> Option<&Alias> {
        let address = address.trim();
        self.aliases
            .iter()
            .find(|a| a.address.eq_ignore_ascii_case(address))
    }

    /// Who a new message starts from: the alias Gmail starts new mail from, as From says
    /// it (with its name). `None`: the account's own address.
    pub fn default_from(&self) -> Option<crate::mail::Person> {
        self.aliases
            .iter()
            .find(|a| a.gmail_default)
            .map(|a| crate::mail::Person {
                name: a.name.clone(),
                address: a.address.clone(),
            })
    }

    /// Where replies to mail sent from `from` (an alias, or `None` for the account's own
    /// address) should go, for `Outgoing::reply_to`: the reply-to address Gmail keeps for
    /// it.
    pub fn reply_to(&self, from: Option<&crate::mail::Person>) -> Option<crate::mail::Person> {
        let address = match from {
            Some(from) if !from.address.trim().eq_ignore_ascii_case(self.email.trim()) => {
                &self.alias(&from.address)?.reply_to
            }
            _ => &self.own.reply_to,
        };
        (!address.is_empty()).then(|| crate::mail::Person {
            name: String::new(),
            address: address.clone(),
        })
    }

    /// Whether mail from `alias` leaves through Gmail's own servers for a domain that is
    /// not the account's: its From then matches neither SPF nor DKIM, so a recipient whose
    /// domain asks for DMARC may treat it as spam. A Google Workspace alias on the account's
    /// own domain is signed for it, and one Gmail hands to its own SMTP server is too.
    pub fn sent_unaligned(&self, alias: &Alias) -> bool {
        let domain = |address: &str| {
            address
                .rsplit_once('@')
                .map(|(_, d)| d.trim().to_ascii_lowercase())
                .unwrap_or_default()
        };
        alias.source == AliasSource::Gmail
            && alias.relay.is_empty()
            && domain(&alias.address) != domain(&self.email)
    }

    /// Adds an address typed in Settings, with the name it is sent with (may be empty).
    /// Both are trimmed; the address must be a plain one, not the account's own and not
    /// one of its aliases already (any case). It goes last.
    pub fn add_alias(&mut self, address: &str, name: &str) -> Result<(), AliasRefused> {
        let address = address.trim();
        if !crate::mail::is_address(address) {
            return Err(AliasRefused::NotAnAddress);
        }
        if self.email.trim().eq_ignore_ascii_case(address) {
            return Err(AliasRefused::OwnAddress);
        }
        if self.alias(address).is_some() {
            return Err(AliasRefused::AlreadyThere);
        }
        self.aliases.push(Alias {
            address: address.to_string(),
            name: alias_name(name),
            source: AliasSource::Typed,
            ..Alias::default()
        });
        Ok(())
    }

    /// Takes an alias away (any case), whichever its source: a Gmail one comes back at the
    /// next refresh while Gmail still lists it. Whether there was one.
    pub fn remove_alias(&mut self, address: &str) -> bool {
        let address = address.trim();
        let before = self.aliases.len();
        self.aliases
            .retain(|a| !a.address.eq_ignore_ascii_case(address));
        self.aliases.len() != before
    }

    /// Puts what Gmail lists (`Provider::send_as`) in place of the Gmail aliases there
    /// were, in Gmail's order and before the typed ones. A typed alias that Gmail lists too
    /// becomes the Gmail one; the rest stay as they were. What is not a plain address, the
    /// account's own address and repeats are left out. Whether anything changed.
    pub fn set_gmail_aliases(&mut self, listed: &[Alias]) -> bool {
        self.set_listed_aliases(listed, AliasSource::Gmail)
    }

    /// Puts what the provider lists (`Provider::send_as`) in place of the aliases it listed
    /// before, as `set_gmail_aliases` does, each with `source` (Gmail's, or a JMAP
    /// account's identities). Gmail lists the account's own address too: what it keeps for
    /// it goes in `own`. Whether anything changed.
    pub fn set_listed_aliases(&mut self, listed: &[Alias], source: AliasSource) -> bool {
        let mut aliases: Vec<Alias> = Vec::new();
        let mut own = OwnSendAs::default();
        for alias in listed {
            let address = alias.address.trim();
            if source == AliasSource::Gmail && self.email.trim().eq_ignore_ascii_case(address) {
                own = OwnSendAs {
                    reply_to: listed_reply_to(&alias.reply_to, address),
                    gmail_signature: alias.gmail_signature.clone(),
                };
                continue;
            }
            if !crate::mail::is_address(address)
                || self.email.trim().eq_ignore_ascii_case(address)
                || aliases
                    .iter()
                    .any(|a| a.address.eq_ignore_ascii_case(address))
            {
                continue;
            }
            aliases.push(Alias {
                address: address.to_string(),
                name: alias_name(&alias.name),
                source,
                relay: crate::mail::clean_header(&alias.relay).trim().to_string(),
                reply_to: listed_reply_to(&alias.reply_to, address),
                gmail_default: alias.gmail_default,
                gmail_signature: alias.gmail_signature.clone(),
            });
        }
        for typed in self
            .aliases
            .iter()
            .filter(|a| a.source == AliasSource::Typed)
        {
            if !aliases
                .iter()
                .any(|a| a.address.eq_ignore_ascii_case(&typed.address))
            {
                aliases.push(typed.clone());
            }
        }
        let mut changed = aliases != self.aliases;
        self.aliases = aliases;
        if source == AliasSource::Gmail && own != self.own {
            self.own = own;
            changed = true;
        }
        changed
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeChoice {
    System,
    Light,
    Dark,
}

/// A set of colours, each with a light and a dark version. Unknown names (a set from a
/// newer version) read as Nimbra's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeColors {
    Mono,
    One,
    Nord,
    JetBrains,
    Meridian,
    /// The user's own (`Settings::custom_colors`).
    Custom,
    // Last, for `serde(other)`.
    #[default]
    #[serde(other)]
    Nimbra,
}

impl ThemeColors {
    /// Every set, in the order they are offered.
    pub const ALL: [ThemeColors; 7] = [
        ThemeColors::Nimbra,
        ThemeColors::Mono,
        ThemeColors::One,
        ThemeColors::Nord,
        ThemeColors::JetBrains,
        ThemeColors::Meridian,
        ThemeColors::Custom,
    ];

    pub fn name(self) -> &'static str {
        match self {
            ThemeColors::Nimbra => "Nimbra",
            ThemeColors::Mono => "Mono",
            ThemeColors::One => "One",
            ThemeColors::Nord => "Nord",
            ThemeColors::JetBrains => "JetBrains",
            ThemeColors::Meridian => "Meridian",
            ThemeColors::Custom => "Custom",
        }
    }
}

/// The user's own colours: a light and a dark version.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomColors {
    pub light: CustomPalette,
    pub dark: CustomPalette,
}

/// The colours a person picks, each a `#rrggbb`; the apps work out the rest (dimmer text,
/// raised panels, hover, borders). One that is missing or not `#rrggbb` takes its preset's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomPalette {
    /// The list's and the reader's background.
    pub background: String,
    pub sidebar: String,
    pub text: String,
    /// The sidebar's words and plain icons; none, the text's.
    pub sidebar_text: String,
    /// The sidebar's label and folder icons all in the sidebar's text colour, rather than
    /// each in its own.
    pub sidebar_icons_plain: bool,
    /// What is selected, links, and where the primary gradient starts.
    pub accent: String,
    /// Where the primary gradient (buttons, the loading bar) ends.
    pub gradient_end: String,
    /// Delete, alerts and reminders.
    pub alert: String,
    /// Stars and snooze times.
    pub star: String,
    /// Done and archive.
    pub done: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            signature: String::new(),
            signatures: Vec::new(),
            default_signature: Default::default(),
            alias_signature: Default::default(),
            notifications: true,
            muted_accounts: Default::default(),
            off_accounts: Default::default(),
            inbox_categories: Default::default(),
            important_only: Default::default(),
            sort_on_gmail: Default::default(),
            original_view: true,
            load_images: true,
            reader_images: true,
            images_from: Vec::new(),
            dark_emails: true,
            theme: ThemeChoice::System,
            theme_colors: ThemeColors::Nimbra,
            custom_colors: None,
            accounts: Vec::new(),
            active: String::new(),
            default_account: None,
            spaces: Vec::new(),
            active_space: String::new(),
            muted_spaces: Default::default(),
            unbadged_spaces: Default::default(),
            collapsed: Vec::new(),
            sidebar_order: Default::default(),
            sidebar_hidden: Vec::new(),
            sidebar_auto_hide: false,
            sidebar_width: 236.,
            list_width: 452.,
            newest_first: false,
            subject_own_line: true,
            conversations: true,
            deduplicate_mail: true,
            duplicate_unread: DuplicateUnread::default(),
            recent_searches: Vec::new(),
            mark_read: MarkRead::Open,
            space_next_unread: false,
            attachments_above: false,
            check_every: 30,
            undo_send: 6,
            quote_replies: true,
            done_after_answer: false,
            attachment_reminder: true,
            compose_in_window: false,
            notify_sound: true,
            welcomed: false,
            dock_badge: true,
            badge_count: BadgeCount::Inbox,
            notify_about: NotifyAbout::Inbox,
            reader_text: TextSize::Default,
            usage_counts: true,
            auto_update: true,
            last_version: String::new(),
            interface_zoom: full_size(),
            language: None,
            keep_mail: crate::mailstore::Window::default(),
            keep_mail_for: Default::default(),
            smime: Default::default(),
            openpgp: Default::default(),
            scheme: Default::default(),
            always_bcc: Default::default(),
            avatar_sources: crate::avatars::normalize(&[]),
            notification_pictures: true,
            notification_actions: vec![NotificationAction::Archive, NotificationAction::MarkRead],
            row_buttons: vec![RowButton::Done, RowButton::Snooze, RowButton::Remind],
            secure_dns: true,
            label_colors: Default::default(),
            avatar_colors: Default::default(),
        }
    }
}

impl Settings {
    /// Moves an account to another place in the list. The default account stays the
    /// default: without one chosen it is the first, so it is pinned before anything moves.
    /// Returns whether anything moved.
    pub fn move_account(&mut self, id: &str, to: usize) -> bool {
        let Some(from) = self.accounts.iter().position(|a| a.id == id) else {
            return false;
        };
        let to = to.min(self.accounts.len() - 1);
        if from == to {
            return false;
        }
        if self.default_account.is_none() {
            self.default_account = self.default_account().map(str::to_string);
        }
        let account = self.accounts.remove(from);
        self.accounts.insert(to, account);
        true
    }

    /// Sets the sources of sender pictures, made whole (`avatars::normalize`): unknown ids
    /// and repeats go, and a source left out keeps its place by default.
    /// Where picture requests go, as these settings say (`private_net::set_route`).
    pub fn picture_route(&self) -> crate::private_net::Route {
        crate::private_net::Route {
            secure_dns: self.secure_dns,
        }
    }

    /// Apply both switches to the account that received the mail.
    /// Also silent when the account's Space is muted.
    pub fn notifies_account(&self, id: &str) -> bool {
        self.notifications
            && !self.muted_accounts.contains(id)
            && !(self.spaces_on() && self.muted_spaces.contains(self.space_of(id)))
    }

    /// Whether the account's Space lets its unread count on the app's badge: not when the
    /// Space is muted or kept off the badge (`hide_space_from_badge`). The account's own
    /// mute is the app's to weigh.
    pub fn badges_account(&self, id: &str) -> bool {
        if !self.spaces_on() {
            return true;
        }
        let space = self.space_of(id);
        !self.muted_spaces.contains(space) && !self.unbadged_spaces.contains(space)
    }

    /// Shows `action` on new-mail notifications, or not, keeping `NotificationAction::ALL`'s
    /// order.
    pub fn set_notification_action(&mut self, action: NotificationAction, on: bool) {
        let mut kept = std::mem::take(&mut self.notification_actions);
        kept.retain(|a| *a != action);
        if on {
            kept.push(action);
        }
        self.notification_actions = NotificationAction::ALL
            .into_iter()
            .filter(|a| kept.contains(a))
            .collect();
    }

    /// Shows `button` on the list's rows, or not, keeping `RowButton::ALL`'s order. Turning
    /// one on when `MAX_ROW_BUTTONS` are shown already does nothing; whether it is shown
    /// after is returned.
    pub fn set_row_button(&mut self, button: RowButton, on: bool) -> bool {
        let shown = self.row_buttons.contains(&button);
        if on && !shown && self.row_buttons.len() >= MAX_ROW_BUTTONS {
            return false;
        }
        let mut kept = std::mem::take(&mut self.row_buttons);
        kept.retain(|b| *b != button);
        if on {
            kept.push(button);
        }
        self.row_buttons = RowButton::ALL
            .into_iter()
            .filter(|b| kept.contains(b))
            .collect();
        on
    }

    pub fn set_avatar_sources(&mut self, sources: &[AvatarSourceSetting]) {
        self.avatar_sources = crate::avatars::normalize(sources);
    }

    /// Whether a message from `address`, of this `authenticity`, shows its remote images:
    /// every message's do with `load_images` on, else those of senders in `images_from`
    /// (`remote_images::trusted`: never for mail that failed DMARC).
    pub fn loads_images_from(
        &self,
        address: &str,
        authenticity: crate::mail::Authenticity,
    ) -> bool {
        self.load_images || crate::remote_images::trusted(&self.images_from, address, authenticity)
    }

    /// Always loads the remote images of `address`, or with `whole_domain` of everyone at its
    /// domain: the entry added (or there already), `None` when it is not an address or the
    /// list is full (`remote_images::MAX_ENTRIES`).
    pub fn always_load_images(&mut self, address: &str, whole_domain: bool) -> Option<String> {
        let entry = crate::remote_images::entry(address, whole_domain)?;
        if !self.images_from.contains(&entry) {
            if self.images_from.len() >= crate::remote_images::MAX_ENTRIES {
                return None;
            }
            self.images_from.push(entry.clone());
        }
        Some(entry)
    }

    /// Takes `entry` (an address or a domain, as `images_from` keeps it) off the list.
    pub fn forget_images_from(&mut self, entry: &str) {
        let entry = crate::remote_images::clean(entry);
        self.images_from.retain(|e| Some(e) != entry.as_ref());
    }

    /// Takes off the list every entry that lets `address`'s images in: its own and its
    /// domain's (`remote_images::listed`), so its images are held back again.
    pub fn stop_loading_images(&mut self, address: &str) {
        self.images_from
            .retain(|e| !crate::remote_images::listed(std::slice::from_ref(e), address));
    }

    /// The sources of sender pictures that are on, in order.
    pub fn avatar_order(&self) -> Vec<crate::avatars::Source> {
        crate::avatars::enabled(&self.avatar_sources)
    }

    /// The default account's id, when any account is signed in. The first account's id is
    /// "", so this is never tested for emptiness. One turned off is not the default
    /// meanwhile: the first account on is.
    pub fn default_account(&self) -> Option<&str> {
        self.default_account
            .as_deref()
            .filter(|id| self.on_accounts().any(|a| a.id == *id))
            .or_else(|| self.on_accounts().next().map(|a| a.id.as_str()))
    }

    /// The accounts that are on (all but those turned off), in their order: the ones to
    /// check, list, count, notify about and send from.
    pub fn on_accounts(&self) -> impl Iterator<Item = &AccountRef> {
        self.accounts.iter().filter(|a| !self.is_off(&a.id))
    }

    /// The account's inbox categories (`inbox_categories`): by default Gmail's own, and
    /// none for an account that would have them sorted on this device.
    pub fn categories(&self, account: &AccountRef) -> CategoryStyle {
        self.inbox_categories
            .get(&account.id)
            .copied()
            .unwrap_or(match account.kind() {
                crate::accounts::Kind::Gmail => CategoryStyle::Categories,
                _ => CategoryStyle::Off,
            })
    }

    /// Which of the account's inbox mail notifies (`notifying::important`): with
    /// `important_only`, its categories' important ones; otherwise all of it (`Off`).
    pub fn notifies_only(&self, account: &AccountRef) -> CategoryStyle {
        if self.important_only.contains(&account.id) {
            self.categories(account)
        } else {
            CategoryStyle::Off
        }
    }

    /// Whether the account's inbox is divided into categories (`categories`).
    pub fn has_split(&self, account: &AccountRef) -> bool {
        self.categories(account) != CategoryStyle::Off
    }

    /// Whether the account's connection sorts its inbox (`mail::Provider::sort_inbox`):
    /// with its categories on and, on Gmail, only once that was turned on
    /// (`sort_on_gmail`).
    pub fn sorts_inbox(&self, account: &AccountRef) -> bool {
        self.has_split(account)
            && (account.kind() != crate::accounts::Kind::Gmail
                || self.sort_on_gmail.contains(&account.id))
    }

    /// Whether the account was turned off (`accounts::turn_off`).
    pub fn is_off(&self, id: &str) -> bool {
        self.off_accounts.contains(id)
    }

    /// Keeps the turned-off ids to accounts that are listed, and one account on while any
    /// is: the first, when every one is off (a file edited by hand, or an account removed
    /// by a version that does not know them). The account shown is one that is on.
    pub(crate) fn keep_one_on(&mut self) {
        let listed: std::collections::BTreeSet<&str> =
            self.accounts.iter().map(|a| a.id.as_str()).collect();
        self.off_accounts.retain(|id| listed.contains(id.as_str()));
        let first_on = self.on_accounts().next().map(|a| a.id.clone());
        let first_on = first_on.or_else(|| {
            let first = self.accounts.first()?.id.clone();
            self.off_accounts.remove(&first);
            Some(first)
        });
        if let Some(on) = first_on
            && self.is_off(&self.active)
        {
            self.active = on;
        }
    }

    /// The default account's address.
    pub fn default_email(&self) -> Option<&str> {
        let id = self.default_account()?;
        self.accounts
            .iter()
            .find(|a| a.id == id)
            .map(|a| a.email.as_str())
    }
}

impl Settings {
    /// Whether accounts are grouped into Spaces: two or more. With fewer, every account is in
    /// the one implicit Space and nothing is scoped.
    pub fn spaces_on(&self) -> bool {
        self.spaces.len() >= 2
    }

    fn space(&self, id: &str) -> Option<&Space> {
        self.spaces.iter().find(|s| s.id == id)
    }

    /// The id of the Space shown: `active_space` when it is one, else the first. "" when
    /// there are no Spaces.
    pub fn active_space_id(&self) -> &str {
        self.space(&self.active_space)
            .or_else(|| self.spaces.first())
            .map_or("", |s| s.id.as_str())
    }

    /// The id of the Space `account` is in: its own when it is one, else the first. "" when
    /// there are no Spaces.
    pub fn space_of(&self, account: &str) -> &str {
        self.accounts
            .iter()
            .find(|a| a.id == account)
            .and_then(|a| a.space.as_deref())
            .and_then(|id| self.space(id))
            .or_else(|| self.spaces.first())
            .map_or("", |s| s.id.as_str())
    }

    /// The accounts that are on in the Space shown, in their order (`on_accounts` when there
    /// are no Spaces).
    pub fn space_accounts(&self) -> impl Iterator<Item = &AccountRef> {
        let active = self.active_space_id();
        self.accounts_in_space(active)
    }

    /// The accounts that are on in the Space `space`, in their order.
    pub fn accounts_in_space<'a>(&'a self, space: &'a str) -> impl Iterator<Item = &'a AccountRef> {
        self.on_accounts()
            .filter(move |a| self.space_of(&a.id) == space)
    }

    /// Writes down the Space each account is in and the one shown, as resolved now, so that
    /// moving or removing a Space never moves an account that had none with it.
    fn pin_spaces(&mut self) {
        let resolved: Vec<String> = self
            .accounts
            .iter()
            .map(|a| self.space_of(&a.id).to_string())
            .collect();
        for (account, space) in self.accounts.iter_mut().zip(resolved) {
            account.space = (!space.is_empty()).then_some(space);
        }
        self.active_space = self.active_space_id().to_string();
    }

    pub(crate) fn new_space_id(&self) -> String {
        let mut n = self.spaces.len();
        loop {
            let id = crate::mail::new_account_id().unwrap_or_else(|_| {
                n += 1;
                format!("space{n}")
            });
            if self.space(&id).is_none() {
                return id;
            }
        }
    }

    /// Adds a Space at the end and returns its id. With no Spaces yet, the first is made
    /// before it, named `first_name` and holding every account. A colour that is not one of
    /// `label_colors::PALETTE` is taken as None.
    pub fn add_space(
        &mut self,
        first_name: &str,
        name: &str,
        icon: Option<String>,
        color: Option<String>,
    ) -> String {
        if self.spaces.is_empty() {
            let id = self.new_space_id();
            self.spaces.push(Space {
                id,
                name: space_name(first_name),
                icon: None,
                color: None,
            });
            self.muted_spaces.clear();
            self.unbadged_spaces.clear();
        }
        self.pin_spaces();
        let id = self.new_space_id();
        self.spaces.push(Space {
            id: id.clone(),
            name: space_name(name),
            icon: space_icon(icon),
            color: space_color(color),
        });
        id
    }

    /// Changes what is given of a Space: its name (one left empty is not taken), its icon and
    /// its colour (`Some(None)` clears them).
    pub fn update_space(
        &mut self,
        id: &str,
        name: Option<String>,
        icon: Option<Option<String>>,
        color: Option<Option<String>>,
    ) {
        let Some(space) = self.spaces.iter_mut().find(|s| s.id == id) else {
            return;
        };
        if let Some(name) = name.map(|n| space_name(&n)).filter(|n| !n.is_empty()) {
            space.name = name;
        }
        if let Some(icon) = icon {
            space.icon = space_icon(icon);
        }
        if let Some(color) = color {
            space.color = space_color(color);
        }
    }

    /// Removes a Space: its accounts go to the first one left, which is shown if it was. The
    /// last Space is never removed. Down to one, there are no Spaces any more: `spaces`, each
    /// account's Space, the one shown and the muted ones are cleared. Whether it was removed.
    pub fn remove_space(&mut self, id: &str) -> bool {
        if self.spaces.len() < 2 || self.space(id).is_none() {
            return false;
        }
        self.pin_spaces();
        self.spaces.retain(|s| s.id != id);
        self.muted_spaces.remove(id);
        self.unbadged_spaces.remove(id);
        if self.spaces.len() < 2 {
            self.clear_spaces();
            return true;
        }
        let first = self.spaces[0].id.clone();
        for account in &mut self.accounts {
            if account.space.as_deref() == Some(id) {
                account.space = Some(first.clone());
            }
        }
        if self.active_space == id {
            self.active_space = first;
        }
        true
    }

    /// No Spaces: every account in the one implicit Space.
    fn clear_spaces(&mut self) {
        self.spaces.clear();
        self.active_space.clear();
        self.muted_spaces.clear();
        self.unbadged_spaces.clear();
        for account in &mut self.accounts {
            account.space = None;
        }
    }

    /// Moves a Space to another place in the list (past the end: the last). Accounts stay in
    /// their Spaces, the first included.
    pub fn move_space(&mut self, id: &str, to: usize) {
        let Some(from) = self.spaces.iter().position(|s| s.id == id) else {
            return;
        };
        let to = to.min(self.spaces.len() - 1);
        if from == to {
            return;
        }
        self.pin_spaces();
        let space = self.spaces.remove(from);
        self.spaces.insert(to, space);
    }

    /// Puts an account in a Space; nothing when either is not there.
    pub fn set_account_space(&mut self, account: &str, space: &str) {
        if self.space(space).is_none() || !self.accounts.iter().any(|a| a.id == account) {
            return;
        }
        self.pin_spaces();
        if let Some(account) = self.accounts.iter_mut().find(|a| a.id == account) {
            account.space = Some(space.to_string());
        }
    }

    /// Shows the Space `id`; nothing when it is not one.
    pub fn switch_space(&mut self, id: &str) {
        if self.space(id).is_some() {
            self.active_space = id.to_string();
        }
    }

    /// Mutes or unmutes the new mail of a Space's accounts; nothing when it is not one.
    pub fn mute_space(&mut self, id: &str, muted: bool) {
        if self.space(id).is_none() {
            return;
        }
        if muted {
            self.muted_spaces.insert(id.to_string());
        } else {
            self.muted_spaces.remove(id);
        }
    }

    /// Keeps a Space's accounts' unread off the app's badge, or counts it again; nothing
    /// when it is not one. Its new mail still notifies.
    pub fn hide_space_from_badge(&mut self, id: &str, hidden: bool) {
        if self.space(id).is_none() {
            return;
        }
        if hidden {
            self.unbadged_spaces.insert(id.to_string());
        } else {
            self.unbadged_spaces.remove(id);
        }
    }

    /// The account new mail is from in the Space shown: the default account when it is in
    /// it, else the Space's first account that is on.
    pub fn space_default_account(&self) -> Option<&AccountRef> {
        let active = self.active_space_id();
        self.default_account()
            .filter(|id| self.space_of(id) == active)
            .and_then(|id| self.accounts.iter().find(|a| a.id == id))
            .or_else(|| self.space_accounts().next())
    }

    /// Keeps the Spaces to what is consistent: each id once, accounts' Spaces, the one shown
    /// and the muted and unbadged ones among them, and no Spaces at all with fewer than two.
    pub(crate) fn migrate_spaces(&mut self) {
        let mut seen = std::collections::BTreeSet::new();
        self.spaces.retain(|s| seen.insert(s.id.clone()));
        if self.spaces.len() < 2 {
            self.clear_spaces();
            return;
        }
        let ids: std::collections::BTreeSet<String> =
            self.spaces.iter().map(|s| s.id.clone()).collect();
        for account in &mut self.accounts {
            if account.space.as_ref().is_some_and(|s| !ids.contains(s)) {
                account.space = None;
            }
        }
        if !ids.contains(&self.active_space) {
            self.active_space.clear();
        }
        self.muted_spaces.retain(|s| ids.contains(s));
        self.unbadged_spaces.retain(|s| ids.contains(s));
    }
}

/// The old signature could be a few lines; anything longer is cut.
pub const SIGNATURE_LIMIT: usize = 2000;
/// An account can have this many signatures.
pub const SIGNATURES_PER_ACCOUNT: usize = 20;

impl Settings {
    /// An account's signatures, in order: its own and the shared ones.
    pub fn signatures_of<'a>(&'a self, account: &'a str) -> impl Iterator<Item = &'a Signature> {
        self.signatures
            .iter()
            .filter(move |s| s.shared || s.account == account)
    }

    pub fn signature(&self, id: &str) -> Option<&Signature> {
        self.signatures.iter().find(|s| s.id == id)
    }

    /// The signature new messages from `account` start with: the one chosen, or with
    /// none chosen (or the chosen one deleted) its first. `None`: no signature.
    pub fn default_signature<'a>(&'a self, account: &'a str) -> Option<&'a Signature> {
        match self.default_signature.get(account).map(String::as_str) {
            Some("") => None,
            Some(id) => self
                .signature(id)
                .filter(|s| s.shared || s.account == account)
                .or_else(|| self.signatures_of(account).next()),
            None => self.signatures_of(account).next(),
        }
    }

    /// The signature new messages from `account` start with when they are from `alias`
    /// (its address; `None` for the account's own): the alias's own choice, else the
    /// account's default (`default_signature`). A chosen signature that is gone, or no
    /// longer the account's, falls back to the account's default too.
    pub fn default_signature_from<'a>(
        &'a self,
        account: &'a str,
        alias: Option<&str>,
    ) -> Option<&'a Signature> {
        match alias.and_then(|a| self.alias_signature_choice(account, a)) {
            Some(AliasSignature::None) => None,
            Some(AliasSignature::Own(id)) => self
                .signature(id)
                .filter(|s| s.shared || s.account == account)
                .or_else(|| self.default_signature(account)),
            None => self.default_signature(account),
        }
    }

    /// What was chosen for the alias `address` of `account`; `None`: it follows the
    /// account.
    pub fn alias_signature_choice(
        &self,
        account: &str,
        address: &str,
    ) -> Option<AliasSignature<'_>> {
        let id = self
            .alias_signature
            .get(account)?
            .get(&address.trim().to_lowercase())?;
        Some(if id.is_empty() {
            AliasSignature::None
        } else {
            AliasSignature::Own(id)
        })
    }

    /// Chooses the signature mail from the alias `address` of `account` starts with:
    /// `None` to follow the account's default, `Some(None)` for no signature,
    /// `Some(Some(id))` for that one.
    pub fn set_alias_signature(
        &mut self,
        account: &str,
        address: &str,
        choice: Option<Option<&str>>,
    ) {
        let address = address.trim().to_lowercase();
        match choice {
            Some(id) => {
                self.alias_signature
                    .entry(account.to_string())
                    .or_default()
                    .insert(address, id.unwrap_or("").to_string());
            }
            None => {
                if let Some(chosen) = self.alias_signature.get_mut(account) {
                    chosen.remove(&address);
                    if chosen.is_empty() {
                        self.alias_signature.remove(account);
                    }
                }
            }
        }
    }

    /// Makes `html` (an address's signature in Gmail) one of `account`'s signatures, named
    /// after `address`, and that address's: an alias's own, or for the account's own
    /// address the account's default. Its id, or `None` when the account has as many
    /// signatures as it may or there is nothing to import.
    pub fn import_gmail_signature(
        &mut self,
        account: &str,
        address: &str,
        html: &str,
    ) -> Option<String> {
        let html = crate::signature::clean(html);
        if html.trim().is_empty() {
            return None;
        }
        let id = self.add_signature(account)?;
        if let Some(signature) = self.signatures.iter_mut().find(|s| s.id == id) {
            signature.name = crate::signature::clean_name(address);
            signature.html = html;
        }
        let own = self
            .accounts
            .iter()
            .any(|a| a.id == account && a.email.trim().eq_ignore_ascii_case(address.trim()));
        if own {
            self.set_default_signature(account, Some(&id));
        } else {
            self.set_alias_signature(account, address, Some(Some(&id)));
        }
        Some(id)
    }

    /// Whether `account` has a signature with this HTML (once cleaned): an alias's Gmail
    /// signature that was imported already.
    pub fn has_signature_html(&self, account: &str, html: &str) -> bool {
        let html = crate::signature::clean(html);
        self.signatures_of(account).any(|s| s.html == html)
    }

    /// Makes `id` (or, with `None`, no signature) the account's default.
    pub fn set_default_signature(&mut self, account: &str, id: Option<&str>) {
        self.default_signature
            .insert(account.to_string(), id.unwrap_or("").to_string());
    }

    /// Adds an empty signature to the account and returns its id (`None` once the account
    /// has as many as it may). Its name is "Signature", numbered when that is taken.
    pub fn add_signature(&mut self, account: &str) -> Option<String> {
        if self.signatures_of(account).count() >= SIGNATURES_PER_ACCOUNT {
            return None;
        }
        let taken: Vec<&str> = self
            .signatures_of(account)
            .map(|s| s.name.as_str())
            .collect();
        let name = std::iter::once("Signature".to_string())
            .chain((2..).map(|n| format!("Signature {n}")))
            .find(|name| !taken.contains(&name.as_str()))?;
        let id = self.new_signature_id();
        self.signatures.push(Signature {
            id: id.clone(),
            account: account.to_string(),
            name,
            html: String::new(),
            shared: false,
            picture: None,
        });
        Some(id)
    }

    /// Gives a new account its first signature: `line` (a translation of "Sent with
    /// Nimbra"), with the word "Nimbra" a link to nimbra.me (`?ref=signature`: the same for
    /// everyone, it only counts visits from signatures). Only when the account has no
    /// signature yet (a shared one counts), and only as it is added: one the person
    /// edits or deletes is never put back.
    pub fn add_sent_with_signature(&mut self, account: &str, line: &str) {
        if self.signatures_of(account).next().is_some() {
            return;
        }
        let Some(id) = self.add_signature(account) else {
            return;
        };
        let html = crate::rich::escape(line).replacen(
            "Nimbra",
            r#"<a href="https://nimbra.me/?ref=signature">Nimbra</a>"#,
            1,
        );
        if let Some(signature) = self.signatures.iter_mut().find(|s| s.id == id) {
            signature.html = crate::signature::clean(&html);
        }
    }

    /// Shares a signature with every account, or makes it `account`'s alone again (the
    /// account it is unshared from keeps it; the others lose it, and those that had it as
    /// their default fall back to their first).
    pub fn set_signature_shared(&mut self, id: &str, shared: bool, account: &str) {
        let Some(signature) = self.signatures.iter_mut().find(|s| s.id == id) else {
            return;
        };
        signature.shared = shared;
        if !shared {
            signature.account = account.to_string();
            self.default_signature
                .retain(|owner, chosen| chosen != id || owner == account);
            for (owner, chosen) in &mut self.alias_signature {
                if owner != account {
                    chosen.retain(|_, chosen| chosen != id);
                }
            }
            self.alias_signature.retain(|_, chosen| !chosen.is_empty());
        }
    }

    /// Deletes a signature. When it was its account's default, the account falls back to
    /// its first one (or none, with none left).
    pub fn delete_signature(&mut self, id: &str) {
        self.signatures.retain(|s| s.id != id);
        self.default_signature.retain(|_, chosen| chosen != id);
        for chosen in self.alias_signature.values_mut() {
            chosen.retain(|_, chosen| chosen != id);
        }
        self.alias_signature.retain(|_, chosen| !chosen.is_empty());
    }

    /// The colour picked on this device for a label of `account`, if one was.
    pub fn label_color(&self, account: &str, label: &str) -> Option<&str> {
        self.label_colors
            .get(account)?
            .get(label)
            .map(String::as_str)
    }

    /// Keeps a colour for a label of `account` (`#rrggbb`), or forgets it (`None`, or not a
    /// colour). Returns whether anything changed.
    pub fn set_label_color(&mut self, account: &str, label: &str, color: Option<&str>) -> bool {
        match color.and_then(crate::label_colors::normalize) {
            Some(color) => {
                let colors = self.label_colors.entry(account.to_string()).or_default();
                colors.insert(label.to_string(), color.clone()) != Some(color)
            }
            None => {
                let Some(colors) = self.label_colors.get_mut(account) else {
                    return false;
                };
                let removed = colors.remove(label).is_some();
                if colors.is_empty() {
                    self.label_colors.remove(account);
                }
                removed
            }
        }
    }

    /// Moves a label's colour to its new id (a folder renamed on an IMAP server is a new
    /// id). Returns whether it had one.
    pub fn move_label_color(&mut self, account: &str, from: &str, to: &str) -> bool {
        let Some(color) = self.label_color(account, from).map(str::to_string) else {
            return false;
        };
        self.set_label_color(account, from, None);
        self.set_label_color(account, to, Some(&color))
    }

    /// The colour picked for the avatar of `address` (any case), if one was.
    pub fn avatar_color(&self, address: &str) -> Option<&str> {
        self.avatar_colors
            .get(&address.trim().to_lowercase())
            .map(String::as_str)
    }

    /// Keeps a colour for the avatar of `address`: one of `label_colors::PALETTE`. None, or
    /// anything else, forgets it. Returns whether anything changed.
    pub fn set_avatar_color(&mut self, address: &str, color: Option<&str>) -> bool {
        let address = address.trim().to_lowercase();
        if address.is_empty() {
            return false;
        }
        let color = color
            .and_then(crate::label_colors::normalize)
            .filter(|c| crate::label_colors::PALETTE.iter().any(|(_, p)| p == c));
        match color {
            Some(color) => self.avatar_colors.insert(address, color.clone()) != Some(color),
            None => self.avatar_colors.remove(&address).is_some(),
        }
    }

    /// How long `account`'s mail is kept on the device: its own choice, else `keep_mail`.
    pub fn keep_mail_of(&self, account: &str) -> crate::mailstore::Window {
        self.keep_mail_for
            .get(account)
            .copied()
            .unwrap_or(self.keep_mail)
    }

    /// Chooses how long `account`'s mail is kept. Returns whether it changed.
    pub fn set_keep_mail_of(&mut self, account: &str, window: crate::mailstore::Window) -> bool {
        self.keep_mail_for.insert(account.to_string(), window) != Some(window)
    }

    /// What new mail from `account` asks for by default (`smime`): nothing unless chosen.
    pub fn smime_of(&self, account: &str) -> crate::smime::Protection {
        self.smime.get(account).copied().unwrap_or_default()
    }

    /// Chooses what new mail from `account` asks for. Returns whether it changed.
    pub fn set_smime_of(&mut self, account: &str, protection: crate::smime::Protection) -> bool {
        let before = self.smime_of(account);
        if protection.any() {
            self.smime.insert(account.to_string(), protection);
        } else {
            self.smime.remove(account);
        }
        before != protection
    }

    /// The addresses every message `account` sends gets as Bcc (`always_bcc`): none unless
    /// chosen.
    pub fn always_bcc_of(&self, account: &str) -> &[String] {
        self.always_bcc.get(account).map_or(&[], Vec::as_slice)
    }

    /// Chooses the addresses every message `account` sends gets as Bcc: each trimmed, kept
    /// only when it is an address (`mail::is_address`) and once, case aside, in the order
    /// given. None leaves the account out. Returns whether it changed.
    pub fn set_always_bcc_of(&mut self, account: &str, addresses: &[String]) -> bool {
        let mut kept: Vec<String> = Vec::new();
        for address in addresses.iter().map(|a| a.trim()) {
            if crate::mail::is_address(address)
                && !kept.iter().any(|k| k.eq_ignore_ascii_case(address))
            {
                kept.push(address.to_string());
            }
        }
        if kept.as_slice() == self.always_bcc_of(account) {
            return false;
        }
        if kept.is_empty() {
            self.always_bcc.remove(account);
        } else {
            self.always_bcc.insert(account.to_string(), kept);
        }
        true
    }

    /// What new mail from `account` asks for by default with OpenPGP (`openpgp`): nothing
    /// unless chosen. Its `scheme` is always OpenPGP.
    pub fn openpgp_of(&self, account: &str) -> crate::protection::Protection {
        crate::protection::Protection {
            scheme: crate::protection::Scheme::OpenPgp,
            ..self.openpgp.get(account).copied().unwrap_or_default()
        }
    }

    /// Chooses what new mail from `account` asks for with OpenPGP. Returns whether it
    /// changed.
    pub fn set_openpgp_of(
        &mut self,
        account: &str,
        protection: crate::protection::Protection,
    ) -> bool {
        let before = self.openpgp_of(account);
        let protection = crate::protection::Protection {
            scheme: crate::protection::Scheme::OpenPgp,
            ..protection
        };
        if protection.any() {
            self.openpgp.insert(account.to_string(), protection);
        } else {
            self.openpgp.remove(account);
        }
        before != protection
    }

    /// The standard `account` chose (`scheme`), if it chose one.
    pub fn scheme_of(&self, account: &str) -> Option<crate::protection::Scheme> {
        self.scheme.get(account).copied()
    }

    /// Chooses the standard `account` uses (`None`: no choice, the entry goes). Returns
    /// whether it changed.
    pub fn set_scheme_of(
        &mut self,
        account: &str,
        scheme: Option<crate::protection::Scheme>,
    ) -> bool {
        let before = self.scheme_of(account);
        match scheme {
            Some(scheme) => self.scheme.insert(account.to_string(), scheme),
            None => self.scheme.remove(account),
        };
        before != scheme
    }

    /// What new mail from `account` asks for by default: in the standard it chose
    /// (`scheme_of`), even when that asks for nothing; without a choice, OpenPGP's when it
    /// asks for anything, else S/MIME's.
    pub fn protection_of(&self, account: &str) -> crate::protection::Protection {
        match self.scheme_of(account) {
            Some(crate::protection::Scheme::OpenPgp) => self.openpgp_of(account),
            Some(crate::protection::Scheme::Smime) => self.smime_of(account),
            None => {
                let openpgp = self.openpgp_of(account);
                if openpgp.any() {
                    openpgp
                } else {
                    self.smime_of(account)
                }
            }
        }
    }

    /// Forgets the label colours of an account that was removed.
    pub fn forget_label_colors(&mut self, account: &str) {
        self.label_colors.remove(account);
    }

    /// Forgets the signatures of an account that was removed (shared ones stay: they are
    /// the other accounts' too).
    pub fn forget_signatures(&mut self, account: &str) {
        self.signatures.retain(|s| s.shared || s.account != account);
        self.default_signature.remove(account);
        self.alias_signature.remove(account);
    }

    pub(crate) fn new_signature_id(&self) -> String {
        let mut n = self.signatures.len();
        loop {
            let id = crate::mail::random_hex(6).unwrap_or_else(|_| {
                n += 1;
                format!("s{n}")
            });
            if self.signature(&id).is_none() {
                return id;
            }
        }
    }

    /// Brings settings kept by an earlier (or later) version up to this one. The sources of
    /// sender pictures are made whole (`avatars::normalize`). A signature's picture kept
    /// the old way goes into its text (`Signature::inline_picture`). Settings from before
    /// signatures belonged to accounts: the one plain-text signature becomes each account's
    /// first (and default) signature. Done once, when there are accounts to give it to; the
    /// old text is emptied so a signature deleted later stays deleted.
    pub fn migrate(&mut self) {
        self.migrate_spaces();
        self.avatar_sources = crate::avatars::normalize(&self.avatar_sources);
        self.images_from = crate::remote_images::normalize(&self.images_from);
        self.signatures
            .iter_mut()
            .for_each(Signature::inline_picture);
        let old = self.signature.trim_end();
        if old.trim().is_empty() || !self.signatures.is_empty() || self.accounts.is_empty() {
            return;
        }
        let html = crate::signature::clean(&crate::rich::text_to_html(old));
        let accounts: Vec<String> = self.accounts.iter().map(|a| a.id.clone()).collect();
        for account in accounts {
            let id = self.new_signature_id();
            self.signatures.push(Signature {
                id: id.clone(),
                account: account.clone(),
                name: "Signature".into(),
                html: html.clone(),
                shared: false,
                picture: None,
            });
            self.set_default_signature(&account, Some(&id));
        }
        self.signature.clear();
    }
}

fn path() -> Option<PathBuf> {
    if let Some(dir) = crate::paths::data_dir() {
        return Some(dir.join("settings.json"));
    }
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join("Library/Application Support/Nimbra/settings.json"))
}

/// The saved settings, or the defaults.
pub fn load() -> Settings {
    let mut settings: Settings = path()
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| from_file(&bytes))
        .unwrap_or_default();
    settings.migrate();
    #[cfg(not(test))]
    crate::private_net::set_route(settings.picture_route());
    settings
}

/// Saves the settings on a writer thread and returns at once. Changes that come faster than
/// the disk are written as one, the newest; `flush` waits for it.
pub fn save(settings: &Settings) -> Result<()> {
    #[cfg(not(test))]
    crate::private_net::set_route(settings.picture_route());
    writer().put(settings.clone());
    Ok(())
}

/// Waits until the last settings saved are on disk (quitting), for a few seconds at most.
/// Whether they are.
pub fn flush() -> bool {
    writer().flush(Instant::now() + Duration::from_secs(3))
}

fn writer() -> &'static Arc<Latest<Settings>> {
    static WRITER: OnceLock<Arc<Latest<Settings>>> = OnceLock::new();
    WRITER.get_or_init(|| Latest::new(write))
}

fn write(settings: &Settings) -> Result<()> {
    let path = path().context("no home folder")?;
    let mut settings = settings.clone();
    settings.signature = settings.signature.chars().take(SIGNATURE_LIMIT).collect();
    // Cleaned and cut as they were made; a file edited by hand is held to the same.
    for signature in &mut settings.signatures {
        signature.name = crate::signature::clean_name(&signature.name);
        if signature.html.len() > crate::signature::HTML_LIMIT {
            signature.html = crate::signature::clean(&signature.html);
        }
    }
    write_atomically(&path, &to_file(&settings)?)
}

/// A JMAP account as the settings file keeps it: apart from `accounts`, with its place
/// among them.
#[derive(Serialize, Deserialize)]
struct Placed {
    at: usize,
    account: AccountRef,
}

/// The settings as the file has them. An older version reads `accounts` alone, and takes an
/// account there without servers for Gmail: it would ask Google to sign in to a JMAP
/// account, or show its mail as Gmail's. So JMAP accounts go in `jmap_accounts`, a field an
/// older version does not know and passes over, each with its place in the list. The cost:
/// an older version that saves its settings leaves them out, and the account is gone when a
/// newer one runs again (its token stays in the keychain until it is added again).
#[derive(Serialize)]
struct FileOut<'a> {
    #[serde(flatten)]
    settings: &'a Settings,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    jmap_accounts: Vec<Placed>,
}

#[derive(Deserialize)]
struct FileIn {
    #[serde(flatten)]
    settings: Settings,
    #[serde(default)]
    jmap_accounts: Vec<Placed>,
}

/// The file's bytes for `settings`, JMAP accounts kept apart (`FileOut`).
pub(crate) fn to_file(settings: &Settings) -> Result<Vec<u8>> {
    let mut plain = settings.clone();
    let mut jmap_accounts = Vec::new();
    let mut at = 0;
    plain.accounts.retain(|account| {
        let jmap = account.jmap.is_some();
        if jmap {
            jmap_accounts.push(Placed {
                at,
                account: account.clone(),
            });
        }
        at += 1;
        !jmap
    });
    Ok(serde_json::to_vec_pretty(&FileOut {
        settings: &plain,
        jmap_accounts,
    })?)
}

/// The settings in a file's bytes, JMAP accounts back in their places (`FileOut`). `None`
/// when they cannot be read.
pub(crate) fn from_file(bytes: &[u8]) -> Option<Settings> {
    let FileIn {
        mut settings,
        mut jmap_accounts,
    } = serde_json::from_slice(bytes).ok()?;
    jmap_accounts.sort_by_key(|placed| placed.at);
    for Placed { at, account } in jmap_accounts {
        // Only what is a JMAP account, and once: the file may have been edited by hand.
        if account.jmap.is_none() || settings.accounts.iter().any(|a| a.id == account.id) {
            continue;
        }
        let at = at.min(settings.accounts.len());
        settings.accounts.insert(at, account);
    }
    settings.keep_one_on();
    Some(settings)
}

/// Written next to the file, flushed to the disk and then moved over it, so that neither a
/// crash nor a power cut leaves half a file.
fn write_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("no settings folder")?;
    std::fs::create_dir_all(dir)?;
    let partial = path.with_extension("json.partial");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&partial)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&partial, path)?;
    if let Ok(dir) = std::fs::File::open(dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Writes the newest of what it is given on a thread of its own, one at a time.
struct Latest<T> {
    state: Mutex<Waiting<T>>,
    changed: Condvar,
    write: fn(&T) -> Result<()>,
}

struct Waiting<T> {
    next: Option<T>,
    /// How many were given, and how many of those are written (or replaced by a newer one
    /// that is).
    given: u64,
    written: u64,
    started: bool,
}

impl<T: Send + 'static> Latest<T> {
    fn new(write: fn(&T) -> Result<()>) -> Arc<Self> {
        Arc::new(Latest {
            state: Mutex::new(Waiting {
                next: None,
                given: 0,
                written: 0,
                started: false,
            }),
            changed: Condvar::new(),
            write,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Waiting<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(self: &Arc<Self>, value: T) {
        let mut state = self.lock();
        state.next = Some(value);
        state.given += 1;
        if !state.started {
            let latest = self.clone();
            state.started = std::thread::Builder::new()
                .name("nimbra-settings".into())
                .spawn(move || latest.run())
                .is_ok();
            if !state.started {
                // No thread to write on: written here rather than lost.
                let value = state.next.take();
                let given = state.given;
                drop(state);
                if let Some(value) = value {
                    self.write_one(&value, given);
                }
                return;
            }
        }
        self.changed.notify_all();
    }

    fn run(&self) {
        loop {
            let (value, given) = {
                let mut state = self.lock();
                while state.next.is_none() {
                    state = self
                        .changed
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                (state.next.take(), state.given)
            };
            if let Some(value) = value {
                self.write_one(&value, given);
            }
        }
    }

    fn write_one(&self, value: &T, given: u64) {
        if let Err(error) = (self.write)(value) {
            eprintln!("nimbra: could not save settings: {error:#}");
        }
        let mut state = self.lock();
        state.written = state.written.max(given);
        self.changed.notify_all();
    }

    fn flush(&self, deadline: Instant) -> bool {
        let state = self.lock();
        let given = state.given;
        let left = deadline.saturating_duration_since(Instant::now());
        let (state, _) = self
            .changed
            .wait_timeout_while(state, left, |state| state.written < given)
            .unwrap_or_else(PoisonError::into_inner);
        state.written >= given
    }
}

#[cfg(test)]
mod tests {

    fn three() -> Settings {
        let account = |id: &str| AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id: id.into(),
            email: format!("{id}@example.com"),
            name: String::new(),
            servers: None,
            oauth: None,
            aliases: Vec::new(),
            jmap: None,
            own: Default::default(),
        };
        Settings {
            accounts: vec![account("a"), account("b"), account("c")],
            ..Settings::default()
        }
    }

    #[test]
    fn a_gmail_account_is_sorted_only_once_turned_on() {
        let account = |json: &str| serde_json::from_str::<AccountRef>(json).unwrap();
        let gmail = account(r#"{"id":"a","email":"me@example.com"}"#);
        let mut settings = Settings {
            accounts: vec![gmail.clone()],
            ..Settings::default()
        };
        assert!(settings.has_split(&gmail) && !settings.sorts_inbox(&gmail));
        settings.sort_on_gmail.insert("a".into());
        assert!(settings.sorts_inbox(&gmail));
        settings
            .inbox_categories
            .insert("a".into(), CategoryStyle::Off);
        assert!(!settings.sorts_inbox(&gmail), "its categories are off");
        crate::accounts::remove(&mut settings, "a");
        assert!(settings.sort_on_gmail.is_empty(), "forgotten with it");
    }

    #[test]
    fn important_only_follows_each_accounts_categories() {
        let mut settings = three();
        settings.important_only.insert("a".into());
        settings.important_only.insert("b".into());
        settings
            .inbox_categories
            .insert("b".into(), CategoryStyle::Off);
        let only: Vec<CategoryStyle> = settings
            .accounts
            .iter()
            .map(|a| settings.notifies_only(a))
            .collect();
        assert_eq!(
            only,
            [
                CategoryStyle::Categories,
                CategoryStyle::Off,
                CategoryStyle::Off
            ],
            "categories off, or the switch off: the whole inbox"
        );
    }

    fn ids<'a>(accounts: impl Iterator<Item = &'a AccountRef>) -> Vec<&'a str> {
        accounts.map(|a| a.id.as_str()).collect()
    }

    #[test]
    fn openpgp_defaults_are_kept_apart_from_s_mime_and_win_when_on() {
        use crate::protection::{Protection, Scheme};
        let mut settings = three();
        let sign = Protection {
            sign: true,
            ..Protection::default()
        };
        assert!(!settings.openpgp_of("a").any());
        assert_eq!(settings.openpgp_of("a").scheme, Scheme::OpenPgp);
        assert!(settings.set_smime_of("a", sign));
        assert_eq!(settings.protection_of("a"), sign);
        // Chosen without its scheme: stored as OpenPGP's all the same.
        assert!(settings.set_openpgp_of("a", sign));
        let openpgp = Protection {
            scheme: Scheme::OpenPgp,
            ..sign
        };
        assert_eq!(settings.openpgp_of("a"), openpgp);
        assert_eq!(settings.openpgp["a"], openpgp);
        assert_eq!(settings.protection_of("a"), openpgp);
        assert_eq!(settings.smime_of("a"), sign);
        assert!(!settings.set_openpgp_of("a", openpgp));
        // Nothing asked: the entry goes.
        assert!(settings.set_openpgp_of("a", Protection::default()));
        assert!(settings.openpgp.is_empty());
        assert_eq!(settings.protection_of("a"), sign);
        // Settings kept before read with none.
        let json = serde_json::to_value(three()).unwrap();
        let mut older = json.as_object().unwrap().clone();
        older.remove("openpgp");
        let read: Settings = serde_json::from_value(older.into()).unwrap();
        assert!(read.openpgp.is_empty());
    }

    #[test]
    fn a_chosen_scheme_is_kept_and_wins_over_openpgp_being_on() {
        use crate::protection::{Protection, Scheme};
        let mut settings = three();
        let sign = Protection {
            sign: true,
            ..Protection::default()
        };
        assert_eq!(settings.scheme_of("a"), None);
        assert!(!settings.set_scheme_of("a", None));
        settings.set_smime_of("a", sign);
        settings.set_openpgp_of("a", sign);
        // No choice: OpenPGP's when it asks for anything.
        assert_eq!(settings.protection_of("a").scheme, Scheme::OpenPgp);
        // S/MIME chosen: its defaults, though OpenPGP's ask for something.
        assert!(settings.set_scheme_of("a", Some(Scheme::Smime)));
        assert!(!settings.set_scheme_of("a", Some(Scheme::Smime)));
        assert_eq!(settings.protection_of("a"), sign);
        // OpenPGP chosen, asking for nothing: still OpenPGP's.
        settings.set_openpgp_of("a", Protection::default());
        assert!(settings.set_scheme_of("a", Some(Scheme::OpenPgp)));
        assert_eq!(
            settings.protection_of("a"),
            Protection {
                scheme: Scheme::OpenPgp,
                ..Protection::default()
            }
        );
        // Kept as it was chosen.
        let json = serde_json::to_value(&settings).unwrap();
        assert_eq!(json["scheme"]["a"], "openpgp");
        let read: Settings = serde_json::from_value(json).unwrap();
        assert_eq!(read.scheme_of("a"), Some(Scheme::OpenPgp));
        // No choice: the entry goes, and the field is not written at all.
        assert!(settings.set_scheme_of("a", None));
        assert!(settings.scheme.is_empty());
        assert_eq!(settings.protection_of("a"), sign);
        assert!(
            serde_json::to_value(&settings)
                .unwrap()
                .get("scheme")
                .is_none()
        );
        // Settings kept before read with none.
        let json = serde_json::to_value(three()).unwrap();
        let mut older = json.as_object().unwrap().clone();
        older.remove("scheme");
        let read: Settings = serde_json::from_value(older.into()).unwrap();
        assert!(read.scheme.is_empty());
    }

    #[test]
    fn with_no_spaces_everything_is_in_the_one_implicit_space() {
        let mut settings = three();
        settings.off_accounts.insert("b".into());
        assert!(!settings.spaces_on());
        assert_eq!(settings.active_space_id(), "");
        assert_eq!(settings.space_of("a"), "");
        assert_eq!(ids(settings.space_accounts()), ids(settings.on_accounts()));
        assert_eq!(ids(settings.accounts_in_space("")), ["a", "c"]);
        assert_eq!(settings.space_default_account().unwrap().id, "a");
        // Nothing happens to Spaces that are not there.
        settings.switch_space("x");
        settings.mute_space("x", true);
        settings.set_account_space("a", "x");
        settings.move_space("x", 0);
        assert!(!settings.remove_space("x"));
        assert_eq!(settings, {
            let mut s = three();
            s.off_accounts.insert("b".into());
            s
        });
    }

    #[test]
    fn the_first_space_added_makes_two_holding_every_account_in_the_first() {
        let mut settings = three();
        let work = settings.add_space(
            "Personal",
            "Work",
            Some("briefcase".into()),
            Some("#FB4C2F".into()),
        );
        assert!(settings.spaces_on());
        assert_eq!(settings.spaces.len(), 2);
        let first = settings.spaces[0].clone();
        assert_eq!(first.name, "Personal");
        assert_eq!(
            (first.icon.as_deref(), first.color.as_deref()),
            (None, None)
        );
        let space = &settings.spaces[1];
        assert_eq!(space.id, work);
        assert_eq!(space.name, "Work");
        assert_eq!(space.icon.as_deref(), Some("briefcase"));
        assert_eq!(space.color.as_deref(), Some("#fb4c2f"));
        assert_ne!(first.id, work);
        assert!(
            settings
                .accounts
                .iter()
                .all(|a| a.space.as_deref() == Some(&*first.id))
        );
        assert_eq!(settings.active_space_id(), first.id);
        // A third does not make another first; a colour not on offer is none.
        let third =
            settings.add_space("Ignored", "  Side\nproject  ", None, Some("#123456".into()));
        assert_eq!(settings.spaces.len(), 3);
        assert_eq!(settings.spaces[2].name, "Side project");
        assert_eq!(settings.spaces[2].color, None);
        assert!(![first.id.as_str(), work.as_str()].contains(&third.as_str()));
    }

    #[test]
    fn space_accounts_are_the_shown_spaces_accounts_that_are_on() {
        let mut settings = three();
        let work = settings.add_space("Personal", "Work", None, None);
        let personal = settings.spaces[0].id.clone();
        settings.set_account_space("b", &work);
        settings.set_account_space("c", &work);
        settings.set_account_space("c", "gone");
        settings.off_accounts.insert("c".into());
        assert_eq!(ids(settings.space_accounts()), ["a"]);
        settings.switch_space(&work);
        assert_eq!(settings.active_space_id(), work);
        assert_eq!(ids(settings.space_accounts()), ["b"]);
        assert_eq!(ids(settings.accounts_in_space(&personal)), ["a"]);
        assert_eq!(settings.space_of("c"), work);
        // The default account is a; in Work, its first account on stands in.
        assert_eq!(settings.space_default_account().unwrap().id, "b");
        settings.default_account = Some("b".into());
        settings.switch_space(&personal);
        assert_eq!(settings.space_default_account().unwrap().id, "a");
        // An account with no Space, or one that is gone, is in the first.
        settings.accounts[1].space = Some("gone".into());
        assert_eq!(settings.space_of("b"), personal);
        settings.accounts[1].space = None;
        assert_eq!(settings.space_of("b"), personal);
        // A Space shown that is gone: the first.
        settings.active_space = "gone".into();
        assert_eq!(settings.active_space_id(), personal);
    }

    #[test]
    fn removing_a_space_moves_its_accounts_to_the_first_left() {
        let mut settings = three();
        let work = settings.add_space("Personal", "Work", None, None);
        let side = settings.add_space("", "Side", None, None);
        let personal = settings.spaces[0].id.clone();
        settings.set_account_space("b", &work);
        settings.set_account_space("c", &side);
        settings.switch_space(&work);
        settings.mute_space(&work, true);
        settings.hide_space_from_badge(&work, true);
        // Removing the first: what had no Space of its own stays with the accounts' new first.
        assert!(settings.remove_space(&personal));
        assert_eq!(settings.space_of("a"), work);
        assert_eq!(settings.active_space_id(), work);
        assert_eq!(settings.spaces.len(), 2);
        assert!(settings.remove_space(&work));
        // Down to one: no Spaces.
        assert!(settings.spaces.is_empty());
        assert!(settings.active_space.is_empty());
        assert!(settings.muted_spaces.is_empty());
        assert!(settings.unbadged_spaces.is_empty());
        assert!(settings.accounts.iter().all(|a| a.space.is_none()));
        assert_eq!(ids(settings.space_accounts()), ["a", "b", "c"]);
        assert!(!settings.remove_space(&side));
    }

    #[test]
    fn removing_the_shown_space_shows_the_first() {
        let mut settings = three();
        let work = settings.add_space("Personal", "Work", None, None);
        let side = settings.add_space("", "Side", None, None);
        let personal = settings.spaces[0].id.clone();
        settings.set_account_space("c", &side);
        settings.switch_space(&side);
        settings.mute_space(&side, true);
        settings.hide_space_from_badge(&side, true);
        assert!(settings.remove_space(&side));
        assert_eq!(settings.active_space, personal);
        assert_eq!(settings.accounts[2].space.as_deref(), Some(&*personal));
        assert!(settings.muted_spaces.is_empty());
        assert!(settings.unbadged_spaces.is_empty());
        assert_eq!(ids(settings.accounts_in_space(&work)), Vec::<&str>::new());
    }

    #[test]
    fn moving_a_space_keeps_every_account_where_it_was() {
        let mut settings = three();
        let work = settings.add_space("Personal", "Work", None, None);
        let personal = settings.spaces[0].id.clone();
        settings.accounts[0].space = None;
        settings.move_space(&work, 99);
        assert_eq!(settings.spaces[1].id, work);
        settings.move_space(&personal, 5);
        assert_eq!(settings.spaces[0].id, work);
        assert_eq!(settings.space_of("a"), personal);
        assert_eq!(settings.active_space_id(), personal);
        settings.move_space("gone", 0);
        assert_eq!(settings.spaces[1].id, personal);
    }

    #[test]
    fn a_space_is_renamed_and_recoloured_as_asked() {
        let mut settings = three();
        let work = settings.add_space(
            "Personal",
            "Work",
            Some("bag".into()),
            Some("#fb4c2f".into()),
        );
        settings.update_space(&work, Some("  ".into()), None, None);
        assert_eq!(settings.spaces[1].name, "Work");
        settings.update_space(
            &work,
            Some("Office".into()),
            Some(None),
            Some(Some("#ffad47".into())),
        );
        let space = &settings.spaces[1];
        assert_eq!(
            (space.name.as_str(), space.icon.as_deref()),
            ("Office", None)
        );
        assert_eq!(space.color.as_deref(), Some("#ffad47"));
        settings.update_space(&work, None, Some(Some(" ".into())), Some(None));
        assert_eq!(
            (
                settings.spaces[1].icon.as_deref(),
                settings.spaces[1].color.as_deref()
            ),
            (None, None)
        );
    }

    #[test]
    fn a_muted_space_silences_its_accounts() {
        let mut settings = three();
        let work = settings.add_space("Personal", "Work", None, None);
        settings.set_account_space("b", &work);
        settings.mute_space(&work, true);
        assert!(settings.notifies_account("a"));
        assert!(!settings.notifies_account("b"));
        let back = from_file(&to_file(&settings).unwrap()).unwrap();
        assert!(!back.notifies_account("b"));
        settings.mute_space(&work, false);
        assert!(settings.notifies_account("b"));
    }

    #[test]
    fn a_space_off_the_badge_still_notifies_and_a_muted_one_is_off_it_too() {
        let mut settings = three();
        assert!(
            settings.badges_account("a"),
            "no Spaces: every account counts"
        );
        let work = settings.add_space("Personal", "Work", None, None);
        settings.set_account_space("b", &work);
        assert!(settings.badges_account("a") && settings.badges_account("b"));
        settings.hide_space_from_badge(&work, true);
        assert!(settings.badges_account("a"));
        assert!(!settings.badges_account("b"));
        assert!(
            settings.notifies_account("b"),
            "its new mail still notifies"
        );
        let back = from_file(&to_file(&settings).unwrap()).unwrap();
        assert!(!back.badges_account("b"));
        settings.hide_space_from_badge(&work, false);
        assert!(settings.badges_account("b"));
        settings.mute_space(&work, true);
        assert!(
            !settings.badges_account("b"),
            "a muted Space is off the badge"
        );
        settings.hide_space_from_badge("gone", true);
        assert!(settings.unbadged_spaces.is_empty());
    }

    #[test]
    fn spaces_survive_saving_and_a_file_without_them_is_as_before() {
        let settings = three();
        let file = to_file(&settings).unwrap();
        let text = String::from_utf8_lossy(&file);
        for key in [
            "spaces",
            "active_space",
            "muted_spaces",
            "unbadged_spaces",
            "\"space\"",
        ] {
            assert!(!text.contains(key), "{key}");
        }
        // A file from before Spaces loads with none.
        let old: Settings =
            serde_json::from_str(r#"{"accounts":[{"id":"a","email":"a@example.com"}]}"#).unwrap();
        assert!(old.spaces.is_empty() && old.accounts[0].space.is_none());

        let mut settings = three();
        let work = settings.add_space("Personal", "Work", Some("bag".into()), None);
        settings.set_account_space("c", &work);
        settings.switch_space(&work);
        settings.mute_space(&work, true);
        settings.hide_space_from_badge(&work, true);
        let mut back = from_file(&to_file(&settings).unwrap()).unwrap();
        back.migrate();
        assert_eq!(back.spaces, settings.spaces);
        assert_eq!(back.active_space, work);
        assert_eq!(back.muted_spaces, settings.muted_spaces);
        assert_eq!(back.unbadged_spaces, settings.unbadged_spaces);
        assert_eq!(back.accounts, settings.accounts);
    }

    #[test]
    fn migrating_drops_what_names_no_space_and_a_lone_space() {
        let mut settings = three();
        let work = settings.add_space("Personal", "Work", None, None);
        settings.accounts[1].space = Some("gone".into());
        settings.active_space = "gone".into();
        settings.muted_spaces = [work.clone(), "gone".into()].into();
        settings.unbadged_spaces = [work.clone(), "gone".into()].into();
        let twin = settings.spaces[1].clone();
        settings.spaces.push(twin);
        settings.migrate();
        assert_eq!(settings.spaces.len(), 2);
        assert_eq!(settings.accounts[1].space, None);
        assert!(settings.active_space.is_empty());
        assert_eq!(settings.muted_spaces, [work.clone()].into());
        assert_eq!(settings.unbadged_spaces, [work].into());

        // One Space alone is none (a file edited by hand, or an older version's removal).
        settings.spaces.truncate(1);
        settings.migrate();
        assert!(settings.spaces.is_empty());
        assert!(settings.muted_spaces.is_empty());
        assert!(settings.unbadged_spaces.is_empty());
        assert!(settings.accounts.iter().all(|a| a.space.is_none()));
    }

    #[test]
    fn removing_an_account_leaves_the_spaces() {
        let mut settings = three();
        let work = settings.add_space("Personal", "Work", None, None);
        settings.set_account_space("b", &work);
        crate::accounts::remove(&mut settings, "b");
        assert_eq!(settings.spaces.len(), 2);
        assert!(settings.accounts_in_space(&work).next().is_none());
        assert_eq!(settings.space_default_account().unwrap().id, "a");
    }

    fn order(settings: &Settings) -> Vec<&str> {
        settings.accounts.iter().map(|a| a.id.as_str()).collect()
    }

    #[test]
    fn a_label_colour_is_kept_per_account_and_moves_with_a_renamed_folder() {
        let mut settings = Settings::default();
        assert!(settings.set_label_color("a", "L1", Some("#4A86E8")));
        assert!(!settings.set_label_color("a", "L1", Some("#4a86e8")));
        assert!(!settings.set_label_color("a", "L2", Some("blue")));
        assert_eq!(settings.label_color("a", "L1"), Some("#4a86e8"));
        assert_eq!(settings.label_color("b", "L1"), None);
        assert!(settings.move_label_color("a", "L1", "L9"));
        assert_eq!(settings.label_color("a", "L1"), None);
        assert_eq!(settings.label_color("a", "L9"), Some("#4a86e8"));
        assert!(settings.set_label_color("a", "L9", None));
        assert!(settings.label_colors.is_empty());
        settings.set_label_color("a", "L1", Some("#fb4c2f"));
        settings.forget_label_colors("a");
        assert!(settings.label_colors.is_empty());
        // Kept before label colours: none.
        let old: Settings = serde_json::from_str("{}").unwrap();
        assert!(old.label_colors.is_empty());
    }

    #[test]
    fn an_avatar_colour_is_kept_by_address_in_any_case_and_only_from_the_palette() {
        let mut settings = Settings::default();
        assert!(settings.set_avatar_color(" Brother@Example.com ", Some("#4A86E8")));
        assert!(!settings.set_avatar_color("brother@example.com", Some("#4a86e8")));
        assert_eq!(
            settings.avatar_color("BROTHER@example.com"),
            Some("#4a86e8")
        );
        assert_eq!(settings.avatar_color("someone@example.com"), None);
        // Not one of the palette's: nothing kept, and what was kept goes.
        assert!(!settings.set_avatar_color("other@example.com", Some("#123456")));
        assert!(settings.set_avatar_color("brother@example.com", Some("blue")));
        assert!(settings.avatar_colors.is_empty());
        assert!(!settings.set_avatar_color("", Some("#4a86e8")));
        // Kept before avatar colours: none.
        let old: Settings = serde_json::from_str("{}").unwrap();
        assert!(old.avatar_colors.is_empty());
    }

    #[test]
    fn each_account_keeps_mail_for_its_own_window_or_the_shared_one() {
        use crate::mailstore::Window;
        let mut settings = Settings {
            keep_mail: Window::TwoYears,
            ..Default::default()
        };
        assert_eq!(settings.keep_mail_of("a"), Window::TwoYears);
        assert!(settings.set_keep_mail_of("a", Window::Everything));
        assert!(!settings.set_keep_mail_of("a", Window::Everything));
        assert_eq!(settings.keep_mail_of("a"), Window::Everything);
        assert_eq!(settings.keep_mail_of("b"), Window::TwoYears);
        crate::accounts::remove(&mut settings, "a");
        assert_eq!(settings.keep_mail_of("a"), Window::TwoYears);
        // Kept before it: none of its own.
        let old: Settings = serde_json::from_str("{}").unwrap();
        assert!(old.keep_mail_for.is_empty());
    }

    #[test]
    fn rows_show_done_snooze_and_remind_unless_chosen() {
        use RowButton::*;
        let kept_before: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(kept_before.row_buttons, vec![Done, Snooze, Remind]);
        let mut settings = Settings::default();
        assert!(settings.set_row_button(Trash, true));
        assert!(!settings.set_row_button(Remind, false));
        assert!(settings.set_row_button(Star, true));
        assert_eq!(settings.row_buttons, vec![Done, Snooze, Star, Trash]);
        // Four is the most: a fifth is refused, and nothing changes.
        assert!(!settings.set_row_button(Spam, true));
        assert_eq!(settings.row_buttons, vec![Done, Snooze, Star, Trash]);
        let back: Settings =
            serde_json::from_str(&serde_json::to_string(&settings).unwrap()).unwrap();
        assert_eq!(back.row_buttons, vec![Done, Snooze, Star, Trash]);
        // A newer version's button, one kept twice and more than four are left out; none
        // at all is kept.
        let newer: Settings = serde_json::from_str(
            r#"{"row_buttons":["label","spam","trash","done","trash","read","star"]}"#,
        )
        .unwrap();
        assert_eq!(newer.row_buttons, vec![Done, Read, Star, Trash]);
        let none: Settings = serde_json::from_str(r#"{"row_buttons":[]}"#).unwrap();
        assert!(none.row_buttons.is_empty());
    }

    #[test]
    fn muting_follows_the_account_through_reordering_and_reloading() {
        let mut settings = two();
        // The first account can have the empty id. Older files omit muted_accounts.
        let old = to_file(&settings).unwrap();
        assert!(!String::from_utf8_lossy(&old).contains("muted_accounts"));
        settings = from_file(&old).unwrap();
        assert!(settings.notifies_account(""));
        let other = settings.accounts[1].id.clone();
        settings.muted_accounts.insert(String::new());
        settings.accounts[0].set_nickname("Work");
        settings.move_account("", 1);
        settings.notifications = false;
        let mut back = from_file(&to_file(&settings).unwrap()).unwrap();
        assert!(!back.notifies_account(&other));
        back.notifications = true;
        assert!(back.notifies_account(&other));
        assert!(!back.notifies_account(""));
        crate::accounts::remove(&mut back, "");
        assert!(back.muted_accounts.is_empty());
    }

    #[test]
    fn a_file_with_every_account_off_opens_with_the_first_on() {
        let mut settings = two();
        settings.active = settings.accounts[1].id.clone();
        // Edited by hand, or an account removed by a version that does not know the mark.
        settings.off_accounts = [String::new(), settings.active.clone(), "gone".into()].into();
        let back = from_file(&to_file(&settings).unwrap()).unwrap();
        assert_eq!(back.off_accounts, [settings.active.clone()].into());
        assert_eq!(back.active, "");
        assert_eq!(back.accounts, settings.accounts);
    }

    #[test]
    fn notifications_offer_archive_and_mark_read_unless_chosen() {
        use NotificationAction::*;
        let kept_before: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(kept_before.notification_actions, vec![Archive, MarkRead]);
        let mut settings = Settings::default();
        settings.set_notification_action(Trash, true);
        settings.set_notification_action(Archive, false);
        settings.set_notification_action(Archive, true);
        assert_eq!(
            settings.notification_actions,
            vec![Archive, MarkRead, Trash]
        );
        settings.set_notification_action(MarkRead, false);
        let back: Settings =
            serde_json::from_str(&serde_json::to_string(&settings).unwrap()).unwrap();
        assert_eq!(back.notification_actions, vec![Archive, Trash]);
        // A newer version's button, and one kept twice, are left out; none at all is kept.
        let newer: Settings = serde_json::from_str(
            r#"{"notification_actions":["snooze","trash","archive","trash"]}"#,
        )
        .unwrap();
        assert_eq!(newer.notification_actions, vec![Archive, Trash]);
        let none: Settings = serde_json::from_str(r#"{"notification_actions":[]}"#).unwrap();
        assert!(none.notification_actions.is_empty());
    }

    #[test]
    fn the_language_follows_the_system_unless_chosen() {
        let kept_before: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(kept_before.language, None);
        let chosen = Settings {
            language: Some("pt-BR".into()),
            ..Settings::default()
        };
        let back: Settings =
            serde_json::from_str(&serde_json::to_string(&chosen).unwrap()).unwrap();
        assert_eq!(back.language.as_deref(), Some("pt-BR"));
    }

    #[test]
    fn a_window_from_a_newer_version_keeps_the_rest_of_the_settings() {
        use crate::mailstore::Window;
        let file = br#"{"keep_mail": "TenYears",
            "keep_mail_for": {"a": "OneWeek", "b": "TenYears"}, "undo_send": 7}"#;
        let settings = from_file(file).unwrap();
        assert_eq!(settings.undo_send, 7);
        assert_eq!(settings.keep_mail, Window::OneYear);
        assert_eq!(settings.keep_mail_of("a"), Window::OneWeek);
        assert_eq!(settings.keep_mail_of("b"), Window::OneYear);
    }

    #[test]
    fn mail_is_kept_a_year_unless_chosen() {
        let kept_before: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(kept_before.keep_mail, crate::mailstore::Window::OneYear);
        let chosen = Settings {
            keep_mail: crate::mailstore::Window::FiveYears,
            ..Settings::default()
        };
        let back: Settings =
            serde_json::from_str(&serde_json::to_string(&chosen).unwrap()).unwrap();
        assert_eq!(back.keep_mail, crate::mailstore::Window::FiveYears);
    }

    #[test]
    fn an_account_moves_to_where_it_is_dropped() {
        let mut settings = three();
        assert!(settings.move_account("a", 2));
        assert_eq!(order(&settings), ["b", "c", "a"]);
        assert!(settings.move_account("a", 0));
        assert_eq!(order(&settings), ["a", "b", "c"]);
        assert!(settings.move_account("c", 1));
        assert_eq!(order(&settings), ["a", "c", "b"]);
    }

    #[test]
    fn moving_the_first_account_keeps_it_the_default() {
        let mut settings = three();
        assert_eq!(settings.default_account(), Some("a"));
        settings.move_account("b", 0);
        assert_eq!(order(&settings), ["b", "a", "c"]);
        assert_eq!(settings.default_account(), Some("a"));
    }

    #[test]
    fn a_move_to_the_same_place_or_of_an_unknown_account_changes_nothing() {
        let mut settings = three();
        assert!(!settings.move_account("b", 1));
        assert!(!settings.move_account("z", 0));
        assert!(!settings.move_account("c", 9));
        assert_eq!(order(&settings), ["a", "b", "c"]);
        assert_eq!(settings.default_account, None);
    }

    use super::*;

    #[test]
    fn always_bcc_keeps_each_address_once_and_drops_the_rest() {
        let mut settings = Settings::default();
        assert!(settings.always_bcc_of("a").is_empty());
        let typed = [
            " crm@example.com ".to_string(),
            "not an address".to_string(),
            "CRM@example.com".to_string(),
            "me@example.org".to_string(),
        ];
        assert!(settings.set_always_bcc_of("a", &typed));
        assert_eq!(
            settings.always_bcc_of("a"),
            ["crm@example.com", "me@example.org"]
        );
        // The same again changes nothing; another account has its own.
        assert!(!settings.set_always_bcc_of("a", &typed));
        assert!(settings.always_bcc_of("b").is_empty());
        // Kept across a save, and gone from the file once emptied.
        let saved = serde_json::to_string(&settings).unwrap();
        let read: Settings = serde_json::from_str(&saved).unwrap();
        assert_eq!(
            read.always_bcc_of("a"),
            ["crm@example.com", "me@example.org"]
        );
        assert!(settings.set_always_bcc_of("a", &[]));
        assert!(settings.always_bcc.is_empty());
        assert!(
            !serde_json::to_string(&settings)
                .unwrap()
                .contains("always_bcc")
        );
    }

    #[test]
    fn an_account_is_listed_by_its_nickname_else_its_address() {
        let mut account = gmail_account();
        assert_eq!(account.shown_name(), account.email);
        account.set_nickname("  Work\nstuff ");
        assert_eq!(account.shown_name(), "Work stuff");
        account.set_nickname("   ");
        assert_eq!(account.shown_name(), account.email);
        // Kept only when set: an older settings file reads as none.
        assert!(
            !serde_json::to_string(&account)
                .unwrap()
                .contains("nickname")
        );
    }

    #[test]
    fn an_accounts_colour_is_one_of_the_palette() {
        let mut account = gmail_account();
        account.set_color(Some(" #FB4C2F "));
        assert_eq!(account.color.as_deref(), Some("#fb4c2f"));
        account.set_color(Some("#123456"));
        assert_eq!(account.color, None, "not one of the palette");
        account.set_color(Some("red"));
        assert_eq!(account.color, None);
        account.set_color(Some("#4a86e8"));
        account.set_color(None);
        assert_eq!(account.color, None);
    }

    #[test]
    fn the_zoom_is_always_one_of_the_steps() {
        let with = |percent| Settings {
            interface_zoom: percent,
            ..Settings::default()
        };
        assert_eq!(Settings::default().zoom(), 1.);
        assert_eq!(with(125).zoom(), 1.25);
        assert_eq!(with(150).zoom(), 1.5);
        assert_eq!(with(175).zoom(), 1.75);
        assert_eq!(with(90).zoom(), 0.9);
        // Saved by hand, or by a later version with other steps: the nearest one.
        assert_eq!(with(300).zoom(), 1.75);
        assert_eq!(with(140).zoom(), 1.5);
        assert_eq!(with(0).zoom(), 0.9);
        assert_eq!(with(104).zoom(), 1.);
        // A settings file from before the option opens at full size.
        let old: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(old.zoom(), 1.);
    }

    #[test]
    fn the_reading_choices_for_settings_kept_before_them() {
        // Oldest first, and the subject on its own line.
        let old: Settings = serde_json::from_str(r#"{"list_width":500}"#).unwrap();
        assert!(!old.newest_first);
        assert!(old.subject_own_line);
        let set = Settings {
            newest_first: true,
            subject_own_line: false,
            ..Settings::default()
        };
        let back: Settings = serde_json::from_str(&serde_json::to_string(&set).unwrap()).unwrap();
        assert!(back.newest_first && !back.subject_own_line);
    }

    #[test]
    fn conversations_stay_on_for_settings_kept_before_the_choice() {
        let old: Settings = serde_json::from_str(r#"{"list_width":500}"#).unwrap();
        assert!(old.conversations);
        let set = Settings {
            conversations: false,
            ..Settings::default()
        };
        let back: Settings = serde_json::from_str(&serde_json::to_string(&set).unwrap()).unwrap();
        assert!(!back.conversations);
        assert!(Settings::default().conversations);
    }

    #[test]
    fn deduplication_defaults_and_round_trips() {
        let old: Settings = serde_json::from_str(r#"{"list_width":500}"#).unwrap();
        assert!(old.deduplicate_mail);
        assert_eq!(old.duplicate_unread, DuplicateUnread::AnyUnread);
        assert!(Settings::default().deduplicate_mail);
        assert_eq!(
            Settings::default().duplicate_unread,
            DuplicateUnread::AnyUnread
        );
        for mode in [DuplicateUnread::AnyUnread, DuplicateUnread::AnyRead] {
            let set = Settings {
                deduplicate_mail: false,
                duplicate_unread: mode,
                ..Settings::default()
            };
            let json = serde_json::to_string(&set).unwrap();
            let back: Settings = serde_json::from_str(&json).unwrap();
            assert!(!back.deduplicate_mail);
            assert_eq!(back.duplicate_unread, mode);
        }
        assert_eq!(
            serde_json::to_string(&DuplicateUnread::AnyUnread).unwrap(),
            "\"anyunread\""
        );
        assert_eq!(
            serde_json::to_string(&DuplicateUnread::AnyRead).unwrap(),
            "\"anyread\""
        );
    }

    #[test]
    fn text_sizes_grow_in_order_and_are_saved_by_name() {
        for pair in TextSize::ALL.windows(2) {
            assert!(pair[0].metrics().0 < pair[1].metrics().0);
            assert!(pair[0].metrics().1 < pair[1].metrics().1);
        }
        assert_eq!(
            serde_json::to_string(&TextSize::ExtraLarge).unwrap(),
            "\"extralarge\""
        );
        let large: TextSize = serde_json::from_str("\"large\"").unwrap();
        assert_eq!(large, TextSize::Large);
        assert_eq!(
            serde_json::to_string(&TextSize::Largest).unwrap(),
            "\"largest\""
        );
    }

    #[test]
    fn text_sizes_step_and_stop_at_either_end() {
        assert_eq!(TextSize::Default.step(1), TextSize::Medium);
        assert_eq!(TextSize::Default.step(-1), TextSize::Small);
        assert_eq!(TextSize::Small.step(-1), TextSize::Small);
        assert_eq!(TextSize::Largest.step(1), TextSize::Largest);
        assert_eq!(TextSize::Large.step(3), TextSize::Largest);
        for (i, size) in TextSize::ALL.iter().enumerate() {
            assert_eq!(size.index(), i);
        }
    }
    use std::sync::mpsc;

    /// What a test writer saw, and a gate that holds up the first write.
    struct Probe {
        seen: Mutex<Vec<u32>>,
        entered: Mutex<Option<mpsc::Sender<()>>>,
        gate: Mutex<Option<mpsc::Receiver<()>>>,
    }

    fn probe_write(value: &(u32, Arc<Probe>)) -> Result<()> {
        if let Some(entered) = value.1.entered.lock().unwrap().take() {
            entered.send(()).unwrap();
            let gate = value.1.gate.lock().unwrap().take().unwrap();
            gate.recv().ok();
        }
        value.1.seen.lock().unwrap().push(value.0);
        Ok(())
    }

    #[test]
    fn changes_made_while_one_is_written_are_written_as_the_newest_only() {
        let (entered, has_entered) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let probe = Arc::new(Probe {
            seen: Mutex::new(Vec::new()),
            entered: Mutex::new(Some(entered)),
            gate: Mutex::new(Some(gate)),
        });
        let latest = Latest::new(probe_write);
        latest.put((1, probe.clone()));
        has_entered.recv().unwrap();
        for n in 2..=4 {
            latest.put((n, probe.clone()));
        }
        assert!(
            !latest.flush(Instant::now()),
            "the first is still being written"
        );
        release.send(()).unwrap();
        assert!(latest.flush(Instant::now() + Duration::from_secs(30)));
        assert_eq!(*probe.seen.lock().unwrap(), [1, 4]);
    }

    #[test]
    fn flushing_waits_for_the_last_change() {
        let probe = Arc::new(Probe {
            seen: Mutex::new(Vec::new()),
            entered: Mutex::new(None),
            gate: Mutex::new(None),
        });
        let latest = Latest::new(probe_write);
        for n in 1..=50 {
            latest.put((n, probe.clone()));
            if n % 10 == 0 {
                assert!(latest.flush(Instant::now() + Duration::from_secs(30)));
                assert_eq!(probe.seen.lock().unwrap().last(), Some(&n));
            }
        }
    }

    #[test]
    fn settings_are_moved_into_place_whole_and_private() {
        let dir = std::env::temp_dir().join(format!("nimbra-settings-{}", std::process::id()));
        let path = dir.join("settings.json");
        write_atomically(&path, b"{\"signature\":\"one\"}").unwrap();
        write_atomically(&path, b"{\"signature\":\"two\"}").unwrap();
        let back: Settings = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(back.signature, "two");
        assert!(!path.with_extension("json.partial").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_fields_take_their_defaults() {
        let settings: Settings = serde_json::from_str(r#"{"signature":"Luan"}"#).unwrap();
        assert_eq!(settings.signature, "Luan");
        assert!(settings.notifications && settings.original_view);
        // Settings saved before the reader could leave images out keep showing them.
        assert!(settings.reader_images);
        // Space moves on to the next unread conversation only when asked to.
        assert!(!settings.space_next_unread);
        // Attachments show under a message's text until asked to show above it.
        assert!(!settings.attachments_above);
        // The composer opens in the main window until asked to open in its own.
        assert!(!settings.compose_in_window);
        // The sidebar starts docked until it has been put in auto-hide.
        assert!(!settings.sidebar_auto_hide);
        let hidden: Settings = serde_json::from_str(r#"{"sidebar_auto_hide":true}"#).unwrap();
        assert!(hidden.sidebar_auto_hide);
        // On for settings saved before it existed; turning it off sticks.
        assert!(settings.dark_emails);
        let off: Settings = serde_json::from_str(r#"{"dark_emails":false}"#).unwrap();
        assert!(!off.dark_emails);
        assert_eq!(settings.theme, ThemeChoice::System);
        assert_eq!(settings.theme_colors, ThemeColors::Nimbra);
        let nord: Settings = serde_json::from_str(r#"{"theme_colors":"nord"}"#).unwrap();
        assert_eq!(nord.theme_colors, ThemeColors::Nord);
        let newer: Settings = serde_json::from_str(r#"{"theme_colors":"later"}"#).unwrap();
        assert_eq!(newer.theme_colors, ThemeColors::Nimbra);
        let own: Settings = serde_json::from_str(
            r##"{"theme_colors":"custom","custom_colors":{"dark":{"accent":"#ff0000"}}}"##,
        )
        .unwrap();
        assert_eq!(own.theme_colors, ThemeColors::Custom);
        let custom = own.custom_colors.unwrap();
        assert_eq!(custom.dark.accent, "#ff0000");
        assert_eq!(custom.light, CustomPalette::default());
        assert_eq!(settings.default_account, None);
    }

    fn two() -> Settings {
        Settings {
            accounts: vec![
                AccountRef {
                    space: None,
                    shared_mailboxes: Vec::new(),
                    mailboxes: Default::default(),
                    nickname: String::new(),
                    color: None,
                    id: String::new(),
                    email: "a@example.com".into(),
                    name: String::new(),
                    servers: None,
                    oauth: None,
                    aliases: Vec::new(),
                    jmap: None,
                    own: Default::default(),
                },
                AccountRef {
                    space: None,
                    shared_mailboxes: Vec::new(),
                    mailboxes: Default::default(),
                    nickname: String::new(),
                    color: None,
                    id: "bbbbbbbbbbbb".into(),
                    email: "b@example.com".into(),
                    name: String::new(),
                    servers: None,
                    oauth: None,
                    aliases: Vec::new(),
                    jmap: None,
                    own: Default::default(),
                },
            ],
            ..Settings::default()
        }
    }

    #[test]
    fn the_default_account_is_the_chosen_one_or_else_the_first() {
        let mut settings = two();
        // Never chosen: the first, whose id is "".
        assert_eq!(settings.default_account(), Some(""));
        assert_eq!(settings.default_email(), Some("a@example.com"));
        settings.default_account = Some("bbbbbbbbbbbb".into());
        assert_eq!(settings.default_account(), Some("bbbbbbbbbbbb"));
        assert_eq!(settings.default_email(), Some("b@example.com"));
        // Chosen and then signed out: the first again.
        settings.accounts.pop();
        assert_eq!(settings.default_account(), Some(""));
        // Choosing the first one is kept as such ("" is an id, not "none").
        settings.default_account = Some(String::new());
        assert_eq!(settings.default_account(), Some(""));
        settings.accounts.clear();
        assert_eq!(settings.default_account(), None);
        // Saved and read back.
        let mut chosen = two();
        chosen.default_account = Some("bbbbbbbbbbbb".into());
        let back: Settings = serde_json::from_slice(&serde_json::to_vec(&chosen).unwrap()).unwrap();
        assert_eq!(back.default_account(), Some("bbbbbbbbbbbb"));
    }

    #[test]
    fn the_old_signature_becomes_each_accounts_first() {
        let mut settings: Settings =
            serde_json::from_str(r#"{"signature":"Luan <UX>\n\nNimbra"}"#).unwrap();
        // Nothing to give it to yet: kept for later.
        settings.migrate();
        assert!(settings.signatures.is_empty());
        assert_eq!(settings.signature, "Luan <UX>\n\nNimbra");
        settings.accounts = two().accounts;
        settings.migrate();
        assert_eq!(settings.signatures.len(), 2);
        assert!(settings.signature.is_empty());
        for (signature, account) in settings.signatures.iter().zip(["", "bbbbbbbbbbbb"]) {
            assert_eq!(signature.account, account);
            assert_eq!(signature.name, "Signature");
            assert_eq!(
                signature.html,
                "<div>Luan &lt;UX&gt;</div><div><br></div><div>Nimbra</div>"
            );
            assert_eq!(
                settings.default_signature(account).map(|s| &s.id),
                Some(&signature.id)
            );
        }
        assert_ne!(settings.signatures[0].id, settings.signatures[1].id);
        // Once only: deleting them all does not bring it back.
        let before = settings.clone();
        settings.migrate();
        assert_eq!(settings, before);
        for id in before.signatures.iter().map(|s| s.id.clone()) {
            settings.delete_signature(&id);
        }
        settings.migrate();
        assert!(settings.signatures.is_empty());
        // Saved and read back.
        let back: Settings = serde_json::from_slice(&serde_json::to_vec(&before).unwrap()).unwrap();
        assert_eq!(back, before);
    }

    #[test]
    fn a_new_account_starts_with_sent_with_nimbra_unless_it_has_a_signature() {
        let mut settings = two();
        settings.add_sent_with_signature("", "Sent with Nimbra");
        let first = settings.default_signature("").unwrap();
        assert_eq!(
            first.html,
            r#"Sent with <a href="https://nimbra.me/?ref=signature">Nimbra</a>"#
        );
        // Deleted: adding again for another account never puts it back on this one.
        let id = first.id.clone();
        settings.delete_signature(&id);
        settings.add_sent_with_signature("bbbbbbbbbbbb", "Gesendet mit Nimbra");
        assert!(settings.default_signature("").is_none());
        assert!(
            settings
                .default_signature("bbbbbbbbbbbb")
                .unwrap()
                .html
                .starts_with("Gesendet mit <a href=")
        );
        // An account that already has one (here a shared one) keeps it.
        let mut settings = two();
        let shared = settings.add_signature("").unwrap();
        settings.set_signature_shared(&shared, true, "");
        settings.add_sent_with_signature("bbbbbbbbbbbb", "Sent with Nimbra");
        assert_eq!(settings.signatures_of("bbbbbbbbbbbb").count(), 1);
    }

    #[test]
    fn a_default_signature_is_the_chosen_one_the_first_or_none() {
        let mut settings = two();
        assert!(settings.default_signature("").is_none());
        let first = settings.add_signature("").unwrap();
        let second = settings.add_signature("").unwrap();
        let other = settings.add_signature("bbbbbbbbbbbb").unwrap();
        assert_eq!(settings.signature(&second).unwrap().name, "Signature 2");
        assert_eq!(settings.signature(&other).unwrap().name, "Signature");
        // None chosen: the first.
        assert_eq!(settings.default_signature("").unwrap().id, first);
        settings.set_default_signature("", Some(&second));
        assert_eq!(settings.default_signature("").unwrap().id, second);
        // Another account's signature is never this one's default.
        settings.set_default_signature("", Some(&other));
        assert_eq!(settings.default_signature("").unwrap().id, first);
        // None, on purpose.
        settings.set_default_signature("", None);
        assert!(settings.default_signature("").is_none());
        // The default deleted: the first again.
        settings.set_default_signature("", Some(&second));
        settings.delete_signature(&second);
        assert_eq!(settings.default_signature("").unwrap().id, first);
        assert_eq!(settings.signatures_of("").count(), 1);
        settings.forget_signatures("bbbbbbbbbbbb");
        assert!(settings.default_signature("bbbbbbbbbbbb").is_none());
        while settings.add_signature("").is_some() {}
        assert_eq!(settings.signatures_of("").count(), SIGNATURES_PER_ACCOUNT);
    }

    #[test]
    fn a_shared_signature_is_every_accounts_until_unshared() {
        let mut settings = two();
        let work = "bbbbbbbbbbbb";
        let shared = settings.add_signature("").unwrap();
        let own = settings.add_signature(work).unwrap();
        settings.set_signature_shared(&shared, true, "");
        // In both accounts, after the other's own.
        let ids =
            |s: &Settings, a: &str| s.signatures_of(a).map(|s| s.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&settings, ""), std::slice::from_ref(&shared));
        assert_eq!(ids(&settings, work), [shared.clone(), own.clone()]);
        // It can be the other account's default.
        settings.set_default_signature(work, Some(&shared));
        assert_eq!(settings.default_signature(work).unwrap().id, shared);
        // Removing the account it was made in keeps it for the others.
        let mut removed = settings.clone();
        removed.forget_signatures("");
        assert_eq!(ids(&removed, work), [shared.clone(), own.clone()]);
        // Unshared from the work account: that account keeps it, the first one loses it.
        settings.set_signature_shared(&shared, false, work);
        assert_eq!(ids(&settings, ""), Vec::<String>::new());
        assert_eq!(ids(&settings, work), [shared.clone(), own.clone()]);
        assert_eq!(settings.default_signature(work).unwrap().id, shared);
        // Kept settings from before have no flag: not shared.
        let old: Signature =
            serde_json::from_str(r#"{"id":"a","account":"","name":"S","html":""}"#).unwrap();
        assert!(!old.shared);
    }

    #[test]
    fn an_account_says_how_it_signs_in_only_when_it_is_not_a_password() {
        let mut settings = two();
        let plain = serde_json::to_string(&settings).unwrap();
        assert!(!plain.contains("oauth"));
        settings.accounts[1].oauth = Some("microsoft".into());
        let back: Settings =
            serde_json::from_slice(&serde_json::to_vec(&settings).unwrap()).unwrap();
        assert_eq!(back.accounts[1].oauth.as_deref(), Some("microsoft"));
        assert_eq!(back.accounts[0].oauth, None);
    }

    fn alias(address: &str, name: &str, source: AliasSource) -> Alias {
        Alias {
            address: address.into(),
            name: name.into(),
            source,
            ..Alias::default()
        }
    }

    fn gmail_account() -> AccountRef {
        AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id: "g".into(),
            email: "luan@gmail.com".into(),
            name: String::new(),
            servers: None,
            oauth: None,
            aliases: Vec::new(),
            jmap: None,
            own: Default::default(),
        }
    }

    fn microsoft_account() -> AccountRef {
        AccountRef {
            email: "me@contoso.com".into(),
            servers: Some(crate::microsoft::servers("me@contoso.com")),
            oauth: Some(crate::microsoft::PROVIDER.into()),
            id: "a1".into(),
            ..gmail_account()
        }
    }

    #[test]
    fn settings_kept_before_shared_mailboxes_load_and_keep_none() {
        // As an older version wrote it: no `shared_mailboxes`, which is not written when
        // there are none.
        let mut value = serde_json::to_value(microsoft_account()).unwrap();
        assert!(value.get("shared_mailboxes").is_none());
        value.as_object_mut().unwrap().remove("shared_mailboxes");
        let old = format!(r#"{{"accounts":[{value}]}}"#);
        let old = old.as_str();
        let settings: Settings = serde_json::from_str(old).unwrap();
        let account = &settings.accounts[0];
        assert_eq!(account.kind(), crate::accounts::Kind::Microsoft);
        assert!(account.shared_mailboxes.is_empty());
        // None is not written, as before; some are, and read back.
        let written = serde_json::to_string(account).unwrap();
        assert!(!written.contains("shared_mailboxes"), "{written}");
        let mut account = account.clone();
        account.add_shared_mailbox("support@contoso.com").unwrap();
        let back: AccountRef =
            serde_json::from_str(&serde_json::to_string(&account).unwrap()).unwrap();
        assert_eq!(back.shared_mailboxes, account.shared_mailboxes);
    }

    #[test]
    fn a_shared_mailbox_is_another_address_added_once_to_a_microsoft_account() {
        let mut account = microsoft_account();
        account.add_alias("sales@contoso.com", "").unwrap();
        let added = account
            .add_shared_mailbox(" support@contoso.com ")
            .unwrap()
            .clone();
        assert_eq!(added.address, "support@contoso.com");
        assert!(crate::mail::is_account_id(&added.id) && added.id.len() == 12);
        assert_ne!(added.id, account.id);
        for (address, why) in [
            ("not an address", SharedMailboxRefused::NotAnAddress),
            ("", SharedMailboxRefused::NotAnAddress),
            ("ME@contoso.com", SharedMailboxRefused::OwnAddress),
            ("sales@contoso.com", SharedMailboxRefused::OwnAddress),
            ("Support@Contoso.com", SharedMailboxRefused::AlreadyThere),
        ] {
            assert_eq!(
                account.add_shared_mailbox(address).err(),
                Some(why),
                "{address}"
            );
        }
        let second = account
            .add_shared_mailbox("billing@contoso.com")
            .unwrap()
            .id
            .clone();
        assert_ne!(second, added.id);
        assert_eq!(
            account
                .shared_mailbox("BILLING@contoso.com")
                .map(|m| m.id.as_str()),
            Some(second.as_str())
        );
        // Only so many: each is a connection of its own.
        for n in account.shared_mailboxes.len()..MOST_SHARED_MAILBOXES {
            account
                .add_shared_mailbox(&format!("team{n}@contoso.com"))
                .unwrap();
        }
        assert_eq!(
            account.add_shared_mailbox("one-more@contoso.com").err(),
            Some(SharedMailboxRefused::TooMany)
        );
        // Microsoft accounts alone.
        assert_eq!(
            gmail_account()
                .add_shared_mailbox("support@contoso.com")
                .err(),
            Some(SharedMailboxRefused::NotMicrosoft)
        );
        assert!(account.remove_shared_mailbox(" SUPPORT@contoso.com"));
        assert!(!account.remove_shared_mailbox("support@contoso.com"));
        assert!(account.shared_mailbox("support@contoso.com").is_none());
        assert!(account.shared_mailbox("billing@contoso.com").is_some());
        for why in [
            SharedMailboxRefused::NotAnAddress,
            SharedMailboxRefused::OwnAddress,
            SharedMailboxRefused::AlreadyThere,
            SharedMailboxRefused::NotMicrosoft,
            SharedMailboxRefused::TooMany,
            SharedMailboxRefused::NoId,
        ] {
            assert!(!why.to_string().contains('\u{2014}'));
        }
    }

    #[test]
    fn gmail_send_as_settings_are_kept_with_its_aliases() {
        let mut account = gmail_account();
        let listed = [
            Alias {
                relay: "smtp.work.example".into(),
                reply_to: " team@work.example ".into(),
                gmail_default: true,
                gmail_signature: "<div>Best</div>".into(),
                ..alias("luan@work.example", "Luan", AliasSource::Gmail)
            },
            Alias {
                // Not an address, or the alias itself: no Reply-To.
                reply_to: "nobody".into(),
                ..alias("me@other.example", "", AliasSource::Gmail)
            },
            Alias {
                reply_to: "ME@other2.example".into(),
                ..alias("me@other2.example", "", AliasSource::Gmail)
            },
        ];
        assert!(account.set_gmail_aliases(&listed));
        let work = account.alias("luan@work.example").unwrap();
        assert_eq!(work.relay, "smtp.work.example");
        assert_eq!(work.reply_to, "team@work.example");
        assert!(work.gmail_default);
        assert_eq!(work.gmail_signature, "<div>Best</div>");
        assert_eq!(account.alias("me@other.example").unwrap().reply_to, "");
        assert_eq!(account.alias("me@other2.example").unwrap().reply_to, "");
        // The same list again changes nothing; a new reply-to does.
        assert!(!account.set_gmail_aliases(&listed));
        let mut moved = listed.clone();
        moved[0].reply_to = "else@work.example".into();
        assert!(account.set_gmail_aliases(&moved));
        // Kept, and read back; an alias without them writes none of them.
        let json = serde_json::to_string(&account).unwrap();
        assert!(json.contains("\"relay\":\"smtp.work.example\""));
        assert_eq!(json.matches("\"relay\"").count(), 1);
        let back: AccountRef = serde_json::from_str(&json).unwrap();
        assert_eq!(back.aliases, account.aliases);
    }

    #[test]
    fn what_gmail_keeps_for_the_accounts_own_address_is_kept_apart() {
        let mut account = gmail_account();
        let listed = [
            Alias {
                reply_to: "desk@example.com".into(),
                gmail_signature: "<b>Luan</b>".into(),
                ..alias("Luan@Gmail.com", "", AliasSource::Gmail)
            },
            alias("a@example.com", "", AliasSource::Gmail),
        ];
        assert!(account.set_gmail_aliases(&listed));
        assert_eq!(account.aliases.len(), 1);
        assert_eq!(account.own.reply_to, "desk@example.com");
        assert_eq!(account.own.gmail_signature, "<b>Luan</b>");
        // Replies to its own address go there, whether From names it or not.
        assert_eq!(account.reply_to(None).unwrap().address, "desk@example.com");
        let own = crate::mail::Person {
            name: "Luan".into(),
            address: "luan@gmail.com".into(),
        };
        assert_eq!(
            account.reply_to(Some(&own)).unwrap().address,
            "desk@example.com"
        );
        assert!(!account.set_gmail_aliases(&listed));
        // Gone from Gmail: gone here. A JMAP listing leaves it alone.
        assert!(account.set_gmail_aliases(&listed[1..]));
        assert!(account.own.is_empty());
        account.own.reply_to = "desk@example.com".into();
        account.set_listed_aliases(&listed, AliasSource::Jmap);
        assert_eq!(account.own.reply_to, "desk@example.com");
        // Kept, and read back; none written when empty.
        let back: AccountRef =
            serde_json::from_str(&serde_json::to_string(&account).unwrap()).unwrap();
        assert_eq!(back.own, account.own);
        assert!(
            !serde_json::to_string(&gmail_account())
                .unwrap()
                .contains("\"own\"")
        );
    }

    #[test]
    fn importing_the_own_addresses_gmail_signature_makes_it_the_default() {
        let mut settings = Settings::default();
        settings.accounts.push(gmail_account());
        settings.add_signature("g").unwrap();
        let id = settings
            .import_gmail_signature("g", "LUAN@gmail.com", "<b>Luan</b>")
            .unwrap();
        assert_eq!(settings.default_signature("g").map(|s| &s.id), Some(&id));
        assert_eq!(settings.alias_signature_choice("g", "luan@gmail.com"), None);
    }

    #[test]
    fn a_new_message_starts_from_gmails_default_and_replies_go_to_its_reply_to() {
        let mut account = gmail_account();
        assert_eq!(account.default_from(), None);
        account.set_gmail_aliases(&[
            alias("a@example.com", "", AliasSource::Gmail),
            Alias {
                gmail_default: true,
                reply_to: "team@example.com".into(),
                ..alias("b@example.com", "Bee", AliasSource::Gmail)
            },
        ]);
        let from = account.default_from().unwrap();
        assert_eq!(
            (from.name.as_str(), from.address.as_str()),
            ("Bee", "b@example.com")
        );
        assert_eq!(
            account.reply_to(Some(&from)).unwrap().address,
            "team@example.com"
        );
        let a = crate::mail::Person {
            name: String::new(),
            address: "A@example.com".into(),
        };
        assert_eq!(account.reply_to(Some(&a)), None);
        assert_eq!(account.reply_to(None), None);
    }

    #[test]
    fn only_gmail_aliases_it_sends_itself_for_another_domain_are_unaligned() {
        let account = gmail_account();
        let other = alias("me@example.pl", "", AliasSource::Gmail);
        assert!(account.sent_unaligned(&other));
        let relayed = Alias {
            relay: "smtp.example.pl".into(),
            ..other.clone()
        };
        assert!(!account.sent_unaligned(&relayed));
        assert!(!account.sent_unaligned(&alias("me@example.pl", "", AliasSource::Typed)));
        let workspace = AccountRef {
            email: "luan@company.com".into(),
            ..gmail_account()
        };
        assert!(!workspace.sent_unaligned(&alias("sales@Company.com", "", AliasSource::Gmail)));
        assert!(workspace.sent_unaligned(&alias("sales@company.org", "", AliasSource::Gmail)));
    }

    #[test]
    fn an_alias_starts_with_its_own_signature_else_its_accounts() {
        let mut settings = Settings::default();
        let first = settings.add_signature("g").unwrap();
        let second = settings.add_signature("g").unwrap();
        let other = settings.add_signature("o").unwrap();
        let id = |s: Option<&Signature>| s.map(|s| s.id.clone());
        // Following the account.
        assert_eq!(
            id(settings.default_signature_from("g", Some("a@x.co"))),
            Some(first.clone())
        );
        assert_eq!(
            id(settings.default_signature_from("g", None)),
            Some(first.clone())
        );
        // Its own, in any case.
        settings.set_alias_signature("g", "A@x.co", Some(Some(&second)));
        assert_eq!(
            id(settings.default_signature_from("g", Some("a@X.co"))),
            Some(second.clone())
        );
        assert_eq!(
            id(settings.default_signature_from("g", None)),
            Some(first.clone())
        );
        // None.
        settings.set_alias_signature("g", "a@x.co", Some(None));
        assert_eq!(settings.default_signature_from("g", Some("a@x.co")), None);
        // Another account's: the account's default instead.
        settings.set_alias_signature("g", "a@x.co", Some(Some(&other)));
        assert_eq!(
            id(settings.default_signature_from("g", Some("a@x.co"))),
            Some(first.clone())
        );
        // Deleting the chosen one makes it follow the account again.
        settings.set_alias_signature("g", "a@x.co", Some(Some(&second)));
        settings.delete_signature(&second);
        assert_eq!(settings.alias_signature_choice("g", "a@x.co"), None);
        assert!(settings.alias_signature.is_empty());
        // Back to the account's, and forgotten with the account.
        settings.set_alias_signature("g", "a@x.co", Some(None));
        settings.set_alias_signature("g", "a@x.co", None);
        assert!(settings.alias_signature.is_empty());
        settings.set_alias_signature("g", "a@x.co", Some(None));
        settings.forget_signatures("g");
        assert!(settings.alias_signature.is_empty());
    }

    #[test]
    fn unsharing_a_signature_takes_it_from_the_other_accounts_aliases() {
        let mut settings = Settings::default();
        let shared = settings.add_signature("g").unwrap();
        settings.set_signature_shared(&shared, true, "g");
        settings.set_alias_signature("g", "a@x.co", Some(Some(&shared)));
        settings.set_alias_signature("o", "b@x.co", Some(Some(&shared)));
        settings.set_signature_shared(&shared, false, "g");
        assert_eq!(
            settings.alias_signature_choice("g", "a@x.co"),
            Some(AliasSignature::Own(&shared))
        );
        assert_eq!(settings.alias_signature_choice("o", "b@x.co"), None);
        assert!(!settings.alias_signature.contains_key("o"));
    }

    #[test]
    fn a_gmail_signature_is_imported_as_the_aliases_own() {
        let mut settings = Settings::default();
        let html = "<div>Best,<script>x()</script> Bee</div>";
        assert!(!settings.has_signature_html("g", html));
        let id = settings
            .import_gmail_signature("g", "b@example.com", html)
            .unwrap();
        let signature = settings.signature(&id).unwrap();
        assert_eq!(signature.name, "b@example.com");
        assert!(signature.html.contains("Bee") && !signature.html.contains("script"));
        assert!(settings.has_signature_html("g", html));
        assert!(!settings.has_signature_html("o", html));
        assert_eq!(
            settings
                .default_signature_from("g", Some("b@example.com"))
                .map(|s| &s.id),
            Some(&id)
        );
        assert_eq!(
            settings.import_gmail_signature("g", "b@example.com", "  "),
            None
        );
    }

    #[test]
    fn the_badge_counts_the_inboxes_unless_every_folder_was_chosen() {
        let old: Settings = serde_json::from_str(r#"{"dock_badge":true}"#).unwrap();
        assert_eq!(old.badge_count, BadgeCount::Inbox);
        assert_eq!(old.notify_about, NotifyAbout::Inbox);
        let every: Settings = serde_json::from_str(r#"{"notify_about":"allfolders"}"#).unwrap();
        assert_eq!(every.notify_about, NotifyAbout::AllFolders);
        let settings = Settings {
            badge_count: BadgeCount::AllFolders,
            ..Settings::default()
        };
        let saved = serde_json::to_string(&settings).unwrap();
        assert!(saved.contains(r#""badge_count":"allfolders""#));
        let back: Settings = serde_json::from_str(&saved).unwrap();
        assert_eq!(back.badge_count, BadgeCount::AllFolders);
    }

    #[test]
    fn settings_kept_before_aliases_load_with_none_and_aliases_are_kept() {
        let old: Settings =
            serde_json::from_str(r#"{"accounts":[{"id":"","email":"a@example.com"}]}"#).unwrap();
        assert!(old.accounts[0].aliases.is_empty());
        let mut settings = two();
        let plain = serde_json::to_string(&settings).unwrap();
        assert!(!plain.contains("aliases"));
        settings.accounts[0]
            .add_alias("hello@example.com", "Luan at Work")
            .unwrap();
        settings.accounts[0].set_gmail_aliases(&[alias("g@example.com", "", AliasSource::Gmail)]);
        let saved = serde_json::to_string(&settings).unwrap();
        assert!(saved.contains(r#""source":"typed""#) && saved.contains(r#""source":"gmail""#));
        let back: Settings = serde_json::from_str(&saved).unwrap();
        assert_eq!(back, settings);
        assert_eq!(
            back.accounts[0].addresses(),
            ["a@example.com", "g@example.com", "hello@example.com"]
        );
    }

    #[test]
    fn the_account_name_goes_on_mail_from_its_own_address_except_on_gmail() {
        use crate::mail::Person;
        let person = |name: &str, address: &str| Person {
            name: name.into(),
            address: address.into(),
        };
        // Kept before there was a name: none, and none is written back.
        let old: Settings =
            serde_json::from_str(r#"{"accounts":[{"id":"","email":"a@example.com"}]}"#).unwrap();
        assert_eq!(old.accounts[0].name, "");
        assert!(!serde_json::to_string(&old).unwrap().contains("\"name\""));

        // A JMAP account (IMAP and Microsoft go the same way: all but Gmail).
        let mut imap = jmap("j");
        assert_eq!(imap.sent_from(None), None, "no name: the bare address");
        imap.set_name("  John \n Smith  ");
        assert_eq!(imap.name, "John Smith");
        assert_eq!(
            imap.sent_from(None),
            Some(person("John Smith", &imap.email))
        );
        // An alias keeps its own name.
        let alias = person("Sales", "sales@example.com");
        assert_eq!(imap.sent_from(Some(&alias)), Some(alias.clone()));
        let saved = serde_json::to_string(&imap).unwrap();
        assert_eq!(serde_json::from_str::<AccountRef>(&saved).unwrap(), imap);

        // Gmail puts its own name on: Nimbra's is not used.
        let mut gmail = imap.clone();
        gmail.jmap = None;
        gmail.servers = None;
        assert_eq!(gmail.sent_from(None), None);
        assert_eq!(gmail.sent_from(Some(&alias)), Some(alias));
    }

    #[test]
    fn a_typed_alias_must_be_a_new_plain_address() {
        let mut account = two().accounts.remove(0);
        assert_eq!(
            account.add_alias("  Hello@Example.com ", "  Luan \n Work "),
            Ok(())
        );
        assert_eq!(
            account.aliases,
            [alias("Hello@Example.com", "Luan Work", AliasSource::Typed)]
        );
        assert_eq!(
            account.add_alias("hello@example.COM", ""),
            Err(AliasRefused::AlreadyThere)
        );
        assert_eq!(
            account.add_alias("A@EXAMPLE.com", ""),
            Err(AliasRefused::OwnAddress)
        );
        for bad in [
            "",
            "hello",
            "Luan <x@example.com>",
            "a@b",
            "x@example.com\r\nBcc: y@z.co",
        ] {
            assert_eq!(
                account.add_alias(bad, ""),
                Err(AliasRefused::NotAnAddress),
                "{bad}"
            );
        }
        account
            .add_alias("two@example.com", "Line\r\nBreak")
            .unwrap();
        assert_eq!(account.aliases[1].name, "Line Break");
        assert!(account.owns("TWO@example.com") && account.owns("a@example.com"));
        assert!(!account.owns("") && !account.owns("three@example.com"));
        assert!(account.remove_alias("HELLO@example.com"));
        assert!(!account.remove_alias("hello@example.com"));
        assert_eq!(account.addresses(), ["a@example.com", "two@example.com"]);
    }

    #[test]
    fn gmail_aliases_are_replaced_and_typed_ones_kept() {
        let mut account = two().accounts.remove(0);
        account.add_alias("typed@example.com", "Typed").unwrap();
        account.add_alias("both@example.com", "Mine").unwrap();
        let listed = [
            alias("old@example.com", "Old", AliasSource::Gmail),
            alias("a@example.com", "Me", AliasSource::Gmail),
        ];
        assert!(account.set_gmail_aliases(&listed));
        assert!(
            !account.set_gmail_aliases(&listed),
            "the same list changes nothing"
        );
        assert_eq!(
            account.addresses(),
            [
                "a@example.com",
                "old@example.com",
                "typed@example.com",
                "both@example.com"
            ]
        );
        // Gmail now lists another, and one that was typed: that becomes Gmail's.
        assert!(account.set_gmail_aliases(&[
            alias("BOTH@example.com", "Gmail's", AliasSource::Gmail),
            alias("new@example.com", "", AliasSource::Gmail),
            alias("new@example.com", "again", AliasSource::Gmail),
            alias("not an address", "", AliasSource::Gmail),
        ]));
        assert_eq!(
            account.aliases,
            [
                alias("BOTH@example.com", "Gmail's", AliasSource::Gmail),
                alias("new@example.com", "", AliasSource::Gmail),
                alias("typed@example.com", "Typed", AliasSource::Typed),
            ]
        );
        // Gmail lists none: only the typed ones are left.
        assert!(account.set_gmail_aliases(&[]));
        assert_eq!(
            account.aliases,
            [alias("typed@example.com", "Typed", AliasSource::Typed)]
        );
    }

    fn jmap(id: &str) -> AccountRef {
        AccountRef {
            space: None,
            shared_mailboxes: Vec::new(),
            mailboxes: Default::default(),
            nickname: String::new(),
            color: None,
            id: id.into(),
            email: format!("{id}@fastmail.com"),
            name: String::new(),
            servers: None,
            oauth: None,
            aliases: Vec::new(),
            jmap: Some(crate::jmap::Server {
                session_url: "https://api.fastmail.com/jmap/session".into(),
                login: None,
                username: format!("{id}@fastmail.com"),
            }),
            own: Default::default(),
        }
    }

    #[test]
    fn jmap_accounts_are_kept_apart_where_an_older_app_does_not_look() {
        let mut settings = three();
        settings.accounts.insert(1, jmap("j1"));
        settings.accounts.push(jmap("j2"));
        let bytes = to_file(&settings).unwrap();
        // What an older app reads: the other accounts only, none of them taken for Gmail.
        let old: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let listed: Vec<&str> = old["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["id"].as_str().unwrap())
            .collect();
        assert_eq!(listed, ["a", "b", "c"]);
        assert!(
            old["accounts"]
                .as_array()
                .unwrap()
                .iter()
                .all(|a| a.get("jmap").is_none())
        );
        let older: Settings = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(order(&older), ["a", "b", "c"]);
        // This app reads them back in their places.
        let back = from_file(&bytes).unwrap();
        assert_eq!(order(&back), ["a", "j1", "b", "c", "j2"]);
        assert_eq!(back.accounts[1].kind(), crate::accounts::Kind::Jmap);
        assert_eq!(back.accounts[0].kind(), crate::accounts::Kind::Gmail);
    }

    #[test]
    fn settings_from_before_jmap_read_as_they_were() {
        let before = serde_json::to_vec(&three()).unwrap();
        let text = String::from_utf8(before.clone()).unwrap();
        assert!(!text.contains("jmap"), "{text}");
        let read = from_file(&before).unwrap();
        assert_eq!(order(&read), ["a", "b", "c"]);
        assert!(read.accounts.iter().all(|a| a.jmap.is_none()));
        // Saved again with none: nothing new in the file.
        let again = String::from_utf8(to_file(&read).unwrap()).unwrap();
        assert!(!again.contains("jmap_accounts\": [\n"), "{again}");
    }

    #[test]
    fn a_kept_apart_entry_that_is_not_jmap_or_a_second_copy_is_left_out() {
        let file = serde_json::json!({
            "accounts": [ { "id": "a", "email": "a@example.com" } ],
            "jmap_accounts": [
                { "at": 0, "account": { "id": "x", "email": "x@example.com" } },
                { "at": 9, "account": serde_json::to_value(jmap("j")).unwrap() },
                { "at": 0, "account": serde_json::to_value(jmap("a")).unwrap() },
            ],
        });
        let read = from_file(&serde_json::to_vec(&file).unwrap()).unwrap();
        assert_eq!(order(&read), ["a", "j"]);
        assert!(read.accounts[0].jmap.is_none());
    }

    #[test]
    fn senders_whose_images_always_load() {
        use crate::mail::Authenticity::{Fail, Pass, Unknown};
        let mut settings = Settings {
            load_images: false,
            ..Settings::default()
        };
        assert!(!settings.loads_images_from("news@shop.com", Pass));
        assert_eq!(
            settings
                .always_load_images("News@Shop.com", false)
                .as_deref(),
            Some("news@shop.com")
        );
        assert_eq!(
            settings
                .always_load_images("news@shop.com", false)
                .as_deref(),
            Some("news@shop.com")
        );
        assert_eq!(settings.images_from, ["news@shop.com"]);
        assert!(settings.loads_images_from("news@shop.com", Pass));
        assert!(!settings.loads_images_from("news@shop.com", Fail));
        // An address counts for mail that couldn't be checked too; a domain doesn't.
        assert!(settings.loads_images_from("news@shop.com", Unknown));
        assert!(!settings.loads_images_from("deals@shop.com", Pass));
        settings.always_load_images("x@work.org", true);
        assert!(settings.loads_images_from("anyone@work.org", Pass));
        assert!(!settings.loads_images_from("anyone@work.org", Unknown));
        settings.forget_images_from("WORK.org");
        assert_eq!(settings.images_from, ["news@shop.com"]);
        settings.always_load_images("x@shop.com", true);
        settings.stop_loading_images("news@shop.com");
        assert!(settings.images_from.is_empty());
        assert_eq!(settings.always_load_images("not an address", false), None);
        // Every message's images load while the setting is on.
        settings.load_images = true;
        assert!(settings.loads_images_from("a@b.com", Fail));
    }

    #[test]
    fn a_signatures_picture_kept_the_old_way_goes_into_its_text() {
        let id = "a".repeat(64);
        let inline = "b".repeat(64);
        let mut settings = Settings::default();
        settings.signatures.push(Signature {
            id: "s1".into(),
            account: String::new(),
            name: "Work".into(),
            html: format!("<div>Ana</div><div><img src=\"nimbra-sig:{inline}\"></div>"),
            shared: false,
            picture: Some(SignaturePicture {
                id: id.clone(),
                width: 200,
                height: 53,
                alt: "Logo".into(),
                placement: PicturePlacement::Beside,
                size: PictureSize::Medium,
            }),
        });
        // Both are in use, before and after: neither is forgotten at start.
        let before = settings.signatures[0].pictures();
        assert_eq!(before, vec![inline.clone(), id.clone()]);
        let sent_before = settings.signatures[0].full_html();
        settings.migrate();
        let signature = &settings.signatures[0];
        assert!(signature.picture.is_none());
        assert_eq!(signature.pictures(), vec![id.clone(), inline]);
        // Sent as it was laid out a moment ago, and kept as the text editor keeps it.
        assert_eq!(signature.full_html(), sent_before);
        assert_eq!(
            crate::signature::clean_simple(&signature.html),
            signature.html
        );
        assert!(
            signature.html.starts_with(&format!(
                "<table border=\"0\" cellpadding=\"0\" cellspacing=\"0\"><tbody><tr><td valign=\"middle\" style=\"padding-right:16px\"><img src=\"nimbra-sig:{id}\" alt=\"Logo\" width=\"200\" height=\"53\" style=\"vertical-align:middle\"></td><td valign=\"middle\"><div>Ana</div>"
            )),
            "{}",
            signature.html
        );
        // Done once.
        let migrated = signature.html.clone();
        settings.migrate();
        assert_eq!(settings.signatures[0].html, migrated);
    }

    #[test]
    fn a_folder_does_one_job_and_the_inbox_is_the_servers() {
        use crate::mail::Role;
        let mut chosen = Mailboxes::default();
        assert!(chosen.is_empty());
        chosen.set(Role::Archive, Some("fab"));
        chosen.set(Role::Trash, Some("fab"));
        assert_eq!(
            (chosen.get(Role::Archive), chosen.get(Role::Trash)),
            (None, Some("fab"))
        );
        chosen.set(Role::Inbox, Some("fcd"));
        assert_eq!(chosen.get(Role::Inbox), None);
        chosen.set(Role::Trash, Some(" "));
        assert!(chosen.is_empty());
        // Nothing chosen leaves nothing in the file.
        let account: AccountRef =
            serde_json::from_value(serde_json::json!({"id": "a", "email": "a@b.c"})).unwrap();
        assert!(
            !serde_json::to_string(&account)
                .unwrap()
                .contains("mailboxes")
        );
    }
}
