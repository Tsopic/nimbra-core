//! The values Swift sees: plain records and enums, converted from the core's own types.
//! Ids (accounts, threads, messages, drafts, labels) are the engine's or the provider's,
//! and only ever handed back to the engine they came from.

use nimbra_core::{
    accounts, avatars, discover, listing, mail, rich, scheduled, servers, settings, snooze,
};

// ------------------------------------------------------------------ setup

/// The OAuth clients the app was built with. Passed in, never built into the engine.
/// `google_client_secret` is for a desktop client only: an iOS client has none.
/// `push` (off by default) makes sign-ins also ask for what push needs: the Google
/// account's address (`userinfo.email`) and reading mail in Microsoft Graph (`Mail.Read`).
/// `inbox_categories` (off by default) says the app shows each account's inbox categories
/// (`Engine::inbox_categories`, `Mailbox::Priority` and `Mailbox::Other`): until it does, a
/// Gmail account has Gmail's own and no other account has any.
#[derive(uniffi::Record)]
pub struct EngineConfig {
    pub google_client_id: Option<String>,
    pub google_client_secret: Option<String>,
    pub microsoft_client_id: Option<String>,
    #[uniffi(default = false)]
    pub push: bool,
    #[uniffi(default = false)]
    pub inbox_categories: bool,
}

// ------------------------------------------------------------------ accounts

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AccountKind {
    Gmail,
    Microsoft,
    /// Its own IMAP and SMTP servers, with a password.
    Imap,
    /// A JMAP server (Fastmail's, say), with an API token (`add_jmap_account`).
    Jmap,
}

impl From<accounts::Kind> for AccountKind {
    fn from(kind: accounts::Kind) -> Self {
        match kind {
            accounts::Kind::Gmail => AccountKind::Gmail,
            accounts::Kind::Microsoft => AccountKind::Microsoft,
            accounts::Kind::Imap => AccountKind::Imap,
            accounts::Kind::Jmap => AccountKind::Jmap,
        }
    }
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct Account {
    pub id: String,
    pub email: String,
    pub kind: AccountKind,
    /// New messages are from it unless another is picked.
    pub is_default: bool,
    /// The other addresses it sends from, in the order they are offered: typed in
    /// (`add_alias`) or, for Gmail, its verified "Send mail as" ones (`refresh_aliases`).
    /// Its own address is never one of them.
    pub aliases: Vec<Alias>,
    /// A JMAP account on Fastmail's own server, so it can be named "Fastmail" (false for
    /// any other account).
    #[uniffi(default = false)]
    pub fastmail: bool,
    /// A JMAP account that signs in with its password (most servers other than Fastmail),
    /// not an API token: Sign in again asks for the password.
    #[uniffi(default = false)]
    pub jmap_password: bool,
    /// Where replies to mail from the account's own address go (Gmail's reply-to address
    /// for it, sent as Reply-To); empty for the address itself.
    #[uniffi(default = "")]
    pub reply_to: String,
    /// Gmail keeps a signature for the account's own address that is not one of its
    /// signatures yet (`import_gmail_signature` with the account's address).
    #[uniffi(default = false)]
    pub gmail_signature: bool,
    /// What the user calls the account ("Work"), shown instead of its address where
    /// accounts are listed; empty shows the address. Never sent: mail goes out with the
    /// account's name. Set with `set_account_nickname`.
    #[uniffi(default = "")]
    pub nickname: String,
    /// The account's colour (`#rrggbb`, one of `color_palette()`), which tints what is
    /// selected while it is shown; `None` for the app's own. Set with `set_account_color`.
    #[uniffi(default = None)]
    pub color: Option<String>,
    /// The id of the Space the account is in (`Engine::spaces`); empty when there are no
    /// Spaces. Set with `Engine::set_account_space`.
    #[uniffi(default = "")]
    pub space: String,
    /// Turned off (`Engine::turn_account_off`): kept with its sign-in, mail and settings,
    /// but not checked, listed, counted, notified about or sent from. Never the default.
    #[uniffi(default = false)]
    pub off: bool,
    /// Its new mail stays silent (`Engine::mute_account`), even in All inboxes, and its
    /// unread is left off the badge, as on the Mac.
    #[uniffi(default = false)]
    pub muted: bool,
    /// The addresses every message it sends gets as Bcc (Always Bcc,
    /// `Engine::set_always_bcc`): a new message from it starts with them in Bcc.
    #[uniffi(default = [])]
    pub always_bcc: Vec<String>,
    /// The Microsoft 365 shared mailboxes it opens (`Engine::add_shared_mailbox`), by
    /// address, in the order added. Empty for any other kind of account.
    #[uniffi(default = [])]
    pub shared_mailboxes: Vec<String>,
}

/// A named group of accounts the app shows one at a time (`Engine::spaces`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Space {
    /// Random, and never reused.
    pub id: String,
    /// One line, at most `space_name_chars()`.
    pub name: String,
    /// The app's name for its icon ("briefcase"), as the Mac names them; `None` (or one the
    /// app doesn't know) shows the name's first letter.
    pub icon: Option<String>,
    /// Its colour (`#rrggbb`, one of `color_palette()`); `None` for the app's own.
    pub color: Option<String>,
    /// Its accounts' new mail sends no notification and is left off the badge
    /// (`Engine::mute_space`).
    pub muted: bool,
    /// Its accounts' unread is left off the badge, though their new mail still notifies
    /// (`Engine::hide_space_from_badge`). A muted Space is off the badge anyway.
    #[uniffi(default = false)]
    pub hidden_from_badge: bool,
}

/// Another address an account sends from. Mail from it carries it (and its name) in From;
/// it starts with its own signature when one was chosen (`signature_for`), else its
/// account's default.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct Alias {
    pub address: String,
    /// The name it is sent with; empty for none.
    pub name: String,
    /// Listed by Gmail (replaced at every `refresh_aliases`, and offered to remove only
    /// there), rather than typed in.
    pub from_gmail: bool,
    /// One of a JMAP account's identities (replaced at every `refresh_aliases`, and made or
    /// removed at the provider), rather than typed in.
    #[uniffi(default = false)]
    pub from_server: bool,
    /// For a Gmail alias: the SMTP server Gmail hands its mail to. Empty when Gmail sends
    /// it itself.
    #[uniffi(default = "")]
    pub relay: String,
    /// Where replies to mail from it go (sent as Reply-To by `queue_send`, `schedule_send`
    /// and `save_draft`); empty for the alias itself.
    #[uniffi(default = "")]
    pub reply_to: String,
    /// Gmail starts new mail from it: a new message on its account starts from it.
    #[uniffi(default = false)]
    pub gmail_default: bool,
    /// Gmail keeps a signature for it that is not one of the account's signatures yet
    /// (`import_gmail_signature`).
    #[uniffi(default = false)]
    pub gmail_signature: bool,
    /// Gmail sends it itself for a domain that is not the account's: a recipient whose
    /// domain asks for DMARC may treat its mail as spam. Say so where it is listed.
    #[uniffi(default = false)]
    pub unaligned: bool,
}

impl Alias {
    pub(crate) fn of(
        settings: &nimbra_core::settings::Settings,
        account: &nimbra_core::settings::AccountRef,
        alias: &nimbra_core::settings::Alias,
    ) -> Self {
        Alias {
            address: alias.address.clone(),
            name: alias.name.clone(),
            from_gmail: alias.source == nimbra_core::settings::AliasSource::Gmail,
            from_server: alias.source == nimbra_core::settings::AliasSource::Jmap,
            relay: alias.relay.clone(),
            reply_to: alias.reply_to.clone(),
            gmail_default: alias.gmail_default,
            gmail_signature: !alias.gmail_signature.is_empty()
                && !settings.has_signature_html(&account.id, &alias.gmail_signature),
            unaligned: account.sent_unaligned(alias),
        }
    }
}

/// The signature chosen for an alias (`alias_signature`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AliasSignatureChoice {
    /// It starts with its account's default (`signature_id` is then `None`).
    pub follows_account: bool,
    /// Its own: this signature, or `None` for no signature.
    pub signature_id: Option<String>,
}

/// A sign-in started in the browser: open `url` in `ASWebAuthenticationSession`, then
/// hand the address it came back to to the matching `finish_*_sign_in` with `id`.
#[derive(uniffi::Record)]
pub struct SignInRequest {
    pub id: String,
    pub url: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ServerSecurity {
    Tls,
    StartTls,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct MailServer {
    pub host: String,
    pub port: u16,
    pub security: ServerSecurity,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct MailServers {
    /// The name to sign in with (often the address).
    pub username: String,
    pub imap: MailServer,
    pub smtp: MailServer,
}

/// What was found for an address.
#[derive(Clone, Debug, PartialEq, uniffi::Enum)]
pub enum Discovery {
    Servers {
        servers: MailServers,
    },
    /// A Google account (gmail.com, or a domain whose mail Google runs). Continue with
    /// Google is the way in; `servers` are Gmail's, for adding it with an app password.
    Google {
        servers: MailServers,
    },
    /// The provider only lets mail apps in through its own sign-in: "Microsoft" or another
    /// name.
    NeedsOAuth {
        provider: String,
    },
    /// Nothing answered: the servers have to be typed in.
    Unknown,
}

/// Where an address's JMAP session is (`discover_jmap`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct JmapDiscovery {
    /// The session URL to hand to `add_jmap_account`, HTTPS: where the redirects of the
    /// place that answered ended.
    pub session_url: String,
    /// It is Fastmail: its API tokens are made in Fastmail's settings (Privacy & Security,
    /// API tokens), with Email and Email submission access.
    pub fastmail: bool,
    /// The session's host (with its port, when not 443) when it is of another organisation
    /// than the address (`jmap_foreign_host`): only a DNS answer or a redirect named it,
    /// and either can be someone posing as the provider. The app shows this name and gets
    /// the user's agreement before it sends a password or token there. `None` for Fastmail
    /// and a server of the address's own organisation.
    #[uniffi(default = None)]
    pub foreign_host: Option<String>,
}

impl From<nimbra_core::jmap::Discovered> for JmapDiscovery {
    fn from(found: nimbra_core::jmap::Discovered) -> Self {
        JmapDiscovery {
            session_url: found.session_url,
            fastmail: found.fastmail,
            foreign_host: found.foreign,
        }
    }
}

// ------------------------------------------------------------------ mailboxes

/// Gmail's inbox categories, the Split Inbox; an account that is not Gmail's has the same
/// once it is sorted into them (`CategoryStyle::Categories`), but for Social. `Primary` is
/// People, `Updates` Notifications (Gmail's Updates, Forums and Social together) and
/// `Promotions` Newsletters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SplitCategory {
    Primary,
    Updates,
    Promotions,
    Social,
}

#[derive(Clone, Debug, PartialEq, uniffi::Enum)]
pub enum Mailbox {
    Inbox,
    Split {
        category: SplitCategory,
    },
    /// The inbox's important mail: people, and one-off system mail. With `Other`, an inbox
    /// divided in two (`CategoryStyle::ImportantOther`).
    Priority,
    /// The rest of an inbox divided in two: lists and newsletters.
    Other,
    Starred,
    Important,
    /// Put away until later (kept on the device, and Gmail's own snoozed threads).
    Snoozed,
    /// Put away until later unless someone replies (kept on the device).
    Reminders,
    Drafts,
    Sent,
    /// Archived ("Done"): everything not in the inbox, Sent, Drafts, Spam or Trash.
    Done,
    AllMail,
    Spam,
    Trash,
    /// One of the account's own labels (IMAP: a folder).
    Label {
        id: String,
    },
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct Label {
    pub id: String,
    pub name: String,
    /// Its colour (`#rrggbb`), as the Mac shows it: picked on this device, else as the
    /// server keeps it (Gmail's labels). `None` for none. Set with `set_label_color`.
    #[uniffi(default = None)]
    pub color: Option<String>,
    /// On Proton Mail Bridge, which of its places it is in: its folders or its labels.
    /// `name` is the whole one ("Folders/Work"); show it without Bridge's part ("Work").
    /// `None` on any other server.
    #[uniffi(default = None)]
    pub proton: Option<ProtonPlace>,
    /// The shared mailbox it is a folder of (a team's, another user's): list it under
    /// that mailbox, never among the account's own labels. `None` for the account's own.
    #[uniffi(default = None)]
    pub shared: Option<SharedPlace>,
    /// One of the server's own folders, listed like the user's but never renamed or
    /// deleted there (NetEase's Ads, Subscriptions and Virus folders): offer neither.
    #[uniffi(default = false)]
    pub fixed: bool,
    /// A tag the server keeps on each message (an IMAP keyword) rather than a folder: any
    /// number per message, and adding or removing it never moves the message. Only on an
    /// account that `keeps_tags`; made with `create_tag`.
    #[uniffi(default = false)]
    pub tag: bool,
}

/// A shared mailbox a label is a folder of (`mail::Shared`).
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct SharedPlace {
    /// Its id, the same for each of its folders: group them by it.
    pub group: String,
    /// Its name, as the apps show it.
    pub name: String,
    /// What the folder is for in it; `None` for its other folders. Its Drafts count every
    /// thread, as the account's own Drafts do.
    #[uniffi(default = None)]
    pub role: Option<SharedRole>,
}

/// What a shared mailbox's folder is for (`mail::Role`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SharedRole {
    Inbox,
    Sent,
    Drafts,
    Trash,
    Spam,
    Archive,
}

impl From<mail::Shared> for SharedPlace {
    fn from(shared: mail::Shared) -> Self {
        SharedPlace {
            group: shared.group,
            name: shared.name,
            role: shared.role.map(|role| match role {
                mail::Role::Inbox => SharedRole::Inbox,
                mail::Role::Sent => SharedRole::Sent,
                mail::Role::Drafts => SharedRole::Drafts,
                mail::Role::Trash => SharedRole::Trash,
                mail::Role::Spam => SharedRole::Spam,
                mail::Role::Archive => SharedRole::Archive,
            }),
        }
    }
}

/// Proton Mail Bridge's two places for the user's own (`mail::Proton`): its folders, a
/// message in one at most, and its labels, any number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ProtonPlace {
    Folders,
    Labels,
}

impl From<mail::Proton> for ProtonPlace {
    fn from(place: mail::Proton) -> Self {
        match place {
            mail::Proton::Folders => ProtonPlace::Folders,
            mail::Proton::Labels => ProtonPlace::Labels,
        }
    }
}

/// One colour an account or a label can be given (`color_palette`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PaletteColor {
    /// Its name in English, for accessibility ("Red").
    pub name: String,
    /// `#rrggbb`, in lower case.
    pub hex: String,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct LabelCount {
    pub label_id: String,
    pub unread: u32,
    pub total: u32,
}

/// One thread in a list: the row both apps keep (`listing::Row` in the engine).
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct ThreadRow {
    pub id: String,
    /// The account it is in, when the list mixes accounts (All inboxes).
    pub account_id: Option<String>,
    /// Who the row names: the latest message's sender, or in Sent and Drafts its first
    /// recipient.
    pub sender: String,
    /// The address of whoever `sender` names, for the avatar's tone and a quick reply
    /// before the thread is read. `None` when it has none that is an address, and for a
    /// row kept by 0.1.0 until its thread changes.
    pub sender_address: Option<String>,
    pub subject: String,
    pub snippet: String,
    pub timestamp_ms: i64,
    pub message_count: u32,
    pub unread: bool,
    pub starred: bool,
    /// Every label on any of its messages ("INBOX", "STARRED", label ids).
    pub labels: Vec<String>,
    /// Who wrote in it ("Ana, Ben · 3 messages"), once its messages are downloaded.
    pub participants: String,
    /// Its messages are on the device: `cached_thread` opens it at once, also offline.
    pub loaded: bool,
    /// The domain whose brand logo may stand for the sender (`Engine::brand_logo`): the
    /// latest message passed DMARC for it. `None` when unknown, and for a row kept before
    /// 0.1.3 until its thread changes.
    pub brand_domain: Option<String>,
    /// Whether the receiving server vouches for the sender, for `Engine::sender_picture`.
    /// `unknown` for a recipient's row (Sent, Drafts).
    pub authenticity: Authenticity,
    /// Whether any of its messages has files attached other than a calendar invitation
    /// (images shown in the body are not files either), for a paperclip on the row. `None`
    /// when not known: Gmail's rows do not say until `attachment_facts` is asked for them.
    pub has_attachments: Option<bool>,
    /// Whether any of its messages carries a calendar invitation (an `.ics` file, or a
    /// nameless `text/calendar` part as Outlook sends one), for a calendar on the row.
    /// `None` when not known, as `has_attachments` is.
    #[uniffi(default = None)]
    pub has_invite: Option<bool>,
    /// The latest message it shows was written but never sent (a draft in the
    /// conversation, by Nimbra or another app): "Draft" on the row, as the Mac shows it
    /// outside Drafts.
    #[uniffi(default = false)]
    pub draft: bool,
    /// Who the row can name (`ThreadRow::sender` stays the one name): its messages'
    /// senders, newest first, and the recipients of the latest message the account sent
    /// (else of the latest), for Sent and Drafts. Empty for a row kept before it was.
    #[uniffi(default = [])]
    pub senders: Vec<Person>,
    #[uniffi(default = [])]
    pub recipients: Vec<Person>,
    /// A message listed on its own (`Engine::messages_page`, conversations off): the
    /// provider's id of the message; its `id` is then the row's (`message_row_id`), which
    /// `apply` and the like take to change only that message. `None` for a conversation.
    #[uniffi(default = None)]
    pub message_key: Option<String>,
}

/// What `attachment_facts` found of one row: files other than an invitation
/// (`ThreadRow::has_attachments`) and an invitation (`ThreadRow::has_invite`), each `nil`
/// when not known.
#[derive(Clone, Copy, Debug, Default, PartialEq, uniffi::Record)]
pub struct AttachmentFacts {
    pub files: Option<bool>,
    pub invite: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct ThreadPage {
    /// `refresh_mailbox`: the whole list as kept, to show in place of the one shown.
    /// `load_more` and `search`: one page, to add after what is shown.
    pub threads: Vec<ThreadRow>,
    /// Where the page after these threads starts: hand it to `load_more` (or `search`);
    /// `None` at the end.
    pub next_page: Option<String>,
}

/// Where a mailbox goes in the list of mailboxes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MailboxSection {
    /// The Split Inbox: an account whose inbox has categories (Gmail's by default).
    Split,
    Mailboxes,
    /// The account's labels (IMAP: its folders).
    Labels,
}

/// A mailbox an account lists, in order.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct MailboxEntry {
    pub mailbox: Mailbox,
    pub section: MailboxSection,
    /// A label's name; `None` for the mailboxes every account has.
    pub name: Option<String>,
    /// A label's colour, as `Label::color`; `None` for none and for the mailboxes every
    /// account has.
    #[uniffi(default = None)]
    pub color: Option<String>,
}

/// Every account's mailbox (All inboxes: every account's inbox), newest first.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct AllInboxesPage {
    pub threads: Vec<ThreadRow>,
    /// Each account's count of the mailbox, by account id: unread threads (every draft
    /// for Drafts).
    pub unread: Vec<LabelCount>,
    /// Accounts that could not be listed (left out). All of them failing is an error.
    pub failed_accounts: u32,
}

/// What changed since a sync point (`Engine::check_for_changes`).
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct SyncResult {
    /// The point to sync from next time. Keep it with the mailbox.
    pub cursor: String,
    /// Threads with any change: fetch their rows again (`thread_summary`).
    pub changed_threads: Vec<String>,
    /// Threads that got a new unread message in the inbox, without those from blocked
    /// senders (which were put away).
    pub new_unread_inbox: Vec<String>,
    /// The first few of them, each its own notification (sender and subject).
    pub named: Vec<ThreadRow>,
    /// How many more arrived, summed up in one notification ("N more new messages").
    pub more_new: u32,
    /// Notifications are on in Preferences, and the account's Space is not muted.
    pub notify: bool,
    /// The cursor given was too old: list the mailboxes afresh.
    pub expired: bool,
    /// Threads that got a new unread message in one of the user's own folders or labels
    /// and not in the inbox, without blocked senders': only while Preferences notify about
    /// all folders (`notify_all_folders`), else empty. Not in the inbox or All inboxes;
    /// `named` and `more_new` count them with the inbox's.
    #[uniffi(default = [])]
    pub new_unread_elsewhere: Vec<String>,
}

// ------------------------------------------------------------------ reading

#[derive(Clone, Debug, Default, PartialEq, uniffi::Record)]
pub struct Person {
    /// May be empty.
    pub name: String,
    pub address: String,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct AttachmentInfo {
    pub message_id: String,
    pub attachment_id: String,
    /// Already made safe to use as a file name.
    pub name: String,
    pub mime: String,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, uniffi::Enum)]
pub enum BlockKind {
    Paragraph,
    Heading {
        level: u8,
    },
    ListItem {
        marker: String,
        depth: u8,
    },
    Code,
    Rule,
    /// A remote image: show it only when the user allows remote images.
    Image {
        src: String,
        alt: String,
    },
}

/// A styled run of a block's text. `start` and `end` are UTF-8 byte offsets into `text`.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct TextSpan {
    pub start: u32,
    pub end: u32,
    pub bold: bool,
    pub italic: bool,
    pub code: bool,
    /// Already limited to http, https, mailto and links to an email (`parse_message_link`
    /// reads them): open those with `Engine::find_linked_message`, never in a browser.
    pub link: Option<String>,
}

/// A message's body as native blocks (the reader view), quoted history marked by depth.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct TextBlock {
    pub kind: BlockKind,
    pub quote_depth: u8,
    pub text: String,
    pub spans: Vec<TextSpan>,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct MailMessage {
    /// The provider's id of the message (Gmail's message id, the IMAP or JMAP key), as its
    /// attachments' `message_id`. Empty for a message kept by an earlier version, until its
    /// thread is read again.
    pub key: String,
    pub from: Person,
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    /// Who it went to unseen: only ever on the account's own messages (Sent). Empty for a
    /// message kept before 0.1.5.
    pub bcc: Vec<Person>,
    pub reply_to: Option<Person>,
    /// The sender's name as shown, and their bare address for replying.
    pub sender: String,
    pub address: String,
    /// Everyone else it was addressed to, for reply-all.
    pub others: Vec<String>,
    /// The RFC 5322 Message-ID, for threading a reply.
    pub message_id: String,
    pub timestamp_ms: i64,
    pub snippet: String,
    pub blocks: Vec<TextBlock>,
    /// The body as plain text (the blocks' text, a blank line between them).
    pub text: String,
    /// The original HTML, if it has one, for a locked-down web view.
    pub html: Option<String>,
    pub attachments: Vec<AttachmentInfo>,
    /// Where to unsubscribe (`https:` or `mailto:`), from List-Unsubscribe.
    pub unsubscribe: Option<String>,
    /// Whether the receiving server vouches for the sender, for `Engine::sender_picture`.
    /// `unknown` for a message kept before it was read, until its thread is read again.
    pub authenticity: Authenticity,
    /// The account's own copy of what the user wrote (Gmail's `SENT` or `DRAFT` label, or a
    /// copy in the IMAP Sent or Drafts mailbox): pass `MailHeld.ownCopy` to
    /// `Engine::own_picture` for it, else `received` with `authenticity`. False when not
    /// known (a message kept before it was read, until its thread is read again).
    pub own_copy: bool,
    /// In Trash or Spam, else `None` (also for a message kept before it said). A thread
    /// shown outside Trash and Spam sets those messages aside ("1 deleted message", shown on
    /// asking), and one shown in Trash or Spam shows only its messages there: when none
    /// would show, all do.
    #[uniffi(default = None)]
    pub bin: Option<MessageBin>,
    /// Not read yet: no copy of it that arrived is (the account's own Sent or Drafts copy
    /// never is), so a conversation opens on its unread messages, as on the Mac. From
    /// `cached_thread`, as last read: an older message as it was then, the latest as its
    /// row says (the row is unread and it is not the account's own copy).
    #[uniffi(default = false)]
    pub unread: bool,
    /// Its signature and encryption (OpenPGP or S/MIME), as checked when it was read with
    /// the account's keys; `None` for mail with neither, and for a message kept before it
    /// was read.
    #[uniffi(default = None)]
    pub security: Option<crate::security::MessageSecurity>,
    /// The Subject its encryption hid (protected headers), to show in place of the outer
    /// one (often "..."); thread rows show it already.
    #[uniffi(default = None)]
    pub protected_subject: Option<String>,
    /// Written but not sent, whoever wrote it (Nimbra, an assistant, another mail app):
    /// show it as a draft to edit, not as mail that went out. False for a message kept
    /// before it said, until its thread is read again.
    #[uniffi(default = false)]
    pub draft: bool,
}

/// Whether a draft being edited is still there (`Engine::draft_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DraftState {
    /// Still in Drafts.
    Saved,
    /// Gone from Drafts: discarded or trashed elsewhere.
    Deleted,
    /// Gone from Drafts, and a message was sent in its thread since its last save.
    SentElsewhere,
}

/// What one account takes on this device (`Engine::storage`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AccountStorage {
    pub account_id: String,
    /// Bytes on disk.
    pub bytes: u64,
}

/// Where a message is set aside (`MailMessage::bin`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum MessageBin {
    Trash,
    Spam,
}

impl From<mail::Bin> for MessageBin {
    fn from(bin: mail::Bin) -> Self {
        match bin {
            mail::Bin::Trash => MessageBin::Trash,
            mail::Bin::Spam => MessageBin::Spam,
        }
    }
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct MailThread {
    pub id: String,
    /// Oldest first.
    pub messages: Vec<MailMessage>,
}

// ------------------------------------------------------------------ actions

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ThreadAction {
    /// Archive.
    Done,
    /// Back into the inbox.
    MoveToInbox,
    Trash,
    Untrash,
    Star,
    Unstar,
    MarkRead,
    MarkUnread,
    Spam,
    NotSpam,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct SnoozedThread {
    pub thread_id: String,
    /// The account it is in, when it was snoozed from All inboxes as another's.
    pub account_id: Option<String>,
    /// When it comes back, or for a reminder, when it is checked for a reply.
    pub until_ms: i64,
    /// A reminder: it comes back only if nobody replied.
    pub only_if_no_reply: bool,
    pub subject: String,
    pub sender: String,
    pub snippet: String,
}

// ------------------------------------------------------------------ writing

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct ReplyRef {
    pub thread_id: String,
    /// Message-ID of the message being answered.
    pub message_id: String,
    /// The answered message's own References, oldest first, for the reply's: pass back the
    /// ones `Engine` gave with this reference.
    #[uniffi(default = [])]
    pub references: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct OutgoingFile {
    pub name: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// A message the user wrote. Addresses are comma separated, as typed.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct OutgoingMessage {
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    pub body: String,
    /// The same message as HTML, when it was written with formatting.
    pub html: Option<String>,
    pub files: Vec<OutgoingFile>,
    /// Attachments already on the draft being edited.
    pub kept: Vec<AttachmentInfo>,
    pub reply: Option<ReplyRef>,
    /// Who it is from: one of the account's aliases (with its name), or the account's own
    /// address with a name. `None`: the account's own address. Only the From header carries
    /// it; the server is still signed in to as the account.
    #[uniffi(default = None)]
    pub from: Option<Person>,
    /// Where replies should go. Left `None`, the engine fills it in from the alias in
    /// `from` (`Alias.reply_to`).
    #[uniffi(default = None)]
    pub reply_to: Option<Person>,
    /// Sign and/or encrypt it, with OpenPGP or S/MIME (`Engine::account_security` says
    /// which the account can, and its default). `None`: neither. Sending refuses what
    /// cannot be done (`NimbraError::Protection`); a draft asking to be encrypted is saved
    /// encrypted to the sender alone.
    #[uniffi(default = None)]
    pub protection: Option<crate::security::MessageProtection>,
}

/// How a wait for changes ended (`ChangeWatch::wait`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum WatchOutcome {
    Changed,
    TimedOut,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AnswerKind {
    Reply,
    ReplyAll,
    Forward,
    /// A forward with the message attached as it arrived (an `.eml`, `message/rfc822`),
    /// its own files inside it. A message without a `key` is forwarded as `Forward` is.
    ForwardAsAttachment,
}

/// What a reply or forward starts with (`Engine::start_answer`).
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct DraftStart {
    pub subject: String,
    pub to: Vec<String>,
    /// For reply-all, who was on Cc goes on Cc again; on the account's own message, who
    /// was on Bcc goes on Bcc. Empty for a reply and a forward.
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    /// The earlier message as text, folded under what is written; added when sent
    /// (`message_html`).
    pub quoted: Option<String>,
    /// The files a forward carries.
    pub kept: Vec<AttachmentInfo>,
    pub reply: Option<ReplyRef>,
    /// The account's default signature, shown under what is written.
    pub signature: Option<SignatureInfo>,
    /// The address it starts out from: the account's own address or one of its aliases
    /// (`Account.aliases`), whichever the answered message was sent to (`To`, then `Cc`,
    /// then where it was delivered) or, on the account's own message, sent from. Put it
    /// in `OutgoingMessage.from` (with the alias's name) when it is an alias.
    pub from: String,
}

/// A draft's HTML taken apart (`split_draft_html`).
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct DraftParts {
    pub written: String,
    pub signature: Option<String>,
}

/// A saved draft's HTML split at its quote block (`draft_parts`).
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct DraftQuote {
    /// What was written, with its signature (`split_draft_html` takes that apart).
    pub written: String,
    /// The quote block as the draft has it, HTML, to save again as it is.
    pub quote: String,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct DraftMessage {
    /// Stays the same across saves: open it again with `draft(draft_id:)`.
    pub id: String,
    /// The thread Drafts lists it in; empty where it is not known.
    pub thread_id: String,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    /// What the user wrote, signature included.
    pub body: String,
    /// The earlier message it quotes or forwards.
    pub quoted: Option<String>,
    pub html: Option<String>,
    pub attachments: Vec<AttachmentInfo>,
    pub reply: Option<ReplyRef>,
    /// Who it is from, as saved (the account or one of its aliases); `None` when the
    /// draft names no one.
    pub from: Option<Person>,
    /// The signing and encryption it was saved asking for, to send it with; `None` for
    /// neither.
    #[uniffi(default = None)]
    pub protection: Option<crate::security::MessageProtection>,
}

/// Where a draft is once saved (`save_draft`). Gmail gives a draft a new message at every
/// save and, for one that is not a reply, often a new thread: Drafts lists it under
/// `thread_id` from then on (empty where the provider did not say), and `id` stays.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SavedDraft {
    pub id: String,
    pub message_id: String,
    pub thread_id: String,
}

impl From<mail::SavedDraft> for SavedDraft {
    fn from(saved: mail::SavedDraft) -> Self {
        SavedDraft {
            id: saved.id,
            message_id: saved.message_id,
            thread_id: saved.thread_id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SendStage {
    /// Has not left the device: it can still be taken back.
    Held,
    /// A request is out.
    Out,
    /// The answer never came: it may or may not have been sent. Check Sent.
    Unsure,
    /// The server said no.
    Refused,
    /// Sent, taken back, or saved to Drafts.
    Over,
}

/// What became of an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ActionOutcome {
    Done,
    /// Offline: it waits on the device and is made once the server can be reached.
    Queued,
}

/// What became of one thread of an action on many (`Engine::apply_many`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ThreadOutcome {
    Done,
    /// Offline: it waits on the device and is made once the server can be reached.
    Queued,
    /// Not made, and not waiting: the thread is gone, say. Why, to show.
    Failed {
        reason: String,
    },
}

/// What became of a message handed to the server (`OutgoingSend::deliver`).
#[derive(Clone, Debug, PartialEq, uniffi::Enum)]
pub enum SendOutcome {
    Sent,
    /// Offline: it stays held. Hand it to `Engine::wait_for_connection`; `catch_up` sends it.
    WaitingForConnection,
    /// The answer never came: it may have gone. Never sent again by itself.
    MaybeSent {
        in_drafts: bool,
    },
    /// The server said no.
    Refused {
        message: String,
    },
    /// The account's sign-in is gone: sign in again.
    SignedOut,
    /// It was not waiting to be sent (sent already, or taken back).
    NotWaiting,
}

/// What became of a sent message's copy in Sent (`nimbra_core::mail::SentCopy`). The
/// message was sent whichever it is: none of these calls for sending it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SentCopy {
    /// The provider files it in Sent itself.
    ProviderManaged,
    /// Found in Sent, or put there.
    Confirmed,
    /// Not in Sent yet: kept on the device (14 days at most) for `Engine::file_sent_copies`
    /// to file, without sending it again (IMAP).
    SavedLocally,
    /// Not in Sent, and nothing kept to file it later.
    Unconfirmed,
}

impl From<mail::SentCopy> for SentCopy {
    fn from(copy: mail::SentCopy) -> Self {
        match copy {
            mail::SentCopy::ProviderManaged => SentCopy::ProviderManaged,
            mail::SentCopy::Confirmed => SentCopy::Confirmed,
            mail::SentCopy::SavedLocally => SentCopy::SavedLocally,
            mail::SentCopy::Unconfirmed => SentCopy::Unconfirmed,
        }
    }
}

/// What became of a send-later message that was due (`Engine::send_due_with_report`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ScheduledOutcome {
    /// Sent, and what became of its copy in Sent.
    Sent { sent_copy: SentCopy },
    /// The server's answer never came (or the app stopped while it was sent): it may have
    /// gone. It left the list and its draft stays in Drafts; it is never sent again by
    /// itself. Tell the user to check Sent.
    Unknown,
    /// Its draft is gone: sent already, or deleted. It left the list.
    Gone,
}

/// A send-later message that left the list (`Engine::send_due_with_report`).
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct ScheduledReport {
    pub draft_id: String,
    pub subject: String,
    pub outcome: ScheduledOutcome,
}

/// Why a message went to Drafts instead of out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum LeftBehind {
    /// It may already have been sent: check Sent before sending it again.
    MaybeSent,
    /// It was not sent.
    Refused,
    /// It was still being written when the app quit.
    Writing,
    /// It was to be sent later, and that was not kept before the app quit.
    Unscheduled,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct MovedToDrafts {
    pub subject: String,
    pub why: LeftBehind,
    /// Drafts has it; `false`: it is still kept on the device, to try again.
    pub in_drafts: bool,
}

/// What an earlier run left unsent (`Engine::unsent`).
#[derive(uniffi::Record)]
pub struct UnsentReport {
    /// Never left: send these (`deliver`).
    pub to_send: Vec<std::sync::Arc<crate::sending::OutgoingSend>>,
    pub moved_to_drafts: Vec<MovedToDrafts>,
    /// Some of what was left could not be looked at (the store was busy or could not be
    /// read): ask again later. Says nothing of whether any one message went.
    #[uniffi(default = false)]
    pub incomplete: bool,
}

/// What a catch-up got done (`Engine::catch_up`).
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct CatchUpResult {
    pub changes: u32,
    pub sent: u32,
    pub moved_to_drafts: Vec<MovedToDrafts>,
    /// Nothing waits any more: back online.
    pub done: bool,
    /// Of the messages sent, the copy in Sent most worth telling about: `Unconfirmed`, else
    /// `SavedLocally`. `None`: each was filed, or none was sent.
    #[uniffi(default = None)]
    pub sent_copy: Option<SentCopy>,
}

/// What waits for an account, and when to look again (`Engine::pending_work`).
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct PendingWork {
    pub queued_changes: u32,
    pub waiting_messages: u32,
    /// The soonest snooze, send later or retry (ms since 1970); `None`: nothing is due.
    pub next_deadline_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SendLaterKind {
    InAnHour,
    ThisEvening,
    TomorrowMorning,
    MondayMorning,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct SendLaterTime {
    pub kind: SendLaterKind,
    pub at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct ScheduledSend {
    pub draft_id: String,
    pub at_ms: i64,
    pub subject: String,
}

// ------------------------------------------------------------------ preferences

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct SignatureInfo {
    pub id: String,
    pub account_id: String,
    pub name: String,
    /// Already cleaned: safe to show and send.
    pub html: String,
    pub is_default: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MarkReadChoice {
    /// As soon as it is opened.
    Open,
    /// After it has been open for two seconds.
    Delay,
    /// Only with Mark as read.
    Never,
}

/// The preferences both apps share. The rest of the settings file is the Mac's.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct Preferences {
    pub notifications: bool,
    /// Open mail in its original formatting (the web view) rather than the reader.
    pub original_view: bool,
    /// Show remote images in the original view.
    pub load_images: bool,
    /// Senders whose remote images load although `load_images` is off: addresses and domains
    /// in lower case (`images_load`, `images_entry`). Set again, it is cleaned: entries
    /// that are neither are dropped, and repeats.
    pub images_from: Vec<String>,
    /// In dark mode, give light emails a dark page.
    pub dark_emails: bool,
    pub mark_read: MarkReadChoice,
    /// How often to check for new mail, in seconds.
    pub check_every_seconds: u32,
    /// How long a sent message can still be taken back, in seconds (0: sent at once).
    pub undo_send_seconds: u32,
    /// Quote the message being answered in a reply.
    pub quote_replies: bool,
    /// Mark a conversation done once a reply to it, or a forward of it, has been sent. The
    /// app does it when the send succeeds; the engine only keeps the choice.
    #[uniffi(default = false)]
    pub done_after_answer: bool,
    /// Ask before sending when the message mentions an attachment and has none.
    #[uniffi(default = true)]
    pub attachment_reminder: bool,
    /// Unread mail counts on the app icon.
    pub badge: bool,
    /// New mail notifications play a sound.
    pub notification_sound: bool,
    /// A conversation shows its latest message first and the older ones under it.
    pub newest_first: bool,
    /// A list row shows the subject and the start of the email on lines of their own,
    /// rather than side by side.
    pub subject_own_line: bool,
    /// The size of mail text in the reader.
    pub text_size: TextSize,
    /// Picture lookups ask 1.1.1.1 over HTTPS.
    pub secure_dns: bool,
    /// The app icon's count also counts unread mail in the user's own folders and labels,
    /// not only the inboxes' (`badge_count`, kept up with `count_unread_elsewhere`).
    #[uniffi(default = false)]
    pub badge_all_folders: bool,
    /// New mail in the user's own folders and labels notifies too, not only the inboxes'
    /// (`SyncResult::new_unread_elsewhere`).
    #[uniffi(default = false)]
    pub notify_all_folders: bool,
    /// The reader (the native view) shows the images in mail. Off, it leaves every image
    /// out and fetches none, for plain reading.
    #[uniffi(default = true)]
    pub reader_images: bool,
    /// Lists group messages into conversations, one row a thread. Off, each message is a
    /// row of its own: list with `Engine::messages_page` instead (Gmail's "Conversation
    /// view: off"). On unless turned off.
    #[uniffi(default = true)]
    pub conversations: bool,
    /// A message's attachments show between its sender and its text, rather than under its
    /// text. Off unless turned on.
    #[uniffi(default = false)]
    pub attachments_above: bool,
}

/// The size of mail text in the reader, from smallest to largest. The Mac draws them at
/// 13.5, 15, 17 and 19 points.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum TextSize {
    Small,
    Default,
    Large,
    ExtraLarge,
}

// ------------------------------------------------------------------ sender pictures

/// Whether the user's own provider, which took the mail in, vouches for its From address:
/// DMARC passed for its domain, failed, or neither is known. Decides which pictures may
/// stand for the sender: the brand logo, Gravatar and the site icon only on `pass`, and
/// none on `fail`, so a forged message never shows the real sender's face.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum Authenticity {
    Pass,
    Fail,
    Unknown,
}

/// Where a sender's picture can come from. Settings keep their ids as strings, so a
/// source a later version adds keeps its place for users who reordered the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum AvatarSourceId {
    /// The thumbnail of a card with the address in Apple Contacts
    /// (`Engine::set_system_contacts`), for mail that did not fail DMARC. Read on the device
    /// only. On by default; gives nothing until the user turns Apple Contacts on.
    Apple,
    /// The BIMI logo of the sender's domain, for mail that passed DMARC. On by default.
    Business,
    /// The picture the person keeps at Gravatar. Gravatar is sent a SHA-256 hash of the
    /// sender's address (easy to reverse for a known address) and the reader's IP address.
    /// Off by default.
    Gravatar,
    /// The icon of the sender's organisation's website (not a personal mail provider's).
    /// The site sees the reader's IP address. Off by default.
    Website,
    /// The same icon as Google's favicon service keeps it, for sites an app cannot reach
    /// itself. Google sees the sender's domain and the reader's IP address. Off by default.
    Google,
}

/// One source of sender pictures and whether it is asked (`Engine::avatar_sources`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AvatarSource {
    pub id: AvatarSourceId,
    pub enabled: bool,
}

/// An image's format, read from its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ImageKind {
    Png,
    Jpeg,
    Gif,
    Webp,
}

/// A sender's picture, as it is shown: a bitmap of at most 2048 pixels a side (an SVG
/// logo or icon is drawn into a PNG of the size asked).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SenderPicture {
    pub bytes: Vec<u8>,
    pub kind: ImageKind,
    pub source: AvatarSourceId,
}

/// Whose picture `Engine::cached_sender_pictures` looks for, and at what size.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SenderPictureRequest {
    /// The sender's address (a row's `senderAddress`, a message's `address`).
    pub address: String,
    pub authenticity: Authenticity,
    /// The size it is drawn at, in pixels (points times the screen's scale).
    pub pixels: u32,
}

impl From<mail::Authenticity> for Authenticity {
    fn from(authenticity: mail::Authenticity) -> Self {
        match authenticity {
            mail::Authenticity::Pass => Authenticity::Pass,
            mail::Authenticity::Fail => Authenticity::Fail,
            mail::Authenticity::Unknown => Authenticity::Unknown,
        }
    }
}

impl From<Authenticity> for mail::Authenticity {
    fn from(authenticity: Authenticity) -> Self {
        match authenticity {
            Authenticity::Pass => mail::Authenticity::Pass,
            Authenticity::Fail => mail::Authenticity::Fail,
            Authenticity::Unknown => mail::Authenticity::Unknown,
        }
    }
}

impl From<avatars::Source> for AvatarSourceId {
    fn from(source: avatars::Source) -> Self {
        match source {
            avatars::Source::Apple => AvatarSourceId::Apple,
            avatars::Source::Business => AvatarSourceId::Business,
            avatars::Source::Gravatar => AvatarSourceId::Gravatar,
            avatars::Source::Website => AvatarSourceId::Website,
            avatars::Source::Google => AvatarSourceId::Google,
        }
    }
}

impl From<AvatarSourceId> for avatars::Source {
    fn from(id: AvatarSourceId) -> Self {
        match id {
            AvatarSourceId::Apple => avatars::Source::Apple,
            AvatarSourceId::Business => avatars::Source::Business,
            AvatarSourceId::Gravatar => avatars::Source::Gravatar,
            AvatarSourceId::Website => avatars::Source::Website,
            AvatarSourceId::Google => avatars::Source::Google,
        }
    }
}

impl AvatarSource {
    /// The sources as settings keep them (always whole: `avatars::normalize`).
    pub(crate) fn all_from(settings: &settings::Settings) -> Vec<AvatarSource> {
        avatars::normalize(&settings.avatar_sources)
            .iter()
            .filter_map(|setting| {
                Some(AvatarSource {
                    id: avatars::Source::from_id(&setting.id)?.into(),
                    enabled: setting.enabled,
                })
            })
            .collect()
    }

    pub(crate) fn setting(&self) -> settings::AvatarSourceSetting {
        settings::AvatarSourceSetting {
            id: avatars::Source::from(self.id).id().to_string(),
            enabled: self.enabled,
        }
    }
}

impl From<rich::ImageKind> for ImageKind {
    fn from(kind: rich::ImageKind) -> Self {
        match kind {
            rich::ImageKind::Png => ImageKind::Png,
            rich::ImageKind::Jpeg => ImageKind::Jpeg,
            rich::ImageKind::Gif => ImageKind::Gif,
            rich::ImageKind::Webp => ImageKind::Webp,
        }
    }
}

impl From<avatars::Picture> for SenderPicture {
    fn from(picture: avatars::Picture) -> Self {
        SenderPicture {
            bytes: picture.bytes,
            kind: picture.kind.into(),
            source: picture.source.into(),
        }
    }
}

impl From<&SenderPictureRequest> for avatars::AvatarRequest {
    fn from(request: &SenderPictureRequest) -> Self {
        avatars::AvatarRequest {
            address: request.address.clone(),
            authenticity: request.authenticity.into(),
            pixels: request.pixels,
        }
    }
}

/// How mail from one of the user's own addresses is held (`Engine::own_picture`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MailHeld {
    /// The account's own copy of what the user wrote: Sent, Drafts, the outbox or send
    /// later. Nothing is checked.
    OwnCopy,
    /// Mail that arrived (the Inbox and every other mailbox), with its `authenticity`: the
    /// picture shows only on `pass`.
    Received { authenticity: Authenticity },
}

impl From<MailHeld> for accounts::Held {
    fn from(held: MailHeld) -> Self {
        match held {
            MailHeld::OwnCopy => accounts::Held::OwnCopy,
            MailHeld::Received { authenticity } => accounts::Held::Received(authenticity.into()),
        }
    }
}

/// The picture of one of the user's own accounts, for their own mail (`Engine::own_picture`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct OwnPicture {
    /// Whose: the account the address is for.
    pub account_id: String,
    pub bytes: Vec<u8>,
    pub kind: ImageKind,
}

/// What the provider answered about an account's profile photo (`Engine::account_photo`).
#[derive(Clone, Debug, PartialEq, uniffi::Enum)]
pub enum AccountPhoto {
    /// Theirs: the image's bytes (JPEG or PNG, as the provider serves it).
    Image { bytes: Vec<u8> },
    /// What Google gives every app, which may be a letter it drew rather than a photo: it
    /// could not be told apart.
    Unchecked { bytes: Vec<u8> },
    /// The account has none that Nimbra can see (always so for an account that signs in
    /// with a password, unless Gravatar has one).
    NoPhoto,
    /// The sign-in does not include the profile (signed in before Nimbra asked for it):
    /// signing in again adds it.
    NotAllowed,
}

// ------------------------------------------------------------------ conversions

impl From<&servers::Server> for MailServer {
    fn from(server: &servers::Server) -> Self {
        MailServer {
            host: server.host.clone(),
            port: server.port,
            security: match server.security {
                servers::Security::Tls => ServerSecurity::Tls,
                servers::Security::StartTls => ServerSecurity::StartTls,
            },
        }
    }
}

impl From<&MailServer> for servers::Server {
    fn from(server: &MailServer) -> Self {
        servers::Server::new(
            &server.host,
            server.port,
            match server.security {
                ServerSecurity::Tls => servers::Security::Tls,
                ServerSecurity::StartTls => servers::Security::StartTls,
            },
        )
    }
}

impl From<&servers::Servers> for MailServers {
    fn from(servers: &servers::Servers) -> Self {
        MailServers {
            username: servers.username.clone(),
            imap: (&servers.imap).into(),
            smtp: (&servers.smtp).into(),
        }
    }
}

impl From<&MailServers> for servers::Servers {
    fn from(servers: &MailServers) -> Self {
        servers::Servers {
            username: servers.username.trim().to_string(),
            imap: (&servers.imap).into(),
            smtp: (&servers.smtp).into(),
        }
    }
}

impl From<discover::Found> for Discovery {
    fn from(found: discover::Found) -> Self {
        match found {
            discover::Found::Servers(servers) => Discovery::Servers {
                servers: (&servers).into(),
            },
            discover::Found::Google(servers) => Discovery::Google {
                servers: (&servers).into(),
            },
            discover::Found::NeedsOAuth { provider } => Discovery::NeedsOAuth {
                provider: provider.to_string(),
            },
            discover::Found::Unknown => Discovery::Unknown,
        }
    }
}

impl Mailbox {
    /// The mailbox for one of the core's (not a search, nor All inboxes).
    pub(crate) fn of_view(view: mail::View) -> Option<Mailbox> {
        Some(match view {
            mail::View::Inbox => Mailbox::Inbox,
            mail::View::Primary => Mailbox::Split {
                category: SplitCategory::Primary,
            },
            mail::View::Updates => Mailbox::Split {
                category: SplitCategory::Updates,
            },
            mail::View::Promotions => Mailbox::Split {
                category: SplitCategory::Promotions,
            },
            mail::View::Social => Mailbox::Split {
                category: SplitCategory::Social,
            },
            mail::View::Priority => Mailbox::Priority,
            mail::View::Other => Mailbox::Other,
            mail::View::Starred => Mailbox::Starred,
            mail::View::Important => Mailbox::Important,
            mail::View::Snoozed => Mailbox::Snoozed,
            mail::View::Reminders => Mailbox::Reminders,
            mail::View::Drafts => Mailbox::Drafts,
            mail::View::Sent => Mailbox::Sent,
            mail::View::Done => Mailbox::Done,
            mail::View::AllMail => Mailbox::AllMail,
            mail::View::Spam => Mailbox::Spam,
            mail::View::Trash => Mailbox::Trash,
            // Sent later from the Mac only: the mobile apps have no Scheduled.
            mail::View::Every(_)
            | mail::View::Search
            | mail::View::Label(_)
            | mail::View::Scheduled => return None,
        })
    }

    /// The core's mailbox and the label (or folder) id it needs.
    pub(crate) fn view(&self) -> (mail::View, Option<&str>) {
        match self {
            Mailbox::Inbox => (mail::View::Inbox, None),
            Mailbox::Split { category } => (
                match category {
                    SplitCategory::Primary => mail::View::Primary,
                    SplitCategory::Updates => mail::View::Updates,
                    SplitCategory::Promotions => mail::View::Promotions,
                    SplitCategory::Social => mail::View::Social,
                },
                None,
            ),
            Mailbox::Priority => (mail::View::Priority, None),
            Mailbox::Other => (mail::View::Other, None),
            Mailbox::Starred => (mail::View::Starred, None),
            Mailbox::Snoozed => (mail::View::Snoozed, None),
            Mailbox::Reminders => (mail::View::Reminders, None),
            Mailbox::Important => (mail::View::Important, None),
            Mailbox::Drafts => (mail::View::Drafts, None),
            Mailbox::Sent => (mail::View::Sent, None),
            Mailbox::Done => (mail::View::Done, None),
            Mailbox::AllMail => (mail::View::AllMail, None),
            Mailbox::Spam => (mail::View::Spam, None),
            Mailbox::Trash => (mail::View::Trash, None),
            // The position is not used when the id is given.
            Mailbox::Label { id } => (mail::View::Label(0), Some(id.as_str())),
        }
    }
}

impl From<&mail::Summary> for ThreadRow {
    fn from(summary: &mail::Summary) -> Self {
        (&listing::Row::from_summary(summary.clone())).into()
    }
}

impl From<&listing::Row> for ThreadRow {
    fn from(row: &listing::Row) -> Self {
        ThreadRow {
            id: row.id.clone().unwrap_or_default(),
            account_id: row.account.clone(),
            sender: row.sender.clone(),
            sender_address: Some(row.sender_address.trim())
                .filter(|address| mail::is_address(address))
                .map(String::from),
            subject: row.subject.clone(),
            // The decrypted text once an OpenPGP message is read, not the list's snippet
            // of the encrypted one.
            snippet: row.preview().to_string(),
            timestamp_ms: row.timestamp_ms,
            message_count: row
                .thread
                .as_deref()
                .and_then(|count| count.parse().ok())
                .unwrap_or(1),
            unread: row.unread,
            starred: row.starred,
            labels: row.labels.clone(),
            participants: row.participants.clone(),
            loaded: row.loaded,
            brand_domain: row.brand_domain.clone(),
            authenticity: row.authenticity.into(),
            has_attachments: row.has_attachments,
            has_invite: row.has_invite,
            draft: latest_is_draft(row),
            senders: row.cast.senders.iter().map(Person::from).collect(),
            recipients: row.cast.recipients.iter().map(Person::from).collect(),
            message_key: row.message.clone(),
        }
    }
}

/// Whether the latest message a row shows (the last one in the place it is listed, Trash
/// and Spam apart) is a draft, as the Mac's list tells it (`mail::is_unsent`).
fn latest_is_draft(row: &listing::Row) -> bool {
    row.message_labels
        .iter()
        .rfind(|labels| mail::Bin::of_labels(labels) == row.listed_in)
        .is_some_and(|labels| mail::is_unsent(labels))
}

impl MailMessage {
    fn kept(header: &listing::Header, sender: &str, snippet: &str, blocks: &[rich::Block]) -> Self {
        MailMessage {
            key: header.key.clone(),
            from: (&header.from).into(),
            to: header.to.iter().map(Person::from).collect(),
            cc: header.cc.iter().map(Person::from).collect(),
            bcc: header.bcc.iter().map(Person::from).collect(),
            reply_to: header.reply_to.as_ref().map(Person::from),
            sender: sender.to_string(),
            address: header.from.address.clone(),
            others: header.everyone(),
            message_id: header.message_id.clone(),
            timestamp_ms: header.date_ms,
            snippet: snippet.to_string(),
            blocks: blocks.iter().map(TextBlock::from).collect(),
            text: plain_text(blocks),
            html: None,
            attachments: header
                .attachments
                .iter()
                .map(AttachmentInfo::from)
                .collect(),
            unsubscribe: header.unsubscribe.clone(),
            authenticity: header.authenticity.into(),
            own_copy: header.own_copy,
            bin: header.bin.map(Into::into),
            unread: false,
            security: crate::security::message_security(&header.security),
            protected_subject: header.protected_subject.clone(),
            draft: header.draft,
        }
    }
}

impl From<&listing::Row> for MailThread {
    /// A thread as kept with its row: every message, oldest first, those it sets aside too
    /// (`MailMessage::bin` says which).
    fn from(row: &listing::Row) -> Self {
        let messages: Vec<MailMessage> = row
            .messages()
            .iter()
            .map(|e| {
                // Kept before the row kept its latest sender and snippet.
                let sender = Some(e.sender.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| e.header.from.label().to_string());
                let snippet = if e.snippet.is_empty() && e.header == row.header {
                    &row.snippet
                } else {
                    &e.snippet
                };
                let mut message = MailMessage::kept(&e.header, &sender, snippet, &e.blocks);
                message.html = e.html.as_deref().map(str::to_string);
                // An older message keeps whether it was unread (it opens expanded); the
                // latest is kept with the row, whose unread is the thread's.
                message.unread = if e.header == row.header {
                    row.unread && !e.header.own_copy
                } else {
                    e.expanded
                };
                message
            })
            .collect();
        MailThread {
            id: row.id.clone().unwrap_or_default(),
            messages,
        }
    }
}

impl From<mail::Label> for Label {
    /// The label as its server keeps it; `Engine` puts a colour picked on the device over
    /// it (`Engine::label_out`).
    fn from(label: mail::Label) -> Self {
        let tag = label.is_tag();
        Label {
            id: label.id,
            name: label.name,
            color: label.color,
            proton: label.proton.map(ProtonPlace::from),
            shared: label.shared.map(SharedPlace::from),
            fixed: label.fixed,
            tag,
        }
    }
}

impl From<&mail::Person> for Person {
    fn from(person: &mail::Person) -> Self {
        Person {
            name: person.name.clone(),
            address: person.address.clone(),
        }
    }
}

impl From<&mail::Attachment> for AttachmentInfo {
    fn from(attachment: &mail::Attachment) -> Self {
        AttachmentInfo {
            message_id: attachment.message_id.clone(),
            attachment_id: attachment.attachment_id.clone(),
            name: mail::safe_file_name(&attachment.name),
            mime: attachment.mime.clone(),
            size: attachment.size,
        }
    }
}

impl From<&AttachmentInfo> for mail::Attachment {
    fn from(attachment: &AttachmentInfo) -> Self {
        mail::Attachment {
            message_id: attachment.message_id.clone(),
            attachment_id: attachment.attachment_id.clone(),
            name: attachment.name.clone(),
            mime: attachment.mime.clone(),
            size: attachment.size,
            // Not in the Swift and Kotlin API: a moved message is found again only while the
            // index still has it where it was.
            rfc_message_id: None,
        }
    }
}

impl From<&rich::Block> for TextBlock {
    fn from(block: &rich::Block) -> Self {
        let offset = |at: usize| u32::try_from(at.min(block.text.len())).unwrap_or(u32::MAX);
        TextBlock {
            kind: match &block.kind {
                rich::Kind::Paragraph => BlockKind::Paragraph,
                rich::Kind::Heading(level) => BlockKind::Heading { level: *level },
                rich::Kind::Item { marker, depth } => BlockKind::ListItem {
                    marker: marker.clone(),
                    depth: *depth,
                },
                rich::Kind::Code => BlockKind::Code,
                rich::Kind::Rule => BlockKind::Rule,
                rich::Kind::Image { src, alt, .. } => BlockKind::Image {
                    src: src.clone(),
                    alt: alt.clone(),
                },
            },
            quote_depth: block.quote,
            text: block.text.clone(),
            spans: block
                .spans
                .iter()
                .map(|span| TextSpan {
                    start: offset(span.range.start),
                    end: offset(span.range.end),
                    bold: span.bold,
                    italic: span.italic,
                    code: span.code,
                    link: span.link.clone(),
                })
                .collect(),
        }
    }
}

/// The blocks' text, a blank line between them.
pub(crate) fn plain_text(blocks: &[rich::Block]) -> String {
    blocks
        .iter()
        .filter(|block| !block.text.is_empty())
        .map(|block| block.text.as_str())
        .collect::<Vec<_>>()
        .join("\n\n")
}

impl From<&mail::Message> for MailMessage {
    fn from(message: &mail::Message) -> Self {
        MailMessage {
            key: message.key.clone(),
            from: (&message.from).into(),
            to: message.to.iter().map(Person::from).collect(),
            cc: message.cc.iter().map(Person::from).collect(),
            bcc: message.bcc.iter().map(Person::from).collect(),
            reply_to: message.reply_to.as_ref().map(Person::from),
            sender: message.sender.clone(),
            address: message.address.clone(),
            others: message.others.clone(),
            message_id: message.message_id.clone(),
            timestamp_ms: message.timestamp_ms,
            snippet: message.snippet.clone(),
            blocks: message.blocks.iter().map(TextBlock::from).collect(),
            text: plain_text(&message.blocks),
            html: message.html.clone(),
            attachments: message
                .attachments
                .iter()
                .map(AttachmentInfo::from)
                .collect(),
            unsubscribe: message.unsubscribe.clone(),
            authenticity: message.authenticity.into(),
            own_copy: message.own_copy,
            bin: message.bin.map(Into::into),
            unread: message.unread,
            security: crate::security::message_security(&message.security),
            protected_subject: message.protected_subject.clone(),
            draft: message.draft,
        }
    }
}

impl ThreadAction {
    /// Whether it can change the inbox's unread or total (everything but a star).
    pub(crate) fn changes_counts(self) -> bool {
        !matches!(self, ThreadAction::Star | ThreadAction::Unstar)
    }

    pub(crate) fn change(self) -> mail::Change {
        match self {
            ThreadAction::Done => mail::Change::Archive,
            ThreadAction::MoveToInbox => mail::Change::Unarchive,
            ThreadAction::Trash => mail::Change::Trash,
            ThreadAction::Untrash => mail::Change::Untrash,
            ThreadAction::Star => mail::Change::Star,
            ThreadAction::Unstar => mail::Change::Unstar,
            ThreadAction::MarkRead => mail::Change::MarkRead,
            ThreadAction::MarkUnread => mail::Change::MarkUnread,
            ThreadAction::Spam => mail::Change::Spam,
            ThreadAction::NotSpam => mail::Change::NotSpam,
        }
    }

    pub(crate) fn from_change(change: mail::Change) -> Self {
        match change {
            mail::Change::Archive => ThreadAction::Done,
            mail::Change::Unarchive => ThreadAction::MoveToInbox,
            mail::Change::Trash => ThreadAction::Trash,
            mail::Change::Untrash => ThreadAction::Untrash,
            mail::Change::Star => ThreadAction::Star,
            mail::Change::Unstar => ThreadAction::Unstar,
            mail::Change::MarkRead => ThreadAction::MarkRead,
            mail::Change::MarkUnread => ThreadAction::MarkUnread,
            mail::Change::Spam => ThreadAction::Spam,
            mail::Change::NotSpam => ThreadAction::NotSpam,
        }
    }
}

impl From<&snooze::Snooze> for SnoozedThread {
    fn from(item: &snooze::Snooze) -> Self {
        SnoozedThread {
            thread_id: item.thread_id.clone(),
            account_id: item.mail.account.clone(),
            until_ms: item.until_ms,
            only_if_no_reply: item.no_reply,
            subject: item.mail.subject.clone(),
            sender: item.mail.sender.clone(),
            snippet: item.mail.snippet.clone(),
        }
    }
}

/// A time the Snooze menu offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SnoozeKind {
    LaterToday,
    InThreeHours,
    Tomorrow,
    TomorrowEvening,
    ThisWeekend,
    NextWeek,
    /// A reminder in three days, if nobody replied.
    NoReplyInThreeDays,
    /// A reminder in a week, if nobody replied.
    NoReplyInAWeek,
}

#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct SnoozeTime {
    pub kind: SnoozeKind,
    pub until_ms: i64,
    pub only_if_no_reply: bool,
}

/// A time of day, as typed (`parse_time`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct TimeOfDay {
    pub hour: u32,
    pub minute: u32,
}

impl From<&OutgoingMessage> for mail::Outgoing {
    fn from(message: &OutgoingMessage) -> Self {
        mail::Outgoing {
            to: message.to.clone(),
            cc: message.cc.clone(),
            bcc: message.bcc.clone(),
            subject: message.subject.clone(),
            body: message.body.clone(),
            html: message.html.clone(),
            files: message
                .files
                .iter()
                .map(|file| mail::OutgoingFile {
                    name: mail::safe_file_name(&file.name),
                    mime: file.mime.clone(),
                    bytes: file.bytes.clone(),
                })
                .collect(),
            kept: message.kept.iter().map(mail::Attachment::from).collect(),
            reply: message.reply.as_ref().map(|reply| mail::ReplyTo {
                thread_id: reply.thread_id.clone(),
                message_id: reply.message_id.clone(),
                references: reply.references.clone(),
            }),
            from: message.from.as_ref().map(|from| mail::Person {
                name: from.name.clone(),
                address: from.address.clone(),
            }),
            reply_to: message.reply_to.as_ref().map(|to| mail::Person {
                name: to.name.clone(),
                address: to.address.clone(),
            }),
            protection: message.protection.map(Into::into).unwrap_or_default(),
        }
    }
}

impl From<&mail::Outgoing> for OutgoingMessage {
    fn from(message: &mail::Outgoing) -> Self {
        OutgoingMessage {
            to: message.to.clone(),
            cc: message.cc.clone(),
            bcc: message.bcc.clone(),
            subject: message.subject.clone(),
            body: message.body.clone(),
            html: message.html.clone(),
            files: message
                .files
                .iter()
                .map(|file| OutgoingFile {
                    name: file.name.clone(),
                    mime: file.mime.clone(),
                    bytes: file.bytes.clone(),
                })
                .collect(),
            kept: message.kept.iter().map(AttachmentInfo::from).collect(),
            reply: message.reply.as_ref().map(|reply| ReplyRef {
                thread_id: reply.thread_id.clone(),
                message_id: reply.message_id.clone(),
                references: reply.references.clone(),
            }),
            from: message.from.as_ref().map(Person::from),
            reply_to: message.reply_to.as_ref().map(Person::from),
            protection: Some(message.protection)
                .filter(|protection| protection.any())
                .map(Into::into),
        }
    }
}

impl From<mail::Draft> for DraftMessage {
    fn from(draft: mail::Draft) -> Self {
        DraftMessage {
            id: draft.id,
            thread_id: draft.thread_id,
            to: draft.to,
            cc: draft.cc,
            bcc: draft.bcc,
            subject: draft.subject,
            body: draft.body,
            quoted: draft.quoted,
            html: draft.html,
            attachments: draft.attachments.iter().map(AttachmentInfo::from).collect(),
            reply: draft.reply.map(|reply| ReplyRef {
                thread_id: reply.thread_id,
                message_id: reply.message_id,
                references: reply.references,
            }),
            from: draft.from.as_ref().map(Person::from),
            protection: Some(draft.protection)
                .filter(|protection| protection.any())
                .map(Into::into),
        }
    }
}

impl From<nimbra_core::sending::Stage> for SendStage {
    fn from(stage: nimbra_core::sending::Stage) -> Self {
        use nimbra_core::sending::Stage;
        match stage {
            Stage::Held => SendStage::Held,
            Stage::Out => SendStage::Out,
            Stage::Unsure => SendStage::Unsure,
            Stage::Refused => SendStage::Refused,
            // The others are the Mac's quitting states: nothing to send from here.
            Stage::Writing | Stage::Unscheduled | Stage::Discarded | Stage::Over => SendStage::Over,
        }
    }
}

impl From<&scheduled::Scheduled> for ScheduledSend {
    fn from(item: &scheduled::Scheduled) -> Self {
        ScheduledSend {
            draft_id: item.draft_id.clone(),
            at_ms: item.at_ms,
            subject: item.subject.clone(),
        }
    }
}

impl From<&settings::Settings> for Preferences {
    fn from(settings: &settings::Settings) -> Self {
        Preferences {
            notifications: settings.notifications,
            original_view: settings.original_view,
            load_images: settings.load_images,
            images_from: settings.images_from.clone(),
            dark_emails: settings.dark_emails,
            mark_read: settings.mark_read.into(),
            check_every_seconds: settings.check_every,
            undo_send_seconds: settings.undo_send,
            quote_replies: settings.quote_replies,
            done_after_answer: settings.done_after_answer,
            attachment_reminder: settings.attachment_reminder,
            badge: settings.dock_badge,
            badge_all_folders: settings.badge_count == settings::BadgeCount::AllFolders,
            notify_all_folders: settings.notify_about == settings::NotifyAbout::AllFolders,
            reader_images: settings.reader_images,
            notification_sound: settings.notify_sound,
            newest_first: settings.newest_first,
            subject_own_line: settings.subject_own_line,
            text_size: settings.reader_text.into(),
            secure_dns: settings.secure_dns,
            conversations: settings.conversations,
            attachments_above: settings.attachments_above,
        }
    }
}

impl Preferences {
    /// Sets these in `settings`, within their bounds; the Mac's own settings stay as they are.
    pub(crate) fn apply_to(&self, settings: &mut settings::Settings) {
        settings.notifications = self.notifications;
        settings.original_view = self.original_view;
        settings.load_images = self.load_images;
        settings.images_from = nimbra_core::remote_images::normalize(&self.images_from);
        settings.dark_emails = self.dark_emails;
        settings.mark_read = self.mark_read.into();
        settings.check_every = self.check_every_seconds.clamp(10, 24 * 60 * 60);
        settings.undo_send = self.undo_send_seconds.min(60);
        settings.quote_replies = self.quote_replies;
        settings.done_after_answer = self.done_after_answer;
        settings.attachment_reminder = self.attachment_reminder;
        settings.dock_badge = self.badge;
        settings.badge_count = if self.badge_all_folders {
            settings::BadgeCount::AllFolders
        } else {
            settings::BadgeCount::Inbox
        };
        settings.notify_about = if self.notify_all_folders {
            settings::NotifyAbout::AllFolders
        } else {
            settings::NotifyAbout::Inbox
        };
        settings.reader_images = self.reader_images;
        settings.notify_sound = self.notification_sound;
        settings.newest_first = self.newest_first;
        settings.subject_own_line = self.subject_own_line;
        settings.reader_text = self.text_size.into();
        settings.secure_dns = self.secure_dns;
        settings.conversations = self.conversations;
        settings.attachments_above = self.attachments_above;
    }
}

impl From<settings::TextSize> for TextSize {
    fn from(size: settings::TextSize) -> Self {
        match size {
            settings::TextSize::Small => TextSize::Small,
            // The Mac's in-between and larger sizes, as the nearest the iOS app has.
            settings::TextSize::Default | settings::TextSize::Medium => TextSize::Default,
            settings::TextSize::Large => TextSize::Large,
            settings::TextSize::ExtraLarge
            | settings::TextSize::Huge
            | settings::TextSize::Largest => TextSize::ExtraLarge,
        }
    }
}

impl From<TextSize> for settings::TextSize {
    fn from(size: TextSize) -> Self {
        match size {
            TextSize::Small => settings::TextSize::Small,
            TextSize::Default => settings::TextSize::Default,
            TextSize::Large => settings::TextSize::Large,
            TextSize::ExtraLarge => settings::TextSize::ExtraLarge,
        }
    }
}

impl From<mail::Photo> for AccountPhoto {
    fn from(photo: mail::Photo) -> Self {
        match photo {
            mail::Photo::Image(bytes) => AccountPhoto::Image { bytes },
            mail::Photo::Unchecked(bytes) => AccountPhoto::Unchecked { bytes },
            mail::Photo::NoPhoto => AccountPhoto::NoPhoto,
            mail::Photo::NotAllowed => AccountPhoto::NotAllowed,
        }
    }
}

impl From<settings::MarkRead> for MarkReadChoice {
    fn from(choice: settings::MarkRead) -> Self {
        match choice {
            settings::MarkRead::Open => MarkReadChoice::Open,
            settings::MarkRead::Delay => MarkReadChoice::Delay,
            settings::MarkRead::Never => MarkReadChoice::Never,
        }
    }
}

impl From<MarkReadChoice> for settings::MarkRead {
    fn from(choice: MarkReadChoice) -> Self {
        match choice {
            MarkReadChoice::Open => settings::MarkRead::Open,
            MarkReadChoice::Delay => settings::MarkRead::Delay,
            MarkReadChoice::Never => settings::MarkRead::Never,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_conversation_says_which_of_its_messages_are_unread_also_as_kept() {
        use nimbra_core::mail::Provider as _;
        let fake = nimbra_core::testing::Fake::new("me@example.com");
        fake.add(nimbra_core::testing::Fake::thread("a", &["INBOX"], 1));
        fake.add(nimbra_core::testing::Fake::thread("b", &["INBOX"], 2));
        let mut older = fake.thread("a").unwrap().remove(0);
        older.unread = true;
        let latest = fake.thread("b").unwrap().remove(0);
        assert!(MailMessage::from(&older).unread);
        assert!(!MailMessage::from(&latest).unread);
        let mut row = listing::Row {
            id: Some("t".into()),
            ..Default::default()
        };
        row.fill(vec![older, latest]);
        let kept = MailThread::from(&row);
        let unread: Vec<bool> = kept.messages.iter().map(|m| m.unread).collect();
        assert_eq!(unread, [true, false]);
        // The latest is as unread as its row.
        row.unread = true;
        let kept = MailThread::from(&row);
        assert!(kept.messages[1].unread);
    }

    #[test]
    fn preferences_kept_before_the_new_ones_read_as_their_defaults() {
        let old: settings::Settings =
            serde_json::from_str(r#"{"notifications": false, "undo_send": 10}"#).unwrap();
        let preferences = Preferences::from(&old);
        assert!(!preferences.notifications);
        assert_eq!(preferences.undo_send_seconds, 10);
        assert!(!preferences.newest_first);
        assert!(preferences.subject_own_line);
        assert_eq!(preferences.text_size, TextSize::Default);
        assert!(!preferences.done_after_answer);
    }

    #[test]
    fn preferences_round_trip_through_the_settings_and_leave_the_macs_alone() {
        let mut kept = settings::Settings {
            list_width: 500.,
            interface_zoom: 110,
            ..settings::Settings::default()
        };
        for size in [
            TextSize::Small,
            TextSize::Default,
            TextSize::Large,
            TextSize::ExtraLarge,
        ] {
            let mut preferences = Preferences::from(&kept);
            preferences.newest_first = !preferences.newest_first;
            preferences.subject_own_line = !preferences.subject_own_line;
            preferences.done_after_answer = !preferences.done_after_answer;
            preferences.text_size = size;
            preferences.mark_read = MarkReadChoice::Never;
            preferences.apply_to(&mut kept);
            assert_eq!(Preferences::from(&kept), preferences);
            // Saved and read back, as the next launch reads them.
            let saved: settings::Settings =
                serde_json::from_str(&serde_json::to_string(&kept).unwrap()).unwrap();
            assert_eq!(Preferences::from(&saved), preferences);
        }
        assert_eq!(kept.reader_text, settings::TextSize::ExtraLarge);
        assert_eq!((kept.list_width, kept.interface_zoom), (500., 110));
    }

    #[test]
    fn preferences_are_kept_within_their_bounds() {
        let mut kept = settings::Settings::default();
        let mut preferences = Preferences::from(&kept);
        preferences.check_every_seconds = 1;
        preferences.undo_send_seconds = 600;
        preferences.apply_to(&mut kept);
        assert_eq!((kept.check_every, kept.undo_send), (10, 60));
    }
}
