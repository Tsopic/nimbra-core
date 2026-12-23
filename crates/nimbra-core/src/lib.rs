//! Nimbra's mail engine, without any UI. The macOS app (GPUI) and the iOS app (through
//! `nimbra-ffi`) both run it.
//!
//! - `mail`: the model every provider gives (threads, messages, labels, changes, errors,
//!   building a message to send) and the `Provider` interface.
//! - `gmail`, `microsoft`, `imap_mail`, `smtp`, `jmap`, `tls`: the providers and their
//!   protocols;
//!   `oauth`: a sign-in that comes back to an app's own redirect (iOS); `http`, `gmail_batch`:
//!   the HTTP connection the Gmail calls share, and Gmail's batch requests.
//! - `accounts`: each account's kind, its sign-in from the Keychain, its connection, its
//!   picture (the provider's, Gravatar's or one the user chose), and what removing it
//!   deletes. `graph`: the account's own photo in Microsoft Graph, and its push
//!   subscription.
//! - `delegated`: a Microsoft account's shared mailboxes (Microsoft 365 mailboxes its user
//!   has Full Access to), each read over IMAP beside its own with the account's sign-in.
//! - `servers`, `discover`, `dns`: an account's servers, found from its address (`dns` can
//!   be answered by the app: iOS).
//! - `mime`, `rich`: raw mail into the model, and HTML or text as styled blocks. `smime`,
//!   `openpgp`: S/MIME and OpenPGP, signing and encrypting what the user writes and
//!   checking and opening what they read, with their certificate or key (kept in the
//!   keychain); `protection`: what both share, and which of them a message goes to.
//! - `avatars`, `bimi`, `svg`, `fetching`: sender pictures from the sources the user
//!   orders (brand logos, Gravatar, site icons), SVG drawn into bitmaps, and the hardened
//!   download they all go through.
//! - `store`: the encrypted on-disk store. `listing`: mailboxes as kept in it (rows, sync
//!   from the change feed, All inboxes, the Split Inbox, labels). `mailstore`: every
//!   thread kept in an encrypted database, paged from the store first, synced from the
//!   change feed in every mailbox at once, searched offline and filled in the background.
//! - `composing`: the HTML sent, a draft's signature, what a reply or forward starts with.
//! - `notifying`, `watching`: which new mail notifies, the badge, mark-read timing; live
//!   updates (IMAP IDLE, the check interval).
//! - `sending`, `outbox`, `scheduled`, `snooze`, `leaving`: a message from Send until the
//!   server has it, the offline queue and the decisions about a send, send later, snooze and
//!   reminders, and what quitting has to finish.
//! - `contacts`, `blocking`, `signature`, `signature_images`, `signature_pictures`,
//!   `settings`, `mailto`,
//!   `signin_page`: address suggestions, blocked senders, signatures, preferences, email
//!   links and the page a desktop sign-in ends on. `sorting`: the Split Inbox for an
//!   account whose server has no categories (IMAP), sorted on this device.
//! - `links`: links to an email by its Message-ID (`nimbra://message/…`, as Apple Mail's
//!   `message://`), found again through the store's index and each provider
//!   (`docs/links.md`).
//! - `system_contacts`: Apple Contacts as the app hands them over, for suggestions, people
//!   search and sender pictures.
//! - `push` (iOS only): new mail pushed the moment it arrives, through Nimbra's push server
//!   (a Gmail watch, a Microsoft Graph subscription), and what a push is about, read for the
//!   notification without the store.
//! - `paths`: where the files go, for a front end other than the Mac app.
//! - `testing` (with `test-support`): a mail server and a keychain in memory, for tests.

pub mod accounts;
pub mod avatars;
pub mod backup;
pub mod bimi;
pub mod blocking;
pub mod composing;
pub mod contacts;
pub mod delegated;
pub mod discover;
pub mod dns;
pub mod fetching;
pub mod gmail;
mod gmail_batch;
pub mod graph;
mod http;
mod imap_compress;
pub mod imap_mail;
pub mod jmap;
pub mod label_colors;
pub mod leaving;
pub mod links;
pub mod listing;
pub mod mail;
pub mod mailstore;
pub mod mailto;
pub mod microsoft;
pub mod mime;
pub mod notifying;
pub mod oauth;
pub mod openpgp;
pub mod outbox;
pub mod paths;
pub mod private_net;
pub mod protection;
pub mod push;
pub mod query;
pub mod quota;
pub mod remote_images;
pub mod rich;
pub mod scheduled;
mod scoping;
pub mod secret_store;
pub mod sending;
pub mod servers;
pub mod settings;
pub mod signature;
pub mod signature_images;
pub mod signature_pictures;
pub mod signin_page;
pub mod smime;
pub mod smtp;
pub mod snooze;
pub mod snooze_text;
pub mod sorting;
pub mod store;
pub mod svg;
pub mod system_contacts;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
pub mod tls;
pub mod watching;
