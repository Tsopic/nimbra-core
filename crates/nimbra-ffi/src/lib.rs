//! Nimbra's mail engine for Swift, through UniFFI: the same engine the macOS app runs
//! (`nimbra-core`), behind an API made for a SwiftUI client.
//!
//! - `Engine` (in `engine.rs`): accounts and sign-in, mailboxes, threads, actions, snooze,
//!   blocking, drafts, sending, contacts, signatures and preferences; Apple Contacts in
//!   `system_contacts.rs`. Every method blocks: call them off the main actor.
//! - `SecretStore`: the app's Keychain, which the engine keeps every secret in.
//! - Push (`push.rs`): `Engine` registers the device and its accounts with Nimbra's push
//!   server; `PushPeek` is what the Notification Service Extension reads, without the
//!   store or the settings.
//! - Signed and encrypted mail (`security.rs`): OpenPGP keys and the key book in
//!   `openpgp.rs`, S/MIME certificates in `smime.rs`.
//! - Inbox categories for each account (`categories.rs`).
//! - Settings backup (`backup.rs`): the file the Mac exports and imports, made and read here.
//! - The free functions below need no account and do not touch the network.

uniffi::setup_scaffolding!();

mod account_settings;
mod backup;
mod categories;
mod composing;
mod dns;
mod engine;
mod error;
mod links;
mod mailboxes;
mod messages;
mod openpgp;
mod push;
mod secrets;
mod security;
mod sending;
mod signature_pictures;
mod smime;
mod spaces;
mod system_contacts;
mod types;
mod watching;

pub use account_settings::{FolderRole, RoleFolder};
pub use backup::{BackupReview, settings_backup_file_name};
pub use categories::{CategoryStyle, InboxCategories, InboxCategory};
pub use composing::{
    draft_parts, message_html, message_html_quoting, split_draft_html, text_to_html,
};
pub use dns::{DnsError, DnsResolver, MxRecord, use_dns_resolver};
pub use engine::Engine;
pub use error::{AppPasswordProvider, NimbraError};
pub use links::{
    MailtoDraft, Unsubscribe, fetch_remote_image, is_nimbra_link, message_link, parse_mailto,
    parse_message_link, unsubscribe_action,
};
pub use messages::{
    CalendarDay, LinkedMessage, SnoozeGuess, SnoozeLabel, next_time_of_day, parse_snooze_text,
    parse_time_of_day, snooze_text_examples,
};
pub use openpgp::{
    KnownOpenPgpKey, OpenPgpKey, OpenPgpKeyOrigin, OpenPgpKeyTrust, is_openpgp_key_file,
};
pub use push::{
    GmailPushMode, PushEnvironment, PushItem, PushNews, PushPeek, PushPictures, PushProvider,
    PushRegistration, PushServer, PushTarget, use_shared_folder,
};
pub use secrets::{SecretError, SecretStore};
pub use security::{
    AccountSecurity, EncryptionState, KeyImportProblem, MessageProtection, MessageSecurity,
    MessageSignature, ProtectionProblem, SecurityCertificate, SecurityScheme, SignatureVerdict,
};
pub use sending::{OutgoingSend, send_later_times};
pub use signature_pictures::{
    KeptSignaturePicture, SignaturePicturePlacement, SignaturePictureSize, add_signature_picture,
    signature_html_shown, signature_picture_data_uri, signature_picture_html,
};
pub use system_contacts::{ContactEmail, FoundPerson, SystemContact};
pub use types::*;
pub use watching::ChangeWatch;

use nimbra_core::{discover, mail, mime};

/// The engine's version. Memory only.
#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Parses one raw RFC 5322 message (a `.eml`): its people, body as text blocks and HTML,
/// and attachments (whose ids are their position, for this message only). `None` when it
/// is not a message. Its `authenticity` is `unknown`: no provider of the user's took it in.
/// Memory only.
#[uniffi::export]
pub fn parse_message(raw: Vec<u8>) -> Option<MailMessage> {
    mime::message(
        &raw,
        "local",
        &mail::Receiver::Nobody,
        &nimbra_core::smime::Keys::none(),
    )
    .map(|message| MailMessage::from(&message))
}

/// The servers of a well-known provider for this address, without the network. `None`
/// when it is not one (then `Engine::discover_servers` asks around). Memory only.
#[uniffi::export]
pub fn known_servers(email: String) -> Option<Discovery> {
    discover::known(&email).map(Discovery::from)
}

/// The host of a JMAP `session_url` (with its port, when not 443) when it is of another
/// organisation than the address `email`, as `JmapDiscovery::foreign_host` says it for one
/// found: for a session URL typed in or kept. The app shows it and gets the user's
/// agreement before it sends a password or token there. `None` for Fastmail's session and a
/// server under the address's domain or of its registered domain. Memory only.
#[uniffi::export]
pub fn jmap_foreign_host(session_url: String, email: String) -> Option<String> {
    nimbra_core::jmap::foreign_host(&session_url, &email)
}

/// Whether a message from `address` shows its remote images: every message's with
/// `Preferences::load_images` on, else a sender's in `Preferences::images_from`: by its
/// address unless the message failed DMARC (`authenticity` is `fail`), by its domain only
/// when it passed (`pass`), so a sender forged where it can be told never loads them.
/// Memory only.
#[uniffi::export]
pub fn images_load(preferences: &Preferences, address: String, authenticity: Authenticity) -> bool {
    preferences.load_images
        || nimbra_core::remote_images::trusted(
            &preferences.images_from,
            &address,
            authenticity.into(),
        )
}

/// What `Preferences::images_from` keeps for `address`: the address in lower case, or with
/// `whole_domain` its domain. `None` when it is not an address. Memory only.
#[uniffi::export]
pub fn images_entry(address: String, whole_domain: bool) -> Option<String> {
    nimbra_core::remote_images::entry(&address, whole_domain)
}

/// Whether `Preferences::images_from` has an entry that takes in `address`, its own or its
/// domain's, whatever its message's DMARC said: for a menu that offers to add or remove it.
/// Memory only.
#[uniffi::export]
pub fn images_listed(images_from: Vec<String>, address: String) -> bool {
    nimbra_core::remote_images::listed(&images_from, &address)
}

/// The action that undoes `action`, if there is one (Undo after Done is Move to Inbox).
/// Memory only.
#[uniffi::export]
pub fn undo_action(action: ThreadAction) -> Option<ThreadAction> {
    action.change().inverse().map(ThreadAction::from_change)
}

/// The times the Snooze menu offers from now: the quick times, then the two reminders.
/// Memory only.
#[uniffi::export]
pub fn snooze_times() -> Vec<SnoozeTime> {
    snooze_times_at(chrono::Local::now())
}

/// `snooze_times` from `now`.
fn snooze_times_at(now: chrono::DateTime<chrono::Local>) -> Vec<SnoozeTime> {
    use nimbra_core::snooze::{self, MenuTime, Quick};
    let mut times: Vec<SnoozeTime> = snooze::quick_times(now)
        .into_iter()
        .map(|(kind, when)| SnoozeTime {
            kind: match kind {
                Quick::LaterToday => SnoozeKind::LaterToday,
                Quick::InThreeHours => SnoozeKind::InThreeHours,
                Quick::Tomorrow => SnoozeKind::Tomorrow,
                Quick::TomorrowEvening => SnoozeKind::TomorrowEvening,
                Quick::ThisWeekend => SnoozeKind::ThisWeekend,
                Quick::NextWeek => SnoozeKind::NextWeek,
            },
            until_ms: when.timestamp_millis(),
            only_if_no_reply: false,
        })
        .collect();
    times.extend(
        snooze::menu_times(now)
            .into_iter()
            .filter(|(kind, _)| kind.no_reply())
            .map(|(kind, when)| SnoozeTime {
                kind: if kind == MenuTime::NoReplyInThreeDays {
                    SnoozeKind::NoReplyInThreeDays
                } else {
                    SnoozeKind::NoReplyInAWeek
                },
                until_ms: when.timestamp_millis(),
                only_if_no_reply: true,
            }),
    );
    times
}

/// A time typed in ("4:30 PM", "16:30", "430p", "noon"), as the Mac reads it: without AM
/// or PM, 1 to 7 is the afternoon. `None` when it is not a time. Memory only.
#[uniffi::export]
pub fn parse_time(text: String) -> Option<TimeOfDay> {
    nimbra_core::snooze::parse_time(&text).map(|(hour, minute)| TimeOfDay { hour, minute })
}

/// When a day picked in a calendar comes back, at a time of day, in the device's time
/// zone. `None` for a time already gone by (or not on the clock that day). Memory only.
#[uniffi::export]
pub fn day_time(year: i32, month: u32, day: u32, time: TimeOfDay) -> Option<i64> {
    let date = chrono::NaiveDate::from_ymd_opt(year, month, day)?;
    nimbra_core::snooze::day_time(date, (time.hour, time.minute), chrono::Local::now())
        .map(|when| when.timestamp_millis())
}

/// How long to wait before each `Engine::learn_contacts` step, so learning addresses never
/// competes with the mail being read. Memory only.
#[uniffi::export]
pub fn contact_scan_pause_seconds() -> u32 {
    nimbra_core::contacts::SCAN_PAUSE.as_secs() as u32
}

/// The colours an account (`Engine::set_account_color`) or a label
/// (`Engine::set_label_color`) can be given, in the order the Mac shows them: Gmail's own,
/// so a label's shows in Gmail as it is. Memory only.
#[uniffi::export]
pub fn color_palette() -> Vec<PaletteColor> {
    nimbra_core::label_colors::PALETTE
        .iter()
        .map(|(name, hex)| PaletteColor {
            name: name.to_string(),
            hex: hex.to_string(),
        })
        .collect()
}

/// Whether this is one email address, as the engine checks it. Memory only.
#[uniffi::export]
pub fn is_email_address(text: String) -> bool {
    mail::is_address(text.trim())
}

/// The search for mail exchanged with a person picked from `searchPeople`: from them, to
/// them or copied to them, as `with:` and the address, to pass to `Engine.search` (alone or
/// with other words). It means the same on every kind of account. `nil` when it is not one
/// address that can be searched for. Memory only, no network.
#[uniffi::export]
pub fn people_search_query(address: String) -> Option<String> {
    mail::people_search_query(&address)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = b"From: Ana Lima <ana@example.com>\r\n\
To: Ben <ben@example.org>\r\n\
Subject: Lunch\r\n\
Date: Tue, 3 Nov 2026 10:00:00 +0000\r\n\
Message-ID: <lunch-1@example.com>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Friday at noon?\r\n";

    #[test]
    fn a_message_is_parsed_into_people_and_text() {
        let message = parse_message(SAMPLE.to_vec()).unwrap();
        assert_eq!(message.from.address, "ana@example.com");
        assert_eq!(message.to[0].address, "ben@example.org");
        assert_eq!(message.message_id, "<lunch-1@example.com>");
        assert!(message.text.contains("Friday at noon?"), "{}", message.text);
    }

    #[test]
    fn known_providers_are_found_offline() {
        match known_servers("someone@gmail.com".into()) {
            Some(Discovery::Google { servers }) => {
                assert_eq!(servers.username, "someone@gmail.com");
                assert_eq!(servers.imap.host, "imap.gmail.com");
                assert_eq!(servers.smtp.host, "smtp.gmail.com");
            }
            other => panic!("{other:?}"),
        }
        match known_servers("someone@outlook.com".into()) {
            Some(Discovery::NeedsOAuth { provider }) => assert_eq!(provider, "Microsoft"),
            other => panic!("{other:?}"),
        }
        assert_eq!(known_servers("someone@example.invalid".into()), None);
    }

    #[test]
    fn snooze_times_are_ahead_and_typed_times_read_as_on_the_mac() {
        use chrono::TimeZone as _;
        // Fixed clocks: a Sunday just after midnight offers the fewest (next week is
        // tomorrow morning), a Wednesday morning the most.
        for (day, hour, minute, offered) in [(29, 0, 5, 5), (29, 22, 30, 5), (25, 10, 0, 7)] {
            let now = chrono::Local
                .with_ymd_and_hms(2026, 11, day, hour, minute, 0)
                .single()
                .unwrap();
            let times = snooze_times_at(now);
            assert_eq!(times.len(), offered, "{now}");
            assert!(times.iter().all(|t| t.until_ms > now.timestamp_millis()));
            assert_eq!(times.iter().filter(|t| t.only_if_no_reply).count(), 2);
        }
        // The exported one is the same from the clock now.
        let now = chrono::Utc::now().timestamp_millis();
        let times = snooze_times();
        assert!(times.len() >= 5);
        assert!(times.iter().all(|t| t.until_ms > now));
        assert_eq!(
            parse_time("430p".into()),
            Some(TimeOfDay {
                hour: 16,
                minute: 30
            })
        );
        assert_eq!(parse_time("soon".into()), None);
        assert_eq!(day_time(2000, 1, 1, TimeOfDay { hour: 9, minute: 0 }), None);
    }

    #[test]
    fn a_signature_is_sent_apart_and_found_again() {
        let html = message_html(
            "<div>Hi</div>".into(),
            Some("<b>Luan</b>".into()),
            Some("On Tue, Ana wrote:\n> old".into()),
        );
        let parts = split_draft_html(html);
        assert_eq!(parts.signature.as_deref(), Some("<b>Luan</b>"));
        assert!(parts.written.contains("Hi") && !parts.written.contains("old"));
        assert_eq!(text_to_html("a<b".into()), "<div>a&lt;b</div>");
    }

    #[test]
    fn a_draft_edited_again_keeps_its_quote_as_it_was() {
        let html = message_html(
            "<div>Hi</div>".into(),
            None,
            Some("On Tue, Ana wrote:\n> old".into()),
        );
        let parts = draft_parts(html.clone()).unwrap();
        assert_eq!(parts.written, "<div>Hi</div>");
        assert!(parts.quote.contains("On Tue, Ana wrote:"));
        assert_eq!(message_html_quoting(parts.written, None, parts.quote), html);
        assert!(draft_parts("<div>Hi</div>".into()).is_none());
    }

    #[test]
    fn a_person_picked_is_searched_with_their_address() {
        assert_eq!(
            people_search_query("ana@example.com".into()).as_deref(),
            Some("with:ana@example.com")
        );
        assert_eq!(people_search_query("ana@example.com OR x".into()), None);
    }

    #[test]
    fn undo_reverses_done_and_star() {
        assert_eq!(
            undo_action(ThreadAction::Done),
            Some(ThreadAction::MoveToInbox)
        );
        assert_eq!(undo_action(ThreadAction::Star), Some(ThreadAction::Unstar));
        assert_eq!(undo_action(ThreadAction::MarkRead), None);
    }
}
