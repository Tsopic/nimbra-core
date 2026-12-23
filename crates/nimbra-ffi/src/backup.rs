//! Settings › Backup: what is set up in Nimbra, exported to one file and imported from it
//! (`nimbra_core::backup`), the same file the Mac writes and reads. The app picks where it
//! goes and where it comes from (the system's file picker); the engine makes the bytes,
//! checks a file and puts it in place.
//!
//! The file never holds a sign-in (passwords and tokens stay in the Keychain), mail, or a
//! certificate trusted on one device. Accounts are kept by their address, so a Mac's file
//! brings its accounts here: those not here yet are added signed out, to sign in to.

use nimbra_core::backup::{self, Backup, Plan};

use crate::engine::{Engine, locked};
use crate::error::{NimbraError, Result};

/// The preferences a backup made here leaves out: the Mac's own (its theme, interface
/// size, language, sidebar, how long it keeps mail, updates, usage counts, its
/// keyboard's Space moving on to the next unread and composing in a window of its own),
/// which this app neither shows nor changes. A Mac that
/// imports the file keeps its own for them (a preference missing from a file leaves the
/// setting as it is).
const MAC_ONLY: &[&str] = &[
    "theme",
    "theme_colors",
    "custom_colors",
    "interface_zoom",
    "language",
    "collapsed",
    "sidebar_hidden",
    "sidebar_auto_hide",
    "sidebar_order",
    "keep_mail",
    "usage_counts",
    "auto_update",
    "notification_pictures",
    "space_next_unread",
    "compose_in_window",
];

/// What importing a backup does (`Engine::review_settings_backup`), by the file's
/// addresses, to show before the user goes ahead.
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct BackupReview {
    /// The file's accounts that are on this device: what is set up for them (name,
    /// nickname, colour, typed aliases, signatures, label colours) is replaced.
    pub accounts: Vec<String>,
    /// The file's accounts that are not here and are added, signed out, with what is set up
    /// for them: each needs signing in to (`Account` with that address, then the sign-in
    /// for its kind).
    pub added: Vec<String>,
    /// The file's accounts that are not here and that it cannot add (it has no connection
    /// for them, as a file from before connections were kept): add them, then import again.
    pub missing: Vec<String>,
    /// How many Spaces the file brings, replacing the device's ("Its 3 Spaces replace
    /// yours."); 0 when it has fewer than two, and the device's are left as they are.
    #[uniffi(default = 0)]
    pub spaces: u32,
}

impl BackupReview {
    fn of(plan: Plan, backup: &Backup) -> Self {
        BackupReview {
            accounts: plan.accounts,
            added: plan.added,
            missing: plan.missing,
            spaces: crate::spaces::spaces_in(&backup.spaces),
        }
    }
}

/// The name a backup is offered under ("Nimbra Settings.json"), as on the Mac. Memory only.
#[uniffi::export]
pub fn settings_backup_file_name() -> String {
    backup::FILE_NAME.to_string()
}

/// A file to import, read and checked: why it is not one, in words to show.
fn read(bytes: &[u8]) -> Result<Backup> {
    Backup::read(bytes).map_err(|why| NimbraError::invalid(why.to_string()))
}

#[uniffi::export]
impl Engine {
    /// The backup of what is set up here, as the file's bytes (JSON) for the app to write
    /// where the user picks (`settings_backup_file_name`): the preferences this app has,
    /// and for each account how it is reached (Gmail, its servers, its JMAP server: never
    /// its password or token), its name, nickname, colour, typed aliases, signatures and
    /// label colours, by its address. The Mac imports it, and keeps its own preferences
    /// for what this app does not set. Memory only.
    pub fn export_settings(&self) -> Result<Vec<u8>> {
        let bytes = backup::export(&locked(&self.settings), Default::default())?;
        let mut file: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| NimbraError::Failed {
                message: e.to_string(),
            })?;
        if let Some(preferences) = file
            .get_mut("preferences")
            .and_then(serde_json::Value::as_object_mut)
        {
            for key in MAC_ONLY {
                preferences.remove(*key);
            }
        }
        serde_json::to_vec_pretty(&file).map_err(|e| NimbraError::Failed {
            message: e.to_string(),
        })
    }

    /// Reads a backup file (this app's or a Mac's) and says what importing it would do,
    /// changing nothing: for a review step before `import_settings_backup`. A file that is
    /// not a backup, too large, damaged or made by a newer version is `invalid`, with
    /// words to show. Memory only.
    pub fn review_settings_backup(&self, bytes: Vec<u8>) -> Result<BackupReview> {
        let backup = read(&bytes)?;
        Ok(BackupReview::of(
            backup.plan(&locked(&self.settings)),
            &backup,
        ))
    }

    /// Imports a backup file, as the Mac does: replaces the preferences it has and what is
    /// set up for each of its accounts that is here, and adds, signed out, those it has a
    /// connection for that are not (their sign-in is all that is left: `SignedOut` for each
    /// until then). Accounts here that the file does not have keep theirs. Every value is
    /// checked and held to what Settings allows; signatures are cleaned as typed ones are.
    /// What it did, as `review_settings_backup` said. Read `accounts` and `preferences`
    /// again after. Disk.
    pub fn import_settings_backup(&self, bytes: Vec<u8>) -> Result<BackupReview> {
        let backup = read(&bytes)?;
        let mut plan = Plan::default();
        self.change_settings(|settings| {
            plan = backup.apply(settings);
            Ok(())
        })?;
        // It may have changed how the accounts' inboxes are divided.
        self.tell_all_sorting();
        Ok(BackupReview::of(plan, &backup))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::{engine, engine_over, imap_account};
    use nimbra_core::settings::{AccountRef, Settings, ThemeChoice};
    use nimbra_core::{mail, servers};

    /// A Mac's backup: its own theme, an account with its servers set up, another with
    /// no connection, and none set as the default (the test engine is shared).
    fn mac_file(email: &str, without: &str) -> Vec<u8> {
        let mut mac = Settings {
            accounts: vec![
                AccountRef {
                    space: None,
                    shared_mailboxes: Vec::new(),
                    mailboxes: Default::default(),
                    id: "m1".into(),
                    email: email.into(),
                    name: "Mac Name".into(),
                    servers: Some(servers::Servers {
                        username: email.into(),
                        imap: servers::Server::new("imap.example.com", 993, servers::Security::Tls),
                        smtp: servers::Server::new("smtp.example.com", 465, servers::Security::Tls),
                    }),
                    oauth: None,
                    aliases: Vec::new(),
                    jmap: None,
                    own: Default::default(),
                    nickname: "Home".into(),
                    color: Some("#4a86e8".into()),
                },
                AccountRef {
                    space: None,
                    shared_mailboxes: Vec::new(),
                    mailboxes: Default::default(),
                    id: "m2".into(),
                    email: without.into(),
                    name: String::new(),
                    servers: None,
                    oauth: None,
                    aliases: Vec::new(),
                    jmap: None,
                    own: Default::default(),
                    nickname: String::new(),
                    color: None,
                },
            ],
            ..Settings::default()
        };
        mac.theme = ThemeChoice::Dark;
        mac.set_label_color("m1", "INBOX/Bills", Some("#fb4c2f"));
        let bytes = backup::export(&mac, Default::default()).unwrap();
        let mut file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        // The shared engine's preferences and default account stay as they are.
        file.as_object_mut().unwrap().remove("preferences");
        for account in file["accounts"].as_array_mut().unwrap() {
            account["default"] = false.into();
        }
        file["accounts"][1]
            .as_object_mut()
            .unwrap()
            .remove("connection");
        serde_json::to_vec(&file).unwrap()
    }

    #[test]
    fn a_backup_never_holds_a_password_or_the_macs_own_preferences() {
        // An engine of its own: on the shared one, other tests add and remove accounts
        // between the export and its review.
        let id = mail::new_account_id().unwrap();
        let engine = engine_over(Settings {
            accounts: vec![imap_account(&id, "backed-up@example.com")],
            ..Settings::default()
        });
        servers::store_password(&id, "hunter2-not-in-the-file").unwrap();
        let bytes = engine.export_settings().unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("backed-up@example.com"));
        let file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let preferences = file["preferences"].as_object().unwrap();
        assert!(preferences.contains_key("undo_send"));
        assert!(preferences.contains_key("attachments_above"));
        for key in MAC_ONLY {
            assert!(!preferences.contains_key(*key), "{key}");
        }
        // It reads back as a backup, and this device has every account in it.
        let review = engine.review_settings_backup(bytes).unwrap();
        assert_eq!(review.accounts, ["backed-up@example.com"]);
        assert!(review.added.is_empty() && review.missing.is_empty());
        assert_eq!(settings_backup_file_name(), "Nimbra Settings.json");
    }

    #[test]
    fn a_macs_backup_adds_its_accounts_signed_out_and_names_those_it_cannot() {
        let engine = engine();
        let email = format!("mac-{}@example.com", mail::random_hex(4).unwrap());
        let without = format!("gone-{}@example.com", mail::random_hex(4).unwrap());
        let file = mac_file(&email, &without);
        let review = engine.review_settings_backup(file.clone()).unwrap();
        assert_eq!(review.added, std::slice::from_ref(&email));
        assert_eq!(review.missing, std::slice::from_ref(&without));
        assert!(!engine.accounts().iter().any(|a| a.email == email));

        assert_eq!(engine.import_settings_backup(file.clone()).unwrap(), review);
        let added = engine
            .accounts()
            .into_iter()
            .find(|a| a.email == email)
            .unwrap();
        assert_eq!(added.kind, crate::AccountKind::Imap);
        assert_eq!(added.nickname, "Home");
        assert_eq!(added.color.as_deref(), Some("#4a86e8"));
        assert!(!engine.accounts().iter().any(|a| a.email == without));
        assert_eq!(
            locked(&engine.settings).label_color(&added.id, "INBOX/Bills"),
            Some("#fb4c2f")
        );
        // Signed out: its password is the user's to give.
        assert!(matches!(
            engine.labels(added.id.clone()),
            Err(NimbraError::SignedOut { .. })
        ));
        // Again: it is here now.
        let again = engine.review_settings_backup(file).unwrap();
        assert_eq!(again.accounts, [email]);
        engine.remove_account(added.id).unwrap();
    }

    #[test]
    fn a_file_that_is_not_a_backup_is_refused_with_words_to_show() {
        let engine = engine();
        for bytes in [
            b"not json".to_vec(),
            br#"{"kind":"something-else","format":1}"#.to_vec(),
            br#"{"kind":"nimbra-settings","format":99}"#.to_vec(),
        ] {
            match engine.review_settings_backup(bytes.clone()) {
                Err(NimbraError::Invalid { message }) => assert!(message.contains("backup")),
                other => panic!("{other:?}"),
            }
            assert!(engine.import_settings_backup(bytes).is_err());
        }
    }
}
