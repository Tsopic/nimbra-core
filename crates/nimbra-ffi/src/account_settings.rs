//! `Engine`: what Settings keeps for each account, and for the people mail is from, as the
//! Mac keeps it (`nimbra_core::settings`): Always Bcc, an account turned off or muted, a
//! Space kept off the badge, the folders an account uses for Archive, Trash, Spam, Sent and
//! Drafts, Microsoft 365 shared mailboxes, avatar colours, and the first signature of a new
//! account.

use std::sync::{Arc, Weak};

use nimbra_core::mail;
use nimbra_core::sending::{Job, Stage};
use nimbra_core::settings::{Mailboxes, Settings};
use nimbra_core::{accounts, label_colors};

use crate::engine::{Engine, kind_of, locked};
use crate::error::{NimbraError, Result};
use crate::types::*;

/// A job an account's folder does that Settings can give another folder
/// (`Engine::role_folders`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FolderRole {
    Archive,
    Trash,
    Spam,
    Sent,
    Drafts,
}

impl From<FolderRole> for mail::Role {
    fn from(role: FolderRole) -> Self {
        match role {
            FolderRole::Archive => mail::Role::Archive,
            FolderRole::Trash => mail::Role::Trash,
            FolderRole::Spam => mail::Role::Spam,
            FolderRole::Sent => mail::Role::Sent,
            FolderRole::Drafts => mail::Role::Drafts,
        }
    }
}

impl FolderRole {
    fn of(role: mail::Role) -> Option<Self> {
        Some(match role {
            mail::Role::Archive => FolderRole::Archive,
            mail::Role::Trash => FolderRole::Trash,
            mail::Role::Spam => FolderRole::Spam,
            mail::Role::Sent => FolderRole::Sent,
            mail::Role::Drafts => FolderRole::Drafts,
            mail::Role::Inbox => return None,
        })
    }
}

/// Which folder does one job for an account (`Engine::role_folders`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RoleFolder {
    pub role: FolderRole,
    /// The label id chosen for it in Settings (`Engine::set_role_folder`); `None` for the
    /// server's own.
    pub chosen: Option<String>,
    /// The server's own folder for it, as one of the account's labels (its id, as `chosen`
    /// takes it), when known: `None` before the folders were first listed, and where the job
    /// is the server's own (Gmail).
    pub server_label_id: Option<String>,
    /// That folder's name (its path), to show as "Server default (Archive)".
    pub server_label_name: Option<String>,
}

/// Whether a message handed out to send is still on its way: held for its undo time, or
/// out, and not waiting for the connection (that one waits in the store).
fn on_its_way(job: &Job, waiting: &[Arc<Job>]) -> bool {
    matches!(job.stage(), Stage::Held | Stage::Out)
        && !waiting.iter().any(|w| std::ptr::eq(&**w, job))
}

impl Engine {
    /// Keeps `job` among the messages on their way, for `still_sending`.
    pub(crate) fn track_send(&self, job: &Arc<Job>) {
        let mut in_flight = locked(&self.in_flight);
        in_flight.retain(|weak| weak.strong_count() > 0);
        in_flight.push(Arc::downgrade(job));
    }

    /// The (account, thread) of each reply still on its way (`still_sending`'s kind).
    pub(crate) fn sending_threads(&self) -> Vec<(String, String)> {
        let waiting = locked(&self.waiting).clone();
        locked(&self.in_flight)
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|job| {
                on_its_way(
                    job,
                    waiting.get(&job.account).map_or(&[][..], Vec::as_slice),
                )
            })
            .filter_map(|job| {
                let reply = job.mail().1.reply.as_ref()?.thread_id.clone();
                Some((job.account.clone(), reply))
            })
            .collect()
    }

    /// Whether a message from `account` is still on its way (as the Mac's `still_sending`):
    /// one the app holds (`OutgoingSend`), held for its undo time or out, and not waiting for
    /// the connection.
    pub(crate) fn still_sending(&self, account: &str) -> bool {
        let waiting = locked(&self.waiting)
            .get(account)
            .cloned()
            .unwrap_or_default();
        locked(&self.in_flight)
            .iter()
            .filter_map(Weak::upgrade)
            .any(|job| job.account == account && on_its_way(&job, &waiting))
    }
}

/// Whether `account`'s unread counts on the app's badge, as the Mac counts it: not for an
/// account turned off or muted, nor in a Space muted or kept off the badge.
pub(crate) fn badges(settings: &Settings, account: &str) -> bool {
    !settings.is_off(account)
        && !settings.muted_accounts.contains(account)
        && settings.badges_account(account)
}

fn no_such_account() -> NimbraError {
    NimbraError::invalid("There is no such account.")
}

fn has_account(settings: &Settings, id: &str) -> bool {
    settings.accounts.iter().any(|a| a.id == id)
}

/// The roles Settings offers for an account of this kind: Gmail only Archive (a label Done
/// adds); its Trash, Spam, Sent and Drafts are Gmail's own.
fn roles_for(kind: AccountKind) -> Vec<mail::Role> {
    if kind == AccountKind::Gmail {
        vec![mail::Role::Archive]
    } else {
        Mailboxes::ROLES.to_vec()
    }
}

#[uniffi::export]
impl Engine {
    // -------------------------------------------------------------- Always Bcc

    /// Sets the addresses every message the account sends gets as Bcc (Always Bcc): each
    /// trimmed, kept only when it is an address and once (case aside), in the order given;
    /// none turns it off. The app puts them in Bcc as a message from the account starts
    /// (`Account::always_bcc`), where they can still be taken out, as on the Mac. The
    /// addresses kept. Disk.
    pub fn set_always_bcc(
        &self,
        account_id: String,
        addresses: Vec<String>,
    ) -> Result<Vec<String>> {
        let mut kept = Vec::new();
        self.change_settings(|settings| {
            if !has_account(settings, &account_id) {
                return Err(no_such_account());
            }
            settings.set_always_bcc_of(&account_id, &addresses);
            kept = settings.always_bcc_of(&account_id).to_vec();
            Ok(())
        })?;
        Ok(kept)
    }

    // -------------------------------------------------------------- on and off

    /// Turns an account off: it stays with its sign-in, kept mail and settings
    /// (`Account::off`), but is no longer checked, listed, counted, notified about or sent
    /// from until it is turned on again: every call that opens it is refused (`invalid`,
    /// "This account is turned off..."), the every-account mailboxes and the badge leave it
    /// out, and it is no longer the default account. Its connection is closed; changes and
    /// messages waiting for the connection stay in its store until it is on again. Refused
    /// (`invalid`) while a message from it is still on its way (held for its undo time or
    /// out): try again once it went. The last account on stays on: then `false`, else
    /// whether it was turned off. Disk.
    pub fn turn_account_off(&self, account_id: String) -> Result<bool> {
        if self.still_sending(&account_id) {
            return Err(NimbraError::invalid(
                "A message from this account is still being sent. Try again once it has gone.",
            ));
        }
        let mut off = false;
        self.change_settings(|settings| {
            if !has_account(settings, &account_id) {
                return Err(no_such_account());
            }
            off = accounts::turn_off(settings, &account_id);
            Ok(())
        })?;
        if off {
            locked(&self.open).remove(&account_id);
        }
        Ok(off)
    }

    /// Turns an account that was off on again, in its place. Whether it was off. Disk.
    pub fn turn_account_on(&self, account_id: String) -> Result<bool> {
        let mut on = false;
        self.change_settings(|settings| {
            if !has_account(settings, &account_id) {
                return Err(no_such_account());
            }
            on = accounts::turn_on(settings, &account_id);
            Ok(())
        })?;
        Ok(on)
    }

    // -------------------------------------------------------------- notifications

    /// Mutes an account's new mail, or not (`Account::muted`), as Settings › Notifications
    /// does on the Mac: it still syncs and shows its unread in the app, but sends no
    /// notification (`SyncResult::notify` is false), even in All inboxes, and is left off
    /// the badge. The Mac and a settings backup share it. Disk.
    pub fn mute_account(&self, account_id: String, muted: bool) -> Result<()> {
        self.change_settings(|settings| {
            if !has_account(settings, &account_id) {
                return Err(no_such_account());
            }
            if muted {
                settings.muted_accounts.insert(account_id);
            } else {
                settings.muted_accounts.remove(&account_id);
            }
            Ok(())
        })
    }

    /// Whether new mail of the account notifies, as `check_for_changes` decides it:
    /// notifications on, the account neither muted nor turned off, and its Space not muted.
    /// For a push that arrives while the app runs (the Notification Service Extension reads
    /// no settings: the app shares this with it, as it shares the blocked senders). Memory
    /// only.
    pub fn notifies_account(&self, account_id: String) -> bool {
        let settings = locked(&self.settings);
        settings.notifies_account(&account_id) && !settings.is_off(&account_id)
    }

    /// Keeps a Space's accounts' unread off the badge, or counts it again
    /// (`Space::hidden_from_badge`); their new mail still notifies. Disk.
    pub fn hide_space_from_badge(&self, space_id: String, hidden: bool) -> Result<()> {
        self.change_settings(|settings| {
            if !settings.spaces.iter().any(|s| s.id == space_id) {
                return Err(NimbraError::invalid("There is no such Space."));
            }
            settings.hide_space_from_badge(&space_id, hidden);
            Ok(())
        })
    }

    // -------------------------------------------------------------- role folders

    /// The folders the account uses for Archive, Trash, Spam, Sent and Drafts, in the order
    /// Settings lists them: each the one chosen, and the server's own. Gmail has only
    /// Archive (a label Done adds as it takes mail out of the inbox). Opens the account; no
    /// network of its own (the server's folders as last listed: `labels` lists them).
    pub fn role_folders(&self, account_id: String) -> Result<Vec<RoleFolder>> {
        let account = self.account(&account_id)?.ok_or_else(no_such_account)?;
        let open = self.connect(&account_id)?;
        let server = open.client.role_folders();
        Ok(roles_for(kind_of(&account))
            .into_iter()
            .filter_map(|role| {
                let own = server.iter().find(|(r, _)| *r == role).map(|(_, l)| l);
                Some(RoleFolder {
                    role: FolderRole::of(role)?,
                    chosen: account.mailboxes.get(role).map(str::to_string),
                    server_label_id: own.map(|l| l.id.clone()),
                    server_label_name: own.map(|l| l.name.clone()),
                })
            })
            .collect())
    }

    /// Chooses the folder (`label_id`, one of the account's `labels`) the account uses for
    /// `role`, or the server's own with `None`. A folder chosen for another role is taken
    /// off it: one folder does one job. Gmail takes only Archive (`unsupported` for the
    /// rest). The account connects again to use it, as on the Mac: the next call opens it.
    /// Disk.
    pub fn set_role_folder(
        &self,
        account_id: String,
        role: FolderRole,
        label_id: Option<String>,
    ) -> Result<()> {
        let account = self.account(&account_id)?.ok_or_else(no_such_account)?;
        let role = mail::Role::from(role);
        if !roles_for(kind_of(&account)).contains(&role) {
            return Err(NimbraError::Unsupported);
        }
        if account.mailboxes.get(role) == label_id.as_deref().map(str::trim) {
            return Ok(());
        }
        self.change_settings(|settings| {
            let entry = settings
                .accounts
                .iter_mut()
                .find(|a| a.id == account_id)
                .ok_or_else(no_such_account)?;
            entry.mailboxes.set(role, label_id.as_deref());
            Ok(())
        })?;
        locked(&self.open).remove(&account_id);
        Ok(())
    }

    // -------------------------------------------------------------- shared mailboxes

    /// Adds a Microsoft 365 shared mailbox to a Microsoft account, once Microsoft lets the
    /// account's user into it: an IMAP sign-in with the account's own sign-in and the
    /// mailbox's address (`accounts::check_shared_mailbox`). Refused (`invalid`, with words
    /// to show) before Microsoft is asked when it is not an address, is the account's own
    /// address or an alias, is there already, the account is not Microsoft's or has as many
    /// as it opens; then `failed` when the user has no Full Access to it or IMAP is off for
    /// it (Exchange does not tell them apart), `signed_out` or `offline`. The account
    /// connects again with it: its folders come with `labels` (`Label::shared`). Network.
    pub fn add_shared_mailbox(&self, account_id: String, address: String) -> Result<()> {
        let account = self.account(&account_id)?.ok_or_else(no_such_account)?;
        account
            .clone()
            .add_shared_mailbox(&address)
            .map_err(|refused| NimbraError::invalid(refused.to_string()))?;
        let credential = accounts::stored_credential(&account.id, Some(self.microsoft()?))?
            .ok_or_else(|| NimbraError::SignedOut {
                account_id: Some(account.id.clone()),
            })?;
        accounts::check_shared_mailbox(&account, credential, &address)
            .map_err(|error| NimbraError::from(error).for_account(&account.id))?;
        self.change_settings(|settings| {
            settings
                .accounts
                .iter_mut()
                .find(|a| a.id == account_id)
                .ok_or_else(no_such_account)?
                .add_shared_mailbox(&address)
                .map_err(|refused| NimbraError::invalid(refused.to_string()))?;
            Ok(())
        })?;
        locked(&self.open).remove(&account_id);
        Ok(())
    }

    /// Takes a shared mailbox (by address, any case) off an account; the account connects
    /// again without it. Whether it had it. Disk.
    pub fn remove_shared_mailbox(&self, account_id: String, address: String) -> Result<bool> {
        let mut removed = false;
        self.change_settings(|settings| {
            removed = settings
                .accounts
                .iter_mut()
                .find(|a| a.id == account_id)
                .ok_or_else(no_such_account)?
                .remove_shared_mailbox(&address);
            Ok(())
        })?;
        if removed {
            locked(&self.open).remove(&account_id);
        }
        Ok(removed)
    }

    // -------------------------------------------------------------- people

    /// The colour picked for the avatar of `address` (any case) where no picture shows
    /// (`#rrggbb`, one of `color_palette()`), if one was; the user's own addresses too.
    /// Memory only.
    pub fn avatar_color(&self, address: String) -> Option<String> {
        locked(&self.settings)
            .avatar_color(&address)
            .map(str::to_string)
    }

    /// Picks the colour of the avatar of `address` where no picture shows: one of
    /// `color_palette()`'s (any case), or `None` (or any other colour) for the one its
    /// address gives. Shared with the Mac and a settings backup. Disk.
    pub fn set_avatar_color(&self, address: String, color: Option<String>) -> Result<()> {
        if address.trim().is_empty() {
            return Err(NimbraError::invalid("That is not an email address."));
        }
        let color = color.filter(|c| {
            label_colors::normalize(c)
                .is_some_and(|c| label_colors::PALETTE.iter().any(|(_, p)| *p == c))
        });
        self.change_settings(|settings| {
            settings.set_avatar_color(&address, color.as_deref());
            Ok(())
        })
    }

    // -------------------------------------------------------------- signatures

    /// Gives a newly added account its first signature, as the Mac does: `line` (the app's
    /// translation of "Sent with Nimbra"), with the word "Nimbra" a link to nimbra.me. Only
    /// when the account has no signature yet (a shared one counts): call it once, right
    /// after the account is added, never again, so one the user edits or deletes is never
    /// put back. Disk.
    pub fn add_sent_with_signature(&self, account_id: String, line: String) -> Result<()> {
        self.change_settings(|settings| {
            if !has_account(settings, &account_id) {
                return Err(no_such_account());
            }
            settings.add_sent_with_signature(&account_id, &line);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::{engine, engine_over, fake_account, imap_account};

    fn three() -> Settings {
        Settings {
            accounts: vec![
                imap_account("a1", "one@example.com"),
                imap_account("a2", "two@example.com"),
                imap_account("a3", "three@example.com"),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn an_account_turned_off_or_muted_is_said_and_left_off_the_badge() {
        let mut settings = three();
        settings.notifications = true;
        assert!(accounts::turn_off(&mut settings, "a2"));
        settings.muted_accounts.insert("a3".into());
        assert!(badges(&settings, "a1"));
        assert!(!badges(&settings, "a2"));
        assert!(!badges(&settings, "a3"));
        let engine = engine_over(settings);
        let listed = engine.accounts();
        assert_eq!(
            listed.iter().map(|a| (a.off, a.muted)).collect::<Vec<_>>(),
            [(false, false), (true, false), (false, true)]
        );
        assert!(engine.notifies_account("a1".into()));
        assert!(!engine.notifies_account("a2".into()));
        assert!(!engine.notifies_account("a3".into()));
        assert_eq!(engine.space_accounts(), ["a1", "a3"]);
    }

    #[test]
    fn a_space_kept_off_the_badge_still_notifies() {
        let mut settings = three();
        settings.notifications = true;
        let work = settings.add_space("Personal", "Work", None, None);
        settings.set_account_space("a1", &work);
        settings.hide_space_from_badge(&work, true);
        assert!(!badges(&settings, "a1"));
        assert!(badges(&settings, "a2"));
        let engine = engine_over(settings);
        assert!(engine.notifies_account("a1".into()));
        let spaces = engine.spaces();
        let hidden: Vec<bool> = spaces.iter().map(|s| s.hidden_from_badge).collect();
        assert_eq!(hidden, [false, true]);
    }

    #[test]
    fn gmail_offers_only_archive_and_others_every_role() {
        assert_eq!(roles_for(AccountKind::Gmail), [mail::Role::Archive]);
        assert_eq!(roles_for(AccountKind::Imap).len(), 5);
        assert_eq!(FolderRole::of(mail::Role::Inbox), None);
        assert_eq!(
            FolderRole::of(mail::Role::from(FolderRole::Sent)),
            Some(FolderRole::Sent)
        );
    }

    #[test]
    fn account_settings_are_kept_and_listed() {
        let engine = engine();
        let (id, _fake) = fake_account(&engine, "parity@example.com");
        let kept = engine
            .set_always_bcc(
                id.clone(),
                vec![
                    " log@example.com ".into(),
                    "LOG@example.com".into(),
                    "nope".into(),
                ],
            )
            .unwrap();
        assert_eq!(kept, ["log@example.com"]);
        engine.mute_account(id.clone(), true).unwrap();
        let account = engine.accounts().into_iter().find(|a| a.id == id).unwrap();
        assert_eq!(account.always_bcc, ["log@example.com"]);
        assert!(account.muted && !account.off);
        assert!(!engine.notifies_account(id.clone()));
        engine.mute_account(id.clone(), false).unwrap();
        assert!(
            engine
                .set_always_bcc(id.clone(), Vec::new())
                .unwrap()
                .is_empty()
        );

        let blue = label_colors::PALETTE[0].1.to_string();
        engine
            .set_avatar_color("Ana@Example.com".into(), Some(blue.to_uppercase()))
            .unwrap();
        assert_eq!(engine.avatar_color("ana@example.com".into()), Some(blue));
        engine
            .set_avatar_color("ana@example.com".into(), Some("#123456".into()))
            .unwrap();
        assert_eq!(engine.avatar_color("ana@example.com".into()), None);

        engine
            .add_sent_with_signature(id.clone(), "Sent with Nimbra".into())
            .unwrap();
        let first = engine.signatures(id.clone());
        assert_eq!(first.len(), 1);
        assert!(first[0].html.contains("https://nimbra.me/?ref=signature"));
        // Never a second time, nor over one the user has.
        engine
            .add_sent_with_signature(id.clone(), "Sent with Nimbra".into())
            .unwrap();
        assert_eq!(engine.signatures(id.clone()).len(), 1);

        assert!(engine.mute_account("nobody".into(), true).is_err());
        assert!(
            engine
                .remove_shared_mailbox(id.clone(), "x@example.com".into())
                .is_ok()
        );
        engine.remove_account(id).unwrap();
    }

    /// `settings`' engine with a fake connection for `id`, as if it had been opened.
    fn with_fake(settings: Settings, id: &str) -> Engine {
        let engine = engine_over(settings);
        let client: Arc<mail::Client> = nimbra_core::testing::Fake::new("one@example.com");
        locked(&engine.open).insert(
            id.to_string(),
            Arc::new(crate::engine::Open {
                client,
                store: Arc::new(nimbra_core::store::Store::temp()),
            }),
        );
        engine
    }

    fn message(reply_to_thread: Option<&str>) -> OutgoingMessage {
        OutgoingMessage {
            to: "ana@example.com".into(),
            cc: String::new(),
            bcc: String::new(),
            subject: "Hello".into(),
            body: "Hi Ana".into(),
            html: None,
            files: Vec::new(),
            kept: Vec::new(),
            reply: reply_to_thread.map(|thread| ReplyRef {
                thread_id: thread.into(),
                message_id: "<m@example.com>".into(),
                references: Vec::new(),
            }),
            from: None,
            reply_to: None,
            protection: None,
        }
    }

    #[test]
    fn an_account_turned_off_is_never_opened_and_left_out_of_every_list() {
        let mut settings = three();
        settings.dock_badge = true;
        assert!(accounts::turn_off(&mut settings, "a2"));
        // Even with its connection still open, as one made before it was turned off.
        let engine = with_fake(settings, "a2");
        for result in [
            engine.cached_threads("a2".into(), Mailbox::Inbox).map(drop),
            engine
                .refresh_mailbox("a2".into(), Mailbox::Inbox)
                .map(drop),
            engine.check_for_changes("a2".into(), None).map(drop),
            engine.unsent("a2".into()).map(drop),
            engine
                .queue_send("a2".into(), message(None), None)
                .map(drop),
        ] {
            match result {
                Err(NimbraError::Invalid { message }) => assert_eq!(message, crate::engine::OFF),
                other => panic!("{other:?}"),
            }
        }
        // The every-account lists and the badge pass over it rather than fail.
        assert!(!engine.listed_accounts().iter().any(|a| a.id == "a2"));
        assert!(engine.cached_every_mailbox(Mailbox::Inbox).is_ok());
        assert!(engine.badge_count().is_ok());
    }

    #[test]
    fn an_account_with_a_message_on_its_way_is_not_turned_off() {
        let engine = with_fake(three(), "a1");
        let send = engine.queue_send("a1".into(), message(None), None).unwrap();
        assert!(engine.still_sending("a1"));
        assert!(!engine.still_sending("a2"));
        // Refused before anything is saved.
        assert!(matches!(
            engine.turn_account_off("a1".into()),
            Err(NimbraError::Invalid { .. })
        ));
        assert!(!locked(&engine.settings).is_off("a1"));
        // Taken back, it is on its way no more; one the app let go of never counts.
        assert!(send.undo());
        assert!(!engine.still_sending("a1"));
        let dropped = engine.queue_send("a1".into(), message(None), None).unwrap();
        drop(dropped);
        assert!(!engine.still_sending("a1"));
    }

    #[test]
    fn a_draft_shows_on_its_row_except_in_drafts_scheduled_and_while_its_reply_goes() {
        let draft_row = |id: &str| {
            ThreadRow::from(&nimbra_core::listing::Row {
                id: Some(id.into()),
                message_labels: vec![vec!["INBOX".into()], vec!["DRAFT".into()]],
                ..Default::default()
            })
        };
        let sent_row = ThreadRow::from(&nimbra_core::listing::Row {
            id: Some("t3".into()),
            message_labels: vec![vec!["DRAFT".into(), "SENT".into()]],
            ..Default::default()
        });
        assert!(draft_row("t1").draft);
        assert!(!sent_row.draft);
        let engine = with_fake(three(), "a1");
        let shown = |view| {
            engine
                .shown_rows(Some("a1"), view, vec![draft_row("t1"), draft_row("t2")])
                .iter()
                .map(|r| r.draft)
                .collect::<Vec<_>>()
        };
        assert_eq!(shown(mail::View::Inbox), [true, true]);
        assert_eq!(shown(mail::View::Drafts), [false, false]);
        assert_eq!(shown(mail::View::Scheduled), [false, false]);
        // A reply to t2 is on its way: its draft is still there, but it is going.
        let reply = engine
            .queue_send("a1".into(), message(Some("t2")), None)
            .unwrap();
        assert_eq!(shown(mail::View::Inbox), [true, false]);
        // Another account's thread of the same id is not that one.
        let other = engine.shown_rows(Some("a2"), mail::View::Inbox, vec![draft_row("t2")]);
        assert!(other[0].draft);
        assert!(reply.undo());
        assert_eq!(shown(mail::View::Inbox), [true, true]);
    }

    #[test]
    fn a_shared_mailbox_is_refused_before_microsoft_is_asked() {
        let engine = engine();
        let (id, _fake) = fake_account(&engine, "notms@example.com");
        // Not a Microsoft account: refused without the network.
        assert!(matches!(
            engine.add_shared_mailbox(id.clone(), "team@example.com".into()),
            Err(NimbraError::Invalid { .. })
        ));
        engine.remove_account(id).unwrap();
    }
}
