//! `Engine`: Spaces, named groups of accounts the app shows one at a time, as the Mac
//! groups them (`nimbra_core::settings::Space`). A Space is a scope, not a split of the
//! mail: every account keeps its own store, connection and sync, and the Space shown
//! decides which accounts the app lists (All inboxes and the other every-account
//! mailboxes, the From menu, the accounts in Mailboxes). With fewer than two Spaces there
//! are none, and nothing is scoped.

use nimbra_core::settings::{self, Settings};

use crate::engine::{Engine, locked};
use crate::error::{NimbraError, Result};
use crate::types::*;

/// The longest a Space's name is kept, in characters (longer ones are cut). Memory only.
#[uniffi::export]
pub fn space_name_chars() -> u32 {
    settings::SPACE_NAME_CHARS as u32
}

/// The Spaces as the app shows them, in order; none with fewer than two.
pub(crate) fn spaces_of(settings: &Settings) -> Vec<Space> {
    if !settings.spaces_on() {
        return Vec::new();
    }
    settings
        .spaces
        .iter()
        .map(|space| Space {
            id: space.id.clone(),
            name: space.name.clone(),
            icon: space.icon.clone(),
            color: space.color.clone(),
            muted: settings.muted_spaces.contains(&space.id),
            hidden_from_badge: settings.unbadged_spaces.contains(&space.id),
        })
        .collect()
}

/// The ids of the accounts listed in the Space shown, in their order: every account that
/// is on when there are no Spaces.
pub(crate) fn listed_ids(settings: &Settings) -> Vec<String> {
    settings.space_accounts().map(|a| a.id.clone()).collect()
}

/// How many Spaces a backup file brings, as the Mac counts them: its distinct Spaces up to
/// the most it reads, and 0 with fewer than two (it leaves the device's alone then).
pub(crate) fn spaces_in(spaces: &[nimbra_core::backup::SpaceBackup]) -> u32 {
    let ids: std::collections::HashSet<&str> = spaces.iter().map(|s| s.id.as_str()).collect();
    let n = ids.len().min(50);
    if n >= 2 { n as u32 } else { 0 }
}

fn no_such_space() -> NimbraError {
    NimbraError::invalid("There is no such Space.")
}

fn has_space(settings: &Settings, id: &str) -> bool {
    settings.spaces.iter().any(|s| s.id == id)
}

#[uniffi::export]
impl Engine {
    /// The Spaces, in the order the switcher shows them; empty while there are fewer than
    /// two (every account is then in the one implicit Space). Memory only.
    pub fn spaces(&self) -> Vec<Space> {
        spaces_of(&locked(&self.settings))
    }

    /// The id of the Space shown; empty when there are no Spaces. Memory only.
    pub fn active_space(&self) -> String {
        locked(&self.settings).active_space_id().to_string()
    }

    /// The ids of the accounts the app lists in the Space shown, in their order: All
    /// inboxes, the From menu and Mailboxes' accounts show only these. Every account when
    /// there are no Spaces. Memory only.
    pub fn space_accounts(&self) -> Vec<String> {
        listed_ids(&locked(&self.settings))
    }

    /// The account new mail is from in the Space shown: the default account when it is in
    /// it, else the Space's first account; `None` with no account in it. Memory only.
    pub fn space_default_account(&self) -> Option<String> {
        locked(&self.settings)
            .space_default_account()
            .map(|a| a.id.clone())
    }

    /// Makes a Space at the end and returns its id. With no Spaces yet, a first one named
    /// `first_name` ("Personal", in the app's language) is made before it, holding every
    /// account, so there are two. The name is kept as one line of at most
    /// `space_name_chars()`, trimmed; an empty one is refused (`invalid`). `icon` is the
    /// app's name for it (`None`: the name's first letter); a `color` that is not one of
    /// `color_palette()`'s is taken as `None`. It is not shown: `switch_space` to it. Disk.
    pub fn add_space(
        &self,
        first_name: String,
        name: String,
        icon: Option<String>,
        color: Option<String>,
    ) -> Result<String> {
        if name.trim().is_empty() {
            return Err(NimbraError::invalid("A Space needs a name."));
        }
        let mut id = String::new();
        self.change_settings(|settings| {
            id = settings.add_space(&first_name, &name, icon, color);
            Ok(())
        })?;
        Ok(id)
    }

    /// Sets a Space's name, icon and colour, as `add_space` keeps them; an empty name keeps
    /// the one it has. Disk.
    pub fn update_space(
        &self,
        space_id: String,
        name: String,
        icon: Option<String>,
        color: Option<String>,
    ) -> Result<()> {
        self.change_settings(|settings| {
            if !has_space(settings, &space_id) {
                return Err(no_such_space());
            }
            settings.update_space(&space_id, Some(name), Some(icon), Some(color));
            Ok(())
        })
    }

    /// Deletes a Space (no mail is touched): its accounts go to the first Space left, which
    /// is shown if it was. Down to one, there are no Spaces any more and every account is
    /// listed again. Disk.
    pub fn remove_space(&self, space_id: String) -> Result<()> {
        self.change_settings(|settings| {
            if !settings.remove_space(&space_id) {
                return Err(no_such_space());
            }
            Ok(())
        })
    }

    /// Moves a Space to another place in the switcher: `to` is its place after the move (0
    /// is first; past the end is last). Accounts stay in their Spaces. Disk.
    pub fn move_space(&self, space_id: String, to: u32) -> Result<()> {
        self.change_settings(|settings| {
            if !has_space(settings, &space_id) {
                return Err(no_such_space());
            }
            settings.move_space(&space_id, to as usize);
            Ok(())
        })
    }

    /// Puts an account in a Space (an account is in one Space). Disk.
    pub fn set_account_space(&self, account_id: String, space_id: String) -> Result<()> {
        self.change_settings(|settings| {
            if !has_space(settings, &space_id) {
                return Err(no_such_space());
            }
            if !settings.accounts.iter().any(|a| a.id == account_id) {
                return Err(NimbraError::invalid("There is no such account."));
            }
            settings.set_account_space(&account_id, &space_id);
            Ok(())
        })
    }

    /// Shows a Space: from now on `space_accounts`, the every-account mailboxes and
    /// `space_default_account` are its. Nothing reconnects. Disk.
    pub fn switch_space(&self, space_id: String) -> Result<()> {
        self.change_settings(|settings| {
            if !has_space(settings, &space_id) {
                return Err(no_such_space());
            }
            settings.switch_space(&space_id);
            Ok(())
        })
    }

    /// Mutes a Space, or not: a muted Space's accounts still sync, and their unread still
    /// shows in the app, but new mail sends no notification (`SyncResult::notify` is
    /// false) and is left off the badge. Disk.
    pub fn mute_space(&self, space_id: String, muted: bool) -> Result<()> {
        self.change_settings(|settings| {
            if !has_space(settings, &space_id) {
                return Err(no_such_space());
            }
            settings.mute_space(&space_id, muted);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::{engine_over, imap_account};

    /// Three accounts in two Spaces: a1 and a2 in "Work" (shown), a3 in "Personal".
    fn two_spaces() -> Settings {
        let mut settings = Settings {
            accounts: vec![
                imap_account("a1", "one@example.com"),
                imap_account("a2", "two@example.com"),
                imap_account("a3", "three@example.com"),
            ],
            ..Default::default()
        };
        let work = settings.add_space("Personal", "Work", Some("briefcase".into()), None);
        settings.set_account_space("a1", &work);
        settings.set_account_space("a2", &work);
        settings.switch_space(&work);
        settings
    }

    #[test]
    fn no_spaces_lists_every_account_and_no_space() {
        let engine = engine_over(Settings {
            accounts: vec![
                imap_account("a1", "one@example.com"),
                imap_account("a2", "two@example.com"),
            ],
            ..Default::default()
        });
        assert!(engine.spaces().is_empty());
        assert_eq!(engine.active_space(), "");
        assert_eq!(engine.space_accounts(), ["a1", "a2"]);
        assert!(engine.accounts().iter().all(|a| a.space.is_empty()));
    }

    #[test]
    fn the_space_shown_lists_only_its_accounts() {
        let settings = two_spaces();
        let work = settings.active_space_id().to_string();
        let personal = settings.spaces[0].id.clone();
        let engine = engine_over(settings);
        let spaces = engine.spaces();
        assert_eq!(
            spaces.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            ["Personal", "Work"]
        );
        assert_eq!(spaces[1].icon.as_deref(), Some("briefcase"));
        assert_eq!(engine.active_space(), work);
        assert_eq!(engine.space_accounts(), ["a1", "a2"]);
        let spaces_of: Vec<_> = engine.accounts().into_iter().map(|a| a.space).collect();
        assert_eq!(spaces_of, [work.clone(), work, personal.clone()]);

        locked(&engine.settings).switch_space(&personal);
        assert_eq!(engine.space_accounts(), ["a3"]);
        assert_eq!(engine.space_default_account().as_deref(), Some("a3"));
    }

    #[test]
    fn the_default_account_is_the_spaces_only_when_it_is_in_it() {
        let mut settings = two_spaces();
        settings.default_account = Some("a3".into());
        let engine = engine_over(settings);
        assert_eq!(engine.space_default_account().as_deref(), Some("a1"));
    }

    #[test]
    fn a_muted_space_is_muted_and_silences_only_its_accounts() {
        let mut settings = two_spaces();
        let personal = settings.spaces[0].id.clone();
        settings.notifications = true;
        settings.mute_space(&personal, true);
        assert!(spaces_of(&settings)[0].muted);
        assert!(!spaces_of(&settings)[1].muted);
        assert!(!settings.notifies_account("a3"));
        assert!(settings.notifies_account("a1"));
        assert!(!settings.badges_account("a3"));
    }

    #[test]
    fn every_account_views_take_the_space_shown() {
        let engine = engine_over(two_spaces());
        let listed: Vec<_> = engine.listed_accounts().into_iter().map(|a| a.id).collect();
        assert_eq!(listed, ["a1", "a2"]);
    }

    #[test]
    fn an_account_turned_off_is_not_listed() {
        let mut settings = two_spaces();
        settings.off_accounts.insert("a2".into());
        assert_eq!(listed_ids(&settings), ["a1"]);
    }

    #[test]
    fn a_backup_brings_spaces_only_from_two() {
        let space = |id: &str| nimbra_core::backup::SpaceBackup {
            id: id.into(),
            ..Default::default()
        };
        assert_eq!(spaces_in(&[]), 0);
        assert_eq!(spaces_in(&[space("a")]), 0);
        assert_eq!(spaces_in(&[space("a"), space("a")]), 0);
        assert_eq!(spaces_in(&[space("a"), space("b")]), 2);
    }
}
