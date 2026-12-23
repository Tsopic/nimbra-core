//! `Engine`: how each account's inbox is divided (`nimbra_core::settings::CategoryStyle`,
//! `nimbra_core::sorting`), as Settings › Accounts has it on the Mac: Gmail's own
//! categories, or for every other account ones sorted on this device; which of them
//! notify; and the category a sender's mail always goes to.
//!
//! All of it waits for the app to say it shows them (`EngineConfig::inbox_categories`).
//! Until then every account is as before they were: Gmail's categories, no others, nothing
//! sorted, and what a Mac's settings backup brought is kept but not used. Nothing is ever
//! changed on Gmail until `set_sort_on_gmail` turns it on for an account.

use nimbra_core::mail;
use nimbra_core::settings::{self, AccountRef, Settings};
use nimbra_core::sorting::Category;

use crate::engine::{Engine, Open, kind_of, locked};
use crate::error::{NimbraError, Result};
use crate::types::AccountKind;

/// How an account's inbox is divided (`Engine::set_category_style`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CategoryStyle {
    /// The inbox alone. What an account that is not Gmail's starts with.
    Off,
    /// People, Notifications and Newsletters: `Mailbox::Split` with `Primary`, `Updates` and
    /// `Promotions`. What a Gmail account starts with.
    Categories,
    /// `Mailbox::Priority` (Important: people and one-off system mail) and `Mailbox::Other`.
    ImportantOther,
}

impl From<CategoryStyle> for settings::CategoryStyle {
    fn from(style: CategoryStyle) -> Self {
        match style {
            CategoryStyle::Off => settings::CategoryStyle::Off,
            CategoryStyle::Categories => settings::CategoryStyle::Categories,
            CategoryStyle::ImportantOther => settings::CategoryStyle::ImportantOther,
        }
    }
}

impl From<settings::CategoryStyle> for CategoryStyle {
    fn from(style: settings::CategoryStyle) -> Self {
        match style {
            settings::CategoryStyle::Off => CategoryStyle::Off,
            settings::CategoryStyle::Categories => CategoryStyle::Categories,
            settings::CategoryStyle::ImportantOther => CategoryStyle::ImportantOther,
        }
    }
}

/// A category a sender's mail can always go to (`Engine::choose_sender_category`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum InboxCategory {
    /// People (Gmail's Primary).
    People,
    /// One-off system mail (Gmail's Updates): in Notifications, or in Important.
    Updates,
    /// Mail sent to a list (Gmail's Forums): in Notifications, or in Other.
    Forums,
    /// Newsletters (Gmail's Promotions), or in Other.
    Newsletters,
}

impl From<InboxCategory> for Category {
    fn from(category: InboxCategory) -> Self {
        match category {
            InboxCategory::People => Category::Primary,
            InboxCategory::Updates => Category::Updates,
            InboxCategory::Forums => Category::Forums,
            InboxCategory::Newsletters => Category::Promotions,
        }
    }
}

impl From<Category> for InboxCategory {
    fn from(category: Category) -> Self {
        match category {
            Category::Primary => InboxCategory::People,
            Category::Updates => InboxCategory::Updates,
            Category::Forums => InboxCategory::Forums,
            Category::Promotions => InboxCategory::Newsletters,
        }
    }
}

/// How an account's inbox is divided, for its settings (`Engine::inbox_categories`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct InboxCategories {
    pub style: CategoryStyle,
    /// Gmail only: Nimbra also sorts the inbox on Gmail itself (`set_sort_on_gmail`).
    pub sort_on_gmail: bool,
    /// Only the important categories' mail notifies (`set_important_only`).
    pub important_only: bool,
    /// What a sender's "Always show in…" offers after Automatic, in order, as the Mac's
    /// menu: with `Categories`, `People`, `Forums` (say Notifications) and `Newsletters`;
    /// with `ImportantOther`, `Updates` (say Important) and `Forums` (say Other). Empty
    /// while Nimbra does not sort the account's inbox (its categories are off, or it is
    /// Gmail's and not sorted there): offer nothing.
    pub choices: Vec<InboxCategory>,
}

fn choices(style: settings::CategoryStyle) -> Vec<InboxCategory> {
    match style {
        settings::CategoryStyle::Off => Vec::new(),
        settings::CategoryStyle::Categories => vec![
            InboxCategory::People,
            InboxCategory::Forums,
            InboxCategory::Newsletters,
        ],
        settings::CategoryStyle::ImportantOther => {
            vec![InboxCategory::Updates, InboxCategory::Forums]
        }
    }
}

impl Engine {
    /// The account's inbox categories, or where the app does not show them the ones every
    /// app had before: Gmail's own.
    pub(crate) fn category_style(&self, account: &AccountRef) -> settings::CategoryStyle {
        if self.categories_on {
            return locked(&self.settings).categories(account);
        }
        match kind_of(account) {
            AccountKind::Gmail => settings::CategoryStyle::Categories,
            _ => settings::CategoryStyle::Off,
        }
    }

    /// Whether an account lists the inbox's categories, for the mailboxes that put every
    /// account's together.
    pub(crate) fn has_split(&self, account_id: &str) -> Result<bool> {
        Ok(self
            .account(account_id)?
            .is_some_and(|a| self.category_style(&a) != settings::CategoryStyle::Off))
    }

    /// Which of the account's inbox mail notifies (`notifying::new_important_mail`).
    pub(crate) fn notifies_only(&self, account_id: &str) -> settings::CategoryStyle {
        let settings = locked(&self.settings);
        settings
            .accounts
            .iter()
            .find(|a| a.id == account_id && self.categories_on)
            .map_or(settings::CategoryStyle::Off, |a| settings.notifies_only(a))
    }

    fn sorts(&self, settings: &Settings, account_id: &str) -> bool {
        self.categories_on
            && settings
                .accounts
                .iter()
                .any(|a| a.id == account_id && settings.sorts_inbox(a))
    }

    /// Tells an open account's connection whether it sorts the inbox, as the settings are
    /// now: held while it is told, so the last change is the one it ends with.
    pub(crate) fn tell_sorting(&self, account_id: &str, open: &Open) {
        let settings = locked(&self.settings);
        open.client.sort_inbox(self.sorts(&settings, account_id));
    }

    /// `tell_sorting` for every account open.
    pub(crate) fn tell_all_sorting(&self) {
        let open: Vec<_> = locked(&self.open)
            .iter()
            .map(|(id, open)| (id.clone(), open.clone()))
            .collect();
        for (id, open) in open {
            self.tell_sorting(&id, &open);
        }
    }

    /// Changes one account's categories, saves them and tells its connection.
    fn change_categories(
        &self,
        account_id: &str,
        change: impl FnOnce(&mut Settings, &AccountRef) -> Result<()>,
    ) -> Result<()> {
        if !self.categories_on {
            return Err(NimbraError::Unsupported);
        }
        self.change_settings(|settings| {
            let account = settings
                .accounts
                .iter()
                .find(|a| a.id == account_id)
                .cloned()
                .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
            change(settings, &account)
        })?;
        let open = locked(&self.open).get(account_id).cloned();
        if let Some(open) = open {
            self.tell_sorting(account_id, &open);
        }
        Ok(())
    }
}

#[uniffi::export]
impl Engine {
    /// How the account's inbox is divided and which of it notifies. Without
    /// `EngineConfig::inbox_categories`, as every account is then: Gmail's categories, off
    /// for the rest. Memory only.
    pub fn inbox_categories(&self, account_id: String) -> Result<InboxCategories> {
        let account = self
            .account(&account_id)?
            .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
        let style = self.category_style(&account);
        let settings = locked(&self.settings);
        Ok(InboxCategories {
            style: style.into(),
            sort_on_gmail: self.categories_on && settings.sort_on_gmail.contains(&account_id),
            important_only: self.categories_on && settings.important_only.contains(&account_id),
            choices: if self.sorts(&settings, &account_id) {
                choices(style)
            } else {
                Vec::new()
            },
        })
    }

    /// Divides the account's inbox in `style`: `mailboxes` lists its categories from then
    /// on (ask again), and All inboxes' take the account in. An account that is not Gmail's
    /// is sorted on this device from what its mail's headers say, nothing learnt or sent
    /// anywhere; the first check after reads the headers of the inbox it has listed
    /// (network, in `refresh_mailbox` or `check_for_changes`). A Gmail account shows
    /// Gmail's own categories, changing nothing there (`set_sort_on_gmail`). In the
    /// settings backup, as on the Mac. `Unsupported` without
    /// `EngineConfig::inbox_categories`. Disk.
    pub fn set_category_style(&self, account_id: String, style: CategoryStyle) -> Result<()> {
        self.change_categories(&account_id, |settings, account| {
            settings
                .inbox_categories
                .insert(account.id.clone(), style.into());
            Ok(())
        })
    }

    /// Also sorts a Gmail account's inbox on Gmail itself, or no longer: automated mail
    /// Gmail filed under Primary moves to the category it says it is, on every device the
    /// user reads Gmail on, as it is listed from then on. Off until turned on: say what it
    /// does first. Turned off, what was moved stays. Kept on this device alone, never in a
    /// backup, and forgotten with the account. Does nothing while the account's style is
    /// `Off`. `Unsupported` for any other kind of account, and without
    /// `EngineConfig::inbox_categories`. Disk.
    pub fn set_sort_on_gmail(&self, account_id: String, on: bool) -> Result<()> {
        self.change_categories(&account_id, |settings, account| {
            if kind_of(account) != AccountKind::Gmail {
                return Err(NimbraError::Unsupported);
            }
            if on {
                settings.sort_on_gmail.insert(account.id.clone());
            } else {
                settings.sort_on_gmail.remove(&account.id);
            }
            Ok(())
        })
    }

    /// Notifies only about the account's important inbox mail, or about all of it:
    /// People and Notifications with `Categories`, Important with `ImportantOther`;
    /// everything while its style is `Off`. `check_for_changes` then names and counts only
    /// those (`SyncResult::named`, `more_new`); `new_unread_inbox` still has them all, for
    /// the lists. Mail outside the inbox and mail in no category always notifies. In the
    /// settings backup, as on the Mac. `Unsupported` without
    /// `EngineConfig::inbox_categories`. Disk.
    pub fn set_important_only(&self, account_id: String, on: bool) -> Result<()> {
        self.change_categories(&account_id, |settings, account| {
            if on {
                settings.important_only.insert(account.id.clone());
            } else {
                settings.important_only.remove(&account.id);
            }
            Ok(())
        })
    }

    /// The category the user put a sender in (`choose_sender_category`); `None`: Automatic,
    /// what their mail says. Opens the account; no network of its own.
    pub fn sender_category(
        &self,
        account_id: String,
        address: String,
    ) -> Result<Option<InboxCategory>> {
        let address = mail::address_of(&address).trim().to_lowercase();
        let open = self.connect(&account_id)?;
        Ok(open.client.chosen_category(&address).map(Into::into))
    }

    /// Always shows a sender's mail in `category` ("Always show in…"), or with `None` back
    /// in the one it says it is (Automatic). Refresh the mailboxes shown after: their
    /// conversations are sorted again. Kept on this device with the people the account
    /// learnt. On Gmail their inbox conversations (up to a page) are moved there too; one
    /// Gmail does not take keeps the choice for their next mail, and Automatic leaves them
    /// where they are. Refused (`invalid`) while Nimbra does not sort the account's inbox
    /// (`InboxCategories::choices` is empty: nothing may be moved on a Gmail that was not
    /// turned on), for what is not an address, and for the user's own. Network for Gmail,
    /// else disk.
    pub fn choose_sender_category(
        &self,
        account_id: String,
        address: String,
        category: Option<InboxCategory>,
    ) -> Result<()> {
        let address = mail::address_of(&address).trim().to_lowercase();
        let account = self
            .account(&account_id)?
            .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
        if !self.sorts(&locked(&self.settings), &account_id) {
            return Err(NimbraError::invalid(
                "This account's inbox is not sorted into categories by Nimbra.",
            ));
        }
        if !mail::is_address(&address) {
            return Err(NimbraError::invalid("That is not an email address."));
        }
        if account.owns(&address) {
            return Err(NimbraError::invalid("That is your own address."));
        }
        let open = self.connect(&account_id)?;
        open.client
            .choose_category(&address, category.map(Into::into));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::engine::tests::{
        PREFERENCES, engine, engine_over, fake_account, fake_imap_account, imap_account,
    };
    use crate::types::{Mailbox, MailboxSection, SplitCategory};
    use nimbra_core::testing::Fake;

    fn split(engine: &Engine, id: &str) -> Vec<Mailbox> {
        engine
            .mailboxes(id.into())
            .unwrap()
            .into_iter()
            .filter(|entry| entry.section == MailboxSection::Split)
            .map(|entry| entry.mailbox)
            .collect()
    }

    fn category(category: SplitCategory) -> Mailbox {
        Mailbox::Split { category }
    }

    /// What a Mac's backup brought changes nothing in an app that does not show it.
    #[test]
    fn an_app_that_shows_no_categories_has_only_gmails() {
        let gmail = AccountRef {
            servers: None,
            ..imap_account("a1", "g@example.com")
        };
        let mut settings = Settings {
            accounts: vec![gmail, imap_account("a2", "i@example.com")],
            ..Settings::default()
        };
        settings
            .inbox_categories
            .insert("a1".into(), settings::CategoryStyle::ImportantOther);
        settings
            .inbox_categories
            .insert("a2".into(), settings::CategoryStyle::Categories);
        settings.important_only.insert("a1".into());
        settings.sort_on_gmail.insert("a1".into());
        let mut engine = engine_over(settings);
        let of = |engine: &Engine, id: &str| engine.inbox_categories(id.into()).unwrap();
        let before = |style| InboxCategories {
            style,
            sort_on_gmail: false,
            important_only: false,
            choices: Vec::new(),
        };
        assert_eq!(of(&engine, "a1"), before(CategoryStyle::Categories));
        assert_eq!(of(&engine, "a2"), before(CategoryStyle::Off));
        assert_eq!(engine.notifies_only("a1"), settings::CategoryStyle::Off);
        for account in ["a1", "a2"] {
            assert!(!engine.sorts(&locked(&engine.settings), account));
            assert!(matches!(
                engine.set_category_style(account.into(), CategoryStyle::Off),
                Err(NimbraError::Unsupported)
            ));
        }
        // One that shows them has what the Mac chose.
        engine.categories_on = true;
        assert_eq!(of(&engine, "a1").style, CategoryStyle::ImportantOther);
        assert_eq!(of(&engine, "a2").style, CategoryStyle::Categories);
        assert_eq!(
            of(&engine, "a2").choices,
            [
                InboxCategory::People,
                InboxCategory::Forums,
                InboxCategory::Newsletters
            ]
        );
    }

    #[test]
    fn gmail_is_never_sorted_nor_a_sender_moved_until_turned_on() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "sorted@example.com");
        assert_eq!(
            split(&engine, &id),
            [
                Mailbox::Inbox,
                category(SplitCategory::Primary),
                category(SplitCategory::Updates),
                category(SplitCategory::Promotions),
            ]
        );
        engine
            .set_category_style(id.clone(), CategoryStyle::ImportantOther)
            .unwrap();
        assert_eq!(
            split(&engine, &id),
            [Mailbox::Inbox, Mailbox::Priority, Mailbox::Other]
        );
        let choose = |address: &str, category| {
            engine.choose_sender_category(id.clone(), address.into(), category)
        };
        let shop = "Shop <Shop@Example.com>";
        assert!(!fake.sorts.load(Ordering::SeqCst));
        assert!(matches!(
            choose(shop, Some(InboxCategory::Forums)),
            Err(NimbraError::Invalid { .. })
        ));
        assert!(fake.chosen.lock().unwrap().is_empty());

        engine.set_sort_on_gmail(id.clone(), true).unwrap();
        assert!(fake.sorts.load(Ordering::SeqCst), "told while it is open");
        assert_eq!(
            engine.inbox_categories(id.clone()).unwrap().choices,
            [InboxCategory::Updates, InboxCategory::Forums]
        );
        choose(shop, Some(InboxCategory::Forums)).unwrap();
        let chosen = || engine.sender_category(id.clone(), shop.into()).unwrap();
        assert_eq!(chosen(), Some(InboxCategory::Forums));
        assert_eq!(fake.chosen.lock().unwrap()[0].0, "shop@example.com");
        choose(shop, None).unwrap();
        assert_eq!(chosen(), None);
        assert!(choose("sorted@example.com", None).is_err(), "one's own");
        assert!(choose("nobody", None).is_err());

        // Its categories off, nothing is sorted on Gmail either.
        engine
            .set_category_style(id.clone(), CategoryStyle::Off)
            .unwrap();
        assert!(!fake.sorts.load(Ordering::SeqCst));
        assert!(split(&engine, &id).is_empty());
        assert_eq!(
            engine.mailboxes(id.clone()).unwrap()[0].mailbox,
            Mailbox::Inbox
        );
        engine.remove_account(id.clone()).unwrap();
        assert!(!locked(&engine.settings).sort_on_gmail.contains(&id));
    }

    #[test]
    fn only_gmail_is_sorted_on_gmail() {
        let engine = engine();
        let id = fake_imap_account(&engine, "own-servers@example.com");
        assert!(matches!(
            engine.set_sort_on_gmail(id.clone(), true),
            Err(NimbraError::Unsupported)
        ));
        assert!(
            engine
                .set_category_style("nobody".into(), CategoryStyle::Off)
                .is_err()
        );
        assert!(!engine.has_split(&id).unwrap());
        engine
            .set_category_style(id.clone(), CategoryStyle::Categories)
            .unwrap();
        assert!(engine.has_split(&id).unwrap());
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn an_inbox_in_two_lists_each_part_and_notifies_only_about_the_first() {
        let _held = locked(&PREFERENCES);
        let engine = engine();
        let (id, fake) = fake_account(&engine, "important@example.com");
        engine
            .set_category_style(id.clone(), CategoryStyle::ImportantOther)
            .unwrap();
        fake.add(Fake::thread(
            "p",
            &["INBOX", "UNREAD", "CATEGORY_PERSONAL"],
            2,
        ));
        fake.add(Fake::thread(
            "n",
            &["INBOX", "UNREAD", "CATEGORY_PROMOTIONS"],
            1,
        ));
        let listed = |mailbox| -> Vec<String> {
            let page = engine.refresh_mailbox(id.clone(), mailbox).unwrap();
            page.threads.into_iter().map(|row| row.id).collect()
        };
        assert_eq!(listed(Mailbox::Priority), ["p"]);
        assert_eq!(listed(Mailbox::Other), ["n"]);
        let every = engine.cached_every_mailbox(Mailbox::Other).unwrap();
        assert!(every.iter().any(|row| row.id == "n"));

        let news = |only: bool| {
            engine.set_important_only(id.clone(), only).unwrap();
            let new = vec!["p".to_string(), "n".to_string()];
            *fake.changes.lock().unwrap() = nimbra_core::mail::Changes {
                latest: "9".into(),
                threads: new.clone(),
                new_unread_inbox: new,
                ..Default::default()
            };
            engine
                .check_for_changes(id.clone(), Some("1".into()))
                .unwrap()
        };
        let all = news(false);
        assert_eq!((all.named.len(), all.more_new), (2, 0));
        let some = news(true);
        assert_eq!(
            some.new_unread_inbox,
            ["p", "n"],
            "the lists still have both"
        );
        let named: Vec<_> = some.named.iter().map(|row| row.id.as_str()).collect();
        assert_eq!((named, some.more_new), (vec!["p"], 0));
        engine.remove_account(id).unwrap();
    }
}
