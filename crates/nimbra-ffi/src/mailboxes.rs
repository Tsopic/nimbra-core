//! `Engine`: mailboxes and their lists, kept on the device as the macOS app keeps them
//! (`nimbra_core::listing`), so a list opens at once and offline, then catches up.

use std::sync::Arc;

use nimbra_core::blocking::Screen;
use nimbra_core::listing::{self, Meta, Row};
use nimbra_core::mail::View;
use nimbra_core::snooze;

use crate::engine::{Engine, kind_of};
use crate::error::{NimbraError, Result};
use crate::types::*;

fn rows(rows: &[Row]) -> Vec<ThreadRow> {
    rows.iter().map(ThreadRow::from).collect()
}

impl Engine {
    /// `rows` of `view` as a list shows them (`Engine::shown_rows`).
    fn rows_in(&self, account: Option<&str>, view: View, list: &[Row]) -> Vec<ThreadRow> {
        self.shown_rows(account, view, rows(list))
    }

    /// Which rows of a list have files and invitations (`Provider::attachment_flags`).
    fn facts(
        &self,
        account_id: &str,
        view: View,
        label: Option<&str>,
        ids: &[String],
        newest_ms: i64,
    ) -> Result<Vec<AttachmentFacts>> {
        let open = self.connect(account_id)?;
        Ok(open
            .client
            .attachment_flags(view, label, ids, newest_ms)?
            .into_iter()
            .map(|found| AttachmentFacts {
                files: found.files,
                invite: found.invite,
            })
            .collect())
    }

    /// Whether an account takes part in every account's `view` (`listing::takes_part`).
    fn lists_in_every(&self, view: View, account: &Account) -> bool {
        listing::takes_part(
            view,
            account.kind != AccountKind::Gmail,
            self.has_split(&account.id).unwrap_or(false),
        )
    }
}

#[uniffi::export]
impl Engine {
    /// The mailboxes an account lists, in order: the Split Inbox (the inbox and its
    /// categories, in the account's style: `inbox_categories`; by default Gmail's, and none
    /// for an account with its own servers), the other mailboxes (with the inbox first when
    /// it has no categories),
    /// then its labels or folders as last fetched (`refresh_mailbox` and `labels` fetch
    /// them), without a shared mailbox's (`Label::shared`). Disk.
    pub fn mailboxes(&self, account_id: String) -> Result<Vec<MailboxEntry>> {
        let account = self
            .account(&account_id)?
            .ok_or_else(|| NimbraError::invalid("There is no such account."))?;
        let own_servers = kind_of(&account) != AccountKind::Gmail;
        let open = self.connect(&account_id)?;
        let meta: Meta = open.store.load(listing::META).unwrap_or_default();
        let entry = |view: View, section: MailboxSection| {
            Mailbox::of_view(view).map(|mailbox| MailboxEntry {
                mailbox,
                section,
                name: None,
                color: None,
            })
        };
        let style = self.category_style(&account);
        let split = style != nimbra_core::settings::CategoryStyle::Off;
        let mut entries: Vec<MailboxEntry> = listing::split_mailboxes(style)
            .into_iter()
            .filter_map(|view| entry(view, MailboxSection::Split))
            .chain(
                listing::mailboxes(own_servers, split)
                    .into_iter()
                    .filter_map(|view| entry(view, MailboxSection::Mailboxes)),
            )
            .collect();
        // Folders and tags are each cut at `LABELS_SHOWN`: tags list after the folders, and
        // an account with many folders still shows its tags.
        let own = || meta.labels.iter().filter(|label| label.shared.is_none());
        entries.extend(
            own()
                .filter(|label| !label.is_tag())
                .take(listing::LABELS_SHOWN)
                .chain(
                    own()
                        .filter(|label| label.is_tag())
                        .take(listing::LABELS_SHOWN),
                )
                .map(|label| MailboxEntry {
                    mailbox: Mailbox::Label {
                        id: label.id.clone(),
                    },
                    section: MailboxSection::Labels,
                    name: Some(label.name.clone()),
                    color: self.label_out(&account_id, label.clone()).color,
                }),
        );
        Ok(entries)
    }

    /// Unread and total threads by label, as last fetched (see `counts` for what Gmail's
    /// categories count). Disk.
    pub fn cached_counts(&self, account_id: String) -> Result<Vec<LabelCount>> {
        let open = self.connect(&account_id)?;
        let meta: Meta = open.store.load(listing::META).unwrap_or_default();
        let mut counts: Vec<LabelCount> = meta
            .counts
            .into_iter()
            .map(|(label_id, (unread, total))| LabelCount {
                label_id,
                unread,
                total,
            })
            .collect();
        counts.sort_by(|a, b| a.label_id.cmp(&b.label_id));
        Ok(counts)
    }

    /// A mailbox as kept on the device: at once, also offline. Empty when it was never
    /// listed. Disk.
    pub fn cached_threads(&self, account_id: String, mailbox: Mailbox) -> Result<Vec<ThreadRow>> {
        let open = self.connect(&account_id)?;
        let (view, label) = mailbox.view();
        Ok(self.rows_in(
            Some(&account_id),
            view,
            &listing::stored(&open.store, view, label),
        ))
    }

    /// Brings a mailbox up to date and keeps it: from the change feed when the device
    /// knows where it was read last, else by listing its first page afresh (keeping the
    /// messages already downloaded).
    ///
    /// `threads` is always the whole mailbox as it is now kept, newest first (what
    /// `cached_threads` returns next): replace the list shown with it, never add it to
    /// what is shown. After listing afresh, that is its first page; after the change feed,
    /// every page kept so far (the first and those `load_more` added, up to 300 threads),
    /// with the changes made. Snoozed and Reminders also have the snoozes kept here.
    /// `next_page` is where the page after those threads starts: hand it to `load_more`;
    /// `None` when the server has no more. An inbox never lists blocked mail (in the
    /// Blocked label, or from a blocked sender), so it may hold fewer threads than a page,
    /// even none, with a `next_page` still after them. Nothing is kept when it fails.
    /// Network.
    pub fn refresh_mailbox(&self, account_id: String, mailbox: Mailbox) -> Result<ThreadPage> {
        let open = self.connect(&account_id)?;
        let (view, label) = mailbox.view();
        let refreshed = listing::refresh(&*open.client, &open.store, view, label)?;
        let mut list = refreshed.rows;
        let kept = snooze::list(&open.store);
        // As the Mac lists them: Snoozed has Gmail's own and the ones kept here; Reminders,
        // only the ones kept here. In an inbox, a reply ended a snooze.
        if matches!(view, View::Snoozed | View::Reminders) {
            for row in snooze::rows(&kept, view == View::Reminders) {
                if !list.iter().any(|m| m.id.is_some() && m.id == row.id) {
                    list.push(row);
                }
            }
            listing::sort_newest_first(&mut list);
        }
        if listing::inbox_like(view) {
            let answered = snooze::answered(&kept, &list);
            if !answered.is_empty() {
                open.store
                    .update(snooze::LIST, |list: &mut Vec<snooze::Snooze>| {
                        snooze::forget(list, &answered)
                    })?;
            }
        }
        Ok(ThreadPage {
            threads: self.rows_in(Some(&account_id), view, &list),
            next_page: refreshed.next_page,
        })
    }

    /// The page after what is listed (`page` is the last `next_page`), kept after it.
    /// Returns only that page's threads, without any already kept (and, in an inbox,
    /// without blocked mail): add them after the list shown. It may be empty with a
    /// `next_page` after it: ask for that one too. Network.
    pub fn load_more(
        &self,
        account_id: String,
        mailbox: Mailbox,
        page: String,
    ) -> Result<ThreadPage> {
        let open = self.connect(&account_id)?;
        let (view, label) = mailbox.view();
        let (fresh, next_page) = listing::more(&*open.client, &open.store, view, label, &page)?;
        Ok(ThreadPage {
            threads: self.rows_in(Some(&account_id), view, &fresh),
            next_page,
        })
    }

    /// Whether threads have files attached, for rows shown whose `hasAttachments` is `nil`,
    /// one answer for each of `thread_ids` in the same order (`nil` when not known).
    /// Deprecated: `attachment_facts` answers this (its `files`) and whether each carries
    /// an invitation, in the same calls. Network, as it is.
    pub fn attachment_flags(
        &self,
        account_id: String,
        mailbox: Mailbox,
        thread_ids: Vec<String>,
        newest_ms: i64,
    ) -> Result<Vec<Option<bool>>> {
        let facts = self.attachment_facts(account_id, mailbox, thread_ids, newest_ms)?;
        Ok(facts.into_iter().map(|found| found.files).collect())
    }

    /// Whether threads have files attached and carry a calendar invitation, for rows shown
    /// whose `hasAttachments` or `hasInvite` is `nil`, one answer for each of `thread_ids`
    /// in the same order (each `nil` when not known). The ids are a run of `mailbox`'s rows
    /// as listed, newest first with none left out between them (ask with the rows around
    /// the ones that do not know, not those alone), the newest dated `newest_ms`. Asked
    /// apart from the list so the rows never wait for it: call it in the background once
    /// they are shown, about 50 rows at a time, and set what comes back on the rows.
    /// Network for Gmail (one `has:attachment` list, at most two, then a `filename:ics`
    /// one when any has files, and one look at the parts of each thread on both, 10 quota
    /// units each); other accounts answer `nil` at once, as their rows already say. For
    /// rows of `messages_page` pass their ids, all of them messages': each answer is about
    /// its message alone (Gmail: the same from its messages, 5 units each). For what a
    /// search found, `search_attachment_facts`.
    pub fn attachment_facts(
        &self,
        account_id: String,
        mailbox: Mailbox,
        thread_ids: Vec<String>,
        newest_ms: i64,
    ) -> Result<Vec<AttachmentFacts>> {
        let (view, label) = mailbox.view();
        self.facts(&account_id, view, label, &thread_ids, newest_ms)
    }

    /// `attachment_facts` for a run of rows `search` or `search_messages` found for `query`
    /// (the same words), all conversations' or all messages'. Network for Gmail, as it is.
    pub fn search_attachment_facts(
        &self,
        account_id: String,
        query: String,
        thread_ids: Vec<String>,
        newest_ms: i64,
    ) -> Result<Vec<AttachmentFacts>> {
        let query = query.trim();
        if query.is_empty() {
            return Ok(vec![AttachmentFacts::default(); thread_ids.len()]);
        }
        self.facts(
            &account_id,
            View::Search,
            Some(query),
            &thread_ids,
            newest_ms,
        )
    }

    /// All inboxes as kept: every account's inbox, newest first, each row with its account.
    /// Disk.
    pub fn cached_all_inboxes(&self) -> Result<Vec<ThreadRow>> {
        self.cached_every_mailbox(Mailbox::Inbox)
    }

    /// Every account's `mailbox` as kept, newest first, each row with its account: the
    /// accounts of the Space shown (`space_accounts`). The inbox categories leave out the
    /// accounts that have none, and Important the accounts with their own servers. Not for a
    /// label: labels are each account's own. Disk.
    pub fn cached_every_mailbox(&self, mailbox: Mailbox) -> Result<Vec<ThreadRow>> {
        let view = every_view(&mailbox)?;
        let mut all: Vec<Row> = Vec::new();
        for account in self.listed_accounts() {
            if !self.lists_in_every(view, &account) {
                continue;
            }
            // One that cannot be opened (signed out, or removed meanwhile) is left out.
            let Ok(open) = self.connect(&account.id) else {
                continue;
            };
            all.extend(
                // Each account keeps its own: every account's together is kept nowhere.
                listing::stored(&open.store, view.base(), None)
                    .into_iter()
                    .map(|mut row| {
                        row.account = Some(account.id.clone());
                        row
                    }),
            );
        }
        listing::sort_newest_first(&mut all);
        Ok(self.rows_in(None, view, &all))
    }

    /// All inboxes: the newest `per_account` inbox threads of every account (in whole
    /// pages, as far as the list was scrolled), fetched side by side and merged newest
    /// first. An account that fails is left out and counted; all failing is the error.
    /// Network.
    pub fn all_inboxes(&self, per_account: u32) -> Result<AllInboxesPage> {
        self.every_mailbox(Mailbox::Inbox, per_account)
    }

    /// Every account's `mailbox` (the Space shown's, `space_accounts`), as `all_inboxes`
    /// lists the inbox: each account's newest
    /// `per_account` threads of it, merged newest first, with each account's count of it
    /// (`unread`: unread threads, or every draft for Drafts; 0 for the categories that are
    /// several labels', Notifications, `Priority` and `Other`: add up `counts`). The
    /// accounts left out are those `cached_every_mailbox` leaves out. Not for a label:
    /// labels are each account's own. Network.
    pub fn every_mailbox(&self, mailbox: Mailbox, per_account: u32) -> Result<AllInboxesPage> {
        let view = every_view(&mailbox)?;
        let count = listing::all_inboxes_count(per_account as usize);
        let mut opened = Vec::new();
        for account in self.listed_accounts() {
            if self.lists_in_every(view, &account) {
                opened.push((account.id.clone(), self.connect(&account.id)));
            }
        }
        let results: Vec<(String, anyhow::Result<listing::AccountInbox<Row>>)> =
            std::thread::scope(|scope| {
                let asked: Vec<_> = opened
                    .iter()
                    .map(|(id, open)| {
                        let open = open.as_ref().ok().map(Arc::clone);
                        let id = id.clone();
                        scope.spawn(move || {
                            let result = match open {
                                Some(open) => {
                                    listing::account_view(&*open.client, &id, view, None, count)
                                        .map(|(mut rows, next, unread)| {
                                            Screen::load(&open.store).drop_rows(view, &mut rows);
                                            (rows, next, unread)
                                        })
                                }
                                None => Err(anyhow::anyhow!("not connected")),
                            };
                            (id, result)
                        })
                    })
                    .collect();
                asked
                    .into_iter()
                    .filter_map(|handle| handle.join().ok())
                    .collect()
            });
        let asked = results.len();
        let all = listing::all_inboxes(results);
        if asked > 0 && all.failed == asked {
            return Err(all
                .first_error
                .map(NimbraError::from)
                .unwrap_or(NimbraError::Offline));
        }
        let mut unread: Vec<LabelCount> = all
            .unread
            .into_iter()
            .map(|(label_id, unread)| LabelCount {
                label_id,
                unread,
                total: 0,
            })
            .collect();
        unread.sort_by(|a, b| a.label_id.cmp(&b.label_id));
        Ok(AllInboxesPage {
            threads: self.rows_in(None, view, &all.rows),
            unread,
            failed_accounts: all.failed as u32,
        })
    }

    /// A thread's messages, parsed: text blocks, the original HTML, attachments. They are
    /// kept with its row, so it opens at once next time (`cached_thread`). Network.
    pub fn read_thread(&self, account_id: String, thread_id: String) -> Result<MailThread> {
        let open = self.connect(&account_id)?;
        let messages = open.client.thread(&thread_id)?;
        let thread = MailThread {
            id: thread_id.clone(),
            messages: messages.iter().map(MailMessage::from).collect(),
        };
        if listing::keep_thread(&open.store, &thread_id, messages).is_err() {
            eprintln!("nimbra: could not keep a thread on the device");
        }
        Ok(thread)
    }

    /// A thread as kept on the device, when its messages were downloaded: at once, also
    /// offline. `None`: read it with `read_thread`. Disk.
    pub fn cached_thread(
        &self,
        account_id: String,
        thread_id: String,
    ) -> Result<Option<MailThread>> {
        let open = self.connect(&account_id)?;
        Ok(listing::kept_thread(&open.store, &thread_id)
            .as_ref()
            .map(MailThread::from))
    }
}

/// Every account's view of `mailbox`; a label has none (labels are each account's own).
fn every_view(mailbox: &Mailbox) -> Result<View> {
    match mailbox.view() {
        (View::Label(_), _) => Err(NimbraError::Invalid {
            message: "Labels are each account's own.".into(),
        }),
        (view, _) => Ok(View::every(view)),
    }
}

#[cfg(test)]
mod tests {
    use crate::engine::tests::{engine, fake_account};
    use crate::types::*;

    #[test]
    fn mail_in_the_blocked_label_never_shows_in_an_inbox_until_moved_back() {
        use nimbra_core::testing::Fake;
        let engine = engine();
        let (id, fake) = fake_account(&engine, "label@example.com");
        let blocked = engine
            .create_label(id.clone(), "Blocked".into())
            .unwrap()
            .id;
        fake.add(Fake::thread("ana", &["INBOX"], 1));
        let first = engine.check_for_changes(id.clone(), None).unwrap();

        // A Gmail filter labels new mail "Blocked" and leaves it in the inbox.
        fake.add(Fake::thread(
            "filtered",
            &["INBOX", "UNREAD", blocked.as_str()],
            5,
        ));
        let mut more = engine.cached_all_inboxes().unwrap();
        more.extend(engine.all_inboxes(30).unwrap().threads);
        assert!(more.iter().all(|t| t.id != "filtered"), "never listed");
        *fake.changes.lock().unwrap() = nimbra_core::mail::Changes {
            latest: "9".into(),
            threads: vec!["filtered".into()],
            new_unread_inbox: vec!["filtered".into()],
            ..Default::default()
        };
        let news = engine
            .check_for_changes(id.clone(), Some(first.cursor))
            .unwrap();
        assert!(news.new_unread_inbox.is_empty(), "never notifies");
        assert_eq!(fake.labels_of("filtered"), [blocked.as_str()], "put away");

        // Move to Inbox from the label takes it off, and leaves the sender blocked.
        let from = Mailbox::Label {
            id: blocked.clone(),
        };
        engine
            .move_to_inbox(id.clone(), "filtered".into(), from)
            .unwrap();
        assert_eq!(fake.labels_of("filtered"), ["INBOX"]);
        let inbox = engine.refresh_mailbox(id.clone(), Mailbox::Inbox).unwrap();
        assert!(inbox.threads.iter().any(|t| t.id == "filtered"));
        engine.remove_account(id).unwrap();
    }
}
