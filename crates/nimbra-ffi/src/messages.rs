//! `Engine`: mail one message at a time, as the Mac lists it with conversations off
//! (`Preferences::conversations`), and the email a `nimbra://message` link names.
//! A time typed for a snooze is read here too.

use chrono::TimeZone;
use nimbra_core::blocking::Screen;
use nimbra_core::mail::{self, View};
use nimbra_core::snooze_text;

use crate::engine::{Engine, locked};
use crate::error::{NimbraError, Result};
use crate::types::*;

/// The email a Nimbra link names, found in one of the accounts (`Engine::find_linked_message`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct LinkedMessage {
    pub account_id: String,
    /// Its conversation, as `read_thread` takes it.
    pub thread_id: String,
}

/// Whether `view` can be listed one message a row: every mailbox but Snoozed, Reminders and
/// Scheduled, whose rows are what was put away (conversations), as on the Mac.
fn lists_messages(view: View) -> bool {
    !matches!(
        view.base(),
        View::Snoozed | View::Reminders | View::Scheduled
    )
}

/// A typed time of day for a snooze or a send later ("4:30 PM", "4:30pm", "16:30", "430p",
/// "4", "noon"), as the Mac reads it: without AM or PM, 1 to 7 is the afternoon unless it is
/// written with a leading zero ("07:00"). `None` when it is not a time. Pass it to
/// `next_time_of_day`, or with a day to `day_time`. Memory only.
#[uniffi::export]
pub fn parse_time_of_day(text: String) -> Option<TimeOfDay> {
    nimbra_core::snooze::parse_time(&text).map(|(hour, minute)| TimeOfDay { hour, minute })
}

/// When `time` next comes, in ms since 1970, in the device's time zone: today, or tomorrow
/// when it has gone by today. `None` for a time that is not one. Memory only.
#[uniffi::export]
pub fn next_time_of_day(time: TimeOfDay) -> Option<i64> {
    let now = chrono::Local::now();
    let day = nimbra_core::snooze::first_open_day((time.hour, time.minute), now);
    nimbra_core::snooze::day_time(day, (time.hour, time.minute), now)
        .map(|at| at.timestamp_millis())
}

/// A day, in the device's calendar.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct CalendarDay {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

impl From<chrono::NaiveDate> for CalendarDay {
    fn from(date: chrono::NaiveDate) -> Self {
        use chrono::Datelike;
        CalendarDay {
            year: date.year(),
            month: date.month(),
            day: date.day(),
        }
    }
}

/// What a typed snooze time was understood as (`parse_snooze_text`), for the app to say in
/// its own words and language, as the Mac's Snooze menu says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SnoozeLabel {
    /// "In 10 minutes".
    InMinutes { minutes: i64 },
    /// "In 2 hours".
    InHours { hours: i64 },
    /// "In 1h 30min".
    InHoursMinutes { hours: i64, minutes: i64 },
    /// "In 7 days".
    InDays { days: i64 },
    /// "In 2 weeks".
    InWeeks { weeks: u32 },
    /// "In 10 months".
    InMonths { months: u32 },
    /// "In 1 year".
    InYears { years: u32 },
    /// "Later today".
    LaterToday,
    /// "In three hours".
    InThreeHours,
    /// "Today, 4:00 PM".
    TodayAt { time: TimeOfDay },
    /// "Tomorrow, 4:00 PM".
    TomorrowAt { time: TimeOfDay },
    /// "Tomorrow".
    Tomorrow,
    /// "Tomorrow evening".
    TomorrowEvening,
    /// "This afternoon".
    ThisAfternoon,
    /// "This evening".
    ThisEvening,
    /// "Tonight".
    Tonight,
    /// "End of day".
    EndOfDay,
    /// "End of week".
    EndOfWeek,
    /// "End of month".
    EndOfMonth,
    /// "This weekend".
    ThisWeekend,
    /// "Next weekend".
    NextWeekend,
    /// "Next week".
    NextWeek,
    /// "Next month".
    NextMonth,
    /// "Next year".
    NextYear,
    /// The weekday of `day` next week: "Monday next week".
    NextWeekday { day: CalendarDay },
    /// The weekday of `day`, this week: "Friday".
    Weekday { day: CalendarDay },
    /// A calendar date: its weekday and date ("Fri, Jan 15"), with the year when
    /// `with_year` (another year than now's).
    Date { day: CalendarDay, with_year: bool },
}

impl From<snooze_text::Label> for SnoozeLabel {
    fn from(label: snooze_text::Label) -> Self {
        use snooze_text::Label as L;
        let time = |(hour, minute): (u32, u32)| TimeOfDay { hour, minute };
        match label {
            L::InMinutes(minutes) => SnoozeLabel::InMinutes { minutes },
            L::InHours(hours) => SnoozeLabel::InHours { hours },
            L::InHoursMinutes { hours, minutes } => SnoozeLabel::InHoursMinutes { hours, minutes },
            L::InDays(days) => SnoozeLabel::InDays { days },
            L::InWeeks(weeks) => SnoozeLabel::InWeeks { weeks },
            L::InMonths(months) => SnoozeLabel::InMonths { months },
            L::InYears(years) => SnoozeLabel::InYears { years },
            L::LaterToday => SnoozeLabel::LaterToday,
            L::InThreeHours => SnoozeLabel::InThreeHours,
            L::TodayAt(at) => SnoozeLabel::TodayAt { time: time(at) },
            L::TomorrowAt(at) => SnoozeLabel::TomorrowAt { time: time(at) },
            L::Tomorrow => SnoozeLabel::Tomorrow,
            L::TomorrowEvening => SnoozeLabel::TomorrowEvening,
            L::ThisAfternoon => SnoozeLabel::ThisAfternoon,
            L::ThisEvening => SnoozeLabel::ThisEvening,
            L::Tonight => SnoozeLabel::Tonight,
            L::EndOfDay => SnoozeLabel::EndOfDay,
            L::EndOfWeek => SnoozeLabel::EndOfWeek,
            L::EndOfMonth => SnoozeLabel::EndOfMonth,
            L::ThisWeekend => SnoozeLabel::ThisWeekend,
            L::NextWeekend => SnoozeLabel::NextWeekend,
            L::NextWeek => SnoozeLabel::NextWeek,
            L::NextMonth => SnoozeLabel::NextMonth,
            L::NextYear => SnoozeLabel::NextYear,
            L::NextWeekday(date) => SnoozeLabel::NextWeekday { day: date.into() },
            L::Weekday(date) => SnoozeLabel::Weekday { day: date.into() },
            L::Date { date, with_year } => SnoozeLabel::Date {
                day: date.into(),
                with_year,
            },
        }
    }
}

/// A snooze or send-later time typed in words or shorthand (`parse_snooze_text`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SnoozeGuess {
    /// When, in ms since 1970: always after `now_ms`.
    pub at_ms: i64,
    pub label: SnoozeLabel,
}

/// Reads a snooze (or send later) time typed in the Snooze menu's field, as the Mac reads
/// it, from `now_ms` (ms since 1970) in the device's time zone: weekdays (`mon`,
/// `next fri`, `mon 4pm`), shortcuts (`t`, `tod`, `we`, `nw`, `nm`, `ny`, `eod`, `eow`,
/// `eom`, `tonight`, `noon`), clock times (`4pm`: today if still ahead, else tomorrow;
/// `16:30`), durations (`30min`, `1h30m`, `1.5h`, `7d`, `2w`, `10mo`, `1y`, `in 2 weeks at
/// 3pm`) and dates (`jan 5`, `5 jan`, `dec 25 2027`, `12/25`, `2027-01-15`, `15th`). The
/// words are English; numbers with a unit, 24-hour times and ISO dates read the same in
/// every language. `month_first`: a slash date is month then day, as in the app's language
/// (English, Japanese, Korean, Chinese, Hungarian), else day then month. `None` when it is
/// not a time, is past, or is longer than 64 characters. Memory only.
#[uniffi::export]
pub fn parse_snooze_text(text: String, now_ms: i64, month_first: bool) -> Option<SnoozeGuess> {
    let now = chrono::Local.timestamp_millis_opt(now_ms).single()?;
    let parsed = snooze_text::parse(&text, now, month_first)?;
    Some(SnoozeGuess {
        at_ms: parsed.when.timestamp_millis(),
        label: parsed.label.into(),
    })
}

/// Forms to type, for the Snooze menu field's placeholder (`brief`) and the hint under it,
/// as the Mac shows them: with English's words when the app is in English (`english`),
/// else only forms every language reads ("7d, 2w, 1h, 30min, 16:30, 2028-01-15"). Memory
/// only.
#[uniffi::export]
pub fn snooze_text_examples(english: bool, brief: bool) -> String {
    snooze_text::examples_in(english, brief, chrono::Local::now())
}

impl Engine {
    /// A page of the messages `view` lists, one row each (`Provider::messages_page`), an
    /// inbox's without blocked mail.
    fn message_list(
        &self,
        account_id: String,
        view: View,
        label: Option<&str>,
        page: Option<String>,
        limit: u32,
    ) -> Result<ThreadPage> {
        let open = self.connect(&account_id)?;
        let limit = limit.clamp(1, 100) as usize;
        let page = page.as_deref().filter(|p| !p.is_empty());
        let (mut rows, next_page) = open.client.messages_page(view, label, limit, page)?;
        Screen::load(&open.store).drop_threads(view, &mut rows);
        Ok(ThreadPage {
            threads: self.shown_rows(
                Some(&account_id),
                view,
                rows.iter().map(ThreadRow::from).collect(),
            ),
            next_page,
        })
    }

    /// Rows as a list of `view` shows them, as the Mac's list tells a draft
    /// (`latest_is_draft`): never "Draft" in Drafts and Scheduled, which say it already, nor
    /// on a conversation whose reply is still on its way (sent, not listed yet: its draft is
    /// still there). `account` is the list's, else each row's own (`ThreadRow::account_id`).
    pub(crate) fn shown_rows(
        &self,
        account: Option<&str>,
        view: View,
        mut rows: Vec<ThreadRow>,
    ) -> Vec<ThreadRow> {
        if matches!(view.base(), View::Drafts | View::Scheduled) {
            for row in &mut rows {
                row.draft = false;
            }
            return rows;
        }
        if !rows.iter().any(|row| row.draft) {
            return rows;
        }
        let sending = self.sending_threads();
        for row in rows.iter_mut().filter(|row| row.draft) {
            let Some(account) = row.account_id.as_deref().or(account) else {
                continue;
            };
            let thread = mail::thread_of_row(&row.id);
            if sending.iter().any(|(a, t)| a == account && t == thread) {
                row.draft = false;
            }
        }
        rows
    }
}

#[uniffi::export]
impl Engine {
    /// A page of a mailbox's messages, one row each, newest first, for a list with
    /// conversations off (`Preferences::conversations` false), and where the next page
    /// starts (`page` is the last `next_page`; `None` for the first). Each row's `id` is its
    /// message's row id (`ThreadRow::message_key` is the message's own): `apply` and
    /// `relabel` given it change only that message, and `read_message` opens it. Not kept
    /// on the device. Snoozed, Reminders and Scheduled list conversations
    /// (`refresh_mailbox`): `invalid`. `limit` is 1 to 100. An inbox never lists blocked
    /// mail, so a page may hold fewer rows, even none, with a `next_page` still after them.
    /// Network (Gmail: a message list and each message's metadata in batches; IMAP from its
    /// index; JMAP one query).
    pub fn messages_page(
        &self,
        account_id: String,
        mailbox: Mailbox,
        page: Option<String>,
        limit: u32,
    ) -> Result<ThreadPage> {
        let (view, label) = mailbox.view();
        if !lists_messages(view) {
            return Err(NimbraError::invalid(
                "This mailbox lists conversations only.",
            ));
        }
        self.message_list(account_id, view, label, page, limit)
    }

    /// `search`, one row for each message found rather than for its conversation, for a
    /// list with conversations off: rows as `messages_page` gives them, newest first. The
    /// same search words; nothing typed finds nothing, without the network. `limit` is 1 to
    /// 100. Network, as `messages_page` (IMAP: a search in each folder it looks in).
    pub fn search_messages(
        &self,
        account_id: String,
        query: String,
        page: Option<String>,
        limit: u32,
    ) -> Result<ThreadPage> {
        let query = query.trim();
        if query.is_empty() {
            return Ok(ThreadPage {
                threads: Vec::new(),
                next_page: None,
            });
        }
        self.message_list(account_id, View::Search, Some(query), page, limit)
    }

    /// The message a row of `messages_page` lists (`row_id`, the row's `id`), as a
    /// conversation of it alone. Not kept on the device. Network.
    pub fn read_message(&self, account_id: String, row_id: String) -> Result<MailThread> {
        if mail::message_row(&row_id).is_none() {
            return Err(NimbraError::invalid("That is not a message's row."));
        }
        let open = self.connect(&account_id)?;
        let message = open.client.message(&row_id)?;
        Ok(MailThread {
            id: row_id,
            messages: vec![MailMessage::from(&message)],
        })
    }

    /// Finds the email a Nimbra link names (`message_id`, as `parse_message_link` gives it),
    /// asking each account that is on, the default first, until one has it: its account and
    /// conversation, to open with `read_thread`. `None` when no account has it (or it is no
    /// Message-ID). An account that cannot be asked (offline, signed out) is passed over.
    /// Only finds, never changes anything. Network (Gmail: one search; IMAP: a search in
    /// All Mail or folder by folder; JMAP: one query).
    pub fn find_linked_message(&self, message_id: String) -> Result<Option<LinkedMessage>> {
        let Some(message_id) = mail::normal_message_id(&message_id) else {
            return Ok(None);
        };
        let ids: Vec<String> = {
            let settings = locked(&self.settings);
            let default = settings.default_account().map(str::to_string);
            let mut ids: Vec<String> = settings.on_accounts().map(|a| a.id.clone()).collect();
            if let Some(default) = default
                && let Some(at) = ids.iter().position(|id| *id == default)
            {
                let first = ids.remove(at);
                ids.insert(0, first);
            }
            ids
        };
        for account_id in ids {
            let Ok(open) = self.connect(&account_id) else {
                continue;
            };
            if let Ok(Some(thread_id)) = open.client.find_message(&message_id) {
                return Ok(Some(LinkedMessage {
                    account_id,
                    thread_id,
                }));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::{engine, fake_account};

    #[test]
    fn snoozed_reminders_and_scheduled_list_conversations_only() {
        assert!(lists_messages(View::Inbox));
        assert!(lists_messages(View::Sent));
        assert!(!lists_messages(View::Snoozed));
        assert!(!lists_messages(View::Reminders));
        assert!(!lists_messages(View::Scheduled));
        let engine = engine();
        assert!(matches!(
            engine.messages_page("any".into(), Mailbox::Snoozed, None, 50),
            Err(NimbraError::Invalid { .. })
        ));
        assert!(matches!(
            engine.read_message("any".into(), "thread-1".into()),
            Err(NimbraError::Invalid { .. })
        ));
    }

    #[test]
    fn a_typed_time_is_read_as_on_the_mac() {
        assert_eq!(
            parse_time_of_day("4:30 PM".into()),
            Some(TimeOfDay {
                hour: 16,
                minute: 30
            })
        );
        assert_eq!(
            parse_time_of_day("noon".into()),
            Some(TimeOfDay {
                hour: 12,
                minute: 0
            })
        );
        assert_eq!(parse_time_of_day("soon".into()), None);
        let at = next_time_of_day(TimeOfDay { hour: 9, minute: 0 }).unwrap();
        let now = chrono::Local::now().timestamp_millis();
        assert!(at > now && at <= now + 24 * 60 * 60 * 1000);
        assert_eq!(
            next_time_of_day(TimeOfDay {
                hour: 25,
                minute: 0
            }),
            None
        );
    }

    #[test]
    fn a_typed_snooze_text_is_a_time_and_what_it_says() {
        use chrono::{Local, TimeZone};
        // Tuesday, 22 December 2026, 14:54 on the device's clock.
        let now = Local
            .with_ymd_and_hms(2026, 12, 22, 14, 54, 0)
            .single()
            .unwrap()
            .timestamp_millis();
        let seven = parse_snooze_text("7d".into(), now, true).unwrap();
        assert_eq!(seven.label, SnoozeLabel::InDays { days: 7 });
        let at = Local.timestamp_millis_opt(seven.at_ms).single().unwrap();
        assert_eq!(
            at,
            Local
                .with_ymd_and_hms(2026, 12, 29, 9, 0, 0)
                .single()
                .unwrap()
        );
        let mon = parse_snooze_text("mon 4pm".into(), now, true).unwrap();
        assert_eq!(
            mon.label,
            SnoozeLabel::NextWeekday {
                day: CalendarDay {
                    year: 2026,
                    month: 12,
                    day: 28
                }
            }
        );
        assert_eq!(
            parse_snooze_text("2027-01-15".into(), now, false)
                .unwrap()
                .label,
            SnoozeLabel::Date {
                day: CalendarDay {
                    year: 2027,
                    month: 1,
                    day: 15
                },
                with_year: true
            }
        );
        assert_eq!(parse_snooze_text("asdf".into(), now, true), None);
        assert_eq!(parse_snooze_text("2020-01-01".into(), now, true), None);
        assert!(snooze_text_examples(false, true).contains("7d"));
    }

    #[test]
    fn a_link_that_names_no_email_finds_nothing() {
        let engine = engine();
        let (id, _fake) = fake_account(&engine, "links@example.com");
        assert_eq!(engine.find_linked_message(String::new()).unwrap(), None);
        // The fake provider finds no email by its Message-ID.
        assert_eq!(
            engine
                .find_linked_message("<nowhere@example.com>".into())
                .unwrap(),
            None
        );
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_search_finds_each_message_on_its_own() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "search-rows@example.com");
        fake.add_message("t", "one", &["INBOX"], 1);
        fake.add_message("t", "two", &["SENT"], 2);
        fake.add_message("u", "three", &["INBOX"], 3);
        let search = |query: &str, page: Option<String>, limit| {
            engine
                .search_messages(id.clone(), query.into(), page, limit)
                .unwrap()
        };
        let ids = |page: &ThreadPage| -> Vec<String> {
            page.threads.iter().map(|row| row.id.clone()).collect()
        };
        assert_eq!(
            ids(&search(" Subject t ", None, 50)),
            ["m:t:two", "m:t:one"]
        );
        let first = search("Subject", None, 2);
        assert_eq!(ids(&first), ["m:u:three", "m:t:two"]);
        assert_eq!(ids(&search("Subject", first.next_page, 2)), ["m:t:one"]);
        let facts = |query: &str| {
            engine
                .search_attachment_facts(id.clone(), query.into(), vec!["m:t:one".into()], 1)
                .unwrap()
        };
        assert_eq!(facts("Subject").len(), 1);
        // Nothing typed asks nothing, also offline.
        fake.offline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(search("  ", None, 50).threads.is_empty());
        assert_eq!(facts(" "), [AttachmentFacts::default()]);
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_message_row_is_snoozed_with_its_conversation_and_comes_back() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "snooze-row@example.com");
        fake.add_message("t", "one", &["INBOX"], 1);
        fake.add_message("t", "two", &["INBOX"], 2);
        let row = mail::message_row_id("t", "one");
        let until = chrono::Local::now().timestamp_millis() + 60_000;
        engine
            .snooze(id.clone(), row.clone(), until, false)
            .unwrap();
        assert!(!fake.labels_of("t").contains(&"INBOX".to_string()));
        let kept = engine.snoozed(id.clone()).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].thread_id, "t");
        engine.unsnooze(id.clone(), row).unwrap();
        assert!(fake.labels_of("t").contains(&"INBOX".to_string()));
        assert!(engine.snoozed(id.clone()).unwrap().is_empty());
        engine.remove_account(id).unwrap();
    }

    #[test]
    fn a_message_rows_row_is_its_own_and_a_blocked_one_is_never_in_the_inbox() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "blocked-row@example.com");
        fake.add_message("t", "one", &["INBOX"], 1);
        fake.add_message("t", "two", &["INBOX"], 2);
        fake.add_message("u", "spammer", &["INBOX"], 3);
        let one = mail::message_row_id("t", "one");
        let row = engine.thread_summary(id.clone(), one.clone()).unwrap();
        assert_eq!((row.id, row.message_count), (one.clone(), 1));
        let ids = vec!["u".to_string(), one, "m:t:gone".to_string()];
        let rows = engine.thread_summaries(id.clone(), ids).unwrap();
        let found: Vec<_> = rows
            .iter()
            .map(|r| r.as_ref().map(|r| r.id.as_str()))
            .collect();
        assert_eq!(found, [Some("u"), Some("m:t:one"), None]);

        // On the block list, and not put away yet.
        let open = engine.connect(&id).unwrap();
        nimbra_core::blocking::set(&open.store, "spammer@example.com", true).unwrap();
        let inbox = engine
            .messages_page(id.clone(), Mailbox::Inbox, None, 50)
            .unwrap();
        let ids: Vec<_> = inbox.threads.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["m:t:two", "m:t:one"]);
        // Elsewhere it is still found.
        let all = engine
            .search_messages(id.clone(), "Subject u".into(), None, 50)
            .unwrap();
        assert_eq!(all.threads.len(), 1);
        engine.remove_account(id).unwrap();
    }

    /// One message left in the Blocked label keeps its whole conversation out of the inbox.
    #[test]
    fn a_message_row_leaves_the_blocked_label_with_its_conversation() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "unblock-row@example.com");
        let blocked = engine
            .create_label(id.clone(), "Blocked".into())
            .unwrap()
            .id;
        for thread in ["t", "u"] {
            for (message, at) in [("one", 1), ("two", 2)] {
                fake.add_message(thread, message, &[blocked.as_str()], at);
            }
        }
        let from = Mailbox::Label {
            id: blocked.clone(),
        };
        engine
            .move_to_inbox(id.clone(), "m:t:one".into(), from)
            .unwrap();
        assert_eq!(fake.labels_of("t"), ["INBOX"]);
        engine
            .unblock_sender(id.clone(), "two@example.com".into(), Some("m:u:two".into()))
            .unwrap();
        assert_eq!(fake.labels_of("u"), ["INBOX"]);
        engine.remove_account(id).unwrap();
    }
}
