//! Send later. Each account's store has its list, which is the truth: whoever sends from
//! it takes the message out there and then, whichever account is shown by that time.

use serde::{Deserialize, Serialize};

use crate::mail;
use crate::store::Store;

const LIST: &str = "scheduled";

/// A message to send later: its saved draft and when.
#[derive(Clone, Serialize, Deserialize)]
pub struct Scheduled {
    pub draft_id: String,
    pub at_ms: i64,
    pub subject: String,
    /// The account the draft is in, when not the one whose store keeps this list.
    #[serde(default)]
    pub account: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Sent,
    /// Its draft is gone: sent already, or deleted.
    Gone,
    /// The server sent it at its time; these recipients refused it.
    Undelivered(Vec<String>),
    /// Not sent and never will be from this schedule: cancelled on the server, or the
    /// server never took it. Its draft is kept.
    Kept,
    /// The server no longer reports what became of it. Never sent again from here.
    Unavailable,
}

/// Drafts whose send was attempted from this device and whose outcome is not known.
const UNCERTAIN: &str = "scheduled-uncertain";

pub fn list(store: &Store) -> Vec<Scheduled> {
    store.load(LIST).unwrap_or_default()
}

pub fn add(store: &Store, item: Scheduled) -> anyhow::Result<()> {
    store.update(LIST, |list: &mut Vec<Scheduled>| {
        list.retain(|kept| kept.draft_id != item.draft_id);
        list.push(item);
    })?;
    Ok(())
}

/// The same, handed to the store's writer: on disk before quitting ends. The answer says
/// whether it was written.
pub fn add_soon(
    store: &std::sync::Arc<Store>,
    item: Scheduled,
) -> futures::channel::oneshot::Receiver<anyhow::Result<()>> {
    store.update_soon(LIST, move |list: &mut Vec<Scheduled>| {
        list.retain(|kept| kept.draft_id != item.draft_id);
        list.push(item);
    })
}

/// Takes one off the list without sending it (its draft stays). Blocking.
pub fn remove(store: &Store, draft_id: &str) -> anyhow::Result<()> {
    store.update(LIST, |list: &mut Vec<Scheduled>| {
        list.retain(|kept| kept.draft_id != draft_id);
    })?;
    // Taken off by hand: what may have been sent is the user's to judge now.
    if forget_uncertain(store, draft_id).is_err() {
        eprintln!("nimbra: could not save the send-later attempts");
    }
    Ok(())
}

/// Whether sending it from here was tried and may have worked: it is never tried again by
/// itself. Also when that cannot be read.
pub fn uncertain(store: &Store, draft_id: &str) -> bool {
    match store.load::<Vec<String>>(UNCERTAIN) {
        Some(ids) => ids.iter().any(|id| id == draft_id),
        None => !matches!(
            store.try_names(UNCERTAIN),
            Ok(names) if !names.iter().any(|name| name == UNCERTAIN)
        ),
    }
}

fn mark_uncertain(store: &Store, draft_id: &str) -> anyhow::Result<()> {
    if uncertain(store, draft_id) && store.load::<Vec<String>>(UNCERTAIN).is_none() {
        anyhow::bail!("the record of uncertain sends cannot be read");
    }
    store.update(UNCERTAIN, |ids: &mut Vec<String>| {
        if !ids.iter().any(|id| id == draft_id) {
            ids.push(draft_id.into());
        }
    })?;
    Ok(())
}

fn forget_uncertain(store: &Store, draft_id: &str) -> anyhow::Result<()> {
    // Unreadable is left as it is: it blocks, and is never reset to empty.
    if store.load::<Vec<String>>(UNCERTAIN).is_none() {
        return Ok(());
    }
    store.update(UNCERTAIN, |ids: &mut Vec<String>| {
        ids.retain(|id| id != draft_id)
    })?;
    Ok(())
}

/// Off the list once something came of it; the mark of an attempt only after that.
fn take_out(store: &Store, draft_id: &str, claim: &str) {
    let taken_out = store.update(LIST, |list: &mut Vec<Scheduled>| {
        list.retain(|item| item.draft_id != draft_id);
    });
    if taken_out.is_err() {
        eprintln!("nimbra: could not save the send-later list");
    } else if forget_uncertain(store, draft_id).is_err() {
        eprintln!("nimbra: could not save the send-later attempts");
    }
    store.remove(claim);
}

/// Sends one, unless someone else is on it or has sent it. `None`: nothing came of it
/// (yet). One the server holds is never sent from here: it is followed until it is
/// settled. Blocking.
pub fn send(store: &Store, client: &mail::Client, draft_id: &str) -> Option<Outcome> {
    send_as(store, client, draft_id, false)
}

/// Send now: cancels a server schedule (only when the server confirms it), then sends from
/// here. Blocking.
pub fn send_now(store: &Store, client: &mail::Client, draft_id: &str) -> Option<Outcome> {
    // A failure leaves the schedule as it was; `send_as` settles one already sent.
    let cancelled = matches!(client.cancel_scheduled_draft(draft_id), Ok(true));
    send_as(store, client, draft_id, cancelled)
}

fn send_as(
    store: &Store,
    client: &mail::Client,
    draft_id: &str,
    cancelled: bool,
) -> Option<Outcome> {
    let name = claim_name(draft_id);
    let _claim = store.claim(&name)?;
    if !list(store).iter().any(|item| item.draft_id == draft_id) {
        store.remove(&name);
        return None;
    }
    match client.scheduled_delivery(draft_id) {
        Err(_) => return None,
        Ok(Some(held)) if held.blocks() || !cancelled => {
            let outcome = match held.settled(chrono::Utc::now().timestamp_millis())? {
                crate::jmap::send::Settled::Sent { undelivered } if undelivered.is_empty() => {
                    Outcome::Sent
                }
                crate::jmap::send::Settled::Sent { undelivered } => {
                    Outcome::Undelivered(undelivered)
                }
                crate::jmap::send::Settled::Kept => Outcome::Kept,
                crate::jmap::send::Settled::Unavailable => Outcome::Unavailable,
            };
            take_out(store, draft_id, &name);
            return Some(outcome);
        }
        // Cancelled for this send (and confirmed), or never held.
        Ok(_) => (),
    }
    if uncertain(store, draft_id) {
        return None;
    }
    // On disk before the network: a crash cannot lead to a second send.
    mark_uncertain(store, draft_id).ok()?;
    let outcome = match client.send_saved_draft(draft_id) {
        Ok(()) => Outcome::Sent,
        Err(error) if mail::is_gone(&error) => Outcome::Gone,
        // May have gone: stays marked, across checks and restarts.
        Err(error) if error.is::<mail::MayHaveArrived>() => return None,
        // Nothing was sent: tried again on a later check.
        Err(_) => {
            let _ = forget_uncertain(store, draft_id);
            return None;
        }
    };
    take_out(store, draft_id, &name);
    Some(outcome)
}

/// The times Send later offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Later {
    /// An hour from now, on the minute.
    InAnHour,
    /// 18:00 today, before 17:00.
    ThisEvening,
    /// 8:00 tomorrow.
    TomorrowMorning,
    /// 8:00 next Monday, unless that is tomorrow.
    MondayMorning,
}

/// The times Send later offers from `now`, in order.
pub fn later_times(
    now: chrono::DateTime<chrono::Local>,
) -> Vec<(Later, chrono::DateTime<chrono::Local>)> {
    use chrono::{Datelike, Duration as Days, Local, TimeZone, Timelike, Weekday};
    let at = |date: chrono::NaiveDate, hour: u32| {
        Local
            .from_local_datetime(&date.and_hms_opt(hour, 0, 0).unwrap_or_default())
            .single()
    };
    let mut choices = Vec::new();
    choices.push((
        Later::InAnHour,
        (now + Days::hours(1)).with_second(0).unwrap_or(now),
    ));
    if now.hour() < 17
        && let Some(when) = at(now.date_naive(), 18)
    {
        choices.push((Later::ThisEvening, when));
    }
    let tomorrow = now.date_naive() + Days::days(1);
    if let Some(when) = at(tomorrow, 8) {
        choices.push((Later::TomorrowMorning, when));
    }
    let mut monday = now.date_naive() + Days::days(1);
    while monday.weekday() != Weekday::Mon {
        monday += Days::days(1);
    }
    if monday != tomorrow
        && let Some(when) = at(monday, 8)
    {
        choices.push((Later::MondayMorning, when));
    }
    choices
}

/// When the next one is due, if any: when to look again.
pub fn next_due(store: &Store) -> Option<i64> {
    list(store).iter().map(|item| item.at_ms).min()
}

pub(crate) fn claim_name(draft_id: &str) -> String {
    let id: String = draft_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(48)
        .collect();
    format!("due-{id}")
}
