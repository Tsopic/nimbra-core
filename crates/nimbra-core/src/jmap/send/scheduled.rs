//! Send later on the server: `EmailSubmission/set` with FUTURERELEASE `HOLDFOR` (RFC 8621
//! 7.5, RFC 4865), so the message goes at its time with this device off.
//!
//! The draft is kept and a copy without Bcc is imported and submitted, so cancelling (which
//! only counts once the server says `undoStatus: canceled`) gives the draft back as it was.
//! What the account's store knows of each submission is the truth for this device, and it
//! is written before every step that might hand the message over:
//!
//! - while a submission may be held or may have been accepted (`pending`, `final`,
//!   `unknown`) its draft and the copy can be neither edited nor sent from here, and the
//!   device's own send-later never sends it (`crate::scheduled::send`);
//! - an answer that never came is settled from the server (`EmailSubmission/query` by the
//!   copy's id) and never by sending again;
//! - a submission the server no longer reports is `unavailable`: never sent again;
//! - an explicit refusal is `Refused`, so the caller can say so rather than quietly send
//!   from the device instead.
//!
//! Settled records stay as small tombstones for a while, so a crash between the server's
//! answer and taking the message off the send-later list cannot lead to a second send.

use super::*;
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

const RECORD: &str = "jmap-submissions";
const RECORD_LOCK: &str = "jmap-submissions-lock";

/// The longest hold asked for. Stalwart advertises FUTURERELEASE without its interval
/// and `maxDelayedSend` as 30 days, while its SMTP `future-release` for signed-in senders
/// is 7 days (beyond it `MAIL FROM` is refused). Later times stay on the device.
pub const MAX_HOLD_SECONDS: u64 = 7 * 24 * 3600;
/// Kept clear of the limit: the server counts from when it gets the request.
const HOLD_MARGIN_SECONDS: u64 = 300;
/// How long an unanswered create may still turn up on the server.
const GRACE_MS: i64 = 10 * 60 * 1000;
/// Beyond this, a submission the server cannot find may simply have been purged (Stalwart
/// keeps them for about 3 days): it is `unavailable`, never "not submitted".
const RETAINED_MS: i64 = 2 * 24 * 3600 * 1000;
/// How long after its time deliveries still queued are followed.
const TRACK_MS: i64 = 24 * 3600 * 1000;
/// How long settled records are kept.
const TOMBSTONE_MS: i64 = 30 * 24 * 3600 * 1000;

pub const PENDING: &str = "pending";
pub const FINAL: &str = "final";
pub const CANCELED: &str = "canceled";
/// The create was sent and its answer did not come (or did not say).
pub const UNKNOWN: &str = "unknown";
/// The server no longer reports a submission it had: never sent again from here.
pub const UNAVAILABLE: &str = "unavailable";
/// Settled from the server: it never took the message.
pub const NOT_SUBMITTED: &str = "notSubmitted";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Submission {
    pub id: Option<String>,
    /// The submitted copy; empty until it is imported.
    pub email_id: String,
    pub at_ms: i64,
    pub undo_status: String,
    pub delivery_status: BTreeMap<String, RecipientDelivery>,
    /// When the create was sent; 0 before.
    #[serde(default)]
    pub attempted_ms: i64,
    /// The original draft was deleted after the message went.
    #[serde(default)]
    pub draft_removed: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RecipientDelivery {
    pub delivered: String,
    pub displayed: String,
    pub smtp_reply: String,
}

/// What became of a server-held message, once nothing more will.
#[derive(Clone, Debug, PartialEq)]
pub enum Settled {
    /// Released; these recipients refused it.
    Sent { undelivered: Vec<String> },
    /// Not sent, and never will be: cancelled on the server, or never taken. Its draft is
    /// kept.
    Kept,
    /// The server no longer reports it. Never sent again from here.
    Unavailable,
}

impl Submission {
    /// Whether the server may hold, or may have sent, this message.
    pub fn blocks(&self) -> bool {
        !matches!(
            self.undo_status.as_str(),
            CANCELED | NOT_SUBMITTED | UNAVAILABLE
        )
    }

    /// `None` while the server may still do something with it.
    pub fn settled(&self, now_ms: i64) -> Option<Settled> {
        match self.undo_status.as_str() {
            FINAL => {
                let queued = self
                    .delivery_status
                    .values()
                    .any(|d| d.delivered == "queued");
                if queued && now_ms < self.at_ms.saturating_add(TRACK_MS) {
                    return None;
                }
                let undelivered = self
                    .delivery_status
                    .iter()
                    .filter(|(_, d)| d.delivered == "no")
                    .map(|(address, _)| address.clone())
                    .collect();
                Some(Settled::Sent { undelivered })
            }
            CANCELED | NOT_SUBMITTED => Some(Settled::Kept),
            UNAVAILABLE => Some(Settled::Unavailable),
            _ => None,
        }
    }
}

/// The server explicitly refused to hold the message: nothing was sent and nothing is
/// held. The caller must not quietly send it some other way instead.
#[derive(Debug)]
pub struct Refused;

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The mail server refused to schedule this message.")
    }
}

type Records = BTreeMap<String, Submission>;

fn records(store: &Store) -> Result<Records> {
    if let Some(records) = store.load(RECORD) {
        return Ok(records);
    }
    if store.try_names(RECORD)?.iter().any(|name| name == RECORD) {
        return Err(anyhow!(
            "The saved submission state cannot be read. Sending is blocked to prevent duplicates."
        )
        .context(MayHaveArrived));
    }
    Ok(Records::new())
}

/// Changes the records under a short claim. Unreadable state is never replaced.
fn change(store: &Store, now_ms: i64, edit: impl FnOnce(&mut Records)) -> Result<()> {
    let mut lock = None;
    for _ in 0..200 {
        lock = store.claim(RECORD_LOCK);
        if lock.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let _lock = lock.ok_or_else(|| anyhow!("The saved submission state is busy."))?;
    records(store)?;
    store.update(RECORD, |records: &mut Records| {
        edit(records);
        records.retain(|_, r| r.blocks() || r.at_ms.saturating_add(TOMBSTONE_MS) > now_ms);
    })?;
    Ok(())
}

fn save(store: &Store, draft: &str, record: &Submission) -> Result<()> {
    change(store, now(), |records| {
        records.insert(draft.to_string(), record.clone());
    })
}

fn forget(store: &Store, draft: &str) -> Result<()> {
    change(store, now(), |records| {
        records.remove(draft);
    })
}

/// Held while a draft's submission is read or changed, and while the draft is saved or
/// sent, so none of these overlap for the same draft.
fn draft_claim(store: &Store, draft: &str) -> Option<std::fs::File> {
    let id: String = draft
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(48)
        .collect();
    store.claim(&format!("jmap-submission-{id}"))
}

fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// The hold to ask for, when the server can hold the message that long.
fn hold_seconds(
    future_release: bool,
    max_delayed_send: u64,
    at_ms: i64,
    now_ms: i64,
) -> Option<u64> {
    if !future_release {
        return None;
    }
    let limit = max_delayed_send
        .min(MAX_HOLD_SECONDS)
        .saturating_sub(HOLD_MARGIN_SECONDS);
    delayed_seconds(at_ms, now_ms).filter(|delay| *delay <= limit)
}

impl Client {
    fn submission_store(&self) -> Result<Arc<Store>> {
        self.store
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow!("The account's secure store is not open yet."))
    }

    /// Holds this draft's claim for a save or a send: refuses while a submission may hold
    /// it (or its copy). Nothing without a store: nothing can have been submitted from it.
    pub(in crate::jmap) fn guard_draft(&self, draft: &str) -> Result<Option<std::fs::File>> {
        let Some(store) = self.store.lock().unwrap().clone() else {
            return Ok(None);
        };
        let claim = draft_claim(&store, draft)
            .ok_or_else(|| before_sending(anyhow!("This message is being scheduled.")))?;
        let held = records(&store)?
            .iter()
            .any(|(key, r)| r.blocks() && (key == draft || r.email_id == draft));
        if held {
            return Err(anyhow!(
                "This message is scheduled on the server. Cancel the schedule before changing or sending it."
            )
            .context(MayHaveArrived));
        }
        Ok(Some(claim))
    }

    /// Hands a saved draft to the server to send at `at_ms`. `Ok(false)`: the server
    /// cannot hold it that long (or at all), and nothing was asked of it; the device sends
    /// it. `Ok(true)`: the server holds it, or may (its answer did not come). Errors that
    /// are `Refused` were explicit refusals; others not `MayHaveArrived` sent nothing.
    pub fn schedule_saved_draft(&self, draft: &str, at_ms: i64) -> Result<bool> {
        checked(draft, "draft").map_err(before_sending)?;
        let store = self.submission_store().map_err(before_sending)?;
        let _due_claim = store
            .claim(&crate::scheduled::claim_name(draft))
            .ok_or_else(|| before_sending(anyhow!("This draft is being sent.")))?;
        let _claim = draft_claim(&store, draft)
            .ok_or_else(|| before_sending(anyhow!("This message is being scheduled.")))?;
        match records(&store)?.get(draft) {
            // The same request again: already the server's.
            Some(record) if record.blocks() && record.at_ms == at_ms => return Ok(true),
            Some(record) if record.undo_status == FINAL => {
                return Err(anyhow!("This message was already sent.").context(MayHaveArrived));
            }
            Some(record) if record.blocks() => {
                bail!("Cancel the existing server schedule before changing its time.");
            }
            // Settled before: a new schedule starts from nothing.
            Some(_) => forget(&store, draft).map_err(before_sending)?,
            None => (),
        }
        let session = self.session().map_err(before_sending)?;
        let Some(delay) = hold_seconds(
            session.future_release,
            session.max_delayed_send,
            at_ms,
            now(),
        ) else {
            return Ok(false);
        };
        let email = self
            .emails(&[draft.to_string()], META)
            .map_err(before_sending)?
            .pop()
            .ok_or_else(|| before_sending(gone("draft")))?;
        if !self.is_draft(&email).map_err(before_sending)? {
            bail!("That message is no longer a draft.");
        }
        let raw = self.raw(draft).map_err(before_sending)?;
        let parsed = crate::mime::draft(&raw, draft, draft, "")
            .ok_or_else(|| before_sending(anyhow!("That draft could not be read.")))?;
        let from = parsed
            .from
            .map(|p| p.address)
            .filter(|a| crate::mail::is_address(a))
            .unwrap_or_else(|| self.email.clone());
        let identity = self.identity_for(&from).map_err(before_sending)?;
        let mut recipients = Vec::new();
        for field in [&parsed.to, &parsed.cc, &parsed.bcc] {
            recipients.extend(crate::mail::addresses(field).map_err(before_sending)?);
        }
        if recipients.is_empty() {
            return Err(before_sending(anyhow!("Add at least one recipient.")));
        }
        let (drafts, sent) = self.drafts_and_sent().map_err(before_sending)?;
        let blob = self
            .upload_blob(&crate::mail::without_bcc(&raw), "message/rfc822")
            .map_err(before_sending)?;
        let account = self.account_id().map_err(before_sending)?;
        let mut record = Submission {
            at_ms,
            undo_status: UNKNOWN.into(),
            ..Default::default()
        };
        // From here a crash leaves the draft held until the server is asked about it.
        save(&store, draft, &record).map_err(before_sending)?;
        // Imported on its own: an import whose answer is lost sent nothing.
        let imported = match self.call_one(
            "Email/import",
            json!({"accountId": account, "emails": {"m": {
                "blobId": blob, "mailboxIds": {drafts.clone(): true},
                "keywords": {"$draft": true, "$seen": true}
            }}}),
        ) {
            Ok(imported) => imported,
            Err(error) => {
                forget(&store, draft)?;
                return Err(before_sending(error));
            }
        };
        if let Some((_, error)) = refusal(&imported, "notCreated") {
            forget(&store, draft)?;
            return Err(anyhow::Error::from(error).context(Refused));
        }
        let Some(copy) = imported
            .pointer("/created/m/id")
            .and_then(Value::as_str)
            .filter(|id| super::super::is_id(id))
        else {
            forget(&store, draft)?;
            return Err(before_sending(anyhow!(
                "The server did not return the imported draft."
            )));
        };
        record.email_id = copy.to_string();
        record.attempted_ms = now();
        save(&store, draft, &record).map_err(|error| {
            let _ = self.destroy(&[copy.to_string()]);
            before_sending(error)
        })?;
        let rcpt: Vec<_> = recipients
            .iter()
            .map(|email| json!({"email": email}))
            .collect();
        let mut filed = Map::new();
        if let Some(sent) = sent {
            filed.insert(format!("mailboxIds/{drafts}"), Value::Null);
            filed.insert(format!("mailboxIds/{sent}"), json!(true));
        }
        filed.insert("keywords/$draft".into(), Value::Null);
        self.wrote();
        let answer = self
            .call_one(
                "EmailSubmission/set",
                json!({"accountId": account, "create": {"s": {
                    "emailId": copy, "identityId": identity.id,
                    "envelope": {
                        "mailFrom": {"email": from, "parameters": {"HOLDFOR": delay.to_string()}},
                        "rcptTo": rcpt
                    }
                }}, "onSuccessUpdateEmail": {"#s": filed}}),
            )
            .map_err(|error| error.context(MayHaveArrived))?;
        if let Some((_, error)) = refusal(&answer, "notCreated") {
            let _ = self.destroy(&[copy.to_string()]);
            forget(&store, draft)?;
            return Err(anyhow::Error::from(error).context(Refused));
        }
        let created = answer.pointer("/created/s").ok_or_else(|| {
            anyhow!("The server did not confirm the scheduled submission.").context(MayHaveArrived)
        })?;
        let id = created["id"]
            .as_str()
            .filter(|id| super::super::is_id(id))
            .ok_or_else(|| {
                anyhow!("The server did not return a submission id.").context(MayHaveArrived)
            })?;
        record.id = Some(id.to_string());
        record.undo_status = known_status(created["undoStatus"].as_str()).into();
        save(&store, draft, &record)?;
        Ok(true)
    }

    /// Reads the server's undo state and every recipient's delivery report, and settles
    /// an unanswered create. `None`: no server schedule. Only what is saved is returned
    /// while another step is busy with this draft.
    pub fn scheduled_delivery(&self, draft: &str) -> Result<Option<Submission>> {
        checked(draft, "draft")?;
        let store = self.submission_store()?;
        let Some(_claim) = draft_claim(&store, draft) else {
            return Ok(records(&store)?.remove(draft));
        };
        self.refresh(&store, draft)
    }

    /// The draft's claim is held.
    fn refresh(&self, store: &Store, draft: &str) -> Result<Option<Submission>> {
        let Some(mut record) = records(store)?.remove(draft) else {
            return Ok(None);
        };
        if !record.blocks() {
            return Ok(Some(record));
        }
        let now = now();
        if record.id.is_none() {
            if record.email_id.is_empty() {
                // Saved before the import's answer: nothing was ever submitted.
                record.undo_status = NOT_SUBMITTED.into();
                save(store, draft, &record)?;
                return Ok(Some(record));
            }
            let account = self.account_id()?;
            let found = self.call_one(
                "EmailSubmission/query",
                json!({"accountId": account, "filter": {"emailIds": [record.email_id]}}),
            )?;
            let ids: Vec<&str> = found["ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|id| super::super::is_id(id))
                .collect();
            match ids.as_slice() {
                [id] => record.id = Some(id.to_string()),
                [] => {
                    let age = now.saturating_sub(record.attempted_ms);
                    if age < GRACE_MS {
                        return Ok(Some(record));
                    }
                    let copy = self.emails(&[record.email_id.clone()], &["id", "keywords"])?;
                    let untouched = copy
                        .first()
                        .is_some_and(|c| c.has(super::super::mapping::DRAFT));
                    // onSuccessUpdateEmail takes the mark off once the server has it.
                    record.undo_status = if untouched && age < RETAINED_MS {
                        let _ = self.destroy(&[record.email_id.clone()]);
                        NOT_SUBMITTED
                    } else {
                        UNAVAILABLE
                    }
                    .into();
                    save(store, draft, &record)?;
                    return Ok(Some(record));
                }
                _ => bail!("The server reports more than one submission of this message."),
            }
        }
        let id = record.id.clone().unwrap_or_default();
        let answer = self.call_one(
            "EmailSubmission/get",
            json!({"accountId": self.account_id()?, "ids": [id],
                "properties": ["id", "emailId", "undoStatus", "deliveryStatus"]}),
        )?;
        let listed = answer["list"]
            .as_array()
            .and_then(|list| list.iter().find(|one| one["id"].as_str() == Some(&id)));
        let missing = answer["notFound"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|one| one.as_str() == Some(&id)));
        match (listed, missing) {
            (Some(one), _) => {
                record.undo_status = known_status(one["undoStatus"].as_str()).into();
                record.delivery_status = delivery(one.get("deliveryStatus"));
            }
            (None, true) => record.undo_status = UNAVAILABLE.into(),
            (None, false) => return Ok(Some(record)),
        }
        if record.undo_status == FINAL && !record.draft_removed {
            // Sent: the draft it was copied from has done its work.
            match self.destroy_draft(draft) {
                Ok(()) => record.draft_removed = true,
                Err(error) if crate::mail::is_gone(&error) => record.draft_removed = true,
                Err(_) => (),
            }
        }
        save(store, draft, &record)?;
        Ok(Some(record))
    }

    /// Cancels a server schedule. `Ok(true)` only once the server confirms it will not send
    /// (or never had it); the draft is then free again. `Ok(false)`: no server schedule.
    pub fn cancel_scheduled_draft(&self, draft: &str) -> Result<bool> {
        checked(draft, "draft")?;
        let store = self.submission_store()?;
        let _claim = draft_claim(&store, draft)
            .ok_or_else(|| anyhow!("This message is being scheduled."))?;
        let Some(record) = self.refresh(&store, draft)? else {
            return Ok(false);
        };
        match record.undo_status.as_str() {
            CANCELED | NOT_SUBMITTED => return Ok(true),
            FINAL => bail!("This message was already sent."),
            UNAVAILABLE => bail!(
                "The server no longer reports this message. Check Sent before sending it again."
            ),
            PENDING => (),
            _ => bail!("The server's answer is not known yet. Try again in a few minutes."),
        }
        let id = record.id.as_deref().unwrap_or_default();
        self.wrote();
        let answer = self.call_one(
            "EmailSubmission/set",
            json!({"accountId": self.account_id()?, "update": {id: {"undoStatus": "canceled"}}}),
        )?;
        if let Some((_, error)) = refusal(&answer, "notUpdated") {
            return Err(error.into());
        }
        let confirmed = self.refresh(&store, draft)?;
        if !confirmed
            .as_ref()
            .is_some_and(|s| s.undo_status == CANCELED)
        {
            bail!("The server has not confirmed the cancellation.");
        }
        // The copy was filed in Sent when it was accepted.
        let _ = self.destroy(&[record.email_id]);
        Ok(true)
    }
}

fn known_status(status: Option<&str>) -> &'static str {
    match status {
        Some(PENDING) => PENDING,
        Some(FINAL) => FINAL,
        Some(CANCELED) => CANCELED,
        _ => UNKNOWN,
    }
}

fn delayed_seconds(at_ms: i64, now_ms: i64) -> Option<u64> {
    let ms = at_ms.checked_sub(now_ms)?;
    if ms <= 0 {
        return None;
    }
    u64::try_from(ms).ok()?.checked_add(999).map(|ms| ms / 1000)
}

/// Shown as text: no control characters, and bounded.
fn clean(text: &str, max: usize) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

fn delivery(value: Option<&Value>) -> BTreeMap<String, RecipientDelivery> {
    let word = |v: &Value, key: &str| match v[key].as_str() {
        Some(w @ ("queued" | "yes" | "no" | "unknown")) => w.to_string(),
        _ => "unknown".to_string(),
    };
    value
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(address, _)| crate::mail::is_address(address))
        .map(|(address, v)| {
            (
                clean(address, 254),
                RecipientDelivery {
                    delivered: word(v, "delivered"),
                    displayed: word(v, "displayed"),
                    smtp_reply: clean(v["smtpReply"].as_str().unwrap_or(""), 300),
                },
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_rounds_up_and_refuses_past_or_overflow() {
        assert_eq!(delayed_seconds(1001, 1000), Some(1));
        assert_eq!(delayed_seconds(2001, 1000), Some(2));
        assert_eq!(delayed_seconds(1000, 1000), None);
        assert_eq!(delayed_seconds(i64::MAX, i64::MIN), None);
    }

    #[test]
    fn holds_stay_within_seven_days_whatever_is_advertised() {
        let day = 86_400_000;
        // Stalwart: maxDelayedSend 30 days, SMTP future-release 7 days.
        assert_eq!(
            hold_seconds(true, 30 * 86_400, 6 * day, 0),
            Some(6 * 86_400)
        );
        assert_eq!(hold_seconds(true, 30 * 86_400, 7 * day, 0), None);
        assert_eq!(hold_seconds(true, 30 * 86_400, 20 * day, 0), None);
        assert_eq!(hold_seconds(true, 3600, 2 * 3_600_000, 0), None);
        assert_eq!(hold_seconds(false, 30 * 86_400, day, 0), None);
        assert_eq!(hold_seconds(true, 0, 60_000, 0), None);
        assert_eq!(hold_seconds(true, 30 * 86_400, -5, 0), None);
    }

    #[test]
    fn delivery_keeps_partial_failure_and_display_status() {
        let got = delivery(Some(&json!({
            "a@example.com": {"delivered": "yes", "displayed": "unknown", "smtpReply": "250 OK"},
            "b@example.com": {"delivered": "no", "displayed": "no", "smtpReply": "550 5.1.1 <b@example.com>: rejected\r\n"},
            "not an address": {"delivered": "yes"},
            "c@example.com": {"delivered": "<script>", "smtpReply": 7}
        })));
        assert_eq!(got["a@example.com"].delivered, "yes");
        assert_eq!(got["b@example.com"].delivered, "no");
        assert_eq!(
            got["b@example.com"].smtp_reply,
            "550 5.1.1 <b@example.com>: rejected"
        );
        assert_eq!(got["c@example.com"].delivered, "unknown");
        assert_eq!(got["c@example.com"].smtp_reply, "");
        assert_eq!(got.len(), 3);
        assert!(delivery(Some(&Value::Null)).is_empty());
    }

    fn with(status: &str, delivered: &[(&str, &str)]) -> Submission {
        Submission {
            at_ms: 1_000,
            undo_status: status.into(),
            delivery_status: delivered
                .iter()
                .map(|(a, d)| {
                    (
                        a.to_string(),
                        RecipientDelivery {
                            delivered: d.to_string(),
                            ..Default::default()
                        },
                    )
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn only_settled_states_release_the_draft_or_leave_the_list() {
        for held in [PENDING, UNKNOWN, FINAL, "anything new"] {
            assert!(with(held, &[]).blocks(), "{held}");
        }
        for free in [CANCELED, NOT_SUBMITTED, UNAVAILABLE] {
            assert!(!with(free, &[]).blocks(), "{free}");
        }
        assert_eq!(with(PENDING, &[]).settled(i64::MAX), None);
        assert_eq!(with(UNKNOWN, &[]).settled(i64::MAX), None);
        assert_eq!(with(CANCELED, &[]).settled(0), Some(Settled::Kept));
        assert_eq!(with(NOT_SUBMITTED, &[]).settled(0), Some(Settled::Kept));
        assert_eq!(
            with(UNAVAILABLE, &[]).settled(0),
            Some(Settled::Unavailable)
        );
        let partly = with(
            FINAL,
            &[
                ("a@x.test", "yes"),
                ("b@x.test", "no"),
                ("c@x.test", "queued"),
            ],
        );
        // Still followed while a delivery is queued, for a day after its time.
        assert_eq!(partly.settled(2_000), None);
        assert_eq!(
            partly.settled(1_000 + TRACK_MS),
            Some(Settled::Sent {
                undelivered: vec!["b@x.test".into()]
            })
        );
        assert_eq!(
            with(FINAL, &[("a@x.test", "yes")]).settled(0),
            Some(Settled::Sent {
                undelivered: vec![]
            })
        );
    }

    #[test]
    fn unknown_server_words_never_count_as_settled() {
        assert_eq!(known_status(Some("pending")), PENDING);
        assert_eq!(known_status(Some("final")), FINAL);
        assert_eq!(known_status(Some("canceled")), CANCELED);
        assert_eq!(known_status(Some("cancelled")), UNKNOWN);
        assert_eq!(known_status(None), UNKNOWN);
    }

    #[test]
    fn settled_tombstones_expire_but_held_records_never_do() {
        let store = Store::temp();
        let old = |status: &str| Submission {
            at_ms: 0,
            undo_status: status.into(),
            ..Default::default()
        };
        store
            .save(
                RECORD,
                &Records::from([
                    ("A".into(), old(CANCELED)),
                    ("B".into(), old(PENDING)),
                    ("C".into(), old(UNKNOWN)),
                    ("D".into(), old(UNAVAILABLE)),
                ]),
            )
            .unwrap();
        change(&store, TOMBSTONE_MS + 1, |_| ()).unwrap();
        let kept: Vec<_> = records(&store).unwrap().into_keys().collect();
        assert_eq!(kept, ["B", "C"]);
    }

    #[test]
    fn unreadable_state_is_never_overwritten() {
        let store = Store::temp();
        store.save(RECORD, &"wrong shape").unwrap();
        assert!(
            change(&store, 0, |r| {
                r.insert("X".into(), Submission::default());
            })
            .is_err()
        );
        assert!(store.load::<String>(RECORD).is_some());
    }
}

#[cfg(test)]
#[path = "scheduled_tests.rs"]
mod integration_tests;
