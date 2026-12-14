//! Calendars and JSCalendar events (RFC 8984) over JMAP.
//!
//! The wire API follows draft-ietf-jmap-calendars-36, not a published Calendar
//! JMAP RFC. Agenda reads expand recurrences on the server and use UTC for floating
//! events. Complete JSCalendar objects may be supplied on creation; patches retain
//! properties the client does not understand. All client methods block on network.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use chrono::{DateTime, Timelike};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::address_book::{
    MAX_RECORDS, check_bound, check_patch, created_id, decode_list, document, paged, set_result,
};
use super::{Client, checked};

pub const CAPABILITY: &str = "urn:ietf:params:jmap:calendars";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CalendarRights {
    #[serde(default)]
    pub may_read_free_busy: bool,
    #[serde(default)]
    pub may_read_items: bool,
    #[serde(default)]
    pub may_write_all: bool,
    #[serde(default)]
    pub may_write_own: bool,
    #[serde(default)]
    pub may_update_private: bool,
    #[serde(default, rename = "mayRSVP")]
    pub may_rsvp: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Calendar {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub sort_order: u32,
    #[serde(default)]
    pub is_subscribed: bool,
    #[serde(default = "visible_by_default")]
    pub is_visible: bool,
    #[serde(default)]
    pub is_default: bool,
    pub my_rights: CalendarRights,
}

fn visible_by_default() -> bool {
    true
}

/// A JSCalendar Event object, without a containing `event` property.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JsCalendar(pub Value);

impl JsCalendar {
    /// Builds an event. `start` is a JSCalendar LocalDateTime, `duration` an
    /// RFC 5545 duration (for example PT1H), and `time_zone` an IANA zone.
    pub fn new(
        uid: &str,
        title: &str,
        start: &str,
        duration: &str,
        time_zone: Option<&str>,
    ) -> Self {
        Self(json!({"@type":"Event", "uid":uid, "title":title,
            "start":start, "duration":duration, "timeZone":time_zone}))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CalendarEvent {
    pub id: String,
    #[serde(default)]
    pub base_event_id: Option<String>,
    pub calendar_ids: BTreeMap<String, bool>,
    #[serde(default)]
    pub title: String,
    /// Absolute times computed by the server, including recurrence exceptions.
    #[serde(default)]
    pub utc_start: Option<String>,
    #[serde(default)]
    pub utc_end: Option<String>,
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub duration: Option<String>,
    #[serde(default)]
    pub time_zone: Option<String>,
    #[serde(default)]
    pub show_without_time: bool,
    #[serde(default)]
    pub description: Option<String>,
    /// Additional returned JSCalendar properties, such as locations and participants.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Client {
    /// Lists calendars and current rights. Blocking (network).
    pub fn calendars(&self) -> Result<Vec<Calendar>> {
        let reply = self.extension_call(CAPABILITY, "Calendar/get", json!({"ids":null}))?;
        let mut calendars: Vec<Calendar> = decode_list(&reply, MAX_RECORDS)?;
        calendars.sort_by(|a, b| a.sort_order.cmp(&b.sort_order).then(a.name.cmp(&b.name)));
        Ok(calendars)
    }

    /// Reads an agenda intersecting `[after, before)`, at most `max_records`.
    /// Bounds are RFC 3339 timestamps and must span no more than 366 days. The
    /// server may impose a tighter expansion limit. Recurring occurrences have
    /// opaque instance ids suitable for update/delete, and a base_event_id.
    /// Results are ordered by start; a bounded result may be a prefix.
    /// This display projection excludes recurrence rules and overrides, so use
    /// patches when editing. Floating events are interpreted in UTC.
    /// Blocking (network).
    pub fn agenda(
        &self,
        after: &str,
        before: &str,
        max_records: usize,
    ) -> Result<Vec<CalendarEvent>> {
        self.agenda_in_calendar(None, after, before, max_records)
    }

    /// Like `agenda`, optionally restricting the query to one calendar before pagination.
    /// Blocking (network).
    pub fn agenda_in_calendar(
        &self,
        calendar_id: Option<&str>,
        after: &str,
        before: &str,
        max_records: usize,
    ) -> Result<Vec<CalendarEvent>> {
        check_bound(max_records)?;
        let (after_local, before_local) = agenda_bounds(after, before)?;
        let mut filter = json!({"after":after_local,"before":before_local});
        if let Some(id) = calendar_id {
            checked(id, "calendar")?;
            filter["inCalendar"] = json!(id);
        }
        if max_records == 0 {
            return Ok(Vec::new());
        }
        let size = self.session()?.limits.get.clamp(1, 256);
        paged(
            max_records,
            size,
            json!({"filter":filter,
                "timeZone":"Etc/UTC", "expandRecurrences":true,
                "sort":[{"property":"start","isAscending":true}]}),
            json!({"timeZone":"Etc/UTC", "properties":["id","baseEventId","calendarIds",
                "@type","uid","title","start","duration","timeZone","showWithoutTime",
                "utcStart","utcEnd","description","locations","participants","recurrenceId"]}),
            "CalendarEvent",
            |method, args| self.extension_call(CAPABILITY, method, args),
        )
    }

    /// Creates an event in a writable calendar. The server checks ownership when
    /// mayWriteOwn is the only write right. May send scheduling invitations.
    /// Blocking (network).
    pub fn create_calendar_event(&self, calendar_id: &str, event: &JsCalendar) -> Result<String> {
        checked(calendar_id, "calendar")?;
        let mut spec = document(&event.0, "Event")?;
        let reply =
            self.extension_call(CAPABILITY, "Calendar/get", json!({"ids":[calendar_id]}))?;
        let calendars: Vec<Calendar> = decode_list(&reply, 1)?;
        if !calendars.iter().any(|c| {
            c.id == calendar_id && (c.my_rights.may_write_all || c.my_rights.may_write_own)
        }) {
            bail!("The calendar is missing or does not allow creating events (forbidden).");
        }
        spec.insert("calendarIds".into(), json!({calendar_id:true}));
        let reply = self.extension_call(
            CAPABILITY,
            "CalendarEvent/set",
            json!({"create":{"new":spec}}),
        )?;
        created_id(&reply)
    }

    /// Applies a JMAP PatchObject, including to a synthetic occurrence id.
    /// Rights depend on ownership, RSVP and private properties, so the server
    /// authoritatively validates the patch. May send scheduling updates.
    /// Blocking (network).
    pub fn update_calendar_event(&self, id: &str, patch: Value) -> Result<()> {
        checked(id, "event")?;
        check_patch(&patch)?;
        let reply = self.extension_call(
            CAPABILITY,
            "CalendarEvent/set",
            json!({"update":{id:patch}}),
        )?;
        set_result(&reply, "updated", "notUpdated", id)
    }

    /// Deletes an event or expanded occurrence. May send scheduling cancellations.
    /// Blocking (network). Server rights and per-object failures are reported.
    pub fn delete_calendar_event(&self, id: &str) -> Result<()> {
        checked(id, "event")?;
        let reply =
            self.extension_call(CAPABILITY, "CalendarEvent/set", json!({"destroy":[id]}))?;
        set_result(&reply, "destroyed", "notDestroyed", id)
    }
}

fn agenda_bounds(after: &str, before: &str) -> Result<(String, String)> {
    let after = DateTime::parse_from_rfc3339(after)?;
    let before = DateTime::parse_from_rfc3339(before)?;
    let span = before.signed_duration_since(after);
    if span <= chrono::Duration::zero() || span > chrono::Duration::days(366) {
        bail!("An agenda range must be increasing and no longer than 366 days.");
    }
    // CalendarEvent/query uses LocalDateTime, not UTCDateTime. Convert offsets
    // before removing the UTC suffix, with an explicit UTC timeZone argument.
    let local = |date: DateTime<chrono::FixedOffset>| {
        let utc = date.with_timezone(&chrono::Utc);
        let mut local = utc.format("%Y-%m-%dT%H:%M:%S").to_string();
        if utc.nanosecond() != 0 {
            // JSCalendar fractional seconds must not have trailing zeroes.
            let fraction = format!("{:09}", utc.nanosecond());
            local.push('.');
            local.push_str(fraction.trim_end_matches('0'));
        }
        local
    };
    Ok((local(after), local(before)))
}

#[cfg(test)]
mod tests;
