use super::super::address_book::tests::Fake;
use super::*;

fn calendar(write_all: bool, write_own: bool) -> Value {
    json!({"id":"cal1","name":"Personal","color":"#123456","isVisible":true,
        "myRights":{"mayReadItems":true,"mayWriteAll":write_all,"mayWriteOwn":write_own}})
}

fn event(id: &str, title: &str) -> Value {
    json!({"id":id,"baseEventId":"base1","calendarIds":{"cal1":true},"@type":"Event",
        "uid":"event1","title":title,"start":"2026-12-12T10:00:00","timeZone":"Europe/Tallinn",
        "duration":"PT1H","utcStart":"2026-12-12T08:00:00Z","utcEnd":"2026-12-12T09:00:00Z",
        "showWithoutTime":false,"locations":{"office":{"name":"Office"}}})
}

#[test]
fn agenda_uses_local_bounds_utc_zone_expansion_and_preserves_query_order() {
    let fake = Fake::new(
        CAPABILITY,
        vec![
            (
                "CalendarEvent/query",
                json!({"position":0,"queryState":"q1","ids":["occ1","occ2"],"total":2}),
            ),
            (
                "CalendarEvent/get",
                json!({"list":[event("occ2","Second"),event("occ1","First")]}),
            ),
        ],
    );
    let events = fake
        .client
        .agenda("2026-12-12T02:00:00+02:00", "2026-12-13T02:00:00+02:00", 10)
        .unwrap();
    assert_eq!(events[0].id, "occ1");
    assert_eq!(events[0].title, "First");
    assert_eq!(events[0].base_event_id.as_deref(), Some("base1"));
    assert_eq!(events[0].utc_start.as_deref(), Some("2026-12-12T08:00:00Z"));
    assert_eq!(events[0].extra["locations"]["office"]["name"], "Office");
    let calls = fake.calls();
    let query = &calls[0]["methodCalls"][0][1];
    assert_eq!(
        query["filter"],
        json!({"after":"2026-12-12T00:00:00","before":"2026-12-13T00:00:00"})
    );
    assert_eq!(query["timeZone"], "Etc/UTC");
    assert_eq!(query["expandRecurrences"], true);
    let properties = calls[1]["methodCalls"][0][1]["properties"]
        .as_array()
        .unwrap();
    assert!(properties.contains(&json!("utcStart")));
    assert!(properties.contains(&json!("utcEnd")));
    assert!(!properties.contains(&json!("recurrenceOverrides")));
    fake.assert_done(CAPABILITY);
}

#[test]
fn calendar_filter_precedes_the_limit_on_every_agenda_page() {
    let fake = Fake::new(
        CAPABILITY,
        vec![
            (
                "CalendarEvent/query",
                json!({"position":0,"queryState":"q","ids":["one"]}),
            ),
            ("CalendarEvent/get", json!({"list":[event("one", "First")]})),
            (
                "CalendarEvent/query",
                json!({"position":1,"queryState":"q","ids":["two"]}),
            ),
            (
                "CalendarEvent/get",
                json!({"list":[event("two", "Second")]}),
            ),
        ],
    );
    let fetch = |id: &str| {
        fake.client
            .agenda_in_calendar(Some(id), "2026-12-12T00:00:00Z", "2026-12-13T00:00:00Z", 2)
    };
    assert!(fetch("").is_err());
    assert!(fake.calls().is_empty());
    assert_eq!(fetch("cal1").unwrap().len(), 2);
    let calls = fake.calls();
    for (index, limit) in [(0, 2), (2, 1)] {
        let query = &calls[index]["methodCalls"][0][1];
        assert_eq!(query["filter"]["inCalendar"], "cal1");
        assert_eq!(query["limit"], limit);
    }
    fake.assert_done(CAPABILITY);
}

#[test]
fn create_patch_and_delete_use_flat_jscalendar_and_check_rights_errors() {
    let fake = Fake::new(
        CAPABILITY,
        vec![
            ("Calendar/get", json!({"list":[calendar(false,true)]})),
            (
                "CalendarEvent/set",
                json!({"created":{"new":{"id":"event1"}}}),
            ),
            ("CalendarEvent/set", json!({"updated":{"event1":null}})),
            (
                "CalendarEvent/set",
                json!({"notUpdated":{"event1":{"type":"forbidden"}}}),
            ),
            ("CalendarEvent/set", json!({"destroyed":["event1"]})),
        ],
    );
    let event = JsCalendar::new(
        "uid1",
        "Meeting",
        "2026-12-12T10:00:00",
        "PT1H",
        Some("Europe/Tallinn"),
    );
    assert_eq!(
        fake.client.create_calendar_event("cal1", &event).unwrap(),
        "event1"
    );
    fake.client
        .update_calendar_event("event1", json!({"title":"Moved"}))
        .unwrap();
    assert!(
        fake.client
            .update_calendar_event("event1", json!({"title":"Denied"}))
            .unwrap_err()
            .to_string()
            .contains("forbidden")
    );
    fake.client.delete_calendar_event("event1").unwrap();
    let calls = fake.calls();
    let spec = &calls[1]["methodCalls"][0][1]["create"]["new"];
    assert_eq!(spec["@type"], "Event");
    assert_eq!(spec["calendarIds"], json!({"cal1":true}));
    assert_eq!(spec["timeZone"], "Europe/Tallinn");
    assert!(spec.get("event").is_none());
    fake.assert_done(CAPABILITY);
}

#[test]
fn readonly_calendar_is_rejected_before_creating_an_event() {
    let fake = Fake::new(
        CAPABILITY,
        vec![("Calendar/get", json!({"list":[calendar(false,false)]}))],
    );
    let event = JsCalendar::new("uid1", "Meeting", "2026-12-12T10:00:00", "PT1H", None);
    assert!(
        fake.client
            .create_calendar_event("cal1", &event)
            .unwrap_err()
            .to_string()
            .contains("forbidden")
    );
    assert_eq!(fake.calls().len(), 1);
    fake.assert_done(CAPABILITY);
}

#[test]
fn invalid_or_unbounded_agenda_ranges_and_server_fields_are_refused_locally() {
    let fake = Fake::new(CAPABILITY, vec![]);
    for (after, before) in [
        ("invalid", "2026-12-13T00:00:00Z"),
        ("2026-12-13T00:00:00Z", "2026-12-12T00:00:00Z"),
        ("2026-12-12T00:00:00Z", "2026-12-12T00:00:00Z"),
        ("2026-12-12T00:00:00Z", "2028-12-12T00:00:00Z"),
    ] {
        assert!(fake.client.agenda(after, before, 10).is_err());
    }
    assert!(
        fake.client
            .agenda("2026-12-12T00:00:00Z", "2026-12-13T00:00:00Z", 0)
            .unwrap()
            .is_empty()
    );
    assert!(
        fake.client
            .update_calendar_event("e1", json!({"isOrigin":true}))
            .is_err()
    );
    assert!(fake.calls().is_empty());
}

#[test]
fn list_calendars_exposes_rights() {
    let fake = Fake::new(
        CAPABILITY,
        vec![("Calendar/get", json!({"list":[calendar(true,true)]}))],
    );
    let calendars = fake.client.calendars().unwrap();
    assert_eq!(calendars[0].color.as_deref(), Some("#123456"));
    assert!(calendars[0].my_rights.may_write_all);
    fake.assert_done(CAPABILITY);
}

#[test]
fn calendar_defaults_and_fractional_range_follow_jscalendar() {
    let value: Calendar =
        serde_json::from_value(json!({"id":"c","name":"Calendar","myRights":{}})).unwrap();
    assert!(value.is_visible);
    assert!(!value.is_default);
    let (after, before) =
        agenda_bounds("2026-12-12T02:00:00.100+02:00", "2026-12-13T00:00:00Z").unwrap();
    assert_eq!(after, "2026-12-12T00:00:00.1");
    assert_eq!(before, "2026-12-13T00:00:00");
}

#[test]
fn method_errors_and_missing_destroy_confirmation_are_errors() {
    let fake = Fake::new(
        CAPABILITY,
        vec![
            ("error", json!({"type":"cannotCalculateOccurrences"})),
            ("CalendarEvent/set", json!({"destroyed":[]})),
            (
                "CalendarEvent/set",
                json!({"notDestroyed":{"e1":{"type":"notFound"}}}),
            ),
        ],
    );
    assert!(
        fake.client
            .agenda("2026-12-12T00:00:00Z", "2026-12-13T00:00:00Z", 1)
            .is_err()
    );
    assert!(fake.client.delete_calendar_event("e1").is_err());
    assert!(
        fake.client
            .delete_calendar_event("e1")
            .unwrap_err()
            .to_string()
            .contains("notFound")
    );
    fake.assert_done(CAPABILITY);
}
