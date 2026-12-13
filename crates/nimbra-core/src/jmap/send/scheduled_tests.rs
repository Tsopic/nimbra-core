use super::*;
use crate::jmap::fake::Fake;
use crate::scheduled::{self as later, Outcome, Scheduled};

fn enable(client: &Client, max: u64) {
    let mut session = (*client.session().unwrap()).clone();
    session.future_release = true;
    session.max_delayed_send = max;
    *client.session.lock().unwrap() = Some(Arc::new(session));
}
fn draft(client: &Client) -> String {
    Provider::save_draft(
        client,
        None,
        &Outgoing {
            to: "to@example.com".into(),
            bcc: "hidden@example.com".into(),
            subject: "Delayed test".into(),
            body: "Test body".into(),
            ..Default::default()
        },
    )
    .unwrap()
    .id
}
fn attach(client: &Client) -> Arc<Store> {
    let store = Arc::new(Store::temp());
    Provider::keep_rows_in(client, &store);
    store
}
fn listed(store: &Store, id: &str, at_ms: i64) {
    later::add(
        store,
        Scheduled {
            draft_id: id.into(),
            at_ms,
            subject: "Delayed test".into(),
            account: None,
        },
    )
    .unwrap();
}
fn in_ten_minutes() -> i64 {
    chrono::Utc::now().timestamp_millis() + 600_000
}

#[test]
fn accepted_schedule_is_durable_and_retry_never_creates_a_second_submission() {
    let fake = Fake::start();
    let client = fake.client();
    let store = attach(&client);
    enable(&client, 3600);
    let id = draft(&client);
    let at = in_ten_minutes();
    assert!(client.schedule_saved_draft(&id, at).unwrap());
    let saved = records(&store).unwrap().remove(&id).unwrap();
    assert!(saved.id.is_some());
    assert!(saved.attempted_ms > 0);
    let model = fake.model();
    // The server's own word, never an assumed `pending`.
    let said = model.submissions[0]["undoStatus"]
        .as_str()
        .unwrap_or("final");
    assert_eq!(saved.undo_status, said);
    assert_eq!(model.submissions.len(), 1);
    let spec = &model.submissions[0]["spec"];
    let delay = spec["envelope"]["mailFrom"]["parameters"]["HOLDFOR"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!((590..=600).contains(&delay));
    assert_eq!(spec["envelope"]["rcptTo"].as_array().unwrap().len(), 2);
    let copy = &model.emails[&saved.email_id];
    assert!(
        !String::from_utf8_lossy(&copy.raw)
            .to_ascii_lowercase()
            .contains("\nbcc:")
    );
    drop(model);
    let again = fake.client();
    Provider::keep_rows_in(&again, &store);
    enable(&again, 3600);
    assert!(again.schedule_saved_draft(&id, at).unwrap());
    assert!(again.schedule_saved_draft(&id, at + 60_000).is_err());
    assert!(
        again
            .send_draft_as_saved(&id)
            .unwrap_err()
            .is::<MayHaveArrived>()
    );
    // Nor its copy, nor an edit of either.
    assert!(
        again
            .send_draft_as_saved(&saved.email_id)
            .unwrap_err()
            .is::<MayHaveArrived>()
    );
    assert!(again.keep_draft(Some(&id), &Outgoing::default()).is_err());
    assert!(
        again
            .keep_draft(Some(&saved.email_id), &Outgoing::default())
            .is_err()
    );
    assert_eq!(fake.model().submissions.len(), 1);
}

#[test]
fn unsupported_and_excessive_delay_leave_no_server_ownership() {
    let fake = Fake::start();
    let client = fake.client();
    let store = attach(&client);
    let at = in_ten_minutes();
    assert!(!client.schedule_saved_draft("draft", at).unwrap());
    enable(&client, 60);
    assert!(!client.schedule_saved_draft("draft", at).unwrap());
    // Stalwart: 30 days advertised, 7 days held by SMTP.
    enable(&client, 30 * 86_400);
    let eight_days = chrono::Utc::now().timestamp_millis() + 8 * 86_400_000;
    assert!(!client.schedule_saved_draft("draft", eight_days).unwrap());
    assert!(records(&store).unwrap().is_empty());
    assert!(fake.model().submissions.is_empty());
}

#[test]
fn without_a_store_nothing_is_asked_of_the_server() {
    let fake = Fake::start();
    let client = fake.client();
    enable(&client, 3600);
    let id = draft(&client);
    let error = client
        .schedule_saved_draft(&id, in_ten_minutes())
        .unwrap_err();
    assert!(!error.is::<MayHaveArrived>() && !error.is::<Refused>());
    assert!(fake.model().submissions.is_empty());
}

#[test]
fn unanswered_create_keeps_draft_quarantined_across_new_clients() {
    let fake = Fake::start();
    let client = fake.client();
    let store = attach(&client);
    let at = in_ten_minutes();
    let now = chrono::Utc::now().timestamp_millis();
    store
        .save(
            RECORD,
            &Records::from([(
                "D1".into(),
                Submission {
                    email_id: "Mcopy".into(),
                    at_ms: at,
                    attempted_ms: now,
                    undo_status: UNKNOWN.into(),
                    ..Default::default()
                },
            )]),
        )
        .unwrap();
    listed(&store, "D1", now - 1);
    let again = fake.client();
    Provider::keep_rows_in(&again, &store);
    enable(&again, 3600);
    assert!(again.schedule_saved_draft("D1", at).unwrap());
    assert!(
        again
            .send_draft_as_saved("D1")
            .unwrap_err()
            .is::<MayHaveArrived>()
    );
    assert!(
        again
            .send_draft_as_saved("Mcopy")
            .unwrap_err()
            .is::<MayHaveArrived>()
    );
    assert!(again.cancel_scheduled_draft("D1").is_err());
    // Due, and still never sent from the device.
    assert_eq!(later::send(&store, &again, "D1"), None);
    assert_eq!(later::send_now(&store, &again, "D1"), None);
    assert!(records(&store).unwrap().contains_key("D1"));
    assert_eq!(later::list(&store).len(), 1);
    assert!(fake.model().submissions.is_empty());
}

#[test]
fn crash_before_the_import_answer_settles_as_kept_without_sending() {
    let fake = Fake::start();
    let client = fake.client();
    let store = attach(&client);
    let id = draft(&client);
    let at = chrono::Utc::now().timestamp_millis() - 1;
    // Written before `Email/import`; nothing can have been submitted.
    store
        .save(
            RECORD,
            &Records::from([(
                id.clone(),
                Submission {
                    at_ms: at,
                    undo_status: UNKNOWN.into(),
                    ..Default::default()
                },
            )]),
        )
        .unwrap();
    listed(&store, &id, at);
    assert_eq!(later::send(&store, &client, &id), Some(Outcome::Kept));
    assert!(later::list(&store).is_empty());
    assert!(fake.model().submissions.is_empty());
    assert_eq!(records(&store).unwrap()[&id].undo_status, NOT_SUBMITTED);
    // The draft is the user's again: it can be edited, scheduled or sent by hand.
    client.send_draft_as_saved(&id).unwrap();
    assert_eq!(fake.model().submissions.len(), 1);
}

#[test]
fn settled_tombstone_lets_the_draft_be_scheduled_again() {
    let fake = Fake::start();
    let client = fake.client();
    let store = attach(&client);
    enable(&client, 3600);
    let id = draft(&client);
    store
        .save(
            RECORD,
            &Records::from([(
                id.clone(),
                Submission {
                    at_ms: 1,
                    undo_status: CANCELED.into(),
                    ..Default::default()
                },
            )]),
        )
        .unwrap();
    let at = in_ten_minutes();
    assert!(client.schedule_saved_draft(&id, at).unwrap());
    let record = &records(&store).unwrap()[&id];
    assert_eq!(record.at_ms, at);
    assert!(record.blocks());
    assert_eq!(fake.model().submissions.len(), 1);
}

#[test]
fn a_later_time_kept_on_the_device_clears_an_old_tombstone() {
    let fake = Fake::start();
    let client = fake.client();
    let store = attach(&client);
    enable(&client, 30 * 86_400);
    store
        .save(
            RECORD,
            &Records::from([(
                "D1".into(),
                Submission {
                    at_ms: 1,
                    undo_status: CANCELED.into(),
                    ..Default::default()
                },
            )]),
        )
        .unwrap();
    let far = chrono::Utc::now().timestamp_millis() + 10 * 86_400_000;
    assert!(!client.schedule_saved_draft("D1", far).unwrap());
    // Otherwise the device's send at that time would read it as cancelled.
    assert!(!records(&store).unwrap().contains_key("D1"));
}

#[test]
fn corrupt_saved_state_blocks_sending_instead_of_resetting_ownership() {
    let fake = Fake::start();
    let client = fake.client();
    let store = attach(&client);
    store.save(RECORD, &"wrong shape").unwrap();
    assert!(
        client
            .send_draft_as_saved("D1")
            .unwrap_err()
            .is::<MayHaveArrived>()
    );
    assert!(client.cancel_scheduled_draft("D1").is_err());
    enable(&client, 3600);
    assert!(client.schedule_saved_draft("D1", in_ten_minutes()).is_err());
    listed(&store, "D1", 1);
    assert_eq!(later::send(&store, &client, "D1"), None);
    assert!(store.load::<String>(RECORD).is_some());
    assert!(fake.model().submissions.is_empty());
}

#[test]
fn ordinary_fresh_client_can_still_send_without_a_submission_store() {
    let fake = Fake::start();
    let client = fake.client();
    let id = draft(&client);
    client.send_draft_as_saved(&id).unwrap();
    assert_eq!(fake.model().submissions.len(), 1);
}

#[test]
fn drafts_of_other_messages_save_and_send_while_one_is_held() {
    let fake = Fake::start();
    let client = fake.client();
    let store = attach(&client);
    store
        .save(
            RECORD,
            &Records::from([(
                "Dheld".into(),
                Submission {
                    email_id: "Mheld".into(),
                    at_ms: in_ten_minutes(),
                    undo_status: PENDING.into(),
                    ..Default::default()
                },
            )]),
        )
        .unwrap();
    let id = draft(&client);
    let saved = client.keep_draft(
        Some(&id),
        &Outgoing {
            to: "to@example.com".into(),
            subject: "Edited".into(),
            ..Default::default()
        },
    );
    let id = saved.unwrap().id;
    client.send_draft_as_saved(&id).unwrap();
    assert_eq!(fake.model().submissions.len(), 1);
}

#[test]
fn local_attempt_marker_survives_restart_and_corruption() {
    let fake = Fake::start();
    let client = fake.client();
    let store = attach(&client);
    listed(&store, "D1", 1);
    store.save("scheduled-uncertain", &vec!["D1"]).unwrap();
    assert!(later::uncertain(&store, "D1"));
    assert_eq!(later::send(&store, &client, "D1"), None);
    store.save("scheduled-uncertain", &"corrupt shape").unwrap();
    assert!(later::uncertain(&store, "D1"));
    assert_eq!(later::send(&store, &client, "D1"), None);
    // Taking it off by hand leaves unreadable state alone.
    later::remove(&store, "D1").unwrap();
    assert!(later::uncertain(&store, "D1"));
    assert!(fake.model().submissions.is_empty());
}

#[test]
fn device_send_marks_then_clears_its_attempt() {
    let fake = Fake::start();
    let client = fake.client();
    let store = attach(&client);
    let id = draft(&client);
    listed(&store, &id, 1);
    assert_eq!(later::send(&store, &client, &id), Some(Outcome::Sent));
    assert!(!later::uncertain(&store, &id));
    assert!(later::list(&store).is_empty());
    assert_eq!(fake.model().submissions.len(), 1);
    // Taken off: a second check has nothing to send.
    assert_eq!(later::send(&store, &client, &id), None);
    assert_eq!(fake.model().submissions.len(), 1);
}

fn held(fake: &Fake) -> (Client, Arc<Store>, String, i64) {
    let client = fake.client();
    let store = attach(&client);
    enable(&client, 30 * 86_400);
    let id = draft(&client);
    let at = in_ten_minutes();
    listed(&store, &id, at);
    assert!(client.schedule_saved_draft(&id, at).unwrap());
    (client, store, id, at)
}

#[test]
fn pending_is_tracked_cancelled_only_when_confirmed_and_never_sent_locally() {
    let fake = Fake::start();
    let (client, store, id, _) = held(&fake);
    let status = client.scheduled_delivery(&id).unwrap().unwrap();
    assert_eq!(status.undo_status, PENDING);
    assert_eq!(status.delivery_status["to@example.com"].delivered, "queued");
    assert_eq!(
        status.delivery_status["hidden@example.com"].delivered,
        "queued"
    );
    // Due by the device's clock, still the server's.
    assert_eq!(later::send(&store, &client, &id), None);
    assert_eq!(fake.model().submissions.len(), 1);
    let copy = status.email_id.clone();
    assert!(client.cancel_scheduled_draft(&id).unwrap());
    assert_eq!(fake.model().submissions[0]["undoStatus"], "canceled");
    assert!(!fake.model().emails.contains_key(&copy));
    // The draft is free again, and the tombstone keeps a crash from sending it.
    assert!(fake.model().emails.contains_key(&id));
    assert_eq!(later::send(&store, &client, &id), Some(Outcome::Kept));
    assert!(later::list(&store).is_empty());
    assert_eq!(fake.model().submissions.len(), 1);
}

#[test]
fn send_now_cancels_then_sends_once() {
    let fake = Fake::start();
    let (client, store, id, _) = held(&fake);
    assert_eq!(later::send_now(&store, &client, &id), Some(Outcome::Sent));
    let model = fake.model();
    assert_eq!(model.submissions.len(), 2);
    assert_eq!(model.submissions[0]["undoStatus"], "canceled");
    assert_eq!(model.submissions[1]["undoStatus"], "final");
}

#[test]
fn released_is_settled_once_with_partial_failure_and_the_draft_removed() {
    let fake = Fake::start();
    let (client, store, id, _) = held(&fake);
    {
        let mut model = fake.model();
        model.submissions[0]["undoStatus"] = json!("final");
        model.submissions[0]["deliveryStatus"] = json!({
            "to@example.com": {"delivered": "yes", "displayed": "unknown", "smtpReply": "250 OK"},
            "hidden@example.com": {"delivered": "no", "displayed": "unknown", "smtpReply": "550 no such user"}
        });
    }
    assert!(client.cancel_scheduled_draft(&id).is_err());
    assert_eq!(
        later::send(&store, &client, &id),
        Some(Outcome::Undelivered(vec!["hidden@example.com".into()]))
    );
    assert!(!fake.model().emails.contains_key(&id));
    assert!(later::list(&store).is_empty());
    assert_eq!(later::send(&store, &client, &id), None);
    assert_eq!(fake.model().submissions.len(), 1);
}

#[test]
fn purged_submission_becomes_unavailable_and_is_never_resent() {
    let fake = Fake::start();
    let (client, store, id, _) = held(&fake);
    fake.model().submissions.clear();
    assert_eq!(
        client.scheduled_delivery(&id).unwrap().unwrap().undo_status,
        UNAVAILABLE
    );
    assert!(client.cancel_scheduled_draft(&id).is_err());
    assert_eq!(
        later::send(&store, &client, &id),
        Some(Outcome::Unavailable)
    );
    assert!(later::list(&store).is_empty());
    assert!(fake.model().submissions.is_empty());
    assert_eq!(later::send(&store, &client, &id), None);
}

#[test]
fn lost_create_answer_is_found_on_the_server_not_resent() {
    let fake = Fake::start();
    let (client, store, id, _) = held(&fake);
    // As if the create's answer never came.
    change(&store, now(), |r| {
        let record = r.get_mut(&id).unwrap();
        record.id = None;
        record.undo_status = UNKNOWN.into();
    })
    .unwrap();
    let found = client.scheduled_delivery(&id).unwrap().unwrap();
    assert_eq!(found.undo_status, PENDING);
    assert!(found.id.is_some());
    assert_eq!(fake.model().submissions.len(), 1);
}

#[test]
fn lost_create_that_never_reached_the_server_is_kept_after_the_grace() {
    let fake = Fake::start();
    let (client, store, id, _) = held(&fake);
    let copy = records(&store).unwrap()[&id].email_id.clone();
    {
        let mut model = fake.model();
        model.submissions.clear();
        // onSuccessUpdateEmail never ran: still a draft.
        model
            .emails
            .get_mut(&copy)
            .unwrap()
            .keywords
            .insert("$draft".into());
    }
    change(&store, now(), |r| {
        let record = r.get_mut(&id).unwrap();
        record.id = None;
        record.undo_status = UNKNOWN.into();
    })
    .unwrap();
    // Within the grace: may still turn up.
    assert_eq!(
        client.scheduled_delivery(&id).unwrap().unwrap().undo_status,
        UNKNOWN
    );
    change(&store, now(), |r| {
        r.get_mut(&id).unwrap().attempted_ms -= GRACE_MS + 1
    })
    .unwrap();
    assert_eq!(
        client.scheduled_delivery(&id).unwrap().unwrap().undo_status,
        NOT_SUBMITTED
    );
    assert!(!fake.model().emails.contains_key(&copy));
    assert_eq!(later::send(&store, &client, &id), Some(Outcome::Kept));
    assert!(fake.model().submissions.is_empty());
}

#[test]
fn rescheduling_moves_the_server_hold_without_a_second_live_submission() {
    let fake = Fake::start();
    let (client, store, id, at) = held(&fake);
    assert!(client.schedule_saved_draft(&id, at + 60_000).is_err());
    assert!(client.cancel_scheduled_draft(&id).unwrap());
    assert!(client.schedule_saved_draft(&id, at + 60_000).unwrap());
    let model = fake.model();
    let live: Vec<_> = model
        .submissions
        .iter()
        .filter(|s| s["undoStatus"] == "pending")
        .collect();
    assert_eq!(live.len(), 1);
    drop(model);
    assert_eq!(records(&store).unwrap()[&id].at_ms, at + 60_000);
}

#[test]
fn a_server_held_draft_cannot_be_deleted_or_sent_from_the_composer() {
    let fake = Fake::start();
    let (client, _store, id, _) = held(&fake);
    assert!(client.delete_draft(&id).is_err());
    assert!(client.send_draft(&id, &Outgoing::default()).is_err());
    assert_eq!(fake.model().submissions.len(), 1);
    assert!(fake.model().emails.contains_key(&id));
}
