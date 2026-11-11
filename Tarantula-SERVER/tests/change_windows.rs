//! 04-T12 (DEC-129 P-41): the change windows, against the real database. What this proves: only an
//! administrator writes a window and every member reads; a revision is immutable history and a removal is a
//! final tombstone (the database refuses a rewrite for the owner too); an instant is inside from its slot
//! until the duration ends, by the very cron, zone and daylight-saving rules of the schedules (an overlap
//! counts once, a gap runs at the instant the offset before the change gives, half-hour Lord Howe included);
//! an asset that no enabled window covers has the concept INACTIVE (never "outside"); a past instant is
//! judged by THAT instant, not by the moment of the question; the windows of one organization are invisible
//! to another; and a window only SIGNALS: a collection of an asset that is outside every window goes on.

mod collection_support;
mod common;
mod org_fixture;
mod schedule_support;

use axum::http::StatusCode;
use org_fixture::key;
use schedule_support::{Scene, path, quoted, scene};
use serde_json::{Value, json};
use tarantula_contracts::schedule::days_from_civil;

fn window(name: &str, kind: &str, values: &[&str], cron: &str, zone: &str, minutes: i64) -> Value {
    let mut scope = json!({"kind": kind});
    if !values.is_empty() {
        scope["values"] = json!(values);
    }
    json!({
        "name": name, "scope": scope, "cron": cron, "time_zone": zone, "duration_minutes": minutes,
    })
}

fn utc(year: i64, month: u32, day: u32, hour: i64, minute: i64, second: i64) -> i64 {
    days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second
}

impl Scene {
    async fn window_as(&self, who: &org_fixture::Person, body: Value) -> (StatusCode, Value) {
        let key = key();
        let (status, _, body) = self
            .call(
                "POST",
                "change-windows",
                who,
                &[("Idempotency-Key", &key)],
                body,
            )
            .await;
        (status, body)
    }

    async fn window(&self, body: Value) -> Value {
        let (status, body) = self.window_as(&self.admin, body).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body
    }

    async fn evaluate(&self, asset: &str, at: i64) -> Value {
        let (status, _, body) = self
            .call(
                "GET",
                &format!("change-windows/evaluate?asset={asset}&at={at}"),
                &self.admin,
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn window_act(
        &self,
        method: &str,
        id: &str,
        revision: i64,
        body: Value,
    ) -> (StatusCode, Value) {
        let key = key();
        let tag = quoted(revision);
        let (status, _, body) = self
            .call(
                method,
                &format!("change-windows/{id}"),
                &self.admin,
                &[("Idempotency-Key", &key), ("If-Match", &tag)],
                body,
            )
            .await;
        (status, body)
    }
}

// ---------------------------------------------------------------------------------------------
// Authorization and isolation
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn only_an_administrator_writes_a_window_and_every_member_reads() {
    let Some(s) = scene().await else { return };
    let created = s
        .window(window("Noite", "all", &[], "0 2 * * *", "UTC", 60))
        .await;
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["revision"], 1);
    assert_eq!(created["state"], "active");
    assert_eq!(created["enabled"], true);
    for who in [&s.operator, &s.reader] {
        // Writing is the administrator's (P-40, DEC-074): an operator holding no grant of the kind cannot either.
        let (status, body) = s
            .window_as(who, window("x", "all", &[], "0 2 * * *", "UTC", 60))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        for method in ["PUT", "DELETE"] {
            let key = key();
            let (status, _, body) = s
                .call(
                    method,
                    &format!("change-windows/{id}"),
                    who,
                    &[("Idempotency-Key", &key), ("If-Match", "\"1\"")],
                    if method == "PUT" {
                        window("x", "all", &[], "0 2 * * *", "UTC", 60)
                    } else {
                        Value::Null
                    },
                )
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {body}");
        }
        // Reading is every member's (the control of the refusals above).
        let (status, _, body) = s
            .call(
                "GET",
                &format!("change-windows/{id}"),
                who,
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = s.call("GET", "change-windows", who, &[], Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["data"].as_array().unwrap().len(), 1);
    }
    // No session: 401 before anything else.
    let (status, _, _) = s
        .env
        .call(
            "GET",
            &path(&s.org, "change-windows"),
            None,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_window_of_one_organization_is_invisible_to_another() {
    let Some(s) = scene().await else { return };
    let created = s
        .window(window("Noite", "all", &[], "0 2 * * *", "UTC", 60))
        .await;
    let id = created["id"].as_str().unwrap().to_owned();
    let other_org = s.env.org("other").await;
    let outsider = s
        .env
        .person(
            "other-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let own_asset = s.env.asset_with_ip(&other_org).await;
    // The path names the OTHER organization: the window id is not found there (IDOR) and the listing is empty.
    let (status, _, _) = s
        .env
        .call(
            "GET",
            &path(&other_org, &format!("change-windows/{id}")),
            Some(&outsider.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, body) = s
        .env
        .call(
            "GET",
            &path(&other_org, "change-windows"),
            Some(&outsider.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["data"].as_array().unwrap().is_empty(), "{body}");
    // Changing it from there is refused the same way.
    let (status, _, _) = s
        .env
        .call(
            "PUT",
            &path(&other_org, &format!("change-windows/{id}")),
            Some(&outsider.token),
            &[("Idempotency-Key", &key()), ("If-Match", "\"1\"")],
            window("x", "all", &[], "0 2 * * *", "UTC", 60),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The windows of org A never apply to an asset of org B (the control: its own window does).
    let verdict = s
        .env
        .call(
            "GET",
            &path(
                &other_org,
                &format!("change-windows/evaluate?asset={own_asset}"),
            ),
            Some(&outsider.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(verdict.0, StatusCode::OK);
    assert_eq!(verdict.2["applicable"], false, "{}", verdict.2);
    // An asset of the other organization is not found through this one's path.
    let (status, _, _) = s
        .call(
            "GET",
            &format!("change-windows/evaluate?asset={own_asset}"),
            &s.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------------------------
// Inside and outside
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_instant_is_inside_from_the_slot_until_the_duration_ends() {
    let Some(s) = scene().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    s.window(window("Noite", "all", &[], "0 2 * * *", "UTC", 60))
        .await;
    let day = (2026, 6, 10);
    let slot = utc(day.0, day.1, day.2, 2, 0, 0);
    for (at, inside) in [
        (slot, true),
        (slot + 3_599, true),
        // The control: one second after the duration, one second before the slot.
        (slot + 3_600, false),
        (slot - 1, false),
    ] {
        let verdict = s.evaluate(&asset, at).await;
        assert_eq!(verdict["applicable"], true, "{verdict}");
        assert_eq!(verdict["inside"], inside, "at {at}: {verdict}");
        assert_eq!(verdict["outside_all"], !inside, "at {at}: {verdict}");
    }
}

#[tokio::test]
async fn an_asset_no_window_covers_is_never_outside() {
    let Some(s) = scene().await else { return };
    let covered = s.env.asset(&s.org, "active", &["edge"]).await;
    let bare = s.env.asset(&s.org, "active", &["core"]).await;
    s.window(window(
        "Edge",
        "tags_any",
        &["edge"],
        "0 2 * * *",
        "UTC",
        60,
    ))
    .await;
    let at = utc(2026, 6, 10, 12, 0, 0);
    let verdict = s.evaluate(&covered, at).await;
    assert_eq!(verdict["applicable"], true);
    assert_eq!(
        verdict["outside_all"], true,
        "outside the only window that covers it"
    );
    // The asset the window does not cover: the concept is inactive, which is NOT "outside".
    let verdict = s.evaluate(&bare, at).await;
    assert_eq!(verdict["applicable"], false);
    assert_eq!(verdict["inside"], Value::Null);
    assert_eq!(verdict["outside_all"], false);
    assert!(verdict["windows"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn the_scope_the_validity_and_the_switch_decide_which_windows_apply() {
    let Some(s) = scene().await else { return };
    let site = s.env.site(&s.org).await;
    let asset = s.env.asset(&s.org, "active", &["edge"]).await;
    let other = s.env.asset(&s.org, "active", &[]).await;
    {
        // Site: a fixture sets it (the inventory API is not what this suite is about).
        let mut tx = s.env.owner().await;
        sqlx::query("UPDATE tarantula.assets SET site_id=$2 WHERE id=$1")
            .bind(&asset)
            .bind(&site)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let at = utc(2026, 6, 10, 2, 30, 0);
    let by_tag = s
        .window(window(
            "Tag",
            "tags_any",
            &["nothing", "edge"],
            "0 2 * * *",
            "UTC",
            60,
        ))
        .await;
    let by_site = s
        .window(window("Site", "sites", &[&site], "0 2 * * *", "UTC", 60))
        .await;
    let by_asset = s
        .window(window("Asset", "assets", &[&asset], "0 2 * * *", "UTC", 60))
        .await;
    let ids = |verdict: &Value| -> Vec<String> {
        let mut found: Vec<String> = verdict["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|window| window["id"].as_str().unwrap().to_owned())
            .collect();
        found.sort();
        found
    };
    let mut want = vec![
        by_tag["id"].as_str().unwrap().to_owned(),
        by_site["id"].as_str().unwrap().to_owned(),
        by_asset["id"].as_str().unwrap().to_owned(),
    ];
    want.sort();
    assert_eq!(
        ids(&s.evaluate(&asset, at).await),
        want,
        "the union of the three"
    );
    assert!(
        ids(&s.evaluate(&other, at).await).is_empty(),
        "an asset with neither tag, site nor id"
    );

    // A disabled window does not apply (the control: enabling it brings it back).
    let (status, off) = s
        .window_act("PUT", by_asset["id"].as_str().unwrap(), 1, {
            let mut body = window("Asset", "assets", &[&asset], "0 2 * * *", "UTC", 60);
            body["enabled"] = json!(false);
            body
        })
        .await;
    assert_eq!(status, StatusCode::OK, "{off}");
    assert_eq!(
        s.evaluate(&asset, at).await["windows"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // A window that has not started or already ended does not apply either.
    let (status, bounded) = s
        .window_act("PUT", by_tag["id"].as_str().unwrap(), 1, {
            let mut body = window("Tag", "tags_any", &["edge"], "0 2 * * *", "UTC", 60);
            body["valid_from_unix_seconds"] = json!(at + 1);
            body
        })
        .await;
    assert_eq!(status, StatusCode::OK, "{bounded}");
    assert_eq!(
        s.evaluate(&asset, at).await["windows"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        s.evaluate(&asset, at + 2).await["windows"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "from the instant it starts"
    );
}

// ---------------------------------------------------------------------------------------------
// Daylight saving and the half-hour zone
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_gap_runs_once_at_the_instant_the_offset_before_the_change_gives() {
    let Some(s) = scene().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    // New York, spring 2026: 02:00 EST becomes 03:00 EDT at 07:00Z on March 8; 02:30 does not exist.
    s.window(window(
        "Gap",
        "all",
        &[],
        "30 2 * * *",
        "America/New_York",
        60,
    ))
    .await;
    let gap_slot = utc(2026, 3, 8, 7, 30, 0);
    for (at, inside) in [
        (gap_slot, true),
        (gap_slot + 3_599, true),
        (gap_slot + 3_600, false),
        // 06:45Z that day is 01:45 EST: not a window (the control that the hour is not counted early).
        (utc(2026, 3, 8, 6, 45, 0), false),
        // The next day 02:30 EDT is 06:30Z: the window is back to its normal hour.
        (utc(2026, 3, 9, 6, 45, 0), true),
    ] {
        assert_eq!(s.evaluate(&asset, at).await["inside"], inside, "at {at}");
    }
}

#[tokio::test]
async fn an_overlap_counts_once_on_its_first_occurrence() {
    let Some(s) = scene().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    // New York, autumn 2026: at 06:00Z on November 1 the clock goes 02:00 EDT -> 01:00 EST; 01:30 happens twice,
    // at 05:30Z (EDT) and at 06:30Z (EST). The window runs on the FIRST only.
    s.window(window(
        "Overlap",
        "all",
        &[],
        "30 1 * * *",
        "America/New_York",
        60,
    ))
    .await;
    let first = utc(2026, 11, 1, 5, 30, 0);
    for (at, inside) in [
        (first, true),
        (utc(2026, 11, 1, 6, 15, 0), true),
        // 06:45Z would be inside a second 01:30..02:30 window; it is not (the overlap runs once).
        (utc(2026, 11, 1, 6, 45, 0), false),
    ] {
        assert_eq!(s.evaluate(&asset, at).await["inside"], inside, "at {at}");
    }
}

#[tokio::test]
async fn lord_howe_changes_its_clock_by_half_an_hour() {
    let Some(s) = scene().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    // 2026-10-04 02:00 LHST (+10:30) becomes 02:30 LHDT (+11:00) at 15:30Z on October 3; 02:15 does not exist
    // and runs at the instant the offset before gives: 15:45Z.
    s.window(window(
        "Howe",
        "all",
        &[],
        "15 2 * * *",
        "Australia/Lord_Howe",
        30,
    ))
    .await;
    for (at, inside) in [
        (utc(2026, 10, 3, 15, 50, 0), true),
        (utc(2026, 10, 3, 16, 20, 0), false),
        (utc(2026, 10, 3, 15, 40, 0), false),
        // The next day 02:15 LHDT (+11:00) is 15:15Z.
        (utc(2026, 10, 4, 15, 20, 0), true),
    ] {
        assert_eq!(s.evaluate(&asset, at).await["inside"], inside, "at {at}");
    }
}

// ---------------------------------------------------------------------------------------------
// Time: the instant asked for, never the arrival
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_past_instant_is_judged_by_that_instant_and_not_by_the_moment_of_the_question() {
    let Some(s) = scene().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    // A window that covers the whole day, every day (the question "now" is inside) ...
    s.window(window("Always", "all", &[], "0 0 * * *", "UTC", 1_440))
        .await;
    let now = common::now() as i64;
    assert_eq!(s.evaluate(&asset, now).await["inside"], true);
    // ... and a window that is valid only in 2020: an event recorded THEN is judged by the window of THEN.
    let past = utc(2020, 1, 1, 12, 0, 0);
    let mut closed = window("Closed", "all", &[], "0 0 * * *", "UTC", 1_440);
    closed["valid_until_unix_seconds"] = json!(utc(2020, 12, 31, 0, 0, 0));
    s.window(closed).await;
    let then = s.evaluate(&asset, past).await;
    // Only the window valid in 2020 applies at that instant; the "always" one has no validity so it applies too.
    assert_eq!(then["windows"].as_array().unwrap().len(), 2, "{then}");
    let later = s.evaluate(&asset, now).await;
    assert_eq!(
        later["windows"].as_array().unwrap().len(),
        1,
        "the one that ended in 2020 no longer applies: {later}"
    );
    // The control that "at" is honoured and not replaced by the clock: a window that is outside NOW and inside THEN.
    let nowhere = s.env.asset(&s.org, "active", &["lab"]).await;
    s.window(window("Lab", "tags_any", &["lab"], "0 5 * * *", "UTC", 60))
        .await;
    let inside_then = utc(2026, 6, 10, 5, 30, 0);
    let lab = |verdict: &Value| {
        verdict["windows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|window| window["name"] == "Lab")
            .map(|window| window["inside"].clone())
    };
    assert_eq!(
        lab(&s.evaluate(&nowhere, inside_then).await),
        Some(json!(true))
    );
    assert_eq!(
        lab(&s.evaluate(&nowhere, inside_then + 7_200).await),
        Some(json!(false))
    );
}

// ---------------------------------------------------------------------------------------------
// Immutable revisions, tombstone, limit
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_revision_is_the_next_one_and_a_removal_is_final() {
    let Some(s) = scene().await else { return };
    let created = s
        .window(window("Noite", "all", &[], "0 2 * * *", "UTC", 60))
        .await;
    let id = created["id"].as_str().unwrap().to_owned();
    // The ETag is the revision; a stale If-Match is 412 and a missing one 428 (the controls: the right one works).
    let (status, replaced) = s
        .window_act(
            "PUT",
            &id,
            1,
            window("Noite 2", "all", &[], "0 3 * * *", "UTC", 30),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    assert_eq!(replaced["revision"], 2);
    assert_eq!(replaced["name"], "Noite 2");
    let (status, _) = s
        .window_act(
            "PUT",
            &id,
            1,
            window("x", "all", &[], "0 3 * * *", "UTC", 30),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, _, _) = s
        .call(
            "PUT",
            &format!("change-windows/{id}"),
            &s.admin,
            &[("Idempotency-Key", &key())],
            window("x", "all", &[], "0 3 * * *", "UTC", 30),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    // Removing records a tombstone; the window stays readable and is final.
    let (status, removed) = s.window_act("DELETE", &id, 2, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert_eq!(removed["state"], "removed");
    assert_eq!(removed["revision"], 3);
    let (status, body) = s
        .window_act(
            "PUT",
            &id,
            3,
            window("x", "all", &[], "0 3 * * *", "UTC", 30),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "window_removed");
    let (status, body) = s.window_act("DELETE", &id, 3, Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    // A removed window applies to no asset.
    let asset = s.env.asset_with_ip(&s.org).await;
    assert_eq!(
        s.evaluate(&asset, utc(2026, 6, 10, 3, 10, 0)).await["applicable"],
        false
    );
    // The audit says who did what (the details carry the id and the revision, never the definition).
    let audit = s.env.audit(&s.org).await;
    for action in [
        "change_window.created",
        "change_window.updated",
        "change_window.removed",
    ] {
        assert!(audit.iter().any(|(name, _)| name == action), "{action}");
    }
}

#[tokio::test]
async fn the_database_never_rewrites_a_revision_not_even_for_its_owner() {
    let Some(s) = scene().await else { return };
    let created = s
        .window(window("Noite", "all", &[], "0 2 * * *", "UTC", 60))
        .await;
    let id = created["id"].as_str().unwrap().to_owned();
    // The runtime role has no UPDATE or DELETE on the history.
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let refused =
        sqlx::query("UPDATE tarantula.change_window_revisions SET name='x' WHERE window_id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await;
    assert!(refused.is_err(), "the runtime cannot rewrite history");
    drop(tx);
    // The owner, with row security out of the way, meets the trigger: a rewrite and a removal are refused.
    for sql in [
        "UPDATE tarantula.change_window_revisions SET name='x' WHERE window_id=$1",
        "DELETE FROM tarantula.change_window_revisions WHERE window_id=$1",
    ] {
        let mut tx = s.env.owner().await;
        sqlx::query("ALTER TABLE tarantula.change_window_revisions NO FORCE ROW LEVEL SECURITY")
            .execute(&mut *tx)
            .await
            .unwrap();
        let error = sqlx::query(sql)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .expect_err("the trigger refuses it");
        assert_eq!(
            error
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    // A gap or a regression is refused as well.
    let mut tx = s.env.owner_as(&s.admin.id).await;
    for revision in [3_i64, 1] {
        let error = sqlx::query("INSERT INTO tarantula.change_window_revisions(organization_id,window_id,revision,name,state,enabled,scope_kind,cron_expression,time_zone,duration_minutes,changed_by) VALUES ($1,$2,$3,'x','active',true,'all','0 2 * * *','UTC',60,$4)")
            .bind(&s.org)
            .bind(&id)
            .bind(revision)
            .bind(&s.admin.id)
            .execute(&mut *tx)
            .await
            .expect_err("only the next revision is accepted");
        assert_eq!(
            error
                .as_database_error()
                .and_then(|db| db.code())
                .as_deref(),
            Some("42501"),
            "revision {revision}"
        );
        drop(tx);
        tx = s.env.owner_as(&s.admin.id).await;
    }
    // The control: the next one (2) is accepted by the same guard.
    sqlx::query("INSERT INTO tarantula.change_window_revisions(organization_id,window_id,revision,name,state,enabled,scope_kind,cron_expression,time_zone,duration_minutes,changed_by) VALUES ($1,$2,2,'x','active',true,'all','0 2 * * *','UTC',60,$3)")
        .bind(&s.org)
        .bind(&id)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .expect("the next revision is the one that works");
}

#[tokio::test]
async fn an_organization_holds_at_most_two_hundred_windows_that_are_not_removed() {
    let Some(s) = scene().await else { return };
    {
        let mut tx = s.env.owner_as(&s.admin.id).await;
        for index in 0..200 {
            let id: String = sqlx::query_scalar(
                "INSERT INTO tarantula.change_windows(organization_id,created_by) VALUES ($1,$2) RETURNING id",
            )
            .bind(&s.org)
            .bind(&s.admin.id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            sqlx::query("INSERT INTO tarantula.change_window_revisions(organization_id,window_id,revision,name,state,enabled,scope_kind,cron_expression,time_zone,duration_minutes,changed_by) VALUES ($1,$2,1,$3,'active',true,'all','0 2 * * *','UTC',60,$4)")
                .bind(&s.org)
                .bind(&id)
                .bind(format!("w{index}"))
                .bind(&s.admin.id)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
    }
    let (status, body) = s
        .window_as(
            &s.admin,
            window("one more", "all", &[], "0 2 * * *", "UTC", 60),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "too_many_windows");
    // Nothing is lost: a removal makes room (the control).
    let (_, _, listed) = s
        .call("GET", "change-windows?limit=1", &s.admin, &[], Value::Null)
        .await;
    let first = listed["data"][0]["id"].as_str().unwrap().to_owned();
    let (status, _) = s.window_act("DELETE", &first, 1, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = s
        .window_as(
            &s.admin,
            window("one more", "all", &[], "0 2 * * *", "UTC", 60),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    // The cost of the verdict with that many windows applying to one asset (a rough ceiling, not a capacity).
    let asset = s.env.asset_with_ip(&s.org).await;
    let started = std::time::Instant::now();
    let verdict = s.evaluate(&asset, utc(2026, 6, 10, 2, 30, 0)).await;
    let elapsed = started.elapsed();
    assert_eq!(verdict["windows"].as_array().unwrap().len(), 200);
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "200 windows took {elapsed:?}"
    );
    eprintln!("change_windows cost: 200 windows evaluated in {elapsed:?}");
}

// ---------------------------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_window_the_engine_cannot_run_is_refused_before_it_is_stored() {
    let Some(s) = scene().await else { return };
    let base = || window("ok", "all", &[], "0 2 * * *", "UTC", 60);
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut bad = base();
    bad["cron"] = json!("61 2 * * *");
    cases.push(("cron", bad));
    let mut bad = base();
    bad["cron"] = json!("0 0 31 2 *");
    cases.push(("cron", bad));
    let mut bad = base();
    bad["time_zone"] = json!("Mars/Olympus");
    cases.push(("time_zone", bad));
    for minutes in [0, 10_081] {
        let mut bad = base();
        bad["duration_minutes"] = json!(minutes);
        cases.push(("duration_minutes", bad));
    }
    let mut bad = base();
    bad["scope"] = json!({"kind": "all", "values": ["x"]});
    cases.push(("scope.values", bad));
    let mut bad = base();
    bad["scope"] = json!({"kind": "tags_any", "values": []});
    cases.push(("scope.values", bad));
    let mut bad = base();
    bad["scope"] = json!({"kind": "planet"});
    cases.push(("scope.kind", bad));
    let mut bad = base();
    bad["valid_from_unix_seconds"] = json!(100);
    bad["valid_until_unix_seconds"] = json!(100);
    cases.push(("valid_until_unix_seconds", bad));
    let mut bad = base();
    bad["name"] = json!("  ");
    cases.push(("name", bad));
    for (field, body) in cases {
        let (status, answer) = s.window_as(&s.admin, body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {answer}");
        assert!(answer["errors"][field].is_string(), "{field}: {answer}");
    }
    // The control: the base body is accepted, and nothing of the refused ones was stored.
    let created = s.window(base()).await;
    assert_eq!(created["revision"], 1);
    let (_, _, listed) = s
        .call("GET", "change-windows", &s.admin, &[], Value::Null)
        .await;
    assert_eq!(listed["data"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn the_same_key_returns_the_same_window_and_another_body_is_a_conflict() {
    let Some(s) = scene().await else { return };
    let key = key();
    let body = window("Noite", "all", &[], "0 2 * * *", "UTC", 60);
    let (first_status, _, first) = s
        .call(
            "POST",
            "change-windows",
            &s.admin,
            &[("Idempotency-Key", &key)],
            body.clone(),
        )
        .await;
    let (second_status, _, second) = s
        .call(
            "POST",
            "change-windows",
            &s.admin,
            &[("Idempotency-Key", &key)],
            body,
        )
        .await;
    assert_eq!(first_status, StatusCode::CREATED);
    assert_eq!(second_status, StatusCode::CREATED);
    assert_eq!(first["id"], second["id"], "a replay creates nothing");
    let (status, _, _) = s
        .call(
            "POST",
            "change-windows",
            &s.admin,
            &[("Idempotency-Key", &key)],
            window("Other", "all", &[], "0 3 * * *", "UTC", 60),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, _, listed) = s
        .call("GET", "change-windows", &s.admin, &[], Value::Null)
        .await;
    assert_eq!(listed["data"].as_array().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------------------------
// A window only signals
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_collection_of_an_asset_outside_every_window_goes_on() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    // A window of one minute at an hour that is not now: the asset is OUTSIDE its only window.
    let hour_after_next = (common::now() as i64 / 3_600 + 2) % 24;
    s.window(window(
        "Elsewhere",
        "all",
        &[],
        &format!("0 {hour_after_next} * * *"),
        "UTC",
        1,
    ))
    .await;
    let verdict = s.evaluate(&asset, common::now() as i64).await;
    assert_eq!(verdict["outside_all"], true, "{verdict}");
    // The schedule is run now: it still collects (a job is accepted for the asset), the window only signals.
    let created = s.create(s.interval(&asset, 3600)).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let (status, body) = s.act("POST", &id, "/run", 1, Value::Null).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["jobs"].as_array().unwrap().len(), 1, "{body}");
}

#[tokio::test]
async fn reading_the_windows_without_a_vinculo_is_audited_and_a_members_read_is_not() {
    let Some(s) = scene().await else { return };
    let created = s
        .window(window("Noite", "all", &[], "0 2 * * *", "UTC", 60))
        .await;
    let id = created["id"].as_str().unwrap().to_owned();
    // A member's read leaves nothing (DEC-105).
    let (status, _, _) = s
        .call("GET", "change-windows", &s.operator, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    let audit = s.env.audit(&s.org).await;
    assert!(
        !audit
            .iter()
            .any(|(action, _)| action == "change_window.listed")
    );
    // A global administrator with no vinculo here: audited.
    let global = s.env.global_person("windows-global").await;
    let (status, _, _) = s
        .call("GET", "change-windows", &global, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = s
        .call(
            "GET",
            &format!("change-windows/{id}"),
            &global,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let audit = s.env.audit(&s.org).await;
    assert!(
        audit
            .iter()
            .any(|(action, _)| action == "change_window.listed")
    );
    assert!(
        audit.iter().any(|(action, details)| {
            action == "change_window.read" && details["window_id"] == id
        })
    );
}
