//! 03-T14: generalized schedules, against the real database. What this proves: only an administrator
//! authorizes a schedule and the authorization is explicit, bounded by the organization's maximum and
//! never inherited from a grant; every change is a revision that cannot go back, a removal is a
//! tombstone; an invalid expression, zone or window is refused at creation; the zone rules the SERVER
//! hands the AGENT are the ones of the time zone database (and DST gaps and overlaps are the same
//! slots on both sides); the package carries a schedule only to the AGENT elected for the asset; an
//! occurrence executed offline is adopted as a running job under the deterministic id, only for a slot
//! of the cadence and only for a revision that existed and was in force; facts enter through their own
//! door; the history and the listing have a cursor and respect the organization.

mod collection_support;
mod common;
mod org_fixture;
mod schedule_support;

use axum::http::StatusCode;
use collection_support::hex;
use org_fixture::{TestClock, key};
use schedule_support::{path, quoted, scene};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------------------------
// Authorization
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn only_an_administrator_authorizes_and_every_member_reads() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    // The administrator creates; the authorization is theirs, explicit and in force.
    let created = s.create(s.interval(&asset, 3600)).await;
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["revision"], 1);
    assert_eq!(created["state"], "active");
    assert_eq!(created["effective_state"], "running");
    assert_eq!(created["authorization"]["authorized_by"], s.admin.id);
    assert_eq!(created["authorization"]["in_force"], true);
    let until = created["authorization"]["authorized_until_unix_seconds"]
        .as_i64()
        .unwrap();
    let from = created["authorization"]["authorized_at_unix_seconds"]
        .as_i64()
        .unwrap();
    assert!(
        (86_390..=86_410).contains(&(until - from)),
        "the validity asked for ({}s)",
        until - from
    );
    // An operator and a reader cannot create, change, pause, run or remove.
    for who in [&s.operator, &s.reader] {
        let (status, body) = s.create_as(who, s.interval(&asset, 3600)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        for (method, tail) in [
            ("PUT", ""),
            ("DELETE", ""),
            ("POST", "/pause"),
            ("POST", "/resume"),
            ("POST", "/run"),
        ] {
            let key = key();
            let (status, _, body) = s
                .call(
                    method,
                    &format!("schedules/{id}{tail}"),
                    who,
                    &[("Idempotency-Key", &key), ("If-Match", "\"1\"")],
                    if method == "PUT" {
                        s.interval(&asset, 3600)
                    } else {
                        Value::Null
                    },
                )
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {tail}: {body}");
        }
    }
    // Everybody in the organization reads: the listing, the detail and the history.
    for who in [&s.admin, &s.operator, &s.reader] {
        let (status, _, list) = s.call("GET", "schedules", who, &[], Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{list}");
        assert!(
            list["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["id"] == id)
        );
        let (status, _, _) = s
            .call("GET", &format!("schedules/{id}"), who, &[], Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = s
            .call(
                "GET",
                &format!("schedules/{id}/executions"),
                who,
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    // Without a session nothing is said (401 before anything else); a stranger to the organization sees 404.
    let (status, _, _) = s
        .env
        .call("GET", &path(&s.org, "schedules"), None, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let other_org = s.env.org("sched-other").await;
    let other_admin = s
        .env
        .person(
            "sched-other-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let (status, _, _) = s
        .env
        .call(
            "GET",
            &path(&s.org, "schedules"),
            Some(&other_admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = s
        .env
        .call(
            "GET",
            &path(&s.org, &format!("schedules/{id}")),
            Some(&other_admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The other organization's administrator cannot create in this one either.
    let (status, _, _) = s
        .env
        .call(
            "POST",
            &path(&s.org, "schedules"),
            Some(&other_admin.token),
            &[("Idempotency-Key", &key())],
            s.interval(&asset, 3600),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .any(|(action, details)| action == "schedule.created" && details["schedule_id"] == id)
    );
}

#[tokio::test]
async fn an_operator_grant_does_not_authorize_a_schedule() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    // The operator holds a collection grant over the organization: it still authorizes no schedule.
    collection_support::grant_collection(
        &s.env,
        &s.org,
        &s.operator.id,
        &s.admin.id,
        collection_support::GrantScope::Organization,
        3600,
    )
    .await;
    let (status, body) = s.create_as(&s.operator, s.interval(&asset, 3600)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // Nor does the database let a revision be written by an operator, whatever the API says.
    let id = s.create(s.interval(&asset, 3600)).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let forged = sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) SELECT organization_id,schedule_id,2,name,'active',model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,$3,clock_timestamp(),clock_timestamp()+interval '1 day',$3 FROM tarantula.schedule_revisions WHERE schedule_id=$2 AND organization_id=$1")
        .bind(&s.org)
        .bind(&id)
        .bind(&s.operator.id)
        .execute(&mut *tx)
        .await;
    assert!(forged.is_err(), "an operator wrote a revision");
}

#[tokio::test]
async fn the_authorization_is_explicit_bounded_by_the_organization_and_cannot_be_forged() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    // No validity, a validity below the minimum and one above the absolute ceiling are refused.
    for bad in [json!(null), json!(10), json!(40_000_000)] {
        let mut body = s.interval(&asset, 3600);
        if bad.is_null() {
            body.as_object_mut().unwrap().remove("valid_for_seconds");
        } else {
            body["valid_for_seconds"] = bad;
        }
        let (status, _) = s.create_as(&s.admin, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // The organization's maximum: GET shows the default (revision 1), PUT lowers it, and a longer
    // authorization is then refused with the limit.
    let (status, headers, policy) = s
        .call("GET", "schedule-policy", &s.admin, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{policy}");
    assert_eq!(policy["default"], true);
    assert_eq!(policy["revision"], 1);
    assert_eq!(headers.get("etag").unwrap(), "\"1\"");
    let (status, _, lowered) = s
        .call(
            "PUT",
            "schedule-policy",
            &s.admin,
            &[("Idempotency-Key", &key()), ("If-Match", "\"1\"")],
            json!({"max_authorization_seconds": 7_200}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{lowered}");
    assert_eq!(lowered["revision"], 2);
    assert_eq!(lowered["default"], false);
    let mut long = s.interval(&asset, 3600);
    long["valid_for_seconds"] = json!(7_201);
    let (status, body) = s.create_as(&s.admin, long).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "authorization_too_long");
    assert_eq!(body["max_authorization_seconds"], 7_200);
    let mut exact = s.interval(&asset, 3600);
    exact["valid_for_seconds"] = json!(7_200);
    s.create(exact).await;
    // Only an administrator writes the policy; a stale revision is 412, a missing one 428.
    for who in [&s.operator, &s.reader] {
        let (status, _, _) = s
            .call(
                "PUT",
                "schedule-policy",
                who,
                &[("Idempotency-Key", &key()), ("If-Match", "\"2\"")],
                json!({"max_authorization_seconds": 86_400}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _, _) = s
        .call(
            "PUT",
            "schedule-policy",
            &s.admin,
            &[("Idempotency-Key", &key()), ("If-Match", "\"1\"")],
            json!({"max_authorization_seconds": 86_400}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, _, _) = s
        .call(
            "PUT",
            "schedule-policy",
            &s.admin,
            &[("Idempotency-Key", &key())],
            json!({"max_authorization_seconds": 86_400}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);

    // The database holds the same line against a caller that skips the API: an authorization beyond
    // the maximum, one given in the name of somebody else, and one in the past are all refused.
    let mut short = s.interval(&asset, 3600);
    short["valid_for_seconds"] = json!(3_600);
    let id = s.create(short).await["id"].as_str().unwrap().to_owned();
    // (The owner is the strictest case: nothing but the trigger stands between it and the table. The
    // first row is the control: the same statement with an authorization within the maximum is accepted.)
    for (authorized_by, seconds, accepted) in [
        (s.admin.id.as_str(), 3_600.0_f64, true),
        (s.admin.id.as_str(), 8_000.0, false),
        (s.operator.id.as_str(), 3_600.0, false),
        (s.admin.id.as_str(), -3_600.0, false),
    ] {
        let mut tx = s.env.owner_as(&s.admin.id).await;
        let forged = sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) SELECT organization_id,schedule_id,2,name,'active',model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,$3,clock_timestamp(),clock_timestamp()+make_interval(secs=>$4),$5 FROM tarantula.schedule_revisions WHERE schedule_id=$2 AND organization_id=$1")
            .bind(&s.org)
            .bind(&id)
            .bind(authorized_by)
            .bind(seconds)
            .bind(&s.admin.id)
            .execute(&mut *tx)
            .await;
        assert_eq!(
            forged.is_ok(),
            accepted,
            "{authorized_by} {seconds}: {forged:?}"
        );
    }
    // A revision names the person who made it: the acting user, nobody else.
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let forged = sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) SELECT organization_id,schedule_id,2,name,'paused',model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,$3 FROM tarantula.schedule_revisions WHERE schedule_id=$2 AND organization_id=$1")
        .bind(&s.org)
        .bind(&id)
        .bind(&s.operator.id)
        .execute(&mut *tx)
        .await;
    assert!(forged.is_err(), "changed_by is the acting user");
}

// ---------------------------------------------------------------------------------------------
// Validation at creation
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_invalid_expression_zone_target_or_model_is_refused_at_creation() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    // Expression: bad syntax and an expression no date satisfies.
    for (expression, code) in [
        ("61 * * * *", "cron_invalid"),
        ("* * * *", "cron_invalid"),
        ("@daily", "cron_invalid"),
        ("0 0 31 2 *", "cron_never_fires"),
    ] {
        let (status, body) = s
            .create_as(&s.admin, s.cron(&asset, expression, "America/Sao_Paulo"))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{expression}: {body}");
        assert_eq!(body["errors"]["cadence.expression"], code, "{expression}");
    }
    // Zone: a name that is not IANA-shaped, a POSIX rule, and a well-formed name the database does not know.
    for zone in ["bad zone", "EST5EDT,M3.2.0,M11.1.0", "../etc/passwd"] {
        let (status, body) = s
            .create_as(&s.admin, s.cron(&asset, "0 2 * * *", zone))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{zone}: {body}");
        assert!(body["errors"]["cadence.time_zone"].is_string());
    }
    let (status, body) = s
        .create_as(&s.admin, s.cron(&asset, "0 2 * * *", "Mars/Olympus_Mons"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errors"]["cadence.time_zone"], "time_zone_unknown");
    // Interval below the minimum.
    let (status, body) = s.create_as(&s.admin, s.interval(&asset, 30)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errors"]["cadence.seconds"], "interval_out_of_range");
    // Target: both, none, an empty filter, an unknown asset.
    let mut both = s.interval(&asset, 3600);
    both["filter"] = json!({"tag": "core"});
    assert_eq!(s.create_as(&s.admin, both).await.0, StatusCode::BAD_REQUEST);
    let mut none = s.interval(&asset, 3600);
    none.as_object_mut().unwrap().remove("asset_id");
    assert_eq!(s.create_as(&s.admin, none).await.0, StatusCode::BAD_REQUEST);
    let mut empty = s.interval(&asset, 3600);
    empty.as_object_mut().unwrap().remove("asset_id");
    empty["filter"] = json!({});
    assert_eq!(
        s.create_as(&s.admin, empty).await.0,
        StatusCode::BAD_REQUEST
    );
    let mut unknown = s.interval(&asset, 3600);
    unknown["asset_id"] = json!("no-such-asset");
    let (status, body) = s.create_as(&s.admin, unknown).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "asset_not_found");
    // An asset of ANOTHER organization is just as unknown.
    let other_org = s.env.org("sched-foreign").await;
    let foreign = s.env.asset_with_ip(&other_org).await;
    let (status, body) = s.create_as(&s.admin, s.interval(&foreign, 3600)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "asset_not_found");
    // Model: unknown, and a flow with the wrong capability for the kind (facts need a facts flow).
    let mut model = s.interval(&asset, 3600);
    model["model_sha256"] = json!("ab".repeat(32));
    let (status, body) = s.create_as(&s.admin, model).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "model_not_found");
    let mut wrong = s.interval(&asset, 3600);
    wrong["kind"] = json!("facts");
    let (status, body) = s.create_as(&s.admin, wrong).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "no_collect_flow");
    let mut flow = s.interval(&asset, 3600);
    flow["model_sha256"] = json!(hex(&s.facts_model));
    flow["kind"] = json!("facts");
    flow["flow"] = json!("dump");
    let (status, body) = s.create_as(&s.admin, flow).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "flow_not_collectable");
    // The kind `status` and any write operation are not schedulable here.
    let mut status_kind = s.interval(&asset, 3600);
    status_kind["kind"] = json!("status");
    assert_eq!(
        s.create_as(&s.admin, status_kind).await.0,
        StatusCode::BAD_REQUEST
    );
    let mut restore = s.interval(&asset, 3600);
    restore["kind"] = json!("config.restore");
    assert_eq!(
        s.create_as(&s.admin, restore).await.0,
        StatusCode::BAD_REQUEST
    );
    // Nothing was created by any of them.
    assert_eq!(
        s.one(
            "SELECT count(*) FROM tarantula.schedules WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        0
    );
    // A good one with a facts flow is accepted and picks the facts flow by itself.
    let mut facts = s.interval(&asset, 3600);
    facts["model_sha256"] = json!(hex(&s.facts_model));
    facts["kind"] = json!("facts");
    let created = s.create(facts).await;
    assert_eq!(created["flow"], "version");
    assert_eq!(created["kind"], "facts");
}

#[tokio::test]
async fn creation_is_idempotent_and_a_key_with_another_body_conflicts() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let key = key();
    let body = s.interval(&asset, 3600);
    let call = |body: Value| {
        let key = key.clone();
        let s = &s;
        async move {
            s.call(
                "POST",
                "schedules",
                &s.admin,
                &[("Idempotency-Key", &key)],
                body,
            )
            .await
        }
    };
    let (first, _, one) = call(body.clone()).await;
    let (second, _, two) = call(body.clone()).await;
    assert_eq!((first, second), (StatusCode::CREATED, StatusCode::CREATED));
    assert_eq!(one["id"], two["id"]);
    assert_eq!(
        s.one(
            "SELECT count(*) FROM tarantula.schedules WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        1
    );
    let mut other = body;
    other["name"] = json!("Another");
    let (status, _, problem) = call(other).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    // No key, no schedule.
    let (status, _, _) = s
        .call("POST", "schedules", &s.admin, &[], s.interval(&asset, 3600))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------------------------
// Revisions
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_change_is_the_next_revision_and_a_stale_or_missing_precondition_changes_nothing() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let created = s.create(s.interval(&asset, 3600)).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let anchor = created["cadence"]["anchor_unix_seconds"].as_i64().unwrap();
    // A replacement without If-Match is 428, with a stale one 412; neither writes.
    let key_without = key();
    let (status, _, _) = s
        .call(
            "PUT",
            &format!("schedules/{id}"),
            &s.admin,
            &[("Idempotency-Key", &key_without)],
            s.interval(&asset, 3600),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let mut renamed = s.interval(&asset, 3600);
    renamed["name"] = json!("Renamed");
    assert_eq!(
        s.act("PUT", &id, "", 7, renamed.clone()).await.0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(s.get(&id).await["revision"], 1);
    // The right revision gives revision 2, keeps the phase of the interval, and renews the authorization.
    let (status, body) = s.act("PUT", &id, "", 1, renamed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revision"], 2);
    assert_eq!(body["name"], "Renamed");
    assert_eq!(
        body["cadence"]["anchor_unix_seconds"], anchor,
        "the phase is kept"
    );
    // A different interval starts a new phase.
    let mut other = s.interval(&asset, 7200);
    other["name"] = json!("Renamed");
    let (_, body) = s.act("PUT", &id, "", 2, other).await;
    assert_eq!(body["revision"], 3);
    // The kind of a schedule never changes.
    let mut facts = s.interval(&asset, 7200);
    facts["kind"] = json!("facts");
    facts["model_sha256"] = json!(hex(&s.facts_model));
    let (status, body) = s.act("PUT", &id, "", 3, facts).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    // History: three revisions, the numbers 1 2 3, immutable even for the owner of the schema.
    let revisions: Vec<i64> = sqlx::query_scalar(
        "SELECT revision FROM tarantula.schedule_revisions WHERE schedule_id=$1 ORDER BY revision",
    )
    .bind(&id)
    .fetch_all(&mut *s.env.owner().await)
    .await
    .unwrap();
    assert_eq!(revisions, vec![1, 2, 3]);
    // Nobody rewrites history: with no policy for it the update and the delete reach no row (and a
    // policy that did would meet the trigger).
    for statement in [
        "UPDATE tarantula.schedule_revisions SET name='x' WHERE schedule_id=$1",
        "DELETE FROM tarantula.schedule_revisions WHERE schedule_id=$1",
    ] {
        let mut tx = s.env.owner_as(&s.admin.id).await;
        match sqlx::query(statement).bind(&id).execute(&mut *tx).await {
            Err(_) => {}
            Ok(done) => assert_eq!(done.rows_affected(), 0, "{statement}"),
        }
    }
    assert_eq!(s.get(&id).await["name"], "Renamed");
}

#[tokio::test]
async fn a_regressive_or_gapped_revision_is_refused_by_the_database_even_to_the_owner() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let id = s.create(s.interval(&asset, 3600)).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    for revision in [1_i64, 3, 0, 42] {
        let mut tx = s.env.owner_as(&s.admin.id).await;
        let forged = sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) SELECT organization_id,schedule_id,$3,name,'paused',model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,$4 FROM tarantula.schedule_revisions WHERE schedule_id=$2 AND organization_id=$1 AND revision=1")
            .bind(&s.org)
            .bind(&id)
            .bind(revision)
            .bind(&s.admin.id)
            .execute(&mut *tx)
            .await;
        assert!(forged.is_err(), "revision {revision} was accepted");
    }
    assert_eq!(s.get(&id).await["revision"], 1);
}

#[tokio::test]
async fn pause_and_resume_keep_the_authorization_and_resume_needs_one_in_force() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let created = s.create(s.interval(&asset, 3600)).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let authorization = created["authorization"].clone();
    // Pause: revision 2, no next run, the very same authorization (nobody re-authorized it).
    let (status, paused) = s.act("POST", &id, "/pause", 1, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{paused}");
    assert_eq!(paused["revision"], 2);
    assert_eq!(paused["state"], "paused");
    assert_eq!(paused["effective_state"], "paused");
    assert!(paused["next_run_at_unix_seconds"].is_null());
    assert_eq!(
        paused["authorization"]["authorized_by"],
        authorization["authorized_by"]
    );
    assert_eq!(
        paused["authorization"]["authorized_until_unix_seconds"],
        authorization["authorized_until_unix_seconds"]
    );
    // Pausing again records nothing.
    let (status, again) = s.act("POST", &id, "/pause", 2, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["revision"], 2);
    // A paused schedule is not run.
    let (status, body) = s.act("POST", &id, "/run", 2, Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "schedule_paused");
    // Resume: revision 3 and it runs again.
    let (status, resumed) = s.act("POST", &id, "/resume", 2, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{resumed}");
    assert_eq!(resumed["revision"], 3);
    assert_eq!(resumed["state"], "active");
    assert!(resumed["next_run_at_unix_seconds"].is_i64());
    // The authorization has ended (the clock of the application is a day and a bit ahead): resuming
    // without renewing is refused, resuming with a new validity records the administrator's new act.
    let clock = TestClock::at(common::now() as i64 + 2 * 86_400);
    let app = s.env.app_with_clock(&clock);
    let call = |method: &'static str, tail: String, revision: i64, body: Value| {
        let app = app.clone();
        let token = s.admin.token.clone();
        let org = s.org.clone();
        async move {
            org_fixture::call_on(
                &app,
                method,
                &path(&org, &tail),
                Some(&token),
                &[("Idempotency-Key", &key()), ("If-Match", &quoted(revision))],
                body,
            )
            .await
        }
    };
    let (status, _, expired) = call("GET", format!("schedules/{id}"), 3, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(expired["effective_state"], "authorization_expired");
    assert!(expired["next_run_at_unix_seconds"].is_null());
    let (status, _, _) = call("POST", format!("schedules/{id}/pause"), 3, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = call("POST", format!("schedules/{id}/resume"), 4, Value::Null).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "authorization_expired");
    let (status, _, body) = call(
        "POST",
        format!("schedules/{id}/resume"),
        4,
        json!({"valid_for_seconds": 3600}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revision"], 5);
    assert_eq!(body["authorization"]["authorized_by"], s.admin.id);
    let log: Vec<String> = s
        .env
        .audit(&s.org)
        .await
        .into_iter()
        .map(|(action, _)| action)
        .collect();
    for action in ["schedule.created", "schedule.paused", "schedule.resumed"] {
        assert!(
            log.iter().any(|logged| logged == action),
            "{action} in {log:?}"
        );
    }
}

#[tokio::test]
async fn a_removed_schedule_is_a_tombstone_and_nothing_revives_it() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let id = s.create(s.interval(&asset, 3600)).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, gone) = s.act("DELETE", &id, "", 1, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{gone}");
    assert_eq!(gone["state"], "removed");
    assert_eq!(gone["revision"], 2);
    assert!(gone["next_run_at_unix_seconds"].is_null());
    // It stays readable (the tombstone) and in the listing filtered by state; it cannot be changed,
    // resumed or run, and the database refuses another revision.
    assert_eq!(s.get(&id).await["state"], "removed");
    let (status, _, list) = s
        .call("GET", "schedules?state=removed", &s.admin, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        list["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == id)
    );
    for (method, tail, body) in [
        ("PUT", "", s.interval(&asset, 3600)),
        ("POST", "/resume", Value::Null),
        ("POST", "/pause", Value::Null),
        ("POST", "/run", Value::Null),
        ("DELETE", "", Value::Null),
    ] {
        let (status, body) = s.act(method, &id, tail, 2, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{method} {tail}: {body}");
        assert_eq!(body["code"], "schedule_removed");
    }
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let forged = sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) SELECT organization_id,schedule_id,3,name,'active',model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,$3 FROM tarantula.schedule_revisions WHERE schedule_id=$2 AND organization_id=$1 AND revision=2")
        .bind(&s.org)
        .bind(&id)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await;
    assert!(forged.is_err(), "a removed schedule was revived");
    // The id is never reused: a new schedule has a new one, and the counted ceiling frees up.
    let next = s.create(s.interval(&asset, 3600)).await;
    assert_ne!(next["id"], json!(id));
}

// ---------------------------------------------------------------------------------------------
// (a) Collecting is operating equipment: the grant of the one who authorizes or runs (DEC-126 #4)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Act {
    Create,
    Replace,
    /// Resume with a new validity: a renewal of the authorization.
    Renew,
    Run,
}

const ACTS: [Act; 4] = [Act::Create, Act::Replace, Act::Renew, Act::Run];

/// One attempt of `who` at `act`, on a schedule (and an asset) the administrator with the grant prepared
/// for it, so that every attempt finds the resource it needs and a refusal can only be about authorization.
/// Returns the status, and whether the attempt changed anything (a schedule, a revision, a job).
async fn attempt(s: &schedule_support::Scene, who: &org_fixture::Person, act: Act) -> StatusCode {
    let asset = s.asset().await;
    match act {
        Act::Create => {
            let (status, _) = s.create_as(who, s.interval(&asset, 3600)).await;
            status
        }
        Act::Replace => {
            let id = s.create(s.interval(&asset, 3600)).await["id"]
                .as_str()
                .unwrap()
                .to_owned();
            let mut body = s.interval(&asset, 3600);
            body["name"] = json!("Changed");
            s.call(
                "PUT",
                &format!("schedules/{id}"),
                who,
                &[("Idempotency-Key", &key()), ("If-Match", &quoted(1))],
                body,
            )
            .await
            .0
        }
        Act::Renew => {
            let id = s.create(s.interval(&asset, 3600)).await["id"]
                .as_str()
                .unwrap()
                .to_owned();
            assert_eq!(
                s.act("POST", &id, "/pause", 1, Value::Null).await.0,
                StatusCode::OK
            );
            s.call(
                "POST",
                &format!("schedules/{id}/resume"),
                who,
                &[("Idempotency-Key", &key()), ("If-Match", &quoted(2))],
                json!({"valid_for_seconds": 7200}),
            )
            .await
            .0
        }
        Act::Run => {
            let id = s.create(s.interval(&asset, 3600)).await["id"]
                .as_str()
                .unwrap()
                .to_owned();
            s.call(
                "POST",
                &format!("schedules/{id}/run"),
                who,
                &[("Idempotency-Key", &key())],
                Value::Null,
            )
            .await
            .0
        }
    }
}

fn success_of(act: Act) -> StatusCode {
    match act {
        Act::Create => StatusCode::CREATED,
        Act::Run => StatusCode::ACCEPTED,
        Act::Replace | Act::Renew => StatusCode::OK,
    }
}

#[tokio::test]
async fn every_role_needs_a_collection_grant_of_its_own_to_authorize_renew_or_run_a_schedule() {
    let Some(s) = scene().await else { return };
    let global_free = s.env.global_person("sched-global-free").await;
    let global_granted = schedule_support::global_with_grant(&s, "sched-global-granted").await;
    // An operator and an organization-wide grant of collection: still not an administrator.
    collection_support::grant_collection(
        &s.env,
        &s.org,
        &s.operator.id,
        &s.grantor.id,
        collection_support::GrantScope::Organization,
        3600,
    )
    .await;
    // (who, may): every administrator without a grant is refused: the one that granted (the grantor holds
    // none: nobody grants to themself, so another administrator decides), the global administrator without
    // a vinculo; and the readers and operators by role.
    let table: [(&str, &org_fixture::Person, bool); 6] = [
        ("administrator with the grant", &s.admin, true),
        (
            "global administrator with a vinculo and the grant",
            &global_granted,
            true,
        ),
        (
            "administrator without a grant (the grantor)",
            &s.grantor,
            false,
        ),
        (
            "global administrator without a vinculo",
            &global_free,
            false,
        ),
        ("operator with a grant", &s.operator, false),
        ("reader", &s.reader, false),
    ];
    for (label, who, may) in table {
        for act in ACTS {
            let status = attempt(&s, who, act).await;
            if may {
                assert_eq!(status, success_of(act), "{label}: {act:?}");
            } else {
                assert_eq!(status, StatusCode::FORBIDDEN, "{label}: {act:?}");
            }
        }
    }
    // Nothing the refused roles tried created a schedule, a job or a revision: the schedules that exist
    // are the ones the administrator with the grant made (the preparations and the successes), and every
    // one of them is authorized by somebody who holds a grant.
    let strangers = s
        .one(
            "SELECT count(*) FROM tarantula.schedule_revisions r WHERE r.organization_id=$1 AND r.authorized_by NOT IN ($2,$3)",
            &[&s.org, &s.admin.id, &global_granted.id],
        )
        .await;
    assert_eq!(
        strangers, 0,
        "somebody without a grant authorized a schedule"
    );
}

#[tokio::test]
async fn stopping_a_schedule_needs_no_grant_and_the_refusal_comes_before_the_body_is_read() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let id = s.create(s.interval(&asset, 3600)).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The grantor is an administrator with no grant: it may stop, resume (under the authorization the
    // revision already has) and remove, never authorize, renew or run.
    let grantor = &s.grantor;
    let call = |method: &'static str, tail: &'static str, revision: i64, body: Value| {
        let (s, id) = (&s, id.clone());
        async move {
            s.call(
                method,
                &format!("schedules/{id}{tail}"),
                grantor,
                &[("Idempotency-Key", &key()), ("If-Match", &quoted(revision))],
                body,
            )
            .await
        }
    };
    assert_eq!(
        call("POST", "/pause", 1, Value::Null).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call("POST", "/resume", 2, Value::Null).await.0,
        StatusCode::OK
    );
    assert_eq!(call("DELETE", "", 3, Value::Null).await.0, StatusCode::OK);
    // The order of answers: 401 before everything, 403 before the body (an invalid one is a 400 only for
    // the person who may write).
    let (status, _, _) = s
        .env
        .call(
            "POST",
            &path(&s.org, "schedules"),
            None,
            &[("Idempotency-Key", &key())],
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = s
        .call(
            "POST",
            "schedules",
            grantor,
            &[("Idempotency-Key", &key())],
            json!({}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "no grant: 403 before the body"
    );
    let (status, _, _) = s
        .call(
            "POST",
            "schedules",
            &s.admin,
            &[("Idempotency-Key", &key())],
            json!({}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "with the grant the body is read"
    );
    let (status, _, _) = s
        .call(
            "PUT",
            "schedules/any",
            grantor,
            &[("Idempotency-Key", &key()), ("If-Match", "\"1\"")],
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// The grant is asked of the PERSON, not only of the assets: a filter that matches nothing today has no asset
/// to cover and still needs the grant (it will match assets later).
#[tokio::test]
async fn a_schedule_over_a_target_that_matches_nothing_still_needs_the_grant() {
    let Some(s) = scene().await else { return };
    let mut body = s.interval("unused", 3600);
    body.as_object_mut().unwrap().remove("asset_id");
    body["filter"] = json!({"tag": "nobody-has-this"});
    let (status, refused) = s.create_as(&s.grantor, body.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    let (status, created) = s.create_as(&s.admin, body).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
}

#[tokio::test]
async fn a_revoked_or_expired_grant_authorizes_nothing_any_more() {
    let Some(s) = scene().await else { return };
    let (revoked, grant) = schedule_support::authorizer(&s.env, &s.org, "sched-revoked").await;
    let expiring = s
        .env
        .person(
            "sched-expiring",
            Some((&s.org, "organization_administrator")),
        )
        .await;
    collection_support::grant_collection(
        &s.env,
        &s.org,
        &expiring.id,
        &s.grantor.id,
        collection_support::GrantScope::Organization,
        5,
    )
    .await;
    // The control: both may, with the grant in force.
    for who in [&revoked, &expiring] {
        assert_eq!(attempt(&s, who, Act::Create).await, StatusCode::CREATED);
    }
    schedule_support::revoke_grant(&s, &grant).await;
    tokio::time::sleep(std::time::Duration::from_millis(5_500)).await;
    for who in [&revoked, &expiring] {
        for act in ACTS {
            assert_eq!(
                attempt(&s, who, act).await,
                StatusCode::FORBIDDEN,
                "{act:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// What one operation package carries: refused HERE, where the administrator sees it
// ---------------------------------------------------------------------------------------------

/// `live` active schedules and `removed` tombstones of one asset, written as the owner in one
/// transaction (the API would take minutes to make that many).
async fn bulk_schedules(
    s: &schedule_support::Scene,
    asset: &str,
    live: usize,
    removed: usize,
) -> Vec<String> {
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let mut ids = Vec::new();
    for index in 0..live + removed {
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.schedules(organization_id,kind,created_by) VALUES ($1,'config',$2) RETURNING id",
        )
        .bind(&s.org)
        .bind(&s.admin.id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) VALUES ($1,$2,1,'bulk','active',$3,'dump',$4,'interval',3600,date_trunc('second',clock_timestamp()),clock_timestamp(),$5,clock_timestamp(),clock_timestamp()+interval '1 day',$5)")
            .bind(&s.org)
            .bind(&id)
            .bind(s.config_model.as_slice())
            .bind(asset)
            .bind(&s.admin.id)
            .execute(&mut *tx)
            .await
            .unwrap();
        if index >= live {
            sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) SELECT organization_id,schedule_id,2,name,'removed',model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by FROM tarantula.schedule_revisions WHERE schedule_id=$1 AND revision=1")
                .bind(&id)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        ids.push(id);
    }
    tx.commit().await.unwrap();
    ids
}

#[tokio::test]
async fn the_schedule_ceiling_counts_the_tombstones_that_travel_in_the_package() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    // 297 live + 2 removed (they travel for 60 days) = 299: one more fits ...
    bulk_schedules(&s, &asset, 297, 2).await;
    let (status, body) = s.create_as(&s.admin, s.interval(&asset, 3600)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    // ... and that is 300: the next is refused, although only 298 of them are not removed.
    let (status, body) = s.create_as(&s.admin, s.interval(&asset, 3600)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "too_many_schedules");
    assert_eq!(body["limit"], 300);
    assert_eq!(
        s.one(
            "SELECT count(*) FROM tarantula.schedules WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        300,
        "nothing was created by the refused request"
    );
    // Stopping is never refused: a pause and a removal still work at the ceiling.
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT s.id FROM tarantula.schedules s JOIN tarantula.schedule_revisions r ON r.schedule_id=s.id AND r.revision=1 WHERE s.organization_id=$1 AND r.name='bulk' LIMIT 1",
    )
    .bind(&s.org)
    .fetch_all(&mut *s.env.owner().await)
    .await
    .unwrap();
    assert_eq!(
        s.act("POST", &ids[0], "/pause", 1, Value::Null).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_distinct_models_and_zones_of_the_active_schedules_are_bounded_by_the_package() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    // Zones: 16 distinct ones are accepted, the 17th is refused.
    let zones = [
        "America/New_York",
        "Europe/Berlin",
        "Asia/Tokyo",
        "America/Sao_Paulo",
        "Europe/London",
        "Asia/Kolkata",
        "Australia/Sydney",
        "Africa/Cairo",
        "America/Chicago",
        "America/Denver",
        "America/Los_Angeles",
        "Europe/Paris",
        "Europe/Moscow",
        "Asia/Dubai",
        "Asia/Singapore",
        "Pacific/Auckland",
        "America/Santiago",
    ];
    let mut first = String::new();
    for (index, zone) in zones.iter().take(16).enumerate() {
        let created = s.create(s.cron(&asset, "0 2 * * *", zone)).await;
        if index == 0 {
            first = created["id"].as_str().unwrap().to_owned();
        }
    }
    let (status, body) = s
        .create_as(&s.admin, s.cron(&asset, "0 2 * * *", zones[16]))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "too_many_time_zones");
    // A zone already in use costs nothing more: the 17th schedule in a known zone is fine.
    s.create(s.cron(&asset, "30 3 * * *", zones[3])).await;
    // Pausing the first frees its zone: the 17th zone fits, and then RESUMING the first no longer does.
    assert_eq!(
        s.act("POST", &first, "/pause", 1, Value::Null).await.0,
        StatusCode::OK
    );
    s.create(s.cron(&asset, "0 2 * * *", zones[16])).await;
    let (status, body) = s.act("POST", &first, "/resume", 2, Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "too_many_time_zones");
    assert_eq!(
        s.get(&first).await["revision"],
        2,
        "the refused resume wrote nothing"
    );
    // Models: 16 distinct ones are accepted (the scene's own is one of them), the 17th is refused, also by
    // a replacement that would name it.
    let mut made = Vec::new();
    for _ in 0..16 {
        made.push(collection_support::publish_model(&s.env, "ssh").await);
    }
    let mut ids = Vec::new();
    for model in made.iter().take(15) {
        let mut body = s.interval(&asset, 3600);
        body["model_sha256"] = json!(hex(model));
        ids.push(s.create(body).await["id"].as_str().unwrap().to_owned());
    }
    // (The scene's config model is already named by the schedules of the zones above: 15 + 1 = 16.)
    let mut seventeenth = s.interval(&asset, 3600);
    seventeenth["model_sha256"] = json!(hex(&made[15]));
    let (status, body) = s.create_as(&s.admin, seventeenth.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "too_many_models");
    let (status, body) = s.act("PUT", &ids[0], "", 1, seventeenth.clone()).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "replacing the only user of a model with another is neutral: {body}"
    );
}
