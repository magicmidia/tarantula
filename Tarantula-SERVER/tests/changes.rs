//! 04-T5: changes to equipment, from the request to the history (CONTRATO-OND-04, `04-T5-mudancas.md`). What this
//! proves against the real database, the real API and the real dispatch of an AGENT (poll, start, finish):
//! the command is the one the model renders and the digest the person confirms is recomputed; every role needs a
//! grant at every step; a fresh TOTP confirms (and a lock follows wrong codes); one change per asset; the
//! snapshot, the job, the report and the verification run in order; a lease never closes a delivered change that
//! may have run offline, nothing repeats an uncertain one, and its late report is welcome; a cancellation of a
//! delivered change needs proof; the hashes of content reach administrators only. Nothing touches an equipment.

mod changes_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::time::Duration;

use axum::http::StatusCode;
use changes_support::{World, grant_change, report};
use collection_support::{GrantScope, hex};
use evaluation_support::{GOOD, now};
use org_fixture::{key, random_bytes};
use serde_json::{Value, json};
use tarantula_server::{
    changes,
    dispatch::{self, DispatchConfig, Outcome, Reply},
};

fn short_lease() -> DispatchConfig {
    DispatchConfig {
        lease_seconds: 2,
        ..DispatchConfig::default()
    }
}

const LEASE_WAIT: Duration = Duration::from_millis(2_400);

async fn finish_report(
    w: &World,
    session: dispatch::AgentSession<'_>,
    org: &str,
    job: &str,
    token: i64,
    payload: &[u8],
) -> Reply {
    dispatch::finish(
        &w.lab.env.db.runtime,
        &w.config,
        &session,
        org,
        job,
        token,
        &dispatch::Finish {
            outcome: Outcome::Completed,
            code: "x",
            report: Some(payload),
        },
    )
    .await
}

fn code_of(body: &Value) -> &str {
    body["code"].as_str().unwrap_or_default()
}

/// A change delivered to the AGENT and started (the SERVER saw the start). Returns (change, job, token, asset).
async fn started(w: &World) -> (String, String, i64, String) {
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    let offer = w.deliver(&change, &job).await;
    assert!(matches!(
        w.start(&job, offer.fencing_token).await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change).await.0, "started");
    (change, job, offer.fencing_token, asset)
}

async fn events_of(w: &World, change: &str) -> Vec<(Option<String>, String, Option<String>)> {
    sqlx::query_as("SELECT from_state,to_state,code FROM tarantula.change_events WHERE change_id=$1 ORDER BY seq")
        .bind(change)
        .fetch_all(&mut *w.lab.env.owner().await)
        .await
        .expect("events")
}

async fn audit_actions(w: &World, like: &str) -> Vec<String> {
    w.lab
        .env
        .audit(w.org())
        .await
        .into_iter()
        .map(|(action, _)| action)
        .filter(|action| action.starts_with(like))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The preview
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_preview_renders_the_model_and_blocks_what_it_cannot_write() {
    let Some(w) = World::new().await else { return };
    let asset = w.asset().await;
    let op = w.lab.operator.clone();

    // The command is the model's, with approved values only; the digest exists.
    let (status, p) = w.preview(&op, &asset, World::vlan()).await;
    assert_eq!(status, StatusCode::OK, "{p}");
    assert_eq!(p["steps"][0]["commands"], json!(["vlan 10", "name voz"]));
    assert_eq!(p["blocked"], json!([]));
    assert_eq!(p["model_sha256"], json!(hex(&w.lab.model)));
    assert_eq!(p["transport"], "ssh");
    assert!(
        p["preview"]["digest"]
            .as_str()
            .is_some_and(|d| d.len() == 64)
    );
    // A hash of the content never appears in a preview.
    assert!(p.get("base_sha256").is_none() && p["base_version_id"].is_string());

    // What the type does not accept, what is missing, what is unknown: blocked, no digest, no preview saved.
    for (steps, code) in [
        (
            json!([{"action": "set_vlan", "params": {"vlan": "0", "name": "voz"}}]),
            "param_rejected",
        ),
        (
            json!([{"action": "set_vlan", "params": {"vlan": "10", "name": "VOZ;reload"}}]),
            "param_rejected",
        ),
        (
            json!([{"action": "set_vlan", "params": {"vlan": "10"}}]),
            "param_missing",
        ),
        (
            json!([{"action": "set_vlan", "params": {"vlan": "10", "name": "v", "x": "y"}}]),
            "param_unknown",
        ),
        (json!([{"action": "format_flash"}]), "action_unknown"),
    ] {
        let (status, p) = w.preview(&op, &asset, steps).await;
        assert_eq!(status, StatusCode::OK, "{p}");
        assert!(
            p["blocked"].as_array().unwrap().iter().any(|c| c == code),
            "{code}: {p}"
        );
        assert!(
            p["preview"].is_null(),
            "a blocked preview cannot be confirmed: {p}"
        );
    }
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.change_previews WHERE organization_id=$1",
            &[w.org()]
        )
        .await,
        1,
        "only the confirmable preview was saved"
    );

    // Shape: a newline in a value, an empty list, 21 steps, an unknown field (`restore` is off in v1).
    for body in [
        json!({"asset_id": asset, "steps": [{"action": "set_vlan", "params": {"vlan": "10\nshutdown", "name": "a"}}]}),
        json!({"asset_id": asset, "steps": []}),
        json!({"asset_id": asset, "steps": vec![json!({"action": "set_vlan", "params": {"vlan": "10", "name": "a"}}); 21]}),
        json!({"asset_id": asset, "steps": [{"action": "set_vlan"}], "restore": {"version_id": "x"}}),
    ] {
        let (status, _, body) = w.http(&op, "POST", "/changes/preview", &[], body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    // A secret in a literal value is refused at the door.
    let (status, _, body) = w
        .http(&op, "POST", "/changes/preview", &[], json!({"asset_id": asset, "steps": [{"action": "set_vlan", "params": {"password": "hunter2"}}]}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Nothing is writable until the model says how a rejection shows (Pergunta 6): production blocks it all.
    let (status, _, body) = w
        .lab
        .env
        .call(
            "POST",
            &format!("{}/changes/preview", w.base()),
            Some(&op.token),
            &[],
            json!({"asset_id": asset, "steps": World::vlan()}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "action_not_writable"),
        "{body}"
    );
    assert!(body["preview"].is_null());

    // Preconditions are read from the facts: met, then unmet after the equipment changed.
    let guarded = json!([{"action": "guarded"}]);
    let (_, p) = w.preview(&op, &asset, guarded.clone()).await;
    assert_eq!(p["preconditions"][0]["met"], true, "{p}");
    assert!(p["preview"]["digest"].is_string());
    w.lab
        .collect(
            &asset,
            &format!("{GOOD}!\n"),
            &[("mode", json!("b"))],
            now() - 60,
        )
        .await;
    let (_, p) = w.preview(&op, &asset, guarded).await;
    assert!(
        p["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "precondition_unmet"),
        "{p}"
    );
    assert_eq!(p["preconditions"][0]["met"], false);

    // Telnet needs BOTH switches (DEC-038): the organization's alone is not enough.
    let telnet = json!([{"action": "over_telnet"}]);
    let (_, p) = w.preview(&op, &asset, telnet.clone()).await;
    assert!(
        p["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "telnet_not_enabled"),
        "{p}"
    );
    let mut tx = w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.organization_transport_policy(organization_id,telnet_enabled) VALUES ($1,true)")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .expect("organization switch");
    tx.commit().await.expect("commit");
    let (_, p) = w.preview(&op, &asset, telnet.clone()).await;
    assert!(
        p["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "telnet_not_enabled"),
        "one key is not two: {p}"
    );
    let mut tx = w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,true)")
        .bind(w.org())
        .bind(&asset)
        .execute(&mut *tx)
        .await
        .expect("asset switch");
    tx.commit().await.expect("commit");
    let (_, p) = w.preview(&op, &asset, telnet).await;
    assert_eq!(p["blocked"], json!([]), "both keys on: {p}");
    // One session, one transport.
    let (_, p) = w
        .preview(&op, &asset, json!([{"action": "set_vlan", "params": {"vlan": "10", "name": "a"}}, {"action": "over_telnet"}]))
        .await;
    assert!(
        p["blocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "mixed_transports"),
        "{p}"
    );

    // An asset never collected has no base to compare: blocked.
    let bare = w.lab.env.asset_with_ip(w.org()).await;
    let (_, p) = w.preview(&op, &bare, World::vlan()).await;
    assert_eq!(p["blocked"], json!(["no_base_version"]), "{p}");
}

// ---------------------------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_role_needs_a_grant_at_every_step_and_it_is_recomputed() {
    let Some(w) = World::new().await else { return };
    w.totp_on().await;
    let asset = w.asset().await;
    let other_asset = w.asset().await;
    let org = w.org().to_owned();
    let nogrant = w
        .lab
        .env
        .person("chg-nogrant", Some((&org, "operator")))
        .await;
    let wrong_scope = w
        .lab
        .env
        .person("chg-scope", Some((&org, "operator")))
        .await;
    grant_change(
        &w.lab,
        &wrong_scope.id,
        &w.grantor.id,
        GrantScope::Asset(other_asset.clone()),
        60,
        3600,
    )
    .await;
    let granted_admin = w
        .lab
        .env
        .person(
            "chg-admin-granted",
            Some((&org, "organization_administrator")),
        )
        .await;
    grant_change(
        &w.lab,
        &granted_admin.id,
        &w.grantor.id,
        GrantScope::Organization,
        60,
        3600,
    )
    .await;

    // Preview: reader, operator without grant, administrator without grant (DEC-126 #4), the global
    // administrator without a vinculo and a grant of another asset: 403. A stranger's organization: 404.
    let denied = [
        &w.lab.reader,
        &nogrant,
        &w.lab.admin,
        &w.lab.global,
        &wrong_scope,
    ];
    for who in denied {
        let (status, body) = w.preview(who, &asset, World::vlan()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{} {body}", who.username);
    }
    let (status, _, _) = w
        .http(
            &w.lab.other_admin,
            "POST",
            "/changes/preview",
            &[],
            json!({"asset_id": asset, "steps": World::vlan()}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The same request is allowed to whoever holds the grant, administrator included (positive control).
    for who in [&w.lab.operator, &granted_admin] {
        let (status, body) = w.preview(who, &asset, World::vlan()).await;
        assert_eq!(status, StatusCode::OK, "{} {body}", who.username);
    }
    // No session: 401 before anything else.
    let (status, _, _) = org_fixture::call_on(
        &w.app,
        "POST",
        &format!("{}/changes/preview", w.base()),
        None,
        &[],
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Request and confirm: the operator holds a grant; the others cannot confirm somebody else's change either.
    let (change, digest) = w.request(&w.lab.operator, &asset, World::vlan()).await;
    for who in [&w.lab.reader, &nogrant, &w.lab.admin, &wrong_scope] {
        let (status, _, body) = w
            .confirm(who, &change, &digest, Some(World::code(who, 0)))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{} {body}", who.username);
    }
    assert_eq!(
        w.state(&change).await.0,
        "requested",
        "nothing was confirmed"
    );

    // The grant is recomputed: revoked between the request and the confirmation, the confirmation is 403.
    let mut tx = w.lab.env.owner_as(&w.grantor.id).await;
    sqlx::query("UPDATE tarantula.operator_grants SET status='revoked',revoked_at=clock_timestamp(),revoked_by=$2,revoked_cause='administrator' WHERE id=$1")
        .bind(&w.operator_grant)
        .bind(&w.grantor.id)
        .execute(&mut *tx)
        .await
        .expect("revoke");
    tx.commit().await.expect("commit revoke");
    let (status, _, body) = w
        .confirm(
            &w.lab.operator,
            &change,
            &digest,
            Some(World::code(&w.lab.operator, 0)),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(w.state(&change).await.0, "requested");
    let (status, _) = w.preview(&w.lab.operator, &asset, World::vlan()).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a revoked grant previews nothing"
    );

    // Suspended organization: preview, request and confirm are 403 (a vinculo does not make an operation).
    w.lab.env.set_org_status(&org, "suspended").await;
    let (status, _) = w.preview(&granted_admin, &asset, World::vlan()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_expired_grant_confirms_nothing() {
    let clock = org_fixture::TestClock::at(common::now() as i64);
    let probe = clock.clone();
    let Some(w) = World::with(DispatchConfig::default(), move |state| {
        let clock = clock.clone();
        state.with_clock(move || clock.now())
    })
    .await
    else {
        return;
    };
    w.totp_on().await;
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, World::vlan()).await;
    // The grant lasts an hour from a minute ago: past it, the window of the grant is over.
    probe.set(common::now() as i64 + 3_700);
    let (status, _, body) = w
        .confirm(
            &w.lab.operator,
            &change,
            &digest,
            Some(World::code(&w.lab.operator, 0)),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    probe.set(common::now() as i64);
    let (status, _, body) = w
        .confirm(
            &w.lab.operator,
            &change,
            &digest,
            Some(World::code(&w.lab.operator, 1)),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "within the window the same request works: {body}"
    );
}

// ---------------------------------------------------------------------------------------------
// Confirmation: digest, TOTP, idempotency, the lock of the asset
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_confirmation_is_the_preview_a_fresh_code_and_happens_once() {
    let Some(w) = World::new().await else { return };
    w.totp_on().await;
    let asset = w.asset().await;
    let op = w.lab.operator.clone();
    let (change, digest) = w.request(&op, &asset, World::vlan()).await;

    // No code, a wrong code: 403 and nothing happens (the grant and the digest are fine).
    for code in [None, Some("000000".to_owned())] {
        let (status, _, body) = w.confirm(&op, &change, &digest, code).await;
        assert_eq!(
            (status, code_of(&body)),
            (StatusCode::FORBIDDEN, "reauthentication_failed"),
            "{body}"
        );
    }
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.collection_requests WHERE request->>'change_id'=$1",
            &[&change]
        )
        .await,
        0
    );
    // The equipment moved since the preview: the digest the person saw is not the one computed now.
    w.lab
        .collect(
            &asset,
            &format!("{GOOD}hostname changed\n"),
            &[("mode", json!("a"))],
            now() - 30,
        )
        .await;
    let (status, _, body) = w
        .confirm(&op, &change, &digest, Some(World::code(&op, -1)))
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "preview_stale"),
        "{body}"
    );
    assert_eq!(w.state(&change).await.0, "requested");
    // A digest nobody previewed is stale too; the right preview (a new one over today's state) goes through.
    let (status, _, body) = w
        .confirm(&op, &change, &"ab".repeat(32), Some(World::code(&op, 0)))
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "preview_stale"),
        "{body}"
    );
    let (status, _, fresh) = w
        .http(
            &op,
            "POST",
            &format!("/changes/{change}/preview"),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{fresh}");
    let fresh_digest = fresh["preview"]["digest"]
        .as_str()
        .expect("a new digest")
        .to_owned();
    assert_ne!(fresh_digest, digest, "the base changed, so the digest did");

    // The same code twice is one code: the second use is refused (a person has 3 codes in the skew window).
    let used = World::code(&op, 0);
    let (status, _, body) = w
        .confirm(&op, &change, &fresh_digest, Some(used.clone()))
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::FORBIDDEN, "reauthentication_failed"),
        "the code {used} was spent: {body}"
    );

    // Idempotent: the same key and body is the same answer, and one snapshot only.
    let revision = w.row_version(&change).await;
    let idempotency = key();
    let headers = [
        ("Idempotency-Key", idempotency.as_str()),
        ("If-Match", &format!("\"{revision}\"")[..]),
    ];
    let send = |code: Option<String>| {
        let mut body = json!({"digest": fresh_digest, "reason": "suite confirm"});
        if let Some(code) = code {
            body["totp_code"] = json!(code);
        }
        body
    };
    let fresh_code = World::code(&op, 1);
    let (status, headers_out, first) = w
        .http(
            &op,
            "POST",
            &format!("/changes/{change}/confirm"),
            &headers,
            send(Some(fresh_code.clone())),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["state"], "authorized");
    assert!(headers_out.contains_key("etag"));
    let (status, _, second) = w
        .http(
            &op,
            "POST",
            &format!("/changes/{change}/confirm"),
            &headers,
            send(None),
        )
        .await;
    assert_eq!(
        (status, &second),
        (StatusCode::OK, &first),
        "a repetition returns the same answer, with no code"
    );
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.collection_requests WHERE request->>'change_id'=$1",
            &[&change]
        )
        .await,
        1
    );
    assert_eq!(w.count("SELECT count(*) FROM tarantula.change_events WHERE change_id=$1 AND to_state='authorized'", &[&change]).await, 1);
    // Another body under the same key is a conflict, not a second confirmation.
    let (status, _, _) = w
        .http(
            &op,
            "POST",
            &format!("/changes/{change}/confirm"),
            &headers,
            json!({"digest": fresh_digest, "reason": "another reason"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // The accept names the window, the person and how (never the code), and the snapshot is a plain collection.
    let (state, kind, by, totp, until): (String, String, String, bool, i64) = sqlx::query_as(
        "SELECT state,authorization_kind,authorized_by,totp_used,floor(extract(epoch FROM authorized_until))::bigint FROM tarantula.changes WHERE id=$1",
    )
    .bind(&change)
    .fetch_one(&mut *w.lab.env.owner().await)
    .await
    .unwrap();
    assert_eq!(
        (state.as_str(), kind.as_str(), by, totp),
        ("authorized", "user", op.id.clone(), true)
    );
    assert!(
        until > common::now() as i64 && until <= common::now() as i64 + 900,
        "the online window is 15 minutes"
    );
    let audit = format!("{:?}", w.lab.env.audit(w.org()).await);
    assert!(
        audit.contains("change.confirmed") && audit.contains("\"totp_used\": String(\"yes\")"),
        "{audit}"
    );
    assert!(
        !audit.contains(&fresh_code),
        "the code never reaches the audit trail"
    );

    // Offline writing is off by default (DEC-020): asking for it is refused, never granted silently.
    let op2 = w
        .lab
        .env
        .person("chg-op2", Some((w.org(), "operator")))
        .await;
    grant_change(
        &w.lab,
        &op2.id,
        &w.grantor.id,
        GrantScope::Organization,
        60,
        3600,
    )
    .await;
    let asset2 = w.asset().await;
    let (change2, digest2) = w.request(&op2, &asset2, World::vlan()).await;
    let revision2 = w.row_version(&change2).await;
    let (status, _, body) = w
        .http(
            &op2,
            "POST",
            &format!("/changes/{change2}/confirm"),
            &[("Idempotency-Key", &key()), ("If-Match", &format!("\"{revision2}\""))],
            json!({"digest": digest2, "reason": "suite confirm", "allow_offline": true, "totp_code": World::code(&op2, -1)}),
        )
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::FORBIDDEN, "offline_write_not_enabled"),
        "{body}"
    );
    // A stale revision is a precondition failure; a secret in the reason never reaches a row.
    let (status, _, body) = w
        .http(
            &op2,
            "POST",
            &format!("/changes/{change2}/confirm"),
            &[("Idempotency-Key", &key()), ("If-Match", "\"99\"")],
            json!({"digest": digest2, "reason": "suite confirm"}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    let (status, _, body) = w
        .http(
            &op2,
            "POST",
            &format!("/changes/{change2}/confirm"),
            &[
                ("Idempotency-Key", &key()),
                ("If-Match", &format!("\"{revision2}\"")),
            ],
            json!({"digest": digest2, "reason": "enable secret Sup3rS3cret"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(w.state(&change2).await.0, "requested");
}

#[tokio::test]
async fn a_change_per_asset_and_the_race_is_decided_under_the_lock() {
    let Some(w) = World::new().await else { return };
    let asset = w.asset().await;
    let op = w.lab.operator.clone();
    let (first, _) = w.request(&op, &asset, World::vlan()).await;
    // A second change for an asset that has an open one: busy (positive control: another asset is fine).
    let (_, preview) = w.preview(&op, &asset, World::vlan()).await;
    let (status, _, body) = w
        .http(&op, "POST", "/changes", &[("Idempotency-Key", &key())], json!({"preview_id": preview["preview"]["id"], "digest": preview["preview"]["digest"], "reason": "second"}))
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "asset_busy"),
        "{body}"
    );
    let other = w.asset().await;
    w.request(&op, &other, World::vlan()).await;
    // The race, deterministic: a transaction holds the lock of the asset; the request waits behind it; when the
    // holder (an open change appears) commits, the waiting request decides again and is busy, not duplicated.
    w.http(
        &op,
        "POST",
        &format!("/changes/{first}/cancel"),
        &[("If-Match", &format!("\"{}\"", w.row_version(&first).await))],
        Value::Null,
    )
    .await;
    assert_eq!(w.state(&first).await.0, "cancelled");
    let (_, preview) = w.preview(&op, &asset, World::vlan()).await;
    let body = json!({"preview_id": preview["preview"]["id"], "digest": preview["preview"]["digest"], "reason": "raced"});
    let mut holder = w.lab.env.owner_as(&op.id).await;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:change-asset:{}:{asset}", w.org()))
        .execute(&mut *holder)
        .await
        .expect("hold the lock of the asset");
    let (app, token, uri) = (
        w.app.clone(),
        op.token.clone(),
        format!("{}/changes", w.base()),
    );
    let racing = tokio::spawn(async move {
        org_fixture::call_on(
            &app,
            "POST",
            &uri,
            Some(&token),
            &[("Idempotency-Key", &key())],
            body,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        !racing.is_finished(),
        "the request waits for the holder of the lock of the asset"
    );
    sqlx::query("INSERT INTO tarantula.changes(organization_id,asset_id,origin,requested_by,action_type,model_sha256) VALUES ($1,$2,'manual',$3,'manual',$4)")
        .bind(w.org())
        .bind(&asset)
        .bind(&op.id)
        .bind(w.lab.model.as_slice())
        .execute(&mut *holder)
        .await
        .map(|_| ())
        .unwrap_or_else(|error| panic!("the holder opens a change: {error}"));
    holder.commit().await.expect("release");
    let (status, _, body) = racing.await.expect("the request ends");
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "asset_busy"),
        "{body}"
    );
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.changes WHERE asset_id=$1 AND state='requested'",
            &[&asset]
        )
        .await,
        1
    );
}

#[tokio::test]
async fn wrong_codes_lock_the_person_and_the_right_code_works_after_the_lock() {
    let Some(w) = World::new().await else { return };
    w.totp_on().await;
    let admin = w.lab.admin.clone();
    let url = "/change-settings".to_string();
    let (status, _, settings) = w.http(&admin, "GET", &url, &[], Value::Null).await;
    assert_eq!(
        (status, &settings["totp_required"]),
        (StatusCode::OK, &json!(true)),
        "on by default: {settings}"
    );
    // Turning the protection off needs a code; the fifth wrong one locks (429 with Retry-After).
    for attempt in 1..=5 {
        let (status, headers, body) = w
            .http(
                &admin,
                "PUT",
                &url,
                &[("If-Match", "\"1\"")],
                json!({"totp_required": false, "totp_code": "000000"}),
            )
            .await;
        if attempt < 5 {
            assert_eq!(
                (status, code_of(&body)),
                (StatusCode::FORBIDDEN, "reauthentication_failed"),
                "{attempt}: {body}"
            );
        } else {
            assert_eq!(
                (status, code_of(&body)),
                (StatusCode::TOO_MANY_REQUESTS, "reauthentication_locked"),
                "{body}"
            );
            assert!(headers.get("retry-after").is_some());
        }
    }
    // Locked: even the right code is refused (and not spent).
    let right = World::code(&admin, 0);
    let (status, _, body) = w
        .http(
            &admin,
            "PUT",
            &url,
            &[("If-Match", "\"1\"")],
            json!({"totp_required": false, "totp_code": right}),
        )
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::TOO_MANY_REQUESTS, "reauthentication_locked"),
        "{body}"
    );
    // Another person is not affected by it: the first change of the document creates it (revision 1).
    let other = w
        .lab
        .env
        .person(
            "chg-other-admin",
            Some((w.org(), "organization_administrator")),
        )
        .await;
    let (status, _, body) = w
        .http(
            &other,
            "PUT",
            &url,
            &[("If-Match", "\"1\"")],
            json!({"totp_required": false, "totp_code": World::code(&other, 0)}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The lock ends: the code that was refused while locked was never spent, and works now (positive control).
    let mut tx = w.lab.env.owner_as(&admin.id).await;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.reauth_throttles SET locked_until=clock_timestamp()-interval '1 second' WHERE organization_id=$1 AND user_id=$2")
        .bind(w.org())
        .bind(&admin.id)
        .execute(&mut *tx)
        .await
        .expect("the lock ends");
    tx.commit().await.expect("commit");
    // Turning it back on needs no code; turning it off again does, and the right one is accepted.
    let (status, _, body) = w
        .http(
            &admin,
            "PUT",
            &url,
            &[("If-Match", "\"1\"")],
            json!({"totp_required": true}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = w
        .http(
            &admin,
            "PUT",
            &url,
            &[("If-Match", "\"2\"")],
            json!({"totp_required": false, "totp_code": right}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The settings belong to administrators: an operator and a reader are refused, a stranger sees nothing.
    for who in [&w.lab.operator, &w.lab.reader] {
        let (status, _, _) = w.http(who, "GET", &url, &[], Value::Null).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _, _) = w
        .http(&w.lab.other_admin, "GET", &url, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let audit = audit_actions(&w, "change_settings").await;
    assert!(
        audit.iter().any(|a| a == "change_settings.updated"),
        "{audit:?}"
    );
}

#[tokio::test]
async fn a_confirmation_without_the_totp_of_the_organization_works_only_when_the_organization_chose_so()
 {
    let Some(w) = World::new().await else { return };
    w.totp_on().await;
    let (asset, op, admin) = (w.asset().await, w.lab.operator.clone(), w.lab.admin.clone());
    let (change, digest) = w.request(&op, &asset, World::vlan()).await;
    let (status, _, _) = w.confirm(&op, &change, &digest, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "on by default");
    let (status, _, body) = w
        .http(
            &admin,
            "PUT",
            "/change-settings",
            &[("If-Match", "\"1\"")],
            json!({"totp_required": false, "totp_code": World::code(&admin, 0)}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = w.confirm(&op, &change, &digest, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let totp: bool = sqlx::query_scalar("SELECT totp_used FROM tarantula.changes WHERE id=$1")
        .bind(&change)
        .fetch_one(&mut *w.lab.env.owner().await)
        .await
        .unwrap();
    assert!(!totp, "the record says no code was used");
}

// ---------------------------------------------------------------------------------------------
// The life of a change: snapshot, job, report, verification
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_manual_change_runs_from_the_confirmation_to_the_verification_and_leaves_a_history() {
    let Some(w) = World::new().await else { return };
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;

    // Without the signed authorization (04-T7) the job is not handed out: the second lock is missing.
    assert!(
        w.poll().await.unwrap().iter().all(|o| o.job_id != job),
        "no authorization, no dispatch"
    );
    let offer = w.deliver(&change, &job).await;
    assert_eq!(
        (offer.kind.as_str(), offer.change_id.as_str()),
        ("change.apply", change.as_str())
    );
    assert_eq!(
        offer.steps,
        vec![(
            "set_vlan".to_owned(),
            vec![
                ("name".to_owned(), "voz".to_owned()),
                ("vlan".to_owned(), "10".to_owned())
            ]
        )]
    );
    assert!(
        !offer.write_authorization.is_empty() && offer.flow.is_empty(),
        "a command never travels, only steps and the signed envelope"
    );
    // Handed out ONCE, even past its lease: nothing repeats a write (control: the job is in `dispatched`).
    assert_eq!(w.job_state(&job).await.0, "dispatched");
    assert!(w.poll().await.unwrap().iter().all(|o| o.job_id != job));

    assert!(matches!(
        w.start(&job, offer.fencing_token).await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change).await.0, "started");
    let applied = report(&job, &change, &asset, "applied", false);
    assert!(matches!(
        w.finish(
            &job,
            offer.fencing_token,
            Outcome::Completed,
            Some(&applied)
        )
        .await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        (
            w.state(&change).await.0.as_str(),
            w.job_state(&job).await.0.as_str()
        ),
        ("verifying", "completed")
    );
    // A repetition of the report (the acknowledgement was lost) is acknowledged and changes nothing.
    let before = events_of(&w, &change).await.len();
    assert!(matches!(
        w.finish(
            &job,
            offer.fencing_token,
            Outcome::Completed,
            Some(&applied)
        )
        .await,
        Reply::Ok { .. }
    ));
    assert_eq!(events_of(&w, &change).await.len(), before);

    // The verification: a collection after the write (in the name of whoever authorized it), then the change is
    // complete when it is recorded. A manual change has no rule, so the effect is shown, never evaluated.
    let db = &w.lab.env.db.runtime;
    assert_eq!(
        changes::advance(db, w.org(), &change).await,
        Ok(changes::Advanced::Waiting)
    );
    assert!(w.count("SELECT count(*) FROM tarantula.collection_requests WHERE request->>'purpose'='verification' AND request->>'change_id'=$1", &[&change]).await == 1);
    assert_eq!(
        changes::advance(db, w.org(), &change).await,
        Ok(changes::Advanced::Waiting),
        "still waiting for the collection"
    );
    w.finish_collection(
        &asset,
        &format!("{GOOD}vlan 10\n name voz\n"),
        &[("mode", json!("a"))],
    )
    .await;
    assert_eq!(
        changes::advance(db, w.org(), &change).await,
        Ok(changes::Advanced::Moved(
            tarantula_contracts_state_completed()
        ))
    );
    assert_eq!(
        changes::advance(db, w.org(), &change).await,
        Ok(changes::Advanced::Waiting),
        "a finished change is left alone"
    );
    let (state, version): (String, Option<Vec<u8>>) =
        sqlx::query_as("SELECT state,result_version_id FROM tarantula.changes WHERE id=$1")
            .bind(&change)
            .fetch_one(&mut *w.lab.env.owner().await)
            .await
            .unwrap();
    assert!(
        state == "completed" && version.is_some(),
        "the version the verification recorded tells it from an external change"
    );

    // The history is immutable and complete, in order.
    let trail: Vec<String> = events_of(&w, &change)
        .await
        .into_iter()
        .map(|(_, to, _)| to)
        .collect();
    assert_eq!(
        trail,
        [
            "requested",
            "authorized",
            "prepared",
            "started",
            "verifying",
            "completed"
        ]
    );
    // The hashes of content: administrators see them, the operator does not, and they are in no event, audit or outbox.
    let (status, _, as_admin) = w
        .http(
            &w.lab.admin,
            "GET",
            &format!("/changes/{change}"),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{as_admin}");
    assert_eq!(as_admin["evidence"]["base_sha256"], "b".repeat(64));
    assert_eq!(
        as_admin["steps"][0]["commands"],
        json!(["vlan 10", "name voz"])
    );
    let (_, _, as_operator) = w
        .http(
            &w.lab.operator,
            "GET",
            &format!("/changes/{change}"),
            &[],
            Value::Null,
        )
        .await;
    assert!(as_operator.get("evidence").is_none(), "{as_operator}");
    assert!(
        !as_operator.to_string().contains(&"b".repeat(64))
            && !as_operator.to_string().contains(&"c".repeat(64))
    );
    let audit = format!("{:?}", w.lab.env.audit(w.org()).await);
    let outbox: Vec<Value> = sqlx::query_scalar(
        "SELECT payload FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_type='change'",
    )
    .bind(w.org())
    .fetch_all(&mut *w.lab.env.owner().await)
    .await
    .unwrap();
    assert!(
        outbox.len() >= 5,
        "the transitions are announced: {}",
        outbox.len()
    );
    for text in [audit, format!("{outbox:?}")] {
        assert!(
            !text.contains(&"b".repeat(64))
                && !text.contains(&"c".repeat(64))
                && !text.contains("vlan 10"),
            "no hash and no command"
        );
    }
    let events = events_of(&w, &change).await;
    assert!(format!("{events:?}").len() < 4_000);
    // The list shows it, filtered by state and by asset; another organization never sees it.
    let (_, _, list) = w
        .http(
            &w.lab.reader,
            "GET",
            &format!("/changes?state=completed&asset={asset}"),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(list["data"].as_array().map(Vec::len), Some(1), "{list}");
    let (status, _, _) = w
        .http(
            &w.lab.other_admin,
            "GET",
            &format!("/changes/{change}"),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

fn tarantula_contracts_state_completed() -> tarantula_contracts::change::State {
    tarantula_contracts::change::State::Completed
}

#[tokio::test]
async fn a_failed_verification_collection_leaves_the_change_applied_but_unverified() {
    let Some(w) = World::new().await else { return };
    let (change, job, token, asset) = started(&w).await;
    let applied = report(&job, &change, &asset, "applied", false);
    assert!(matches!(
        w.finish(&job, token, Outcome::Completed, Some(&applied))
            .await,
        Reply::Ok { .. }
    ));
    let db = &w.lab.env.db.runtime;
    changes::advance(db, w.org(), &change).await.unwrap();
    // The AGENT takes the verification collection and it fails.
    let offers = w.poll().await.unwrap();
    let verify = offers
        .iter()
        .find(|o| o.kind != "change.apply" && o.asset_id == asset)
        .expect("the verification job");
    assert!(matches!(
        w.start(&verify.job_id, verify.fencing_token).await,
        Reply::Ok { .. }
    ));
    w.fail_job(&verify.job_id).await;
    changes::advance(db, w.org(), &change).await.unwrap();
    let (state, code) = w.state(&change).await;
    assert_eq!(
        (state.as_str(), code.as_deref()),
        ("failed", Some("applied_unverified")),
        "the AGENT said applied; the SERVER could not verify"
    );
    // No rollback is attempted: no new job exists for the asset.
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.jobs WHERE asset_id=$1 AND kind='change.apply'",
            &[&asset]
        )
        .await,
        1
    );
}

#[tokio::test]
async fn a_correction_completes_only_when_its_rule_is_compliant_after_the_write() {
    let Some(w) = World::new().await else { return };
    for fixed in [true, false] {
        let (asset, policy) = w.rule_asset().await;
        let steps = json!([{"action": "set_ntp", "params": {"server": "192.0.2.9"}, "rule_id": "ntp9", "policy_id": policy}]);
        let (change, job) = w.prepared(&asset, steps).await;
        let offer = w.deliver(&change, &job).await;
        assert!(matches!(
            w.start(&job, offer.fencing_token).await,
            Reply::Ok { .. }
        ));
        let applied = report(&job, &change, &asset, "applied", false);
        assert!(matches!(
            w.finish(
                &job,
                offer.fencing_token,
                Outcome::Completed,
                Some(&applied)
            )
            .await,
            Reply::Ok { .. }
        ));
        let db = &w.lab.env.db.runtime;
        changes::advance(db, w.org(), &change).await.unwrap();
        let text = if fixed {
            format!("{GOOD}ntp server 192.0.2.9\n")
        } else {
            format!("{GOOD}!\n")
        };
        w.finish_collection(&asset, &text, &[("mode", json!("a"))])
            .await;
        // The collection is recorded but the rule has not been evaluated over it yet: the change waits.
        assert_eq!(
            changes::advance(db, w.org(), &change).await,
            Ok(changes::Advanced::Waiting)
        );
        w.lab
            .evaluate(&asset, &policy, None)
            .await
            .expect("evaluate");
        changes::advance(db, w.org(), &change).await.unwrap();
        let (state, code) = w.state(&change).await;
        if fixed {
            assert_eq!(state, "completed", "{code:?}");
        } else {
            assert_eq!(
                (state.as_str(), code.as_deref()),
                ("failed", Some("verification_failed")),
                "still a violation"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// What the AGENT reports
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_report_is_only_the_report_of_its_change_job_agent_and_token() {
    let Some(w) = World::new().await else { return };
    let (change, job, token, asset) = started(&w).await;
    let good = report(&job, &change, &asset, "applied", false);
    let other_agent = w.lab.env.agent(w.org()).await;

    // Another change, another asset, another attempt, a frame that disagrees with the report, a report with
    // an extra key, one that says "applied" for a command that was not acknowledged: refused, job untouched.
    let wrong = |mutate: &dyn Fn(&mut Value)| {
        let mut body: Value =
            serde_json::from_slice(&good[b"TARANTULA_AGENT_CHANGE_RESULT_V1\n".len()..]).unwrap();
        mutate(&mut body);
        let mut payload = b"TARANTULA_AGENT_CHANGE_RESULT_V1\n".to_vec();
        payload.extend_from_slice(body.to_string().as_bytes());
        payload
    };
    for payload in [
        wrong(&|b| b["change_id"] = json!("not-this-one")),
        wrong(&|b| b["asset_id"] = json!("not-this-asset")),
        wrong(&|b| b["attempt"] = json!(2)),
        wrong(&|b| b["job_id"] = json!("another-job")),
        wrong(&|b| b["extra"] = json!(1)),
        wrong(&|b| b["commands_acked"] = json!(1)),
    ] {
        assert_eq!(
            w.finish(&job, token, Outcome::Completed, Some(&payload))
                .await,
            Reply::Rejected
        );
    }
    assert_eq!(
        w.finish(&job, token, Outcome::Failed, Some(&good)).await,
        Reply::Rejected,
        "a frame that says failed over an applied report"
    );
    assert_eq!(
        w.finish(&job, token, Outcome::Completed, None).await,
        Reply::Rejected,
        "no report, no success"
    );
    assert_eq!(
        (
            w.state(&change).await.0.as_str(),
            w.job_state(&job).await.0.as_str()
        ),
        ("started", "running"),
        "a refused report closes nothing"
    );

    // Another AGENT, an old token, another organization's AGENT: nothing is told and nothing is written.
    let session = dispatch::AgentSession {
        agent_id: &other_agent,
        epoch: 1,
    };
    assert_eq!(
        finish_report(&w, session, w.org(), &job, token, &good).await,
        Reply::Stale,
        "another AGENT of the organization"
    );
    assert_eq!(
        finish_report(&w, w.session(), w.org(), &job, token + 1, &good).await,
        Reply::Stale,
        "a token that is not the one handed out"
    );
    assert_eq!(
        finish_report(&w, w.session(), w.org(), &job, token - 1, &good).await,
        Reply::Stale
    );
    let stranger = dispatch::AgentSession {
        agent_id: &w.lab.other_agent,
        epoch: 1,
    };
    assert_eq!(
        finish_report(&w, stranger, w.org(), &job, token, &good).await,
        Reply::Refused,
        "an AGENT bound to another organization"
    );
    assert_eq!(w.state(&change).await.0, "started");
    // The right one, afterwards: accepted (positive control for every refusal above).
    assert!(matches!(
        w.finish(&job, token, Outcome::Completed, Some(&good)).await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change).await.0, "verifying");
}

#[tokio::test]
async fn rejection_partial_effect_refusal_and_doubt_are_four_different_endings() {
    let Some(w) = World::new().await else { return };
    // rejected: nothing took effect: failed, no partial effect.
    let (change, job, token, asset) = started(&w).await;
    let r = report(&job, &change, &asset, "rejected", false);
    assert!(matches!(
        w.finish(&job, token, Outcome::Failed, Some(&r)).await,
        Reply::Ok { .. }
    ));
    let (state, code) = w.state(&change).await;
    assert_eq!(
        (state.as_str(), code.as_deref()),
        ("failed", Some("rejected"))
    );
    assert_eq!(w.job_state(&job).await.0, "failed");
    // partial: some commands took effect: failed, and the effect is flagged (and the lock is free).
    let (change, job, token, asset) = started(&w).await;
    let r = report(&job, &change, &asset, "partial", false);
    assert!(matches!(
        w.finish(&job, token, Outcome::Failed, Some(&r)).await,
        Reply::Ok { .. }
    ));
    let (state, partial): (String, bool) =
        sqlx::query_as("SELECT state,partial_effect FROM tarantula.changes WHERE id=$1")
            .bind(&change)
            .fetch_one(&mut *w.lab.env.owner().await)
            .await
            .unwrap();
    assert_eq!((state.as_str(), partial), ("failed", true));
    let failed_events: Vec<Value> = sqlx::query_scalar("SELECT payload FROM tarantula.outbox WHERE organization_id=$1 AND aggregate_id=$2 AND event_type='change.failed'").bind(w.org()).bind(&change).fetch_all(&mut *w.lab.env.owner().await).await.unwrap();
    assert_eq!(
        failed_events[0]["partial_effect"], true,
        "the alert of 04-T8 is critical for a partial effect"
    );
    // refused (even online, before the start): nothing was done; the code is the AGENT's.
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    let offer = w.deliver(&change, &job).await;
    let r = report(&job, &change, &asset, "refused", false);
    assert!(matches!(
        w.finish(&job, offer.fencing_token, Outcome::Failed, Some(&r))
            .await,
        Reply::Ok { .. }
    ));
    let (state, code) = w.state(&change).await;
    assert_eq!(
        (state.as_str(), code.as_deref()),
        ("failed", Some("expired"))
    );
    assert_eq!(w.job_state(&job).await.0, "failed");
    // uncertain: the AGENT does not know: the lock stays, nothing is repeated, only a decision moves it.
    let (change, job, token, asset) = started(&w).await;
    let r = report(&job, &change, &asset, "uncertain", false);
    assert!(matches!(
        w.finish(&job, token, Outcome::Uncertain, Some(&r)).await,
        Reply::Ok { .. }
    ));
    let (state, code) = w.state(&change).await;
    assert_eq!(
        (state.as_str(), code.as_deref()),
        ("uncertain", Some("agent_uncertain"))
    );
    assert_eq!(w.job_state(&job).await.0, "uncertain");
    let (_, preview) = w.preview(&w.lab.operator, &asset, World::vlan()).await;
    let (status, _, body) = w.http(&w.lab.operator, "POST", "/changes", &[("Idempotency-Key", &key())], json!({"preview_id": preview["preview"]["id"], "digest": preview["preview"]["digest"], "reason": "again"})).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "asset_busy"),
        "an uncertain change blocks new ones until a decision"
    );
}

// ---------------------------------------------------------------------------------------------
// Leases, offline and uncertainty
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn without_offline_a_lease_without_a_start_means_nothing_was_written() {
    let Some(w) = World::with(short_lease(), |s| s).await else {
        return;
    };
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    w.deliver(&change, &job).await;
    tokio::time::sleep(LEASE_WAIT).await;
    // The lease is over and nobody started: it is NOT handed out again, however much time passes.
    assert!(
        w.poll().await.unwrap().iter().all(|o| o.job_id != job),
        "a change job is never dispatched twice"
    );
    changes::advance(&w.lab.env.db.runtime, w.org(), &change)
        .await
        .unwrap();
    let (state, code) = w.state(&change).await;
    assert_eq!(
        (state.as_str(), code.as_deref()),
        ("failed", Some("delivery_expired")),
        "the AGENT cannot write without the start the SERVER now refuses"
    );
    assert_eq!(
        w.job_state(&job).await,
        ("cancelled".to_owned(), Some("lease_expired".to_owned()))
    );
    // A start with the old token is refused now.
    assert!(!matches!(w.start(&job, 1).await, Reply::Ok { .. }));
}

#[tokio::test]
async fn an_offline_job_is_never_closed_by_a_lease_and_its_late_report_is_welcome() {
    let Some(w) = World::with(short_lease(), |s| s).await else {
        return;
    };
    let asset = w.asset().await;
    let org = w.org().to_owned();
    // A grant that ends in a few seconds bounds the window of the accepted change.
    let short = grant_change(
        &w.lab,
        &w.lab.operator.id,
        &w.grantor.id,
        GrantScope::Organization,
        60,
        6,
    )
    .await;
    let (change, digest) = w.request(&w.lab.operator, &asset, World::vlan()).await;
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, &org).await;
    let confirmed = changes::confirm(
        &mut tx,
        &org,
        &tarantula_server::authorization::Access {
            member: true,
            grant_id: Some(short.clone()),
        },
        &changes::Confirmation {
            change_id: &change,
            actor: &w.lab.operator.id,
            digest: tarantula_device_model::decode_sha256(&digest).unwrap(),
            reason: "offline",
            totp_used: false,
            offline_ok: true,
            grant_id: &short,
            now_unix: common::now() as i64,
        },
        changes_support::always,
    )
    .await
    .expect("confirm offline");
    tx.commit().await.unwrap();
    assert!(
        confirmed.authorized_until_unix <= common::now() as i64 + 7,
        "the window is the grant's end"
    );
    w.finish_collection(&asset, GOOD, &[("mode", json!("a"))])
        .await;
    let db = &w.lab.env.db.runtime;
    changes::advance(db, &org, &change).await.unwrap();
    let job = w.apply_job(&change).await.expect("prepared");
    let offer = w.deliver(&change, &job).await;
    // The AGENT goes offline and runs it WITHOUT a start. The lease ends, then the window.
    tokio::time::sleep(LEASE_WAIT).await;
    assert_eq!(
        changes::advance(db, &org, &change).await,
        Ok(changes::Advanced::Waiting),
        "a lease alone never closes it"
    );
    assert!(
        w.poll().await.unwrap().iter().all(|o| o.job_id != job),
        "and it is not dispatched again"
    );
    dispatch::sweep(db, 100).await.unwrap();
    assert_eq!(
        w.job_state(&job).await.0,
        "dispatched",
        "the generic supervisor leaves it alone"
    );
    tokio::time::sleep(Duration::from_millis(4_000)).await;
    // The window is over and no report came: maybe it ran. Uncertain, with the reason; the lock stays.
    assert!(matches!(
        changes::advance(db, &org, &change).await,
        Ok(changes::Advanced::Moved(_))
    ));
    let (state, code) = w.state(&change).await;
    assert_eq!(
        (state.as_str(), code.as_deref()),
        ("uncertain", Some("offline_no_report"))
    );
    assert_eq!(w.job_state(&job).await.0, "dispatched", "still not closed");
    // The AGENT is back: its report (same AGENT, same token) is the late report of the one execution it had.
    let r = report(&job, &change, &asset, "applied", true);
    assert!(matches!(
        w.finish(&job, offer.fencing_token, Outcome::Completed, Some(&r))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        (
            w.state(&change).await.0.as_str(),
            w.job_state(&job).await.0.as_str()
        ),
        ("verifying", "completed")
    );
    let (late,): (bool,) =
        sqlx::query_as("SELECT late_report_at IS NOT NULL FROM tarantula.changes WHERE id=$1")
            .bind(&change)
            .fetch_one(&mut *w.lab.env.owner().await)
            .await
            .unwrap();
    assert!(late);
    assert!(
        audit_actions(&w, "change.late_report").await.len() == 1,
        "the late report is audited"
    );
    // Nothing runs again: another report of the same job is only acknowledged.
    assert!(matches!(
        w.finish(&job, offer.fencing_token, Outcome::Completed, Some(&r))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        events_of(&w, &change)
            .await
            .iter()
            .filter(|(_, to, _)| to == "verifying")
            .count(),
        1
    );
}

#[tokio::test]
async fn an_offline_report_before_the_window_ends_goes_prepared_to_verifying_and_a_refusal_proves_nothing_was_written()
 {
    let Some(w) = World::with(short_lease(), |s| s).await else {
        return;
    };
    let org = w.org().to_owned();
    let asset = w.asset().await;
    let op = w.lab.operator.clone();
    let (change, digest) = w.request(&op, &asset, World::vlan()).await;
    w.confirm_core(&change, &digest, true)
        .await
        .expect("confirm offline");
    w.finish_collection(&asset, GOOD, &[("mode", json!("a"))])
        .await;
    changes::advance(&w.lab.env.db.runtime, &org, &change)
        .await
        .unwrap();
    let job = w.apply_job(&change).await.unwrap();
    let offer = w.deliver(&change, &job).await;
    // The report says it ran offline (no start was ever sent): prepared goes to verifying, with the evidence.
    let r = report(&job, &change, &asset, "applied", true);
    assert!(matches!(
        w.finish(&job, offer.fencing_token, Outcome::Completed, Some(&r))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change).await.0, "verifying");
    // A report that claims an offline write for a change that was NOT confirmed for it is refused (nothing is
    // believed): without `offline_ok` an applied report over a prepared change has no start behind it.
    let asset2 = w.asset().await;
    let (change2, job2) = w.prepared(&asset2, World::vlan()).await;
    let offer2 = w.deliver(&change2, &job2).await;
    let r2 = report(&job2, &change2, &asset2, "applied", true);
    assert_eq!(
        w.finish(&job2, offer2.fencing_token, Outcome::Completed, Some(&r2))
            .await,
        Reply::Rejected
    );
    assert_eq!(w.state(&change2).await.0, "prepared");
}

#[tokio::test]
async fn cancelling_a_delivered_change_needs_proof_that_nothing_was_written() {
    let Some(w) = World::with(short_lease(), |s| s).await else {
        return;
    };
    let (org, op) = (w.org().to_owned(), w.lab.operator.clone());
    let db = &w.lab.env.db.runtime;

    // requested: cancelled by whoever asked; by somebody without the grant or the right it is 403.
    let asset = w.asset().await;
    let (change, _) = w.request(&op, &asset, World::vlan()).await;
    let stranger = w
        .lab
        .env
        .person("chg-stranger", Some((&org, "operator")))
        .await;
    let uri = format!("/changes/{change}/cancel");
    let revision = format!("\"{}\"", w.row_version(&change).await);
    let (status, _, _) = w
        .http(
            &stranger,
            "POST",
            &uri,
            &[("If-Match", &revision)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = w
        .http(
            &w.lab.reader,
            "POST",
            &uri,
            &[("If-Match", &revision)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = w.http(&op, "POST", &uri, &[], Value::Null).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let (status, _, body) = w
        .http(&op, "POST", &uri, &[("If-Match", &revision)], Value::Null)
        .await;
    assert_eq!(
        (status, body["cancel"].as_str()),
        (StatusCode::OK, Some("done")),
        "{body}"
    );
    // A finished change is history.
    let revision = format!("\"{}\"", w.row_version(&change).await);
    let (status, _, body) = w
        .http(&op, "POST", &uri, &[("If-Match", &revision)], Value::Null)
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "change_closed")
    );

    // prepared, job never delivered: cancelled at once, the job with it.
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    let revision = format!("\"{}\"", w.row_version(&change).await);
    let (status, _, body) = w
        .http(
            &w.lab.admin,
            "POST",
            &format!("/changes/{change}/cancel"),
            &[("If-Match", &revision)],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, body["cancel"].as_str()),
        (StatusCode::OK, Some("done")),
        "change.manage may cancel somebody else's: {body}"
    );
    assert_eq!(
        (
            w.state(&change).await.0.as_str(),
            w.job_state(&job).await.0.as_str()
        ),
        ("cancelled", "cancelled")
    );

    // prepared, delivered, NO offline: the request is recorded and the AGENT is told; the proof is its refusal.
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    let offer = w.deliver(&change, &job).await;
    let revision = format!("\"{}\"", w.row_version(&change).await);
    let (status, _, body) = w
        .http(
            &op,
            "POST",
            &format!("/changes/{change}/cancel"),
            &[("If-Match", &revision)],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, body["cancel"].as_str(), body["state"].as_str()),
        (StatusCode::OK, Some("requested"), Some("prepared")),
        "{body}"
    );
    assert_eq!(
        w.start(&job, offer.fencing_token).await,
        Reply::CancelRequested,
        "the start the SERVER refuses is what keeps the AGENT from writing"
    );
    assert_eq!(
        w.state(&change).await.0,
        "prepared",
        "no proof yet: not cancelled"
    );
    let r = report(&job, &change, &asset, "refused", false);
    assert!(matches!(
        w.finish(&job, offer.fencing_token, Outcome::Failed, Some(&r))
            .await,
        Reply::Ok { .. }
    ));
    let (state, code) = w.state(&change).await;
    assert_eq!(
        (state.as_str(), code.as_deref()),
        ("cancelled", Some("refused"))
    );

    // The same, but the AGENT never answers and there is no offline: the lease ending is the proof.
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    w.deliver(&change, &job).await;
    let revision = format!("\"{}\"", w.row_version(&change).await);
    w.http(
        &op,
        "POST",
        &format!("/changes/{change}/cancel"),
        &[("If-Match", &revision)],
        Value::Null,
    )
    .await;
    tokio::time::sleep(LEASE_WAIT).await;
    changes::advance(db, &org, &change).await.unwrap();
    assert_eq!(
        w.state(&change).await,
        ("cancelled".to_owned(), Some("lease_expired".to_owned()))
    );
    assert_eq!(
        w.job_state(&job).await.1.as_deref(),
        Some("cancel_unanswered")
    );

    // WITH offline_ok the lease proves nothing: the request waits for a report, never "cancelled" without proof.
    let asset = w.asset().await;
    let (change, digest) = w.request(&op, &asset, World::vlan()).await;
    w.confirm_core(&change, &digest, true).await.unwrap();
    w.finish_collection(&asset, GOOD, &[("mode", json!("a"))])
        .await;
    changes::advance(db, &org, &change).await.unwrap();
    let job = w.apply_job(&change).await.unwrap();
    let offer = w.deliver(&change, &job).await;
    let revision = format!("\"{}\"", w.row_version(&change).await);
    let (_, _, body) = w
        .http(
            &op,
            "POST",
            &format!("/changes/{change}/cancel"),
            &[("If-Match", &revision)],
            Value::Null,
        )
        .await;
    assert_eq!(body["cancel"], "requested", "{body}");
    tokio::time::sleep(LEASE_WAIT).await;
    changes::advance(db, &org, &change).await.unwrap();
    assert_eq!(
        w.state(&change).await.0,
        "prepared",
        "an offline job delivered and cancelled is not closed by its lease"
    );
    let r = report(&job, &change, &asset, "refused", true);
    assert!(matches!(
        w.finish(&job, offer.fencing_token, Outcome::Failed, Some(&r))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        w.state(&change).await,
        ("cancelled".to_owned(), Some("refused".to_owned()))
    );

    // started or verifying: cancelling does not undo a write.
    let (change, job, token, asset) = started(&w).await;
    let revision = format!("\"{}\"", w.row_version(&change).await);
    let (status, _, body) = w
        .http(
            &op,
            "POST",
            &format!("/changes/{change}/cancel"),
            &[("If-Match", &revision)],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "change_in_progress"),
        "{body}"
    );
    let applied = report(&job, &change, &asset, "applied", false);
    w.finish(&job, token, Outcome::Completed, Some(&applied))
        .await;
    let revision = format!("\"{}\"", w.row_version(&change).await);
    let (status, _, body) = w
        .http(
            &op,
            "POST",
            &format!("/changes/{change}/cancel"),
            &[("If-Match", &revision)],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "change_in_progress"),
        "{body}"
    );
}

#[tokio::test]
async fn an_uncertain_change_leaves_that_state_only_by_a_person_or_the_late_report_of_its_agent() {
    let Some(w) = World::with(short_lease(), |s| s).await else {
        return;
    };
    let (org, db) = (w.org().to_owned(), &w.lab.env.db.runtime);
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    let offer = w.deliver(&change, &job).await;
    assert!(matches!(
        w.start(&job, offer.fencing_token).await,
        Reply::Ok { .. }
    ));
    // The holder vanishes: the lease ends. The generic supervisor leaves it; the change moves to uncertain.
    tokio::time::sleep(LEASE_WAIT).await;
    assert!(matches!(
        changes::advance(db, &org, &change).await,
        Ok(changes::Advanced::Moved(_))
    ));
    assert_eq!(
        w.state(&change).await,
        ("uncertain".to_owned(), Some("lease_expired".to_owned()))
    );
    assert_eq!(w.job_state(&job).await.0, "uncertain");
    assert!(
        w.poll().await.unwrap().iter().all(|o| o.job_id != job),
        "nothing is dispatched again"
    );

    // Nothing repeats it, by the API's own paths or by hand: a retry of the job, a start, a new change.
    let mut tx = w.lab.env.owner_as(&w.lab.admin.id).await;
    let retry = sqlx::query("UPDATE tarantula.jobs SET state='accepted',attempt=attempt+1,resolved_by=$2,resolution_note='again' WHERE id=$1").bind(&job).bind(&w.lab.admin.id).execute(&mut *tx).await;
    assert!(
        format!("{retry:?}").contains("never repeated"),
        "a person's retry is still refused for the job of a change: {retry:?}"
    );
    drop(tx);
    let mut tx = w.lab.env.owner().await;
    let again = sqlx::query("UPDATE tarantula.changes SET state='started' WHERE id=$1")
        .bind(&change)
        .execute(&mut *tx)
        .await;
    assert!(
        format!("{again:?}").contains("invalid change transition"),
        "{again:?}"
    );
    drop(tx);
    let (_, preview) = w.preview(&w.lab.operator, &asset, World::vlan()).await;
    let (status, _, body) = w.http(&w.lab.operator, "POST", "/changes", &[("Idempotency-Key", &key())], json!({"preview_id": preview["preview"]["id"], "digest": preview["preview"]["digest"], "reason": "again"})).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "asset_busy")
    );

    // Resolving is `change.manage` with a fresh code, a decision and a note; the operator cannot.
    let uri = format!("/changes/{change}/resolve");
    let revision = format!("\"{}\"", w.row_version(&change).await);
    let body = |code: Option<String>| {
        let mut body = json!({"decision": "completed", "note": "checked on the equipment"});
        if let Some(code) = code {
            body["totp_code"] = json!(code);
        }
        body
    };
    let (status, _, _) = w
        .http(
            &w.lab.operator,
            "POST",
            &uri,
            &[("If-Match", &revision)],
            body(Some(World::code(&w.lab.operator, 0))),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = w
        .http(
            &w.lab.admin,
            "POST",
            &uri,
            &[("If-Match", &revision)],
            body(None),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a decision about a write needs a fresh code"
    );
    let (status, _, bad) = w.http(&w.lab.admin, "POST", &uri, &[("If-Match", &revision)], json!({"decision": "retry", "note": "again", "totp_code": World::code(&w.lab.admin, 0)})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "there is no retry: {bad}");
    let (status, _, resolved) = w
        .http(
            &w.lab.admin,
            "POST",
            &uri,
            &[("If-Match", &revision)],
            body(Some(World::code(&w.lab.admin, 1))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{resolved}");
    assert_eq!(resolved["state"], "completed");
    let (by, note): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT resolved_by,resolution_note FROM tarantula.changes WHERE id=$1")
            .bind(&change)
            .fetch_one(&mut *w.lab.env.owner().await)
            .await
            .unwrap();
    assert_eq!(
        (by.as_deref(), note.as_deref()),
        (
            Some(w.lab.admin.id.as_str()),
            Some("checked on the equipment")
        )
    );
    assert_eq!(
        w.job_state(&job).await.0,
        "cancelled",
        "the decision closes the job: nothing runs again"
    );
    // The lock is free again (positive control for the busy answer above).
    let (_, preview) = w.preview(&w.lab.operator, &asset, World::vlan()).await;
    let (status, _, body) = w.http(&w.lab.operator, "POST", "/changes", &[("Idempotency-Key", &key())], json!({"preview_id": preview["preview"]["id"], "digest": preview["preview"]["digest"], "reason": "after"})).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    // Resolving a change that is not uncertain is refused.
    let revision = format!("\"{}\"", w.row_version(&change).await);
    let (status, _, body) = w
        .http(
            &w.grantor,
            "POST",
            &uri,
            &[("If-Match", &revision)],
            body_of(&w.grantor, 0),
        )
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "change_closed"),
        "{body}"
    );
    let _ = org;
}

fn body_of(who: &org_fixture::Person, steps: i64) -> Value {
    json!({"decision": "failed", "note": "second try", "totp_code": World::code(who, steps)})
}

#[tokio::test]
async fn the_late_report_of_the_agent_that_ran_it_ends_the_doubt_and_nobody_elses_does() {
    let Some(w) = World::with(short_lease(), |s| s).await else {
        return;
    };
    let (org, db) = (w.org().to_owned(), &w.lab.env.db.runtime);
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, World::vlan()).await;
    let offer = w.deliver(&change, &job).await;
    w.start(&job, offer.fencing_token).await;
    tokio::time::sleep(LEASE_WAIT).await;
    changes::advance(db, &org, &change).await.unwrap();
    assert_eq!(w.state(&change).await.0, "uncertain");
    let r = report(&job, &change, &asset, "applied", false);
    // Another AGENT of the organization, or an older token: refused; nothing moves.
    let other = w.lab.env.agent(&org).await;
    let session = dispatch::AgentSession {
        agent_id: &other,
        epoch: 1,
    };
    let by_other = dispatch::finish(
        db,
        &w.config,
        &session,
        &org,
        &job,
        offer.fencing_token,
        &dispatch::Finish {
            outcome: Outcome::Completed,
            code: "x",
            report: Some(&r),
        },
    )
    .await;
    assert_eq!(by_other, Reply::Stale);
    assert_eq!(
        w.finish(&job, offer.fencing_token + 1, Outcome::Completed, Some(&r))
            .await,
        Reply::Stale
    );
    assert_eq!(w.state(&change).await.0, "uncertain");
    // The AGENT of the execution: its report is welcome, audited, and goes to the verification.
    assert!(matches!(
        w.finish(&job, offer.fencing_token, Outcome::Completed, Some(&r))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        (
            w.state(&change).await.0.as_str(),
            w.job_state(&job).await.0.as_str()
        ),
        ("verifying", "completed")
    );
    assert_eq!(audit_actions(&w, "change.late_report").await.len(), 1);
    // A late report that says "rejected" for another uncertain change: failed (it did not run).
    let (change2, job2, token2, asset2) = started(&w).await;
    tokio::time::sleep(LEASE_WAIT).await;
    changes::advance(db, &org, &change2).await.unwrap();
    let r2 = report(&job2, &change2, &asset2, "rejected", false);
    assert!(matches!(
        w.finish(&job2, token2, Outcome::Failed, Some(&r2)).await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        w.state(&change2).await,
        ("failed".to_owned(), Some("rejected".to_owned()))
    );
}

#[tokio::test]
async fn a_snapshot_that_failed_or_a_base_that_changed_writes_nothing() {
    let Some(w) = World::new().await else { return };
    let (org, op, db) = (
        w.org().to_owned(),
        w.lab.operator.clone(),
        &w.lab.env.db.runtime,
    );
    // The snapshot collection fails: failed(snapshot_failed), no job for the AGENT.
    let asset = w.asset().await;
    let (change, digest) = w.request(&op, &asset, World::vlan()).await;
    let (status, _, body) = w
        .confirm(&op, &change, &digest, Some(World::code(&op, 0)))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        changes::advance(db, &org, &change).await,
        Ok(changes::Advanced::Waiting),
        "the snapshot has not run"
    );
    let offers = w.poll().await.unwrap();
    let snapshot = offers
        .iter()
        .find(|o| o.asset_id == asset)
        .expect("the snapshot");
    assert!(matches!(
        w.start(&snapshot.job_id, snapshot.fencing_token).await,
        Reply::Ok { .. }
    ));
    w.fail_job(&snapshot.job_id).await;
    changes::advance(db, &org, &change).await.unwrap();
    assert_eq!(
        w.state(&change).await,
        ("failed".to_owned(), Some("snapshot_failed".to_owned()))
    );
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.jobs WHERE asset_id=$1 AND kind='change.apply'",
            &[&asset]
        )
        .await,
        0
    );

    // The equipment is not the one that was previewed: precondition_changed, nothing written.
    let asset = w.asset().await;
    let (change, digest) = w.request(&op, &asset, World::vlan()).await;
    let (status, _, body) = w
        .confirm(&op, &change, &digest, Some(World::code(&op, 1)))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    w.finish_collection(
        &asset,
        &format!("{GOOD}hostname someone-else-changed-it\n"),
        &[("mode", json!("a"))],
    )
    .await;
    changes::advance(db, &org, &change).await.unwrap();
    assert_eq!(
        w.state(&change).await,
        ("failed".to_owned(), Some("precondition_changed".to_owned()))
    );
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.jobs WHERE asset_id=$1 AND kind='change.apply'",
            &[&asset]
        )
        .await,
        0
    );
}

#[tokio::test]
async fn isolation_between_organizations_in_every_route() {
    let Some(w) = World::new().await else { return };
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, World::vlan()).await;
    // Another organization's administrator, with its own grant, reaches nothing of this one.
    let stranger = &w.lab.other_admin;
    let ours = format!("/api/v1/organizations/{}", w.org());
    for (method, path) in [
        ("GET", format!("{ours}/changes/{change}")),
        ("GET", format!("{ours}/changes")),
        ("GET", format!("{ours}/change-cycle-blocks")),
        ("POST", format!("{ours}/changes/{change}/cancel")),
        ("POST", format!("{ours}/changes/{change}/resolve")),
        ("POST", format!("{ours}/changes/{change}/preview")),
        ("POST", format!("{ours}/changes/{change}/confirm")),
    ] {
        let (status, _, _) = org_fixture::call_on(
            &w.app,
            method,
            &path,
            Some(&stranger.token),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            json!({"digest": digest, "reason": "x", "decision": "failed", "note": "x"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    // The id of a change is not an oracle: under another organization's own path it is just not found.
    let theirs = w.lab.env.org("chg-theirs").await;
    let admin = w
        .lab
        .env
        .person(
            "chg-theirs-admin",
            Some((&theirs, "organization_administrator")),
        )
        .await;
    let (status, _, _) = org_fixture::call_on(
        &w.app,
        "GET",
        &format!("/api/v1/organizations/{theirs}/changes/{change}"),
        Some(&admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The AGENT of another organization is handed nothing of ours.
    let foreign = dispatch::poll(
        &w.lab.env.db.runtime,
        &w.config,
        &dispatch::AgentSession {
            agent_id: &w.lab.other_agent,
            epoch: 1,
        },
        w.org(),
        8,
    )
    .await;
    assert_eq!(foreign.map(|offers| offers.len()), Err(Reply::Refused));
    let _ = random_bytes(1);
}
