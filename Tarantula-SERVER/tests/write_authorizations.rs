//! 04-T7: the signed `WriteAuthorization`, the policy of writing offline and the revocation. What this proves against
//! the real database, the real API and the real dispatch of an AGENT (poll, start, finish):
//!
//! * the confirmation signs, in the window it accepted, what the AGENT verifies (the signature is checked here with the
//!   key and the domain label of the authorization, and a package signature over the same bytes is not enough); the
//!   dispatch needs nothing but that;
//! * offline writing is OFF by default; the ceiling of validity is the administrator's, at most seven days, and the
//!   database refuses what the policy refuses even to the owner of the schema; nothing is renewed or extended;
//! * cancelling the change (or revoking the AGENT) revokes what was never used; a suspension does not (DEC-071);
//! * the report must name the authorization that was issued; one that arrives after it expired or was revoked is
//!   registered and reopens nothing; one without trusted time after `valid_until` is `late_unverified`;
//! * the hash of the configuration is only inside the signed bytes.

mod changes_support;
mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::sync::Arc;

use axum::http::StatusCode;
use changes_support::World;
use collection_support::{hex, serve_asset};
use evaluation_support::GOOD;
use org_fixture::{Person, key, random_bytes};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use tarantula_contracts::{
    operation_package,
    write_authorization::{
        MAX_WRITE_AUTH_SECONDS, TRIGGER_DELIVERED_CHANGE, WriteAuthorizationBody, action_digest,
        signing_input,
    },
    write_authorization_codec,
};
use tarantula_server::{
    changes,
    credential_delivery::PackageSigner,
    dispatch::{self, DispatchConfig, Outcome, Reply},
    operation_package::key_id_of,
    write_authorizations::WriteSigner,
};

fn signer() -> Arc<WriteSigner> {
    Arc::new(WriteSigner::new(
        PackageSigner::from_seed(&[7; 32]).expect("seed"),
    ))
}

fn public_key() -> [u8; 32] {
    signer().public_key()
}

async fn signed() -> Option<World> {
    World::with(DispatchConfig::default(), |state| {
        state.with_write_signer(signer())
    })
    .await
}

/// The envelope the AGENT receives, verified the way the AGENT does: the signature over the exact bytes of the body
/// under the label of the authorization (and NOT under the label of the package).
fn verified(bytes: &[u8]) -> WriteAuthorizationBody {
    let (envelope, body) = write_authorization_codec::open(bytes).expect("an envelope");
    let public = public_key();
    let key = UnparsedPublicKey::new(&ED25519, &public);
    key.verify(&signing_input(&envelope.body), &envelope.signature)
        .expect("signed under the label of the authorization");
    assert!(
        key.verify(
            &operation_package::signing_input(&envelope.body),
            &envelope.signature
        )
        .is_err(),
        "a package signature over the same bytes is not an authorization"
    );
    assert_eq!(envelope.key_id, key_id_of(&public_key()).to_vec());
    body
}

async fn write_authorization(w: &World, change: &str) -> Option<Vec<u8>> {
    sqlx::query_scalar("SELECT write_authorization FROM tarantula.changes WHERE id=$1")
        .bind(change)
        .fetch_one(&mut *w.lab.env.owner().await)
        .await
        .expect("envelope")
}

/// (hex id, state, revoked code, offline_ok, issued, valid_until) of the authorization of a change.
async fn authorization_of(
    w: &World,
    change: &str,
) -> Option<(String, String, Option<String>, bool, i64, i64)> {
    sqlx::query_as("SELECT encode(id,'hex'),state,revoked_code,offline_ok,floor(extract(epoch FROM issued_at))::bigint,floor(extract(epoch FROM valid_until))::bigint FROM tarantula.write_authorizations WHERE change_id=$1")
        .bind(change)
        .fetch_optional(&mut *w.lab.env.owner().await)
        .await
        .expect("authorization")
}

async fn scalar_text(w: &World, sql: &'static str, binds: &[&str]) -> String {
    let mut query = sqlx::query_scalar::<_, String>(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    query
        .fetch_one(&mut *w.lab.env.owner().await)
        .await
        .expect("scalar")
}

fn vlan() -> Value {
    World::vlan()
}

async fn confirm_with(
    w: &World,
    who: &Person,
    change: &str,
    digest: &str,
    extra: Value,
) -> (StatusCode, Value) {
    let revision = w.row_version(change).await;
    let mut body = json!({"digest": digest, "reason": "suite confirm"});
    for (name, value) in extra.as_object().cloned().unwrap_or_default() {
        body[name] = value;
    }
    let (status, _, answer) = w
        .http(
            who,
            "POST",
            &format!("/changes/{change}/confirm"),
            &[
                ("Idempotency-Key", &key()),
                ("If-Match", &format!("\"{revision}\"")),
            ],
            body,
        )
        .await;
    (status, answer)
}

fn report_for(
    job: &str,
    change: &str,
    asset: &str,
    outcome: &str,
    offline: bool,
    authorization_id: &str,
    time_proof: &str,
) -> Vec<u8> {
    let (attempted, acked) = match outcome {
        "applied" => (2, 2),
        "partial" => (2, 1),
        "refused" => (0, 0),
        _ => (1, 0),
    };
    let mut body = json!({
        "v": 1, "job_id": job, "change_id": change, "attempt": 1,
        "authorization_id": authorization_id, "asset_id": asset, "outcome": outcome,
        "refusal_code": null, "steps_total": 1, "steps_applied": if outcome == "applied" { 1 } else { 0 },
        "commands_total": 2, "commands_attempted": attempted, "commands_acked": acked,
        "first_failed_index": null, "base_sha256": "b".repeat(64), "post_sha256": "c".repeat(64),
        "time_proof": time_proof, "started_at_unix": 1, "finished_at_unix": 2, "output": "", "offline": offline,
    });
    if outcome == "refused" {
        body["refusal_code"] = json!("expired");
    }
    let mut payload = b"TARANTULA_AGENT_CHANGE_RESULT_V1\n".to_vec();
    payload.extend_from_slice(body.to_string().as_bytes());
    payload
}

async fn handed_out(w: &World, job: &str) -> tarantula_server::dispatch::Assignment {
    w.poll()
        .await
        .expect("poll")
        .into_iter()
        .find(|offer| offer.job_id == job)
        .expect("the change job is handed out with the authorization the confirmation issued")
}

async fn reports_of(w: &World, change: &str) -> Vec<(String, String, bool)> {
    sqlx::query_as("SELECT outcome,state_at_arrival,late_unverified FROM tarantula.write_authorization_reports WHERE change_id=$1 ORDER BY received_at")
        .bind(change)
        .fetch_all(&mut *w.lab.env.owner().await)
        .await
        .expect("reports")
}

async fn audit_count(w: &World, action: &str) -> i64 {
    w.count(
        "SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action=$2",
        &[w.org(), action],
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// The authorization the confirmation issues
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_confirmation_signs_what_the_agent_verifies_and_the_dispatch_needs_nothing_more() {
    let Some(w) = signed().await else { return };
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, vlan()).await;
    let bytes = write_authorization(&w, &change)
        .await
        .expect("issued with the confirmation");
    let body = verified(&bytes);

    // Scope: this organization, AGENT, asset, change, model and exactly the commands the model renders.
    assert_eq!(body.organization_id, w.org());
    assert_eq!(body.agent_instance_id, w.lab.agent);
    assert_eq!(
        (
            body.asset_id.as_str(),
            body.change_id.as_str(),
            body.attempt
        ),
        (asset.as_str(), change.as_str(), 1)
    );
    assert_eq!(body.model_sha256, w.lab.model.to_vec());
    assert_eq!(
        body.action_digest,
        action_digest(&[vec!["vlan 10".to_owned(), "name voz".to_owned()]]).to_vec()
    );
    assert_eq!(body.trigger, TRIGGER_DELIVERED_CHANGE);
    assert_eq!(
        (
            body.origin.as_str(),
            body.authorized_by.as_str(),
            body.action_type.as_str()
        ),
        ("manual", w.lab.operator.id.as_str(), "manual")
    );
    assert!(!body.offline_ok && body.verify_read);
    assert_eq!(body.transport, "ssh");
    assert!(
        !body.telnet_org_enabled
            && !body.telnet_asset_enabled
            && body.approved_host_keys.is_empty()
    );
    // The window is the window that was accepted: never before it exists, never past what the change was accepted with.
    let accepted_until: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM authorized_until))::bigint FROM tarantula.changes WHERE id=$1")
        .bind(&change)
        .fetch_one(&mut *w.lab.env.owner().await)
        .await
        .unwrap();
    assert_eq!(body.valid_until, accepted_until);
    assert_eq!(body.not_before, body.issued_at);
    assert!(
        (1..=900).contains(&(body.valid_until - body.issued_at)),
        "online: 15 minutes"
    );
    assert!(body.valid_until - body.issued_at <= MAX_WRITE_AUTH_SECONDS);
    // The base is the hash of the configuration the preview was over.
    let base: Vec<u8> = sqlx::query_scalar("SELECT normalized_sha256 FROM tarantula.config_versions WHERE id=(SELECT preview_base_version_id FROM tarantula.changes WHERE id=$1)")
        .bind(&change)
        .fetch_one(&mut *w.lab.env.owner().await)
        .await
        .unwrap();
    assert_eq!(body.expected_base_sha256, base);
    // The row says what it is, and its id is the one the AGENT will report.
    let (id, state, code, offline, ..) = authorization_of(&w, &change).await.expect("a row");
    assert_eq!(
        (id.as_str(), state.as_str(), code, offline),
        (hex(&body.id).as_str(), "issued", None, false)
    );
    // The dispatch needs nothing else: the job leaves with exactly the issued envelope (and not once without it).
    let offer = handed_out(&w, &job).await;
    assert_eq!(offer.write_authorization, bytes);

    // The hash of the configuration and the digest of the commands are only in the signed bytes: found there
    // (control), nowhere else: not in a row, the audit trail, the outbox, the events nor any answer of the API.
    let (base_hex, digest_hex) = (hex(&base), hex(&body.action_digest));
    assert!(bytes.windows(32).any(|window| window == base.as_slice()));
    let (status, _, listed) = w
        .http(
            &w.lab.operator,
            "GET",
            "/write-authorizations",
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let mut everything = listed.to_string();
    for sql in [
        "SELECT COALESCE(string_agg(details::text,' '),'') FROM tarantula.audit_events WHERE organization_id=$1",
        "SELECT COALESCE(string_agg(payload::text,' '),'') FROM tarantula.outbox WHERE organization_id=$1",
        "SELECT COALESCE(string_agg(authorization_row::text,' '),'') FROM tarantula.write_authorizations authorization_row WHERE organization_id=$1",
        "SELECT COALESCE(string_agg(event::text,' '),'') FROM tarantula.change_events event WHERE organization_id=$1",
    ] {
        everything.push_str(&scalar_text(&w, sql, &[w.org()]).await);
    }
    assert!(!everything.contains(&base_hex) && !everything.contains(&digest_hex));
    assert!(
        format!("{everything} {base_hex}").contains(&base_hex),
        "the sweep finds what is planted"
    );
    assert_eq!(audit_count(&w, "write_authorization.issued").await, 1);
}

#[tokio::test]
async fn a_confirmation_that_cannot_be_authorized_accepts_nothing() {
    let Some(w) = signed().await else { return };
    // An asset no AGENT serves: no AGENT to name, so nothing is accepted (the change stays `requested`).
    let unserved = w.lab.env.asset_with_ip(w.org()).await;
    w.lab
        .collect(
            &unserved,
            GOOD,
            &[("mode", json!("a"))],
            evaluation_support::now() - 120,
        )
        .await;
    let (change, digest) = w.request(&w.lab.operator, &unserved, vlan()).await;
    let (status, body) = confirm_with(&w, &w.lab.operator, &change, &digest, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "asset_not_served");
    assert_eq!(w.state(&change).await.0, "requested");
    assert!(write_authorization(&w, &change).await.is_none());
    // Two AGENTs serve it: which one is authorized would be a guess.
    let second = w.lab.env.agent(w.org()).await;
    serve_asset(&w.lab.env, w.org(), &w.lab.agent, &unserved, &w.grantor.id).await;
    serve_asset(&w.lab.env, w.org(), &second, &unserved, &w.grantor.id).await;
    let (status, body) = confirm_with(&w, &w.lab.operator, &change, &digest, json!({})).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("asset_agent_ambiguous"))
    );
    assert_eq!(w.state(&change).await.0, "requested");
    // Control: with one AGENT serving it, the same change is accepted and authorized.
    let mut tx = w.lab.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_status_schedules SET status='revoked' WHERE agent_instance_id=$1 AND asset_id=$2")
        .bind(&second)
        .bind(&unserved)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (status, body) = confirm_with(&w, &w.lab.operator, &change, &digest, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(write_authorization(&w, &change).await.is_some());
}

#[tokio::test]
async fn without_a_signer_nothing_is_issued_and_the_job_is_never_handed_out() {
    let Some(w) = World::new().await else { return };
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, vlan()).await;
    assert!(write_authorization(&w, &change).await.is_none());
    assert!(authorization_of(&w, &change).await.is_none());
    assert!(
        w.poll()
            .await
            .unwrap()
            .iter()
            .all(|offer| offer.job_id != job)
    );
}

// ---------------------------------------------------------------------------------------------
// The policy and the ceilings
// ---------------------------------------------------------------------------------------------

async fn put_policy(
    w: &World,
    who: &Person,
    version: i64,
    body: Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    w.http(
        who,
        "PUT",
        "/write-policy",
        &[("If-Match", &format!("\"{version}\""))],
        body,
    )
    .await
}

/// DEC-139 (07-T19): the fresh proof of a sensitive operation follows the account's second factor. With it ON the code is
/// the only proof (the password alone is refused); with it OFF the CURRENT PASSWORD is (a valid code of the stored, inert
/// secret is refused, and so is no proof at all). A wrong password counts toward the same lock as a wrong code.
#[tokio::test]
async fn the_fresh_proof_is_the_code_while_the_factor_is_on_and_the_password_while_it_is_off() {
    let Some(w) = signed().await else { return };
    let admin = &w.lab.admin;
    let on = json!({"offline_write_enabled": true, "ceilings": {}});
    let with = |field: &str, value: Value| {
        let mut body = on.clone();
        body[field] = value;
        body
    };
    let written = || async {
        w.count(
            "SELECT count(*) FROM tarantula.write_policy WHERE organization_id=$1",
            &[w.org()],
        )
        .await
    };

    // ON: the password is not a proof, however right it is.
    let (status, _, body) = put_policy(
        &w,
        admin,
        1,
        with("current_password", json!(common::PASSWORD)),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(written().await, 0);

    // OFF: only the password.
    let mut tx = w.lab.env.owner().await;
    sqlx::query("UPDATE tarantula.users SET mfa_enabled=false WHERE id=$1")
        .bind(&admin.id)
        .execute(&mut *tx)
        .await
        .expect("turn the factor off");
    tx.commit().await.expect("commit");
    // An account that sent no password (nothing, or only a code) gets a clear 400 and counts nothing against the person.
    let throttled = || async {
        w.count(
            "SELECT count(*) FROM tarantula.login_throttles WHERE username=$1",
            &[&admin.username],
        )
        .await
    };
    for no_password in [on.clone(), with("totp_code", json!(World::code(admin, -1)))] {
        let (status, _, body) = put_policy(&w, admin, 1, no_password).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    assert_eq!(throttled().await, 0, "no password sent: no attempt counted");
    // A wrong password is refused (403) and counts toward the login throttle, like a wrong login (S1 of the review).
    let (status, _, body) = put_policy(
        &w,
        admin,
        1,
        with("current_password", json!("not the password at all")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "reauthentication_failed", "{body}");
    assert_eq!(
        throttled().await,
        1,
        "a wrong password counts toward the login throttle"
    );
    assert_eq!(
        written().await,
        0,
        "nothing was written by a refused request"
    );
    let (status, _, body) = put_policy(
        &w,
        admin,
        1,
        with("current_password", json!(common::PASSWORD)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["offline_write_enabled"], true);
    assert_eq!(audit_count(&w, "write_policy.updated").await, 1);
}

#[tokio::test]
async fn offline_writing_is_off_by_default_and_the_ceiling_is_the_administrators() {
    let Some(w) = signed().await else { return };
    let admin = &w.lab.admin;
    // The default: off, the provisional ceilings of DEC-130 #3, version 1.
    let (status, headers, body) = w
        .http(admin, "GET", "/write-policy", &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["etag"], "\"1\"");
    assert_eq!(body["offline_write_enabled"], false);
    assert_eq!(
        body["effective_ceilings"],
        json!({"manual": 14400, "restore": 14400, "remediation": 86400})
    );
    assert_eq!(body["max_ceiling_seconds"], 604_800);

    // Who may: the administrator of the organization; nobody else (a reader, an operator, a stranger, no session).
    let on = json!({"offline_write_enabled": true, "ceilings": {"manual": 1800}});
    for (who, expected) in [
        (&w.lab.reader, StatusCode::FORBIDDEN),
        (&w.lab.operator, StatusCode::FORBIDDEN),
        (&w.lab.other_admin, StatusCode::NOT_FOUND),
    ] {
        let (status, _, _) = put_policy(&w, who, 1, on.clone()).await;
        assert_eq!(status, expected);
        let (status, _, _) = w.http(who, "GET", "/write-policy", &[], Value::Null).await;
        assert_eq!(status, expected);
    }
    let (status, _, _) = org_fixture::call_on(
        &w.app,
        "GET",
        &format!("{}/write-policy", w.base()),
        None,
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The default refuses the offline confirmation (DEC-020) and the same change confirms online (control).
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, vlan()).await;
    let (status, body) = confirm_with(
        &w,
        &w.lab.operator,
        &change,
        &digest,
        json!({"allow_offline": true}),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("offline_write_not_enabled"))
    );
    assert_eq!(w.state(&change).await.0, "requested");

    // The ceilings: 15 minutes to 7 days, or 0, or the default; anything else is a 400 and writes nothing.
    for bad in [899, 604_801, -5] {
        let (status, _, body) = put_policy(
            &w,
            admin,
            1,
            json!({"offline_write_enabled": false, "ceilings": {"manual": bad}}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    // A stale or missing If-Match.
    let (status, _, _) = put_policy(
        &w,
        admin,
        7,
        json!({"offline_write_enabled": false, "ceilings": {}}),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    // Turning it ON needs a fresh code: none and a wrong one are refused, the right one is accepted.
    let (status, _, _) = put_policy(&w, admin, 1, on.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let mut with_wrong = on.clone();
    with_wrong["totp_code"] = json!("000000");
    let (status, _, _) = put_policy(&w, admin, 1, with_wrong).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.write_policy WHERE organization_id=$1",
            &[w.org()]
        )
        .await,
        0,
        "nothing was written by a refused request"
    );
    let mut with_code = on.clone();
    with_code["totp_code"] = json!(World::code(admin, -1));
    let (status, headers, body) = put_policy(&w, admin, 1, with_code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["etag"], "\"1\"");
    assert_eq!(body["offline_write_enabled"], true);
    assert_eq!(body["effective_ceilings"]["manual"], 1800);
    assert_eq!(
        audit_count(&w, "write_policy.updated").await,
        1,
        "audited, by field name"
    );

    // ON: the offline confirmation is accepted with the ceiling of the type: the window is exactly 30 minutes.
    let (status, body) = confirm_with(
        &w,
        &w.lab.operator,
        &change,
        &digest,
        json!({"allow_offline": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let issued = authorization_of(&w, &change).await.expect("issued");
    assert!(issued.3, "offline_ok");
    assert_eq!(issued.5 - issued.4, 1800);
    let body = verified(&write_authorization(&w, &change).await.unwrap());
    assert!(body.offline_ok);
    assert_eq!(body.valid_until - body.issued_at, 1800);

    // Lowering a ceiling shortens nothing already issued: only the next ones (here a type with no offline writing).
    let (status, _, body) = put_policy(
        &w,
        admin,
        1,
        json!({"offline_write_enabled": true, "ceilings": {"manual": 0}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["row_version"], 2);
    assert_eq!(authorization_of(&w, &change).await.unwrap().5, issued.5);
    let other = w.asset().await;
    let (change2, digest2) = w.request(&w.lab.operator, &other, vlan()).await;
    let (status, body) = confirm_with(
        &w,
        &w.lab.operator,
        &change2,
        &digest2,
        json!({"allow_offline": true}),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("offline_write_not_enabled")),
        "a ceiling of zero is no offline writing"
    );
    // Control: the same change confirms online, with the window of 15 minutes at most.
    let (status, body) = confirm_with(&w, &w.lab.operator, &change2, &digest2, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let online = authorization_of(&w, &change2).await.unwrap();
    assert!(!online.3 && (1..=900).contains(&(online.5 - online.4)));
    // A ceiling IN FORCE that grows, with offline writing on, needs a fresh code too (0 -> more is growth); nothing changes without it.
    let grow = json!({"offline_write_enabled": true, "ceilings": {"manual": 3600}});
    let (status, _, _) = put_policy(&w, admin, 2, grow.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, _, unchanged) = w
        .http(admin, "GET", "/write-policy", &[], Value::Null)
        .await;
    assert_eq!(unchanged["effective_ceilings"]["manual"], 0);
    let mut grow_code = grow.clone();
    grow_code["totp_code"] = json!(World::code(admin, 0));
    let (status, _, body) = put_policy(&w, admin, 2, grow_code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Control: lowering it again, or keeping it, needs none.
    let (status, _, body) = put_policy(
        &w,
        admin,
        3,
        json!({"offline_write_enabled": true, "ceilings": {"manual": 1800}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The default counts as what is in force: from a ceiling below the default back to "default" is growth.
    let (status, _, _) = put_policy(
        &w,
        admin,
        4,
        json!({"offline_write_enabled": true, "ceilings": {}}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // `ceilings` is required: a body without it never resets them.
    let (status, _, _) = put_policy(&w, admin, 4, json!({"offline_write_enabled": true})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, _, unchanged) = w
        .http(admin, "GET", "/write-policy", &[], Value::Null)
        .await;
    assert_eq!(unchanged["effective_ceilings"]["manual"], 1800);
    // Turning it OFF needs no code.
    let (status, _, body) = put_policy(
        &w,
        admin,
        4,
        json!({"offline_write_enabled": false, "ceilings": {"manual": 1800}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["offline_write_enabled"], false);
}

/// Tries an authorization for `change` by hand, as the owner of the schema; the transaction is dropped (rolled back)
/// either way. `Err` is the message the database gave.
async fn owner_inserts(
    w: &World,
    change: &str,
    offline: bool,
    issued_ago: i64,
    seconds: i64,
) -> Result<(), String> {
    let (asset, origin, by, action_type): (String, String, String, String) = sqlx::query_as(
        "SELECT asset_id,origin,authorized_by,action_type FROM tarantula.changes WHERE id=$1",
    )
    .bind(change)
    .fetch_one(&mut *w.lab.env.owner().await)
    .await
    .unwrap();
    let mut tx = w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.write_authorizations(id,organization_id,change_id,asset_id,agent_instance_id,origin,authorized_by,action_type,offline_ok,issued_at,not_before,valid_until) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,now()-make_interval(secs=>$10::double precision),now()-make_interval(secs=>$10::double precision),now()-make_interval(secs=>$10::double precision)+make_interval(secs=>$11::double precision))")
        .bind(random_bytes(16))
        .bind(w.org())
        .bind(change)
        .bind(asset)
        .bind(&w.lab.agent)
        .bind(origin)
        .bind(by)
        .bind(action_type)
        .bind(offline)
        .bind(issued_ago as f64)
        .bind(seconds as f64)
        .execute(&mut *tx)
        .await
        .map(|_| ())
        .map_err(|error| error.to_string())
}

#[tokio::test]
async fn the_database_refuses_what_the_policy_refuses_even_to_the_owner_of_the_schema() {
    let Some(w) = World::new().await else { return };
    // An online change, accepted with a window of 15 minutes (900 s from the confirmation).
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, vlan()).await;
    w.confirm_core(&change, &digest, false)
        .await
        .expect("confirm");
    // Online: 900 seconds is the window; 901 is above it; both are inside what was accepted (a minute ago it began).
    assert_eq!(
        owner_inserts(&w, &change, false, 60, 600).await,
        Ok(()),
        "control: inside the window"
    );
    let above = owner_inserts(&w, &change, false, 200, 901)
        .await
        .unwrap_err();
    assert!(above.contains("above_ceiling"), "{above}");
    // Past the window the change was accepted with.
    let past = owner_inserts(&w, &change, false, 0, 900).await.unwrap_err();
    assert!(past.contains("window"), "{past}");
    // Of another scope: the offline switch of the authorization is the change's.
    let scope = owner_inserts(&w, &change, true, 60, 600).await.unwrap_err();
    assert!(scope.contains("scope"), "{scope}");

    // Offline: the change was confirmed offline, but the organization never turned it on.
    let other = w.asset().await;
    let (offline, offline_digest) = w.request(&w.lab.operator, &other, vlan()).await;
    w.confirm_core(&offline, &offline_digest, true)
        .await
        .expect("confirm");
    let off = owner_inserts(&w, &offline, true, 60, 600)
        .await
        .unwrap_err();
    assert!(off.contains("offline_disabled"), "{off}");
    // Turned on, with a ceiling of 30 minutes: 30 minutes passes, a second more is above it.
    let mut tx = w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.write_policy(organization_id,offline_write_enabled,manual_ceiling_seconds) VALUES ($1,true,1800)")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        owner_inserts(&w, &offline, true, 60, 1800).await,
        Ok(()),
        "control: at the ceiling"
    );
    let over = owner_inserts(&w, &offline, true, 60, 1801)
        .await
        .unwrap_err();
    assert!(over.contains("above_ceiling"), "{over}");
    // A ceiling of zero, or one above seven days, is not a ceiling.
    for (set, ok) in [(0_i32, true), (604_801, false), (899, false)] {
        let mut tx = w.lab.env.owner().await;
        let result = sqlx::query("UPDATE tarantula.write_policy SET remediation_ceiling_seconds=$2 WHERE organization_id=$1")
            .bind(w.org())
            .bind(set)
            .execute(&mut *tx)
            .await;
        assert_eq!(result.is_ok(), ok, "remediation_ceiling_seconds={set}");
    }
    let mut tx = w.lab.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.write_policy SET manual_ceiling_seconds=0 WHERE organization_id=$1",
    )
    .bind(w.org())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let zero = owner_inserts(&w, &offline, true, 60, 600)
        .await
        .unwrap_err();
    assert!(zero.contains("offline_disabled"), "{zero}");
}

#[tokio::test]
async fn what_was_issued_is_never_rewritten_extended_or_issued_twice() {
    let Some(w) = signed().await else { return };
    let asset = w.asset().await;
    let (change, _job) = w.prepared(&asset, vlan()).await;
    let first = write_authorization(&w, &change).await.expect("issued");
    let (_, _, _, _, issued, valid_until) = authorization_of(&w, &change).await.unwrap();
    // A second issuance for the same change is refused (a renewal is a NEW change), with the same bytes and window.
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    let again = sqlx::query("SELECT tarantula.write_authorization_issue($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(w.org())
        .bind(&change)
        .bind(random_bytes(16))
        .bind(&w.lab.agent)
        .bind(issued)
        .bind(issued)
        .bind(valid_until + 600)
        .bind(b"other".as_slice())
        .execute(&mut *tx)
        .await
        .unwrap_err()
        .to_string();
    assert!(again.contains("already_issued"), "{again}");
    drop(tx);
    assert_eq!(write_authorization(&w, &change).await.unwrap(), first);
    assert_eq!(authorization_of(&w, &change).await.unwrap().5, valid_until);

    // A second authorization written by hand for the same change is the unique violation, with the first untouched.
    let duplicate = owner_inserts(&w, &change, false, 60, 600)
        .await
        .unwrap_err();
    assert!(duplicate.contains("duplicate key"), "{duplicate}");

    // Neither the owner changes it: the content, the state's way back, the history, the signed bytes.
    let mut refused = Vec::new();
    for sql in [
        "UPDATE tarantula.write_authorizations SET valid_until=valid_until+interval '1 hour' WHERE change_id=$1",
        "UPDATE tarantula.write_authorizations SET offline_ok=true WHERE change_id=$1",
        "DELETE FROM tarantula.write_authorizations WHERE change_id=$1",
        "TRUNCATE tarantula.write_authorizations CASCADE",
        "UPDATE tarantula.changes SET write_authorization=decode('00','hex') WHERE id=$1",
    ] {
        let mut tx = w.lab.env.owner().await;
        let mut query = sqlx::query(sql);
        if sql.contains("$1") {
            query = query.bind(&change);
        }
        refused.push((sql, query.execute(&mut *tx).await));
    }
    for (sql, result) in &refused {
        let error = result.as_ref().expect_err(sql).to_string();
        assert!(
            error.contains("never changes")
                || error.contains("is history")
                || error.contains("never rewritten")
                || error.contains("written once"),
            "{sql}: {error}"
        );
    }
    // The runtime reaches nothing of it by hand (no privilege: only the routines write).
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    let error = sqlx::query(
        "UPDATE tarantula.write_authorizations SET state='revoked',revoked_code='cancelled'",
    )
    .execute(&mut *tx)
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("permission denied"), "{error}");
}

// ---------------------------------------------------------------------------------------------
// Revocation
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn cancelling_the_change_revokes_what_was_never_used_and_the_agent_is_told_at_its_start() {
    let Some(w) = signed().await else { return };
    // (a) Not handed out yet: the change is cancelled with its job and the authorization is revoked, audited by name.
    let asset = w.asset().await;
    let (change, _) = w.prepared(&asset, vlan()).await;
    let (status, _, body) = w
        .http(
            &w.lab.operator,
            "POST",
            &format!("/changes/{change}/cancel"),
            &[("If-Match", &format!("\"{}\"", w.row_version(&change).await))],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(w.state(&change).await.0, "cancelled");
    let revoked = authorization_of(&w, &change).await.unwrap();
    assert_eq!(
        (revoked.1.as_str(), revoked.2.as_deref()),
        ("revoked", Some("cancelled"))
    );
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action='write_authorization.revoked' AND actor_user_id=$2",
            &[w.org(), &w.lab.operator.id]
        )
        .await,
        1
    );
    // Control: another change's authorization, never touched, stays issued.
    let spared_asset = w.asset().await;
    let (spared, _) = w.prepared(&spared_asset, vlan()).await;
    assert_eq!(authorization_of(&w, &spared).await.unwrap().1, "issued");

    // (b) Handed out: the administrator revokes it through the authorization; the cancellation is REQUESTED (nothing
    // proves nothing was written), the AGENT is refused its start, and the refusal it reports closes the change.
    let (change2, job2) = {
        let asset = w.asset().await;
        w.prepared(&asset, vlan()).await
    };
    let offer = handed_out(&w, &job2).await;
    let (id2, state2, _, _, _, _) = authorization_of(&w, &change2).await.unwrap();
    assert_eq!(state2, "issued");
    let version = sqlx::query_scalar::<_, i64>(
        "SELECT row_version FROM tarantula.write_authorizations WHERE change_id=$1",
    )
    .bind(&change2)
    .fetch_one(&mut *w.lab.env.owner().await)
    .await
    .unwrap();
    // Who may revoke: `change.manage` (the administrator) and no one else.
    let path = format!("/write-authorizations/{id2}/revoke");
    for (who, expected) in [
        (&w.lab.operator, StatusCode::FORBIDDEN),
        (&w.lab.reader, StatusCode::FORBIDDEN),
        (&w.lab.other_admin, StatusCode::NOT_FOUND),
    ] {
        let (status, _, _) = w
            .http(
                who,
                "POST",
                &path,
                &[("If-Match", &format!("\"{version}\""))],
                Value::Null,
            )
            .await;
        assert_eq!(status, expected);
    }
    let (status, _, _) = w.http(&w.lab.admin, "POST", &path, &[], Value::Null).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let (status, _, _) = w
        .http(
            &w.lab.admin,
            "POST",
            &path,
            &[("If-Match", "\"99\"")],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, _, _) = w
        .http(
            &w.lab.admin,
            "POST",
            &format!("/write-authorizations/{}/revoke", "0".repeat(32)),
            &[("If-Match", &format!("\"{version}\""))],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        authorization_of(&w, &change2).await.unwrap().1,
        "issued",
        "nothing happened so far"
    );
    let (status, _, body) = w
        .http(
            &w.lab.admin,
            "POST",
            &path,
            &[("If-Match", &format!("\"{version}\""))],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["state"].as_str(), body["cancel"].as_str()),
        (Some("revoked"), Some("requested"))
    );
    assert_eq!(
        w.state(&change2).await.0,
        "prepared",
        "cancelled only with proof that nothing was written"
    );
    assert!(matches!(
        w.start(&job2, offer.fencing_token).await,
        Reply::CancelRequested
    ));
    let refused = report_for(
        &job2,
        &change2,
        &w.lab_asset_of(&change2).await,
        "refused",
        false,
        &id2,
        "trusted",
    );
    assert!(matches!(
        w.finish(&job2, offer.fencing_token, Outcome::Failed, Some(&refused))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change2).await.0, "cancelled");
    assert_eq!(
        reports_of(&w, &change2).await,
        vec![("refused".to_owned(), "revoked".to_owned(), false)],
        "the report of a revoked authorization is registered and the final state is untouched"
    );
    // Revoking it again: it is history.
    let (status, _, body) = w
        .http(
            &w.lab.admin,
            "POST",
            &path,
            &[("If-Match", &format!("\"{}\"", version + 1))],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "authorization_final");
}

impl World {
    /// The asset of a change (a helper of this suite).
    async fn lab_asset_of(&self, change: &str) -> String {
        sqlx::query_scalar("SELECT asset_id FROM tarantula.changes WHERE id=$1")
            .bind(change)
            .fetch_one(&mut *self.lab.env.owner().await)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn an_agent_or_a_binding_that_is_revoked_revokes_what_it_never_used_but_a_suspension_does_not()
 {
    let Some(w) = signed().await else { return };
    let asset = w.asset().await;
    let (change, _) = w.prepared(&asset, vlan()).await;
    let other_asset = w.asset().await;
    let (other, _) = w.prepared(&other_asset, vlan()).await;
    // A suspended organization keeps what was accepted with its original authorization and validity (DEC-071).
    w.lab.env.set_org_status(w.org(), "suspended").await;
    assert_eq!(authorization_of(&w, &change).await.unwrap().1, "issued");
    w.lab.env.set_org_status(w.org(), "active").await;
    // The binding of the AGENT to the organization is revoked: what was issued to it and never used is revoked.
    let mut tx = w.lab.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1 AND organization_id=$2")
        .bind(&w.lab.agent)
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .expect("revoke the binding");
    tx.commit().await.unwrap();
    for id in [&change, &other] {
        let row = authorization_of(&w, id).await.unwrap();
        assert_eq!(
            (row.1.as_str(), row.2.as_deref()),
            ("revoked", Some("agent_revoked"))
        );
    }
}

// ---------------------------------------------------------------------------------------------
// The report against the authorization
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_report_must_name_the_authorization_that_was_issued() {
    let Some(w) = signed().await else { return };
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, vlan()).await;
    let offer = handed_out(&w, &job).await;
    assert!(matches!(
        w.start(&job, offer.fencing_token).await,
        Reply::Ok { .. }
    ));
    let (id, ..) = authorization_of(&w, &change).await.unwrap();

    // Started: what was written is not undone by revoking, so the authorization is not revoked either.
    let version = scalar_text(
        &w,
        "SELECT row_version::text FROM tarantula.write_authorizations WHERE change_id=$1",
        &[&change],
    )
    .await;
    let (status, _, body) = w
        .http(
            &w.lab.admin,
            "POST",
            &format!("/write-authorizations/{id}/revoke"),
            &[("If-Match", &format!("\"{version}\""))],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("change_in_progress"))
    );
    assert_eq!(authorization_of(&w, &change).await.unwrap().1, "issued");

    // Another authorization id (a replay of another change's, a guess): refused, nothing closes, nothing is recorded.
    for wrong in ["b".repeat(32), "0".repeat(32)] {
        let payload = report_for(&job, &change, &asset, "applied", false, &wrong, "trusted");
        assert!(matches!(
            w.finish(
                &job,
                offer.fencing_token,
                Outcome::Completed,
                Some(&payload)
            )
            .await,
            Reply::Rejected
        ));
    }
    assert_eq!(w.state(&change).await.0, "started");
    assert_eq!(w.job_state(&job).await.0, "running");
    assert!(reports_of(&w, &change).await.is_empty());
    assert_eq!(authorization_of(&w, &change).await.unwrap().1, "issued");

    // The right one: accepted, the authorization is used once; the repetition changes and registers nothing more.
    let payload = report_for(&job, &change, &asset, "applied", false, &id, "trusted");
    assert!(matches!(
        w.finish(
            &job,
            offer.fencing_token,
            Outcome::Completed,
            Some(&payload)
        )
        .await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change).await.0, "verifying");
    assert_eq!(authorization_of(&w, &change).await.unwrap().1, "used");
    assert_eq!(
        reports_of(&w, &change).await,
        vec![("applied".to_owned(), "issued".to_owned(), false)]
    );
    assert!(matches!(
        w.finish(
            &job,
            offer.fencing_token,
            Outcome::Completed,
            Some(&payload)
        )
        .await,
        Reply::Ok { .. }
    ));
    assert_eq!(reports_of(&w, &change).await.len(), 1);
    assert_eq!(
        audit_count(&w, "write_authorization.reconciled").await,
        0,
        "online: nothing to reconcile"
    );
    // A used authorization cannot be revoked afterwards: it is history.
    let (status, _, body) = w
        .http(
            &w.lab.admin,
            "POST",
            &format!("/write-authorizations/{id}/revoke"),
            &[("If-Match", &format!("\"{}\"", scalar_text(&w, "SELECT row_version::text FROM tarantula.write_authorizations WHERE change_id=$1", &[&change]).await))],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("authorization_final"))
    );

    // A refusal that could not verify an authorization names all zeros: accepted, recorded nowhere, and the
    // authorization that was never used is revoked with the change it belonged to.
    let asset2 = w.asset().await;
    let (change2, job2) = w.prepared(&asset2, vlan()).await;
    let offer2 = handed_out(&w, &job2).await;
    let (id2, ..) = authorization_of(&w, &change2).await.unwrap();
    let zeros = report_for(
        &job2,
        &change2,
        &asset2,
        "refused",
        false,
        &"0".repeat(32),
        "trusted",
    );
    assert!(matches!(
        w.finish(&job2, offer2.fencing_token, Outcome::Failed, Some(&zeros))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change2).await.0, "failed");
    assert!(reports_of(&w, &change2).await.is_empty());
    let row = authorization_of(&w, &change2).await.unwrap();
    assert_eq!(
        (row.0, row.1.as_str(), row.2.as_deref()),
        (id2, "revoked", Some("change_closed"))
    );
    // ...but zeros are only for a refusal: an `applied` with zeros is refused (control of the exception above).
    let asset3 = w.asset().await;
    let (change3, job3) = w.prepared(&asset3, vlan()).await;
    let offer3 = handed_out(&w, &job3).await;
    assert!(matches!(
        w.start(&job3, offer3.fencing_token).await,
        Reply::Ok { .. }
    ));
    let sneaky = report_for(
        &job3,
        &change3,
        &asset3,
        "applied",
        false,
        &"0".repeat(32),
        "trusted",
    );
    assert!(matches!(
        w.finish(
            &job3,
            offer3.fencing_token,
            Outcome::Completed,
            Some(&sneaky)
        )
        .await,
        Reply::Rejected
    ));
}

/// An authorization written by hand (the owner), already past its time, for a change that was confirmed OFFLINE with
/// the policy turned on: what an AGENT that kept working while out of reach would report on, much later.
async fn offline_change_with_an_expired_authorization(
    w: &World,
    valid_for_seconds: i64,
    issued_ago: i64,
) -> (String, String, String, String) {
    let mut tx = w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.write_policy(organization_id,offline_write_enabled) VALUES ($1,true) ON CONFLICT DO NOTHING")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, vlan()).await;
    w.confirm_core(&change, &digest, true)
        .await
        .expect("confirm offline");
    w.finish_collection(&asset, GOOD, &[("mode", json!("a"))])
        .await;
    changes::advance(&w.lab.env.db.runtime, w.org(), &change)
        .await
        .expect("advance");
    let job = w.apply_job(&change).await.expect("prepared");
    let (origin, by, action_type): (String, String, String) = sqlx::query_as(
        "SELECT origin,authorized_by,action_type FROM tarantula.changes WHERE id=$1",
    )
    .bind(&change)
    .fetch_one(&mut *w.lab.env.owner().await)
    .await
    .unwrap();
    let id = random_bytes(16);
    let mut tx = w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.write_authorizations(id,organization_id,change_id,asset_id,agent_instance_id,origin,authorized_by,action_type,offline_ok,issued_at,not_before,valid_until) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,true,now()-make_interval(secs=>$9::double precision),now()-make_interval(secs=>$9::double precision),now()-make_interval(secs=>$9::double precision)+make_interval(secs=>$10::double precision))")
        .bind(&id)
        .bind(w.org())
        .bind(&change)
        .bind(&asset)
        .bind(&w.lab.agent)
        .bind(origin)
        .bind(by)
        .bind(action_type)
        .bind(issued_ago as f64)
        .bind(valid_for_seconds as f64)
        .execute(&mut *tx)
        .await
        .expect("an authorization by hand");
    tx.commit().await.unwrap();
    (change, job, asset, hex(&id))
}

#[tokio::test]
async fn a_report_after_the_authorization_expired_is_registered_and_reopens_nothing() {
    let Some(w) = World::new().await else { return };
    // Expired an hour ago (issued two hours ago for one): the AGENT worked offline and reports now, WITHOUT trusted time.
    let (change, job, asset, id) =
        offline_change_with_an_expired_authorization(&w, 3600, 7200).await;
    let offer = w.deliver(&change, &job).await;
    let payload = report_for(&job, &change, &asset, "applied", true, &id, "untrusted");
    assert!(matches!(
        w.finish(
            &job,
            offer.fencing_token,
            Outcome::Completed,
            Some(&payload)
        )
        .await,
        Reply::Ok { .. }
    ));
    // Accepted (what was done is not undone): the change goes on, the report is on record as `late_unverified`, and
    // the authorization is NOT marked used: expired stays expired.
    assert_eq!(w.state(&change).await.0, "verifying");
    assert_eq!(
        reports_of(&w, &change).await,
        vec![("applied".to_owned(), "expired".to_owned(), true)]
    );
    assert_eq!(authorization_of(&w, &change).await.unwrap().1, "issued");
    assert_eq!(
        audit_count(&w, "write_authorization.late_unverified").await,
        1
    );
    assert_eq!(
        w.count(
            "SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND event_type='write_authorization.late_unverified' AND aggregate_id=$2",
            &[w.org(), &change]
        )
        .await,
        1,
        "announced for the alert"
    );
    assert_eq!(audit_count(&w, "write_authorization.reconciled").await, 0);

    // Control, the same lateness WITH trusted time: registered, reconciled, not `late_unverified`.
    let (change2, job2, asset2, id2) =
        offline_change_with_an_expired_authorization(&w, 3600, 7200).await;
    let offer2 = w.deliver(&change2, &job2).await;
    let trusted = report_for(&job2, &change2, &asset2, "applied", true, &id2, "trusted");
    assert!(matches!(
        w.finish(
            &job2,
            offer2.fencing_token,
            Outcome::Completed,
            Some(&trusted)
        )
        .await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        reports_of(&w, &change2).await,
        vec![("applied".to_owned(), "expired".to_owned(), false)]
    );
    assert_eq!(
        audit_count(&w, "write_authorization.late_unverified").await,
        1,
        "still only the first"
    );
    assert_eq!(audit_count(&w, "write_authorization.reconciled").await, 1);

    // Control, the authorization is still valid: the untrusted time is no lateness, and the authorization is used.
    let (change3, job3, asset3, id3) =
        offline_change_with_an_expired_authorization(&w, 3600, 60).await;
    let offer3 = w.deliver(&change3, &job3).await;
    let inside = report_for(&job3, &change3, &asset3, "applied", true, &id3, "untrusted");
    assert!(matches!(
        w.finish(
            &job3,
            offer3.fencing_token,
            Outcome::Completed,
            Some(&inside)
        )
        .await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        reports_of(&w, &change3).await,
        vec![("applied".to_owned(), "issued".to_owned(), false)]
    );
    assert_eq!(authorization_of(&w, &change3).await.unwrap().1, "used");
    assert_eq!(
        audit_count(&w, "write_authorization.late_unverified").await,
        1
    );

    // A refusal is not lateness at all (nothing was written): no flag even without trusted time after expiry.
    let (change4, job4, asset4, id4) =
        offline_change_with_an_expired_authorization(&w, 3600, 7200).await;
    let offer4 = w.deliver(&change4, &job4).await;
    let refusal = report_for(&job4, &change4, &asset4, "refused", true, &id4, "untrusted");
    assert!(matches!(
        w.finish(&job4, offer4.fencing_token, Outcome::Failed, Some(&refusal))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(
        reports_of(&w, &change4).await,
        vec![("refused".to_owned(), "expired".to_owned(), false)]
    );
    assert_eq!(
        audit_count(&w, "write_authorization.late_unverified").await,
        1
    );
}

/// The report routine called by hand in the SYSTEM context (organization only, no person), as the dispatch does.
async fn report_routine(
    w: &World,
    change: &str,
    authorization: &[u8],
    agent: &[u8],
    outcome: &str,
) -> Result<String, String> {
    let mut tx = w.lab.env.db.runtime.begin().await.expect("transaction");
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .expect("context");
    sqlx::query_scalar(
        "SELECT tarantula.write_authorization_report($1,$2,$3,$4,$5,false,'trusted')",
    )
    .bind(w.org())
    .bind(change)
    .bind(authorization)
    .bind(agent)
    .bind(outcome)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| error.to_string())
}

#[tokio::test]
async fn a_change_job_goes_only_to_the_agent_its_authorization_names_and_only_while_it_is_issued() {
    let Some(w) = signed().await else { return };
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, vlan()).await;
    let (status, body) = confirm_with(&w, &w.lab.operator, &change, &digest, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    w.finish_collection(&asset, GOOD, &[("mode", json!("a"))])
        .await;
    // Between the confirmation and the preparation the asset moves to another AGENT of the organization.
    let second = w.lab.env.agent(w.org()).await;
    serve_asset(&w.lab.env, w.org(), &second, &asset, &w.grantor.id).await;
    let mut tx = w.lab.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_status_schedules SET status='revoked' WHERE agent_instance_id=$1 AND asset_id=$2")
        .bind(&w.lab.agent)
        .bind(&asset)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    changes::advance(&w.lab.env.db.runtime, w.org(), &change)
        .await
        .expect("advance");
    let job = w.apply_job(&change).await.expect("prepared");
    // The AGENT that serves it now is not the one the authorization names: it is handed nothing, and nobody is.
    let session = dispatch::AgentSession {
        agent_id: &second,
        epoch: 1,
    };
    let offers = dispatch::poll(&w.lab.env.db.runtime, &w.config, &session, w.org(), 8)
        .await
        .expect("poll");
    assert!(offers.iter().all(|offer| offer.job_id != job), "{offers:?}");
    assert_eq!(w.job_state(&job).await.0, "accepted");
    // Control: the named AGENT, serving the asset again, is handed it (with the envelope that names it).
    serve_asset(&w.lab.env, w.org(), &w.lab.agent, &asset, &w.grantor.id).await;
    let offer = handed_out(&w, &job).await;

    // A revocation that does not go through the cancellation of the change reaches the AGENT at its start.
    let mut tx = w.lab.env.owner().await;
    sqlx::query("UPDATE tarantula.write_authorizations SET state='revoked',revoked_code='agent_revoked' WHERE change_id=$1")
        .bind(&change)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        w.start(&job, offer.fencing_token).await,
        Reply::CancelRequested
    ));
    assert_eq!(w.state(&change).await.0, "prepared");
    // ...and the database refuses the start by hand without an issued authorization.
    let mut tx = w.lab.env.owner().await;
    let error = sqlx::query("UPDATE tarantula.changes SET state='started' WHERE id=$1")
        .bind(&change)
        .execute(&mut *tx)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("a start needs an issued authorization"),
        "{error}"
    );
    // The refusal the AGENT reports closes it.
    let (id, ..) = authorization_of(&w, &change).await.unwrap();
    let refused = report_for(&job, &change, &asset, "refused", false, &id, "trusted");
    assert!(matches!(
        w.finish(&job, offer.fencing_token, Outcome::Failed, Some(&refused))
            .await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change).await.0, "failed");

    // Control: with the authorization issued to the AGENT that starts, the start is accepted.
    let asset2 = w.asset().await;
    let (change2, job2) = w.prepared(&asset2, vlan()).await;
    let offer2 = handed_out(&w, &job2).await;
    assert!(matches!(
        w.start(&job2, offer2.fencing_token).await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change2).await.0, "started");
}

/// 04-T7 N6 (resolves the "surviving mutation" of the review): `mark_started` refuses a start whose authorization is
/// not issued in the name of the AGENT, and the DATABASE refuses it by itself too (trigger
/// `changes_started_needs_authorization`, 0251), for every state that is not `issued`. So the clause of the Rust
/// code has no case the database lets through for a revoked or used authorization (and the other AGENT is stopped
/// earlier, by the lease: only the named AGENT is ever handed the job). Control: the same change with the
/// authorization issued starts.
#[tokio::test]
async fn the_database_alone_refuses_a_start_for_every_authorization_that_is_not_issued() {
    let Some(w) = signed().await else { return };
    for (state, code) in [("revoked", Some("agent_revoked")), ("used", None)] {
        let asset = w.asset().await;
        let (change, job) = w.prepared(&asset, vlan()).await;
        let offer = handed_out(&w, &job).await;
        let mut tx = w.lab.env.owner().await;
        sqlx::query("UPDATE tarantula.write_authorizations SET state=$2, revoked_at=CASE WHEN $3::text IS NULL THEN NULL ELSE now() END, revoked_code=$3 WHERE change_id=$1")
            .bind(&change)
            .bind(state)
            .bind(code)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        // The database, without a line of the SERVER's code in between (the owner of the schema, as a bug would be).
        let mut tx = w.lab.env.owner().await;
        let error = sqlx::query("UPDATE tarantula.changes SET state='started' WHERE id=$1")
            .bind(&change)
            .execute(&mut *tx)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("a start needs an issued authorization"),
            "{state}: {error}"
        );
        drop(tx);
        // Through the SERVER the same refusal is the cancellation the AGENT understands, and nothing moved.
        assert!(
            matches!(
                w.start(&job, offer.fencing_token).await,
                Reply::CancelRequested
            ),
            "{state}"
        );
        assert_eq!(w.state(&change).await.0, "prepared", "{state}");
    }
    // Control: with the authorization issued the same path starts.
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, vlan()).await;
    let offer = handed_out(&w, &job).await;
    assert!(matches!(
        w.start(&job, offer.fencing_token).await,
        Reply::Ok { .. }
    ));
    assert_eq!(w.state(&change).await.0, "started");
}

#[tokio::test]
async fn the_report_routine_is_the_systems_and_checks_the_agent_and_that_something_was_issued() {
    let Some(w) = signed().await else { return };
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, vlan()).await;
    let (id, ..) = authorization_of(&w, &change).await.unwrap();
    let id_bytes: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&id[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    // Only the AGENT the authorization names (the dispatch cannot hand it to another, the routine does not trust that).
    let second = w.lab.env.agent(w.org()).await;
    assert_eq!(
        report_routine(&w, &change, &id_bytes, &second, "applied").await,
        Ok("mismatch".to_owned())
    );
    // A session with a person in it is not an AGENT's.
    let mut tx = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    let error = sqlx::query_scalar::<_, String>(
        "SELECT tarantula.write_authorization_report($1,$2,$3,$4,'applied',false,'trusted')",
    )
    .bind(w.org())
    .bind(&change)
    .bind(&id_bytes)
    .bind(&w.lab.agent)
    .fetch_one(&mut *tx)
    .await
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("not made in the session of a person"),
        "{error}"
    );
    drop(tx);
    // Control: the named AGENT, in the system context, is recorded.
    assert_eq!(
        report_routine(&w, &change, &id_bytes, &w.lab.agent, "applied").await,
        Ok("recorded".to_owned())
    );
    let _ = job;

    // A change with NO authorization on record: work reported against it is refused; a refusal (no effect) is taken.
    let bare = World::new().await.expect("a world without a signer");
    let asset3 = bare.asset().await;
    let (change3, digest3) = bare.request(&bare.lab.operator, &asset3, vlan()).await;
    bare.confirm_core(&change3, &digest3, false)
        .await
        .expect("confirm");
    assert_eq!(
        report_routine(&bare, &change3, &[0; 16], &bare.lab.agent, "applied").await,
        Ok("mismatch".to_owned()),
        "work without an authorization on record"
    );
    assert_eq!(
        report_routine(&bare, &change3, &[0; 16], &bare.lab.agent, "refused").await,
        Ok("none".to_owned()),
        "control: a refusal without effect is taken"
    );
}

#[tokio::test]
async fn only_the_person_who_confirmed_issues_the_authorization() {
    let Some(w) = World::new().await else { return };
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, vlan()).await;
    w.confirm_core(&change, &digest, false)
        .await
        .expect("confirm");
    // The administrator of the organization is not the person who confirmed.
    let other = issue_as(&w, &w.lab.admin, &change, w.lab.agent.clone())
        .await
        .unwrap_err();
    assert!(other.contains("write_authorization: scope"), "{other}");
    issue_as(&w, &w.lab.operator, &change, w.lab.agent.clone())
        .await
        .expect("control: whoever confirmed");
}

#[tokio::test]
async fn turning_offline_writing_off_revokes_what_was_not_delivered_and_stops_the_dispatch() {
    let Some(w) = signed().await else { return };
    let admin = &w.lab.admin;
    // The organization turns offline writing on.
    let (status, _, body) = put_policy(
        &w,
        admin,
        1,
        json!({"offline_write_enabled": true, "ceilings": {}, "totp_code": World::code(admin, -1)}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Three changes: A offline and DELIVERED, B offline and not delivered, C online and not delivered. (Every collection
    // of a snapshot polls, which would hand out a job that already exists: B and C are advanced last, together.)
    let confirmed = |offline: bool| {
        let w = &w;
        async move {
            let asset = w.asset().await;
            let (change, digest) = w.request(&w.lab.operator, &asset, vlan()).await;
            let extra = if offline {
                json!({"allow_offline": true})
            } else {
                json!({})
            };
            let (status, body) = confirm_with(w, &w.lab.operator, &change, &digest, extra).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            w.finish_collection(&asset, GOOD, &[("mode", json!("a"))])
                .await;
            change
        }
    };
    let advance = |change: String| {
        let w = &w;
        async move {
            changes::advance(&w.lab.env.db.runtime, w.org(), &change)
                .await
                .expect("advance");
            let job = w.apply_job(&change).await.expect("prepared");
            (change, job)
        }
    };
    let (a, job_a) = advance(confirmed(true).await).await;
    let offer_a = handed_out(&w, &job_a).await;
    let b_change = confirmed(true).await;
    let c_change = confirmed(false).await;
    let (b, job_b) = advance(b_change).await;
    let (c, job_c) = advance(c_change).await;
    assert_eq!(authorization_of(&w, &b).await.unwrap().1, "issued");
    // Off: no code needed. What no AGENT holds yet and is offline is revoked, with the reason; the rest is untouched.
    let (status, _, body) = put_policy(
        &w,
        admin,
        1,
        json!({"offline_write_enabled": false, "ceilings": {}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let revoked = authorization_of(&w, &b).await.unwrap();
    assert_eq!(
        (revoked.1.as_str(), revoked.2.as_deref()),
        ("revoked", Some("offline_disabled"))
    );
    assert_eq!(
        authorization_of(&w, &a).await.unwrap().1,
        "issued",
        "what an AGENT already holds is limited by its validity only"
    );
    assert_eq!(
        authorization_of(&w, &c).await.unwrap().1,
        "issued",
        "an online one is not touched"
    );
    // The dispatch hands out C (control) and not B; A's AGENT may still start (it holds the envelope).
    let offers = w.poll().await.expect("poll");
    assert!(offers.iter().any(|offer| offer.job_id == job_c));
    assert!(offers.iter().all(|offer| offer.job_id != job_b));
    assert!(matches!(
        w.start(&job_a, offer_a.fencing_token).await,
        Reply::Ok { .. }
    ));
}

#[tokio::test]
async fn the_dispatch_alone_does_not_hand_out_an_offline_change_while_the_policy_is_off() {
    let Some(w) = signed().await else { return };
    let mut tx = w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.write_policy(organization_id,offline_write_enabled) VALUES ($1,true)")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, vlan()).await;
    let (status, body) = confirm_with(
        &w,
        &w.lab.operator,
        &change,
        &digest,
        json!({"allow_offline": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    w.finish_collection(&asset, GOOD, &[("mode", json!("a"))])
        .await;
    changes::advance(&w.lab.env.db.runtime, w.org(), &change)
        .await
        .expect("advance");
    let job = w.apply_job(&change).await.expect("prepared");
    // The policy goes off WITHOUT the revocation (the trigger is off in this transaction): the dispatch is the other layer.
    let mut tx = w.lab.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.write_policy DISABLE TRIGGER write_policy_switched_off")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE tarantula.write_policy SET offline_write_enabled=false WHERE organization_id=$1",
    )
    .bind(w.org())
    .execute(&mut *tx)
    .await
    .unwrap();
    assert!(
        !w.poll_in(&mut tx, &job).await,
        "an offline change is not handed out while the organization keeps offline writing off"
    );
    // Control: with the policy on again the same job is handed out.
    sqlx::query(
        "UPDATE tarantula.write_policy SET offline_write_enabled=true WHERE organization_id=$1",
    )
    .bind(w.org())
    .execute(&mut *tx)
    .await
    .unwrap();
    assert!(w.poll_in(&mut tx, &job).await);
    tx.rollback().await.unwrap();
}

impl World {
    /// Whether `dispatch_candidates` lists `job` for the lab's AGENT, inside a transaction that sees the owner's edits.
    async fn poll_in(
        &self,
        tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
        job: &str,
    ) -> bool {
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(self.org())
            .execute(&mut **tx)
            .await
            .unwrap();
        let rows: Vec<String> =
            sqlx::query_scalar("SELECT job_id FROM tarantula.dispatch_candidates($1,1,$2,16)")
                .bind(&self.lab.agent)
                .bind(self.org())
                .fetch_all(&mut **tx)
                .await
                .unwrap();
        rows.iter().any(|candidate| candidate == job)
    }
}

#[tokio::test]
async fn a_suspended_organization_fails_closed_end_to_end() {
    let Some(w) = signed().await else { return };
    let asset = w.asset().await;
    let (change, job) = w.prepared(&asset, vlan()).await;
    w.lab.env.set_org_status(w.org(), "suspended").await;
    // Not handed out (DEC-071 does not cover writing to equipment), and the authorization is not revoked by it.
    let offers = w.poll().await;
    assert!(
        offers.map_or(true, |offers| offers
            .iter()
            .all(|offer| offer.job_id != job)),
        "a suspended organization is handed no write"
    );
    assert_eq!(w.job_state(&job).await.0, "accepted");
    assert_eq!(authorization_of(&w, &change).await.unwrap().1, "issued");
    // Control: active again, the same job is handed out.
    w.lab.env.set_org_status(w.org(), "active").await;
    handed_out(&w, &job).await;
}

#[tokio::test]
async fn the_first_write_policy_of_two_writers_is_a_412_not_a_503() {
    let Some(w) = signed().await else { return };
    // Another writer inserted the first row and has not committed: the PUT waits on it and finds the row.
    let mut tx = w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.write_policy(organization_id,offline_write_enabled) VALUES ($1,false)")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .unwrap();
    let app = w.app.clone();
    let (token, org) = (w.lab.admin.token.clone(), w.org().to_owned());
    let put = tokio::spawn(async move {
        org_fixture::call_on(
            &app,
            "PUT",
            &format!("/api/v1/organizations/{org}/write-policy"),
            Some(&token),
            &[("If-Match", "\"1\"")],
            json!({"offline_write_enabled": false, "ceilings": {}}),
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!put.is_finished(), "the second writer waits for the first");
    tx.commit().await.unwrap();
    let (status, _, body) = put.await.unwrap();
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
}

#[tokio::test]
async fn a_switch_off_that_races_an_issuance_waits_for_it_and_revokes_what_it_issued() {
    let Some(w) = World::new().await else { return };
    let mut tx = w.lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.write_policy(organization_id,offline_write_enabled) VALUES ($1,true)")
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, vlan()).await;
    w.confirm_core(&change, &digest, true)
        .await
        .expect("confirm offline");
    let (issued, until): (i64, i64) = sqlx::query_as("SELECT floor(extract(epoch FROM authorized_at))::bigint,floor(extract(epoch FROM authorized_until))::bigint FROM tarantula.changes WHERE id=$1")
        .bind(&change)
        .fetch_one(&mut *w.lab.env.owner().await)
        .await
        .unwrap();
    // The issuance (not yet committed) holds the policy row...
    let mut issuing = w.lab.env.runtime_tx(&w.lab.operator, false, w.org()).await;
    sqlx::query("SELECT tarantula.write_authorization_issue($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(w.org())
        .bind(&change)
        .bind(random_bytes(16))
        .bind(&w.lab.agent)
        .bind(issued)
        .bind(issued)
        .bind(until)
        .bind(b"envelope".as_slice())
        .execute(&mut *issuing)
        .await
        .expect("issue");
    // ...so a concurrent switch-off waits for it, instead of finishing before the commit and missing the new row.
    let db = w.lab.env.db.migration.clone();
    let org = w.org().to_owned();
    let off = tokio::spawn(async move {
        let mut tx = db.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE tarantula.write_policy SET offline_write_enabled=false WHERE organization_id=$1")
            .bind(&org)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!off.is_finished(), "the switch-off waits for the issuance");
    issuing.commit().await.unwrap();
    off.await.unwrap();
    let row = authorization_of(&w, &change).await.expect("issued");
    assert_eq!(
        (row.1.as_str(), row.2.as_deref()),
        ("revoked", Some("offline_disabled"))
    );
}

/// The routine of the issuance called by hand (a transaction that is rolled back), for the AGENT given.
async fn issue_by_hand(w: &World, change: &str, agent: Vec<u8>) -> Result<(), String> {
    issue_as(w, &w.lab.operator, change, agent).await
}

/// The same, as `who`.
async fn issue_as(w: &World, who: &Person, change: &str, agent: Vec<u8>) -> Result<(), String> {
    let mut tx = w.lab.env.runtime_tx(who, false, w.org()).await;
    let now = common::now() as i64;
    sqlx::query("SELECT tarantula.write_authorization_issue($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(w.org())
        .bind(change)
        .bind(random_bytes(16))
        .bind(agent)
        .bind(now)
        .bind(now)
        .bind(now + 600)
        .bind(b"envelope".as_slice())
        .execute(&mut *tx)
        .await
        .map(|_| ())
        .map_err(|error| error.to_string())
}

#[tokio::test]
async fn an_authorization_is_not_issued_to_an_agent_that_is_no_longer_active() {
    let Some(w) = World::new().await else { return };
    let asset = w.asset().await;
    let (change, digest) = w.request(&w.lab.operator, &asset, vlan()).await;
    w.confirm_core(&change, &digest, false)
        .await
        .expect("confirm");
    // An AGENT that does not exist, or whose binding was revoked, gets nothing; the active one does (control).
    issue_by_hand(&w, &change, w.lab.agent.clone())
        .await
        .expect("control: the active AGENT");
    let stranger = issue_by_hand(&w, &change, random_bytes(16))
        .await
        .unwrap_err();
    assert!(
        stranger.contains("write_authorization: agent"),
        "{stranger}"
    );
    let mut tx = w.lab.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1 AND organization_id=$2")
        .bind(&w.lab.agent)
        .bind(w.org())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let revoked = issue_by_hand(&w, &change, w.lab.agent.clone())
        .await
        .unwrap_err();
    assert!(revoked.contains("write_authorization: agent"), "{revoked}");
}

// ---------------------------------------------------------------------------------------------
// Isolation and the matrix
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_authorization_is_not_seen_from_another_organization_and_the_roles_are_the_matrix() {
    let Some(w) = signed().await else { return };
    let asset = w.asset().await;
    let (change, _) = w.prepared(&asset, vlan()).await;
    let (id, ..) = authorization_of(&w, &change).await.unwrap();
    let ours = format!("/api/v1/organizations/{}", w.org());
    let theirs = w.lab.env.org("wa-theirs").await;
    let their_admin = w
        .lab
        .env
        .person(
            "wa-theirs-admin",
            Some((&theirs, "organization_administrator")),
        )
        .await;
    // Another organization's administrator reaches nothing of this one, nor sees it under their own path.
    for (who, path) in [
        (&w.lab.other_admin, format!("{ours}/write-authorizations")),
        (
            &w.lab.other_admin,
            format!("{ours}/write-authorizations/{id}"),
        ),
        (&w.lab.other_admin, format!("{ours}/write-policy")),
        (
            &their_admin,
            format!("/api/v1/organizations/{theirs}/write-authorizations/{id}"),
        ),
    ] {
        let (status, _, _) =
            org_fixture::call_on(&w.app, "GET", &path, Some(&who.token), &[], Value::Null).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    let (status, _, listed) = org_fixture::call_on(
        &w.app,
        "GET",
        &format!("/api/v1/organizations/{theirs}/write-authorizations"),
        Some(&their_admin.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["data"], json!([]));
    // Who reads: reader, operator and administrator (`change.read`); nobody without a session.
    for who in [&w.lab.reader, &w.lab.operator, &w.lab.admin] {
        let (status, _, listed) = w
            .http(who, "GET", "/write-authorizations", &[], Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(listed["data"].as_array().map(Vec::len), Some(1));
        let row = &listed["data"][0];
        assert_eq!(row["id"], id);
        assert_eq!(
            (row["state"].as_str(), row["offline_ok"].as_bool()),
            (Some("issued"), Some(false))
        );
        let (status, _, one) = w
            .http(
                who,
                "GET",
                &format!("/write-authorizations/{id}"),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(
            (status, one["change_id"].as_str()),
            (StatusCode::OK, Some(change.as_str()))
        );
    }
    // The filters and the page.
    for (query, expected) in [
        (format!("?change={change}"), 1),
        ("?change=nope".to_owned(), 0),
        ("?state=issued".to_owned(), 1),
        ("?state=expired".to_owned(), 0),
        ("?limit=1".to_owned(), 1),
    ] {
        let (status, _, listed) = w
            .http(
                &w.lab.operator,
                "GET",
                &format!("/write-authorizations{query}"),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{query}");
        assert_eq!(
            listed["data"].as_array().map(Vec::len),
            Some(expected),
            "{query}"
        );
    }
    let (status, _, _) = w
        .http(
            &w.lab.operator,
            "GET",
            "/write-authorizations?state=bogus",
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = w
        .http(
            &w.lab.operator,
            "GET",
            "/write-authorizations/ZZ",
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = org_fixture::call_on(
        &w.app,
        "GET",
        &format!("{ours}/write-authorizations"),
        None,
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The administrator of the organization also reads the policy; the operator and the reader do not (matrix).
    let (status, _, _) = w
        .http(&w.lab.admin, "GET", "/write-policy", &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
}
