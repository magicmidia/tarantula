//! F4e: validation failures name the failing field (`errors` extension member of the RFC 9457
//! problem) without echoing the submitted value, and password failures use the documented 422
//! codes. Runs against the disposable PostgreSQL database like the other API suites.

mod common;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header::CONTENT_TYPE},
};
use common::*;
use serde_json::{Value, json};
use tower::ServiceExt;

const SECRET_32: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

struct Reply {
    status: StatusCode,
    body: Value,
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> Reply {
    let (status, response_headers, body) =
        send(app, request(method, uri, Some(token), headers, body)).await;
    if status.is_client_error() {
        assert_eq!(
            response_headers.get("content-type").unwrap(),
            "application/problem+json",
            "{body}"
        );
        assert_eq!(body["status"], status.as_u16());
    }
    Reply { status, body }
}

/// A 400 problem with exactly these field errors and none of the forbidden request text.
fn assert_fields(reply: &Reply, errors: Value, forbidden: &[&str]) {
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    assert_eq!(reply.body["code"], "invalid_request", "{}", reply.body);
    assert_eq!(reply.body["errors"], errors, "{}", reply.body);
    let text = reply.body.to_string();
    for value in forbidden {
        assert!(!text.contains(value), "response echoes {value:?}: {text}");
    }
}

/// Raw request: custom body and Content-Type, returns (status, Content-Type, text).
async fn raw(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    content_type: Option<&str>,
    body: &str,
) -> (StatusCode, Option<String>, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(content_type) = content_type {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let kind = response
        .headers()
        .get(CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, kind, String::from_utf8_lossy(&bytes).into_owned())
}

fn key() -> String {
    format!("f4e-{}", random_hex())
}

fn new_user(password: &str, overrides: Value) -> Value {
    let mut body = json!({
        "username": format!("f4e-{}", random_hex()), "display_name": "Fixture", "password": password,
        "totp_secret_base32": SECRET_32, "totp_code": "000000", "is_global_administrator": false,
    });
    for (field, value) in overrides.as_object().unwrap() {
        body[field] = value.clone();
    }
    body
}

#[tokio::test]
async fn password_failures_use_the_documented_422_codes() {
    let Some(db) = database().await else { return };
    let admin = format!("f4e-admin-{}", random_hex());
    insert_user(&db.migration, &admin, true).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;
    let create = |password: String| {
        let (app, token) = (app.clone(), token.clone());
        async move {
            let k = key();
            call(
                &app,
                "POST",
                "/api/v1/users",
                &token,
                &[("Idempotency-Key", &k)],
                new_user(&password, json!({})),
            )
            .await
        }
    };

    for (label, password) in [
        ("short", "only-14-chars!".to_owned()),
        ("long", "x".repeat(1025)),
    ] {
        let reply = create(password.clone()).await;
        assert_eq!(
            reply.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{label}: {}",
            reply.body
        );
        assert_eq!(reply.body["code"], "password_policy", "{label}");
        assert!(reply.body.get("errors").is_none());
        assert!(!reply.body.to_string().contains(&password));
    }
    let blocked = create("compromised passphrase from breach".to_owned()).await;
    assert_eq!(blocked.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(blocked.body["code"], "password_blocked");

    // Changing the own password reports the same policy code.
    let own = call(
        &app,
        "POST",
        "/api/v1/auth/password",
        &token,
        &[],
        json!({"current_password": PASSWORD, "new_password": "only-14-chars!", "totp": "000000"}),
    )
    .await;
    assert_eq!(own.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", own.body);
    assert_eq!(own.body["code"], "password_policy");
}

#[tokio::test]
async fn account_organization_and_membership_validation_name_the_field() {
    let Some(db) = database().await else { return };
    let admin = format!("f4e-admin-{}", random_hex());
    let admin_id = insert_user(&db.migration, &admin, true).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;

    let k = key();
    let reply = call(
        &app,
        "POST",
        "/api/v1/users",
        &token,
        &[("Idempotency-Key", &k)],
        new_user(
            PASSWORD,
            json!({
                "username": "bad name!zz", "display_name": "  ", "email": "a\u{7}b-secret",
                "totp_secret_base32": "short-secret", "totp_code": "12ab",
            }),
        ),
    )
    .await;
    assert_fields(
        &reply,
        json!({
            "username": "invalid_format", "display_name": "required", "email": "invalid_format",
            "totp_secret_base32": "invalid_format", "totp_code": "invalid_format",
        }),
        &["bad name!zz", "short-secret", "12ab", "b-secret"],
    );
    let k = key();
    let reply = call(
        &app,
        "POST",
        "/api/v1/users",
        &token,
        &[("Idempotency-Key", &k)],
        new_user(PASSWORD, json!({"display_name": "n".repeat(121)})),
    )
    .await;
    assert_fields(&reply, json!({"display_name": "too_long"}), &["nnnnnnnn"]);

    for (name, code) in [
        ("   ".to_owned(), "required"),
        ("o".repeat(161), "too_long"),
    ] {
        let k = key();
        let reply = call(
            &app,
            "POST",
            "/api/v1/organizations",
            &token,
            &[("Idempotency-Key", &k)],
            json!({"name": name}),
        )
        .await;
        assert_fields(&reply, json!({"name": code}), &["oooooooo"]);
    }

    let k = key();
    let created = call(
        &app,
        "POST",
        "/api/v1/organizations",
        &token,
        &[("Idempotency-Key", &k)],
        json!({"name": format!("f4e-org-{}", random_hex())}),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let organization = created.body["id"].as_str().unwrap().to_owned();
    assert!(created.body.get("errors").is_none());

    let k = key();
    let reply = call(
        &app,
        "POST",
        &format!("/api/v1/organizations/{organization}/memberships"),
        &token,
        &[("Idempotency-Key", &k)],
        json!({"username": "", "role": "god-mode"}),
    )
    .await;
    assert_fields(
        &reply,
        json!({"username": "required", "role": "invalid_value"}),
        &["god-mode"],
    );
    // Same login format as account creation: no lookup happens for a malformed login, so the
    // answer cannot reveal whether such an account exists.
    for typed in ["ab", "bad name!", "ünicode-user", "-leading"] {
        let k = key();
        let reply = call(
            &app,
            "POST",
            &format!("/api/v1/organizations/{organization}/memberships"),
            &token,
            &[("Idempotency-Key", &k)],
            json!({"username": typed, "role": "reader"}),
        )
        .await;
        // "ab" is too short to prove anything (it is a substring of "about:blank").
        let forbidden: &[&str] = if typed.len() > 3 { &[typed] } else { &[] };
        assert_fields(&reply, json!({"username": "invalid_format"}), forbidden);
    }

    let (k, m) = (key(), "\"1\"");
    let reply = call(
        &app,
        "PATCH",
        &format!("/api/v1/organizations/{organization}/memberships/{admin_id}"),
        &token,
        &[("Idempotency-Key", &k), ("If-Match", m)],
        json!({"role": "reader", "status": "frozen-secret"}),
    )
    .await;
    assert_fields(
        &reply,
        json!({"status": "invalid_value"}),
        &["frozen-secret"],
    );
    for uri in [
        format!("/api/v1/users/{admin_id}"),
        format!("/api/v1/organizations/{organization}"),
    ] {
        let k = key();
        let reply = call(
            &app,
            "PATCH",
            &uri,
            &token,
            &[("Idempotency-Key", &k), ("If-Match", m)],
            json!({"status": "frozen-secret"}),
        )
        .await;
        assert_fields(
            &reply,
            json!({"status": "invalid_value"}),
            &["frozen-secret"],
        );
    }
}

#[tokio::test]
async fn asset_and_schedule_validation_name_the_field() {
    let Some(db) = database().await else { return };
    let admin = format!("f4e-admin-{}", random_hex());
    insert_user(&db.migration, &admin, true).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;
    let k = key();
    let created = call(
        &app,
        "POST",
        "/api/v1/organizations",
        &token,
        &[("Idempotency-Key", &k)],
        json!({"name": format!("f4e-org-{}", random_hex())}),
    )
    .await;
    let organization = created.body["id"].as_str().unwrap().to_owned();
    let assets = format!("/api/v1/organizations/{organization}/assets");
    let schedules = format!("/api/v1/organizations/{organization}/status-schedules");

    // Create: every failing field is named, nothing submitted is echoed back.
    let k = key();
    let reply = call(
        &app,
        "POST",
        &assets,
        &token,
        &[("Idempotency-Key", &k)],
        json!({
            "hostname": "bad host!", "management_ip": "999.1.1.1", "display_name": "d".repeat(121),
            "vendor": "  ", "model": "m\u{7}odel-secret", "status": "retired-secret",
            "tags": (0..33).map(|n| format!("t{n}")).collect::<Vec<_>>(), "custom_fields": ["x"],
        }),
    )
    .await;
    assert_fields(
        &reply,
        json!({
            "hostname": "invalid_format", "management_ip": "invalid_ip", "display_name": "too_long",
            "model": "invalid_format", "status": "invalid_value", "tags": "too_many",
            "custom_fields": "invalid_format",
        }),
        &[
            "bad host!",
            "999.1.1.1",
            "dddddddd",
            "odel-secret",
            "retired-secret",
            "t32",
        ],
    );
    let k = key();
    let reply = call(
        &app,
        "POST",
        &assets,
        &token,
        &[("Idempotency-Key", &k)],
        json!({"hostname": "ok-host", "tags": ["a", "a"]}),
    )
    .await;
    assert_fields(&reply, json!({"tags": "duplicate"}), &[]);

    // Edit.
    let (k, m) = (key(), "\"1\"");
    let reply = call(
        &app,
        "PATCH",
        &format!("{assets}/missing"),
        &token,
        &[("Idempotency-Key", &k), ("If-Match", m)],
        json!({
            "hostname": "-bad-", "management_ip": "not-an-ip", "display_name": "",
            "clear_fields": ["id"], "tags": ["b", "b"],
        }),
    )
    .await;
    assert_fields(
        &reply,
        json!({
            "hostname": "invalid_format", "management_ip": "invalid_ip", "display_name": "required",
            "clear_fields": "invalid_value", "tags": "duplicate",
        }),
        &["not-an-ip"],
    );

    // List filters.
    let reply = call(
        &app,
        "GET",
        &format!("{assets}?status=nope-secret&observed_status=zzz-secret&q=a%07b-secret"),
        &token,
        &[],
        Value::Null,
    )
    .await;
    assert_fields(
        &reply,
        json!({"status": "invalid_value", "observed_status": "invalid_value", "q": "invalid_format"}),
        &["secret"],
    );
    // Odd-length or non-hex cursors are refused, not a crash.
    for cursor in ["0", "zz", "%C3%A9%C3%A9"] {
        let reply = call(
            &app,
            "GET",
            &format!("{assets}?cursor={cursor}"),
            &token,
            &[],
            Value::Null,
        )
        .await;
        assert_fields(&reply, json!({"cursor": "invalid_format"}), &[]);
    }

    // Schedules: create and edit share one validator.
    let bad_schedule = json!({
        "agent_instance_id": "abc", "asset_id": "bad id!", "port": 0, "interval_seconds": 0,
        "next_due_at_unix_seconds": -1, "expires_at_unix_seconds": 1, "timeout_millis": 0,
    });
    let expected = json!({
        "agent_instance_id": "invalid_format", "asset_id": "invalid_format", "port": "out_of_range",
        "interval_seconds": "out_of_range", "next_due_at_unix_seconds": "out_of_range",
        "timeout_millis": "out_of_range",
    });
    let k = key();
    let reply = call(
        &app,
        "POST",
        &schedules,
        &token,
        &[("Idempotency-Key", &k)],
        bad_schedule.clone(),
    )
    .await;
    assert_fields(&reply, expected.clone(), &["bad id!"]);
    let k = key();
    let reply = call(
        &app,
        "PATCH",
        &format!("{schedules}/anything"),
        &token,
        &[("Idempotency-Key", &k), ("If-Match", m)],
        bad_schedule,
    )
    .await;
    assert_fields(&reply, expected, &["bad id!"]);
    let start = now() as i64 + 60;
    let k = key();
    let reply = call(
        &app,
        "POST",
        &schedules,
        &token,
        &[("Idempotency-Key", &k)],
        json!({
            "agent_instance_id": "00".repeat(16), "asset_id": "a1", "port": 22, "interval_seconds": 60,
            "next_due_at_unix_seconds": start, "expires_at_unix_seconds": start - 1, "timeout_millis": 1000,
        }),
    )
    .await;
    assert_fields(
        &reply,
        json!({"expires_at_unix_seconds": "before_next_due"}),
        &[],
    );
    // B6: an expired window is only judged after the idempotency replay lookup (create and edit).
    let past = now() as i64 - 7200;
    let expired = json!({
        "agent_instance_id": "00".repeat(16), "asset_id": "a1", "port": 22, "interval_seconds": 60,
        "next_due_at_unix_seconds": past, "expires_at_unix_seconds": past + 3600, "timeout_millis": 1000,
    });
    let k = key();
    let reply = call(
        &app,
        "POST",
        &schedules,
        &token,
        &[("Idempotency-Key", &k)],
        expired.clone(),
    )
    .await;
    assert_fields(&reply, json!({"expires_at_unix_seconds": "expired"}), &[]);
    let k = key();
    let reply = call(
        &app,
        "PATCH",
        &format!("{schedules}/anything"),
        &token,
        &[("Idempotency-Key", &k), ("If-Match", m)],
        expired,
    )
    .await;
    assert_fields(&reply, json!({"expires_at_unix_seconds": "expired"}), &[]);

    // Reference checks that need the database: an asset without a usable address, and an agent
    // that is not bound to the organization.
    let k = key();
    let asset = call(
        &app,
        "POST",
        &assets,
        &token,
        &[("Idempotency-Key", &k)],
        json!({"hostname": format!("f4e-{}", random_hex())}),
    )
    .await;
    assert_eq!(asset.status, StatusCode::CREATED, "{}", asset.body);
    let valid = |asset_id: &str| {
        json!({
            "agent_instance_id": "00".repeat(16), "asset_id": asset_id, "port": 22, "interval_seconds": 60,
            "next_due_at_unix_seconds": start, "expires_at_unix_seconds": start + 3600, "timeout_millis": 1000,
        })
    };
    let k = key();
    let reply = call(
        &app,
        "POST",
        &schedules,
        &token,
        &[("Idempotency-Key", &k)],
        valid(asset.body["id"].as_str().unwrap()),
    )
    .await;
    assert_fields(&reply, json!({"asset_id": "not_schedulable"}), &[]);
    let k = key();
    let with_ip = call(
        &app,
        "POST",
        &assets,
        &token,
        &[("Idempotency-Key", &k)],
        json!({"hostname": format!("f4e-{}", random_hex()), "management_ip": "192.0.2.10"}),
    )
    .await;
    let k = key();
    let reply = call(
        &app,
        "POST",
        &schedules,
        &token,
        &[("Idempotency-Key", &k)],
        valid(with_ip.body["id"].as_str().unwrap()),
    )
    .await;
    assert_fields(&reply, json!({"agent_instance_id": "not_active"}), &[]);
}

#[tokio::test]
async fn instance_settings_validation_names_the_field() {
    let Some(db) = database().await else { return };
    let admin = format!("f4e-admin-{}", random_hex());
    insert_user(&db.migration, &admin, true).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;
    let (_, headers, _) = send(
        &app,
        request("GET", "/api/v1/instance", Some(&token), &[], Value::Null),
    )
    .await;
    let etag = headers.get("etag").unwrap().to_str().unwrap().to_owned();
    let patch = |body: Value| {
        let (app, token, etag) = (app.clone(), token.clone(), etag.clone());
        async move {
            let k = key();
            call(
                &app,
                "PATCH",
                "/api/v1/instance",
                &token,
                &[("If-Match", &etag), ("Idempotency-Key", &k)],
                body,
            )
            .await
        }
    };

    let reply = patch(json!({
        "instance_name": "", "public_url": "ftp://secret.example.test", "timezone": "../etc-secret",
        "locale": "xx-secret",
    }))
    .await;
    assert_fields(
        &reply,
        json!({
            "instance_name": "required", "public_url": "invalid_format", "timezone": "invalid_format",
            "locale": "unsupported",
        }),
        &["secret"],
    );
    let reply = patch(json!({"instance_name": "x".repeat(81)})).await;
    assert_fields(&reply, json!({"instance_name": "too_long"}), &["xxxxxxxx"]);
    let reply = patch(json!({"instance_name": "a\u{202E}b"})).await;
    assert_fields(&reply, json!({"instance_name": "invalid_format"}), &[]);
    let reply = patch(json!({"clear_fields": ["timezone"]})).await;
    assert_fields(&reply, json!({"clear_fields": "invalid_value"}), &[]);
    let reply =
        patch(json!({"public_url": "https://example.test", "clear_fields": ["public_url"]})).await;
    assert_fields(&reply, json!({"public_url": "conflicts_with_clear"}), &[]);
    // Well-formed name that PostgreSQL does not know.
    let reply = patch(json!({"timezone": "Nowhere/Atlantis"})).await;
    assert_fields(
        &reply,
        json!({"timezone": "unknown_timezone"}),
        &["Atlantis"],
    );
}

/// M1: the `Json` extractor must not answer before authentication nor in `text/plain`: every JSON
/// endpoint answers 401 without a token and a 400 problem (no serde text, no submitted value)
/// with one, for malformed JSON, a missing field, a wrong type and a missing Content-Type.
#[tokio::test]
async fn json_body_failures_authenticate_first_and_are_problems_without_echo() {
    let Some(db) = database().await else { return };
    let admin = format!("m1-admin-{}", random_hex());
    insert_user(&db.migration, &admin, true).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;

    const MARKER: &str = "zq-marker-9f3";
    // A REAL organization: the body is validated after the caller is authorized (404, 403, then 400), so a
    // missing one would answer 404 here (07-T11 F1).
    let k = key();
    let created = call(
        &app,
        "POST",
        "/api/v1/organizations",
        &token,
        &[("Idempotency-Key", &k)],
        json!({"name": format!("m1-org-{}", random_hex())}),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let org = created.body["id"].as_str().unwrap().to_owned();
    let org = org.as_str();
    let id = "11111111-1111-1111-1111-111111111111";
    // One endpoint per handler with a JSON body (auth, assets, enrollment, instance).
    let endpoints: Vec<(&str, String)> = vec![
        ("POST", "/api/v1/auth/password".into()),
        ("POST", "/api/v1/auth/totp".into()),
        ("POST", "/api/v1/users".into()),
        ("PATCH", format!("/api/v1/users/{id}")),
        ("POST", "/api/v1/organizations".into()),
        ("PATCH", format!("/api/v1/organizations/{org}")),
        ("POST", format!("/api/v1/organizations/{org}/memberships")),
        (
            "PATCH",
            format!("/api/v1/organizations/{org}/memberships/{id}"),
        ),
        ("POST", format!("/api/v1/organizations/{org}/assets")),
        ("PATCH", format!("/api/v1/organizations/{org}/assets/{id}")),
        (
            "POST",
            format!("/api/v1/organizations/{org}/status-schedules"),
        ),
        (
            "PATCH",
            format!("/api/v1/organizations/{org}/status-schedules/{id}"),
        ),
        (
            "POST",
            format!("/api/v1/organizations/{org}/agent-enrollment-grants"),
        ),
        ("PATCH", "/api/v1/instance".into()),
    ];
    // (content type, body) pairs that serde rejects; the wrong-type case carries the marker.
    let bodies: [(Option<&str>, String); 4] = [
        (
            Some("application/json"),
            format!("{{\"hostname\": \"{MARKER}\""),
        ),
        (Some("application/json"), "{}".into()),
        (
            Some("application/json"),
            format!(
                "{{\"status\": {{\"x\": \"{MARKER}\"}}, \"role\": [\"{MARKER}\"], \"name\": 7, \"hostname\": 7, \"username\": 7, \"current_password\": 7, \"current_totp\": 7, \"expires_in_seconds\": \"{MARKER}\", \"agent_id\": 7}}"
            ),
        ),
        (None, format!("{{\"hostname\": \"{MARKER}\"}}")),
    ];
    for (method, uri) in &endpoints {
        for (content_type, body) in &bodies {
            let (status, _, text) = raw(&app, method, uri, None, *content_type, body).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{method} {uri} without token: {text}"
            );
            assert!(
                !text.contains(MARKER),
                "{method} {uri} echoes the value: {text}"
            );
            let (status, kind, text) =
                raw(&app, method, uri, Some(&token), *content_type, body).await;
            // An empty object is a valid body for some PATCHes; those answer a later 4xx instead.
            if body == "{}" && status != StatusCode::BAD_REQUEST {
                continue;
            }
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{method} {uri} {content_type:?}: {text}"
            );
            assert_eq!(
                kind.as_deref(),
                Some("application/problem+json"),
                "{method} {uri}"
            );
            let problem: Value = serde_json::from_str(&text).expect("problem json");
            assert_eq!(problem["code"], "invalid_request", "{method} {uri}: {text}");
            assert!(
                !text.contains(MARKER),
                "{method} {uri} echoes the value: {text}"
            );
            assert!(
                !text.contains("missing field") && !text.contains("expected"),
                "{text}"
            );
        }
    }
    // The login endpoint has no token to check first, but must still answer a problem.
    let (status, kind, text) = raw(
        &app,
        "POST",
        "/api/v1/auth/login",
        None,
        Some("application/json"),
        &format!("{{\"username\": \"{MARKER}\""),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    assert_eq!(kind.as_deref(), Some("application/problem+json"));
    assert!(!text.contains(MARKER), "{text}");
    // A body above the route limit stays a problem too (413), not axum's plain text.
    let big = format!("{{\"name\": \"{}\"}}", "x".repeat(20_000));
    let (status, kind, text) = raw(
        &app,
        "POST",
        "/api/v1/organizations",
        Some(&token),
        Some("application/json"),
        &big,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
    assert_eq!(kind.as_deref(), Some("application/problem+json"));
}

/// B6: a retry with the same Idempotency-Key after a lost response returns the stored result even
/// when the schedule window has expired meanwhile; a different body with that key still conflicts
/// and a fresh key with the expired window is refused.
#[tokio::test]
async fn schedule_replay_after_expiry_returns_the_stored_result() {
    let Some(db) = database().await else { return };
    let admin = format!("b6-admin-{}", random_hex());
    insert_user(&db.migration, &admin, true).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;
    let k = key();
    let created = call(
        &app,
        "POST",
        "/api/v1/organizations",
        &token,
        &[("Idempotency-Key", &k)],
        json!({"name": format!("b6-org-{}", random_hex())}),
    )
    .await;
    let organization = created.body["id"].as_str().unwrap().to_owned();
    let k = key();
    let asset = call(
        &app,
        "POST",
        &format!("/api/v1/organizations/{organization}/assets"),
        &token,
        &[("Idempotency-Key", &k)],
        json!({"hostname": format!("b6-{}", random_hex()), "management_ip": "192.0.2.20"}),
    )
    .await;
    assert_eq!(asset.status, StatusCode::CREATED, "{}", asset.body);

    let agent_id: Vec<u8> = (0..16).map(|index| index as u8 + 1).collect();
    let mut registry = db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *registry)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
        .bind(&agent_id)
        .bind(vec![0x7b_u8; 32])
        .execute(&mut *registry)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(&agent_id)
        .bind(&organization)
        .execute(&mut *registry)
        .await
        .unwrap();
    registry.commit().await.unwrap();

    let begin = now() as i64;
    let body = json!({
        "agent_instance_id": agent_id.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        "asset_id": asset.body["id"], "port": 22, "interval_seconds": 60,
        "next_due_at_unix_seconds": begin, "expires_at_unix_seconds": begin + 2, "timeout_millis": 1000,
    });
    let schedules = format!("/api/v1/organizations/{organization}/status-schedules");
    let k = key();
    let first = call(
        &app,
        "POST",
        &schedules,
        &token,
        &[("Idempotency-Key", &k)],
        body.clone(),
    )
    .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let replay = call(
        &app,
        "POST",
        &schedules,
        &token,
        &[("Idempotency-Key", &k)],
        body.clone(),
    )
    .await;
    assert_eq!(replay.status, StatusCode::CREATED, "{}", replay.body);
    assert_eq!(replay.body, first.body);
    let mut other = body.clone();
    other["port"] = json!(23);
    let conflict = call(
        &app,
        "POST",
        &schedules,
        &token,
        &[("Idempotency-Key", &k)],
        other,
    )
    .await;
    assert_eq!(conflict.status, StatusCode::CONFLICT, "{}", conflict.body);
    let fresh = key();
    let refused = call(
        &app,
        "POST",
        &schedules,
        &token,
        &[("Idempotency-Key", &fresh)],
        body,
    )
    .await;
    assert_fields(&refused, json!({"expires_at_unix_seconds": "expired"}), &[]);
}

/// B4: `Query` and `Path` rejections follow the same rule as `Json`: 401 first, then a problem
/// 400 without any parser text or echo of the submitted value.
#[tokio::test]
async fn query_and_path_rejections_authenticate_first_and_are_problems_without_echo() {
    let Some(db) = database().await else { return };
    let admin = format!("b4-admin-{}", random_hex());
    insert_user(&db.migration, &admin, true).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;
    let org = "00000000-0000-0000-0000-000000000000";
    let uris = [
        "/api/v1/users?limit=abcmarker".to_owned(),
        "/api/v1/users?limit=99999999999999999999".to_owned(),
        "/api/v1/organizations?limit=-1marker".to_owned(),
        format!("/api/v1/organizations/{org}/memberships?limit=xmarker"),
        format!("/api/v1/organizations/{org}/assets?limit=abcmarker"),
        format!("/api/v1/organizations/{org}/assets?limit=70000"),
        format!("/api/v1/organizations/{org}/status-schedules?limit=abcmarker"),
        format!("/api/v1/organizations/{org}/agent-enrollment-grants?limit=abcmarker"),
        // Invalid percent-encoding makes the path parameter undecodable.
        "/api/v1/organizations/%FFmarker/assets".to_owned(),
        "/api/v1/organizations/%FFmarker/assets/summary".to_owned(),
        "/api/v1/organizations/%FFmarker/memberships".to_owned(),
        format!("/api/v1/organizations/{org}/assets/%FFmarker"),
        "/api/v1/organizations/%FFmarker/status-agents".to_owned(),
        "/api/v1/organizations/%FFmarker/agent-enrollment-grants".to_owned(),
        format!("/api/v1/organizations/{org}/agent-enrollment-grants/%FFmarker"),
    ];
    for uri in &uris {
        let method = if uri.contains("/agent-enrollment-grants/") {
            "DELETE"
        } else if uri.contains("/assets/%FF") {
            "PATCH"
        } else {
            "GET"
        };
        let (status, _, text) = raw(&app, method, uri, None, None, "").await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{uri} without token: {text}"
        );
        assert!(!text.contains("marker"), "{uri}: {text}");
        let (status, kind, text) = raw(&app, method, uri, Some(&token), None, "").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {text}");
        assert_eq!(kind.as_deref(), Some("application/problem+json"), "{uri}");
        let problem: Value = serde_json::from_str(&text).expect("problem json");
        assert_eq!(problem["code"], "invalid_request", "{uri}: {text}");
        assert!(!text.contains("marker"), "{uri} echoes the value: {text}");
        assert!(
            !text.contains("invalid digit") && !text.contains("UTF-8"),
            "{uri}: {text}"
        );
    }
}
