//! POST /organizations/{id}/diff (03-T15) against the disposable PostgreSQL database: who may
//! compare, that the raw representation is refused to everybody, the order of the checks (401, then
//! organization and role, then the body), the audit rule of DEC-105, the limits and the safety of
//! the output. The engine itself is proved without a database in `tests/diff.rs`.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use sqlx::PgPool;

async fn global(pool: &PgPool) -> sqlx::Transaction<'_, sqlx::Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

async fn organization(pool: &PgPool, label: &str) -> String {
    let mut transaction = global(pool).await;
    let id =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("{label}-{}", random_hex()))
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    transaction.commit().await.unwrap();
    id
}

async fn member(pool: &PgPool, organization_id: &str, user_id: &str, role: &str) {
    let mut transaction = global(pool).await;
    sqlx::query(
        "INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,$3)",
    )
    .bind(organization_id)
    .bind(user_id)
    .bind(role)
    .execute(&mut *transaction)
    .await
    .unwrap();
    transaction.commit().await.unwrap();
}

async fn suspend(pool: &PgPool, organization_id: &str) {
    let mut transaction = global(pool).await;
    sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
        .bind(organization_id)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
}

async fn audit(pool: &PgPool, actor: &str, organization_id: &str) -> Vec<Value> {
    let mut transaction = global(pool).await;
    let rows: Vec<(String, Value)> = sqlx::query_as("SELECT action,details FROM tarantula.audit_events WHERE actor_user_id=$1 AND organization_id=$2 AND action LIKE 'diff.%' ORDER BY occurred_at")
        .bind(actor)
        .bind(organization_id)
        .fetch_all(&mut *transaction)
        .await
        .unwrap();
    rows.into_iter()
        .map(|(action, details)| json!({"action":action,"details":details}))
        .collect()
}

async fn post_diff(
    app: &axum::Router,
    token: Option<&str>,
    organization_id: &str,
    body: Value,
) -> (StatusCode, Option<String>, Value) {
    let (status, headers, body) = send(
        app,
        request(
            "POST",
            &format!("/api/v1/organizations/{organization_id}/diff"),
            token,
            &[],
            body,
        ),
    )
    .await;
    let content_type = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    (status, content_type, body)
}

fn compare_body(left: &str, right: &str) -> Value {
    json!({"representation":"normalized","left":left,"right":right})
}

// The server caps simultaneous comparisons process-wide (4 slots); the 429 test saturates them,
// so every test of this file runs one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct World {
    _serial: tokio::sync::MutexGuard<'static, ()>,
    app: axum::Router,
    db: Db,
    org_a: String,
    org_b: String,
    global: (String, String),
    org_admin: (String, String),
    operator: (String, String),
    reader: (String, String),
    outsider: (String, String),
}

async fn world() -> Option<World> {
    let serial = SERIAL.lock().await;
    let db = database().await?;
    let app = app(db.runtime.clone());
    let mut users = Vec::new();
    for (label, is_global) in [
        ("global", true),
        ("orgadmin", false),
        ("operator", false),
        ("reader", false),
        ("outsider", false),
    ] {
        let name = format!("f1-{label}-{}", random_hex());
        let id = insert_user(&db.migration, &name, is_global).await;
        users.push((id, token_for(&app, &name).await));
    }
    let org_a = organization(&db.migration, "f1-a").await;
    let org_b = organization(&db.migration, "f1-b").await;
    member(
        &db.migration,
        &org_a,
        &users[1].0,
        "organization_administrator",
    )
    .await;
    member(&db.migration, &org_a, &users[2].0, "operator").await;
    member(&db.migration, &org_a, &users[3].0, "reader").await;
    member(&db.migration, &org_b, &users[4].0, "reader").await;
    let mut users = users.into_iter();
    Some(World {
        _serial: serial,
        app,
        db,
        org_a,
        org_b,
        global: users.next().unwrap(),
        org_admin: users.next().unwrap(),
        operator: users.next().unwrap(),
        reader: users.next().unwrap(),
        outsider: users.next().unwrap(),
    })
}

#[tokio::test]
async fn authentication_comes_before_everything_else() {
    let Some(w) = world().await else { return };
    for token in [None, Some("not-a-session-token")] {
        // A raw request, garbage context and an unknown organization: still 401, never 400/403/404.
        for body in [
            json!({"representation":"raw","left":"a","right":"b"}),
            json!({"context":-1}),
            json!("not an object"),
            Value::Null,
        ] {
            let (status, content_type, reply) =
                post_diff(&w.app, token, "no-such-organization", body).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{reply}");
            assert_eq!(content_type.as_deref(), Some("application/problem+json"));
            assert_eq!(reply["code"], "unauthorized");
        }
    }
}

#[tokio::test]
async fn members_compare_and_everyone_else_is_refused_before_the_body_is_read() {
    let Some(w) = world().await else { return };
    let body = compare_body("a\nb\n", "a\nc\n");
    for (name, token) in [
        ("reader", &w.reader.1),
        ("operator", &w.operator.1),
        ("organization administrator", &w.org_admin.1),
        ("global administrator", &w.global.1),
    ] {
        let (status, _, reply) = post_diff(&w.app, Some(token), &w.org_a, body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{name}: {reply}");
        assert_eq!(reply["representation"], "normalized");
        assert_eq!(reply["identical"], false);
        assert_eq!(reply["summary"], json!({"added":0,"removed":0,"changed":1}));
        assert_eq!(reply["hunks"][0]["lines"][1]["kind"], "removed");
        assert_eq!(reply["hunks"][0]["lines"][1]["text"], "b");
        assert!(reply.get("patch").is_none(), "the patch is opt-in");
    }

    // A member of ANOTHER organization cannot see this one: 404, even with an invalid body and
    // with the raw representation (the organization is decided first).
    for bad in [
        body.clone(),
        json!({"representation":"raw","left":"a","right":"b"}),
        json!({"context":1000}),
    ] {
        let (status, _, reply) = post_diff(&w.app, Some(&w.outsider.1), &w.org_a, bad).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{reply}");
        assert_eq!(reply["code"], "not_found");
    }
    let (status, _, _) = post_diff(
        &w.app,
        Some(&w.global.1),
        "no-such-organization",
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The same account is fine in its own organization.
    let (status, _, _) = post_diff(&w.app, Some(&w.outsider.1), &w.org_b, body.clone()).await;
    assert_eq!(status, StatusCode::OK);

    // A suspended organization: its members are refused (403), the global administrator still
    // reads administratively (DEC-060/067).
    suspend(&w.db.migration, &w.org_b).await;
    let (status, _, reply) = post_diff(&w.app, Some(&w.outsider.1), &w.org_b, body.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
    assert_eq!(reply["code"], "forbidden");
    let (status, _, _) = post_diff(&w.app, Some(&w.global.1), &w.org_b, body).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_raw_representation_is_refused_to_every_role() {
    let Some(w) = world().await else { return };
    for (name, token) in [
        ("reader", &w.reader.1),
        ("operator", &w.operator.1),
        ("organization administrator", &w.org_admin.1),
        ("global administrator", &w.global.1),
    ] {
        let (status, content_type, reply) = post_diff(
            &w.app,
            Some(token),
            &w.org_a,
            json!({"representation":"raw","left":"password secret\n","right":"password other\n"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {reply}");
        assert_eq!(content_type.as_deref(), Some("application/problem+json"));
        assert_eq!(reply["code"], "raw_not_allowed", "{name}");
        // Nothing of the texts comes back.
        assert!(!reply.to_string().contains("secret"), "{name}: {reply}");
    }
    // The other two spellings work, and an unknown one is a validation error, not a fallback.
    for representation in ["normalized", "sanitized"] {
        let (status, _, reply) = post_diff(
            &w.app,
            Some(&w.reader.1),
            &w.org_a,
            json!({"representation":representation,"left":"a","right":"b"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(reply["representation"], representation);
    }
    for odd in ["RAW", "Raw", "", "raw ", "bruto", "normalised"] {
        let (status, _, reply) = post_diff(
            &w.app,
            Some(&w.reader.1),
            &w.org_a,
            json!({"representation":odd,"left":"a","right":"b"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{odd:?}: {reply}");
        assert_eq!(reply["errors"]["representation"], "invalid_value");
    }
}

#[tokio::test]
async fn only_a_global_administrator_without_a_membership_is_audited() {
    let Some(w) = world().await else { return };
    let body = compare_body("a\n", "b\n");
    for token in [&w.reader.1, &w.operator.1, &w.org_admin.1] {
        assert_eq!(
            post_diff(&w.app, Some(token), &w.org_a, body.clone())
                .await
                .0,
            StatusCode::OK
        );
    }
    for user in [&w.reader.0, &w.operator.0, &w.org_admin.0] {
        assert!(audit(&w.db.migration, user, &w.org_a).await.is_empty());
    }
    // Global without a vinculo: one event per comparison, with the representation, never the text.
    let (status, _, _) = post_diff(
        &w.app,
        Some(&w.global.1),
        &w.org_a,
        json!({"representation":"sanitized","left":"secret-left\n","right":"secret-right\n"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events = audit(&w.db.migration, &w.global.0, &w.org_a).await;
    assert_eq!(
        events,
        vec![json!({"action":"diff.compared","details":{"representation":"sanitized"}})]
    );
    assert!(!events[0].to_string().contains("secret"));
    // With an active membership the same administrator reads as a member: no new event.
    member(&w.db.migration, &w.org_a, &w.global.0, "reader").await;
    assert_eq!(
        post_diff(&w.app, Some(&w.global.1), &w.org_a, body).await.0,
        StatusCode::OK
    );
    assert_eq!(audit(&w.db.migration, &w.global.0, &w.org_a).await.len(), 1);
    // A refused or invalid request leaves no event either.
    let _ = post_diff(
        &w.app,
        Some(&w.global.1),
        &w.org_b,
        json!({"representation":"raw","left":"a","right":"b"}),
    )
    .await;
    assert!(
        audit(&w.db.migration, &w.global.0, &w.org_b)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn the_options_the_patch_and_the_volatile_lines_work_through_the_api() {
    let Some(w) = world().await else { return };
    let left = "! Last change 10:00\nhostname r1\nntp 1.1.1.1\n";
    let right = "! Last change 22:41\nhostname r1\nntp 2.2.2.2\n";
    let (status, _, reply) = post_diff(
        &w.app,
        Some(&w.reader.1),
        &w.org_a,
        json!({"representation":"normalized","left":left,"right":right,"context":0,
               "volatile_patterns":["^! Last change"],"include_patch":true,
               "left_label":"r1 (before)","right_label":"r1 (after)"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["hidden"], json!({"left":1,"right":1}));
    assert_eq!(reply["summary"], json!({"added":0,"removed":0,"changed":1}));
    assert_eq!(
        reply["patch"],
        "--- r1 (before)\n+++ r1 (after)\n@@ -2,1 +2,1 @@\n-ntp 1.1.1.1\n+ntp 2.2.2.2\n"
    );
    assert_eq!(reply["hunks"][0]["lines"].as_array().unwrap().len(), 2);

    // Identical after hiding: no hunks, empty patch.
    let (status, _, reply) = post_diff(
        &w.app,
        Some(&w.reader.1),
        &w.org_a,
        json!({"representation":"sanitized","left":"! t 1\nx\n","right":"! t 2\nx\n",
               "volatile_patterns":["^! t"],"include_patch":true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reply["identical"], true);
    assert_eq!(reply["patch"], "");
    assert_eq!(reply["hunks"], json!([]));

    // CRLF against LF is not a change but is reported.
    let (_, _, reply) = post_diff(
        &w.app,
        Some(&w.reader.1),
        &w.org_a,
        compare_body("a\r\n", "a\n"),
    )
    .await;
    assert_eq!(reply["identical"], true);
    assert_eq!(reply["line_endings"], json!({"left":"crlf","right":"lf"}));
}

#[tokio::test]
async fn invalid_bodies_are_problems_without_echoing_the_text() {
    let Some(w) = world().await else { return };
    let ok = compare_body("a", "b");
    let with = |key: &str, value: Value| {
        let mut body = ok.clone();
        body[key] = value;
        body
    };
    let long = "x".repeat(121);
    let cases = [
        (with("context", json!(101)), "context", "out_of_range"),
        (
            with("volatile_patterns", json!(["(unclosed"])),
            "volatile_patterns",
            "pattern_invalid",
        ),
        (
            with("volatile_patterns", json!(["a*"])),
            "volatile_patterns",
            "pattern_matches_empty",
        ),
        (
            with("volatile_patterns", json!(vec!["x"; 65])),
            "volatile_patterns",
            "too_many",
        ),
        (
            with("left_label", json!(long.clone())),
            "left_label",
            "too_long",
        ),
        (with("right_label", json!(long)), "right_label", "too_long"),
    ];
    for (body, field, code) in cases {
        let (status, content_type, reply) =
            post_diff(&w.app, Some(&w.reader.1), &w.org_a, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {reply}");
        assert_eq!(content_type.as_deref(), Some("application/problem+json"));
        assert_eq!(reply["errors"][field], code, "{reply}");
    }
    // Shape errors: no `errors`, no echo.
    for body in [
        json!({"representation":"normalized","left":"SECRET-TEXT"}),
        json!({"representation":"normalized","left":"SECRET-TEXT","right":"b","extra":1}),
        json!({"representation":"normalized","left":5,"right":"b"}),
        with("context", json!(-1)),
        with("context", json!(1.5)),
        with("include_patch", json!("yes")),
    ] {
        let (status, _, reply) = post_diff(&w.app, Some(&w.reader.1), &w.org_a, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
        assert_eq!(reply["code"], "invalid_request");
        assert!(!reply.to_string().contains("SECRET-TEXT"));
    }
}

#[tokio::test]
async fn limits_answer_413_or_422_and_never_a_partial_diff() {
    let Some(w) = world().await else { return };
    let too_big = "a".repeat(2 * 1024 * 1024 + 1);
    let (status, _, reply) = post_diff(
        &w.app,
        Some(&w.reader.1),
        &w.org_a,
        compare_body(&too_big, "b"),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{reply}");
    assert_eq!(reply["code"], "diff_input_too_large");
    let (status, _, reply) = post_diff(
        &w.app,
        Some(&w.reader.1),
        &w.org_a,
        compare_body("b", &too_big),
    )
    .await;
    assert_eq!(
        (status, &reply["code"]),
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            &json!("diff_input_too_large")
        )
    );

    let many_lines = "\n".repeat(50_001);
    let (status, _, reply) = post_diff(
        &w.app,
        Some(&w.reader.1),
        &w.org_a,
        compare_body(&many_lines, ""),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{reply}");
    assert_eq!(reply["code"], "diff_input_too_large");
    let at_limit = "\n".repeat(50_000);
    let (status, _, reply) = post_diff(
        &w.app,
        Some(&w.reader.1),
        &w.org_a,
        compare_body(&at_limit, &at_limit),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    // The body itself has a ceiling (4 MiB) enforced by the route.
    let huge = "a".repeat(4 * 1024 * 1024);
    let (status, _, reply) = post_diff(
        &w.app,
        Some(&w.reader.1),
        &w.org_a,
        compare_body(&huge, "b"),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{reply}");
    assert_eq!(reply["code"], "payload_too_large");

    // Nothing in common and as large as allowed: the budget runs out and the answer is an error.
    let left: String = (0..50_000).map(|n| format!("left {n}\n")).collect();
    let right: String = (0..50_000).map(|n| format!("right {n}\n")).collect();
    let (status, _, reply) = post_diff(
        &w.app,
        Some(&w.reader.1),
        &w.org_a,
        compare_body(&left, &right),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        reply.to_string().chars().take(300).collect::<String>()
    );
    assert_eq!(reply["code"], "diff_budget_exceeded");
    assert!(reply.get("hunks").is_none());
}

#[tokio::test]
async fn comparisons_beyond_the_concurrency_limit_are_refused_with_429() {
    let Some(w) = world().await else { return };
    let left: String = (0..50_000).map(|n| format!("left {n}\n")).collect();
    let right: String = (0..50_000).map(|n| format!("right {n}\n")).collect();
    let body = compare_body(&left, &right);
    let call = || post_diff(&w.app, Some(&w.reader.1), &w.org_a, body.clone());
    let replies = tokio::join!(call(), call(), call(), call(), call(), call());
    let codes: Vec<String> = [
        &replies.0, &replies.1, &replies.2, &replies.3, &replies.4, &replies.5,
    ]
    .iter()
    .map(|reply| reply.2["code"].as_str().unwrap_or("").to_owned())
    .collect();
    // At most four run (and run out of budget); the rest is refused at once. Other tests of this
    // process may hold slots at the same time, so the exact split is not asserted.
    let ran = codes
        .iter()
        .filter(|code| *code == "diff_budget_exceeded")
        .count();
    let refused = codes.iter().filter(|code| *code == "diff_busy").count();
    assert_eq!(ran + refused, 6, "{codes:?}");
    assert!(ran <= 4 && refused >= 2, "{codes:?}");
}

#[tokio::test]
async fn hostile_text_never_reaches_the_response_unescaped() {
    let Some(w) = world().await else { return };
    let hostile = "ok\n\u{1b}[2J\u{1b}]0;pwned\u{7}\nbidi \u{202e}gnp.exe\nnul\u{0}\nline\u{2028}sep\n\u{9b}31m\n";
    let (status, _, reply) = post_diff(
        &w.app,
        Some(&w.reader.1),
        &w.org_a,
        json!({"representation":"sanitized","left":"","right":hostile,"include_patch":true,
               "left_label":"a\n+++ evil","right_label":"\u{1b}[31mred"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["display_escaped"], true);
    let raw_text = reply.to_string();
    // serde_json writes a raw control character as \u00XX; none may be there, nor bidi/line-separator characters.
    for forbidden in [
        "\\u001b", "\\u0007", "\\u0000", "\\u009b", "\u{202e}", "\u{2028}",
    ] {
        assert!(!raw_text.contains(forbidden), "{forbidden:?} in {raw_text}");
    }
    let patch = reply["patch"].as_str().unwrap();
    assert!(
        patch.starts_with("--- a\\u{a}+++ evil\n+++ \\u{1b}[31mred\n"),
        "{patch:?}"
    );
    assert!(patch.contains("+\\u{1b}[2J\\u{1b}]0;pwned\\u{7}\n"));
}
