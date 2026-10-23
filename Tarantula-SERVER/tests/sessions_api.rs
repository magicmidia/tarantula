//! 01R-T3: individual sessions (DEC-061/117). A public id separate from the token hash, listing,
//! ending one session or all the others, and the global administrator's view of any account.
//! Real PostgreSQL, runtime login without privileges.

mod common;
mod trilha_a;

use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use trilha_a::{Ctx, assert_problem, ctx, key, owner_tx, token_hash};

const ME: &str = "/api/v1/auth/me";
/// The session mutations require a well-formed key (nothing is stored: they are idempotent).
const KEY: [(&str, &str); 1] = [("Idempotency-Key", "sessions-test")];
const SESSIONS: &str = "/api/v1/auth/sessions";

fn ids(page: &Value) -> Vec<String> {
    page["data"]
        .as_array()
        .expect("data")
        .iter()
        .map(|row| row["id"].as_str().expect("id").to_owned())
        .collect()
}

async fn alive(c: &Ctx, token: &str) -> bool {
    c.get(ME, token).await.0 == StatusCode::OK
}

async fn delete(c: &Ctx, uri: &str, token: &str) -> (StatusCode, Value) {
    let reply = c.call("DELETE", uri, Some(token), &KEY, Value::Null).await;
    (reply.0, reply.2)
}

#[tokio::test]
async fn own_list_shows_only_live_sessions_of_the_caller_and_never_the_token() {
    let Some(c) = ctx().await else { return };
    let (_, user) = c.user("sa-list", false).await;
    let (_, other) = c.user("sa-list-other", false).await;
    let first = c.session(&user).await;
    let second = c.session(&user).await;
    // Not live: ended, past its absolute lifetime, idle for more than 15 minutes.
    let ended = c.session(&user).await;
    c.end_session(&ended).await;
    // Past its absolute lifetime although active a moment ago: only the expiry excludes it.
    c.session_custom(&user, "2 hours", "-1 hour", "0 seconds")
        .await;
    c.session_with(&user, "8 hours", "20 minutes").await;
    let foreign = c.session(&other).await;
    let (first_id, second_id) = (c.public_id(&first).await, c.public_id(&second).await);

    let anonymous = c.call("GET", SESSIONS, None, &[], Value::Null).await;
    assert_problem(&anonymous, StatusCode::UNAUTHORIZED, "unauthorized");

    let page = c.get(SESSIONS, &first).await;
    assert_eq!(page.0, StatusCode::OK, "{}", page.2);
    assert_eq!(
        ids(&page.2),
        [second_id.clone(), first_id.clone()],
        "newest first, live sessions of the caller only: {}",
        page.2
    );
    assert_eq!(page.2["next_cursor"], Value::Null);
    let rows = page.2["data"].as_array().unwrap();
    assert_eq!(
        (rows[0]["current"].clone(), rows[1]["current"].clone()),
        (json!(false), json!(true))
    );
    let mut keys: Vec<&String> = rows[0].as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "created_at_unix_seconds",
            "current",
            "expires_at_unix_seconds",
            "id",
            "last_activity_at_unix_seconds",
            "origin"
        ]
    );
    assert_eq!(rows[0]["origin"], Value::Null);
    assert!(rows[0]["expires_at_unix_seconds"].as_i64().unwrap() > now() as i64);

    // The public id is a random UUID: neither the token, nor its hash, nor a piece of them.
    let text = page.2.to_string();
    let hash_hex: String = token_hash(&first)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for secret in [
        first.as_str(),
        second.as_str(),
        hash_hex.as_str(),
        &hash_hex[..16],
        &first[..16],
    ] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    assert!(!text.contains(&foreign) && !text.contains(&c.public_id(&foreign).await));
    for id in [&first_id, &second_id] {
        assert_eq!(id.len(), 36);
        assert!(
            id.chars().all(|ch| ch == '-' || ch.is_ascii_hexdigit()),
            "{id}"
        );
        assert!(
            !hash_hex.contains(&id.replace('-', "")),
            "id derived from the hash"
        );
    }

    // Keyset pagination: one per page, stable, ends without a cursor.
    let one = c.get(&format!("{SESSIONS}?limit=1"), &first).await;
    assert_eq!(ids(&one.2), [second_id]);
    let cursor = one.2["next_cursor"].as_str().expect("cursor").to_owned();
    let two = c
        .get(&format!("{SESSIONS}?limit=1&cursor={cursor}"), &first)
        .await;
    assert_eq!(ids(&two.2), [first_id]);
    assert_eq!(two.2["next_cursor"], Value::Null);
    for bad in ["zz", "00", "7b22223a22227d"] {
        let reply = c.get(&format!("{SESSIONS}?cursor={bad}"), &first).await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(reply.2["errors"]["cursor"], "invalid_format");
    }
    assert_eq!(
        c.get(&format!("{SESSIONS}?limit=abc"), &first).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn ending_one_session_keeps_the_other_and_repeating_is_harmless() {
    let Some(c) = ctx().await else { return };
    let (_, user) = c.user("sa-one", false).await;
    let a = c.session(&user).await;
    let b = c.session(&user).await;
    let b_id = c.public_id(&b).await;
    assert!(alive(&c, &a).await && alive(&c, &b).await);

    let uri = format!("{SESSIONS}/{b_id}");
    assert_eq!(delete(&c, &uri, &a).await.0, StatusCode::NO_CONTENT);
    assert!(alive(&c, &a).await, "the caller's own session is untouched");
    assert_problem(
        &c.get(ME, &b).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    // Idempotent: the same call answers 204 again and records nothing more.
    assert_eq!(delete(&c, &uri, &a).await.0, StatusCode::NO_CONTENT);
    let audited = c.audit("auth.session_revoked", &user).await;
    assert_eq!(audited.len(), 1, "{audited:?}");
    assert_eq!(audited[0]["details"]["session_id"], b_id.as_str());
    assert_eq!(audited[0]["details"]["current"], false);
    assert_eq!(audited[0]["organization_id"], Value::Null);
    // An ended session is gone from the list but the caller may still address it.
    assert_eq!(ids(&c.get(SESSIONS, &a).await.2), [c.public_id(&a).await]);

    // Ending the session that makes the call is a logout.
    let a_id = c.public_id(&a).await;
    assert_eq!(
        delete(&c, &format!("{SESSIONS}/{a_id}"), &a).await.0,
        StatusCode::NO_CONTENT
    );
    assert_problem(
        &c.get(ME, &a).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    let audited = c.audit("auth.session_revoked", &user).await;
    assert_eq!(audited.len(), 2);
    assert_eq!(audited[1]["details"]["current"], true);
}

#[tokio::test]
async fn a_session_id_is_not_an_oracle_and_never_reaches_another_account() {
    let Some(c) = ctx().await else { return };
    let (_, victim) = c.user("sa-idor-victim", false).await;
    let (_, attacker) = c.user("sa-idor-attacker", false).await;
    let (_, admin) = c.user("sa-idor-admin", true).await;
    let victim_token = c.session(&victim).await;
    let victim_id = c.public_id(&victim_token).await;
    let attacker_token = c.session(&attacker).await;
    let admin_token = c.session(&admin).await;

    // Another account's id and an id that does not exist answer the same, and change nothing.
    let unknown = "00000000-0000-4000-8000-000000000000";
    let foreign = delete(&c, &format!("{SESSIONS}/{victim_id}"), &attacker_token).await;
    let missing = delete(&c, &format!("{SESSIONS}/{unknown}"), &attacker_token).await;
    assert_eq!(foreign.0, StatusCode::NOT_FOUND, "{}", foreign.1);
    assert_eq!(foreign, missing, "no way to tell the two apart");
    assert_eq!(foreign.1["code"], "not_found");
    // Not even a global administrator reaches a foreign session through the own-session route.
    assert_eq!(
        delete(&c, &format!("{SESSIONS}/{victim_id}"), &admin_token)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert!(alive(&c, &victim_token).await);
    assert!(c.audit("auth.session_revoked", &attacker).await.is_empty());

    // Malformed ids are a field error, never SQL text, and the id of the token is not accepted.
    for bad in ["not-a-uuid", "0000", &victim_token[..36], "'%20or%201=1"] {
        let reply = c
            .call(
                "DELETE",
                &format!("{SESSIONS}/{bad}"),
                Some(&attacker_token),
                &KEY,
                Value::Null,
            )
            .await;
        assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{bad}: {}", reply.2);
        assert_eq!(reply.2["errors"]["session_id"], "invalid_format");
    }
    // Authentication first, before the id is even read.
    let anonymous = c
        .call(
            "DELETE",
            &format!("{SESSIONS}/not-a-uuid"),
            None,
            &[],
            Value::Null,
        )
        .await;
    assert_problem(&anonymous, StatusCode::UNAUTHORIZED, "unauthorized");
    // The victim never sees the attacker either, and the own list of a global administrator is
    // still only their own.
    assert_eq!(ids(&c.get(SESSIONS, &victim_token).await.2), [victim_id]);
    assert_eq!(
        ids(&c.get(SESSIONS, &admin_token).await.2),
        [c.public_id(&admin_token).await]
    );
}

#[tokio::test]
async fn ending_the_other_sessions_keeps_the_current_one_and_other_accounts() {
    let Some(c) = ctx().await else { return };
    let (_, user) = c.user("sa-others", false).await;
    let (_, bystander) = c.user("sa-others-by", false).await;
    let a = c.session(&user).await;
    let b = c.session(&user).await;
    let d = c.session(&user).await;
    let bystander_token = c.session(&bystander).await;

    let anonymous = c
        .call(
            "POST",
            &format!("{SESSIONS}/revoke-others"),
            None,
            &[],
            Value::Null,
        )
        .await;
    assert_problem(&anonymous, StatusCode::UNAUTHORIZED, "unauthorized");
    let done = c
        .call(
            "POST",
            &format!("{SESSIONS}/revoke-others"),
            Some(&a),
            &KEY,
            Value::Null,
        )
        .await;
    assert_eq!(done.0, StatusCode::NO_CONTENT);
    assert!(alive(&c, &a).await);
    assert!(!alive(&c, &b).await && !alive(&c, &d).await);
    assert!(
        alive(&c, &bystander_token).await,
        "other accounts keep their sessions"
    );
    let audited = c.audit("auth.sessions_revoked", &user).await;
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0]["details"]["count"], 2);
    // A global administrator ending "the others" ends only their own other sessions.
    let (_, admin) = c.user("sa-others-adm", true).await;
    let (admin_a, admin_b) = (c.session(&admin).await, c.session(&admin).await);
    let done = c
        .call(
            "POST",
            &format!("{SESSIONS}/revoke-others"),
            Some(&admin_a),
            &KEY,
            Value::Null,
        )
        .await;
    assert_eq!(done.0, StatusCode::NO_CONTENT);
    assert!(alive(&c, &admin_a).await && !alive(&c, &admin_b).await);
    assert!(alive(&c, &bystander_token).await && alive(&c, &a).await);
    // Nothing left to end: still 204 (the call is idempotent), audited with a zero count.
    let again = c
        .call(
            "POST",
            &format!("{SESSIONS}/revoke-others"),
            Some(&a),
            &KEY,
            Value::Null,
        )
        .await;
    assert_eq!(again.0, StatusCode::NO_CONTENT);
    assert_eq!(
        c.audit("auth.sessions_revoked", &user).await[1]["details"]["count"],
        0
    );
}

#[tokio::test]
async fn global_administrators_list_and_end_any_account_sessions_and_everybody_else_is_refused() {
    let Some(c) = ctx().await else { return };
    let (_, admin) = c.user("sa-adm", true).await;
    let admin_token = c.session(&admin).await;
    let (_, user) = c.user("sa-adm-user", false).await;
    let (_, other) = c.user("sa-adm-other", false).await;
    let org = c.org("sa-adm").await;
    let (_, org_admin) = c.user("sa-adm-oa", false).await;
    c.link(&org, &org_admin, "organization_administrator").await;
    c.link(&org, &user, "reader").await;
    let org_admin_token = c.session(&org_admin).await;
    let one = c.session(&user).await;
    let two = c.session(&user).await;
    let other_token = c.session(&other).await;
    let (one_id, two_id) = (c.public_id(&one).await, c.public_id(&two).await);
    let other_id = c.public_id(&other_token).await;
    let list = format!("/api/v1/users/{user}/sessions");

    assert_problem(
        &c.call("GET", &list, None, &[], Value::Null).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    // No local role, and not even the account itself, uses the administrative route.
    for token in [&org_admin_token, &one] {
        assert_problem(
            &c.get(&list, token).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_eq!(delete(&c, &list, token).await.0, StatusCode::FORBIDDEN);
        assert_eq!(
            delete(&c, &format!("{list}/{one_id}"), token).await.0,
            StatusCode::FORBIDDEN
        );
    }
    assert!(alive(&c, &one).await && alive(&c, &two).await);

    let page = c.get(&list, &admin_token).await;
    assert_eq!(page.0, StatusCode::OK, "{}", page.2);
    assert_eq!(ids(&page.2), [two_id.clone(), one_id.clone()]);
    assert!(page.2["data"][0].get("current").is_none(), "{}", page.2);
    assert!(
        !page.2.to_string().contains(&one),
        "no token in the administrative view"
    );
    assert!(
        !c.audit("user.sessions_listed", &admin).await.is_empty(),
        "global read is audited"
    );
    assert_problem(
        &c.get(
            "/api/v1/users/00000000-0000-0000-0000-000000000000/sessions",
            &admin_token,
        )
        .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );

    // The pair must match: another account's session id under this account is "not found".
    let mismatch = delete(&c, &format!("{list}/{other_id}"), &admin_token).await;
    assert_eq!(mismatch.0, StatusCode::NOT_FOUND, "{}", mismatch.1);
    assert!(alive(&c, &other_token).await);
    assert_eq!(
        delete(&c, &format!("{list}/not-a-uuid"), &admin_token)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    assert_eq!(
        delete(&c, &format!("{list}/{one_id}"), &admin_token)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert!(!alive(&c, &one).await && alive(&c, &two).await);
    assert_eq!(
        delete(&c, &format!("{list}/{one_id}"), &admin_token)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let audited = c.audit("user.session_revoked", &admin).await;
    assert_eq!(audited.len(), 1, "{audited:?}");
    assert_eq!(audited[0]["details"]["user_id"], user.as_str());
    assert_eq!(audited[0]["details"]["session_id"], one_id.as_str());

    // All of one account's sessions at once; the other account is untouched.
    let three = c.session(&user).await;
    assert_eq!(
        delete(&c, &list, &admin_token).await.0,
        StatusCode::NO_CONTENT
    );
    assert!(!alive(&c, &two).await && !alive(&c, &three).await);
    assert!(alive(&c, &other_token).await);
    assert_eq!(
        c.audit("user.sessions_revoked", &admin).await[0]["details"]["count"],
        2
    );
    assert!(ids(&c.get(&list, &admin_token).await.2).is_empty());
    assert_eq!(
        delete(
            &c,
            "/api/v1/users/00000000-0000-0000-0000-000000000000/sessions",
            &admin_token
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn suspending_an_account_ends_every_session_and_the_admin_view_shows_none() {
    let Some(c) = ctx().await else { return };
    let (_, admin) = c.user("sa-susp-adm", true).await;
    let admin_token = c.session(&admin).await;
    let (_, user) = c.user("sa-susp", false).await;
    let tokens = [c.session(&user).await, c.session(&user).await];
    let before = c
        .get(&format!("/api/v1/users/{user}/sessions"), &admin_token)
        .await;
    assert_eq!(ids(&before.2).len(), 2);
    let suspended = c
        .patch(
            &format!("/api/v1/users/{user}"),
            &admin_token,
            1,
            json!({"status": "suspended"}),
        )
        .await;
    assert_eq!(suspended.0, StatusCode::OK, "{}", suspended.2);
    for token in &tokens {
        assert!(!alive(&c, token).await);
    }
    let after = c
        .get(&format!("/api/v1/users/{user}/sessions"), &admin_token)
        .await;
    assert!(ids(&after.2).is_empty(), "{}", after.2);
}

#[tokio::test]
async fn the_password_change_gate_closes_the_session_routes() {
    let Some(c) = ctx().await else { return };
    let gated = c.gated_token().await;
    let (_, user) = c.user("sa-gate-target", false).await;
    let id = "00000000-0000-4000-8000-000000000000";
    let routes: [(&str, String); 6] = [
        ("GET", SESSIONS.to_owned()),
        ("DELETE", format!("{SESSIONS}/{id}")),
        ("POST", format!("{SESSIONS}/revoke-others")),
        ("GET", format!("/api/v1/users/{user}/sessions")),
        ("DELETE", format!("/api/v1/users/{user}/sessions")),
        ("DELETE", format!("/api/v1/users/{user}/sessions/{id}")),
    ];
    for (method, uri) in routes {
        let reply = c.call(method, &uri, Some(&gated), &[], Value::Null).await;
        assert_problem(&reply, StatusCode::FORBIDDEN, "password_change_required");
    }
}

#[tokio::test]
async fn the_origin_reported_by_the_web_is_kept_when_usable_and_dropped_otherwise() {
    let Some(c) = ctx().await else { return };
    let (admin_name, admin) = c.user("sa-org-adm", true).await;
    let _ = admin_name;
    let admin_token = c.session(&admin).await;
    let mut seen = Vec::new();
    let long_value = "x".repeat(201);
    for (label, header) in [
        ("with", Some("Firefox 140 / 203.0.113.9")),
        ("without", None),
        ("control", Some("bad\tvalue")),
        ("long", Some(long_value.as_str())),
    ] {
        let (name, id) = c.user(&format!("sa-origin-{label}"), false).await;
        let mut headers = Vec::new();
        if let Some(value) = header {
            headers.push(("X-Client-Info", value));
        }
        let reply = c
            .call(
                "POST",
                "/api/v1/auth/login",
                None,
                &headers,
                json!({"username": name, "password": PASSWORD, "totp": totp_code(&name, now())}),
            )
            .await;
        assert_eq!(reply.0, StatusCode::OK, "{label}: {}", reply.2);
        let token = reply.2["token"].as_str().unwrap().to_owned();
        let own = c.get(SESSIONS, &token).await;
        seen.push((label, own.2["data"][0]["origin"].clone()));
        // The administrator sees the same text.
        let admin_view = c
            .get(&format!("/api/v1/users/{id}/sessions"), &admin_token)
            .await;
        assert_eq!(
            admin_view.2["data"][0]["origin"],
            own.2["data"][0]["origin"]
        );
    }
    assert_eq!(
        seen,
        [
            ("with", json!("Firefox 140 / 203.0.113.9")),
            ("without", Value::Null),
            ("control", Value::Null),
            ("long", Value::Null)
        ]
    );
}

#[tokio::test]
async fn the_database_never_reopens_a_session_nor_lets_the_runtime_rewrite_the_public_id() {
    let Some(c) = ctx().await else { return };
    let (_, user) = c.user("sa-db", false).await;
    let token = c.session(&user).await;
    let other = c.session(&user).await;
    let id = c.public_id(&token).await;
    assert_eq!(
        delete(&c, &format!("{SESSIONS}/{id}"), &other).await.0,
        StatusCode::NO_CONTENT
    );

    for (statement, code) in [
        (
            "UPDATE tarantula.sessions SET revoked_at=NULL WHERE public_id=$1::uuid",
            "23514",
        ),
        (
            "UPDATE tarantula.sessions SET public_id=gen_random_uuid() WHERE public_id=$1::uuid",
            "42501",
        ),
        (
            "UPDATE tarantula.sessions SET origin_info='forged' WHERE public_id=$1::uuid",
            "42501",
        ),
    ] {
        let mut tx = c.db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','false',true), set_config('tarantula.session_token_hash',$2,true)")
            .bind(&user)
            .bind(token_hash(&other).iter().map(|b| format!("{b:02x}")).collect::<String>())
            .execute(&mut *tx)
            .await
            .unwrap();
        let error = sqlx::query(statement)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some(code),
            "{statement}"
        );
    }
    // Two copies of the same id cannot exist.
    let mut tx = owner_tx(&c.db.migration).await;
    let duplicate = sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at,public_id) SELECT $1,user_id,expires_at,public_id FROM tarantula.sessions WHERE public_id=$2::uuid")
        .bind(vec![7u8; 32])
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        duplicate
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("23505")
    );
}

#[tokio::test]
async fn concurrent_requests_end_a_session_once_and_audit_once() {
    let Some(c) = ctx().await else { return };
    let (_, user) = c.user("sa-race", false).await;
    let caller = c.session(&user).await;
    let target = c.session(&user).await;
    let id = c.public_id(&target).await;
    let uri = format!("{SESSIONS}/{id}");
    let (a, b, d) = tokio::join!(
        delete(&c, &uri, &caller),
        delete(&c, &uri, &caller),
        delete(&c, &uri, &caller)
    );
    assert_eq!(
        (a.0, b.0, d.0),
        (
            StatusCode::NO_CONTENT,
            StatusCode::NO_CONTENT,
            StatusCode::NO_CONTENT
        )
    );
    assert_eq!(c.audit("auth.session_revoked", &user).await.len(), 1);
    assert!(alive(&c, &caller).await);
    let _ = key("unused");
}

#[tokio::test]
async fn the_session_mutations_require_a_well_formed_idempotency_key() {
    let Some(c) = ctx().await else { return };
    let (_, admin) = c.user("sa-key-adm", true).await;
    let admin_token = c.session(&admin).await;
    let (_, user) = c.user("sa-key", false).await;
    let caller = c.session(&user).await;
    let other = c.session(&user).await;
    let other_id = c.public_id(&other).await;
    let list = format!("/api/v1/users/{user}/sessions");
    let routes: [(&str, String, &str); 4] = [
        ("DELETE", format!("{SESSIONS}/{other_id}"), caller.as_str()),
        ("POST", format!("{SESSIONS}/revoke-others"), caller.as_str()),
        ("DELETE", list.clone(), admin_token.as_str()),
        ("DELETE", format!("{list}/{other_id}"), admin_token.as_str()),
    ];
    let too_long = "k".repeat(129);
    for (method, uri, token) in &routes {
        for headers in [
            vec![],
            vec![("Idempotency-Key", "")],
            vec![("Idempotency-Key", "has space")],
            vec![("Idempotency-Key", too_long.as_str())],
        ] {
            let reply = c
                .call(method, uri, Some(token), &headers, Value::Null)
                .await;
            assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        }
        assert!(
            alive(&c, &other).await,
            "{method} {uri}: nothing is ended without a key"
        );
    }
    assert_eq!(
        c.call(
            "POST",
            &format!("{SESSIONS}/revoke-others"),
            Some(&caller),
            &KEY,
            Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert!(!alive(&c, &other).await);
}
