//! 01R-T2: account profile (name, e-mail), immutable login, last access and the memberships of an
//! account (DEC-115). Real PostgreSQL, runtime login without privileges.

mod common;
mod trilha_a;

use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use trilha_a::{assert_problem, ctx, ctx_exclusive, key, owner_tx};

fn user_uri(id: &str) -> String {
    format!("/api/v1/users/{id}")
}

#[tokio::test]
async fn only_global_administrators_read_a_user_and_every_other_role_is_refused() {
    let Some(c) = ctx().await else { return };
    let (_, global_id) = c.user("pf-global", true).await;
    let global = c.session(&global_id).await;
    let (_, member_id) = c.user("pf-member", false).await;
    let (_, other_id) = c.user("pf-other", false).await;
    let org_a = c.org("pf-a").await;
    let org_b = c.org("pf-b").await;
    c.link(&org_a, &member_id, "reader").await;
    c.link(&org_b, &other_id, "reader").await;
    let mut tokens = Vec::new();
    for role in ["organization_administrator", "operator", "reader"] {
        let (_, id) = c.user(&format!("pf-{role}"), false).await;
        c.link(&org_a, &id, role).await;
        tokens.push((role, c.session(&id).await));
    }

    // Authentication comes first, before the path or anything else is looked at.
    let anonymous = c
        .call("GET", &user_uri(&member_id), None, &[], Value::Null)
        .await;
    assert_problem(&anonymous, StatusCode::UNAUTHORIZED, "unauthorized");
    let anonymous = c
        .call("GET", "/api/v1/users/%FFx", None, &[], Value::Null)
        .await;
    assert_problem(&anonymous, StatusCode::UNAUTHORIZED, "unauthorized");

    let ok = c.get(&user_uri(&member_id), &global).await;
    assert_eq!(ok.0, StatusCode::OK, "{}", ok.2);
    assert_eq!(ok.1.get("etag").unwrap(), "\"1\"");
    assert_eq!(ok.2["id"], member_id.as_str());
    assert_eq!(ok.2["email"], Value::Null);
    assert_eq!(ok.2["status"], "active");
    assert_eq!(ok.2["is_global_administrator"], false);
    assert_eq!(ok.2["revision"], 1);
    assert_eq!(ok.2["last_login_at_unix_seconds"], Value::Null);
    let text = ok.2.to_string();
    for secret in ["password", "totp", "token"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }

    assert_problem(
        &c.get(&user_uri("00000000-0000-0000-0000-000000000000"), &global)
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );

    // IDOR: no local role reads an account, whether it belongs to their organization or not.
    for (role, token) in &tokens {
        for target in [&member_id, &other_id] {
            let denied = c.get(&user_uri(target), token).await;
            assert_problem(&denied, StatusCode::FORBIDDEN, "forbidden");
            assert!(!denied.2.to_string().contains(target.as_str()), "{role}");
        }
    }

    // A global administrator reading an account is audited like the user listing (DEC-105).
    assert!(
        !c.audit("user.read", &global_id).await.is_empty(),
        "the global read leaves an audit event"
    );
}

#[tokio::test]
async fn the_password_change_gate_closes_every_new_user_route() {
    let Some(c) = ctx().await else { return };
    let gated = c.gated_token().await;
    let (_, target) = c.user("pf-gate-target", false).await;
    let routes: [(&str, String, Value); 4] = [
        ("GET", user_uri(&target), Value::Null),
        ("PATCH", user_uri(&target), json!({"display_name": "x"})),
        (
            "GET",
            format!("{}/memberships", user_uri(&target)),
            Value::Null,
        ),
        (
            "PATCH",
            "/api/v1/auth/me".to_owned(),
            json!({"display_name": "x"}),
        ),
    ];
    for (method, uri, body) in routes {
        let reply = c
            .call(
                method,
                &uri,
                Some(&gated),
                &[("If-Match", "\"1\""), ("Idempotency-Key", "k")],
                body,
            )
            .await;
        assert_problem(&reply, StatusCode::FORBIDDEN, "password_change_required");
    }
}

#[tokio::test]
async fn last_login_is_written_by_the_database_on_login_and_never_moves_the_revision() {
    let Some(c) = ctx().await else { return };
    let (_, global_id) = c.user("pf-ll-admin", true).await;
    let global = c.session(&global_id).await;
    let (name, id) = c.user("pf-ll", false).await;
    let (bystander_name, bystander) = c.user("pf-ll-by", false).await;

    // A refused login is not an access.
    let (status, _) = login(
        &c.app,
        &bystander_name,
        "wrong password entirely",
        &bystander_name,
        now(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let before = now() as i64;
    let (status, body) = login(&c.app, &name, PASSWORD, &name, now()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let seen = c.get(&user_uri(&id), &global).await;
    let at = seen.2["last_login_at_unix_seconds"]
        .as_i64()
        .expect("last login");
    assert!(
        (before - 2..=now() as i64 + 2).contains(&at),
        "{at} vs {before}"
    );
    assert_eq!(
        seen.2["revision"], 1,
        "logging in is not an edit of the profile"
    );
    assert_eq!(seen.1.get("etag").unwrap(), "\"1\"");

    let untouched = c.get(&user_uri(&bystander), &global).await;
    assert_eq!(untouched.2["last_login_at_unix_seconds"], Value::Null);

    // The runtime cannot write the column: only the session insert (a trigger) does.
    let mut tx = c.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','true',true)")
        .bind(&global_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let forged = sqlx::query("UPDATE tarantula.users SET last_login_at = now() WHERE id=$1")
        .bind(&bystander)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        forged.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
}

#[tokio::test]
async fn patch_user_edits_the_profile_normalizes_the_email_and_audits_without_pii() {
    let Some(c) = ctx().await else { return };
    let (_, global_id) = c.user("pf-patch-admin", true).await;
    let global = c.session(&global_id).await;
    let (name, id) = c.user("pf-patch", false).await;

    let reply = c
        .patch(
            &user_uri(&id),
            &global,
            1,
            json!({"display_name": "  Ana Souza Pinheiro  ", "email": "  Ana.Souza+Rede@Example.COM "}),
        )
        .await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
    assert_eq!(reply.2["display_name"], "Ana Souza Pinheiro");
    assert_eq!(reply.2["email"], "ana.souza+rede@example.com");
    assert_eq!(reply.2["username"], name.as_str());
    assert_eq!(reply.2["revision"], 2);
    assert_eq!(reply.1.get("etag").unwrap(), "\"2\"");

    // The stored value is normalized whoever wrote it: the database lowercases on any write.
    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query("UPDATE tarantula.users SET email='  MIXED@Case.Example ' WHERE id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let stored: String = sqlx::query_scalar("SELECT email FROM tarantula.users WHERE id=$1")
        .bind(&id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(stored, "mixed@case.example");

    // `null` clears the e-mail, the name is untouched; the revision moves once.
    let cleared = c
        .patch(&user_uri(&id), &global, 2, json!({"email": null}))
        .await;
    assert_eq!(cleared.0, StatusCode::OK, "{}", cleared.2);
    assert_eq!(cleared.2["email"], Value::Null);
    assert_eq!(cleared.2["display_name"], "Ana Souza Pinheiro");
    assert_eq!(cleared.2["revision"], 3);
    let blank = c
        .patch(&user_uri(&id), &global, 3, json!({"email": "x@y.example"}))
        .await;
    assert_eq!(blank.2["email"], "x@y.example");
    let blank = c
        .patch(&user_uri(&id), &global, 4, json!({"email": "   "}))
        .await;
    assert_eq!(
        blank.2["email"],
        Value::Null,
        "a blank e-mail clears like null"
    );

    // Audit: which fields, never their values.
    let audited = c.audit("user.profile_updated", &global_id).await;
    assert_eq!(audited.len(), 4, "{audited:?}");
    assert_eq!(audited[0]["details"]["user_id"], id.as_str());
    assert_eq!(
        audited[0]["details"]["fields"],
        json!(["display_name", "email"])
    );
    assert_eq!(audited[0]["details"]["revision"], 2);
    let text = c.audit_text(&global_id).await;
    for pii in ["Ana", "Souza", "ana.souza", "example.com", "mixed", "x@y"] {
        assert!(
            !text.contains(pii),
            "{pii} leaked into the audit trail: {text}"
        );
    }
}

#[tokio::test]
async fn patch_user_validates_by_field_and_never_changes_the_login() {
    let Some(c) = ctx().await else { return };
    let (_, global_id) = c.user("pf-val-admin", true).await;
    let global = c.session(&global_id).await;
    let (name, id) = c.user("pf-val", false).await;
    let uri = user_uri(&id);

    for (email, code) in [
        ("plain", "invalid_format"),
        ("a@", "invalid_format"),
        ("@b.example", "invalid_format"),
        ("a@b@c.example", "invalid_format"),
        ("a b@c.example", "invalid_format"),
        ("a@b..example", "invalid_format"),
        ("a@-b.example", "invalid_format"),
        ("a\u{0}@b.example", "invalid_format"),
        (".a@b.example", "invalid_format"),
        (&format!("{}@b.example", "a".repeat(250)), "too_long"),
    ] {
        let reply = c.patch(&uri, &global, 1, json!({"email": email})).await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(reply.2["errors"]["email"], code, "{email:?}: {}", reply.2);
        assert!(
            !reply.2.to_string().contains("b.example"),
            "the value is never echoed"
        );
    }
    let both = c
        .patch(
            &uri,
            &global,
            1,
            json!({"display_name": "   ", "email": "nope"}),
        )
        .await;
    assert_eq!(both.2["errors"]["display_name"], "required");
    assert_eq!(both.2["errors"]["email"], "invalid_format");
    let long = c
        .patch(&uri, &global, 1, json!({"display_name": "x".repeat(121)}))
        .await;
    assert_eq!(long.2["errors"]["display_name"], "too_long");

    // The login is immutable: the field is refused by name, the body is not applied at all.
    let renamed = c
        .patch(
            &uri,
            &global,
            1,
            json!({"username": "someone.else", "display_name": "Changed"}),
        )
        .await;
    assert_problem(&renamed, StatusCode::BAD_REQUEST, "invalid_request");
    assert_eq!(renamed.2["errors"]["username"], "immutable");
    // Fields that are not part of the profile are refused as well, not silently ignored.
    for body in [
        json!({"is_global_administrator": true}),
        json!({"password_hash": "x"}),
        json!({}),
    ] {
        let reply = c.patch(&uri, &global, 1, body).await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let unchanged = c.get(&uri, &global).await;
    assert_eq!(unchanged.2["display_name"], "Fixture");
    assert_eq!(unchanged.2["username"], name.as_str());
    assert_eq!(
        unchanged.2["revision"], 1,
        "no refused request moved the revision"
    );

    // Defense in depth: nobody can rename an account in SQL, the owner included; the runtime
    // lacks the privilege for the credential columns and for the login.
    let mut tx = owner_tx(&c.db.migration).await;
    let owner = sqlx::query("UPDATE tarantula.users SET username='forced.rename' WHERE id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        owner.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23514")
    );
    for statement in [
        "UPDATE tarantula.users SET username='forced.rename' WHERE id=$1",
        "UPDATE tarantula.users SET password_hash='x' WHERE id=$1",
        "UPDATE tarantula.users SET is_global_administrator=true WHERE id=$1",
    ] {
        let mut tx = c.db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','true',true)")
            .bind(&global_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        let denied = sqlx::query(statement)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert_eq!(
            denied.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{statement}"
        );
    }
}

#[tokio::test]
async fn patch_user_preconditions_authority_and_idempotency() {
    let Some(c) = ctx().await else { return };
    let (_, global_id) = c.user("pf-pre-admin", true).await;
    let global = c.session(&global_id).await;
    let (_, id) = c.user("pf-pre", false).await;
    let org = c.org("pf-pre").await;
    let (_, org_admin_id) = c.user("pf-pre-oa", false).await;
    c.link(&org, &org_admin_id, "organization_administrator")
        .await;
    c.link(&org, &id, "reader").await;
    let org_admin = c.session(&org_admin_id).await;
    let uri = user_uri(&id);
    let body = json!({"display_name": "Primeiro nome"});

    // 401 before anything else, even with an unreadable body.
    let anonymous = c
        .call("PATCH", &uri, None, &[("If-Match", "\"1\"")], body.clone())
        .await;
    assert_problem(&anonymous, StatusCode::UNAUTHORIZED, "unauthorized");
    // Only a global administrator edits an account, whatever the organization.
    let denied = c.patch(&uri, &org_admin, 1, body.clone()).await;
    assert_problem(&denied, StatusCode::FORBIDDEN, "forbidden");
    // The revision is mandatory, and the idempotency key too.
    let missing = c
        .call(
            "PATCH",
            &uri,
            Some(&global),
            &[("Idempotency-Key", "k")],
            body.clone(),
        )
        .await;
    assert_problem(
        &missing,
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
    );
    let no_key = c
        .call(
            "PATCH",
            &uri,
            Some(&global),
            &[("If-Match", "\"1\"")],
            body.clone(),
        )
        .await;
    assert_problem(&no_key, StatusCode::BAD_REQUEST, "invalid_request");
    let unknown = c
        .patch(
            &user_uri("00000000-0000-0000-0000-000000000000"),
            &global,
            1,
            body.clone(),
        )
        .await;
    assert_problem(&unknown, StatusCode::NOT_FOUND, "not_found");

    // Idempotent replay: the same key and request answer the same response without a second edit.
    let first_key = key("replay");
    let headers = [
        ("If-Match", "\"1\""),
        ("Idempotency-Key", first_key.as_str()),
    ];
    let first = c
        .call("PATCH", &uri, Some(&global), &headers, body.clone())
        .await;
    assert_eq!(first.0, StatusCode::OK, "{}", first.2);
    assert_eq!(first.2["revision"], 2);
    let again = c
        .call("PATCH", &uri, Some(&global), &headers, body.clone())
        .await;
    assert_eq!(
        (again.0, again.2.clone()),
        (StatusCode::OK, first.2.clone())
    );
    assert_eq!(again.1.get("etag").unwrap(), "\"2\"");
    assert_eq!(c.audit("user.profile_updated", &global_id).await.len(), 1);
    // The same key with a different request is a conflict, never a silent second edit.
    let diverging = c
        .call(
            "PATCH",
            &uri,
            Some(&global),
            &headers,
            json!({"display_name": "Outro"}),
        )
        .await;
    assert_problem(&diverging, StatusCode::CONFLICT, "idempotency_conflict");

    // A stale revision is refused without changing anything.
    let stale = c
        .patch(&uri, &global, 1, json!({"display_name": "Obsoleto"}))
        .await;
    assert_problem(&stale, StatusCode::PRECONDITION_FAILED, "revision_conflict");
    let current = c.get(&uri, &global).await;
    assert_eq!(current.2["display_name"], "Primeiro nome");
    assert_eq!(current.2["revision"], 2);

    // Two edits racing on the same revision: exactly one wins.
    let (a, b) = tokio::join!(
        c.patch(&uri, &global, 2, json!({"display_name": "Corrida A"})),
        c.patch(&uri, &global, 2, json!({"display_name": "Corrida B"})),
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::PRECONDITION_FAILED],
        "{} {}",
        a.2,
        b.2
    );
}

#[tokio::test]
async fn status_changes_keep_their_guarantees_after_sharing_the_route() {
    let Some(c) = ctx().await else { return };
    let (_, global_id) = c.user("pf-st-admin", true).await;
    let global = c.session(&global_id).await;
    let (_, id) = c.user("pf-st", false).await;
    let victim_a = c.session(&id).await;
    let victim_b = c.session(&id).await;
    let uri = user_uri(&id);

    let suspended = c
        .patch(&uri, &global, 1, json!({"status": "suspended"}))
        .await;
    assert_eq!(suspended.0, StatusCode::OK, "{}", suspended.2);
    assert_eq!(suspended.2["status"], "suspended");
    assert_eq!(suspended.2["revision"], 2);
    for token in [&victim_a, &victim_b] {
        let me = c.get("/api/v1/auth/me", token).await;
        assert_problem(&me, StatusCode::UNAUTHORIZED, "unauthorized");
    }
    assert_eq!(
        c.audit("user.status_changed", &global_id).await[0]["details"]["status"],
        "suspended"
    );
    let reactivated = c.patch(&uri, &global, 2, json!({"status": "active"})).await;
    assert_eq!(reactivated.2["status"], "active");
    // Reactivating does not bring the revoked sessions back: only a new login does.
    for token in [&victim_a, &victim_b] {
        let me = c.get("/api/v1/auth/me", token).await;
        assert_problem(&me, StatusCode::UNAUTHORIZED, "unauthorized");
    }
    assert_eq!(
        c.count(
            "SELECT count(*) FROM tarantula.sessions WHERE user_id=$1 AND revoked_at IS NULL",
            &[&id]
        )
        .await,
        0
    );
    let bad = c
        .patch(&uri, &global, 3, json!({"status": "deleted"}))
        .await;
    assert_eq!(bad.2["errors"]["status"], "invalid_value");

    // Status and profile in one request: one edit, one revision, both applied.
    let both = c
        .patch(
            &uri,
            &global,
            3,
            json!({"status": "suspended", "display_name": "Ambos"}),
        )
        .await;
    assert_eq!(both.0, StatusCode::OK, "{}", both.2);
    assert_eq!(
        (both.2["status"].as_str(), both.2["revision"].as_i64()),
        (Some("suspended"), Some(4))
    );
    assert_eq!(both.2["display_name"], "Ambos");

    // A non-administrator cannot change any status.
    let (_, plain_id) = c.user("pf-st-plain", false).await;
    let plain = c.session(&plain_id).await;
    assert_problem(
        &c.patch(&uri, &plain, 1, json!({"status": "active"})).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
}

#[tokio::test]
async fn own_profile_is_read_and_edited_by_any_active_account() {
    let Some(c) = ctx().await else { return };
    let (name, id) = c.user("pf-me", false).await;
    let token = c.session(&id).await;
    let (_, other_id) = c.user("pf-me-other", false).await;

    let me = c.get("/api/v1/auth/me", &token).await;
    assert_eq!(me.0, StatusCode::OK, "{}", me.2);
    assert_eq!(me.2["email"], Value::Null);
    assert_eq!(me.2["revision"], 1);
    assert_eq!(me.1.get("etag").unwrap(), "\"1\"");
    assert!(me.2["last_login_at_unix_seconds"].is_i64(), "{}", me.2);

    // 401 first, whatever the body.
    let anonymous = c
        .call(
            "PATCH",
            "/api/v1/auth/me",
            None,
            &[("If-Match", "\"1\"")],
            json!({"display_name": "x"}),
        )
        .await;
    assert_problem(&anonymous, StatusCode::UNAUTHORIZED, "unauthorized");

    let key_1 = key("me");
    let headers = [("If-Match", "\"1\""), ("Idempotency-Key", key_1.as_str())];
    let body = json!({"display_name": "  Meu Nome  ", "email": "Eu@Casa.Example"});
    let edited = c
        .call(
            "PATCH",
            "/api/v1/auth/me",
            Some(&token),
            &headers,
            body.clone(),
        )
        .await;
    assert_eq!(edited.0, StatusCode::OK, "{}", edited.2);
    assert_eq!(edited.2["display_name"], "Meu Nome");
    assert_eq!(edited.2["email"], "eu@casa.example");
    assert_eq!(edited.2["username"], name.as_str());
    assert_eq!(edited.2["revision"], 2);
    assert_eq!(edited.1.get("etag").unwrap(), "\"2\"");
    let replay = c
        .call("PATCH", "/api/v1/auth/me", Some(&token), &headers, body)
        .await;
    assert_eq!((replay.0, replay.2), (StatusCode::OK, edited.2.clone()));
    assert_eq!(c.audit("auth.profile_updated", &id).await.len(), 1);
    let read_back = c.get("/api/v1/auth/me", &token).await;
    assert_eq!(read_back.2["display_name"], "Meu Nome");
    assert_eq!(read_back.2["email"], "eu@casa.example");

    // Preconditions and validation by field.
    let stale = c
        .patch(
            "/api/v1/auth/me",
            &token,
            1,
            json!({"display_name": "Velho"}),
        )
        .await;
    assert_problem(&stale, StatusCode::PRECONDITION_FAILED, "revision_conflict");
    let no_match = c
        .call(
            "PATCH",
            "/api/v1/auth/me",
            Some(&token),
            &[("Idempotency-Key", "k")],
            json!({"display_name": "x"}),
        )
        .await;
    assert_problem(
        &no_match,
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
    );
    let invalid = c
        .patch(
            "/api/v1/auth/me",
            &token,
            2,
            json!({"email": "not-an-email", "display_name": ""}),
        )
        .await;
    assert_eq!(invalid.2["errors"]["email"], "invalid_format");
    assert_eq!(invalid.2["errors"]["display_name"], "required");
    for body in [
        json!({"username": "someone.else"}),
        json!({"status": "active"}),
        json!({"is_global_administrator": true}),
        json!({}),
    ] {
        let refused = c.patch("/api/v1/auth/me", &token, 2, body).await;
        assert_problem(&refused, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // The audit trail names the fields, never the values.
    let audited = c.audit("auth.profile_updated", &id).await;
    assert_eq!(
        audited[0]["details"]["fields"],
        json!(["display_name", "email"])
    );
    assert_eq!(audited[0]["organization_id"], Value::Null);
    let text = c.audit_text(&id).await;
    for pii in ["Meu Nome", "eu@casa", "casa.example"] {
        assert!(!text.contains(pii), "{pii}: {text}");
    }
    // Nothing of the other account moved.
    assert_eq!(
        c.text(
            "SELECT revision::text FROM tarantula.users WHERE id=$1",
            &[&other_id]
        )
        .await,
        "1"
    );
}

#[tokio::test]
async fn memberships_of_an_account_across_organizations_for_global_administrators() {
    let Some(c) = ctx().await else { return };
    let (_, global_id) = c.user("pf-mem-admin", true).await;
    let global = c.session(&global_id).await;
    let (_, id) = c.user("pf-mem", false).await;
    let (_, stranger_id) = c.user("pf-mem-stranger", false).await;
    let (_, oa_id) = c.user("pf-mem-oa", false).await;
    let mut orgs = Vec::new();
    for (index, role) in ["reader", "operator", "organization_administrator"]
        .iter()
        .enumerate()
    {
        let org = c.org(&format!("pf-mem-{index}")).await;
        c.link(&org, &id, role).await;
        orgs.push(org);
    }
    let other_org = c.org("pf-mem-other").await;
    c.link(&other_org, &stranger_id, "reader").await;
    c.link(&orgs[0], &oa_id, "organization_administrator").await;
    // One revoked link and one suspended organization stay visible with their state.
    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query(
        "UPDATE tarantula.memberships SET status='revoked' WHERE organization_id=$1 AND user_id=$2",
    )
    .bind(&orgs[1])
    .bind(&id)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
        .bind(&orgs[2])
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let uri = format!("{}/memberships", user_uri(&id));
    assert_problem(
        &c.call("GET", &uri, None, &[], Value::Null).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    let page = c.get(&uri, &global).await;
    assert_eq!(page.0, StatusCode::OK, "{}", page.2);
    let rows = page.2["data"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "{}", page.2);
    let mut seen: Vec<(String, String, String, String)> = rows
        .iter()
        .map(|row| {
            (
                row["organization_id"].as_str().unwrap().to_owned(),
                row["role"].as_str().unwrap().to_owned(),
                row["status"].as_str().unwrap().to_owned(),
                row["organization_status"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    seen.sort();
    let mut expected = vec![
        (
            orgs[0].clone(),
            "reader".to_owned(),
            "active".to_owned(),
            "active".to_owned(),
        ),
        (
            orgs[1].clone(),
            "operator".to_owned(),
            "revoked".to_owned(),
            "active".to_owned(),
        ),
        (
            orgs[2].clone(),
            "organization_administrator".to_owned(),
            "active".to_owned(),
            "suspended".to_owned(),
        ),
    ];
    expected.sort();
    assert_eq!(seen, expected);
    assert!(rows[0]["organization_name"].is_string());
    assert!(rows[0]["revision"].is_i64());
    assert!(
        !page.2.to_string().contains(&stranger_id),
        "other accounts never appear"
    );
    assert!(!page.2.to_string().contains(&other_org));

    // Cursor pagination: three pages of one, no repeats, no gaps.
    let mut ids = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..3 {
        let path = match &cursor {
            Some(cursor) => format!("{uri}?limit=1&cursor={cursor}"),
            None => format!("{uri}?limit=1"),
        };
        let page = c.get(&path, &global).await;
        assert_eq!(page.0, StatusCode::OK, "{}", page.2);
        assert_eq!(page.2["data"].as_array().unwrap().len(), 1);
        ids.push(
            page.2["data"][0]["organization_id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
        cursor = page.2["next_cursor"].as_str().map(str::to_owned);
    }
    assert!(cursor.is_none(), "the last page has no cursor");
    ids.sort();
    let mut all = orgs.clone();
    all.sort();
    assert_eq!(ids, all);
    assert_eq!(
        c.get(&format!("{uri}?cursor=zz"), &global).await.0,
        StatusCode::BAD_REQUEST
    );

    // 404 for an unknown account; 403 for every local role, even the administrator of the
    // organization the account belongs to.
    assert_problem(
        &c.get(
            "/api/v1/users/00000000-0000-0000-0000-000000000000/memberships",
            &global,
        )
        .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    let oa = c.session(&oa_id).await;
    assert_problem(&c.get(&uri, &oa).await, StatusCode::FORBIDDEN, "forbidden");
    // The global read is audited.
    assert!(
        !c.audit("user.memberships_listed", &global_id)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn the_last_active_global_administrator_cannot_be_suspended() {
    let Some(c) = ctx_exclusive().await else {
        return;
    };
    let (_, last_id) = c.user("pf-last", true).await;
    let last = c.session(&last_id).await;
    // Park every other active global administrator (the suites share one database).
    let mut tx = owner_tx(&c.db.migration).await;
    let parked: Vec<String> = sqlx::query_scalar(
        "UPDATE tarantula.users SET status='suspended' WHERE is_global_administrator AND status='active' AND id<>$1 RETURNING id",
    )
    .bind(&last_id)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let refused = c
        .patch(
            &user_uri(&last_id),
            &last,
            1,
            json!({"status": "suspended"}),
        )
        .await;
    assert_eq!(refused.0, StatusCode::CONFLICT, "{}", refused.2);
    assert_eq!(
        c.text(
            "SELECT status FROM tarantula.users WHERE id=$1",
            &[&last_id]
        )
        .await,
        "active"
    );

    // With a second active administrator the same request is allowed.
    let (_, second_id) = c.user("pf-last-second", true).await;
    let allowed = c
        .patch(
            &user_uri(&last_id),
            &last,
            1,
            json!({"status": "suspended"}),
        )
        .await;
    assert_eq!(allowed.0, StatusCode::OK, "{}", allowed.2);
    assert_eq!(allowed.2["status"], "suspended");

    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query("UPDATE tarantula.users SET status='active' WHERE id = ANY($1)")
        .bind(&parked)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let _ = second_id;
}

/// Every route this track added authenticates first, answers malformed input as a Problem
/// (`invalid_request`) and never echoes what was sent.
#[tokio::test]
async fn malformed_input_authenticates_first_and_is_never_echoed() {
    use axum::{
        body::Body,
        http::{Request, header::CONTENT_TYPE},
    };
    const MARKER: &str = "zq9marker";
    let Some(c) = ctx().await else { return };
    let (_, admin) = c.user("pf-mal", true).await;
    let token = c.session(&admin).await;
    let (_, target) = c.user("pf-mal-target", false).await;
    let org = c.org("pf-mal").await;
    let json_bodies = [
        format!("{{\"display_name\": \"{MARKER}\""),
        format!(
            "{{\"display_name\": 7, \"email\": {{\"x\": \"{MARKER}\"}}, \"name\": [\"{MARKER}\"], \"status\": 7, \"username\": 7}}"
        ),
    ];
    let patches = [
        format!("/api/v1/users/{target}"),
        "/api/v1/auth/me".to_owned(),
        format!("/api/v1/organizations/{org}"),
    ];
    for uri in &patches {
        for body in &json_bodies {
            for (bearer, expected) in [
                (None, StatusCode::UNAUTHORIZED),
                (Some(token.as_str()), StatusCode::BAD_REQUEST),
            ] {
                let mut builder = Request::builder()
                    .method("PATCH")
                    .uri(uri)
                    .header(CONTENT_TYPE, "application/json");
                if let Some(bearer) = bearer {
                    builder = builder.header("Authorization", format!("Bearer {bearer}"));
                }
                let (status, headers, reply) =
                    send(&c.app, builder.body(Body::from(body.clone())).unwrap()).await;
                assert_eq!(status, expected, "{uri}: {reply}");
                assert_eq!(
                    headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
                    Some("application/problem+json"),
                    "{uri}"
                );
                let text = reply.to_string();
                assert!(
                    !text.contains(MARKER)
                        && !text.contains("expected")
                        && !text.contains("missing field"),
                    "{uri}: {text}"
                );
            }
        }
    }
    // Undecodable path parameters and query values, on every new route that has one.
    let paths = [
        ("GET", "/api/v1/users/%FFmarker".to_owned()),
        ("GET", "/api/v1/users/%FFmarker/memberships".to_owned()),
        ("GET", "/api/v1/users/%FFmarker/sessions".to_owned()),
        ("DELETE", "/api/v1/users/%FFmarker/sessions".to_owned()),
        (
            "DELETE",
            format!("/api/v1/users/{target}/sessions/%FFmarker"),
        ),
        ("DELETE", "/api/v1/auth/sessions/%FFmarker".to_owned()),
        ("GET", "/api/v1/organizations/%FFmarker".to_owned()),
        (
            "GET",
            format!("/api/v1/users/{target}/memberships?limit=abcmarker"),
        ),
        ("GET", "/api/v1/auth/sessions?limit=abcmarker".to_owned()),
    ];
    for (method, uri) in &paths {
        let anonymous = c.call(method, uri, None, &[], Value::Null).await;
        assert_problem(&anonymous, StatusCode::UNAUTHORIZED, "unauthorized");
        let reply = c.call(method, uri, Some(&token), &[], Value::Null).await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert!(
            !reply.2.to_string().contains("marker"),
            "{uri}: {}",
            reply.2
        );
    }
}
