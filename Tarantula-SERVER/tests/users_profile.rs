//! 01R-T2: account profile (name, e-mail), immutable login, last access and the memberships of an
//! account (DEC-116). Real PostgreSQL, runtime login without privileges.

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

/// Reactivates the global administrators a test parked when it ends, on a panic too. It uses its
/// own thread and runtime: `Drop` cannot await on the runtime of a test that is unwinding.
struct ParkedAdministrators {
    ids: Vec<String>,
}

impl Drop for ParkedAdministrators {
    fn drop(&mut self) {
        let ids = std::mem::take(&mut self.ids);
        let url = std::env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL").expect("owner URL");
        let restored = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(async move {
                    let pool = sqlx::PgPool::connect(&url).await.expect("owner pool");
                    let mut tx = pool.begin().await.expect("transaction");
                    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                        .execute(&mut *tx)
                        .await
                        .expect("context");
                    sqlx::query("UPDATE tarantula.users SET status='active' WHERE id = ANY($1)")
                        .bind(&ids)
                        .execute(&mut *tx)
                        .await
                        .expect("reactivate");
                    tx.commit().await.expect("commit");
                });
        })
        .join();
        if restored.is_err() {
            eprintln!("the parked administrators were not restored");
        }
    }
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
    // Put back when the test ends, also when an assertion below panics.
    let _parked = ParkedAdministrators { ids: parked };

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

// ---------------------------------------------------------------------------------------------
// Revisão Sênior

/// Texts shown to people refuse control and invisible/directional formatting characters, and are
/// stored NFC-normalized, on both profile routes and on account creation.
#[tokio::test]
async fn display_names_refuse_disguised_characters_and_are_stored_nfc() {
    let Some(c) = ctx().await else { return };
    let (_, admin) = c.user("pf-uni-admin", true).await;
    let admin_token = c.session(&admin).await;
    let (_, user) = c.user("pf-uni", false).await;
    let own = c.session(&user).await;
    let user_uri = format!("/api/v1/users/{user}");
    for hidden in [
        "Ana\u{202E}Souza",  // right-to-left override
        "Ana\u{2066}Souza",  // isolate
        "Ana\u{200B}Souza",  // zero-width space
        "Ana\u{200D}Souza",  // zero-width joiner
        "Ana\u{FEFF}Souza",  // byte order mark
        "Ana\u{061C}Souza",  // Arabic letter mark
        "Ana\u{00AD}Souza",  // soft hyphen
        "Ana\u{2028}Souza",  // line separator
        "Ana\u{E0041}Souza", // tag character
        "Ana\u{0007}Souza",  // bell
    ] {
        let by_admin = c
            .patch(&user_uri, &admin_token, 1, json!({"display_name": hidden}))
            .await;
        assert_problem(&by_admin, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(
            by_admin.2["errors"]["display_name"], "invalid_format",
            "{hidden:?}"
        );
        let by_self = c
            .patch("/api/v1/auth/me", &own, 1, json!({"display_name": hidden}))
            .await;
        assert_eq!(
            by_self.2["errors"]["display_name"], "invalid_format",
            "{hidden:?}"
        );
    }
    assert_eq!(
        c.get(&user_uri, &admin_token).await.2["revision"],
        1,
        "nothing was applied"
    );

    // NFC: the decomposed and the composed spellings are one name.
    let decomposed = "Jose\u{0301} Ana\u{0303}";
    let composed = "Jos\u{00E9} An\u{00E3}";
    let reply = c
        .patch(
            &user_uri,
            &admin_token,
            1,
            json!({"display_name": format!(" {decomposed} ")}),
        )
        .await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
    assert_eq!(reply.2["display_name"], composed);
    let own_reply = c
        .patch(
            "/api/v1/auth/me",
            &own,
            2,
            json!({"display_name": decomposed}),
        )
        .await;
    assert_eq!(own_reply.2["display_name"], composed);
    // Legitimate non-ASCII text stays.
    let kept = c
        .patch(
            &user_uri,
            &admin_token,
            3,
            json!({"display_name": "李小龍 ‑ Zoë"}),
        )
        .await;
    assert_eq!(kept.0, StatusCode::OK, "{}", kept.2);

    // Account creation applies the same rules (and a well-formed e-mail, like the profile).
    let create = |name: String, display: &str, email: Value| {
        let body = json!({
            "username": name,
            "display_name": display,
            "email": email,
            "password": PASSWORD,
            "totp_secret_base32": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "totp_code": "000000",
            "is_global_administrator": false,
        });
        (body, key("create"))
    };
    for (display, email, field, code) in [
        (
            "Ana\u{202E}Souza",
            Value::Null,
            "display_name",
            "invalid_format",
        ),
        (
            "Ana\u{200B}Souza",
            Value::Null,
            "display_name",
            "invalid_format",
        ),
        ("Ana Souza", json!("sem-arroba"), "email", "invalid_format"),
        (
            "Ana Souza",
            json!("a b@c.example"),
            "email",
            "invalid_format",
        ),
        (
            "Ana Souza",
            json!("a@b..example"),
            "email",
            "invalid_format",
        ),
    ] {
        let (body, idempotency) = create(format!("pf-new-{}", random_hex()), display, email);
        let reply = c
            .call(
                "POST",
                "/api/v1/users",
                Some(&admin_token),
                &[("Idempotency-Key", &idempotency)],
                body,
            )
            .await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(reply.2["errors"][field], code, "{display:?}: {}", reply.2);
    }
    // A valid one is accepted and stored lowercase.
    let username = format!("pf-new-{}", random_hex());
    let secret = totp_rs::Secret::new(SECRET.to_vec().into_boxed_slice()).to_base32();
    let code = totp_code(&username, now());
    let created = c
        .call(
            "POST",
            "/api/v1/users",
            Some(&admin_token),
            &[("Idempotency-Key", &key("create"))],
            json!({
                "username": username,
                "display_name": decomposed,
                "email": " Nova.Conta@Exemplo.COM ",
                "password": PASSWORD,
                "totp_secret_base32": secret,
                "totp_code": code,
                "is_global_administrator": false,
            }),
        )
        .await;
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.2);
    assert_eq!(created.2["email"], "nova.conta@exemplo.com");
    assert_eq!(created.2["display_name"], composed);
}

/// A key sent as `null` is a PRESENT key: forbidden fields are refused whatever their value and
/// fields that always have a value refuse `null` instead of ignoring it.
#[tokio::test]
async fn explicit_null_is_a_present_key() {
    let Some(c) = ctx().await else { return };
    let (_, admin) = c.user("pf-null-admin", true).await;
    let admin_token = c.session(&admin).await;
    let (_, user) = c.user("pf-null", false).await;
    let own = c.session(&user).await;
    let org = c.org("pf-null").await;
    let user_uri = format!("/api/v1/users/{user}");
    let org_uri = format!("/api/v1/organizations/{org}");

    for (body, field, code) in [
        (json!({"username": null}), "username", "immutable"),
        (
            json!({"username": null, "display_name": "Novo"}),
            "username",
            "immutable",
        ),
        (json!({"status": null}), "status", "invalid_value"),
        (json!({"display_name": null}), "display_name", "required"),
    ] {
        let reply = c.patch(&user_uri, &admin_token, 1, body).await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(reply.2["errors"][field], code, "{}", reply.2);
    }
    for (body, field, code) in [
        (json!({"username": null}), "username", "immutable"),
        (json!({"status": null}), "status", "not_editable"),
        (
            json!({"is_global_administrator": null}),
            "is_global_administrator",
            "not_editable",
        ),
        (json!({"display_name": null}), "display_name", "required"),
        (
            json!({"status": null, "email": "a@b.example"}),
            "status",
            "not_editable",
        ),
    ] {
        let reply = c.patch("/api/v1/auth/me", &own, 1, body).await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(reply.2["errors"][field], code, "{}", reply.2);
    }
    for (body, field, code) in [
        (json!({"name": null}), "name", "required"),
        (json!({"status": null}), "status", "invalid_value"),
    ] {
        let reply = c.patch(&org_uri, &admin_token, 1, body).await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(reply.2["errors"][field], code, "{}", reply.2);
    }
    // Nothing moved; `email: null` still clears (it is nullable).
    assert_eq!(c.get(&user_uri, &admin_token).await.2["revision"], 1);
    assert_eq!(c.get(&org_uri, &admin_token).await.2["revision"], 1);
    let cleared = c
        .patch("/api/v1/auth/me", &own, 1, json!({"email": null}))
        .await;
    assert_eq!(cleared.0, StatusCode::OK, "{}", cleared.2);
}

/// The interactive bootstrap refuses a malformed e-mail before asking for any secret. The bootstrap
/// only runs while no administrator exists, so this needs a freshly migrated database
/// (TARANTULA_TEST_BOOTSTRAP_DATABASE_URL, the runtime login, as `bootstrap.rs`); nothing is written.
#[tokio::test]
async fn the_bootstrap_refuses_a_malformed_email_before_any_secret() {
    use common::terminal::FakeTerminal;
    let Ok(url) = std::env::var("TARANTULA_TEST_BOOTSTRAP_DATABASE_URL") else {
        common::skip("bootstrap database is not configured");
        return;
    };
    let runtime = sqlx::PgPool::connect(&url)
        .await
        .expect("bootstrap runtime pool");
    let mut terminal = FakeTerminal::new(true, |prompt, _| {
        Some(match prompt {
            p if p.starts_with("Nome de usuário") => format!("boot-{}", random_hex()),
            p if p.starts_with("Nome de exibição") => "Administrador".to_owned(),
            p if p.starts_with("E-mail") => "sem-arroba".to_owned(),
            _ => String::new(),
        })
    });
    let result = tarantula_server::bootstrap::run_with(
        &mut terminal,
        &runtime,
        &TOTP_KEY,
        &test_blocklist(),
    )
    .await;
    let error = result.expect_err("a malformed e-mail stops the bootstrap");
    assert!(error.to_string().contains("e-mail"), "{error}");
    assert!(!terminal.asked("Senha"), "no secret was asked for");
}

fn sqlstate<T: std::fmt::Debug>(result: Result<T, sqlx::Error>) -> String {
    match result {
        Err(sqlx::Error::Database(error)) => {
            error.code().map(|c| c.to_string()).unwrap_or_default()
        }
        other => panic!("expected a database error, got {other:?}"),
    }
}

/// A runtime transaction in the context of `user` with the session of `token` (and a declared
/// global flag), the way `set_context` does it.
async fn runtime_tx(
    c: &trilha_a::Ctx,
    user: &str,
    global: bool,
    token: &str,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = c.db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator',$2,true), set_config('tarantula.session_token_hash',$3,true)")
        .bind(user)
        .bind(if global { "true" } else { "false" })
        .bind(trilha_a::token_hash(token).iter().map(|b| format!("{b:02x}")).collect::<String>())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

async fn flag(tx: &mut sqlx::Transaction<'static, sqlx::Postgres>) -> Option<String> {
    sqlx::query_scalar("SELECT current_setting('tarantula.global_administrator', true)")
        .fetch_one(&mut **tx)
        .await
        .unwrap()
}

/// `record_account_audit` and `record_last_login` raise the global context only while they run:
/// the caller gets its own context back, a forged context or an action outside the closed list is
/// refused (42501), and neither is callable by anybody else.
#[tokio::test]
async fn the_definer_routines_restore_the_callers_context_and_refuse_forgeries() {
    let Some(c) = ctx().await else { return };
    let (_, user) = c.user("pf-def", false).await;
    let token = c.session(&user).await;
    let (_, other) = c.user("pf-def-other", false).await;
    let other_token = c.session(&other).await;

    // record_account_audit, happy path: the row is written for the CURRENT user, the caller keeps a
    // non-global context and still cannot read other accounts.
    let mut tx = runtime_tx(&c, &user, false, &token).await;
    sqlx::query(
        "SELECT tarantula.record_account_audit('auth.profile_updated','{\"fields\":[]}'::jsonb)",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(
        flag(&mut tx).await.as_deref(),
        Some("false"),
        "context restored"
    );
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.users")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(visible, 1, "the caller still reads only itself");
    tx.commit().await.unwrap();
    assert_eq!(c.audit("auth.profile_updated", &user).await.len(), 1);

    // After a failure INSIDE the routine (after it raised the context) the caller's context is
    // intact: a details value that is not an object violates the table CHECK.
    let mut tx = runtime_tx(&c, &user, false, &token).await;
    sqlx::query("SAVEPOINT attempt")
        .execute(&mut *tx)
        .await
        .unwrap();
    let broken =
        sqlx::query("SELECT tarantula.record_account_audit('auth.profile_updated','[]'::jsonb)")
            .execute(&mut *tx)
            .await;
    assert_eq!(sqlstate(broken), "23514");
    sqlx::query("ROLLBACK TO attempt")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(flag(&mut tx).await.as_deref(), Some("false"));
    tx.rollback().await.unwrap();

    // Refused with 42501: an action outside the closed list, a user that is not the session's, a
    // declared global flag the session does not have, a session that is not live, no context.
    c.end_session(&other_token).await;
    let cases: [(&str, &str, bool, &str, &str); 4] = [
        (
            "action outside the list",
            &user,
            false,
            &token,
            "user.created",
        ),
        (
            "forged actor",
            &other,
            false,
            &token,
            "auth.profile_updated",
        ),
        (
            "forged global flag",
            &user,
            true,
            &token,
            "auth.profile_updated",
        ),
        (
            "ended session",
            &other,
            false,
            &other_token,
            "auth.profile_updated",
        ),
    ];
    for (label, as_user, global, with_token, action) in cases {
        let mut tx = runtime_tx(&c, as_user, global, with_token).await;
        let refused = sqlx::query("SELECT tarantula.record_account_audit($1,'{}'::jsonb)")
            .bind(action)
            .execute(&mut *tx)
            .await;
        assert_eq!(sqlstate(refused), "42501", "{label}");
        tx.rollback().await.unwrap();
    }
    let mut tx = c.db.runtime.begin().await.unwrap();
    let refused =
        sqlx::query("SELECT tarantula.record_account_audit('auth.profile_updated','{}'::jsonb)")
            .execute(&mut *tx)
            .await;
    assert_eq!(sqlstate(refused), "42501", "no context at all");
    tx.rollback().await.unwrap();
    assert!(c.audit("user.created", &user).await.is_empty());
    assert_eq!(c.audit("auth.profile_updated", &other).await.len(), 0);

    // ACL: nothing is granted to PUBLIC; only the runtime executes the audit routine; the trigger
    // routine is executable by nobody but its owner.
    for (routine, runtime_may) in [
        ("tarantula.record_account_audit(text,jsonb)", true),
        ("tarantula.record_last_login()", false),
    ] {
        let public: bool = c
            .text(
                "SELECT EXISTS (SELECT 1 FROM pg_proc p, aclexplode(p.proacl) a WHERE p.oid = $1::regprocedure AND a.grantee = 0)::text",
                &[routine],
            )
            .await
            == "true";
        assert!(!public, "{routine} must not be granted to PUBLIC");
        let runtime: bool = c
            .text("SELECT has_function_privilege('tarantula_runtime', $1::regprocedure, 'EXECUTE')::text", &[routine])
            .await
            == "true";
        assert_eq!(runtime, runtime_may, "{routine}");
        let recovery: bool = c
            .text("SELECT has_function_privilege('tarantula_recovery', $1::regprocedure, 'EXECUTE')::text", &[routine])
            .await
            == "true";
        assert!(!recovery, "{routine}");
    }
    let mut tx = runtime_tx(&c, &user, false, &token).await;
    let direct = sqlx::query("SELECT tarantula.record_last_login()")
        .execute(&mut *tx)
        .await;
    assert_eq!(sqlstate(direct), "42501");
    tx.rollback().await.unwrap();

    // record_last_login (a trigger): creating a session as an ordinary runtime session writes the
    // last access of THAT user only and leaves the caller's context as it was.
    let mut tx = runtime_tx(&c, &user, false, &token).await;
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(ring::digest::digest(&ring::digest::SHA256, random_hex().as_bytes()).as_ref().to_vec())
        .bind(&user)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        flag(&mut tx).await.as_deref(),
        Some("false"),
        "context restored"
    );
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.users")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(visible, 1);
    tx.commit().await.unwrap();
    assert_eq!(
        c.count("SELECT count(*) FROM tarantula.users WHERE id=$1 AND last_login_at IS NOT NULL AND last_login_at > now() - interval '1 minute'", &[&user]).await,
        1
    );
}

/// Migration 0040/0041 over data that already exists: the last access of old accounts comes from
/// their newest session (NULL for an account that never had one), e-mails are normalized with a
/// new revision, and every old session gets its own public id. Needs the migration-abort database
/// (TARANTULA_TEST_MIGRATION_ABORT_DATABASE_URL: empty, `tarantula_*_migration`).
#[tokio::test]
async fn upgrading_fills_the_last_access_of_existing_accounts_from_their_sessions() {
    use sqlx::{migrate::Migrator, postgres::PgPoolOptions};
    static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
    let Ok(url) = std::env::var("TARANTULA_TEST_MIGRATION_ABORT_DATABASE_URL") else {
        common::skip("migration-abort database is not configured");
        return;
    };
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        url.contains("@127.0.0.1:")
            && database.starts_with("tarantula_")
            && database.ends_with("_migration"),
        "refusing to reset {database}"
    );
    sqlx::query("DROP SCHEMA IF EXISTS tarantula CASCADE")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP TABLE IF EXISTS public._sqlx_migrations")
        .execute(&pool)
        .await
        .unwrap();
    MIGRATOR.run_to(36, &pool).await.unwrap();
    common::assert_owner_enforces_rls(&pool).await;

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    for (name, email) in [
        ("veteran", Some("  Vet.Eran@Example.COM ")),
        ("newcomer", None),
        ("tidy", Some("tidy@example.com")),
    ] {
        sqlx::query("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,email) VALUES ($1,'Legacy','fixture-only',decode('00','hex'),$2)")
            .bind(name)
            .bind(email)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    // Two sessions of "veteran" (one ended) and one of "tidy"; "newcomer" never logged in.
    for (token, name, ago, ended) in [
        (1u8, "veteran", "3 days", false),
        (2, "veteran", "10 days", true),
        (3, "tidy", "1 hour", false),
    ] {
        sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,created_at,last_activity_at,expires_at,revoked_at) SELECT $1,id,clock_timestamp()-$3::interval,clock_timestamp()-$3::interval,clock_timestamp()+interval '8 hours',CASE WHEN $4 THEN clock_timestamp() END FROM tarantula.users WHERE username=$2")
            .bind(vec![token; 32])
            .bind(name)
            .bind(ago)
            .bind(ended)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let expected: Vec<(String, Option<i64>, i64)> = sqlx::query_as(
        "SELECT u.username, floor(extract(epoch FROM max(s.created_at)))::bigint, u.revision FROM tarantula.users u LEFT JOIN tarantula.sessions s ON s.user_id=u.id GROUP BY u.id ORDER BY u.username",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    MIGRATOR.run(&pool).await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let after: Vec<(String, Option<i64>, i64, Option<String>)> = sqlx::query_as(
        "SELECT username, floor(extract(epoch FROM last_login_at))::bigint, revision, email FROM tarantula.users ORDER BY username",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(after.len(), 3);
    for ((name, last, revision, email), (before_name, newest, before_revision)) in
        after.iter().zip(&expected)
    {
        assert_eq!(name, before_name);
        assert_eq!(last, newest, "{name}: last access = newest session");
        let rewritten = name == "veteran";
        assert_eq!(
            *revision,
            before_revision + i64::from(rewritten),
            "{name}: only the rewritten e-mail changes the revision"
        );
        let _ = email;
    }
    assert_eq!(
        after.iter().find(|row| row.0 == "newcomer").unwrap().1,
        None,
        "never logged in: NULL"
    );
    assert_eq!(
        after
            .iter()
            .find(|row| row.0 == "veteran")
            .unwrap()
            .3
            .as_deref(),
        Some("vet.eran@example.com")
    );
    let ids: Vec<String> =
        sqlx::query_scalar("SELECT public_id::text FROM tarantula.sessions ORDER BY token_hash")
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(ids.len(), 3);
    let distinct: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(distinct.len(), 3, "every old session has its own public id");
    tx.rollback().await.unwrap();
}
