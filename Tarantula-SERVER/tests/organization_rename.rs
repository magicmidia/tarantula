//! 01R-T4: read one organization, rename it, and unique names regardless of case.
//! Real PostgreSQL, runtime login without privileges.

mod common;
mod trilha_a;

use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use sqlx::{migrate::Migrator, postgres::PgPoolOptions};
use trilha_a::{Ctx, assert_problem, ctx, key, owner_tx};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

fn uri(org: &str) -> String {
    format!("/api/v1/organizations/{org}")
}

/// Unique, readable name for a test (`tag` + random suffix).
fn name(tag: &str) -> String {
    format!("Rede {tag} {}", random_hex())
}

async fn admin(c: &Ctx, tag: &str) -> (String, String) {
    let (_, id) = c.user(tag, true).await;
    let token = c.session(&id).await;
    (id, token)
}

#[tokio::test]
async fn one_organization_is_read_by_members_and_global_administrators_only() {
    let Some(c) = ctx().await else { return };
    let (global_id, global) = admin(&c, "or-get-admin").await;
    let org = c.org_named(&name("leitura")).await;
    let other = c.org_named(&name("alheia")).await;
    let mut tokens = Vec::new();
    for role in ["organization_administrator", "operator", "reader"] {
        let (_, id) = c.user(&format!("or-get-{role}"), false).await;
        c.link(&org, &id, role).await;
        tokens.push((role, c.session(&id).await));
    }
    let (_, outsider_id) = c.user("or-get-outsider", false).await;
    c.link(&other, &outsider_id, "organization_administrator")
        .await;
    let outsider = c.session(&outsider_id).await;

    assert_problem(
        &c.call("GET", &uri(&org), None, &[], Value::Null).await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );
    let seen = c.get(&uri(&org), &global).await;
    assert_eq!(seen.0, StatusCode::OK, "{}", seen.2);
    assert_eq!(seen.2["id"], org.as_str());
    assert_eq!(seen.2["status"], "active");
    assert_eq!(seen.2["revision"], 1);
    assert_eq!(seen.1.get("etag").unwrap(), "\"1\"");
    for (role, token) in &tokens {
        let reply = c.get(&uri(&org), token).await;
        assert_eq!(reply.0, StatusCode::OK, "{role}: {}", reply.2);
        assert_eq!(reply.2, seen.2, "{role}");
    }
    // Not a member: the same 404 as an organization that does not exist.
    let hidden = c.get(&uri(&org), &outsider).await;
    let missing = c
        .get(&uri("00000000-0000-0000-0000-000000000000"), &outsider)
        .await;
    assert_problem(&hidden, StatusCode::NOT_FOUND, "not_found");
    assert_eq!((hidden.0, hidden.2), (missing.0, missing.2));
    assert_problem(
        &c.get(&uri("00000000-0000-0000-0000-000000000000"), &global)
            .await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // A revoked link no longer reads it.
    let mut tx = owner_tx(&c.db.migration).await;
    sqlx::query("UPDATE tarantula.memberships SET status='revoked' WHERE organization_id=$1")
        .bind(&org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        c.get(&uri(&org), &tokens[2].1).await.0,
        StatusCode::NOT_FOUND
    );
    // DEC-105: only a global administrator WITHOUT an active link leaves a read event.
    assert_eq!(
        c.audit("organization.read", &global_id).await.len(),
        1,
        "only the existing organization read leaves an event"
    );
}

#[tokio::test]
async fn reading_an_organization_audits_only_global_access_without_a_link() {
    let Some(c) = ctx().await else { return };
    let (global_id, global) = admin(&c, "or-audit-admin").await;
    let org = c.org_named(&name("auditoria")).await;
    let (_, member_id) = c.user("or-audit-member", false).await;
    c.link(&org, &member_id, "reader").await;
    let member = c.session(&member_id).await;
    let (_, linked_admin_id) = c.user("or-audit-linked", true).await;
    c.link(&org, &linked_admin_id, "organization_administrator")
        .await;
    let linked_admin = c.session(&linked_admin_id).await;

    assert_eq!(c.get(&uri(&org), &member).await.0, StatusCode::OK);
    assert_eq!(c.get(&uri(&org), &linked_admin).await.0, StatusCode::OK);
    assert!(
        c.audit("organization.read", &member_id).await.is_empty(),
        "member reads leave no event"
    );
    assert!(
        c.audit("organization.read", &linked_admin_id)
            .await
            .is_empty(),
        "a global administrator WITH an active link is a member"
    );
    assert_eq!(c.get(&uri(&org), &global).await.0, StatusCode::OK);
    let events = c.audit("organization.read", &global_id).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["organization_id"], org.as_str());
}

#[tokio::test]
async fn only_global_administrators_rename_and_the_rest_is_forbidden() {
    let Some(c) = ctx().await else { return };
    let (global_id, global) = admin(&c, "or-ren-admin").await;
    let original = name("renomear");
    let org = c.org_named(&original).await;
    let mut tokens = Vec::new();
    for role in ["organization_administrator", "operator", "reader"] {
        let (_, id) = c.user(&format!("or-ren-{role}"), false).await;
        c.link(&org, &id, role).await;
        tokens.push((role, c.session(&id).await));
    }
    let renamed = name("novo");

    let anonymous = c
        .call(
            "PATCH",
            &uri(&org),
            None,
            &[("If-Match", "\"1\""), ("Idempotency-Key", "k")],
            json!({"name": renamed}),
        )
        .await;
    assert_problem(&anonymous, StatusCode::UNAUTHORIZED, "unauthorized");
    for (role, token) in &tokens {
        let denied = c
            .patch(&uri(&org), token, 1, json!({"name": renamed}))
            .await;
        assert_problem(&denied, StatusCode::FORBIDDEN, "forbidden");
        assert_eq!(
            c.get(&uri(&org), token).await.2["name"],
            original.as_str(),
            "{role}"
        );
    }

    let done = c
        .patch(
            &uri(&org),
            &global,
            1,
            json!({"name": format!("  {renamed}  ")}),
        )
        .await;
    assert_eq!(done.0, StatusCode::OK, "{}", done.2);
    assert_eq!(done.2["name"], renamed.as_str(), "trimmed");
    assert_eq!(done.2["revision"], 2);
    assert_eq!(done.2["status"], "active");
    assert_eq!(done.1.get("etag").unwrap(), "\"2\"");
    assert_eq!(
        c.get(&uri(&org), &tokens[2].1).await.2["name"],
        renamed.as_str()
    );

    let events = c.audit("organization.renamed", &global_id).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["organization_id"], org.as_str());
    assert_eq!(events[0]["details"]["from"], original.as_str());
    assert_eq!(events[0]["details"]["to"], renamed.as_str());
    assert_eq!(events[0]["details"]["revision"], 2);
}

#[tokio::test]
async fn rename_preconditions_validation_and_idempotency() {
    let Some(c) = ctx().await else { return };
    let (_, global) = admin(&c, "or-pre-admin").await;
    let org = c.org_named(&name("pre")).await;
    let target = uri(&org);
    let next = name("pre-novo");

    // Revision and idempotency key are mandatory; a stale revision changes nothing.
    let no_match = c
        .call(
            "PATCH",
            &target,
            Some(&global),
            &[("Idempotency-Key", "k")],
            json!({"name": next}),
        )
        .await;
    assert_problem(
        &no_match,
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
    );
    let no_key = c
        .call(
            "PATCH",
            &target,
            Some(&global),
            &[("If-Match", "\"1\"")],
            json!({"name": next}),
        )
        .await;
    assert_problem(&no_key, StatusCode::BAD_REQUEST, "invalid_request");
    let stale = c.patch(&target, &global, 7, json!({"name": next})).await;
    assert_problem(&stale, StatusCode::PRECONDITION_FAILED, "revision_conflict");
    let unknown = c
        .patch(
            &uri("00000000-0000-0000-0000-000000000000"),
            &global,
            1,
            json!({"name": next}),
        )
        .await;
    assert_problem(&unknown, StatusCode::NOT_FOUND, "not_found");

    // Validation by field; the value is never echoed; nothing is applied.
    for (body, field, code) in [
        (json!({"name": ""}), "name", "required"),
        (json!({"name": "   "}), "name", "required"),
        (json!({"name": "x".repeat(161)}), "name", "too_long"),
        (json!({"name": "linha\nquebrada"}), "name", "invalid_format"),
        (json!({"status": "deleted"}), "status", "invalid_value"),
    ] {
        let reply = c.patch(&target, &global, 1, body).await;
        assert_problem(&reply, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(reply.2["errors"][field], code, "{}", reply.2);
    }
    for body in [json!({}), json!({"id": "x"}), json!({"revision": 9})] {
        assert_problem(
            &c.patch(&target, &global, 1, body).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }
    assert_eq!(c.get(&target, &global).await.2["revision"], 1);

    // Idempotent replay and divergence.
    let replay_key = key("rename");
    let headers = [
        ("If-Match", "\"1\""),
        ("Idempotency-Key", replay_key.as_str()),
    ];
    let first = c
        .call(
            "PATCH",
            &target,
            Some(&global),
            &headers,
            json!({"name": next}),
        )
        .await;
    assert_eq!(first.0, StatusCode::OK, "{}", first.2);
    let again = c
        .call(
            "PATCH",
            &target,
            Some(&global),
            &headers,
            json!({"name": next}),
        )
        .await;
    assert_eq!(
        (again.0, again.2.clone()),
        (StatusCode::OK, first.2.clone())
    );
    assert_eq!(again.1.get("etag").unwrap(), "\"2\"");
    let diverging = c
        .call(
            "PATCH",
            &target,
            Some(&global),
            &headers,
            json!({"name": name("outro")}),
        )
        .await;
    assert_problem(&diverging, StatusCode::CONFLICT, "idempotency_conflict");
    assert_eq!(
        c.get(&target, &global).await.2["revision"],
        2,
        "one rename, one revision"
    );

    // Status and name in one request: one revision, both applied; status alone still works.
    let both = c
        .patch(
            &target,
            &global,
            2,
            json!({"status": "suspended", "name": name("ambos")}),
        )
        .await;
    assert_eq!(both.0, StatusCode::OK, "{}", both.2);
    assert_eq!(
        (both.2["status"].as_str(), both.2["revision"].as_i64()),
        (Some("suspended"), Some(3))
    );
    let back = c
        .patch(&target, &global, 3, json!({"status": "active"}))
        .await;
    assert_eq!(back.2["status"], "active");
    // A suspended organization can still be renamed by a global administrator.
    let suspended = c
        .patch(&target, &global, 4, json!({"status": "suspended"}))
        .await;
    assert_eq!(suspended.0, StatusCode::OK);
    let late = c
        .patch(&target, &global, 5, json!({"name": name("suspensa")}))
        .await;
    assert_eq!(late.0, StatusCode::OK, "{}", late.2);
}

#[tokio::test]
async fn names_are_unique_regardless_of_case_and_spacing() {
    let Some(c) = ctx().await else { return };
    let (_, global) = admin(&c, "or-uni-admin").await;
    let taken = name("Unica");
    let org = c.org_named(&taken).await;
    let other = c.org_named(&name("outra")).await;

    // Rename into an existing name, in any spelling: 409 and nothing changes.
    for spelling in [
        taken.to_uppercase(),
        taken.to_lowercase(),
        format!("  {taken} "),
    ] {
        let reply = c
            .patch(&uri(&other), &global, 1, json!({"name": spelling}))
            .await;
        assert_problem(&reply, StatusCode::CONFLICT, "organization_name_exists");
    }
    assert_eq!(c.get(&uri(&other), &global).await.2["revision"], 1);
    // Creating one is refused the same way, and the original is untouched.
    for spelling in [taken.clone(), taken.to_uppercase(), format!(" {taken}")] {
        let reply = c
            .call(
                "POST",
                "/api/v1/organizations",
                Some(&global),
                &[("Idempotency-Key", &key("dup"))],
                json!({"name": spelling}),
            )
            .await;
        assert_problem(&reply, StatusCode::CONFLICT, "organization_name_exists");
    }
    assert_eq!(c.get(&uri(&org), &global).await.2["name"], taken.as_str());
    // Changing only the case of its own name is allowed (it does not collide with itself).
    let recase = c
        .patch(
            &uri(&org),
            &global,
            1,
            json!({"name": taken.to_uppercase()}),
        )
        .await;
    assert_eq!(recase.0, StatusCode::OK, "{}", recase.2);
    assert_eq!(recase.2["name"], taken.to_uppercase().as_str());
    // The old spelling is free again for another organization.
    let reuse = c
        .patch(
            &uri(&other),
            &global,
            1,
            json!({"name": taken.to_lowercase()}),
        )
        .await;
    assert_eq!(
        reuse.0,
        StatusCode::CONFLICT,
        "still the same name regardless of case: {}",
        reuse.2
    );
    let freed = c
        .patch(&uri(&org), &global, 2, json!({"name": name("liberada")}))
        .await;
    assert_eq!(freed.0, StatusCode::OK);
    let now_free = c
        .patch(
            &uri(&other),
            &global,
            1,
            json!({"name": taken.to_lowercase()}),
        )
        .await;
    assert_eq!(now_free.0, StatusCode::OK, "{}", now_free.2);
    // The database enforces it for any writer.
    let mut tx = owner_tx(&c.db.migration).await;
    let direct = sqlx::query("INSERT INTO tarantula.organizations(name) VALUES ($1)")
        .bind(format!("{}  ", taken.to_uppercase()))
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        direct.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23505")
    );
}

#[tokio::test]
async fn two_organizations_racing_for_one_name_leave_exactly_one_winner() {
    let Some(c) = ctx().await else { return };
    let (_, global) = admin(&c, "or-race-admin").await;
    let (a, b) = (
        c.org_named(&name("corrida-a")).await,
        c.org_named(&name("corrida-b")).await,
    );
    let wanted = name("disputado");
    let (uri_a, uri_b) = (uri(&a), uri(&b));
    let (first, second) = tokio::join!(
        c.patch(&uri_a, &global, 1, json!({"name": wanted})),
        c.patch(&uri_b, &global, 1, json!({"name": wanted.to_uppercase()})),
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT],
        "{} {}",
        first.2,
        second.2
    );
}

#[tokio::test]
async fn the_runtime_cannot_rewrite_identity_columns_of_an_organization() {
    let Some(c) = ctx().await else { return };
    let (global_id, _) = admin(&c, "or-col-admin").await;
    let org = c.org_named(&name("colunas")).await;
    let token = c.session(&global_id).await;
    // The database refuses blank and over-long names whoever writes them.
    for bad in ["   ".to_owned(), "x".repeat(161)] {
        let mut tx = owner_tx(&c.db.migration).await;
        let refused = sqlx::query("INSERT INTO tarantula.organizations(name) VALUES ($1)")
            .bind(&bad)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert_eq!(
            refused
                .as_database_error()
                .and_then(|e| e.code())
                .as_deref(),
            Some("23514"),
            "{}",
            bad.len()
        );
    }
    for (statement, code) in [
        (
            "UPDATE tarantula.organizations SET id='forged' WHERE id=$1",
            "42501",
        ),
        (
            "UPDATE tarantula.organizations SET created_at=now() WHERE id=$1",
            "42501",
        ),
        (
            "UPDATE tarantula.organizations SET name='ok '||id WHERE id=$1",
            "",
        ),
    ] {
        let mut tx = c.db.runtime.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','true',true), set_config('tarantula.session_token_hash',$2,true)")
            .bind(&global_id)
            .bind(trilha_a::token_hash(&token).iter().map(|b| format!("{b:02x}")).collect::<String>())
            .execute(&mut *tx)
            .await
            .unwrap();
        let result = sqlx::query(statement).bind(&org).execute(&mut *tx).await;
        match (result, code) {
            (Err(error), expected) if !expected.is_empty() => assert_eq!(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                Some(expected),
                "{statement}"
            ),
            (Ok(_), "") => {}
            (other, _) => panic!("{statement}: {other:?}"),
        }
    }
}

/// Migration 0042 against a disposable `tarantula_*_migration` database
/// (TARANTULA_TEST_MIGRATION_ABORT_DATABASE_URL): duplicates abort it listing every offender and
/// change nothing; once renamed, it applies and the unique index exists.
#[tokio::test]
async fn duplicate_names_abort_the_migration_listing_them_and_change_nothing() {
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

    MIGRATOR.run_to(41, &pool).await.unwrap();
    common::assert_owner_enforces_rls(&pool).await;
    async fn as_global(pool: &sqlx::PgPool, sql: &'static str, binds: &[&str]) {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let mut query = sqlx::query(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        query.execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
    for legacy in [
        "Matriz",
        "matriz ",
        "MATRIZ",
        "Filial Norte",
        " filial norte",
        "Filial Sul",
        "   ",
        "Solo",
    ] {
        as_global(
            &pool,
            "INSERT INTO tarantula.organizations(name) VALUES ($1)",
            &[legacy],
        )
        .await;
    }
    let before: Vec<(String, String, i64)> = {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let rows =
            sqlx::query_as("SELECT id, name, revision FROM tarantula.organizations ORDER BY id")
                .fetch_all(&mut *tx)
                .await
                .unwrap();
        tx.commit().await.unwrap();
        rows
    };

    let error = MIGRATOR.run(&pool).await.unwrap_err().to_string();
    assert!(error.contains("migration 0042 aborted"), "{error}");
    for listed in [
        "'Matriz'",
        "'matriz '",
        "'MATRIZ'",
        "'Filial Norte'",
        "' filial norte'",
    ] {
        assert!(error.contains(listed), "{listed}: {error}");
    }
    assert!(
        error.contains("blank"),
        "the blank name is reported too: {error}"
    );
    for innocent in ["Filial Sul", "Solo"] {
        assert!(
            !error.contains(innocent),
            "only offenders are listed ({innocent}): {error}"
        );
    }
    let applied: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(applied, 41, "nothing from 0042 on is recorded");
    let after: Vec<(String, String, i64)> = {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let rows =
            sqlx::query_as("SELECT id, name, revision FROM tarantula.organizations ORDER BY id")
                .fetch_all(&mut *tx)
                .await
                .unwrap();
        tx.commit().await.unwrap();
        rows
    };
    assert_eq!(before, after, "an aborted migration changes nothing");

    // Rename the offenders (never delete) and migrate for real.
    for (from, to) in [
        ("matriz ", "Matriz 2"),
        ("MATRIZ", "Matriz 3"),
        (" filial norte", "Filial Norte 2"),
        ("   ", "Sem nome"),
    ] {
        as_global(
            &pool,
            "UPDATE tarantula.organizations SET name=$2 WHERE name=$1",
            &[from, to],
        )
        .await;
    }
    MIGRATOR.run(&pool).await.unwrap();
    let index: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE schemaname='tarantula' AND indexname='organizations_name_unique')")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(index);
}

/// Names shown to people: no control or invisible/directional formatting characters, on creation
/// and on rename, and one spelling per name (NFC), so look-alike duplicates cannot exist.
#[tokio::test]
async fn organization_names_refuse_disguised_characters_and_are_nfc_on_both_paths() {
    let Some(c) = ctx().await else { return };
    let (_, global) = admin(&c, "or-uni2-admin").await;
    let org = c.org_named(&name("unicode")).await;
    for hidden in [
        "Rede\u{202E}Matriz",
        "Rede\u{2066}Matriz",
        "Rede\u{200B}Matriz",
        "Rede\u{200D}Matriz",
        "Rede\u{FEFF}Matriz",
        "Rede\u{061C}Matriz",
        "Rede\u{00AD}Matriz",
        "Rede\u{2028}Matriz",
        "Rede\u{E0041}Matriz",
        "Rede\tMatriz",
        "Rede\nMatriz",
        "Rede\u{0007}Matriz",
    ] {
        let created = c
            .call(
                "POST",
                "/api/v1/organizations",
                Some(&global),
                &[("Idempotency-Key", &key("hidden"))],
                json!({"name": hidden}),
            )
            .await;
        assert_problem(&created, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(created.2["errors"]["name"], "invalid_format", "{hidden:?}");
        let renamed = c
            .patch(&uri(&org), &global, 1, json!({"name": hidden}))
            .await;
        assert_problem(&renamed, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(renamed.2["errors"]["name"], "invalid_format", "{hidden:?}");
    }
    assert_eq!(
        c.get(&uri(&org), &global).await.2["revision"],
        1,
        "nothing was applied"
    );

    // NFC: stored composed, and the decomposed spelling is the SAME name for uniqueness.
    let tag = random_hex();
    let composed = format!("Zo\u{00E9} Rede {tag}");
    let decomposed = format!("Zoe\u{0301} Rede {tag}");
    let created = c
        .call(
            "POST",
            "/api/v1/organizations",
            Some(&global),
            &[("Idempotency-Key", &key("nfc"))],
            json!({"name": decomposed}),
        )
        .await;
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.2);
    assert_eq!(created.2["name"], composed.as_str());
    let again = c
        .call(
            "POST",
            "/api/v1/organizations",
            Some(&global),
            &[("Idempotency-Key", &key("nfc"))],
            json!({"name": composed}),
        )
        .await;
    assert_problem(&again, StatusCode::CONFLICT, "organization_name_exists");
    let renamed = c
        .patch(&uri(&org), &global, 1, json!({"name": decomposed}))
        .await;
    assert_problem(&renamed, StatusCode::CONFLICT, "organization_name_exists");
}
