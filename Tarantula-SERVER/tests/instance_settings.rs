//! DEC-094 against the disposable PostgreSQL database. The settings are a singleton shared by
//! the whole database, so all mutating scenarios run in one sequential test and assert
//! relative to the revision read at the start.

mod common;

use axum::{Router, http::StatusCode};
use common::*;
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};

async fn get(app: &Router, token: Option<&str>) -> (StatusCode, axum::http::HeaderMap, Value) {
    send(
        app,
        request("GET", "/api/v1/instance", token, &[], Value::Null),
    )
    .await
}

async fn patch(
    app: &Router,
    token: &str,
    if_match: Option<&str>,
    key: Option<&str>,
    body: Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut headers = Vec::new();
    if let Some(value) = if_match {
        headers.push(("If-Match", value));
    }
    if let Some(value) = key {
        headers.push(("Idempotency-Key", value));
    }
    send(
        app,
        request("PATCH", "/api/v1/instance", Some(token), &headers, body),
    )
    .await
}

fn etag(revision: i64) -> String {
    format!("\"{revision}\"")
}

fn is_problem(headers: &axum::http::HeaderMap, body: &Value, status: StatusCode, code: &str) {
    assert_eq!(
        headers.get("content-type").unwrap(),
        "application/problem+json"
    );
    assert_eq!(body["status"], status.as_u16());
    assert_eq!(body["code"], code, "{body}");
}

fn sqlstate<T: std::fmt::Debug>(result: Result<T, sqlx::Error>) -> String {
    match result {
        Err(sqlx::Error::Database(error)) => {
            error.code().map(|c| c.to_string()).unwrap_or_default()
        }
        other => panic!("expected a database error, got {other:?}"),
    }
}

#[tokio::test]
async fn instance_settings_lifecycle_authorization_and_audit() {
    let Some(db) = database().await else { return };
    let (admin, reader) = (
        format!("inst-admin-{}", random_hex()),
        format!("inst-reader-{}", random_hex()),
    );
    let admin_id = insert_user(&db.migration, &admin, true).await;
    insert_user(&db.migration, &reader, false).await;
    let app = app(db.runtime.clone());
    let (admin_token, reader_token) = (
        token_for(&app, &admin).await,
        token_for(&app, &reader).await,
    );

    // The default display zone must exist in this PostgreSQL's tz database.
    let default_zone_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_timezone_names WHERE name = 'America/Sao_Paulo')",
    )
    .fetch_one(&db.migration)
    .await
    .unwrap();
    assert!(default_zone_exists);

    // Reads: any active session, nobody else.
    let (status, headers, body) = get(&app, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    is_problem(&headers, &body, status, "unauthorized");
    let (status, headers, body) = get(&app, Some(&reader_token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let start = body["revision"].as_i64().expect("revision");
    assert_eq!(headers.get("etag").unwrap().to_str().unwrap(), etag(start));
    assert_eq!(body["locale"], "pt-BR");
    assert!(
        body["instance_name"]
            .as_str()
            .is_some_and(|name| !name.is_empty())
    );
    assert!(
        body.get("updated_by").is_none(),
        "non-administrators do not see the editor"
    );

    // Writes: global administrator only, with the same preconditions as the other resources.
    let key = |label: &str| format!("inst-{label}-{}", random_hex());
    let (status, headers, body) = patch(
        &app,
        &reader_token,
        Some(&etag(start)),
        Some(&key("r")),
        json!({"instance_name":"Hacked"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    is_problem(&headers, &body, status, "forbidden");
    let (status, headers, body) = patch(
        &app,
        &admin_token,
        None,
        Some(&key("a")),
        json!({"instance_name":"X"}),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    is_problem(&headers, &body, status, "precondition_required");
    let (status, _, _) = patch(
        &app,
        &admin_token,
        Some(&etag(start)),
        None,
        json!({"instance_name":"X"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = patch(
        &app,
        &admin_token,
        Some("abc"),
        Some(&key("b")),
        json!({"instance_name":"X"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Invalid content never changes anything.
    let long_name = "n".repeat(81);
    let invalid: Vec<Value> = vec![
        json!({}),
        json!({"instance_name": ""}),
        json!({"instance_name": "   "}),
        json!({"instance_name": long_name}),
        json!({"instance_name": "bad\u{7}name"}),
        json!({"instance_name": "bidi\u{202e}name"}),
        json!({"instance_name": "isolate\u{2066}name"}),
        json!({"instance_name": "zero\u{200b}width"}),
        json!({"instance_name": "bom\u{feff}name"}),
        json!({"instance_name": null}),
        json!({"public_url": null}),
        json!({"timezone": null}),
        json!({"locale": null}),
        json!({"public_url": "https://example.test/a|b"}),
        json!({"public_url": "https://example.test/a\"b"}),
        json!({"public_url": "https://example.test/%zz"}),
        json!({"instance_nam": "typo"}),
        json!({"public_url": "ftp://example.test"}),
        json!({"public_url": "javascript://example.test/%0Aalert(1)"}),
        json!({"public_url": "https://user:secret@example.test"}),
        json!({"public_url": "https://example.test#frag"}),
        json!({"public_url": ""}),
        json!({"timezone": "Mars/Olympus_Mons"}),
        json!({"timezone": "posix/UTC"}),
        json!({"timezone": "../etc/passwd"}),
        json!({"locale": "en-US"}),
        json!({"public_url": "https://example.test", "clear_fields": ["public_url"]}),
        json!({"clear_fields": ["instance_name"]}),
    ];
    for payload in invalid {
        let (status, headers, body) = patch(
            &app,
            &admin_token,
            Some(&etag(start)),
            Some(&key("bad")),
            payload.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload} -> {body}");
        is_problem(&headers, &body, status, "invalid_request");
    }
    let (_, _, unchanged) = get(&app, Some(&admin_token)).await;
    assert_eq!(
        unchanged["revision"], start,
        "rejected requests do not bump the revision"
    );

    // A valid change normalizes, bumps the revision and records the editor.
    let first_key = key("ok");
    let first_body = json!({
        "instance_name": "  Tarantula Lab  ",
        "public_url": "HTTPS://Painel.Example.TEST:443/",
        "timezone": "UTC",
    });
    let (status, headers, body) = patch(
        &app,
        &admin_token,
        Some(&etag(start)),
        Some(&first_key),
        first_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["instance_name"], "Tarantula Lab");
    assert_eq!(body["public_url"], "https://painel.example.test");
    assert_eq!(body["timezone"], "UTC");
    assert_eq!(body["locale"], "pt-BR");
    assert_eq!(body["revision"], start + 1);
    assert_eq!(body["updated_by"], admin_id);
    assert_eq!(
        headers.get("etag").unwrap().to_str().unwrap(),
        etag(start + 1)
    );

    // Retrying the very same request replays it; reusing the key for something else conflicts.
    let (status, headers, replay) = patch(
        &app,
        &admin_token,
        Some(&etag(start)),
        Some(&first_key),
        first_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay, body, "replay returns the stored response");
    assert_eq!(
        headers.get("etag").unwrap().to_str().unwrap(),
        etag(start + 1)
    );
    let (status, headers, conflict) = patch(
        &app,
        &admin_token,
        Some(&etag(start)),
        Some(&first_key),
        json!({"instance_name":"Other"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    is_problem(&headers, &conflict, status, "idempotency_conflict");

    // Every session sees name, locale and zone; only a global administrator sees the public URL
    // and the editor. The keys are absent for others (not null), so nothing hints at a value.
    let (_, _, shell) = get(&app, Some(&reader_token)).await;
    assert_eq!(shell["instance_name"], "Tarantula Lab");
    assert_eq!(shell["locale"], "pt-BR");
    assert_eq!(shell["timezone"], "UTC");
    assert!(shell.get("updated_by").is_none());
    assert!(
        shell.get("public_url").is_none(),
        "readers must not receive the public URL: {shell}"
    );
    let (_, _, admin_view) = get(&app, Some(&admin_token)).await;
    assert_eq!(admin_view["public_url"], "https://painel.example.test");
    assert_eq!(admin_view["updated_by"], admin_id);

    // A session revoked by logout stops reading immediately.
    let leaving = format!("inst-leaving-{}", random_hex());
    insert_user(&db.migration, &leaving, false).await;
    let leaving_token = token_for(&app, &leaving).await;
    assert_eq!(get(&app, Some(&leaving_token)).await.0, StatusCode::OK);
    let (status, _, _) = send(
        &app,
        request(
            "POST",
            "/api/v1/auth/logout",
            Some(&leaving_token),
            &[],
            Value::Null,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, headers, body) = get(&app, Some(&leaving_token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    is_problem(&headers, &body, status, "unauthorized");
    let (status, _, partial) = patch(
        &app,
        &admin_token,
        Some(&etag(start + 1)),
        Some(&key("tz")),
        json!({"timezone":"America/Manaus"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{partial}");
    assert_eq!(partial["timezone"], "America/Manaus");
    assert_eq!(partial["instance_name"], "Tarantula Lab");
    assert_eq!(partial["public_url"], "https://painel.example.test");
    assert_eq!(partial["revision"], start + 2);

    // A stale revision is refused and leaves the data alone.
    let (status, headers, stale) = patch(
        &app,
        &admin_token,
        Some(&etag(start + 1)),
        Some(&key("stale")),
        json!({"instance_name":"Stale"}),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    is_problem(&headers, &stale, status, "revision_conflict");
    let (_, _, after_stale) = get(&app, Some(&admin_token)).await;
    assert_eq!(after_stale["instance_name"], "Tarantula Lab");
    assert_eq!(after_stale["revision"], start + 2);

    // Two writers racing on the same revision: exactly one wins.
    let race = |label: &'static str| {
        let (app, token, key) = (app.clone(), admin_token.clone(), key(label));
        let if_match = etag(start + 2);
        tokio::spawn(async move {
            patch(
                &app,
                &token,
                Some(&if_match),
                Some(&key),
                json!({"instance_name": label}),
            )
            .await
            .0
        })
    };
    let (left, right) = (race("left"), race("right"));
    let mut results = [left.await.unwrap(), right.await.unwrap()];
    results.sort();
    assert_eq!(results, [StatusCode::OK, StatusCode::PRECONDITION_FAILED]);

    // The URL can be cleared explicitly.
    let (_, _, current) = get(&app, Some(&admin_token)).await;
    let revision = current["revision"].as_i64().unwrap();
    let (status, _, cleared) = patch(
        &app,
        &admin_token,
        Some(&etag(revision)),
        Some(&key("clear")),
        json!({"clear_fields":["public_url"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert!(cleared["public_url"].is_null());

    // Audit keeps field names, never values.
    let audited: Vec<(String,)> = sqlx::query_as("SELECT details::text FROM tarantula.audit_events WHERE actor_user_id=$1 AND action='instance.updated' ORDER BY occurred_at")
        .bind(&admin_id)
        .fetch_all(&mut *begin_global(&db.migration).await)
        .await
        .unwrap();
    assert!(
        audited.len() >= 4,
        "every accepted change is audited: {audited:?}"
    );
    assert!(audited[0].0.contains("instance_name") && audited[0].0.contains("public_url"));
    for (details,) in &audited {
        assert!(
            !details.contains("example.test") && !details.contains("Lab"),
            "{details}"
        );
    }

    // Suspending the account kills its read access immediately (session re-resolved per request).
    let mut transaction = begin_global(&db.migration).await;
    sqlx::query("UPDATE tarantula.users SET status='suspended' WHERE username=$1")
        .bind(&reader)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(
        get(&app, Some(&reader_token)).await.0,
        StatusCode::UNAUTHORIZED
    );
}

async fn begin_global(pool: &sqlx::PgPool) -> sqlx::Transaction<'_, sqlx::Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

#[tokio::test]
async fn runtime_cannot_touch_the_table_or_forge_administrator_context() {
    let Some(db) = database().await else { return };
    let (admin, reader) = (
        format!("inst-admin-{}", random_hex()),
        format!("inst-reader-{}", random_hex()),
    );
    insert_user(&db.migration, &admin, true).await;
    let reader_id = insert_user(&db.migration, &reader, false).await;
    let app = app(db.runtime.clone());
    let reader_token = token_for(&app, &reader).await;
    let token_hash = hex_of(digest(&SHA256, &decode_hex(&reader_token)).as_ref());

    // No direct table privilege for the runtime role, not even to read.
    for statement in [
        "SELECT * FROM tarantula.instance_settings",
        "UPDATE tarantula.instance_settings SET instance_name = 'x'",
        "INSERT INTO tarantula.instance_settings(singleton) VALUES (true)",
        "DELETE FROM tarantula.instance_settings",
    ] {
        let mut transaction = db.runtime.begin().await.unwrap();
        let denied = sqlx::query(statement).execute(&mut *transaction).await;
        assert_eq!(sqlstate(denied), "42501", "{statement}");
    }

    // Functions refuse a context without a live matching session...
    let mut transaction = db.runtime.begin().await.unwrap();
    let anonymous = sqlx::query("SELECT * FROM tarantula.read_instance_settings()")
        .fetch_all(&mut *transaction)
        .await;
    assert_eq!(sqlstate(anonymous), "42501");

    // ...and a reader's real session cannot be upgraded by claiming the global flag.
    let mut transaction = db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','true',true), set_config('tarantula.session_token_hash',$2,true)")
        .bind(&reader_id)
        .bind(&token_hash)
        .execute(&mut *transaction)
        .await
        .unwrap();
    let forged = sqlx::query(
        "SELECT * FROM tarantula.update_instance_settings(1,'Forged',false,NULL,NULL,NULL)",
    )
    .fetch_all(&mut *transaction)
    .await;
    assert_eq!(sqlstate(forged), "42501");
    drop(transaction);

    // Honest reader context: may read, may not write.
    let mut transaction = db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','false',true), set_config('tarantula.session_token_hash',$2,true)")
        .bind(&reader_id)
        .bind(&token_hash)
        .execute(&mut *transaction)
        .await
        .unwrap();
    let rows = sqlx::query("SELECT * FROM tarantula.read_instance_settings()")
        .fetch_all(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let write = sqlx::query(
        "SELECT * FROM tarantula.update_instance_settings(1,'Forged',false,NULL,NULL,NULL)",
    )
    .fetch_all(&mut *transaction)
    .await;
    assert_eq!(sqlstate(write), "42501");
    drop(transaction);

    // Not even the table owner can add a second row, and the singleton constraints exist.
    let mut transaction = db.migration.begin().await.unwrap();
    let extra = sqlx::query("INSERT INTO tarantula.instance_settings(singleton) VALUES (false)")
        .execute(&mut *transaction)
        .await;
    // 42501: no INSERT policy for a non-superuser owner; 23514: the CHECK stops a superuser owner.
    assert!(matches!(sqlstate(extra).as_str(), "42501" | "23514"));
    let constraints: Vec<(String,)> = sqlx::query_as(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'tarantula.instance_settings'::regclass AND contype IN ('p','c') ORDER BY 1",
    )
    .fetch_all(&db.migration)
    .await
    .unwrap();
    let definitions: String = constraints
        .into_iter()
        .map(|row| row.0)
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        definitions.contains("PRIMARY KEY (singleton)")
            && definitions.contains("CHECK (singleton)"),
        "{definitions}"
    );
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}
