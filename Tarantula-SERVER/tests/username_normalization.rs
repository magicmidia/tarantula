//! DEC-095 against the disposable PostgreSQL database: one account, one spelling.

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::json;
use tarantula_server::auth::{normalize_username, valid_username};

fn sqlstate(result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> String {
    match result {
        Err(sqlx::Error::Database(error)) => {
            error.code().map(|c| c.to_string()).unwrap_or_default()
        }
        other => panic!("expected a database error, got {other:?}"),
    }
}

#[tokio::test]
async fn database_rejects_unnormalized_names_whatever_the_writer() {
    let Some(db) = database().await else { return };
    for bad in ["Upper", " lead", "trail ", "", "   "] {
        let mut transaction = db.migration.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *transaction)
            .await
            .unwrap();
        let result = sqlx::query("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'x','x',decode('00','hex'))")
            .bind(bad)
            .execute(&mut *transaction)
            .await;
        assert_eq!(sqlstate(result), "23514", "{bad:?}");
    }
    // The existing UNIQUE still decides duplicates of the (now only possible) normalized form.
    let name = format!("dup-{}", random_hex());
    insert_user(&db.migration, &name, false).await;
    let mut transaction = db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let again = sqlx::query("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'x','x',decode('00','hex'))")
        .bind(&name)
        .execute(&mut *transaction)
        .await;
    assert_eq!(sqlstate(again), "23505");
}

/// Contract since the revised 0025: the CHECK is `^[a-z0-9][a-z0-9._-]{2,63}$`. A name that
/// `valid_username` accepts after `normalize_username` always satisfies it; everything else
/// (Unicode letters whose lowercase differs per locale, blanks, symbols) is refused by the API
/// before it can reach the database, and by the CHECK if written directly.
#[tokio::test]
async fn names_accepted_by_the_application_satisfy_the_database_check_and_the_rest_never_reach_it()
{
    let Some(db) = database().await else { return };
    let admin = format!("norm-admin-{}", random_hex());
    insert_user(&db.migration, &admin, true).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;
    let insert = |name: String| {
        let migration = db.migration.clone();
        async move {
            let mut transaction = migration.begin().await.unwrap();
            sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                .execute(&mut *transaction)
                .await
                .unwrap();
            sqlx::query("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'x','x',decode('00','hex'))")
                .bind(name)
                .execute(&mut *transaction)
                .await
        }
    };
    let (mut accepted, mut refused) = (0, 0);
    for sample in [
        "  MIXED.Case_1 ",
        "Ana-Maria",
        "  ÁLVARO ",
        "İSTANBUL",
        "ΣΑΣ",
        "k\u{212A}ali",
        "ÉCOLE\t",
        "ǅ",
        "has space",
        "-leading",
        "ab",
    ] {
        let name = format!("{}-{}", normalize_username(sample), random_hex());
        if valid_username(&name) {
            accepted += 1;
            insert(name.clone())
                .await
                .unwrap_or_else(|error| panic!("{name:?} must satisfy the CHECK: {error}"));
        } else {
            refused += 1;
            assert_eq!(sqlstate(insert(name.clone()).await), "23514", "{name:?}");
        }
        // The API decides on the bare sample, before any database write.
        if !valid_username(&normalize_username(sample)) {
            let key = format!("norm-{}", random_hex());
            let (status, _, body) = send(
                &app,
                request(
                    "POST",
                    "/api/v1/users",
                    Some(&token),
                    &[("Idempotency-Key", &key)],
                    json!({
                        "username": sample, "display_name": "Fixture", "password": PASSWORD,
                        "totp_secret_base32": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "totp_code": "000000",
                        "is_global_administrator": false,
                    }),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{sample:?} -> {body}");
            assert_eq!(body["code"], "invalid_request");
            assert_eq!(body["errors"]["username"], "invalid_format", "{sample:?}");
        }
    }
    assert!(
        accepted >= 2 && refused >= 6,
        "{accepted} accepted, {refused} refused"
    );
}

#[tokio::test]
async fn login_and_lockout_treat_every_spelling_as_one_account() {
    let Some(db) = database().await else { return };
    let username = format!("norm-{}", random_hex());
    insert_user(&db.migration, &username, false).await;
    let app = app(db.runtime.clone());

    let typed = format!("  {}  ", username.to_uppercase());
    let (status, body) = login(&app, &typed, PASSWORD, &username, now()).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Five failures spelled five different ways must fill ONE counter, not five.
    let spellings = [
        username.to_uppercase(),
        format!(" {username}"),
        format!("{username} "),
        format!("\t{username}\n"),
        format!("{}{}", username[..1].to_uppercase(), &username[1..]),
    ];
    for spelling in &spellings {
        let (status, _) = login(&app, spelling, "wrong password entirely", &username, now()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{spelling:?}");
    }
    let rows: Vec<(String, i32)> = {
        let mut transaction = db.migration.begin().await.unwrap();
        sqlx::query_as("SELECT username, failures FROM tarantula.login_throttles WHERE username ILIKE '%' || $1 || '%'")
            .bind(&username)
            .fetch_all(&mut *transaction)
            .await
            .unwrap()
    };
    assert_eq!(
        rows,
        vec![(username.clone(), 5)],
        "one normalized throttle key"
    );

    // Locked: even the right credentials, typed yet another way, are refused before any check.
    let (status, body) = login(
        &app,
        &format!("{username}  ").to_uppercase(),
        PASSWORD,
        &username,
        (now() / 30 + 1) * 30,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
}

#[tokio::test]
async fn account_creation_normalizes_and_rejects_duplicates_by_spelling() {
    let Some(db) = database().await else { return };
    let admin = format!("norm-admin-{}", random_hex());
    insert_user(&db.migration, &admin, true).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;

    let suffix = random_hex();
    let created_name = format!("created.{suffix}");
    let secret_base32 = totp_rs::Secret::new(SECRET.to_vec().into_boxed_slice()).to_base32();
    let create = |typed: String, key: &'static str| {
        let (secret, code) = (secret_base32.clone(), totp_code("fixture", now()));
        request(
            "POST",
            "/api/v1/users",
            Some(&token),
            &[("Idempotency-Key", key)],
            json!({
                "username": typed, "email": null, "display_name": "Created",
                "password": "another sufficiently long passphrase",
                "totp_secret_base32": secret, "totp_code": code, "is_global_administrator": false,
            }),
        )
    };
    let (status, _, body) = send(
        &app,
        create(
            format!("  Created.{}  ", suffix.to_uppercase()),
            "norm-create-1",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        body["username"], created_name,
        "stored and returned normalized"
    );

    let (status, _, body) = send(&app, create(created_name.to_uppercase(), "norm-create-2")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "username_exists");

    // The new account logs in with a differently typed name.
    let (status, body) = login(
        &app,
        &format!(" {} ", created_name.to_uppercase()),
        "another sufficiently long passphrase",
        &created_name,
        (now() / 30 + 1) * 30,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn membership_lookup_uses_the_normalized_name() {
    let Some(db) = database().await else { return };
    let admin = format!("norm-admin-{}", random_hex());
    let member = format!("norm-member-{}", random_hex());
    insert_user(&db.migration, &admin, true).await;
    insert_user(&db.migration, &member, false).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;

    let (status, _, organization) = send(
        &app,
        request(
            "POST",
            "/api/v1/organizations",
            Some(&token),
            &[("Idempotency-Key", "norm-org-1")],
            json!({"name": format!("Norm org {}", random_hex())}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{organization}");
    let uri = format!(
        "/api/v1/organizations/{}/memberships",
        organization["id"].as_str().unwrap()
    );
    let (status, _, body) = send(
        &app,
        request(
            "POST",
            &uri,
            Some(&token),
            &[("Idempotency-Key", "norm-member-1")],
            json!({"username": format!("  {}  ", member.to_uppercase()), "role": "reader"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["username"], member);
}
