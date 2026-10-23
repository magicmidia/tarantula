mod common;

use std::{
    env,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Body,
    http::{Request, StatusCode, header::CONTENT_TYPE},
};
use ring::digest::{SHA256, digest};
use serde_json::json;
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_server::{
    credentials::{decrypt_totp_secret, encrypt_totp_secret, hash_password},
    http::{AppState, router},
};
use totp_rs::{Algorithm, Builder};
use tower::ServiceExt;

fn token_for(seed: &str) -> (String, Vec<u8>) {
    let token_bytes = digest(&SHA256, seed.as_bytes());
    let token = token_bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let bytes = (0..32)
        .map(|index| u8::from_str_radix(&token[index * 2..index * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>();
    let hash = digest(&SHA256, &bytes).as_ref().to_vec();
    (token, hash)
}

fn totp(secret: &[u8], username: &str, now: u64) -> String {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(username.to_owned())
        .build()
        .unwrap()
        .generate(now)
        .to_string()
}

#[tokio::test]
async fn totp_rotation_requires_both_factors_then_atomically_replaces_secret_and_revokes_sessions()
{
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        common::skip("disposable PostgreSQL credentials are not configured");
        return;
    };
    let migration = PgPool::connect(&migration_url)
        .await
        .expect("migration pool");
    common::assert_owner_enforces_rls(&migration).await;
    let runtime = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .expect("runtime pool");
    common::assert_runtime_login_accepted(&runtime).await;
    let key = [0x42_u8; 32];
    let old_secret = [0x24_u8; 20];
    let new_secret = [0x35_u8; 20];
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let username = format!("totp-rotation-{suffix}");
    let password = "a sufficiently long account password";
    let mut setup = migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true),set_config('tarantula.user_id','',true)").execute(&mut *setup).await.unwrap();
    let user_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'TOTP rotation',$2,$3) RETURNING id")
        .bind(&username).bind(hash_password(password).unwrap()).bind(encrypt_totp_secret(&key, &old_secret).unwrap()).fetch_one(&mut *setup).await.unwrap();
    let (token, token_hash) = token_for(&format!("totp-session-{suffix}"));
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '8 hours')")
        .bind(&token_hash).bind(&user_id).execute(&mut *setup).await.unwrap();
    setup.commit().await.unwrap();

    let app = router(AppState::with_totp_key(runtime.clone(), key));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let request = |current_password: &str, current_totp: String, new_totp: String| {
        Request::builder()
            .method("POST")
            .uri("/api/v1/auth/totp")
            .header("authorization", format!("Bearer {token}"))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"current_password":current_password,"current_totp":current_totp,
            "new_secret_base32":"GU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJV","new_totp":new_totp})
                .to_string(),
            ))
            .unwrap()
    };
    let invalid = app
        .clone()
        .oneshot(request(
            password,
            totp(&old_secret, &username, now),
            "000000".to_owned(),
        ))
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
    let wrong_password = app
        .clone()
        .oneshot(request(
            password,
            "000000".to_owned(),
            totp(&new_secret, &username, now),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_password.status(), StatusCode::UNAUTHORIZED);
    let wrong_password = app
        .clone()
        .oneshot(request(
            "incorrect current password",
            totp(&old_secret, &username, now),
            totp(&new_secret, &username, now),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_password.status(), StatusCode::UNAUTHORIZED);
    let changed = app
        .clone()
        .oneshot(request(
            password,
            totp(&old_secret, &username, now),
            totp(&new_secret, &username, now),
        ))
        .await
        .unwrap();
    assert_eq!(
        changed.status(),
        StatusCode::NO_CONTENT,
        "valid old and new factors rotate TOTP"
    );

    let mut verify = migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *verify)
        .await
        .unwrap();
    let encrypted: Vec<u8> =
        sqlx::query_scalar("SELECT encrypted_totp_secret FROM tarantula.users WHERE id=$1")
            .bind(&user_id)
            .fetch_one(&mut *verify)
            .await
            .unwrap();
    assert_eq!(
        decrypt_totp_secret(&key, &encrypted).unwrap().as_slice(),
        new_secret
    );
    let revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM tarantula.sessions WHERE token_hash=$1",
    )
    .bind(&token_hash)
    .fetch_one(&mut *verify)
    .await
    .unwrap();
    assert!(revoked, "factor rotation revokes all sessions");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.audit_events WHERE actor_user_id=$1 AND action='auth.totp_rotated'").bind(&user_id).fetch_one(&mut *verify).await.unwrap();
    assert_eq!(count, 1);
    verify.rollback().await.unwrap();

    let old_session = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/me")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_session.status(), StatusCode::UNAUTHORIZED);
}
