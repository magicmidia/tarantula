mod common;

use std::{
    env,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header::CONTENT_TYPE},
};
use ring::{
    digest::{SHA256, digest},
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_server::{
    blocked_passwords::SignedPasswordBlocklist,
    credentials::{encrypt_totp_secret, hash_password, verify_password},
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
    let token_bytes = (0..32)
        .map(|index| u8::from_str_radix(&token[index * 2..index * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>();
    let hash = digest(&SHA256, &token_bytes).as_ref().to_vec();
    (token, hash)
}

fn request(token: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/v1/auth/password")
        .header("authorization", format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn password_change_checks_blocklist_and_totp_then_revokes_sessions() {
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
    let secret = [0x24_u8; 20];
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let username = format!("password-change-{suffix}");
    let current_password = "current password long enough";
    let mut fixture = migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true),set_config('tarantula.user_id','',true)")
        .execute(&mut *fixture).await.unwrap();
    let user_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'Password test',$2,$3) RETURNING id")
        .bind(&username).bind(hash_password(current_password).unwrap())
        .bind(encrypt_totp_secret(&key, &secret).unwrap()).fetch_one(&mut *fixture).await.unwrap();
    let (token, token_hash) = token_for(&format!("session-{suffix}"));
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '8 hours')")
        .bind(&token_hash).bind(&user_id).execute(&mut *fixture).await.unwrap();
    fixture.commit().await.unwrap();

    let blocked_password = "compromised password example";
    let blocked_hash = digest(&SHA256, blocked_password.as_bytes());
    let blocklist_path = env::temp_dir().join(format!("tarantula-change-{suffix}.txt"));
    let signature_path = blocklist_path.with_extension("txt.sig");
    let contents = format!(
        "{}\n",
        blocked_hash
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let signing_key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let signer = Ed25519KeyPair::from_pkcs8(signing_key.as_ref()).unwrap();
    std::fs::write(&blocklist_path, &contents).unwrap();
    std::fs::write(&signature_path, signer.sign(contents.as_bytes()).as_ref()).unwrap();
    let public_key = signer.public_key().as_ref().try_into().unwrap();
    let blocklist =
        SignedPasswordBlocklist::from_files(blocklist_path.clone(), public_key).unwrap();
    let app =
        router(AppState::with_totp_key(runtime.clone(), key).with_password_blocklist(blocklist));

    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(username.clone())
        .build()
        .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let blocked = app
        .clone()
        .oneshot(request(
            &token,
            json!({
                "current_password":current_password, "new_password":blocked_password,
                "totp":totp.generate(now).to_string(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let wrong_password = app
        .clone()
        .oneshot(request(
            &token,
            json!({
                "current_password":"incorrect current passphrase",
                "new_password":"a new secure passphrase for this account",
                "totp":totp.generate(now).to_string(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_password.status(), StatusCode::UNAUTHORIZED);
    let wrong_password_body: Value =
        serde_json::from_slice(&to_bytes(wrong_password.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(wrong_password_body["code"], "password_change_unauthorized");

    let invalid_totp = app.clone().oneshot(request(&token, json!({
        "current_password":current_password, "new_password":"a new secure passphrase for this account",
        "totp":"000000",
    }))).await.unwrap();
    assert_eq!(invalid_totp.status(), StatusCode::UNAUTHORIZED);

    let changed = app.clone().oneshot(request(&token, json!({
        "current_password":current_password, "new_password":"a new secure passphrase for this account",
        "totp":totp.generate(now).to_string(),
    }))).await.unwrap();
    assert_eq!(changed.status(), StatusCode::NO_CONTENT);

    let mut verify = migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *verify)
        .await
        .unwrap();
    let stored_hash: String =
        sqlx::query_scalar("SELECT password_hash FROM tarantula.users WHERE id=$1")
            .bind(&user_id)
            .fetch_one(&mut *verify)
            .await
            .unwrap();
    assert!(verify_password(
        "a new secure passphrase for this account",
        &stored_hash
    ));
    assert!(!verify_password(current_password, &stored_hash));
    let revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM tarantula.sessions WHERE token_hash=$1",
    )
    .bind(&token_hash)
    .fetch_one(&mut *verify)
    .await
    .unwrap();
    assert!(revoked, "password changes revoke all existing sessions");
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

    let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.audit_events WHERE actor_user_id=$1 AND action='auth.password_changed'")
        .bind(&user_id).fetch_one(&mut *verify).await.unwrap();
    assert_eq!(audit_count, 1);
    verify.rollback().await.unwrap();
    let _ = std::fs::remove_file(blocklist_path);
    let _ = std::fs::remove_file(signature_path);
}
