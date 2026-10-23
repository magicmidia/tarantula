//! DEC-095: the unique, normalized login holds under concurrent creation of "Ana" and "ana".

mod common;

use axum::http::StatusCode;
use common::*;
use serde_json::json;
use totp_rs::Secret;

#[tokio::test]
async fn concurrent_creation_of_names_differing_only_in_case_creates_exactly_one_account() {
    let Some(db) = database().await else { return };
    let admin = format!("conc-admin-{}", random_hex());
    insert_user(&db.migration, &admin, true).await;
    let app = app(db.runtime.clone());
    let token = token_for(&app, &admin).await;

    let suffix = random_hex();
    let spellings = [format!("Ana-{suffix}"), format!("ana-{suffix}")];
    let secret = Secret::new(SECRET.to_vec().into_boxed_slice()).to_base32();
    let create = |index: usize| {
        let (app, token, secret) = (app.clone(), token.clone(), secret.clone());
        let username = spellings[index].clone();
        tokio::spawn(async move {
            let key = format!("conc-create-{index}-{}", random_hex());
            send(
                &app,
                request(
                    "POST",
                    "/api/v1/users",
                    Some(&token),
                    &[("Idempotency-Key", key.as_str())],
                    json!({
                        "username": username, "display_name": "Concurrent",
                        "password": "another sufficiently long passphrase",
                        "totp_secret_base32": secret,
                        "totp_code": totp_code(&username.to_lowercase(), now()),
                        "is_global_administrator": false,
                    }),
                ),
            )
            .await
        })
    };
    let (left, right) = (create(0), create(1));
    let (left, right) = (left.await.unwrap(), right.await.unwrap());
    let mut statuses = [left.0, right.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::CREATED, StatusCode::CONFLICT],
        "{:?} / {:?}",
        left.2,
        right.2
    );

    let stored: Vec<String> = {
        let mut transaction = db.migration.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *transaction)
            .await
            .unwrap();
        sqlx::query_scalar("SELECT username FROM tarantula.users WHERE username LIKE $1")
            .bind(format!("%-{suffix}"))
            .fetch_all(&mut *transaction)
            .await
            .unwrap()
    };
    assert_eq!(
        stored,
        [format!("ana-{suffix}")],
        "stored in normalized form"
    );
}
