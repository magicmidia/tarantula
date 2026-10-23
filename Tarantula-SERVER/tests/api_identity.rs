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
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use totp_rs::{Algorithm, Builder};
use tower::ServiceExt;

use tarantula_server::{
    blocked_passwords::SignedPasswordBlocklist,
    credentials::{encrypt_totp_secret, hash_password, verify_password, verify_totp},
    http::{AppState, router},
};

#[tokio::test]
async fn server_login_mfa_session_scope_and_idempotent_create_work_end_to_end() {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        common::skip("disposable PostgreSQL credentials are not configured");
        return;
    };
    let migration = PgPool::connect(&migration_url)
        .await
        .expect("migration connection");
    common::assert_owner_enforces_rls(&migration).await;
    let runtime = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _metadata| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .expect("runtime connection");
    common::assert_runtime_login_accepted(&runtime).await;

    let key = [0x42_u8; 32];
    let secret = [0x24_u8; 20];
    let username = format!("api-test-{}", random_hex());
    let password_hash =
        hash_password("correct horse battery staple").expect("fixture password hash");
    let encrypted_secret = encrypt_totp_secret(&key, &secret).expect("fixture encrypted TOTP");
    let mut fixture = migration.begin().await.expect("fixture transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *fixture)
        .await
        .expect("global fixture context");
    sqlx::query("SELECT set_config('tarantula.user_id','',true)")
        .execute(&mut *fixture)
        .await
        .expect("clear fixture user");
    let user_id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,'API fixture',$2,$3,true) RETURNING id")
        .bind(&username).bind(password_hash).bind(encrypted_secret)
        .fetch_one(&mut *fixture).await.expect("insert fixture user");
    let member_username = format!("member-{}", random_hex());
    let member_password = hash_password("correct horse battery staple").expect("member password");
    sqlx::query("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'Member fixture',$2,$3)")
        .bind(&member_username).bind(member_password).bind(encrypt_totp_secret(&key, &secret).expect("member TOTP encryption"))
        .execute(&mut *fixture).await.expect("insert member fixture");
    let reader_username = format!("reader-{}", random_hex());
    let reader_password = hash_password("correct horse battery staple").expect("reader password");
    sqlx::query("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'Reader fixture',$2,$3)")
        .bind(&reader_username).bind(reader_password).bind(encrypt_totp_secret(&key, &secret).expect("reader TOTP encryption"))
        .execute(&mut *fixture).await.expect("insert reader fixture");
    fixture.commit().await.expect("commit fixture");
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(username.clone())
        .build()
        .expect("TOTP fixture");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_secs();
    let code = totp.generate(now).to_string();
    assert!(verify_password(
        "correct horse battery staple",
        &hash_password("correct horse battery staple").expect("password check hash")
    ));
    assert!(
        verify_totp(&totp, &code, now, -1).is_some(),
        "fixture TOTP must verify locally"
    );
    let fixture_identity = sqlx::query_as::<_, (String, String, Vec<u8>, i64, bool, String)>(
        "SELECT * FROM tarantula.login_identity($1)",
    )
    .bind(&username)
    .fetch_optional(&runtime)
    .await
    .expect("identity lookup");
    assert!(
        fixture_identity.is_some(),
        "database identity fixture must be visible to the login function"
    );
    let blocklist_path =
        env::temp_dir().join(format!("tarantula-api-blocklist-{}.txt", random_hex()));
    let signature_path = std::path::PathBuf::from(format!("{}.sig", blocklist_path.display()));
    let blocked_password = "compromised passphrase from breach";
    let blocked_hash = ring::digest::digest(&ring::digest::SHA256, blocked_password.as_bytes());
    let blocklist_contents = format!("{}\n", hex(blocked_hash.as_ref()));
    let signing_key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("signing key");
    let signer = Ed25519KeyPair::from_pkcs8(signing_key.as_ref()).expect("parse signing key");
    std::fs::write(&blocklist_path, &blocklist_contents).expect("write signed list fixture");
    std::fs::write(
        &signature_path,
        signer.sign(blocklist_contents.as_bytes()).as_ref(),
    )
    .expect("sign list fixture");
    let public_key: [u8; 32] = signer.public_key().as_ref().try_into().expect("public key");
    let blocklist = SignedPasswordBlocklist::from_files(blocklist_path.clone(), public_key)
        .expect("blocklist config");
    let app =
        router(AppState::with_totp_key(runtime.clone(), key).with_password_blocklist(blocklist));
    let login = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            None,
            json!({"username":username,"password":"correct horse battery staple","totp":code}),
        ))
        .await
        .expect("login response");
    assert_eq!(login.status(), StatusCode::OK);
    assert_eq!(
        login.headers().get(CONTENT_TYPE).unwrap(),
        "application/json"
    );
    let login_body = to_bytes(login.into_body(), 4096).await.expect("login body");
    let login_json: Value = serde_json::from_slice(&login_body).expect("login JSON");
    let token = login_json["token"]
        .as_str()
        .expect("bearer token")
        .to_owned();
    assert_eq!(login_json["expires_in"], 28_800);

    let new_secret = [0x37_u8; 20];
    let created_username = format!("created-{}", random_hex());
    let new_totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(new_secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(created_username.clone())
        .build()
        .expect("new account TOTP");
    let new_secret_base32 =
        totp_rs::Secret::new(new_secret.to_vec().into_boxed_slice()).to_base32();
    let new_password = "another sufficiently long passphrase";
    let create_user = || {
        let mut request = json_request(
            "POST",
            "/api/v1/users",
            Some(&token),
            json!({
                "username":created_username, "email":null, "display_name":"Created User",
                "password":new_password, "totp_secret_base32":new_secret_base32,
                "totp_code":new_totp.generate(now).to_string(), "is_global_administrator":false,
            }),
        );
        request.headers_mut().insert(
            "Idempotency-Key",
            "fixture-user-create-1".parse().expect("valid header"),
        );
        request
    };
    let created_user = app
        .clone()
        .oneshot(create_user())
        .await
        .expect("create account");
    assert_eq!(created_user.status(), StatusCode::CREATED);
    let created_user_json: Value = serde_json::from_slice(
        &to_bytes(created_user.into_body(), 4096)
            .await
            .expect("account body"),
    )
    .expect("account JSON");
    let created_user_id = created_user_json["id"]
        .as_str()
        .expect("account id")
        .to_owned();
    assert_eq!(created_user_json["username"], created_username);

    let users_first_page = app
        .clone()
        .oneshot(json_request(
            "GET",
            "/api/v1/users?limit=1",
            Some(&token),
            Value::Null,
        ))
        .await
        .expect("first users page");
    assert_eq!(users_first_page.status(), StatusCode::OK);
    let users_first: Value = serde_json::from_slice(
        &to_bytes(users_first_page.into_body(), 4096)
            .await
            .expect("first users page body"),
    )
    .expect("first users page JSON");
    assert_eq!(users_first["data"].as_array().unwrap().len(), 1);
    let users_cursor = users_first["next_cursor"]
        .as_str()
        .expect("users next cursor");
    let users_next = app
        .clone()
        .oneshot(json_request(
            "GET",
            &format!("/api/v1/users?limit=1&cursor={users_cursor}"),
            Some(&token),
            Value::Null,
        ))
        .await
        .expect("next users page");
    assert_eq!(users_next.status(), StatusCode::OK);
    let users_next: Value = serde_json::from_slice(
        &to_bytes(users_next.into_body(), 4096)
            .await
            .expect("next users page body"),
    )
    .expect("next users page JSON");
    assert_eq!(users_next["data"].as_array().unwrap().len(), 1);
    assert_ne!(users_first["data"][0]["id"], users_next["data"][0]["id"]);
    let invalid_cursor = app
        .clone()
        .oneshot(json_request(
            "GET",
            "/api/v1/users?cursor=not-a-hex-cursor",
            Some(&token),
            Value::Null,
        ))
        .await
        .expect("invalid cursor response");
    assert_eq!(invalid_cursor.status(), StatusCode::BAD_REQUEST);
    assert!(created_user_json.get("password").is_none());
    assert!(created_user_json.get("totp_secret_base32").is_none());

    let next_totp_step = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
        / 30
        + 1)
        * 30;
    let account_login = app.clone().oneshot(json_request("POST", "/api/v1/auth/login", None, json!({
        "username":created_username, "password":new_password, "totp":new_totp.generate(next_totp_step).to_string(),
    }))).await.expect("created account login");
    assert_eq!(account_login.status(), StatusCode::OK);
    let account_login_json: Value = serde_json::from_slice(
        &to_bytes(account_login.into_body(), 4096)
            .await
            .expect("account login body"),
    )
    .expect("account login JSON");
    let account_token = account_login_json["token"]
        .as_str()
        .expect("account token")
        .to_owned();

    let mut suspend_created_user = json_request(
        "PATCH",
        &format!("/api/v1/users/{created_user_id}"),
        Some(&token),
        json!({"status":"suspended"}),
    );
    suspend_created_user
        .headers_mut()
        .insert("If-Match", "\"1\"".parse().expect("revision"));
    suspend_created_user.headers_mut().insert(
        "Idempotency-Key",
        "fixture-user-suspend-1".parse().expect("key"),
    );
    let suspended_user = app
        .clone()
        .oneshot(suspend_created_user)
        .await
        .expect("suspend account");
    let suspend_status = suspended_user.status();
    let suspend_body = to_bytes(suspended_user.into_body(), 4096)
        .await
        .expect("suspended account body");
    assert_eq!(
        suspend_status,
        StatusCode::OK,
        "suspend response: {}",
        String::from_utf8_lossy(&suspend_body)
    );
    let suspended_user_json: Value =
        serde_json::from_slice(&suspend_body).expect("suspended account JSON");
    assert_eq!(suspended_user_json["status"], "suspended");
    assert_eq!(suspended_user_json["revision"], 2);
    let revoked_account_session = app
        .clone()
        .oneshot(json_request(
            "GET",
            "/api/v1/auth/me",
            Some(&account_token),
            Value::Null,
        ))
        .await
        .expect("suspended account session check");
    assert_eq!(revoked_account_session.status(), StatusCode::UNAUTHORIZED);

    let mut reactivate_created_user = json_request(
        "PATCH",
        &format!("/api/v1/users/{created_user_id}"),
        Some(&token),
        json!({"status":"active"}),
    );
    reactivate_created_user
        .headers_mut()
        .insert("If-Match", "\"2\"".parse().expect("revision"));
    reactivate_created_user.headers_mut().insert(
        "Idempotency-Key",
        "fixture-user-reactivate-1".parse().expect("key"),
    );
    let active_user = app
        .clone()
        .oneshot(reactivate_created_user)
        .await
        .expect("reactivate account");
    assert_eq!(active_user.status(), StatusCode::OK);
    let active_user_json: Value = serde_json::from_slice(
        &to_bytes(active_user.into_body(), 4096)
            .await
            .expect("active account body"),
    )
    .expect("active account JSON");
    assert_eq!(active_user_json["status"], "active");
    assert_eq!(active_user_json["revision"], 3);

    let replayed_user = app
        .clone()
        .oneshot(create_user())
        .await
        .expect("idempotent account retry");
    assert_eq!(replayed_user.status(), StatusCode::CREATED);
    let replayed_user_json: Value = serde_json::from_slice(
        &to_bytes(replayed_user.into_body(), 4096)
            .await
            .expect("account replay body"),
    )
    .expect("account replay JSON");
    assert_eq!(replayed_user_json["id"], created_user_id);

    let mut blocked_request = json_request(
        "POST",
        "/api/v1/users",
        Some(&token),
        json!({
            "username":"blocked-user", "display_name":"Blocked User", "password":blocked_password,
            "totp_secret_base32":new_secret_base32, "totp_code":new_totp.generate(now).to_string(),
            "is_global_administrator":false,
        }),
    );
    blocked_request.headers_mut().insert(
        "Idempotency-Key",
        "fixture-user-blocked-1".parse().expect("valid header"),
    );
    let blocked = app
        .clone()
        .oneshot(blocked_request)
        .await
        .expect("blocked password response");
    assert_eq!(blocked.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let replay = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            None,
            json!({"username":username,"password":"correct horse battery staple","totp":code}),
        ))
        .await
        .expect("replay response");
    assert_eq!(
        replay.status(),
        StatusCode::UNAUTHORIZED,
        "TOTP step must not be reusable"
    );

    let profile = app
        .clone()
        .oneshot(json_request(
            "GET",
            "/api/v1/auth/me",
            Some(&token),
            Value::Null,
        ))
        .await
        .expect("profile response");
    assert_eq!(profile.status(), StatusCode::OK);
    let profile_body = to_bytes(profile.into_body(), 4096)
        .await
        .expect("profile body");
    let profile_json: Value = serde_json::from_slice(&profile_body).expect("profile JSON");
    assert_eq!(profile_json["id"], user_id);
    assert_eq!(profile_json["username"], username);

    let create = || {
        let mut request = json_request(
            "POST",
            "/api/v1/organizations",
            Some(&token),
            json!({"name":"Datacenter"}),
        );
        request.headers_mut().insert(
            "Idempotency-Key",
            "fixture-create-1".parse().expect("valid header"),
        );
        request
    };
    let created = app
        .clone()
        .oneshot(create())
        .await
        .expect("create response");
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_body = to_bytes(created.into_body(), 4096)
        .await
        .expect("created body");
    let created_json: Value = serde_json::from_slice(&created_body).expect("created JSON");
    let organization_id = created_json["id"]
        .as_str()
        .expect("organization id")
        .to_owned();

    let mut create_second_organization = json_request(
        "POST",
        "/api/v1/organizations",
        Some(&token),
        json!({"name":"Branch office"}),
    );
    create_second_organization.headers_mut().insert(
        "Idempotency-Key",
        "fixture-create-2".parse().expect("valid header"),
    );
    assert_eq!(
        app.clone()
            .oneshot(create_second_organization)
            .await
            .expect("second organization")
            .status(),
        StatusCode::CREATED
    );
    let organizations_first_page = app
        .clone()
        .oneshot(json_request(
            "GET",
            "/api/v1/organizations?limit=1",
            Some(&token),
            Value::Null,
        ))
        .await
        .expect("first organizations page");
    let organizations_first: Value = serde_json::from_slice(
        &to_bytes(organizations_first_page.into_body(), 4096)
            .await
            .expect("organizations page body"),
    )
    .expect("organizations page JSON");
    assert_eq!(organizations_first["data"].as_array().unwrap().len(), 1);
    let organizations_cursor = organizations_first["next_cursor"]
        .as_str()
        .expect("organizations next cursor");
    let organizations_next = app
        .clone()
        .oneshot(json_request(
            "GET",
            &format!("/api/v1/organizations?limit=1&cursor={organizations_cursor}"),
            Some(&token),
            Value::Null,
        ))
        .await
        .expect("next organizations page");
    assert_eq!(organizations_next.status(), StatusCode::OK);
    let organizations_next: Value = serde_json::from_slice(
        &to_bytes(organizations_next.into_body(), 4096)
            .await
            .expect("next organizations page body"),
    )
    .expect("next organizations page JSON");
    assert_eq!(organizations_next["data"].as_array().unwrap().len(), 1);
    assert_ne!(
        organizations_first["data"][0]["id"],
        organizations_next["data"][0]["id"]
    );

    let add_member = || {
        let mut request = json_request(
            "POST",
            &format!("/api/v1/organizations/{organization_id}/memberships"),
            Some(&token),
            json!({"username":member_username,"role":"reader"}),
        );
        request.headers_mut().insert(
            "Idempotency-Key",
            "fixture-member-create-1".parse().expect("valid header"),
        );
        request
    };
    let member_created = app
        .clone()
        .oneshot(add_member())
        .await
        .expect("membership create response");
    assert_eq!(member_created.status(), StatusCode::CREATED);
    assert_eq!(member_created.headers().get("ETag").unwrap(), "\"1\"");
    let member_json: Value = serde_json::from_slice(
        &to_bytes(member_created.into_body(), 4096)
            .await
            .expect("membership create body"),
    )
    .expect("membership create JSON");
    let member_id = member_json["user_id"]
        .as_str()
        .expect("membership user id")
        .to_owned();
    assert_eq!(member_json["role"], "reader");

    let mut add_second_member = json_request(
        "POST",
        &format!("/api/v1/organizations/{organization_id}/memberships"),
        Some(&token),
        json!({"username":created_username,"role":"operator"}),
    );
    add_second_member.headers_mut().insert(
        "Idempotency-Key",
        "fixture-member-create-2".parse().expect("valid header"),
    );
    assert_eq!(
        app.clone()
            .oneshot(add_second_member)
            .await
            .expect("second member create")
            .status(),
        StatusCode::CREATED
    );

    let member_list = app
        .clone()
        .oneshot(json_request(
            "GET",
            &format!("/api/v1/organizations/{organization_id}/memberships?limit=1"),
            Some(&token),
            Value::Null,
        ))
        .await
        .expect("membership list response");
    assert_eq!(member_list.status(), StatusCode::OK);
    let members: Value = serde_json::from_slice(
        &to_bytes(member_list.into_body(), 4096)
            .await
            .expect("membership list body"),
    )
    .expect("membership list JSON");
    assert_eq!(members["data"].as_array().unwrap().len(), 1);
    let membership_cursor = members["next_cursor"]
        .as_str()
        .expect("membership next cursor");
    let member_next = app.clone().oneshot(json_request(
        "GET", &format!("/api/v1/organizations/{organization_id}/memberships?limit=1&cursor={membership_cursor}"), Some(&token), Value::Null,
    )).await.expect("next membership page");
    assert_eq!(member_next.status(), StatusCode::OK);
    let member_next: Value = serde_json::from_slice(
        &to_bytes(member_next.into_body(), 4096)
            .await
            .expect("next member page body"),
    )
    .expect("next member page JSON");
    assert_eq!(member_next["data"].as_array().unwrap().len(), 1);
    assert_eq!(member_next["next_cursor"], Value::Null);
    assert_ne!(
        members["data"][0]["user_id"],
        member_next["data"][0]["user_id"]
    );

    let member_retry = app
        .clone()
        .oneshot(add_member())
        .await
        .expect("membership idempotent retry");
    assert_eq!(member_retry.status(), StatusCode::CREATED);
    let retry_member: Value = serde_json::from_slice(
        &to_bytes(member_retry.into_body(), 4096)
            .await
            .expect("membership retry body"),
    )
    .expect("membership retry JSON");
    assert_eq!(retry_member["user_id"], member_id);
    let mut duplicate_member = json_request(
        "POST",
        &format!("/api/v1/organizations/{organization_id}/memberships"),
        Some(&token),
        json!({"username":member_username,"role":"reader"}),
    );
    duplicate_member.headers_mut().insert(
        "Idempotency-Key",
        "fixture-member-create-duplicate"
            .parse()
            .expect("valid header"),
    );
    let duplicate = app
        .clone()
        .oneshot(duplicate_member)
        .await
        .expect("duplicate membership response");
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    let duplicate_json: Value = serde_json::from_slice(
        &to_bytes(duplicate.into_body(), 4096)
            .await
            .expect("duplicate membership body"),
    )
    .expect("duplicate membership JSON");
    assert_eq!(duplicate_json["code"], "membership_exists");

    let mut update_member = json_request(
        "PATCH",
        &format!("/api/v1/organizations/{organization_id}/memberships/{member_id}"),
        Some(&token),
        json!({"role":"operator","status":"active"}),
    );
    update_member
        .headers_mut()
        .insert("If-Match", "\"1\"".parse().expect("valid revision header"));
    update_member.headers_mut().insert(
        "Idempotency-Key",
        "fixture-member-update-1".parse().expect("valid header"),
    );
    let updated = app
        .clone()
        .oneshot(update_member)
        .await
        .expect("membership update response");
    assert_eq!(updated.status(), StatusCode::OK);
    assert_eq!(updated.headers().get("ETag").unwrap(), "\"2\"");
    let updated_json: Value = serde_json::from_slice(
        &to_bytes(updated.into_body(), 4096)
            .await
            .expect("membership update body"),
    )
    .expect("membership update JSON");
    assert_eq!(updated_json["role"], "operator");

    let mut update_retry = json_request(
        "PATCH",
        &format!("/api/v1/organizations/{organization_id}/memberships/{member_id}"),
        Some(&token),
        json!({"role":"operator","status":"active"}),
    );
    update_retry
        .headers_mut()
        .insert("If-Match", "\"1\"".parse().expect("valid revision header"));
    update_retry.headers_mut().insert(
        "Idempotency-Key",
        "fixture-member-update-1".parse().expect("valid header"),
    );
    let update_replayed = app
        .clone()
        .oneshot(update_retry)
        .await
        .expect("membership update idempotent retry");
    assert_eq!(update_replayed.status(), StatusCode::OK);
    assert_eq!(update_replayed.headers().get("ETag").unwrap(), "\"2\"");
    let mut changed_replay = json_request(
        "PATCH",
        &format!("/api/v1/organizations/{organization_id}/memberships/{member_id}"),
        Some(&token),
        json!({"role":"reader","status":"active"}),
    );
    changed_replay
        .headers_mut()
        .insert("If-Match", "\"1\"".parse().expect("valid revision header"));
    changed_replay.headers_mut().insert(
        "Idempotency-Key",
        "fixture-member-update-1".parse().expect("valid header"),
    );
    let changed = app
        .clone()
        .oneshot(changed_replay)
        .await
        .expect("changed idempotent request");
    assert_eq!(changed.status(), StatusCode::CONFLICT);

    let mut stale_update = json_request(
        "PATCH",
        &format!("/api/v1/organizations/{organization_id}/memberships/{member_id}"),
        Some(&token),
        json!({"role":"reader","status":"active"}),
    );
    stale_update
        .headers_mut()
        .insert("If-Match", "\"1\"".parse().expect("valid stale revision"));
    stale_update.headers_mut().insert(
        "Idempotency-Key",
        "fixture-member-update-stale".parse().expect("valid header"),
    );
    let stale = app
        .clone()
        .oneshot(stale_update)
        .await
        .expect("stale membership update");
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);

    let update_status = |expected_revision: &str, status: &str, key: &str| {
        let mut request = json_request(
            "PATCH",
            &format!("/api/v1/organizations/{organization_id}/memberships/{member_id}"),
            Some(&token),
            json!({"role":"operator","status":status}),
        );
        request.headers_mut().insert(
            "If-Match",
            expected_revision.parse().expect("valid revision header"),
        );
        request
            .headers_mut()
            .insert("Idempotency-Key", key.parse().expect("valid header"));
        request
    };
    let revoked_member = app
        .clone()
        .oneshot(update_status("\"2\"", "revoked", "fixture-member-revoke-1"))
        .await
        .expect("membership revoke response");
    assert_eq!(revoked_member.status(), StatusCode::OK);
    let revoked_json: Value = serde_json::from_slice(
        &to_bytes(revoked_member.into_body(), 4096)
            .await
            .expect("membership revoke body"),
    )
    .expect("membership revoke JSON");
    assert_eq!(revoked_json["status"], "revoked");
    assert_eq!(revoked_json["revision"], 3);

    let restored_member = app
        .clone()
        .oneshot(update_status(
            "\"3\"",
            "active",
            "fixture-member-reactivate-1",
        ))
        .await
        .expect("membership reactivation response");
    assert_eq!(restored_member.status(), StatusCode::OK);
    let restored_json: Value = serde_json::from_slice(
        &to_bytes(restored_member.into_body(), 4096)
            .await
            .expect("membership reactivation body"),
    )
    .expect("membership reactivation JSON");
    assert_eq!(restored_json["status"], "active");
    assert_eq!(restored_json["revision"], 4);

    let mut promote_member = json_request(
        "PATCH",
        &format!("/api/v1/organizations/{organization_id}/memberships/{member_id}"),
        Some(&token),
        json!({"role":"organization_administrator","status":"active"}),
    );
    promote_member
        .headers_mut()
        .insert("If-Match", "\"4\"".parse().expect("valid revision header"));
    promote_member.headers_mut().insert(
        "Idempotency-Key",
        "fixture-member-promote".parse().expect("valid header"),
    );
    let promoted = app
        .clone()
        .oneshot(promote_member)
        .await
        .expect("membership promotion response");
    assert_eq!(promoted.status(), StatusCode::OK);

    let organization_admin_token = login_token(&app, &member_username, &secret).await;
    let local_admin_members = app
        .clone()
        .oneshot(json_request(
            "GET",
            &format!("/api/v1/organizations/{organization_id}/memberships"),
            Some(&organization_admin_token),
            Value::Null,
        ))
        .await
        .expect("organization administrator member list");
    assert_eq!(local_admin_members.status(), StatusCode::OK);

    let mut local_admin_add = json_request(
        "POST",
        &format!("/api/v1/organizations/{organization_id}/memberships"),
        Some(&organization_admin_token),
        json!({"username":reader_username,"role":"reader"}),
    );
    local_admin_add.headers_mut().insert(
        "Idempotency-Key",
        "fixture-local-admin-create".parse().expect("valid header"),
    );
    let local_created = app
        .clone()
        .oneshot(local_admin_add)
        .await
        .expect("organization administrator create member");
    if local_created.status() != StatusCode::CREATED {
        let status = local_created.status();
        let body = to_bytes(local_created.into_body(), 4096)
            .await
            .expect("local membership failure body");
        panic!(
            "organization administrator membership create returned {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }

    let reader_token = login_token(&app, &reader_username, &secret).await;
    let reader_members = app
        .clone()
        .oneshot(json_request(
            "GET",
            &format!("/api/v1/organizations/{organization_id}/memberships"),
            Some(&reader_token),
            Value::Null,
        ))
        .await
        .expect("reader member list");
    assert_eq!(reader_members.status(), StatusCode::FORBIDDEN);

    let mut reader_add = json_request(
        "POST",
        &format!("/api/v1/organizations/{organization_id}/memberships"),
        Some(&reader_token),
        json!({"username":member_username,"role":"reader"}),
    );
    reader_add.headers_mut().insert(
        "Idempotency-Key",
        "fixture-reader-denied".parse().expect("valid header"),
    );
    let reader_denied = app
        .clone()
        .oneshot(reader_add)
        .await
        .expect("reader create denied");
    assert_eq!(reader_denied.status(), StatusCode::FORBIDDEN);

    let mut audit_check = migration
        .begin()
        .await
        .expect("membership audit transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true),set_config('tarantula.user_id',$1,true)")
        .bind(&user_id)
        .execute(&mut *audit_check)
        .await
        .expect("membership audit context");
    let audited_changes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND actor_user_id=$2 AND action LIKE 'membership.%' AND outcome='completed'",
    )
    .bind(&organization_id)
    .bind(&user_id)
    .fetch_one(&mut *audit_check)
    .await
    .expect("membership audit events");
    assert!(
        audited_changes >= 5,
        "membership reads and changes are auditable"
    );
    audit_check.commit().await.expect("audit query finish");

    let retry = app.clone().oneshot(create()).await.expect("retry response");
    assert_eq!(retry.status(), StatusCode::CREATED);
    let retry_body = to_bytes(retry.into_body(), 4096).await.expect("retry body");
    let retry_json: Value = serde_json::from_slice(&retry_body).expect("retry JSON");
    assert_eq!(
        retry_json["id"], organization_id,
        "retry returns the original durable receipt"
    );

    let mut conflict_request = json_request(
        "POST",
        "/api/v1/organizations",
        Some(&token),
        json!({"name":"Different"}),
    );
    conflict_request.headers_mut().insert(
        "Idempotency-Key",
        "fixture-create-1".parse().expect("valid header"),
    );
    let conflict = app
        .clone()
        .oneshot(conflict_request)
        .await
        .expect("conflict response");
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    let mut suspend_org = json_request(
        "PATCH",
        &format!("/api/v1/organizations/{organization_id}"),
        Some(&token),
        json!({"status":"suspended"}),
    );
    suspend_org
        .headers_mut()
        .insert("If-Match", "\"1\"".parse().expect("organization revision"));
    suspend_org.headers_mut().insert(
        "Idempotency-Key",
        "fixture-org-suspend-1".parse().expect("idempotency key"),
    );
    let suspended_org = app
        .clone()
        .oneshot(suspend_org)
        .await
        .expect("suspend organization");
    assert_eq!(suspended_org.status(), StatusCode::OK);
    let suspended_org_json: Value = serde_json::from_slice(
        &to_bytes(suspended_org.into_body(), 4096)
            .await
            .expect("suspended organization body"),
    )
    .expect("suspended organization JSON");
    assert_eq!(suspended_org_json["status"], "suspended");

    let mut activate_org = json_request(
        "PATCH",
        &format!("/api/v1/organizations/{organization_id}"),
        Some(&token),
        json!({"status":"active"}),
    );
    activate_org
        .headers_mut()
        .insert("If-Match", "\"2\"".parse().expect("organization revision"));
    activate_org.headers_mut().insert(
        "Idempotency-Key",
        "fixture-org-reactivate-1".parse().expect("idempotency key"),
    );
    let active_org = app
        .clone()
        .oneshot(activate_org)
        .await
        .expect("reactivate organization");
    assert_eq!(active_org.status(), StatusCode::OK);

    let logout = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/logout",
            Some(&token),
            Value::Null,
        ))
        .await
        .expect("logout response");
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    let revoked = app
        .oneshot(json_request(
            "GET",
            "/api/v1/auth/me",
            Some(&token),
            Value::Null,
        ))
        .await
        .expect("revoked session response");
    assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);

    let _ = std::fs::remove_file(blocklist_path);
    let _ = std::fs::remove_file(signature_path);
    runtime.close().await;
    migration.close().await;
}

fn json_request(method: &str, uri: &str, token: Option<&str>, body: Value) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    builder
        .body(if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        })
        .expect("valid HTTP request")
}

fn random_hex() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0_u8; 16];
    SystemRandom::new().fill(&mut bytes).expect("secure random");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn login_token(app: &axum::Router, username: &str, secret: &[u8; 20]) -> String {
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(username.to_owned())
        .build()
        .expect("member TOTP fixture");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_secs();
    let response = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            None,
            json!({
                "username": username,
                "password": "correct horse battery staple",
                "totp": totp.generate(now).to_string()
            }),
        ))
        .await
        .expect("member login response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 4096)
        .await
        .expect("member login body");
    serde_json::from_slice::<Value>(&body).expect("member login JSON")["token"]
        .as_str()
        .expect("member bearer token")
        .to_owned()
}
