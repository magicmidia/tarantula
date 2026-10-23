mod common;

use std::env;

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header::CONTENT_TYPE},
};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_server::{
    credentials::{encrypt_totp_secret, hash_password},
    http::{AppState, router},
};
use tower::ServiceExt;

fn hash(bytes: &[u8]) -> Vec<u8> {
    digest(&SHA256, bytes).as_ref().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn session_token(seed: &str) -> (String, Vec<u8>) {
    let raw = hash(seed.as_bytes());
    let token = raw
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    (token, hash(&raw))
}

async fn fixture_pools() -> Option<(PgPool, PgPool)> {
    let migration_url = env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL").ok()?;
    let runtime_url = env::var("TARANTULA_TEST_DATABASE_URL").ok()?;
    let migration = PgPool::connect(&migration_url)
        .await
        .expect("migration connection");
    common::assert_owner_enforces_rls(&migration).await;
    let runtime = PgPoolOptions::new()
        .max_connections(4)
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
        .expect("runtime connection");
    common::assert_runtime_login_accepted(&runtime).await;
    Some((migration, runtime))
}

#[tokio::test]
async fn enrollment_grants_are_one_time_scoped_and_revocable() {
    let Some((migration, runtime)) = fixture_pools().await else {
        common::skip("disposable PostgreSQL credentials are not configured");
        return;
    };
    let seed = format!(
        "grant-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let (token, token_hash) = session_token(&format!("{seed}-admin"));
    let (operator_token, operator_hash) = session_token(&format!("{seed}-operator"));
    let mut setup = migration.begin().await.expect("fixture transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true),set_config('tarantula.user_id','',true),set_config('tarantula.organization_id','',true)")
        .execute(&mut *setup).await.expect("global fixture context");
    let organization_id: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("{seed}-org"))
            .fetch_one(&mut *setup)
            .await
            .expect("organization fixture");
    let other_organization_id: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("{seed}-other-org"))
            .fetch_one(&mut *setup)
            .await
            .expect("second organization fixture");
    let admin_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'Grant Administrator',$2,$3) RETURNING id")
        .bind(format!("{seed}-admin"))
        .bind(hash_password("correct horse battery staple").unwrap())
        .bind(encrypt_totp_secret(&[0x42; 32], &[0x24; 20]).unwrap())
        .fetch_one(&mut *setup).await.expect("admin fixture");
    let operator_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'Grant Operator',$2,$3) RETURNING id")
        .bind(format!("{seed}-operator"))
        .bind(hash_password("correct horse battery staple").unwrap())
        .bind(encrypt_totp_secret(&[0x42; 32], &[0x25; 20]).unwrap())
        .fetch_one(&mut *setup).await.expect("operator fixture");
    sqlx::query("SELECT set_config('tarantula.global_administrator','false',true),set_config('tarantula.organization_id',$1,true),set_config('tarantula.user_id',$2,true)")
        .bind(&organization_id).bind(&admin_id).execute(&mut *setup).await.expect("admin scope");
    sqlx::query("INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,'organization_administrator')")
        .bind(&organization_id).bind(&admin_id).execute(&mut *setup).await.expect("admin membership");
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&operator_id)
        .execute(&mut *setup)
        .await
        .expect("operator scope");
    sqlx::query(
        "INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,'operator')",
    )
    .bind(&organization_id)
    .bind(&operator_id)
    .execute(&mut *setup)
    .await
    .expect("operator membership");
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour'),($3,$4,clock_timestamp()+interval '1 hour')")
        .bind(&token_hash).bind(&admin_id).bind(&operator_hash).bind(&operator_id)
        .execute(&mut *setup).await.expect("sessions");
    setup.commit().await.expect("commit fixture");

    let mut forged_context = runtime.begin().await.expect("runtime transaction");
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true),set_config('tarantula.global_administrator','true',true),set_config('tarantula.organization_id',$2,true)")
        .bind(&admin_id).bind(&organization_id).execute(&mut *forged_context).await.expect("forged GUC context");
    let exposed_sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.sessions")
        .fetch_one(&mut *forged_context)
        .await
        .expect("session table remains queryable under RLS");
    assert_eq!(
        exposed_sessions, 0,
        "a forged global GUC must not reveal session token hashes"
    );
    sqlx::query("SELECT set_config('tarantula.session_token_hash',encode($1,'hex'),true),set_config('tarantula.global_administrator','true',true)")
        .bind(&token_hash)
        .execute(&mut *forged_context)
        .await
        .expect("existing administrator session context");
    sqlx::query("RESET ROLE")
        .execute(&mut *forged_context)
        .await
        .expect("return to unprivileged connection role");
    let reset_role_sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.sessions")
        .fetch_one(&mut *forged_context)
        .await
        .expect("session table remains protected after RESET ROLE");
    assert_eq!(
        reset_role_sessions, 0,
        "RESET ROLE must not restore session-table access to the connection role"
    );
    sqlx::query("SELECT set_config('tarantula.session_token_hash',encode($1,'hex'),true)")
        .bind(&operator_hash)
        .execute(&mut *forged_context)
        .await
        .expect("mismatched operator session context");
    let forged =
        sqlx::query("SELECT * FROM tarantula.issue_agent_enrollment_grant($1,$2,$3,600,$4,$5)")
            .bind(&organization_id)
            .bind("f".repeat(32))
            .bind(vec![0x55; 32])
            .bind("forged-key-001")
            .bind(vec![0x66; 32])
            .fetch_one(&mut *forged_context)
            .await;
    assert!(
        forged.is_err(),
        "forged user/global GUCs without a real session must be denied"
    );
    forged_context
        .rollback()
        .await
        .expect("rollback forged context");

    let force_rls: bool = sqlx::query_scalar("SELECT relforcerowsecurity FROM pg_class WHERE oid='tarantula.agent_enrollment_grants'::regclass")
        .fetch_one(&migration).await.expect("grant RLS catalog");
    assert!(force_rls, "grant table must force row-level security");

    let app = router(AppState::new(runtime.clone()));
    let uri = format!("/api/v1/organizations/{organization_id}/agent-enrollment-grants");
    let request_body = json!({"expires_in_seconds":600});
    let create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .header("Idempotency-Key", "grant-issue-001")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(request_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);
    let created: Value =
        serde_json::from_slice(&to_bytes(create.into_body(), 4096).await.unwrap()).unwrap();
    let grant_id = created["grant_id"].as_str().expect("grant id").to_owned();
    let enrollment_token = created["enrollment_token"]
        .as_str()
        .expect("one-time token");
    assert!(enrollment_token.starts_with("TARENR_"));
    assert_eq!(enrollment_token.len(), 71);
    let enrollment_token_hash = hash(enrollment_token.as_bytes());
    let agent_instance_id = vec![0x88_u8; 16];
    let certificate_hash = vec![0x77_u8; 32];
    let enrolled: (Vec<u8>, i64, String) = sqlx::query_as(
        "SELECT agent_instance_id,session_epoch,organization_id FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)",
    )
    .bind(&enrollment_token_hash)
    .bind(&agent_instance_id)
    .bind(&certificate_hash)
    .bind(&organization_id)
    .fetch_one(&runtime)
    .await
    .expect("grant creates the identity and organization binding");
    assert_eq!(enrolled.0, agent_instance_id);
    assert_eq!(enrolled.1, 1);
    assert_eq!(enrolled.2, organization_id);
    let retry: (Vec<u8>, i64, String) = sqlx::query_as(
        "SELECT agent_instance_id,session_epoch,organization_id FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)",
    )
    .bind(&enrollment_token_hash)
    .bind(&agent_instance_id)
    .bind(&certificate_hash)
    .bind(&organization_id)
    .fetch_one(&runtime)
    .await
    .expect("lost response retry returns the same identity and binding");
    assert_eq!(retry, enrolled);
    let stolen = sqlx::query("SELECT * FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)")
        .bind(&enrollment_token_hash)
        .bind(&agent_instance_id)
        .bind(vec![0x66_u8; 32])
        .bind(&organization_id)
        .fetch_one(&runtime)
        .await;
    assert!(
        stolen.is_err(),
        "a consumed token cannot bind another certificate"
    );
    // The unwrapped implementation (0027) must not be callable by the runtime role.
    let direct =
        sqlx::query("SELECT * FROM tarantula.consume_agent_enrollment_grant_impl($1,$2,$3,$4)")
            .bind(&enrollment_token_hash)
            .bind(&agent_instance_id)
            .bind(&certificate_hash)
            .bind(&organization_id)
            .fetch_one(&runtime)
            .await;
    assert!(
        direct.is_err(),
        "implementation routine is not granted to the runtime role"
    );
    let wrong_scope =
        sqlx::query("SELECT * FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)")
            .bind(&enrollment_token_hash)
            .bind(&agent_instance_id)
            .bind(&certificate_hash)
            .bind(&other_organization_id)
            .fetch_one(&runtime)
            .await;
    assert!(
        wrong_scope.is_err(),
        "grant organization cannot be substituted"
    );

    let raced_token = format!("TARENR_{}", hex(&hash(format!("{seed}-race").as_bytes())));
    let raced_token_hash = hash(raced_token.as_bytes());
    let raced_agent_id = vec![0x99_u8; 16];
    let raced_certificate_hash = vec![0x98_u8; 32];
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes')")
        .bind(hex(&hash(format!("{seed}-race-grant").as_bytes())[..16]))
        .bind(&organization_id)
        .bind(&raced_token_hash)
        .bind(&admin_id)
        .execute(&migration)
        .await
        .expect("concurrent enrollment grant fixture");
    let left = sqlx::query_as::<_, (Vec<u8>, i64, String)>(
        "SELECT agent_instance_id,session_epoch,organization_id FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)",
    )
    .bind(&raced_token_hash)
    .bind(&raced_agent_id)
    .bind(&raced_certificate_hash)
    .bind(&organization_id)
    .fetch_one(&runtime);
    let right = sqlx::query_as::<_, (Vec<u8>, i64, String)>(
        "SELECT agent_instance_id,session_epoch,organization_id FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)",
    )
    .bind(&raced_token_hash)
    .bind(&raced_agent_id)
    .bind(&raced_certificate_hash)
    .bind(&organization_id)
    .fetch_one(&runtime);
    let (left, right) = tokio::join!(left, right);
    assert_eq!(
        left.expect("first racing enrollment"),
        right.expect("second racing enrollment")
    );
    let raced_identity_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_identities WHERE agent_instance_id=$1",
    )
    .bind(&raced_agent_id)
    .fetch_one(&migration)
    .await
    .expect("raced identity count");
    assert_eq!(raced_identity_count, 1, "race creates one identity");

    let replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .header("Idempotency-Key", "grant-issue-001")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(request_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::OK);
    let replayed: Value =
        serde_json::from_slice(&to_bytes(replay.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(replayed["grant_id"], grant_id);
    assert!(replayed["enrollment_token"].is_null());

    let invalid_ttl = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .header("Idempotency-Key", "grant-invalid-01")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"expires_in_seconds":59}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_ttl.status(), StatusCode::BAD_REQUEST);

    let changed = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .header("Idempotency-Key", "grant-issue-001")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"expires_in_seconds":900}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(changed.status(), StatusCode::CONFLICT);

    let list = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let listed: Value =
        serde_json::from_slice(&to_bytes(list.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(listed["data"].as_array().unwrap().len(), 2);
    assert!(listed.to_string().find(enrollment_token).is_none());
    let stored_hash: Vec<u8> = sqlx::query_scalar(
        "SELECT token_sha256 FROM tarantula.agent_enrollment_grants WHERE grant_id=$1",
    )
    .bind(&grant_id)
    .fetch_one(&migration)
    .await
    .expect("stored token digest");
    assert_eq!(stored_hash, hash(enrollment_token.as_bytes()));

    for index in 0..2 {
        sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '1 hour')")
            .bind(hex(&hash(format!("{seed}-pagination-{index}").as_bytes())[..16]))
            .bind(&organization_id)
            .bind(hash(format!("{seed}-pagination-token-{index}").as_bytes()))
            .bind(&admin_id)
            .execute(&migration)
            .await
            .expect("pagination fixture grant");
    }
    let first_page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{uri}?limit=1"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first_page.status(), StatusCode::OK);
    let first_page: Value =
        serde_json::from_slice(&to_bytes(first_page.into_body(), 4096).await.unwrap()).unwrap();
    let first_id = first_page["data"][0]["grant_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let cursor = first_page["next_cursor"]
        .as_str()
        .expect("next page cursor");
    let next_page = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{uri}?limit=1&cursor={cursor}"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(next_page.status(), StatusCode::OK);
    let next_page: Value =
        serde_json::from_slice(&to_bytes(next_page.into_body(), 4096).await.unwrap()).unwrap();
    assert_ne!(next_page["data"][0]["grant_id"].as_str().unwrap(), first_id);

    let invalid_limit = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{uri}?limit=101"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_limit.status(), StatusCode::BAD_REQUEST);
    let invalid_cursor = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{uri}?cursor=not-a-cursor"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_cursor.status(), StatusCode::BAD_REQUEST);

    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&uri)
                .header("authorization", format!("Bearer {operator_token}"))
                .header("Idempotency-Key", "grant-operator-01")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(request_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let other_scope = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/organizations/{other_organization_id}/agent-enrollment-grants"
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(other_scope.status(), StatusCode::FORBIDDEN);

    let revocable = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&uri)
                .header("authorization", format!("Bearer {token}"))
                .header("Idempotency-Key", "grant-revoke-01")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(request_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revocable.status(), StatusCode::CREATED);
    let revocable: Value =
        serde_json::from_slice(&to_bytes(revocable.into_body(), 4096).await.unwrap()).unwrap();
    let revoke_uri = format!("{uri}/{}", revocable["grant_id"].as_str().unwrap());
    let revoked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(&revoke_uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::NO_CONTENT);
    let revoke_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(&revoke_uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_replay.status(), StatusCode::NO_CONTENT);
}
