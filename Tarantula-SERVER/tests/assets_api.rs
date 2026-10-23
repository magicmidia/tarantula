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

fn token_for(seed: &str) -> (String, Vec<u8>) {
    let token = digest(&SHA256, seed.as_bytes())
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

async fn fixture_pools() -> Option<(PgPool, PgPool)> {
    let migration_url = env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL").ok()?;
    let runtime_url = env::var("TARANTULA_TEST_DATABASE_URL").ok()?;
    let migration = PgPool::connect(&migration_url)
        .await
        .expect("migration connection");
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
        .expect("runtime connection");
    common::assert_runtime_login_accepted(&runtime).await;
    Some((migration, runtime))
}

#[tokio::test]
async fn assets_are_organization_scoped_and_role_gated() {
    let Some((migration, runtime)) = fixture_pools().await else {
        common::skip("disposable PostgreSQL credentials are not configured");
        return;
    };
    let key = [0x42; 32];
    let seed = format!(
        "asset-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let operator_name = format!("{seed}-operator");
    let reader_name = format!("{seed}-reader");
    let admin_name = format!("{seed}-admin");
    let (operator_token, operator_hash) = token_for(&format!("{seed}-op"));
    let (reader_token, reader_hash) = token_for(&format!("{seed}-reader"));
    let (admin_token, admin_hash) = token_for(&format!("{seed}-admin"));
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
            .expect("other organization fixture");
    let operator_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'Operator',$2,$3) RETURNING id")
        .bind(&operator_name).bind(hash_password("correct horse battery staple").unwrap()).bind(encrypt_totp_secret(&key,&[0x24;20]).unwrap()).fetch_one(&mut *setup).await.expect("operator fixture");
    let reader_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'Reader',$2,$3) RETURNING id")
        .bind(&reader_name).bind(hash_password("correct horse battery staple").unwrap()).bind(encrypt_totp_secret(&key,&[0x24;20]).unwrap()).fetch_one(&mut *setup).await.expect("reader fixture");
    let admin_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret) VALUES ($1,'Organization Administrator',$2,$3) RETURNING id")
        .bind(&admin_name).bind(hash_password("correct horse battery staple").unwrap()).bind(encrypt_totp_secret(&key,&[0x24;20]).unwrap()).fetch_one(&mut *setup).await.expect("admin fixture");
    sqlx::query("SELECT set_config('tarantula.global_administrator','false',true),set_config('tarantula.organization_id',$1,true),set_config('tarantula.user_id',$2,true)")
        .bind(&organization_id).bind(&operator_id).execute(&mut *setup).await.expect("operator scope");
    sqlx::query(
        "INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,'operator')",
    )
    .bind(&organization_id)
    .bind(&operator_id)
    .execute(&mut *setup)
    .await
    .expect("operator membership");
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&reader_id)
        .execute(&mut *setup)
        .await
        .expect("reader scope");
    sqlx::query(
        "INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,'reader')",
    )
    .bind(&organization_id)
    .bind(&reader_id)
    .execute(&mut *setup)
    .await
    .expect("reader membership");
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&admin_id)
        .execute(&mut *setup)
        .await
        .expect("administrator scope");
    sqlx::query("INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,'organization_administrator')")
        .bind(&organization_id).bind(&admin_id).execute(&mut *setup).await.expect("admin membership");
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&operator_id)
        .execute(&mut *setup)
        .await
        .expect("operator session context");
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(&operator_hash).bind(&operator_id).execute(&mut *setup).await.expect("operator session");
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&reader_id)
        .execute(&mut *setup)
        .await
        .expect("reader session context");
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(&reader_hash).bind(&reader_id).execute(&mut *setup).await.expect("reader session");
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true)")
        .bind(&admin_id)
        .execute(&mut *setup)
        .await
        .expect("admin session context");
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(&admin_hash).bind(&admin_id).execute(&mut *setup).await.expect("admin session");
    setup.commit().await.expect("commit fixture");

    let app = router(AppState::new(runtime.clone()));
    let create_body = json!({"hostname":"edge-01.example.net","display_name":"Edge 01","management_ip":"192.0.2.11","vendor":"Example Networks","platform":"routeros","model":"R-1","status":"active","tags":["edge","lab"],"custom_fields":{"rack":"A1"}});
    let create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/organizations/{organization_id}/assets"))
                .header("authorization", format!("Bearer {operator_token}"))
                .header("Idempotency-Key", "assets-create-01")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);
    let created: Value =
        serde_json::from_slice(&to_bytes(create.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(created["hostname"], "edge-01.example.net");
    assert_eq!(created["revision"], 1);

    let replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/organizations/{organization_id}/assets"))
                .header("authorization", format!("Bearer {operator_token}"))
                .header("Idempotency-Key", "assets-create-01")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CREATED);
    let replayed: Value =
        serde_json::from_slice(&to_bytes(replay.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(replayed["id"], created["id"]);

    let second_body = json!({"hostname":"edge-02.example.net","management_ip":"192.0.2.12"});
    let second = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/organizations/{organization_id}/assets"))
                .header("authorization", format!("Bearer {operator_token}"))
                .header("Idempotency-Key", "assets-create-02")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(second_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::CREATED);

    let list = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/assets?limit=1"
                ))
                .header("authorization", format!("Bearer {reader_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let page: Value =
        serde_json::from_slice(&to_bytes(list.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(page["data"][0]["id"], created["id"]);
    assert!(page["next_cursor"].as_str().is_some());
    let cursor = page["next_cursor"].as_str().unwrap();
    let next = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/assets?limit=1&cursor={cursor}"
                ))
                .header("authorization", format!("Bearer {reader_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(next.status(), StatusCode::OK);
    let next_page: Value =
        serde_json::from_slice(&to_bytes(next.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(next_page["data"].as_array().unwrap().len(), 1);
    assert!(next_page["next_cursor"].is_null());

    let filtered = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/assets?q=edge-02&status=planned"
                ))
                .header("authorization", format!("Bearer {reader_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(filtered.status(), StatusCode::OK);
    let filtered_page: Value =
        serde_json::from_slice(&to_bytes(filtered.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(filtered_page["data"].as_array().unwrap().len(), 1);
    assert_eq!(filtered_page["data"][0]["hostname"], "edge-02.example.net");
    assert!(filtered_page["next_cursor"].is_null());

    let invalid_filter = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/assets?observed_status=invalid"
                ))
                .header("authorization", format!("Bearer {reader_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_filter.status(), StatusCode::BAD_REQUEST);

    let cross_organization = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/organizations/{other_organization_id}/assets"
                ))
                .header("authorization", format!("Bearer {reader_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_organization.status(), StatusCode::NOT_FOUND);

    let reader_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/organizations/{organization_id}/assets"))
                .header("authorization", format!("Bearer {reader_token}"))
                .header("Idempotency-Key", "reader-must-not-create")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reader_create.status(), StatusCode::FORBIDDEN);

    let update_body =
        json!({"display_name":"Edge core 01","vendor":null,"clear_fields":["vendor"]});
    let update = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/assets/{}",
                    created["id"].as_str().unwrap()
                ))
                .header("authorization", format!("Bearer {operator_token}"))
                .header("If-Match", "\"1\"")
                .header("Idempotency-Key", "assets-update-01")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(update_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update.status(), StatusCode::OK);
    let updated: Value =
        serde_json::from_slice(&to_bytes(update.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert!(updated["vendor"].is_null());
    assert_eq!(updated["revision"], 2);

    let stale = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/assets/{}",
                    created["id"].as_str().unwrap()
                ))
                .header("authorization", format!("Bearer {operator_token}"))
                .header("If-Match", "\"1\"")
                .header("Idempotency-Key", "assets-update-stale")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(update_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);

    let agent_id = vec![0x52_u8; 16];
    let fingerprint = digest(&SHA256, seed.as_bytes());
    let mut registry = migration.begin().await.expect("agent registry transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *registry)
        .await
        .expect("global agent registry context");
    sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
        .bind(&agent_id).bind(fingerprint.as_ref()).execute(&mut *registry).await.expect("agent identity fixture");
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(&agent_id).bind(&organization_id).execute(&mut *registry).await.expect("agent binding fixture");
    registry
        .commit()
        .await
        .expect("commit agent registry fixture");
    let agent_hex = agent_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let schedule_body = json!({
        "agent_instance_id": agent_hex,
        "asset_id": created["id"],
        "port": 22,
        "interval_seconds": 300,
        "next_due_at_unix_seconds": now + 60,
        "expires_at_unix_seconds": now + 3600,
        "timeout_millis": 1500
    });
    let operator_schedule = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/status-schedules"
                ))
                .header("authorization", format!("Bearer {operator_token}"))
                .header("Idempotency-Key", "operator-status-schedule")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(schedule_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(operator_schedule.status(), StatusCode::FORBIDDEN);

    let operator_agents = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/status-agents"
                ))
                .header("authorization", format!("Bearer {operator_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(operator_agents.status(), StatusCode::FORBIDDEN);

    let eligible_agents = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/status-agents"
                ))
                .header("authorization", format!("Bearer {admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(eligible_agents.status(), StatusCode::OK);
    let eligible_agents: Value = serde_json::from_slice(
        &to_bytes(eligible_agents.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(eligible_agents["data"][0]["agent_instance_id"], agent_hex);

    let schedule_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/status-schedules"
                ))
                .header("authorization", format!("Bearer {admin_token}"))
                .header("Idempotency-Key", "admin-status-schedule")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(schedule_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(schedule_create.status(), StatusCode::CREATED);
    let schedule: Value = serde_json::from_slice(
        &to_bytes(schedule_create.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(schedule["revision"], 1);
    assert_eq!(schedule["status"], "active");

    let schedule_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/status-schedules"
                ))
                .header("authorization", format!("Bearer {admin_token}"))
                .header("Idempotency-Key", "admin-status-schedule")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(schedule_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(schedule_replay.status(), StatusCode::CREATED);
    let replayed_schedule: Value = serde_json::from_slice(
        &to_bytes(schedule_replay.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replayed_schedule["schedule_id"], schedule["schedule_id"]);

    let schedule_list = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/status-schedules?limit=10"
                ))
                .header("authorization", format!("Bearer {admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(schedule_list.status(), StatusCode::OK);
    let page: Value = serde_json::from_slice(
        &to_bytes(schedule_list.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(page["data"].as_array().unwrap().len(), 1);

    let schedule_id = schedule["schedule_id"].as_str().unwrap();
    let update_body = json!({
        "agent_instance_id": agent_hex,
        "asset_id": created["id"],
        "port": 2222,
        "interval_seconds": 600,
        "next_due_at_unix_seconds": now + 120,
        "expires_at_unix_seconds": now + 3600,
        "timeout_millis": 2500
    });
    let schedule_update = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/status-schedules/{schedule_id}"
                ))
                .header("authorization", format!("Bearer {admin_token}"))
                .header("If-Match", "\"1\"")
                .header("Idempotency-Key", "admin-status-schedule-update")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(update_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(schedule_update.status(), StatusCode::OK);
    let updated_schedule: Value = serde_json::from_slice(
        &to_bytes(schedule_update.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(updated_schedule["revision"], 2);
    assert_eq!(updated_schedule["port"], 2222);
    assert_eq!(updated_schedule["status"], "active");

    let update_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/status-schedules/{schedule_id}"
                ))
                .header("authorization", format!("Bearer {admin_token}"))
                .header("If-Match", "\"1\"")
                .header("Idempotency-Key", "admin-status-schedule-update")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(update_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update_replay.status(), StatusCode::OK);
    let replayed_schedule: Value = serde_json::from_slice(
        &to_bytes(update_replay.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replayed_schedule["revision"], 2);

    let stale_update = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/status-schedules/{schedule_id}"
                ))
                .header("authorization", format!("Bearer {admin_token}"))
                .header("If-Match", "\"1\"")
                .header("Idempotency-Key", "admin-status-schedule-stale-update")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(update_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_update.status(), StatusCode::PRECONDITION_FAILED);

    let revoke = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/status-schedules/{schedule_id}"
                ))
                .header("authorization", format!("Bearer {admin_token}"))
                .header("If-Match", "\"2\"")
                .header("Idempotency-Key", "admin-status-schedule-revoke")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke.status(), StatusCode::OK);
    let revoked: Value =
        serde_json::from_slice(&to_bytes(revoke.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(revoked["revision"], 3);
    assert_eq!(revoked["status"], "revoked");

    let reactivate = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/api/v1/organizations/{organization_id}/status-schedules/{schedule_id}"
                ))
                .header("authorization", format!("Bearer {admin_token}"))
                .header("If-Match", "\"3\"")
                .header("Idempotency-Key", "admin-status-schedule-reactivate")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(schedule_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reactivate.status(), StatusCode::OK);
    let reactivated: Value =
        serde_json::from_slice(&to_bytes(reactivate.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(reactivated["revision"], 4);
    assert_eq!(reactivated["status"], "active");

    runtime.close().await;
    migration.close().await;
}
