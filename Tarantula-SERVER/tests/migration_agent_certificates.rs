//! Atualizacao de uma instalacao em 0047 para a 0050 (02-T9): as identidades ja inscritas pela CA
//! externa (DEC-091) passam a existir em `agent_certificates` (backfill de expansao) e continuam
//! autenticando; as revogadas continuam revogadas; os grants existentes ficam `external`.
//! Usa o par de variaveis de atualizacao (`TARANTULA_TEST_UPGRADE_*`, banco `tarantula_*_migration`)
//! e ZERA o schema `tarantula`.

mod common;

use std::env;

use common::*;
use sqlx::{migrate::Migrator, postgres::PgPoolOptions};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

#[tokio::test]
async fn identities_enrolled_before_the_certificate_table_keep_authenticating_after_the_upgrade() {
    let (Ok(owner_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_UPGRADE_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_UPGRADE_DATABASE_URL"),
    ) else {
        skip("upgrade database is not configured");
        return;
    };
    let owner = PgPoolOptions::new()
        .max_connections(1)
        .connect(&owner_url)
        .await
        .unwrap();
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&owner)
        .await
        .unwrap();
    assert_disposable(&owner_url, &name);
    sqlx::query("DROP SCHEMA IF EXISTS tarantula CASCADE")
        .execute(&owner)
        .await
        .unwrap();
    sqlx::query("DROP TABLE IF EXISTS public._sqlx_migrations")
        .execute(&owner)
        .await
        .unwrap();
    MIGRATOR.run_to(47, &owner).await.unwrap();
    assert_owner_enforces_rls(&owner).await;

    let creator = insert_user(&owner, &format!("up-agent-{}", random_hex()), true).await;
    let (active_agent, revoked_agent) = (vec![0xA1_u8; 16], vec![0xB2_u8; 16]);
    let (active_cert, revoked_cert) = (vec![0xA3_u8; 32], vec![0xB4_u8; 32]);
    let mut transaction = owner.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO tarantula.organizations(id,name) VALUES ('up-agent-org','Upgrade agents')",
    )
    .execute(&mut *transaction)
    .await
    .unwrap();
    for (id, cert) in [
        (&active_agent, &active_cert),
        (&revoked_agent, &revoked_cert),
    ] {
        sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
            .bind(id)
            .bind(cert)
            .execute(&mut *transaction)
            .await
            .unwrap();
        sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,'up-agent-org')")
            .bind(id)
            .execute(&mut *transaction)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE tarantula.agent_identities SET status='revoked', revoked_at=clock_timestamp() WHERE agent_instance_id=$1")
        .bind(&revoked_agent)
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ('0123456789abcdef0123456789abcdef','up-agent-org',decode(repeat('77',32),'hex'),$1,clock_timestamp()+interval '1 hour')")
        .bind(&creator)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();

    MIGRATOR.run(&owner).await.unwrap();

    let rows: Vec<(Vec<u8>, String, String, bool)> = sqlx::query_as(
        "SELECT cert_sha256, pki_mode, status, der IS NULL FROM tarantula.agent_certificates ORDER BY cert_sha256",
    )
    .fetch_all(&owner)
    .await
    .unwrap();
    assert_eq!(
        rows,
        [
            (
                active_cert.clone(),
                "external".to_owned(),
                "active".to_owned(),
                true
            ),
            (
                revoked_cert.clone(),
                "external".to_owned(),
                "revoked".to_owned(),
                true
            ),
        ]
    );
    let runtime = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await
                    .map(|_| ())
            })
        })
        .connect(&runtime_url)
        .await
        .unwrap();
    let resolved: Option<(Vec<u8>, i64, Option<i64>, String)> =
        sqlx::query_as("SELECT * FROM tarantula.resolve_agent_certificate($1)")
            .bind(&active_cert)
            .fetch_optional(&runtime)
            .await
            .unwrap();
    assert_eq!(
        resolved.map(|row| (row.0, row.2, row.3)),
        Some((active_agent, None, "external".to_owned()))
    );
    let revoked: Option<(Vec<u8>, i64, Option<i64>, String)> =
        sqlx::query_as("SELECT * FROM tarantula.resolve_agent_certificate($1)")
            .bind(&revoked_cert)
            .fetch_optional(&runtime)
            .await
            .unwrap();
    assert!(revoked.is_none());
    let mut transaction = owner.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let mode: String = sqlx::query_scalar("SELECT pki_mode FROM tarantula.agent_enrollment_grants WHERE grant_id='0123456789abcdef0123456789abcdef'")
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(mode, "external");
    transaction.rollback().await.unwrap();
    assert_rls_forced(&owner).await;
}
