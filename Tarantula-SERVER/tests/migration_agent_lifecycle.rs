//! Atualizacao de uma instalacao em 0050 para a 0051 (02-T12): identidades ja inscritas continuam
//! autenticando; a que ja servia a mais de uma organizacao vira `shared` (a DEC-091 permitia) e as demais
//! `exclusive`; os certificados existentes contam como ja usados (nada vira "folha nova sem uso" e
//! nada e supersedido por engano); os grants existentes ficam `initial` e `exclusive`.
//! Usa o par de variaveis de atualizacao (`TARANTULA_TEST_UPGRADE_*`, banco `tarantula_*_migration`)
//! e ZERA o schema `tarantula`.

mod common;

use std::env;

use common::*;
use sqlx::{migrate::Migrator, postgres::PgPoolOptions};
use tarantula_server::{
    agent_lifecycle::{SessionStart, begin_session},
    pki::PkiMode,
};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

#[tokio::test]
async fn identities_enrolled_before_the_lifecycle_migration_keep_working_and_get_their_mode() {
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
    MIGRATOR.run_to(50, &owner).await.unwrap();
    assert_owner_enforces_rls(&owner).await;

    let creator = insert_user(&owner, &format!("up-life-{}", random_hex()), true).await;
    let (single, multi) = (vec![0xC1_u8; 16], vec![0xC2_u8; 16]);
    let (single_cert, multi_cert) = (vec![0xC3_u8; 32], vec![0xC4_u8; 32]);
    let mut transaction = owner.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    for organization in ["up-life-a", "up-life-b"] {
        sqlx::query("INSERT INTO tarantula.organizations(id,name) VALUES ($1,$1)")
            .bind(organization)
            .execute(&mut *transaction)
            .await
            .unwrap();
    }
    for (id, cert) in [(&single, &single_cert), (&multi, &multi_cert)] {
        sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
            .bind(id)
            .bind(cert)
            .execute(&mut *transaction)
            .await
            .unwrap();
        sqlx::query("INSERT INTO tarantula.agent_certificates(cert_sha256,agent_instance_id,pki_mode) VALUES ($1,$2,'external')")
            .bind(cert)
            .bind(id)
            .execute(&mut *transaction)
            .await
            .unwrap();
    }
    for (id, organization) in [
        (&single, "up-life-a"),
        (&multi, "up-life-a"),
        (&multi, "up-life-b"),
    ] {
        sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
            .bind(id)
            .bind(organization)
            .execute(&mut *transaction)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ('fedcba9876543210fedcba9876543210','up-life-a',decode(repeat('88',32),'hex'),$1,clock_timestamp()+interval '1 hour')")
        .bind(&creator)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();

    MIGRATOR.run(&owner).await.unwrap();

    let modes: Vec<(Vec<u8>, String, i64)> = sqlx::query_as(
        "SELECT agent_instance_id, binding_mode, session_epoch FROM tarantula.agent_identities WHERE agent_instance_id = ANY($1) ORDER BY agent_instance_id",
    )
    .bind(vec![single.clone(), multi.clone()])
    .fetch_all(&owner)
    .await
    .unwrap();
    assert_eq!(
        modes,
        [
            (single.clone(), "exclusive".to_owned(), 1),
            (multi.clone(), "shared".to_owned(), 1)
        ]
    );
    let certificates: Vec<(Vec<u8>, i32, bool, String)> = sqlx::query_as(
        "SELECT cert_sha256, generation, first_used_at IS NOT NULL, status FROM tarantula.agent_certificates WHERE agent_instance_id = ANY($1) ORDER BY cert_sha256",
    )
    .bind(vec![single.clone(), multi.clone()])
    .fetch_all(&owner)
    .await
    .unwrap();
    assert_eq!(
        certificates,
        [
            (single_cert.clone(), 1, true, "active".to_owned()),
            (multi_cert.clone(), 1, true, "active".to_owned())
        ]
    );
    let grant: (String, String, bool) = sqlx::query_as(
        "SELECT purpose, binding_mode, reenrollment_agent_id IS NULL FROM tarantula.agent_enrollment_grants WHERE grant_id='fedcba9876543210fedcba9876543210'",
    )
    .fetch_one(&owner)
    .await
    .unwrap();
    assert_eq!(grant, ("initial".to_owned(), "exclusive".to_owned(), true));

    // O certificado antigo (CA externa) abre sessao pelo caminho novo, sem supersedir nada.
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
    let SessionStart::Granted(session) = begin_session(&runtime, &single_cert, PkiMode::External)
        .await
        .unwrap()
    else {
        panic!("a identidade ja inscrita continua autenticando");
    };
    assert_eq!(session.agent_id, single);
    assert!(session.epoch > 1);
    assert_eq!(
        begin_session(&runtime, &single_cert, PkiMode::Managed)
            .await
            .unwrap(),
        SessionStart::Unknown,
        "o modo da instalacao continua decidindo"
    );
}
