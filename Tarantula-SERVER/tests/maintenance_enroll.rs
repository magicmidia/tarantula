//! 07-T6 (correcao A2): `POST /agent/v1/enroll` passa pelo portao da manutencao. Em manutencao a inscricao (que consome o convite e
//! emite um certificado) responde `503` ANTES de qualquer coisa, o convite incluido; desligada, o mesmo pedido inscreve. O estado
//! usado e o deste teste (nao o da instalacao), entao nada aqui toca os outros testes do binario.

mod common;
mod pki_support;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{HeaderMap, Request, StatusCode},
};
use common::{Db, database, random_hex};
use pki_support::*;
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Value, json};
use tarantula_server::{
    agent_enroll_http::{EnrollLimits, EnrollState, PeerAddr, router},
    maintenance::{Maintenance, Snapshot},
    pki::{PkiAuthority, hex},
};
use tower::ServiceExt;

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    SystemRandom::new().fill(&mut bytes).unwrap();
    bytes
}

async fn as_owner(db: &Db) -> sqlx::Transaction<'_, sqlx::Postgres> {
    let mut transaction = db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

/// Uma organizacao e um convite ativo no modo `managed`: (token, grant_id).
async fn active_grant(db: &Db) -> (String, String) {
    let label = random_hex();
    let creator = common::insert_user(&db.migration, &format!("menr-{label}"), true).await;
    let mut transaction = as_owner(db).await;
    let org: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("menr-org-{label}"))
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    let token = format!("TARENR_{}", hex(&random::<32>()));
    let grant_id = random_hex() + &random_hex()[..8];
    sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,issued_at,expires_at,pki_mode) VALUES ($1,$2,$3,$4,clock_timestamp(),clock_timestamp() + interval '30 minutes','managed')")
        .bind(&grant_id)
        .bind(&org)
        .bind(digest(&SHA256, token.as_bytes()).as_ref().to_vec())
        .bind(&creator)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    (token, grant_id)
}

async fn grant_status(db: &Db, grant_id: &str) -> String {
    let mut transaction = as_owner(db).await;
    let status = sqlx::query_scalar(
        "SELECT status FROM tarantula.agent_enrollment_grants WHERE grant_id=$1",
    )
    .bind(grant_id)
    .fetch_one(&mut *transaction)
    .await
    .unwrap();
    transaction.rollback().await.unwrap();
    status
}

fn enroll_request(
    token: Option<&str>,
    agent_id: &[u8; 16],
    key: &ring::signature::EcdsaKeyPair,
) -> Request<Body> {
    let body = json!({"agent_instance_id": hex(agent_id), "csr_pem": csr_pem(&csr_der(key, "agent:label"))});
    let mut builder = Request::builder()
        .method("POST")
        .uri("/agent/v1/enroll")
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let mut request = builder.body(Body::from(body.to_string())).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(PeerAddr(SocketAddr::from((
            [127, 0, 0, 1],
            50_000,
        )))));
    request
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    )
}

fn state(enabled: bool, revision: i64) -> Snapshot {
    Snapshot {
        enabled,
        retry_after_seconds: 90,
        min_agent_protocol_minor: 0,
        revision,
    }
}

#[tokio::test]
async fn enrollment_is_refused_in_maintenance_before_the_grant_is_consumed_and_works_after() {
    let Some(db) = database().await else { return };
    let hierarchy = hierarchy(1095);
    let authority = PkiAuthority::load(
        hierarchy.server_dir.path(),
        &PKI_KEY,
        tarantula_server::pki::authority::DEFAULT_LEAF_VALIDITY_SECONDS,
    )
    .unwrap();
    // O estado do teste (a instalacao nao muda): vive o quanto o processo.
    let maintenance: &'static Maintenance = Box::leak(Box::new(Maintenance::new()));
    let app = router(
        EnrollState::new(db.runtime.clone(), Arc::new(authority))
            .with_limits(EnrollLimits {
                per_address: 100_000,
                global: 100_000,
                window: Duration::from_secs(60),
                max_tracked_addresses: 1000,
            })
            .with_maintenance(maintenance),
    );
    let (token, grant_id) = active_grant(&db).await;
    let (agent_id, key) = (random::<16>(), new_key());

    maintenance.apply(state(true, 2));
    // O convite valido, um invalido e nenhum: a manutencao responde antes da autenticacao e do banco.
    for credential in [Some(token.as_str()), Some("TARENR_invalido"), None] {
        let (status, headers, body) = send(&app, enroll_request(credential, &agent_id, &key)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(headers["content-type"], "application/problem+json");
        assert_eq!(headers["retry-after"], "90");
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(body["code"], "maintenance");
    }
    assert_eq!(
        grant_status(&db, &grant_id).await,
        "issued",
        "o convite nao foi consumido"
    );
    let enrolled: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_certificates WHERE agent_instance_id = $1",
    )
    .bind(agent_id.as_slice())
    .fetch_one(&db.migration)
    .await
    .unwrap();
    assert_eq!(enrolled, 0, "nenhum certificado emitido");

    // Controle positivo: desligada, o MESMO pedido inscreve e consome o convite.
    maintenance.apply(state(false, 3));
    let (status, _, body) = send(&app, enroll_request(Some(&token), &agent_id, &key)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(grant_status(&db, &grant_id).await, "consumed");
}
