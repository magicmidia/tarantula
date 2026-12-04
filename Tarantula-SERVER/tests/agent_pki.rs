//! 02-T9: `POST /agent/v1/enroll` e `agent_certificates` contra PostgreSQL descartavel (dono
//! NOSUPERUSER, RLS forcada) e contra o listener HTTPS real. Exige `openssl` no PATH.
//!
//! O roteador roda em processo (`oneshot` + o endereco do socket injetado como o listener faz);
//! um teste usa o listener TLS de verdade (limite de taxa por socket, `X-Forwarded-For` ignorado).

mod common;
mod pki_support;

use std::{net::SocketAddr, process::Command, sync::Arc, time::Duration};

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
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_server::{
    agent_enroll_http::{
        ConnectionLimits, EnrollLimits, EnrollState, PeerAddr, router, serve_with_limits,
        serve_with_listener,
    },
    http::{AppState, router as api_router},
    pki::{PkiAuthority, hex, parse_csr},
};
use tower::ServiceExt;

fn peer(last: u8) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, last], 50_000))
}

fn new_token() -> String {
    let mut bytes = [0_u8; 32];
    SystemRandom::new().fill(&mut bytes).unwrap();
    format!("TARENR_{}", hex(&bytes))
}

fn token_hash(token: &str) -> Vec<u8> {
    digest(&SHA256, token.as_bytes()).as_ref().to_vec()
}

fn new_agent_id() -> [u8; 16] {
    let mut id = [0_u8; 16];
    SystemRandom::new().fill(&mut id).unwrap();
    id
}

// ---- fixtures de banco ------------------------------------------------------------------------

struct Org {
    id: String,
    creator: String,
}

async fn as_owner(db: &Db) -> sqlx::Transaction<'_, sqlx::Postgres> {
    let mut transaction = db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

async fn org(db: &Db) -> Org {
    let label = random_hex();
    let creator = common::insert_user(&db.migration, &format!("pki-{label}"), true).await;
    let mut transaction = as_owner(db).await;
    let id: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("pki-org-{label}"))
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    transaction.commit().await.unwrap();
    Org { id, creator }
}

#[derive(Clone, Copy)]
enum Grant {
    Active,
    Expired,
    Revoked,
    ExternalMode,
}

/// Insere um grant e devolve (token, grant_id).
async fn grant(db: &Db, org: &Org, kind: Grant) -> (String, String) {
    let token = new_token();
    let grant_id = random_hex() + &random_hex()[..8];
    let mode = if matches!(kind, Grant::ExternalMode) {
        "external"
    } else {
        "managed"
    };
    let mut transaction = as_owner(db).await;
    let statement = if matches!(kind, Grant::Expired) {
        "INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,issued_at,expires_at,pki_mode) VALUES ($1,$2,$3,$4,clock_timestamp() - interval '2 hours',clock_timestamp() - interval '1 hour',$5)"
    } else {
        "INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,issued_at,expires_at,pki_mode) VALUES ($1,$2,$3,$4,clock_timestamp(),clock_timestamp() + interval '30 minutes',$5)"
    };
    sqlx::query(statement)
        .bind(&grant_id)
        .bind(&org.id)
        .bind(token_hash(&token))
        .bind(&org.creator)
        .bind(mode)
        .execute(&mut *transaction)
        .await
        .unwrap();
    if matches!(kind, Grant::Revoked) {
        sqlx::query("UPDATE tarantula.agent_enrollment_grants SET status='revoked', revoked_at=clock_timestamp() WHERE grant_id=$1")
            .bind(&grant_id)
            .execute(&mut *transaction)
            .await
            .unwrap();
    }
    transaction.commit().await.unwrap();
    (token, grant_id)
}

async fn count(db: &Db, sql: &'static str, bind: &[u8]) -> i64 {
    sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(&db.migration)
        .await
        .unwrap()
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

async fn audit_actions(db: &Db, org_id: &str) -> Vec<String> {
    let mut transaction = as_owner(db).await;
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT action FROM tarantula.audit_events WHERE organization_id=$1 AND action LIKE 'agent.%' ORDER BY action",
    )
    .bind(org_id)
    .fetch_all(&mut *transaction)
    .await
    .unwrap();
    transaction.rollback().await.unwrap();
    rows.into_iter().map(|row| row.0).collect()
}

// ---- cliente do roteador --------------------------------------------------------------------

struct Env {
    db: Db,
    hierarchy: Hierarchy,
    app: Router,
}

async fn env() -> Option<Env> {
    let db = database().await?;
    let hierarchy = hierarchy(1095);
    let state =
        EnrollState::new(db.runtime.clone(), Arc::new(load(&hierarchy))).with_limits(generous());
    Some(Env {
        app: router(state),
        db,
        hierarchy,
    })
}

/// Os testes funcionais nao exercitam o limite (ele tem testes proprios).
fn generous() -> EnrollLimits {
    EnrollLimits {
        per_address: 100_000,
        global: 100_000,
        window: Duration::from_secs(60),
        max_tracked_addresses: 1000,
    }
}

fn load(hierarchy: &Hierarchy) -> PkiAuthority {
    PkiAuthority::load(
        hierarchy.server_dir.path(),
        &PKI_KEY,
        tarantula_server::pki::authority::DEFAULT_LEAF_VALIDITY_SECONDS,
    )
    .unwrap()
}

fn request(
    token: Option<&str>,
    peer_address: SocketAddr,
    body: Vec<u8>,
    extra: &[(&str, &str)],
) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/agent/v1/enroll")
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let mut request = builder.body(Body::from(body)).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(PeerAddr(peer_address)));
    request
}

fn enroll_body(agent_id: &[u8; 16], key: &ring::signature::EcdsaKeyPair) -> Vec<u8> {
    json!({"agent_instance_id": hex(agent_id), "csr_pem": csr_pem(&csr_der(key, "agent:label"))})
        .to_string()
        .into_bytes()
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec();
    (status, headers, body)
}

fn json_of(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap_or(Value::Null)
}

/// Primeira folha do `certificate_chain_pem` (DER).
fn leaf_of(body: &Value) -> Vec<u8> {
    let chain = body["certificate_chain_pem"].as_str().unwrap();
    let first = &chain
        [..chain.find("-----END CERTIFICATE-----").unwrap() + "-----END CERTIFICATE-----".len()];
    tarantula_server::pki::pem_decode("CERTIFICATE", first).unwrap()
}

// ---- testes -----------------------------------------------------------------------------------

#[tokio::test]
async fn a_valid_grant_and_csr_issue_a_chain_and_persist_everything_atomically() {
    let Some(e) = env().await else { return };
    let org = org(&e.db).await;
    let (token, grant_id) = grant(&e.db, &org, Grant::Active).await;
    let (agent_id, key) = (new_agent_id(), new_key());

    let (status, headers, body) = send(
        &e.app,
        request(Some(&token), peer(1), enroll_body(&agent_id, &key), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(headers["cache-control"], "no-store");
    let body = json_of(&body);
    assert_eq!(body["agent_instance_id"], hex(&agent_id));
    let leaf = leaf_of(&body);
    let chain = body["certificate_chain_pem"].as_str().unwrap();
    assert_eq!(
        chain.matches("BEGIN CERTIFICATE").count(),
        2,
        "folha + intermediaria; a raiz e a ancora"
    );
    e.hierarchy.authority.verify_leaf(&leaf, now()).unwrap();

    let fingerprint = digest(&SHA256, &leaf).as_ref().to_vec();
    let row: (Vec<u8>, String, String, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT agent_instance_id, pki_mode, status, der, issuer_sha256 FROM tarantula.agent_certificates WHERE cert_sha256=$1",
    )
    .bind(&fingerprint)
    .fetch_one(&e.db.migration)
    .await
    .unwrap();
    assert_eq!(row.0, agent_id);
    assert_eq!((row.1.as_str(), row.2.as_str()), ("managed", "active"));
    assert_eq!(row.3, leaf, "o DER guardado e o emitido");
    assert_eq!(row.4, e.hierarchy.authority.issuer_sha256());
    assert_eq!(grant_status(&e.db, &grant_id).await, "consumed");
    let identity: (Vec<u8>, String) = sqlx::query_as(
        "SELECT i.certificate_sha256, b.organization_id FROM tarantula.agent_identities i JOIN tarantula.agent_organization_bindings b USING (agent_instance_id) WHERE i.agent_instance_id=$1 AND b.status='active'",
    )
    .bind(agent_id.as_slice())
    .fetch_one(&e.db.migration)
    .await
    .unwrap();
    assert_eq!(identity, (fingerprint.clone(), org.id.clone()));
    // O runtime autentica a folha pelo caminho do handshake.
    let resolved: (Vec<u8>, i64, Option<i64>) = sqlx::query_as(
        "SELECT agent_instance_id, session_epoch, not_after_unix FROM tarantula.resolve_agent_certificate($1)",
    )
    .bind(&fingerprint)
    .fetch_one(&e.db.runtime)
    .await
    .unwrap();
    assert_eq!(resolved.0, agent_id);
    assert_eq!(
        resolved.2,
        Some(body["not_after_unix_seconds"].as_i64().unwrap())
    );
    // Auditoria sem segredo.
    assert_eq!(
        audit_actions(&e.db, &org.id).await,
        ["agent.certificate_issued", "agent.enrolled"]
    );
    let mut transaction = as_owner(&e.db).await;
    let details: Vec<(String,)> = sqlx::query_as("SELECT details::text FROM tarantula.audit_events WHERE organization_id=$1 AND action LIKE 'agent.%'")
        .bind(&org.id)
        .fetch_all(&mut *transaction)
        .await
        .unwrap();
    for (text,) in details {
        assert!(
            !text.contains("TARENR_") && !text.contains(&hex(&token_hash(&token))),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_lost_response_is_recovered_with_the_same_certificate_and_only_by_the_same_key() {
    let Some(e) = env().await else { return };
    let org = org(&e.db).await;
    let (token, grant_id) = grant(&e.db, &org, Grant::Active).await;
    let (agent_id, key) = (new_agent_id(), new_key());
    let (first, _, first_body) = send(
        &e.app,
        request(Some(&token), peer(1), enroll_body(&agent_id, &key), &[]),
    )
    .await;
    assert_eq!(first, StatusCode::OK);
    let first = json_of(&first_body);

    // Mesmo token, mesma chave, NOVA prova de posse (a assinatura ECDSA e aleatoria): mesmo DER.
    let (again, _, again_body) = send(
        &e.app,
        request(Some(&token), peer(1), enroll_body(&agent_id, &key), &[]),
    )
    .await;
    assert_eq!(again, StatusCode::OK);
    assert_eq!(
        json_of(&again_body)["certificate_chain_pem"],
        first["certificate_chain_pem"],
        "sem reassinar"
    );
    assert_eq!(
        count(
            &e.db,
            "SELECT count(*) FROM tarantula.agent_certificates WHERE agent_instance_id=$1",
            &agent_id
        )
        .await,
        1
    );

    // Outra chave com o mesmo token: recusada, e nada muda.
    let (status, _, _) = send(
        &e.app,
        request(
            Some(&token),
            peer(1),
            enroll_body(&agent_id, &new_key()),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Mesmo token e mesma chave mas OUTRO identificador: recusado.
    let (status, _, _) = send(
        &e.app,
        request(
            Some(&token),
            peer(1),
            enroll_body(&new_agent_id(), &key),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        count(
            &e.db,
            "SELECT count(*) FROM tarantula.agent_certificates WHERE agent_instance_id=$1",
            &agent_id
        )
        .await,
        1
    );
    assert_eq!(grant_status(&e.db, &grant_id).await, "consumed");
    let denials = audit_actions(&e.db, &org.id)
        .await
        .into_iter()
        .filter(|a| a == "agent.enrollment_denied")
        .count();
    assert_eq!(
        denials, 2,
        "as duas recusas de um grant conhecido ficam na auditoria"
    );
}

#[tokio::test]
async fn a_replay_does_not_resurrect_a_revoked_or_expired_certificate() {
    let Some(e) = env().await else { return };
    let org = org(&e.db).await;
    let (token, _) = grant(&e.db, &org, Grant::Active).await;
    let (agent_id, key) = (new_agent_id(), new_key());
    let (status, _, body) = send(
        &e.app,
        request(Some(&token), peer(1), enroll_body(&agent_id, &key), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fingerprint = digest(&SHA256, &leaf_of(&json_of(&body))).as_ref().to_vec();
    // revogado -> o retry nao devolve o certificado
    let revoked: bool = {
        let mut transaction = as_owner(&e.db).await;
        let result = sqlx::query_scalar("SELECT tarantula.revoke_agent_certificate_console($1)")
            .bind(&fingerprint)
            .fetch_one(&mut *transaction)
            .await;
        transaction.commit().await.unwrap();
        result.unwrap()
    };
    assert!(revoked);
    let (status, _, _) = send(
        &e.app,
        request(Some(&token), peer(1), enroll_body(&agent_id, &key), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_recovered_certificate_that_no_longer_verifies_is_never_delivered() {
    // O registro diz "ativo" e dentro do prazo, mas o DER guardado ja venceu: a resposta recuperada
    // passa de novo pelo verificador do handshake antes de sair.
    let Some(db) = database().await else { return };
    let old = hierarchy_at(1095, now() - 400 * 86_400);
    let authority = Arc::new(load(&old));
    let org = org(&db).await;
    let (token, _) = grant(&db, &org, Grant::Active).await;
    let (agent_id, key) = (new_agent_id(), new_key());
    let csr = parse_csr(&csr_der(&key, "agent:stale")).unwrap();
    let stale = authority
        .issue_leaf(&csr, &agent_id, now() - 300 * 86_400)
        .unwrap();
    assert!(
        authority.verify_leaf(&stale.der, now()).is_err(),
        "a folha de teste esta vencida"
    );
    let (outcome, _): (String, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT * FROM tarantula.consume_managed_agent_enrollment($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(token_hash(&token))
    .bind(agent_id.as_slice())
    .bind(csr.spki_sha256().as_slice())
    .bind(&stale.der)
    .bind(authority.issuer_sha256().as_slice())
    .bind(stale.serial.as_slice())
    .bind(now() - 60)
    .bind(now() + 3600)
    .fetch_one(&db.runtime)
    .await
    .unwrap();
    assert_eq!(outcome, "issued");
    let app = router(EnrollState::new(db.runtime.clone(), authority).with_limits(generous()));
    let (status, _, _) = send(
        &app,
        request(Some(&token), peer(1), enroll_body(&agent_id, &key), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refusals_are_one_uniform_answer_and_change_nothing() {
    let Some(e) = env().await else { return };
    let org = org(&e.db).await;
    let suspended = self::org(&e.db).await;
    {
        let mut transaction = as_owner(&e.db).await;
        sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
            .bind(&suspended.id)
            .execute(&mut *transaction)
            .await
            .unwrap();
        transaction.commit().await.unwrap();
    }
    let used = grant(&e.db, &org, Grant::Active).await;
    let (status, _, _) = send(
        &e.app,
        request(
            Some(&used.0),
            peer(1),
            enroll_body(&new_agent_id(), &new_key()),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let cases = [
        ("desconhecido", new_token()),
        ("expirado", grant(&e.db, &org, Grant::Expired).await.0),
        ("revogado", grant(&e.db, &org, Grant::Revoked).await.0),
        (
            "modo externo",
            grant(&e.db, &org, Grant::ExternalMode).await.0,
        ),
        (
            "organizacao suspensa",
            grant(&e.db, &suspended, Grant::Active).await.0,
        ),
        ("ja usado por outro AGENT", used.0.clone()),
    ];
    let mut answers = Vec::new();
    for (name, token) in &cases {
        let (id, key) = (new_agent_id(), new_key());
        let (status, headers, body) = send(
            &e.app,
            request(Some(token), peer(1), enroll_body(&id, &key), &[]),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}");
        assert_eq!(headers["content-type"], "application/problem+json");
        answers.push(body);
        assert_eq!(
            count(
                &e.db,
                "SELECT count(*) FROM tarantula.agent_identities WHERE agent_instance_id=$1",
                &id
            )
            .await,
            0,
            "{name}"
        );
    }
    assert!(
        answers.windows(2).all(|pair| pair[0] == pair[1]),
        "indistinguiveis: {answers:?}"
    );
    // sem cabecalho, esquema errado e formato errado: a mesma resposta
    for header in [
        None,
        Some("Basic abc"),
        Some("Bearer TARENR_short"),
        Some("Bearer "),
    ] {
        let mut request = request(None, peer(1), enroll_body(&new_agent_id(), &new_key()), &[]);
        if let Some(value) = header {
            request
                .headers_mut()
                .insert("authorization", value.parse().unwrap());
        }
        let (status, _, body) = send(&e.app, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, answers[0]);
    }
}

#[tokio::test]
async fn an_initial_grant_never_takes_over_an_identity_or_a_key_already_enrolled() {
    let Some(e) = env().await else { return };
    let org = org(&e.db).await;
    let (first_token, _) = grant(&e.db, &org, Grant::Active).await;
    let (agent_id, key) = (new_agent_id(), new_key());
    assert_eq!(
        send(
            &e.app,
            request(
                Some(&first_token),
                peer(1),
                enroll_body(&agent_id, &key),
                &[]
            )
        )
        .await
        .0,
        StatusCode::OK
    );

    // grant novo, MESMO identificador, chave nova: negado (reenrollment e outro fluxo)
    let (second_token, second_grant) = grant(&e.db, &org, Grant::Active).await;
    let (status, _, _) = send(
        &e.app,
        request(
            Some(&second_token),
            peer(1),
            enroll_body(&agent_id, &new_key()),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // grant novo, identificador novo, MESMA chave: negado (uma chave nao certifica duas identidades)
    let (status, _, _) = send(
        &e.app,
        request(
            Some(&second_token),
            peer(1),
            enroll_body(&new_agent_id(), &key),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        grant_status(&e.db, &second_grant).await,
        "issued",
        "a recusa nao consome o grant"
    );
    assert_eq!(
        count(
            &e.db,
            "SELECT count(*) FROM tarantula.agent_certificates WHERE agent_instance_id=$1",
            &agent_id
        )
        .await,
        1
    );
}

#[tokio::test]
async fn two_enrollments_racing_for_one_grant_have_exactly_one_winner() {
    let Some(e) = env().await else { return };
    let org = org(&e.db).await;
    for _ in 0..5 {
        let (token, grant_id) = grant(&e.db, &org, Grant::Active).await;
        let a = (new_agent_id(), new_key());
        let b = (new_agent_id(), new_key());
        let (app_a, app_b) = (e.app.clone(), e.app.clone());
        let (token_a, token_b) = (token.clone(), token.clone());
        let (body_a, body_b) = (enroll_body(&a.0, &a.1), enroll_body(&b.0, &b.1));
        let task_a = tokio::spawn(async move {
            send(&app_a, request(Some(&token_a), peer(1), body_a, &[]))
                .await
                .0
        });
        let task_b = tokio::spawn(async move {
            send(&app_b, request(Some(&token_b), peer(2), body_b, &[]))
                .await
                .0
        });
        let mut statuses = [task_a.await.unwrap(), task_b.await.unwrap()];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
        assert_eq!(grant_status(&e.db, &grant_id).await, "consumed");
        let enrolled: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM tarantula.agent_identities WHERE agent_instance_id = ANY($1)",
        )
        .bind(vec![a.0.to_vec(), b.0.to_vec()])
        .fetch_one(&e.db.migration)
        .await
        .unwrap();
        assert_eq!(enrolled, 1);
    }
    // a mesma chave, simultaneamente (retry apressado): os dois recebem o mesmo certificado
    let (token, _) = grant(&e.db, &org, Grant::Active).await;
    let (agent_id, key) = (new_agent_id(), new_key());
    let results = futures_two(
        &e.app,
        &token,
        &enroll_body(&agent_id, &key),
        &enroll_body(&agent_id, &key),
    )
    .await;
    assert!(results.iter().all(|(status, _)| *status == StatusCode::OK));
    assert_eq!(results[0].1, results[1].1);
    // dois grants diferentes disputando o mesmo identificador: um vence
    let (token_one, _) = grant(&e.db, &org, Grant::Active).await;
    let (token_two, _) = grant(&e.db, &org, Grant::Active).await;
    let id = new_agent_id();
    let (app_a, app_b) = (e.app.clone(), e.app.clone());
    let (body_a, body_b) = (enroll_body(&id, &new_key()), enroll_body(&id, &new_key()));
    let task_a = tokio::spawn(async move {
        send(&app_a, request(Some(&token_one), peer(1), body_a, &[]))
            .await
            .0
    });
    let task_b = tokio::spawn(async move {
        send(&app_b, request(Some(&token_two), peer(2), body_b, &[]))
            .await
            .0
    });
    let mut statuses = [task_a.await.unwrap(), task_b.await.unwrap()];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
}

async fn futures_two(
    app: &Router,
    token: &str,
    body_a: &[u8],
    body_b: &[u8],
) -> [(StatusCode, Value); 2] {
    let (app_a, app_b) = (app.clone(), app.clone());
    let (token_a, token_b) = (token.to_owned(), token.to_owned());
    let (body_a, body_b) = (body_a.to_vec(), body_b.to_vec());
    let task_a = tokio::spawn(async move {
        let (status, _, body) = send(&app_a, request(Some(&token_a), peer(1), body_a, &[])).await;
        (status, json_of(&body)["certificate_chain_pem"].clone())
    });
    let task_b = tokio::spawn(async move {
        let (status, _, body) = send(&app_b, request(Some(&token_b), peer(2), body_b, &[])).await;
        (status, json_of(&body)["certificate_chain_pem"].clone())
    });
    [task_a.await.unwrap(), task_b.await.unwrap()]
}

#[tokio::test]
async fn malformed_requests_are_refused_before_the_database_and_never_consume_the_grant() {
    let Some(e) = env().await else { return };
    let org = org(&e.db).await;
    let (token, grant_id) = grant(&e.db, &org, Grant::Active).await;
    let id = new_agent_id();
    let key = new_key();
    let good_csr = csr_pem(&csr_der(&key, "agent:x"));
    let post = |body: Value| request(Some(&token), peer(1), body.to_string().into_bytes(), &[]);

    // Mesmo com um pool morto, estas recusas acontecem (nao tocam o banco).
    let dead = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://nobody@127.0.0.1:1/none")
        .unwrap();
    let offline =
        router(EnrollState::new(dead, Arc::new(load(&e.hierarchy))).with_limits(generous()));

    let mut cases: Vec<(&str, Request<Body>, StatusCode, &str)> = vec![
        (
            "json invalido",
            request(Some(&token), peer(1), b"{".to_vec(), &[]),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "campo desconhecido",
            post(json!({"agent_instance_id": hex(&id), "csr_pem": good_csr, "subject": "CN=x"})),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "id curto",
            post(json!({"agent_instance_id": "00ff", "csr_pem": good_csr})),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "id maiusculo",
            post(json!({"agent_instance_id": hex(&id).to_uppercase(), "csr_pem": good_csr})),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "id zero",
            post(json!({"agent_instance_id": "0".repeat(32), "csr_pem": good_csr})),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "csr nao e PEM",
            post(json!({"agent_instance_id": hex(&id), "csr_pem": "abc"})),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
    ];
    // prova de posse com a assinatura de outra chave
    let forged = csr_der_signed_by(&new_key(), &new_key(), "agent:x");
    cases.push((
        "assinatura de outra chave",
        post(json!({"agent_instance_id": hex(&id), "csr_pem": csr_pem(&forged)})),
        StatusCode::BAD_REQUEST,
        "invalid_request",
    ));
    // sem Content-Type JSON
    let mut wrong_type = post(json!({"agent_instance_id": hex(&id), "csr_pem": good_csr}));
    wrong_type
        .headers_mut()
        .insert("content-type", "text/plain".parse().unwrap());
    cases.push((
        "content-type",
        wrong_type,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    ));
    // corpo acima de 16 KiB
    cases.push((
        "corpo grande",
        request(Some(&token), peer(1), vec![b' '; 17 * 1024], &[]),
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
    ));
    for (name, request, status, code) in cases {
        let (got, _, body) = send(&offline, request).await;
        assert_eq!(got, status, "{name}: {}", String::from_utf8_lossy(&body));
        assert_eq!(json_of(&body)["code"], code, "{name}");
    }
    // ordem: com token malformado a resposta e 401 mesmo que o CSR tambem esteja errado
    let (status, _, _) = send(
        &offline,
        request(Some("TARENR_short"), peer(1), b"not json".to_vec(), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // um pedido valido contra o pool morto e 503 (o banco e o ultimo passo)
    let (status, _, _) = send(
        &offline,
        post(json!({"agent_instance_id": hex(&id), "csr_pem": good_csr})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(grant_status(&e.db, &grant_id).await, "issued");
}

#[tokio::test]
async fn unsupported_algorithms_are_400_unsupported() {
    let Some(e) = env().await else { return };
    let org = org(&e.db).await;
    let (token, grant_id) = grant(&e.db, &org, Grant::Active).await;
    let dir = tempfile::tempdir().unwrap();
    for (name, key_args) in [
        (
            "p384",
            vec!["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1"],
        ),
        ("rsa", vec!["-newkey", "rsa:2048"]),
        ("ed25519", vec!["-newkey", "ed25519"]),
    ] {
        let mut args = vec!["req", "-new", "-nodes", "-subj", "/CN=x", "-outform", "PEM"];
        args.extend(key_args);
        let (key, csr) = (format!("{name}.key"), format!("{name}.pem"));
        args.extend(["-keyout", &key, "-out", &csr]);
        let out = Command::new("openssl")
            .current_dir(dir.path())
            .args(&args)
            .output()
            .expect("openssl");
        assert!(out.status.success(), "{name}");
        let pem = std::fs::read_to_string(dir.path().join(&csr))
            .unwrap()
            .replace("NEW CERTIFICATE REQUEST", "CERTIFICATE REQUEST");
        let body = json!({"agent_instance_id": hex(&new_agent_id()), "csr_pem": pem})
            .to_string()
            .into_bytes();
        let (status, _, answer) = send(&e.app, request(Some(&token), peer(1), body, &[])).await;
        assert_eq!(
            (status, json_of(&answer)["code"].clone()),
            (StatusCode::BAD_REQUEST, json!("unsupported")),
            "{name}"
        );
    }
    assert_eq!(grant_status(&e.db, &grant_id).await, "issued");
}

#[tokio::test]
async fn requested_subject_san_and_eku_in_the_csr_do_not_reach_the_certificate() {
    let Some(e) = env().await else { return };
    let org = org(&e.db).await;
    let (token, _) = grant(&e.db, &org, Grant::Active).await;
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new("openssl")
        .current_dir(dir.path())
        .args([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "k.pem",
            "-subj",
            "/CN=admin",
            "-addext",
            "subjectAltName=DNS:evil.example",
            "-addext",
            "extendedKeyUsage=serverAuth",
            "-out",
            "c.pem",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let pem = std::fs::read_to_string(dir.path().join("c.pem"))
        .unwrap()
        .replace("NEW CERTIFICATE REQUEST", "CERTIFICATE REQUEST");
    let id = new_agent_id();
    let body = json!({"agent_instance_id": hex(&id), "csr_pem": pem})
        .to_string()
        .into_bytes();
    let (status, _, answer) = send(&e.app, request(Some(&token), peer(1), body, &[])).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&answer)
    );
    let leaf = leaf_of(&json_of(&answer));
    let (_, parsed) = x509_parser::parse_x509_certificate(&leaf).unwrap();
    assert_eq!(
        parsed.subject().to_string(),
        format!("CN=agent:{}", tarantula_server::pki::cert::agent_uuid(&id))
    );
    assert!(
        !parsed
            .extended_key_usage()
            .unwrap()
            .unwrap()
            .value
            .server_auth
    );
    assert!(!String::from_utf8_lossy(&leaf).contains("evil"));
}

#[tokio::test]
async fn the_server_clock_outside_the_intermediate_validity_refuses_without_consuming() {
    let Some(db) = database().await else { return };
    let h = hierarchy(30);
    let late = now() + 40 * 86_400;
    let app =
        router(EnrollState::new(db.runtime.clone(), Arc::new(load(&h))).with_clock(move || late));
    let org = org(&db).await;
    let (token, grant_id) = grant(&db, &org, Grant::Active).await;
    let (status, _, _) = send(
        &app,
        request(
            Some(&token),
            peer(1),
            enroll_body(&new_agent_id(), &new_key()),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(grant_status(&db, &grant_id).await, "issued");
}

#[tokio::test]
async fn the_rate_limit_runs_before_the_database_and_ignores_forwarding_headers() {
    let Some(e) = env().await else { return };
    let dead = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(100))
        .connect_lazy("postgres://nobody@127.0.0.1:1/none")
        .unwrap();
    let state = EnrollState::new(dead, Arc::new(load(&e.hierarchy))).with_limits(EnrollLimits {
        per_address: 3,
        global: 100,
        window: Duration::from_secs(60),
        max_tracked_addresses: 100,
    });
    let app = router(state);
    let body = || b"{}".to_vec();
    for _ in 0..3 {
        let (status, _, _) = send(&app, request(Some(&new_token()), peer(1), body(), &[])).await;
        assert_ne!(status, StatusCode::TOO_MANY_REQUESTS);
    }
    // Quarto: 429 com Retry-After; cabecalhos de encaminhamento nao dao outra identidade.
    let spoofed: [&[(&str, &str)]; 3] = [
        &[],
        &[("x-forwarded-for", "203.0.113.9")],
        &[
            ("forwarded", "for=198.51.100.7"),
            ("x-real-ip", "192.0.2.1"),
        ],
    ];
    for forwarded in spoofed {
        let (status, headers, answer) = send(
            &app,
            request(Some(&new_token()), peer(1), body(), forwarded),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(headers["retry-after"], "60");
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(json_of(&answer)["code"], "rate_limited");
    }
    // Outro socket continua passando.
    let (status, _, _) = send(&app, request(Some(&new_token()), peer(2), body(), &[])).await;
    assert_ne!(status, StatusCode::TOO_MANY_REQUESTS);
    // Sem endereco de socket (nao deveria ocorrer): falha fechada.
    let mut anonymous = request(Some(&new_token()), peer(1), body(), &[]);
    anonymous.extensions_mut().remove::<ConnectInfo<PeerAddr>>();
    assert_eq!(
        send(&app, anonymous).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

// ---- listener HTTPS real ---------------------------------------------------------------------

fn openssl(directory: &std::path::Path, args: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(directory)
        .args(args)
        .output()
        .expect("openssl");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// CA do operador + certificado de servidor para `localhost` (a CA do enrollment, nao a gerenciada).
fn operator_server_cert(directory: &std::path::Path) {
    openssl(
        directory,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-subj",
            "/CN=Operator-Test-CA",
            "-days",
            "1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
        ],
    );
    openssl(
        directory,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
            "-subj",
            "/CN=localhost",
        ],
    );
    std::fs::write(directory.join("server.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n").unwrap();
    openssl(
        directory,
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "server.pem",
            "-days",
            "1",
            "-extfile",
            "server.ext",
        ],
    );
}

async fn https_post(
    address: SocketAddr,
    ca: &std::path::Path,
    headers: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    try_https_post(None, address, ca, headers, body)
        .await
        .expect("TLS handshake and request")
}

/// `None` se a conexao for recusada/cortada antes de haver resposta. `local` escolhe o endereco de
/// origem (127.0.0.x), para simular origens diferentes em loopback.
async fn try_https_post(
    local: Option<std::net::IpAddr>,
    address: SocketAddr,
    ca: &std::path::Path,
    headers: &str,
    body: &[u8],
) -> Option<(u16, Vec<u8>)> {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(ca).unwrap())
        .unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    if let Some(local) = local {
        socket.bind(SocketAddr::new(local, 0)).unwrap();
    }
    let tcp = socket.connect(address).await.ok()?;
    let mut stream = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .ok()?;
    let head = format!(
        "POST /agent/v1/enroll HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.ok()?;
    stream.write_all(body).await.ok()?;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .filter(|status| *status != 0)?;
    let body = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(Vec::new(), |i| raw[i + 4..].to_vec());
    Some((status, body))
}

#[tokio::test]
async fn the_https_listener_enrolls_and_rate_limits_by_socket_ignoring_forwarded_for() {
    let Some(e) = env().await else { return };
    let org = org(&e.db).await;
    let scratch = tempfile::tempdir().unwrap();
    operator_server_cert(scratch.path());
    let state = EnrollState::new(e.db.runtime.clone(), Arc::new(load(&e.hierarchy))).with_limits(
        EnrollLimits {
            per_address: 4,
            global: 100,
            window: Duration::from_secs(60),
            max_tracked_addresses: 100,
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (cert, key) = (
        scratch.path().join("server.pem"),
        scratch.path().join("server.key"),
    );
    let server = tokio::spawn(async move {
        serve_with_listener(state, listener, &cert, &key, async move {
            let _ = stopped.await;
        })
        .await
    });
    let ca = scratch.path().join("ca.pem");
    let (token, _) = grant(&e.db, &org, Grant::Active).await;
    let (id, key) = (new_agent_id(), new_key());
    let (status, body) = https_post(
        address,
        &ca,
        &format!("Authorization: Bearer {token}\r\n"),
        &enroll_body(&id, &key),
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    e.hierarchy
        .authority
        .verify_leaf(&leaf_of(&json_of(&body)), now())
        .unwrap();
    // resposta perdida pelo canal real: recupera
    let (status, again) = https_post(
        address,
        &ca,
        &format!("Authorization: Bearer {token}\r\n"),
        &enroll_body(&id, &key),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        json_of(&again)["certificate_chain_pem"],
        json_of(&body)["certificate_chain_pem"]
    );
    // a nao confiavel (CA errada) nem completa o handshake
    // limite por socket: ja foram 2 pedidos; mais 2 passam, depois 429 mesmo variando X-Forwarded-For
    let mut statuses = Vec::new();
    for n in 0..4 {
        let forwarded = format!(
            "X-Forwarded-For: 10.9.8.{n}\r\nAuthorization: Bearer {}\r\n",
            new_token()
        );
        statuses.push(https_post(address, &ca, &forwarded, b"{}").await.0);
    }
    assert_eq!(statuses, [400, 400, 429, 429]);
    let _ = stop.send(());
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn idle_connections_of_one_origin_do_not_block_another_origin_and_die_at_the_handshake_deadline()
 {
    // Teto por origem (2) e prazo de handshake (1 s) injetados: uma origem que abre conexoes e nao
    // fala TLS esgota SO a propria cota, e as conexoes ociosas sao cortadas no prazo.
    let Some(e) = env().await else { return };
    let scratch = tempfile::tempdir().unwrap();
    operator_server_cert(scratch.path());
    let state = EnrollState::new(e.db.runtime.clone(), Arc::new(load(&e.hierarchy)))
        .with_limits(generous());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (cert, key) = (
        scratch.path().join("server.pem"),
        scratch.path().join("server.key"),
    );
    let limits = ConnectionLimits {
        max_total: 64,
        per_address: 2,
        handshake: Duration::from_secs(1),
        total: Duration::from_secs(30),
    };
    let server = tokio::spawn(async move {
        serve_with_limits(state, listener, &cert, &key, limits, async move {
            let _ = stopped.await;
        })
        .await
    });
    let ca = scratch.path().join("ca.pem");
    let origin_a: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let origin_b: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let idle = |local: std::net::IpAddr| async move {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddr::new(local, 0)).unwrap();
        socket.connect(address).await.unwrap()
    };
    let mut idle_connections = vec![idle(origin_a).await, idle(origin_a).await];
    // A origem A esgotou a cota: uma terceira conexao dela e fechada antes do TLS...
    assert!(
        try_https_post(Some(origin_a), address, &ca, "", b"{}")
            .await
            .is_none(),
        "terceira conexao da mesma origem"
    );
    // ...e a origem B segue atendida.
    let (status, _) = try_https_post(Some(origin_b), address, &ca, "", b"{}")
        .await
        .expect("outra origem e atendida");
    assert_eq!(status, 401);
    // Passado o prazo de handshake as ociosas sao cortadas e a cota volta.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let (status, _) = try_https_post(Some(origin_a), address, &ca, "", b"{}")
        .await
        .expect("a cota da origem A foi devolvida");
    assert_eq!(status, 401);
    use tokio::io::AsyncReadExt;
    for connection in &mut idle_connections {
        let mut byte = [0_u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), connection.read(&mut byte)).await;
        assert!(
            matches!(read, Ok(Ok(0)) | Ok(Err(_))),
            "a conexao ociosa foi encerrada pelo servidor"
        );
    }
    let _ = stop.send(());
    server.await.unwrap().unwrap();
}

// ---- catalogo, RLS e privilegios --------------------------------------------------------------

#[tokio::test]
async fn the_certificate_table_is_closed_to_the_runtime_and_forced_by_row_security() {
    let Some(db) = database().await else { return };
    let (enabled, forced, policies): (bool, bool, i64) = sqlx::query_as(
        "SELECT relrowsecurity, relforcerowsecurity, (SELECT count(*) FROM pg_policy WHERE polrelid = c.oid) FROM pg_class c WHERE oid = 'tarantula.agent_certificates'::regclass",
    )
    .fetch_one(&db.migration)
    .await
    .unwrap();
    assert!(enabled && forced && policies == 1);
    // o runtime nao le, nao escreve e nao apaga direto
    for statement in [
        "SELECT count(*) FROM tarantula.agent_certificates",
        "DELETE FROM tarantula.agent_certificates",
        "UPDATE tarantula.agent_certificates SET status='active'",
        "INSERT INTO tarantula.agent_certificates(cert_sha256,agent_instance_id,pki_mode) VALUES (decode(repeat('aa',32),'hex'),decode(repeat('bb',16),'hex'),'external')",
    ] {
        let error = sqlx::query(statement)
            .execute(&db.runtime)
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{statement}"
        );
    }
    // privilegios das rotinas
    let rows: Vec<(String, bool, bool, bool)> = sqlx::query_as(
        "SELECT p.oid::regprocedure::text, has_function_privilege('tarantula_runtime', p.oid, 'EXECUTE'), has_function_privilege('tarantula_recovery', p.oid, 'EXECUTE'), has_function_privilege('public', p.oid, 'EXECUTE') FROM pg_proc p WHERE p.pronamespace = 'tarantula'::regnamespace AND p.proname IN ('consume_managed_agent_enrollment','revoke_agent_certificate_console','list_revoked_agent_certificates','resolve_agent_certificate') ORDER BY 1",
    )
    .fetch_all(&db.migration)
    .await
    .unwrap();
    assert_eq!(rows.len(), 4);
    for (name, runtime, recovery, public) in rows {
        assert!(!public, "{name}");
        let expected = name.contains("consume_managed") || name.contains("resolve_agent");
        assert_eq!((runtime, recovery), (expected, !expected), "{name}");
    }
    // RESET ROLE nao reabre a tabela: o login do runtime nao e dono
    let mut connection = db.runtime.acquire().await.unwrap();
    let _ = sqlx::query("RESET ROLE").execute(&mut *connection).await;
    let error = sqlx::query("SELECT count(*) FROM tarantula.agent_certificates")
        .execute(&mut *connection)
        .await;
    assert!(error.is_err());
}

#[tokio::test]
async fn the_database_refuses_inconsistent_certificate_rows_and_duplicate_serials() {
    let Some(db) = database().await else { return };
    let org = org(&db).await;
    // Dois enrollments diretos com o mesmo (emissor, serial): o segundo estoura 23505 e desfaz tudo.
    let h = hierarchy(1095);
    let authority = load(&h);
    let (id_a, id_b) = (new_agent_id(), new_agent_id());
    let (key_a, key_b) = (new_key(), new_key());
    let csr_a = parse_csr(&csr_der(&key_a, "a")).unwrap();
    let csr_b = parse_csr(&csr_der(&key_b, "b")).unwrap();
    let leaf_a = authority.issue_leaf(&csr_a, &id_a, now()).unwrap();
    let leaf_b = authority.issue_leaf(&csr_b, &id_b, now()).unwrap();
    let (token_a, _) = grant(&db, &org, Grant::Active).await;
    let (token_b, grant_b) = grant(&db, &org, Grant::Active).await;
    let call = |token: &str,
                id: &[u8; 16],
                csr: &tarantula_server::pki::ParsedCsr,
                leaf: &tarantula_server::pki::IssuedLeaf,
                serial: Vec<u8>| {
        let (token, id, spki, der, issuer, nb, na) = (
            token_hash(token),
            id.to_vec(),
            csr.spki_sha256().to_vec(),
            leaf.der.clone(),
            authority.issuer_sha256().to_vec(),
            leaf.not_before,
            leaf.not_after,
        );
        let pool = db.runtime.clone();
        async move {
            sqlx::query_as::<_, (String, Option<Vec<u8>>)>(
                "SELECT * FROM tarantula.consume_managed_agent_enrollment($1,$2,$3,$4,$5,$6,$7,$8)",
            )
            .bind(token)
            .bind(id)
            .bind(spki)
            .bind(der)
            .bind(issuer)
            .bind(serial)
            .bind(nb)
            .bind(na)
            .fetch_one(&pool)
            .await
        }
    };
    assert_eq!(
        call(&token_a, &id_a, &csr_a, &leaf_a, leaf_a.serial.to_vec())
            .await
            .unwrap()
            .0,
        "issued"
    );
    let error = call(&token_b, &id_b, &csr_b, &leaf_b, leaf_a.serial.to_vec())
        .await
        .unwrap_err();
    let database_error = error.as_database_error().unwrap();
    assert_eq!(database_error.code().as_deref(), Some("23505"));
    assert_eq!(
        database_error.constraint(),
        Some("agent_certificates_issuer_serial_key")
    );
    assert_eq!(
        grant_status(&db, &grant_b).await,
        "issued",
        "a colisao desfaz a transacao inteira"
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM tarantula.agent_identities WHERE agent_instance_id=$1",
            &id_b
        )
        .await,
        0
    );
    // Com um serial novo o mesmo grant passa (e o que o endpoint faz ao repetir).
    assert_eq!(
        call(&token_b, &id_b, &csr_b, &leaf_b, leaf_b.serial.to_vec())
            .await
            .unwrap()
            .0,
        "issued"
    );
    // Argumentos invalidos sao erro de programacao (22023), nao recusa.
    let error = call(&token_b, &id_b, &csr_b, &leaf_b, vec![1; 15])
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("22023")
    );
    // O DER guardado precisa bater com o fingerprint (CHECK), mesmo para quem escreve como dono.
    let mut transaction = as_owner(&db).await;
    let error = sqlx::query("UPDATE tarantula.agent_certificates SET der = decode('3000','hex') WHERE agent_instance_id=$1")
        .bind(id_a.as_slice())
        .execute(&mut *transaction)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23514")
    );
}

#[tokio::test]
async fn console_revocation_is_audited_ends_open_sessions_and_is_closed_to_the_runtime() {
    let Some(db) = database().await else { return };
    let Ok(recovery_url) = std::env::var("TARANTULA_TEST_RECOVERY_DATABASE_URL") else {
        common::skip("recovery login not configured");
        return;
    };
    let recovery = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_recovery")
                    .execute(connection)
                    .await
                    .map(|_| ())
            })
        })
        .connect(&recovery_url)
        .await
        .unwrap();
    let h = hierarchy(1095);
    let app =
        router(EnrollState::new(db.runtime.clone(), Arc::new(load(&h))).with_limits(generous()));
    let org = org(&db).await;
    let (token, _) = grant(&db, &org, Grant::Active).await;
    let (id, key) = (new_agent_id(), new_key());
    let (status, _, body) = send(
        &app,
        request(Some(&token), peer(1), enroll_body(&id, &key), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fingerprint = digest(&SHA256, &leaf_of(&json_of(&body))).as_ref().to_vec();
    let epoch = |pool: PgPool, id: Vec<u8>| async move {
        sqlx::query_scalar::<_, i64>(
            "SELECT session_epoch FROM tarantula.agent_identities WHERE agent_instance_id=$1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before = epoch(db.migration.clone(), id.to_vec()).await;
    // o runtime nao revoga
    let error = sqlx::query("SELECT tarantula.revoke_agent_certificate_console($1)")
        .bind(&fingerprint)
        .execute(&db.runtime)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    // fingerprint invalido e desconhecido
    assert!(
        sqlx::query("SELECT tarantula.revoke_agent_certificate_console($1)")
            .bind(vec![1_u8; 5])
            .execute(&recovery)
            .await
            .is_err()
    );
    let unknown: bool = sqlx::query_scalar("SELECT tarantula.revoke_agent_certificate_console($1)")
        .bind(vec![9_u8; 32])
        .fetch_one(&recovery)
        .await
        .unwrap();
    assert!(!unknown);
    let revoked: bool = sqlx::query_scalar("SELECT tarantula.revoke_agent_certificate_console($1)")
        .bind(&fingerprint)
        .fetch_one(&recovery)
        .await
        .unwrap();
    assert!(revoked);
    let again: bool = sqlx::query_scalar("SELECT tarantula.revoke_agent_certificate_console($1)")
        .bind(&fingerprint)
        .fetch_one(&recovery)
        .await
        .unwrap();
    assert!(!again, "idempotente");
    assert_eq!(
        epoch(db.migration.clone(), id.to_vec()).await,
        before + 1,
        "a sessao aberta cai no proximo quadro"
    );
    let resolved: Option<(Vec<u8>,)> =
        sqlx::query_as("SELECT agent_instance_id FROM tarantula.resolve_agent_certificate($1)")
            .bind(&fingerprint)
            .fetch_optional(&db.runtime)
            .await
            .unwrap();
    assert!(resolved.is_none());
    let exported: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT cert_sha256, revoked_at_unix FROM tarantula.list_revoked_agent_certificates()",
    )
    .fetch_all(&recovery)
    .await
    .unwrap();
    assert!(exported.iter().any(|row| row.0 == fingerprint));
    let mut transaction = as_owner(&db).await;
    let actor: String = sqlx::query_scalar("SELECT details->>'actor' FROM tarantula.audit_events WHERE action='agent.certificate_revoked' AND details->>'cert_sha256'=$1")
        .bind(hex(&fingerprint))
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(actor, "console");
    // O runtime e o console nao se enxergam: o console nao autentica nem consome grants.
    let error = sqlx::query("SELECT * FROM tarantula.resolve_agent_certificate($1)")
        .bind(&fingerprint)
        .execute(&recovery)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
}

// ---- modos e grants ---------------------------------------------------------------------------

#[tokio::test]
async fn grants_carry_the_pki_mode_and_each_path_consumes_only_its_own() {
    let Some(db) = database().await else { return };
    let org = org(&db).await;
    // carimbo por configuracao da transacao; sem carimbo e `external`
    let mut transaction = as_owner(&db).await;
    let mut modes = Vec::new();
    for stamp in [Some("managed"), None, Some("external")] {
        if let Some(stamp) = stamp {
            sqlx::query("SELECT set_config('tarantula.pki_mode',$1,true)")
                .bind(stamp)
                .execute(&mut *transaction)
                .await
                .unwrap();
        } else {
            sqlx::query("SELECT set_config('tarantula.pki_mode','',true)")
                .execute(&mut *transaction)
                .await
                .unwrap();
        }
        let mode: String = sqlx::query_scalar("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes') RETURNING pki_mode")
            .bind(random_hex() + &random_hex()[..8]).bind(&org.id).bind(token_hash(&new_token())).bind(&org.creator)
            .fetch_one(&mut *transaction).await.unwrap();
        modes.push(mode);
    }
    transaction.commit().await.unwrap();
    assert_eq!(modes, ["managed", "external", "external"]);
    let error = {
        let mut transaction = as_owner(&db).await;
        sqlx::query("SELECT set_config('tarantula.pki_mode','bogus',true)")
            .execute(&mut *transaction)
            .await
            .unwrap();
        sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes')")
            .bind(random_hex() + &random_hex()[..8]).bind(&org.id).bind(token_hash(&new_token())).bind(&org.creator)
            .execute(&mut *transaction).await.unwrap_err()
    };
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23514"),
        "modo desconhecido nao entra"
    );

    // O caminho DEC-091 (CA externa) recusa grant gerenciado e aceita o externo, e registra o certificado.
    let (managed_token, _) = grant(&db, &org, Grant::Active).await;
    let (external_token, _) = grant(&db, &org, Grant::ExternalMode).await;
    let (id, fingerprint) = (new_agent_id(), token_hash(&new_token()));
    let consume = |token: String, id: Vec<u8>, fp: Vec<u8>, org_id: String| {
        let pool = db.runtime.clone();
        async move {
            sqlx::query_as::<_, (Vec<u8>, i64, String)>("SELECT agent_instance_id, session_epoch, organization_id FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)")
                .bind(token_hash(&token)).bind(id).bind(fp).bind(org_id).fetch_one(&pool).await
        }
    };
    let denied = consume(
        managed_token.clone(),
        id.to_vec(),
        fingerprint.clone(),
        org.id.clone(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        denied.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    consume(
        external_token.clone(),
        id.to_vec(),
        fingerprint.clone(),
        org.id.clone(),
    )
    .await
    .unwrap();
    let recorded: (String, String) = sqlx::query_as(
        "SELECT pki_mode, status FROM tarantula.agent_certificates WHERE cert_sha256=$1",
    )
    .bind(&fingerprint)
    .fetch_one(&db.migration)
    .await
    .unwrap();
    assert_eq!(recorded, ("external".to_owned(), "active".to_owned()));
    let resolved: (Vec<u8>, i64, Option<i64>, String) =
        sqlx::query_as("SELECT * FROM tarantula.resolve_agent_certificate($1)")
            .bind(&fingerprint)
            .fetch_one(&db.runtime)
            .await
            .unwrap();
    assert_eq!(
        (resolved.0, resolved.2, resolved.3.as_str()),
        (id.to_vec(), None, "external"),
        "o modo da PKI do certificado acompanha a resolucao (o SERVER confere)"
    );
    // e o endpoint gerenciado recusa o grant externo (coberto em `refusals_are_one_uniform_answer`).
    // Revogar o certificado externo tambem fecha o retry do token (nao ressuscita).
    let mut transaction = as_owner(&db).await;
    sqlx::query("SELECT tarantula.revoke_agent_certificate_console($1)")
        .bind(&fingerprint)
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    assert!(
        consume(external_token, id.to_vec(), fingerprint, org.id.clone())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_grant_api_stamps_the_installation_pki_mode_and_the_token_then_enrolls() {
    let Some(db) = database().await else { return };
    let username = format!("pkiadmin-{}", random_hex());
    let admin_id = common::insert_user(&db.migration, &username, true).await;
    let session = {
        let raw = digest(&SHA256, username.as_bytes());
        let mut transaction = as_owner(&db).await;
        sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
            .bind(digest(&SHA256, raw.as_ref()).as_ref().to_vec())
            .bind(&admin_id)
            .execute(&mut *transaction)
            .await
            .unwrap();
        transaction.commit().await.unwrap();
        hex(raw.as_ref())
    };
    let org_row = org(&db).await;
    let managed_api = api_router(
        AppState::with_totp_key(db.runtime.clone(), common::TOTP_KEY)
            .with_password_blocklist(common::test_blocklist())
            .with_pki_mode(tarantula_server::pki::PkiMode::Managed),
    );
    let external_api = api_router(
        AppState::with_totp_key(db.runtime.clone(), common::TOTP_KEY)
            .with_password_blocklist(common::test_blocklist())
            .with_pki_mode(tarantula_server::pki::PkiMode::External),
    );
    let issue = |api: Router, session: String, key: String| {
        let org_id = org_row.id.clone();
        async move {
            common::send(
                &api,
                common::request(
                    "POST",
                    &format!("/api/v1/organizations/{org_id}/agent-enrollment-grants"),
                    Some(&session),
                    &[("Idempotency-Key", &key)],
                    json!({}),
                ),
            )
            .await
        }
    };
    let (status, _, issued) = issue(
        managed_api,
        session.clone(),
        format!("key-{}", random_hex()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    let mode: String = sqlx::query_scalar(
        "SELECT pki_mode FROM tarantula.agent_enrollment_grants WHERE grant_id=$1",
    )
    .bind(issued["grant_id"].as_str().unwrap())
    .fetch_one(&db.migration)
    .await
    .unwrap();
    assert_eq!(mode, "managed");

    // O token emitido pela API segue o fluxo inteiro no endpoint.
    let h = hierarchy(1095);
    let app = router(EnrollState::new(db.runtime.clone(), Arc::new(load(&h))));
    let (id, key) = (new_agent_id(), new_key());
    let token = issued["enrollment_token"].as_str().unwrap();
    let (status, _, body) = send(
        &app,
        request(Some(token), peer(1), enroll_body(&id, &key), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    // Instalacao `external`: o grant nasce `external` e o endpoint gerenciado o recusa.
    let (status, _, external_issued) =
        issue(external_api, session, format!("key-{}", random_hex())).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, _) = send(
        &app,
        request(
            external_issued["enrollment_token"].as_str(),
            peer(1),
            enroll_body(&new_agent_id(), &new_key()),
            &[],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[test]
fn serve_refuses_to_start_with_both_pki_modes_configured() {
    use std::process::{Command, Stdio};
    let out = Command::new(env!("CARGO_BIN_EXE_tarantula-server"))
        .arg("serve")
        .env(
            "TARANTULA_DATABASE_URL",
            "postgres://nobody@127.0.0.1:1/none",
        )
        .env("TARANTULA_TOTP_KEY", "42".repeat(32)) // the key of the fixture accounts (common::TOTP_KEY): serve checks it against them
        .env("TARANTULA_AGENT_TLS_CERT", "c")
        .env("TARANTULA_AGENT_TLS_KEY", "k")
        .env("TARANTULA_AGENT_CLIENT_CA", "ca")
        .env("TARANTULA_PKI_DIR", "p")
        .env("TARANTULA_PKI_KEY", "22".repeat(32))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("nao podem ser configurados juntos"),
        "{stderr}"
    );
}

#[test]
fn the_service_directory_with_the_root_key_stops_serve_before_it_listens() {
    // `serve` carrega a autoridade ANTES de abrir qualquer porta; com a chave da raiz no
    // diretorio o processo sai com erro (a raiz nunca entra no processo de servico).
    use std::process::{Command, Stdio};
    let Ok(runtime_url) = std::env::var("TARANTULA_TEST_DATABASE_URL") else {
        common::skip("the runtime database is not configured");
        return;
    };
    let h = hierarchy(1095);
    std::fs::copy(
        h.root_dir.path().join("root.key.enc"),
        h.server_dir.path().join("root.key.enc"),
    )
    .unwrap();
    let scratch = tempfile::tempdir().unwrap();
    operator_server_cert(scratch.path());
    let mut child = Command::new(env!("CARGO_BIN_EXE_tarantula-server"))
        .arg("serve")
        .env("TARANTULA_DATABASE_URL", runtime_url)
        .env("TARANTULA_TOTP_KEY", "42".repeat(32)) // the key of the fixture accounts (common::TOTP_KEY): serve checks it against them
        .env(
            "TARANTULA_PASSWORD_BLOCKLIST_PATH",
            scratch.path().join("blocklist.txt"),
        )
        .env("TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY", "00".repeat(32))
        .env("TARANTULA_ARTIFACT_KEY", "33".repeat(32))
        .env("TARANTULA_ARTIFACT_DIR", scratch.path().join("artifacts"))
        // O diretório padrão (`./data`) depende da ACL do checkout; o teste quer falhar pela chave da raiz.
        .env(
            "TARANTULA_GIT_EXPORT_DIR",
            scratch.path().join("git-export"),
        )
        .env(
            "TARANTULA_AGENT_TLS_CERT",
            scratch.path().join("server.pem"),
        )
        .env("TARANTULA_AGENT_TLS_KEY", scratch.path().join("server.key"))
        .env("TARANTULA_AGENT_BIND", "127.0.0.1:0")
        .env("TARANTULA_ENROLL_BIND", "127.0.0.1:0")
        .env("TARANTULA_PKI_DIR", h.server_dir.path())
        .env("TARANTULA_PKI_KEY", hex(&PKI_KEY))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let out = child.wait_with_output().unwrap();
    assert!(
        status.is_some(),
        "serve ficou de pe com a chave da raiz no diretorio"
    );
    assert!(!status.unwrap().success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("listening"), "{stdout}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("root private key"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn the_resolution_of_a_managed_certificate_says_managed_and_the_grant_mode_cannot_change() {
    let Some(e) = env().await else { return };
    let org = org(&e.db).await;
    let (token, grant_id) = grant(&e.db, &org, Grant::Active).await;
    let (id, key) = (new_agent_id(), new_key());
    let (status, _, body) = send(
        &e.app,
        request(Some(&token), peer(1), enroll_body(&id, &key), &[]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fingerprint = digest(&SHA256, &leaf_of(&json_of(&body))).as_ref().to_vec();
    let mode: String = sqlx::query_scalar(
        "SELECT certificate_pki_mode FROM tarantula.resolve_agent_certificate($1)",
    )
    .bind(&fingerprint)
    .fetch_one(&e.db.runtime)
    .await
    .unwrap();
    assert_eq!(mode, "managed");
    // B2: o modo do grant e imutavel, ate para o dono do schema.
    for target in ["external", "managed"] {
        let mut transaction = as_owner(&e.db).await;
        let error = sqlx::query("UPDATE tarantula.agent_enrollment_grants SET pki_mode = $2 WHERE grant_id = $1 AND pki_mode <> $2")
            .bind(&grant_id)
            .bind(target)
            .execute(&mut *transaction)
            .await;
        match (target, error) {
            ("external", Err(error)) => {
                assert_eq!(
                    error.as_database_error().and_then(|e| e.code()).as_deref(),
                    Some("42501")
                );
            }
            ("managed", Ok(done)) => {
                assert_eq!(done.rows_affected(), 0, "ja e managed: nada a mudar")
            }
            (target, other) => panic!("{target}: {other:?}"),
        }
    }
    let mut transaction = as_owner(&e.db).await;
    let error = sqlx::query("UPDATE tarantula.agent_enrollment_grants SET pki_mode = 'external', status = status WHERE grant_id = $1")
        .bind(&grant_id)
        .execute(&mut *transaction)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
}
