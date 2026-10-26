//! 02-T12: renovacao do certificado, revogacao, reenrollment, `binding_mode` e sessao concorrente
//! contra PostgreSQL descartavel (dono NOSUPERUSER, RLS forcada). O enrollment gerenciado roda pelo
//! roteador real (`POST /agent/v1/enroll`); as rotinas administrativas rodam como `tarantula_runtime`
//! com uma sessao de usuario de verdade (nunca so as GUCs). O caminho gRPC (quadros tipados na sessao
//! aberta) e provado em `Tarantula-AGENT/tests/lifecycle_e2e.rs`.

mod common;
mod pki_support;
mod trilha_a;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use pki_support::*;
use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
    signature::EcdsaKeyPair,
};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tarantula_server::{
    agent_enroll_http::{EnrollLimits, EnrollState, PeerAddr, router},
    agent_lifecycle::{
        LifecycleError, RenewalDenial, RenewalError, RenewingSession, SessionStart, SessionState,
        begin_session, consume_binding_grant, diagnose_session, end_session,
        issue_reenrollment_grant, reconfirm_binding, renew_certificate, revoke_binding,
        revoke_identity,
    },
    pki::{PkiAuthority, PkiMode, hex},
};
use tower::ServiceExt;
use trilha_a::{Ctx, ctx, token_hash as session_hash};

const WINDOW: i64 = 60 * 86_400;

fn sha(bytes: &[u8]) -> Vec<u8> {
    digest(&SHA256, bytes).as_ref().to_vec()
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    SystemRandom::new().fill(&mut bytes).unwrap();
    bytes
}

fn new_token() -> String {
    format!("TARENR_{}", hex(&random_bytes::<32>()))
}

fn generous() -> EnrollLimits {
    EnrollLimits {
        per_address: 100_000,
        global: 100_000,
        window: Duration::from_secs(60),
        max_tracked_addresses: 1000,
    }
}

// ---- laboratorio --------------------------------------------------------------------------------

struct Lab {
    ctx: Ctx,
    _hierarchy: Hierarchy,
    authority: Arc<PkiAuthority>,
    enroll: Router,
}

async fn lab() -> Option<Lab> {
    let ctx = ctx().await?;
    let hierarchy = hierarchy(1095);
    let authority = Arc::new(
        PkiAuthority::load(
            hierarchy.server_dir.path(),
            &PKI_KEY,
            tarantula_server::pki::authority::DEFAULT_LEAF_VALIDITY_SECONDS,
        )
        .unwrap(),
    );
    let enroll = router(
        EnrollState::new(ctx.db.runtime.clone(), Arc::clone(&authority)).with_limits(generous()),
    );
    Some(Lab {
        ctx,
        _hierarchy: hierarchy,
        authority,
        enroll,
    })
}

#[derive(Clone)]
struct Person {
    id: String,
    token: String,
    global: bool,
}

struct Enrolled {
    id: [u8; 16],
    key: EcdsaKeyPair,
    fingerprint: Vec<u8>,
}

impl Lab {
    fn pool(&self) -> &sqlx::PgPool {
        &self.ctx.db.runtime
    }

    async fn person(&self, prefix: &str, global: bool) -> Person {
        let (_, id) = self.ctx.user(prefix, global).await;
        let token = self.ctx.session(&id).await;
        Person { id, token, global }
    }

    /// Organizacao com um administrador (sessao viva) e um leitor.
    async fn org_with_admin(&self) -> (String, Person) {
        let org = self.ctx.org("lifecycle").await;
        let admin = self.person("lifecycle-admin", false).await;
        self.ctx
            .link(&org, &admin.id, "organization_administrator")
            .await;
        (org, admin)
    }

    /// Insere um grant gerenciado direto (como dono do schema).
    async fn grant(&self, org: &str, spec: GrantSpec<'_>) -> String {
        let token = new_token();
        let issuer = self.person("lifecycle-issuer", true).await;
        let mut tx = trilha_a::owner_tx(&self.ctx.db.migration).await;
        sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at,pki_mode,purpose,reenrollment_agent_id,binding_mode) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '30 minutes',$5,$6,$7,$8)")
            .bind(hex(&random_bytes::<16>()))
            .bind(org)
            .bind(sha(token.as_bytes()))
            .bind(&issuer.id)
            .bind(spec.pki_mode)
            .bind(if spec.target.is_some() { "reenrollment" } else { "initial" })
            .bind(spec.target.map(<[u8; 16]>::as_slice))
            .bind(spec.binding_mode)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        token
    }

    async fn post_enroll(
        &self,
        token: &str,
        id: &[u8; 16],
        key: &EcdsaKeyPair,
    ) -> (StatusCode, Value) {
        let body =
            json!({"agent_instance_id": hex(id), "csr_pem": csr_pem(&csr_der(key, "agent:x"))})
                .to_string();
        let mut request = Request::builder()
            .method("POST")
            .uri("/agent/v1/enroll")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(PeerAddr(SocketAddr::from((
                [127, 0, 0, 1],
                50_000,
            )))));
        let response = self.enroll.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Inscreve uma identidade nova (grant inicial gerenciado) em `org`.
    async fn enroll(&self, org: &str, binding_mode: &str) -> Enrolled {
        let token = self
            .grant(
                org,
                GrantSpec {
                    binding_mode,
                    ..GrantSpec::default()
                },
            )
            .await;
        let (id, key) = (random_bytes::<16>(), new_key());
        let (status, body) = self.post_enroll(&token, &id, &key).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let leaf = leaf_of(&body);
        Enrolled {
            id,
            key,
            fingerprint: sha(&leaf),
        }
    }

    /// Reenrolla `agent` com `grant` de reenrollment; devolve o status e o corpo.
    async fn reenroll(
        &self,
        token: &str,
        agent: &Enrolled,
        key: &EcdsaKeyPair,
    ) -> (StatusCode, Value) {
        self.post_enroll(token, &agent.id, key).await
    }

    async fn session(&self, agent: &Enrolled) -> SessionStart {
        begin_session(self.pool(), &agent.fingerprint, PkiMode::Managed)
            .await
            .unwrap()
    }

    /// Epoch de uma sessao nova da folha (precisa ser concedida).
    async fn epoch(&self, fingerprint: &[u8]) -> i64 {
        match begin_session(self.pool(), fingerprint, PkiMode::Managed)
            .await
            .unwrap()
        {
            SessionStart::Granted(session) => session.epoch,
            other => panic!("sessao esperada, veio {other:?}"),
        }
    }

    /// Coloca o `not_after` registrado da folha a `interval` de agora (entra na janela, ou vence).
    async fn set_not_after(&self, fingerprint: &[u8], interval: &str) {
        sqlx::query("UPDATE tarantula.agent_certificates SET not_after = clock_timestamp() + $2::interval WHERE cert_sha256=$1")
            .bind(fingerprint)
            .bind(interval)
            .execute(&self.ctx.db.migration)
            .await
            .unwrap();
    }

    async fn renew(
        &self,
        agent: &Enrolled,
        session_fingerprint: &[u8],
        epoch: i64,
        key: &EcdsaKeyPair,
    ) -> Result<Vec<u8>, RenewalError> {
        renew_certificate(
            self.pool(),
            &self.authority,
            WINDOW,
            &RenewingSession {
                agent_id: &agent.id,
                fingerprint: session_fingerprint,
                epoch,
            },
            &csr_pem(&csr_der(key, "agent:renew")),
            now(),
        )
        .await
        .map(|leaf| leaf_der_of_chain(&leaf.chain_pem))
    }

    async fn cert_row(&self, fingerprint: &[u8]) -> (String, i32, bool, Option<Vec<u8>>) {
        sqlx::query_as(
            "SELECT status, generation, first_used_at IS NOT NULL, renewed_from FROM tarantula.agent_certificates WHERE cert_sha256=$1",
        )
        .bind(fingerprint)
        .fetch_one(&self.ctx.db.migration)
        .await
        .unwrap()
    }

    async fn identity_row(&self, id: &[u8; 16]) -> (String, i64, String, Vec<u8>) {
        sqlx::query_as(
            "SELECT status, session_epoch, binding_mode, certificate_sha256 FROM tarantula.agent_identities WHERE agent_instance_id=$1",
        )
        .bind(id.as_slice())
        .fetch_one(&self.ctx.db.migration)
        .await
        .unwrap()
    }

    async fn binding_status(&self, id: &[u8; 16], org: &str) -> Option<String> {
        sqlx::query_scalar(
            "SELECT status FROM tarantula.agent_organization_bindings WHERE agent_instance_id=$1 AND organization_id=$2",
        )
        .bind(id.as_slice())
        .bind(org)
        .fetch_optional(&self.ctx.db.migration)
        .await
        .unwrap()
    }

    async fn audit(&self, org: &str) -> Vec<String> {
        let mut tx = trilha_a::owner_tx(&self.ctx.db.migration).await;
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT action FROM tarantula.audit_events WHERE organization_id=$1 AND action LIKE 'agent.%' ORDER BY occurred_at, action",
        )
        .bind(org)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        rows.into_iter().map(|row| row.0).collect()
    }

    /// Transacao do runtime no contexto de uma pessoa de verdade (sessao viva) e de uma organizacao.
    async fn as_person(&self, person: &Person, org: &str) -> Transaction<'static, Postgres> {
        let mut tx = self.pool().begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator',$2,true), set_config('tarantula.session_token_hash',$3,true), set_config('tarantula.organization_id',$4,true)")
            .bind(&person.id)
            .bind(if person.global { "true" } else { "false" })
            .bind(hex(&session_hash(&person.token)))
            .bind(org)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx
    }

    /// Tenta gravar um evento da organizacao como o AGENT; `true` se o banco aceitou (vinculo e sessao).
    async fn event_accepted(&self, id: &[u8; 16], epoch: i64, org: &str) -> bool {
        sqlx::query("SELECT tarantula.lock_agent_event($1,$2,$3,1,$4,$5,$6,1)")
            .bind(id.as_slice())
            .bind(epoch)
            .bind(org)
            .bind(random_bytes::<16>().as_slice())
            .bind(random_bytes::<32>().as_slice())
            .bind(random_bytes::<16>().as_slice())
            .execute(self.pool())
            .await
            .is_ok()
    }
}

struct GrantSpec<'a> {
    pki_mode: &'a str,
    binding_mode: &'a str,
    target: Option<&'a [u8; 16]>,
}

impl Default for GrantSpec<'_> {
    fn default() -> Self {
        Self {
            pki_mode: "managed",
            binding_mode: "exclusive",
            target: None,
        }
    }
}

/// Primeira folha do `certificate_chain_pem` (DER).
fn leaf_of(body: &Value) -> Vec<u8> {
    leaf_der_of_chain(body["certificate_chain_pem"].as_str().unwrap())
}

fn leaf_der_of_chain(chain: &str) -> Vec<u8> {
    let first = &chain
        [..chain.find("-----END CERTIFICATE-----").unwrap() + "-----END CERTIFICATE-----".len()];
    tarantula_server::pki::pem_decode("CERTIFICATE", first).unwrap()
}

// ---- renovacao ----------------------------------------------------------------------------------

#[tokio::test]
async fn a_renewed_leaf_replaces_the_old_one_only_when_it_is_first_used() {
    let Some(lab) = lab().await else { return };
    let (org, _) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;
    lab.set_not_after(&agent.fingerprint, "30 days").await;
    let epoch = lab.epoch(&agent.fingerprint).await;

    let key2 = new_key();
    let leaf2 = lab
        .renew(&agent, &agent.fingerprint, epoch, &key2)
        .await
        .unwrap();
    lab.authority.verify_leaf(&leaf2, now()).unwrap();
    let fp2 = sha(&leaf2);
    assert_eq!(
        lab.cert_row(&fp2).await,
        (
            "active".to_owned(),
            2,
            false,
            Some(agent.fingerprint.clone())
        ),
        "a folha nova nasce ativa e sem uso, filha da que pediu"
    );

    // Ate a nova ser usada, a antiga segue autenticando (o agente ainda a esta instalando).
    assert!(matches!(
        lab.session(&agent).await,
        SessionStart::Granted(_)
    ));
    assert_eq!(lab.cert_row(&agent.fingerprint).await.0, "active");

    // Primeiro uso da nova: as anteriores viram `superseded`, o epoch anda, a coluna antiga acompanha.
    let before = lab.identity_row(&agent.id).await;
    let SessionStart::Granted(session) = begin_session(lab.pool(), &fp2, PkiMode::Managed)
        .await
        .unwrap()
    else {
        panic!("a folha nova autentica");
    };
    assert!(session.epoch > before.1, "o epoch anda");
    assert!(lab.cert_row(&fp2).await.2, "marcada como usada");
    assert_eq!(lab.cert_row(&agent.fingerprint).await.0, "superseded");
    assert_eq!(lab.identity_row(&agent.id).await.3, fp2);

    // A antiga nao autentica mais e e tratada como suspeita de clonagem (auditada UMA vez por hora).
    for _ in 0..3 {
        assert_eq!(
            lab.session(&agent).await,
            SessionStart::Refused(SessionState::CertificateSuperseded)
        );
    }
    let audit = lab.audit(&org).await;
    for action in ["agent.certificate_renewed", "agent.certificate_superseded"] {
        assert_eq!(
            audit.iter().filter(|a| *a == action).count(),
            1,
            "{action}: {audit:?}"
        );
    }
    assert_eq!(
        audit
            .iter()
            .filter(|a| *a == "agent.clone_suspected")
            .count(),
        1,
        "tres tentativas, uma auditoria: {audit:?}"
    );
}

#[tokio::test]
async fn renewal_is_refused_outside_its_conditions() {
    let Some(lab) = lab().await else { return };
    let (org, _) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;

    // Janela fechada: ainda restam ~180 dias.
    let epoch = lab.epoch(&agent.fingerprint).await;
    assert_eq!(
        lab.renew(&agent, &agent.fingerprint, epoch, &new_key())
            .await
            .unwrap_err(),
        RenewalError::Denied(RenewalDenial::WindowNotOpen)
    );
    lab.set_not_after(&agent.fingerprint, "59 days").await;

    // A chave da propria sessao nao e chave nova.
    let epoch = lab.epoch(&agent.fingerprint).await;
    assert_eq!(
        lab.renew(&agent, &agent.fingerprint, epoch, &agent.key)
            .await
            .unwrap_err(),
        RenewalError::Denied(RenewalDenial::KeyReused)
    );
    // Nem a chave ja emitida a outra identidade.
    let other = lab.enroll(&org, "exclusive").await;
    assert_eq!(
        lab.renew(&agent, &agent.fingerprint, epoch, &other.key)
            .await
            .unwrap_err(),
        RenewalError::Denied(RenewalDenial::KeyReused)
    );

    // Sessao que nao e a ultima da identidade (outra sessao tomou o epoch).
    let stale = epoch;
    let _newer = lab.epoch(&agent.fingerprint).await;
    assert_eq!(
        lab.renew(&agent, &agent.fingerprint, stale, &new_key())
            .await
            .unwrap_err(),
        RenewalError::Denied(RenewalDenial::SessionNotCurrent)
    );

    // CSR ilegivel, grande demais e de outra curva.
    let epoch = lab.epoch(&agent.fingerprint).await;
    for csr in [
        "not a csr".to_owned(),
        format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            "A".repeat(9_000)
        ),
    ] {
        assert_eq!(
            renew_certificate(
                lab.pool(),
                &lab.authority,
                WINDOW,
                &RenewingSession {
                    agent_id: &agent.id,
                    fingerprint: &agent.fingerprint,
                    epoch,
                },
                &csr,
                now()
            )
            .await
            .err(),
            Some(RenewalError::Denied(RenewalDenial::Malformed))
        );
    }
    // Nada disso criou folha: so a original existe.
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_certificates WHERE agent_instance_id=$1",
    )
    .bind(agent.id.as_slice())
    .fetch_one(&lab.ctx.db.migration)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn an_expired_or_revoked_identity_never_renews() {
    let Some(lab) = lab().await else { return };
    let (org, admin) = lab.org_with_admin().await;

    // Vencida: nao renova; a sessao sequer abre e o motivo e tipado.
    let expired = lab.enroll(&org, "exclusive").await;
    lab.set_not_after(&expired.fingerprint, "59 days").await;
    let epoch = lab.epoch(&expired.fingerprint).await;
    lab.set_not_after(&expired.fingerprint, "-1 second").await;
    assert_eq!(
        lab.renew(&expired, &expired.fingerprint, epoch, &new_key())
            .await
            .unwrap_err(),
        RenewalError::Denied(RenewalDenial::CertificateExpired)
    );
    assert_eq!(
        lab.session(&expired).await,
        SessionStart::Refused(SessionState::CertificateExpired)
    );

    // Identidade revogada: a sessao aberta antes nao renova mais e nenhuma sessao nova abre.
    let revoked = lab.enroll(&org, "exclusive").await;
    lab.set_not_after(&revoked.fingerprint, "59 days").await;
    let epoch = lab.epoch(&revoked.fingerprint).await;
    let mut tx = lab.as_person(&admin, &org).await;
    assert_eq!(revoke_identity(&mut tx, &org, &revoked.id).await, Ok(true));
    tx.commit().await.unwrap();
    assert_eq!(
        lab.renew(&revoked, &revoked.fingerprint, epoch, &new_key())
            .await
            .unwrap_err(),
        RenewalError::Denied(RenewalDenial::SessionNotCurrent)
    );
    assert_eq!(
        lab.session(&revoked).await,
        SessionStart::Refused(SessionState::IdentityRevoked)
    );

    // Defesa em profundidade: mesmo sem o epoch andar, identidade ou folha revogadas nao renovam.
    for statement in [
        "UPDATE tarantula.agent_identities SET status='revoked', revoked_at=clock_timestamp() WHERE agent_instance_id=$1",
        "UPDATE tarantula.agent_certificates SET status='revoked', revoked_at=clock_timestamp() WHERE agent_instance_id=$1",
    ] {
        let agent = lab.enroll(&org, "exclusive").await;
        lab.set_not_after(&agent.fingerprint, "59 days").await;
        let epoch = lab.epoch(&agent.fingerprint).await;
        sqlx::query(statement)
            .bind(agent.id.as_slice())
            .execute(&lab.ctx.db.migration)
            .await
            .unwrap();
        assert_eq!(
            lab.renew(&agent, &agent.fingerprint, epoch, &new_key())
                .await
                .unwrap_err(),
            RenewalError::Denied(RenewalDenial::SessionNotCurrent),
            "{statement}"
        );
    }
}

#[tokio::test]
async fn a_lost_renewal_response_returns_the_same_leaf_and_only_for_the_same_key() {
    let Some(lab) = lab().await else { return };
    let (org, _) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;
    lab.set_not_after(&agent.fingerprint, "30 days").await;
    let epoch = lab.epoch(&agent.fingerprint).await;
    let key2 = new_key();
    let first = lab
        .renew(&agent, &agent.fingerprint, epoch, &key2)
        .await
        .unwrap();
    let again = lab
        .renew(&agent, &agent.fingerprint, epoch, &key2)
        .await
        .unwrap();
    assert_eq!(first, again, "mesma folha, sem reassinar");
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_certificates WHERE agent_instance_id=$1",
    )
    .bind(agent.id.as_slice())
    .fetch_one(&lab.ctx.db.migration)
    .await
    .unwrap();
    assert_eq!(count, 2, "o retry nao cria folha");
    // Outra chave com a nova ainda sem uso: a sessao nao e a da folha mais recente.
    assert_eq!(
        lab.renew(&agent, &agent.fingerprint, epoch, &new_key())
            .await
            .unwrap_err(),
        RenewalError::Denied(RenewalDenial::NotLatest)
    );
    // Depois do primeiro uso da nova a chave dela nao se repete (replay de pedido antigo).
    let fp2 = sha(&first);
    let epoch2 = lab.epoch(&fp2).await;
    assert_eq!(
        lab.renew(&agent, &fp2, epoch2, &key2).await.unwrap_err(),
        RenewalError::Denied(RenewalDenial::KeyReused)
    );
}

#[tokio::test]
async fn two_renewals_racing_have_one_winner_or_one_leaf() {
    let Some(lab) = lab().await else { return };
    let (org, _) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;
    lab.set_not_after(&agent.fingerprint, "30 days").await;
    let epoch = lab.epoch(&agent.fingerprint).await;

    // Chaves diferentes: exatamente uma vence.
    let (a, b) = (new_key(), new_key());
    let (left, right) = tokio::join!(
        lab.renew(&agent, &agent.fingerprint, epoch, &a),
        lab.renew(&agent, &agent.fingerprint, epoch, &b)
    );
    let outcomes = [left, right];
    assert_eq!(
        outcomes.iter().filter(|o| o.is_ok()).count(),
        1,
        "{outcomes:?}"
    );
    assert!(outcomes.contains(&Err(RenewalError::Denied(RenewalDenial::NotLatest))));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_certificates WHERE agent_instance_id=$1",
    )
    .bind(agent.id.as_slice())
    .fetch_one(&lab.ctx.db.migration)
    .await
    .unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
async fn the_renewed_leaf_cannot_outlive_the_policy_or_the_intermediate() {
    let Some(lab) = lab().await else { return };
    let (org, _) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;
    lab.set_not_after(&agent.fingerprint, "30 days").await;
    let epoch = lab.epoch(&agent.fingerprint).await;
    let leaf = lab
        .renew(&agent, &agent.fingerprint, epoch, &new_key())
        .await
        .unwrap();
    let parsed = tarantula_server::pki::cert::parse(&leaf).unwrap();
    assert!(
        parsed.not_after <= now() + 180 * 86_400 + 5,
        "no maximo a validade da politica"
    );
    assert!(parsed.not_after > now() + 179 * 86_400);

    // O banco recusa por conta propria uma folha mais longa que o teto de 398 dias ou datada no futuro.
    let agent = lab.enroll(&org, "exclusive").await;
    lab.set_not_after(&agent.fingerprint, "30 days").await;
    let epoch = lab.epoch(&agent.fingerprint).await;
    let spki = random_bytes::<32>();
    let der = random_bytes::<64>();
    for (not_before, not_after) in [
        (now(), now() + 399 * 86_400),
        (now() + 3_600, now() + 10 * 86_400),
    ] {
        let outcome: String = sqlx::query_scalar("SELECT renewal_outcome FROM tarantula.renew_agent_certificate($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(&agent.fingerprint)
            .bind(epoch)
            .bind(spki.as_slice())
            .bind(der.as_slice())
            .bind(random_bytes::<32>().as_slice())
            .bind(random_bytes::<16>().as_slice())
            .bind(not_before)
            .bind(not_after)
            .bind(WINDOW)
            .fetch_one(lab.pool())
            .await
            .unwrap();
        assert_eq!(outcome, "invalid_validity");
    }
}

// ---- sessao concorrente (DEC-124) ---------------------------------------------------------------

#[tokio::test]
async fn a_new_session_replaces_the_previous_one_with_an_audit_and_never_two_are_active() {
    let Some(lab) = lab().await else { return };
    let (org, _) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;

    let old = lab.epoch(&agent.fingerprint).await;
    let new = lab.epoch(&agent.fingerprint).await;
    assert!(new > old);
    let audit = lab.audit(&org).await;
    assert_eq!(
        audit
            .iter()
            .filter(|a| *a == "agent.session_replaced")
            .count(),
        1,
        "so a segunda sessao substituiu alguma: {audit:?}"
    );

    // A velha cai no proximo quadro (heartbeat e evento); so a nova segue valendo.
    let refresh = |epoch: i64| {
        let pool = lab.pool().clone();
        let id = agent.id;
        async move {
            sqlx::query_scalar::<_, bool>("SELECT tarantula.refresh_agent_session($1,$2)")
                .bind(id.as_slice())
                .bind(epoch)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    assert!(!refresh(old).await);
    assert!(refresh(new).await);
    assert!(!lab.event_accepted(&agent.id, old, &org).await);
    assert!(lab.event_accepted(&agent.id, new, &org).await);
    assert_eq!(
        diagnose_session(lab.pool(), &agent.id, &agent.fingerprint, old).await,
        Some(SessionState::SessionReplaced)
    );
    assert_eq!(
        diagnose_session(lab.pool(), &agent.id, &agent.fingerprint, new).await,
        Some(SessionState::Current)
    );

    // Sessao encerrada de verdade: a proxima nao conta como substituicao.
    end_session(lab.pool(), &agent.id, new).await;
    let _third = lab.epoch(&agent.fingerprint).await;
    let audit = lab.audit(&org).await;
    assert_eq!(
        audit
            .iter()
            .filter(|a| *a == "agent.session_replaced")
            .count(),
        1,
        "{audit:?}"
    );
}

// ---- revogacao ----------------------------------------------------------------------------------

/// Duas organizacoes, cada uma com seu administrador, e um AGENT compartilhado entre elas.
struct Shared {
    org_a: String,
    admin_a: Person,
    org_b: String,
    admin_b: Person,
    agent: Enrolled,
}

async fn shared_agent(lab: &Lab) -> Shared {
    let (org_a, admin_a) = lab.org_with_admin().await;
    let (org_b, admin_b) = lab.org_with_admin().await;
    let agent = lab.enroll(&org_a, "shared").await;
    let token = lab
        .grant(
            &org_b,
            GrantSpec {
                binding_mode: "shared",
                ..GrantSpec::default()
            },
        )
        .await;
    assert!(
        consume_binding_grant(
            lab.pool(),
            &sha(token.as_bytes()),
            &agent.id,
            &agent.fingerprint,
            &org_b
        )
        .await
        .unwrap(),
        "o grant compartilhado acrescenta o vinculo"
    );
    Shared {
        org_a,
        admin_a,
        org_b,
        admin_b,
        agent,
    }
}

#[tokio::test]
async fn revoking_a_binding_stops_that_organization_at_the_next_event_and_keeps_the_rest() {
    let Some(lab) = lab().await else { return };
    let shared = shared_agent(&lab).await;
    let (id, epoch) = (shared.agent.id, lab.epoch(&shared.agent.fingerprint).await);
    assert!(lab.event_accepted(&id, epoch, &shared.org_a).await);
    assert!(lab.event_accepted(&id, epoch, &shared.org_b).await);

    // Quem nao e administrador da organizacao nao revoga o vinculo dela.
    let operator = lab.person("lifecycle-operator", false).await;
    lab.ctx.link(&shared.org_a, &operator.id, "operator").await;
    let mut tx = lab.as_person(&operator, &shared.org_a).await;
    assert_eq!(
        revoke_binding(&mut tx, &shared.org_a, &id).await,
        Err(LifecycleError::Denied)
    );
    tx.rollback().await.unwrap();
    // Nem o administrador de OUTRA organizacao, mesmo apontando o contexto para a primeira.
    let mut tx = lab.as_person(&shared.admin_b, &shared.org_a).await;
    assert_eq!(
        revoke_binding(&mut tx, &shared.org_a, &id).await,
        Err(LifecycleError::Denied)
    );
    tx.rollback().await.unwrap();
    assert_eq!(
        lab.binding_status(&id, &shared.org_a).await.as_deref(),
        Some("active")
    );

    let mut tx = lab.as_person(&shared.admin_a, &shared.org_a).await;
    assert_eq!(revoke_binding(&mut tx, &shared.org_a, &id).await, Ok(true));
    tx.commit().await.unwrap();
    let mut tx = lab.as_person(&shared.admin_a, &shared.org_a).await;
    assert_eq!(
        revoke_binding(&mut tx, &shared.org_a, &id).await,
        Ok(false),
        "ja revogado"
    );
    tx.rollback().await.unwrap();
    // Reconfirmar e so para vinculo suspenso: um revogado nao volta.
    let mut tx = lab.as_person(&shared.admin_a, &shared.org_a).await;
    assert_eq!(
        reconfirm_binding(&mut tx, &shared.org_a, &id).await,
        Ok(false)
    );
    tx.rollback().await.unwrap();
    assert_eq!(
        lab.binding_status(&id, &shared.org_a).await.as_deref(),
        Some("revoked")
    );

    // Efeito no proximo quadro: a organizacao revogada e recusada com a MESMA sessao; a outra segue.
    assert!(!lab.event_accepted(&id, epoch, &shared.org_a).await);
    assert!(lab.event_accepted(&id, epoch, &shared.org_b).await);
    assert_eq!(lab.identity_row(&id).await.0, "active");
    assert_eq!(lab.cert_row(&shared.agent.fingerprint).await.0, "active");
    assert!(
        lab.audit(&shared.org_a)
            .await
            .contains(&"agent.binding_revoked".to_owned())
    );

    // Uma organizacao sem vinculo com o AGENT nao o enxerga (nao e erro de permissao: nao existe).
    let (stranger_org, stranger) = lab.org_with_admin().await;
    let mut tx = lab.as_person(&stranger, &stranger_org).await;
    assert_eq!(revoke_binding(&mut tx, &stranger_org, &id).await, Ok(false));
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn revoking_an_identity_with_several_bindings_takes_a_global_administrator() {
    let Some(lab) = lab().await else { return };
    let shared = shared_agent(&lab).await;
    let (id, fp) = (shared.agent.id, shared.agent.fingerprint.clone());
    lab.epoch(&fp).await;

    // O administrador de UMA das organizacoes nao revoga a identidade compartilhada.
    let mut tx = lab.as_person(&shared.admin_a, &shared.org_a).await;
    assert_eq!(
        revoke_identity(&mut tx, &shared.org_a, &id).await,
        Err(LifecycleError::Denied)
    );
    tx.rollback().await.unwrap();
    assert_eq!(lab.identity_row(&id).await.0, "active");
    assert!(matches!(
        lab.session(&shared.agent).await,
        SessionStart::Granted(_)
    ));

    // Uma sessao forjada (GUCs de um usuario, token de outro) tambem nao.
    let impostor = Person {
        token: shared.admin_b.token.clone(),
        ..shared.admin_a.clone()
    };
    let mut tx = lab.as_person(&impostor, &shared.org_a).await;
    assert_eq!(
        revoke_identity(&mut tx, &shared.org_a, &id).await,
        Err(LifecycleError::Denied)
    );
    tx.rollback().await.unwrap();

    let global = lab.person("lifecycle-global", true).await;
    let epoch = lab.identity_row(&id).await.1;
    let mut tx = lab.as_person(&global, &shared.org_a).await;
    assert_eq!(revoke_identity(&mut tx, &shared.org_a, &id).await, Ok(true));
    tx.commit().await.unwrap();

    let (status, after_epoch, _, _) = lab.identity_row(&id).await;
    assert_eq!(status, "revoked");
    assert!(
        after_epoch > epoch,
        "sessoes abertas caem no proximo quadro"
    );
    assert_eq!(lab.cert_row(&fp).await.0, "revoked");
    for org in [&shared.org_a, &shared.org_b] {
        assert_eq!(
            lab.binding_status(&id, org).await.as_deref(),
            Some("revoked")
        );
        assert!(
            lab.audit(org)
                .await
                .contains(&"agent.identity_revoked".to_owned())
        );
    }
    assert_eq!(
        lab.session(&shared.agent).await,
        SessionStart::Refused(SessionState::IdentityRevoked)
    );
    assert!(!lab.event_accepted(&id, epoch, &shared.org_a).await);
}

#[tokio::test]
async fn an_organization_administrator_revokes_the_identity_that_belongs_only_to_them() {
    let Some(lab) = lab().await else { return };
    let (org, admin) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;
    let mut tx = lab.as_person(&admin, &org).await;
    assert_eq!(revoke_identity(&mut tx, &org, &agent.id).await, Ok(true));
    tx.commit().await.unwrap();
    assert_eq!(lab.identity_row(&agent.id).await.0, "revoked");
    assert_eq!(lab.cert_row(&agent.fingerprint).await.0, "revoked");
}

// ---- reenrollment -------------------------------------------------------------------------------

#[tokio::test]
async fn reenrollment_grants_follow_the_ownership_rules() {
    let Some(lab) = lab().await else { return };
    let (org, admin) = lab.org_with_admin().await;
    let exclusive = lab.enroll(&org, "exclusive").await;
    let hash = sha(b"request-1");

    let mut tx = lab.as_person(&admin, &org).await;
    let issued = issue_reenrollment_grant(
        &mut tx,
        &org,
        &exclusive.id,
        600,
        "reenroll-key-1",
        &hash,
        PkiMode::Managed,
    )
    .await
    .unwrap()
    .expect("o administrador da unica organizacao emite");
    tx.commit().await.unwrap();
    assert!(issued.created);
    let token = issued.token.as_ref().expect("o segredo sai uma vez");
    assert!(token.starts_with("TARENR_") && token.len() == 71);
    let row: (String, String, Option<Vec<u8>>, String) = sqlx::query_as(
        "SELECT purpose, pki_mode, reenrollment_agent_id, status FROM tarantula.agent_enrollment_grants WHERE grant_id=$1",
    )
    .bind(&issued.grant_id)
    .fetch_one(&lab.ctx.db.migration)
    .await
    .unwrap();
    assert_eq!(
        row,
        (
            "reenrollment".into(),
            "managed".into(),
            Some(exclusive.id.to_vec()),
            "issued".into()
        )
    );

    // Repeticao idempotente: mesmo grant, sem segredo; outro corpo com a mesma chave: conflito.
    let mut tx = lab.as_person(&admin, &org).await;
    let replay = issue_reenrollment_grant(
        &mut tx,
        &org,
        &exclusive.id,
        600,
        "reenroll-key-1",
        &hash,
        PkiMode::Managed,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!replay.created && replay.token.is_none() && replay.grant_id == issued.grant_id);
    let conflict = issue_reenrollment_grant(
        &mut tx,
        &org,
        &exclusive.id,
        600,
        "reenroll-key-1",
        &sha(b"other"),
        PkiMode::Managed,
    )
    .await
    .unwrap();
    assert!(conflict.is_none());
    tx.rollback().await.unwrap();

    // Administrador de organizacao sem vinculo com o AGENT e leitor: negados.
    let (other_org, other_admin) = lab.org_with_admin().await;
    let mut tx = lab.as_person(&other_admin, &other_org).await;
    assert!(matches!(
        issue_reenrollment_grant(
            &mut tx,
            &other_org,
            &exclusive.id,
            600,
            "reenroll-key-2",
            &hash,
            PkiMode::Managed
        )
        .await,
        Err(LifecycleError::Denied)
    ));
    tx.rollback().await.unwrap();
    let reader = lab.person("lifecycle-reader", false).await;
    lab.ctx.link(&org, &reader.id, "reader").await;
    let mut tx = lab.as_person(&reader, &org).await;
    assert!(matches!(
        issue_reenrollment_grant(
            &mut tx,
            &org,
            &exclusive.id,
            600,
            "reenroll-key-3",
            &hash,
            PkiMode::Managed
        )
        .await,
        Err(LifecycleError::Denied)
    ));
    tx.rollback().await.unwrap();

    // Identidade COMPARTILHADA: o administrador de uma organizacao nao reenrolla (§8); o global sim.
    let shared = shared_agent(&lab).await;
    let mut tx = lab.as_person(&shared.admin_a, &shared.org_a).await;
    assert!(matches!(
        issue_reenrollment_grant(
            &mut tx,
            &shared.org_a,
            &shared.agent.id,
            600,
            "reenroll-key-4",
            &hash,
            PkiMode::Managed
        )
        .await,
        Err(LifecycleError::Denied)
    ));
    tx.rollback().await.unwrap();
    let global = lab.person("lifecycle-global", true).await;
    let mut tx = lab.as_person(&global, &shared.org_a).await;
    assert!(
        issue_reenrollment_grant(
            &mut tx,
            &shared.org_a,
            &shared.agent.id,
            600,
            "reenroll-key-5",
            &hash,
            PkiMode::Managed
        )
        .await
        .unwrap()
        .is_some()
    );
    tx.commit().await.unwrap();

    // Identidade revogada nao ressuscita.
    let mut tx = lab.as_person(&admin, &org).await;
    assert_eq!(
        revoke_identity(&mut tx, &org, &exclusive.id).await,
        Ok(true)
    );
    tx.commit().await.unwrap();
    let mut tx = lab.as_person(&admin, &org).await;
    assert!(matches!(
        issue_reenrollment_grant(
            &mut tx,
            &org,
            &exclusive.id,
            600,
            "reenroll-key-6",
            &hash,
            PkiMode::Managed
        )
        .await,
        Err(LifecycleError::Denied)
    ));
    tx.rollback().await.unwrap();
}

async fn issue_for(lab: &Lab, person: &Person, org: &str, agent: &Enrolled, key: &str) -> String {
    let mut tx = lab.as_person(person, org).await;
    let grant = issue_reenrollment_grant(
        &mut tx,
        org,
        &agent.id,
        600,
        key,
        &sha(key.as_bytes()),
        PkiMode::Managed,
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();
    grant.token.expect("segredo").to_string()
}

#[tokio::test]
async fn an_expired_agent_reenrolls_keeping_its_id_and_every_old_certificate_stops_working() {
    let Some(lab) = lab().await else { return };
    let (org, admin) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;
    let created_before: String = sqlx::query_scalar(
        "SELECT created_at::text FROM tarantula.agent_identities WHERE agent_instance_id=$1",
    )
    .bind(agent.id.as_slice())
    .fetch_one(&lab.ctx.db.migration)
    .await
    .unwrap();
    lab.set_not_after(&agent.fingerprint, "-1 second").await;
    assert_eq!(
        lab.session(&agent).await,
        SessionStart::Refused(SessionState::CertificateExpired)
    );

    let token = issue_for(&lab, &admin, &org, &agent, "reenroll-expired").await;
    let key2 = new_key();
    let (status, body) = lab.reenroll(&token, &agent, &key2).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["agent_instance_id"], hex(&agent.id), "o ID e o mesmo");
    let leaf2 = leaf_of(&body);
    let fp2 = sha(&leaf2);
    lab.authority.verify_leaf(&leaf2, now()).unwrap();

    let (state, _, mode, current) = lab.identity_row(&agent.id).await;
    assert_eq!(
        (state.as_str(), mode.as_str(), current),
        ("active", "exclusive", fp2.clone())
    );
    let created_after: String = sqlx::query_scalar(
        "SELECT created_at::text FROM tarantula.agent_identities WHERE agent_instance_id=$1",
    )
    .bind(agent.id.as_slice())
    .fetch_one(&lab.ctx.db.migration)
    .await
    .unwrap();
    assert_eq!(
        created_before, created_after,
        "a mesma identidade, nao outra"
    );
    assert_eq!(lab.cert_row(&agent.fingerprint).await.0, "revoked");
    assert_eq!(lab.cert_row(&fp2).await.0, "active");
    assert_eq!(lab.cert_row(&fp2).await.1, 2);
    assert_eq!(
        lab.binding_status(&agent.id, &org).await.as_deref(),
        Some("active")
    );
    assert!(matches!(
        begin_session(lab.pool(), &fp2, PkiMode::Managed)
            .await
            .unwrap(),
        SessionStart::Granted(_)
    ));
    assert_eq!(
        lab.session(&agent).await,
        SessionStart::Refused(SessionState::CertificateRevoked)
    );

    // Resposta perdida: o mesmo token com a MESMA chave devolve a mesma folha; outra chave, 401.
    let (status, again) = lab.reenroll(&token, &agent, &key2).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(leaf_of(&again), leaf2);
    let (status, _) = lab.reenroll(&token, &agent, &new_key()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // O grant e o dessa identidade: com outro ID, 401 uniforme e nada muda.
    let other = lab.enroll(&org, "exclusive").await;
    let token2 = issue_for(&lab, &admin, &org, &agent, "reenroll-target").await;
    let (status, _) = lab.reenroll(&token2, &other, &new_key()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(lab.cert_row(&other.fingerprint).await.0, "active");
    let audit = lab.audit(&org).await;
    for action in ["agent.reenrolled", "agent.certificate_issued"] {
        assert!(audit.contains(&action.to_owned()), "{action}: {audit:?}");
    }
    // Uma chave que ja certificou outra identidade nao serve de chave nova.
    let token3 = issue_for(&lab, &admin, &org, &agent, "reenroll-reuse").await;
    let (status, _) = lab.reenroll(&token3, &agent, &other.key).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn reenrolling_a_shared_identity_suspends_the_other_organizations_until_they_reconfirm() {
    let Some(lab) = lab().await else { return };
    let shared = shared_agent(&lab).await;
    let global = lab.person("lifecycle-global", true).await;
    let token = issue_for(
        &lab,
        &global,
        &shared.org_a,
        &shared.agent,
        "reenroll-shared",
    )
    .await;
    let (status, body) = lab.reenroll(&token, &shared.agent, &new_key()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let fp2 = sha(&leaf_of(&body));

    let id = shared.agent.id;
    assert_eq!(
        lab.binding_status(&id, &shared.org_a).await.as_deref(),
        Some("active")
    );
    assert_eq!(
        lab.binding_status(&id, &shared.org_b).await.as_deref(),
        Some("suspended")
    );
    let epoch = lab.epoch(&fp2).await;
    assert!(lab.event_accepted(&id, epoch, &shared.org_a).await);
    assert!(
        !lab.event_accepted(&id, epoch, &shared.org_b).await,
        "suspenso ate reconfirmar"
    );
    assert!(
        lab.audit(&shared.org_b)
            .await
            .contains(&"agent.binding_suspended".to_owned())
    );

    // Reconfirmar e do administrador DAQUELA organizacao.
    let operator = lab.person("lifecycle-operator", false).await;
    lab.ctx.link(&shared.org_b, &operator.id, "operator").await;
    let mut tx = lab.as_person(&operator, &shared.org_b).await;
    assert_eq!(
        reconfirm_binding(&mut tx, &shared.org_b, &id).await,
        Err(LifecycleError::Denied)
    );
    tx.rollback().await.unwrap();
    let mut tx = lab.as_person(&shared.admin_a, &shared.org_b).await;
    assert_eq!(
        reconfirm_binding(&mut tx, &shared.org_b, &id).await,
        Err(LifecycleError::Denied)
    );
    tx.rollback().await.unwrap();
    assert_eq!(
        lab.binding_status(&id, &shared.org_b).await.as_deref(),
        Some("suspended")
    );
    let mut tx = lab.as_person(&shared.admin_b, &shared.org_b).await;
    assert_eq!(
        reconfirm_binding(&mut tx, &shared.org_b, &id).await,
        Ok(true)
    );
    tx.commit().await.unwrap();
    let mut tx = lab.as_person(&shared.admin_b, &shared.org_b).await;
    assert_eq!(
        reconfirm_binding(&mut tx, &shared.org_b, &id).await,
        Ok(false)
    );
    tx.rollback().await.unwrap();
    assert!(lab.event_accepted(&id, epoch, &shared.org_b).await);
    assert!(
        lab.audit(&shared.org_b)
            .await
            .contains(&"agent.binding_reconfirmed".to_owned())
    );
}

// ---- binding_mode -------------------------------------------------------------------------------

#[tokio::test]
async fn the_first_grant_fixes_the_binding_mode_and_an_exclusive_identity_refuses_a_second_binding()
{
    let Some(lab) = lab().await else { return };
    let (org_a, _) = lab.org_with_admin().await;
    let (org_b, _) = lab.org_with_admin().await;

    // Padrao exclusivo: nenhum grant de outra organizacao, nem um declarado compartilhado, acrescenta vinculo.
    let exclusive = lab.enroll(&org_a, "exclusive").await;
    assert_eq!(lab.identity_row(&exclusive.id).await.2, "exclusive");
    for mode in ["shared", "exclusive"] {
        let token = lab
            .grant(
                &org_b,
                GrantSpec {
                    binding_mode: mode,
                    ..GrantSpec::default()
                },
            )
            .await;
        assert!(
            !consume_binding_grant(
                lab.pool(),
                &sha(token.as_bytes()),
                &exclusive.id,
                &exclusive.fingerprint,
                &org_b
            )
            .await
            .unwrap(),
            "grant {mode} em identidade exclusiva"
        );
    }
    assert_eq!(lab.binding_status(&exclusive.id, &org_b).await, None);

    // Identidade compartilhada: o grant tambem precisa declarar `shared`; o modo nao muda.
    let shared = lab.enroll(&org_a, "shared").await;
    assert_eq!(lab.identity_row(&shared.id).await.2, "shared");
    let exclusive_grant = lab.grant(&org_b, GrantSpec::default()).await;
    assert!(
        !consume_binding_grant(
            lab.pool(),
            &sha(exclusive_grant.as_bytes()),
            &shared.id,
            &shared.fingerprint,
            &org_b
        )
        .await
        .unwrap()
    );
    let token = lab
        .grant(
            &org_b,
            GrantSpec {
                binding_mode: "shared",
                ..GrantSpec::default()
            },
        )
        .await;
    let hash = sha(token.as_bytes());
    // Certificado de OUTRA identidade com o ID desta: negado.
    assert!(
        !consume_binding_grant(
            lab.pool(),
            &hash,
            &shared.id,
            &exclusive.fingerprint,
            &org_b
        )
        .await
        .unwrap()
    );
    assert!(
        consume_binding_grant(lab.pool(), &hash, &shared.id, &shared.fingerprint, &org_b)
            .await
            .unwrap()
    );
    assert_eq!(
        lab.binding_status(&shared.id, &org_b).await.as_deref(),
        Some("active")
    );
    assert_eq!(lab.identity_row(&shared.id).await.2, "shared");
    // Resposta perdida: a repeticao da mesma identidade/certificado/organizacao recupera o vinculo.
    assert!(
        consume_binding_grant(lab.pool(), &hash, &shared.id, &shared.fingerprint, &org_b)
            .await
            .unwrap()
    );

    // Grant de outro modo de PKI ou de reenrollment nao serve; vinculo revogado nao volta por grant novo.
    let (org_c, _) = lab.org_with_admin().await;
    let external = lab
        .grant(
            &org_c,
            GrantSpec {
                pki_mode: "external",
                binding_mode: "shared",
                ..GrantSpec::default()
            },
        )
        .await;
    assert!(
        !consume_binding_grant(
            lab.pool(),
            &sha(external.as_bytes()),
            &shared.id,
            &shared.fingerprint,
            &org_c
        )
        .await
        .unwrap()
    );
    let reenrollment = lab
        .grant(
            &org_c,
            GrantSpec {
                binding_mode: "shared",
                target: Some(&shared.id),
                ..GrantSpec::default()
            },
        )
        .await;
    assert!(
        !consume_binding_grant(
            lab.pool(),
            &sha(reenrollment.as_bytes()),
            &shared.id,
            &shared.fingerprint,
            &org_c
        )
        .await
        .unwrap()
    );
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked', revoked_at=clock_timestamp() WHERE agent_instance_id=$1 AND organization_id=$2")
        .bind(shared.id.as_slice())
        .bind(&org_b)
        .execute(&lab.ctx.db.migration)
        .await
        .unwrap();
    let again = lab
        .grant(
            &org_b,
            GrantSpec {
                binding_mode: "shared",
                ..GrantSpec::default()
            },
        )
        .await;
    assert!(
        !consume_binding_grant(
            lab.pool(),
            &sha(again.as_bytes()),
            &shared.id,
            &shared.fingerprint,
            &org_b
        )
        .await
        .unwrap()
    );
}

#[tokio::test]
async fn the_grant_api_declares_the_binding_mode_and_the_mode_of_a_grant_cannot_change() {
    let Some(lab) = lab().await else { return };
    let (org, admin) = lab.org_with_admin().await;
    let uri = format!("/api/v1/organizations/{org}/agent-enrollment-grants");
    let mut modes = Vec::new();
    for (key, body) in [
        ("mode-default-01", json!({"expires_in_seconds": 600})),
        (
            "mode-shared-001",
            json!({"expires_in_seconds": 600, "binding_mode": "shared"}),
        ),
        ("mode-exclusive1", json!({"binding_mode": "exclusive"})),
    ] {
        let (status, _, created) = lab
            .ctx
            .call(
                "POST",
                &uri,
                Some(&admin.token),
                &[("Idempotency-Key", key)],
                body,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let mode: String = sqlx::query_scalar(
            "SELECT binding_mode FROM tarantula.agent_enrollment_grants WHERE grant_id=$1",
        )
        .bind(created["grant_id"].as_str().unwrap())
        .fetch_one(&lab.ctx.db.migration)
        .await
        .unwrap();
        modes.push((mode, created["grant_id"].as_str().unwrap().to_owned()));
    }
    assert_eq!(
        modes
            .iter()
            .map(|(mode, _)| mode.as_str())
            .collect::<Vec<_>>(),
        ["exclusive", "shared", "exclusive"]
    );
    let (status, ..) = lab
        .ctx
        .call(
            "POST",
            &uri,
            Some(&admin.token),
            &[("Idempotency-Key", "mode-bogus-001")],
            json!({"binding_mode": "everyone"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // O modo, a finalidade e o alvo de um grant sao imutaveis, ate para o dono do schema.
    let agent = lab.enroll(&org, "exclusive").await;
    let reenrollment = lab
        .grant(
            &org,
            GrantSpec {
                target: Some(&agent.id),
                ..GrantSpec::default()
            },
        )
        .await;
    let mut tx = trilha_a::owner_tx(&lab.ctx.db.migration).await;
    assert!(
        sqlx::query("UPDATE tarantula.agent_enrollment_grants SET purpose='initial', reenrollment_agent_id=NULL WHERE token_sha256=$1")
            .bind(sha(reenrollment.as_bytes()))
            .execute(&mut *tx)
            .await
            .is_err(),
        "um grant de reenrollment nao vira inicial"
    );
    drop(tx);
    for statement in [
        "UPDATE tarantula.agent_enrollment_grants SET binding_mode='shared' WHERE grant_id=$1",
        "UPDATE tarantula.agent_enrollment_grants SET purpose='reenrollment' WHERE grant_id=$1",
    ] {
        let mut tx = trilha_a::owner_tx(&lab.ctx.db.migration).await;
        assert!(
            sqlx::query(statement)
                .bind(&modes[0].1)
                .execute(&mut *tx)
                .await
                .is_err(),
            "{statement}"
        );
    }
}

#[tokio::test]
async fn a_revoked_or_superseded_certificate_never_becomes_active_again() {
    let Some(lab) = lab().await else { return };
    let (org, _) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;
    let set = |status: &'static str, fingerprint: Vec<u8>| {
        let pool = lab.ctx.db.migration.clone();
        async move {
            sqlx::query("UPDATE tarantula.agent_certificates SET status=$2, superseded_at = CASE WHEN $2='superseded' THEN clock_timestamp() ELSE superseded_at END, revoked_at = CASE WHEN $2='revoked' THEN clock_timestamp() ELSE NULL END WHERE cert_sha256=$1")
                .bind(fingerprint)
                .bind(status)
                .execute(&pool)
                .await
        }
    };
    assert!(set("superseded", agent.fingerprint.clone()).await.is_ok());
    assert!(
        set("active", agent.fingerprint.clone()).await.is_err(),
        "superseded -> active"
    );
    assert!(
        set("revoked", agent.fingerprint.clone()).await.is_ok(),
        "superseded -> revoked"
    );
    assert!(
        set("active", agent.fingerprint.clone()).await.is_err(),
        "revoked -> active"
    );
    assert!(
        set("superseded", agent.fingerprint.clone()).await.is_err(),
        "revoked -> superseded"
    );
}

#[tokio::test]
async fn the_lifecycle_routines_are_closed_to_helpers_and_never_trust_the_settings_alone() {
    let Some(lab) = lab().await else { return };
    let rows: Vec<(String, bool)> = sqlx::query_as(
        "SELECT p.proname::text, has_function_privilege('tarantula_runtime', p.oid, 'EXECUTE') FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname='tarantula' AND p.proname IN ('audit_agent_lifecycle','agent_admin_actor','reenroll_agent_identity','begin_agent_session','renew_agent_certificate','revoke_agent_identity') ORDER BY 1",
    )
    .fetch_all(&lab.ctx.db.migration)
    .await
    .unwrap();
    let granted: Vec<_> = rows
        .iter()
        .map(|(name, granted)| (name.as_str(), *granted))
        .collect();
    assert_eq!(
        granted,
        [
            ("agent_admin_actor", false),
            ("audit_agent_lifecycle", false),
            ("begin_agent_session", true),
            ("reenroll_agent_identity", false),
            ("renew_agent_certificate", true),
            ("revoke_agent_identity", true),
        ]
    );
    // Configuracoes de contexto forjadas, sem sessao viva, nao autorizam nada.
    let (org, admin) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;
    let mut tx = lab.pool().begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','true',true), set_config('tarantula.organization_id',$2,true)")
        .bind(&admin.id)
        .bind(&org)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        revoke_identity(&mut tx, &org, &agent.id).await,
        Err(LifecycleError::Denied)
    );
    tx.rollback().await.unwrap();
    // Sessao revogada/expirada: tambem nao.
    lab.ctx.end_session(&admin.token).await;
    let mut tx = lab.as_person(&admin, &org).await;
    assert_eq!(
        revoke_identity(&mut tx, &org, &agent.id).await,
        Err(LifecycleError::Denied)
    );
    tx.rollback().await.unwrap();
    assert_eq!(lab.identity_row(&agent.id).await.0, "active");
}

// ---- caminho da CA externa (DEC-091): as mesmas regras de modo e o reenrollment por fingerprint ----

async fn consume_external(
    lab: &Lab,
    token: &str,
    id: &[u8; 16],
    fingerprint: &[u8],
    org: &str,
) -> Result<(Vec<u8>, i64, String), sqlx::Error> {
    sqlx::query_as(
        "SELECT agent_instance_id, session_epoch, organization_id FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)",
    )
    .bind(sha(token.as_bytes()))
    .bind(id.as_slice())
    .bind(fingerprint)
    .bind(org)
    .fetch_one(lab.pool())
    .await
}

#[tokio::test]
async fn the_external_ca_path_applies_the_binding_mode_and_reenrolls_by_fingerprint() {
    let Some(lab) = lab().await else { return };
    let (org_a, _) = lab.org_with_admin().await;
    let (org_b, _) = lab.org_with_admin().await;
    let external = |binding_mode| GrantSpec {
        pki_mode: "external",
        binding_mode,
        target: None,
    };

    // Exclusiva (padrao): o segundo vinculo e recusado, qualquer que seja o modo declarado no grant.
    let (id, fp) = (random_bytes::<16>(), random_bytes::<32>());
    let first = lab.grant(&org_a, external("exclusive")).await;
    consume_external(&lab, &first, &id, &fp, &org_a)
        .await
        .unwrap();
    assert_eq!(lab.identity_row(&id).await.2, "exclusive");
    for mode in ["shared", "exclusive"] {
        let token = lab.grant(&org_b, external(mode)).await;
        assert!(
            consume_external(&lab, &token, &id, &fp, &org_b)
                .await
                .is_err(),
            "{mode} em identidade exclusiva"
        );
    }
    assert_eq!(lab.binding_status(&id, &org_b).await, None);

    // Compartilhada: o grant tambem precisa declarar `shared`.
    let (id2, fp2) = (random_bytes::<16>(), random_bytes::<32>());
    let first = lab.grant(&org_a, external("shared")).await;
    consume_external(&lab, &first, &id2, &fp2, &org_a)
        .await
        .unwrap();
    assert_eq!(lab.identity_row(&id2).await.2, "shared");
    let exclusive_grant = lab.grant(&org_b, external("exclusive")).await;
    assert!(
        consume_external(&lab, &exclusive_grant, &id2, &fp2, &org_b)
            .await
            .is_err()
    );
    let shared_grant = lab.grant(&org_b, external("shared")).await;
    consume_external(&lab, &shared_grant, &id2, &fp2, &org_b)
        .await
        .unwrap();
    assert_eq!(
        lab.binding_status(&id2, &org_b).await.as_deref(),
        Some("active")
    );

    // Reenrollment: o certificado novo (outro fingerprint) assume a identidade; o antigo e revogado e a
    // outra organizacao fica suspensa ate reconfirmar. O grant e dessa identidade e dessa organizacao.
    let new_fp = random_bytes::<32>();
    fn reenroll(target: &[u8; 16]) -> GrantSpec<'_> {
        GrantSpec {
            pki_mode: "external",
            binding_mode: "exclusive",
            target: Some(target),
        }
    }
    let wrong_target = lab.grant(&org_a, reenroll(&id)).await;
    assert!(
        consume_external(&lab, &wrong_target, &id2, &new_fp, &org_a)
            .await
            .is_err(),
        "grant de outra identidade"
    );
    let token = lab.grant(&org_a, reenroll(&id2)).await;
    assert!(
        consume_external(&lab, &token, &id2, &fp2, &org_a)
            .await
            .is_err(),
        "o certificado antigo nao serve de certificado novo"
    );
    let before = lab.identity_row(&id2).await.1;
    let (agent, epoch, organization) = consume_external(&lab, &token, &id2, &new_fp, &org_a)
        .await
        .unwrap();
    assert_eq!(
        (agent, organization.as_str()),
        (id2.to_vec(), org_a.as_str())
    );
    assert!(epoch > before, "as sessoes do certificado antigo caem");
    assert_eq!(lab.cert_row(&fp2).await.0, "revoked");
    assert_eq!(lab.cert_row(&new_fp).await.0, "active");
    assert_eq!(lab.cert_row(&new_fp).await.1, 2);
    assert_eq!(lab.identity_row(&id2).await.3, new_fp);
    assert_eq!(
        lab.binding_status(&id2, &org_a).await.as_deref(),
        Some("active")
    );
    assert_eq!(
        lab.binding_status(&id2, &org_b).await.as_deref(),
        Some("suspended")
    );
    // Resposta perdida: o mesmo certificado recupera; outro, nao.
    consume_external(&lab, &token, &id2, &new_fp, &org_a)
        .await
        .unwrap();
    assert!(
        consume_external(&lab, &token, &id2, &random_bytes::<32>(), &org_a)
            .await
            .is_err()
    );
    // E a sessao desse caminho autentica pelo modo certo.
    assert!(matches!(
        begin_session(lab.pool(), &new_fp, PkiMode::External)
            .await
            .unwrap(),
        SessionStart::Granted(_)
    ));
    assert_eq!(
        begin_session(lab.pool(), &new_fp, PkiMode::Managed)
            .await
            .unwrap(),
        SessionStart::Unknown,
        "certificado de outro modo nao autentica nem muda nada"
    );
    // A renovacao e da PKI gerenciada: a folha da CA externa nao renova, nem com sessao viva.
    let epoch = lab.identity_row(&id2).await.1;
    let outcome: String = sqlx::query_scalar(
        "SELECT renewal_outcome FROM tarantula.renew_agent_certificate($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(new_fp.as_slice())
    .bind(epoch)
    .bind(random_bytes::<32>().as_slice())
    .bind(random_bytes::<64>().as_slice())
    .bind(random_bytes::<32>().as_slice())
    .bind(random_bytes::<16>().as_slice())
    .bind(now())
    .bind(now() + 86_400)
    .bind(WINDOW)
    .fetch_one(lab.pool())
    .await
    .unwrap();
    assert_eq!(outcome, "session_not_current");
    assert_eq!(
        begin_session(lab.pool(), &fp2, PkiMode::External)
            .await
            .unwrap(),
        SessionStart::Refused(SessionState::CertificateRevoked)
    );
}

// ---- mais recusas ---------------------------------------------------------------------------------

#[tokio::test]
async fn a_reenrollment_grant_of_a_revoked_binding_or_identity_is_refused_and_changes_nothing() {
    let Some(lab) = lab().await else { return };
    let (org, _) = lab.org_with_admin().await;
    for statement in [
        "UPDATE tarantula.agent_organization_bindings SET status='revoked', revoked_at=clock_timestamp() WHERE agent_instance_id=$1",
        "UPDATE tarantula.agent_identities SET status='revoked', revoked_at=clock_timestamp() WHERE agent_instance_id=$1",
    ] {
        let agent = lab.enroll(&org, "exclusive").await;
        sqlx::query(statement)
            .bind(agent.id.as_slice())
            .execute(&lab.ctx.db.migration)
            .await
            .unwrap();
        let token = lab
            .grant(
                &org,
                GrantSpec {
                    target: Some(&agent.id),
                    ..GrantSpec::default()
                },
            )
            .await;
        let (status, _) = lab.reenroll(&token, &agent, &new_key()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{statement}");
        assert_eq!(lab.cert_row(&agent.fingerprint).await.0, "active");
        assert_eq!(
            lab.cert_row(&agent.fingerprint).await.1,
            1,
            "nenhuma folha nova"
        );
    }
}

#[tokio::test]
async fn a_suspended_organization_administrator_cannot_administer_agents() {
    let Some(lab) = lab().await else { return };
    let (org, admin) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;
    let mut tx = trilha_a::owner_tx(&lab.ctx.db.migration).await;
    sqlx::query("UPDATE tarantula.organizations SET status='suspended' WHERE id=$1")
        .bind(&org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = lab.as_person(&admin, &org).await;
    assert_eq!(
        revoke_identity(&mut tx, &org, &agent.id).await,
        Err(LifecycleError::Denied)
    );
    tx.rollback().await.unwrap();
    // O administrador global ainda alcanca a organizacao suspensa.
    let global = lab.person("lifecycle-global", true).await;
    let mut tx = lab.as_person(&global, &org).await;
    assert_eq!(revoke_identity(&mut tx, &org, &agent.id).await, Ok(true));
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn a_binding_grant_belongs_to_its_organization_and_leaves_an_audit_trail() {
    let Some(lab) = lab().await else { return };
    let (org_a, _) = lab.org_with_admin().await;
    let (org_b, _) = lab.org_with_admin().await;
    let (org_c, _) = lab.org_with_admin().await;
    let agent = lab.enroll(&org_a, "shared").await;
    let token = lab
        .grant(
            &org_b,
            GrantSpec {
                binding_mode: "shared",
                ..GrantSpec::default()
            },
        )
        .await;
    let hash = sha(token.as_bytes());
    // O grant e da organizacao B: apresentado para C nao acrescenta nada.
    assert!(
        !consume_binding_grant(lab.pool(), &hash, &agent.id, &agent.fingerprint, &org_c)
            .await
            .unwrap()
    );
    assert_eq!(lab.binding_status(&agent.id, &org_c).await, None);
    assert!(
        consume_binding_grant(lab.pool(), &hash, &agent.id, &agent.fingerprint, &org_b)
            .await
            .unwrap()
    );
    assert!(
        lab.audit(&org_b)
            .await
            .contains(&"agent.binding_added".to_owned())
    );
    // Folha vencida ou revogada nao acrescenta vinculo.
    let token = lab
        .grant(
            &org_c,
            GrantSpec {
                binding_mode: "shared",
                ..GrantSpec::default()
            },
        )
        .await;
    lab.set_not_after(&agent.fingerprint, "-1 second").await;
    assert!(
        !consume_binding_grant(
            lab.pool(),
            &sha(token.as_bytes()),
            &agent.id,
            &agent.fingerprint,
            &org_c
        )
        .await
        .unwrap()
    );
    assert_eq!(lab.binding_status(&agent.id, &org_c).await, None);
}

#[tokio::test]
async fn session_replacements_are_audited_at_most_once_an_hour_per_identity() {
    let Some(lab) = lab().await else { return };
    let (org, _) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;
    // Dez sessoes seguidas sem encerrar nenhuma: nove substituicoes, uma linha de auditoria.
    for _ in 0..10 {
        lab.epoch(&agent.fingerprint).await;
    }
    let audit = lab.audit(&org).await;
    assert_eq!(
        audit
            .iter()
            .filter(|a| *a == "agent.session_replaced")
            .count(),
        1,
        "{audit:?}"
    );
    // Passada a hora, a proxima substituicao volta a ser auditada.
    sqlx::query("UPDATE tarantula.agent_identities SET session_replaced_audited_at = clock_timestamp() - interval '2 hours' WHERE agent_instance_id=$1")
        .bind(agent.id.as_slice())
        .execute(&lab.ctx.db.migration)
        .await
        .unwrap();
    lab.epoch(&agent.fingerprint).await;
    let audit = lab.audit(&org).await;
    assert_eq!(
        audit
            .iter()
            .filter(|a| *a == "agent.session_replaced")
            .count(),
        2,
        "{audit:?}"
    );
}

#[tokio::test]
async fn the_console_revocation_locks_the_identity_first_and_clears_the_session() {
    let Some(lab) = lab().await else { return };
    let (org, _) = lab.org_with_admin().await;
    let agent = lab.enroll(&org, "exclusive").await;
    lab.epoch(&agent.fingerprint).await;
    let active: Option<i64> = sqlx::query_scalar(
        "SELECT active_session_epoch FROM tarantula.agent_identities WHERE agent_instance_id=$1",
    )
    .bind(agent.id.as_slice())
    .fetch_one(&lab.ctx.db.migration)
    .await
    .unwrap();
    assert!(active.is_some());

    // Uma conexao segura a identidade (como uma renovacao ou um primeiro uso fariam); a revogacao
    // do console espera por ela SEM ter travado o certificado antes (mesma ordem das demais
    // rotinas): outra conexao ainda consegue travar o certificado.
    let mut holder = lab.ctx.db.migration.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM tarantula.agent_identities WHERE agent_instance_id=$1 FOR UPDATE")
        .bind(agent.id.as_slice())
        .execute(&mut *holder)
        .await
        .unwrap();
    let (pool, fingerprint) = (lab.ctx.db.migration.clone(), agent.fingerprint.clone());
    let revoke = tokio::spawn(async move {
        sqlx::query_scalar::<_, bool>("SELECT tarantula.revoke_agent_certificate_console($1)")
            .bind(fingerprint)
            .fetch_one(&pool)
            .await
    });
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!revoke.is_finished(), "espera a identidade");
    let mut probe = lab.ctx.db.migration.begin().await.unwrap();
    sqlx::query(
        "SELECT 1 FROM tarantula.agent_certificates WHERE cert_sha256=$1 FOR UPDATE NOWAIT",
    )
    .bind(&agent.fingerprint)
    .execute(&mut *probe)
    .await
    .expect("o certificado nao foi travado antes da identidade");
    probe.rollback().await.unwrap();
    holder.commit().await.unwrap();
    assert!(revoke.await.unwrap().unwrap());

    let active: Option<i64> = sqlx::query_scalar(
        "SELECT active_session_epoch FROM tarantula.agent_identities WHERE agent_instance_id=$1",
    )
    .bind(agent.id.as_slice())
    .fetch_one(&lab.ctx.db.migration)
    .await
    .unwrap();
    assert_eq!(active, None, "a sessao em andamento foi limpa");
    assert_eq!(lab.cert_row(&agent.fingerprint).await.0, "revoked");
}
