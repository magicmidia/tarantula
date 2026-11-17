//! Manutenção e upgrade (07-T6; `docs/arquitetura/ond07/07-T6-manutencao-upgrade.md`).
//!
//! * **Modo manutenção**: ligado/desligado por um Administrador global (`GET`/`PATCH /api/v1/maintenance`, auditado). Ligado,
//!   toda requisição que não é leitura recebe `503` com `Retry-After` e **nada é escrito**; a leitura e a saúde continuam.
//!   Só a porta do HTTP é fechada: o que o SERVER já aceitou (trabalho com recibo, fila do outbox, jobs em curso, sessões de
//!   AGENT) segue o seu curso, com a autorização e a validade originais (DEC-071). O estado vive no banco (sobrevive a um
//!   reinício no meio do upgrade) e é carregado em memória na subida.
//! * **Versão mínima de AGENT**: um piso na versão menor do protocolo gRPC já NEGOCIADA na sessão (nenhum cabeçalho novo).
//! * **Plano de migração** (`tarantula-server migrate plan`, só leitura): o que um upgrade aplicaria e se o binário em uso
//!   (por exemplo o antigo, num rollback) cabe no esquema do banco.

use std::sync::{
    RwLock,
    atomic::{AtomicU32, Ordering},
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State, rejection::JsonRejection},
    http::{HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use zeroize::Zeroizing;

use crate::{
    auth::{
        authenticate, bearer_hash, idempotency_key, if_match_revision, refresh_session, set_context,
    },
    authorization::{InstallationCapability, Subject, require_installation},
    console::{authenticator, unix_now},
    credentials::{decrypt_totp_secret, verify_password, verify_totp},
    http::{AppState, FieldErrors, Problem, json_body},
};

const OPERATION: &str = "maintenance.update";
/// The typed confirmation of switching the mode (07-T18): the word of the direction, like `LIBERAR` of the restore fence.
const CONFIRM_ON: &str = "LIGAR";
const CONFIRM_OFF: &str = "DESLIGAR";
const RETRY_AFTER_MIN: u32 = 5;
const RETRY_AFTER_MAX: u32 = 86_400;

// ---------------------------------------------------------------------------------------------------------
// O estado em memória
// ---------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub enabled: bool,
    pub retry_after_seconds: u32,
    pub min_agent_protocol_minor: u32,
    pub revision: i64,
}

impl Snapshot {
    const INITIAL: Self = Self {
        enabled: false,
        retry_after_seconds: 300,
        min_agent_protocol_minor: 0,
        revision: 0,
    };
}

/// O estado de manutenção da instalação. Uma instalação, um estado: o processo único dono do relé do terminal (e do
/// banco) o guarda aqui, e o HTTP e o canal de AGENTs o consultam sem tocar o banco.
pub struct Maintenance {
    state: RwLock<Snapshot>,
    /// A versão menor EFETIVA que este SERVER negocia com um AGENT (a que a configuração permite: sem chave de pacote 2, sem
    /// despacho 3), declarada pelo canal de AGENTs ao subir. É o teto do piso. Antes de o canal subir vale o máximo do binário.
    server_minor: AtomicU32,
}

static INSTALLATION: Maintenance = Maintenance::new();

impl Maintenance {
    pub const fn new() -> Self {
        Self {
            state: RwLock::new(Snapshot::INITIAL),
            server_minor: AtomicU32::new(crate::agents::PROTOCOL_MINOR),
        }
    }

    /// A versão menor efetiva deste SERVER (o teto do piso de AGENT).
    pub fn server_minor(&self) -> u32 {
        self.server_minor.load(Ordering::Relaxed)
    }

    /// O canal de AGENTs declara, ao subir, o que a configuração dele realmente negocia.
    pub fn set_server_minor(&self, minor: u32) {
        self.server_minor.store(minor, Ordering::Relaxed);
    }

    /// O estado do processo (desligado, sem piso, até `load` ou uma mudança pela API).
    pub fn installation() -> &'static Self {
        &INSTALLATION
    }

    pub fn snapshot(&self) -> Snapshot {
        *self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Só uma revisão IGUAL ou MAIS NOVA substitui o estado: duas mudanças confirmadas fora de ordem (a `412` do banco as
    /// ordena, mas a confirmação em memória de uma pode chegar depois da da outra) nunca desfazem a mais nova.
    pub fn apply(&self, new: Snapshot) {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if new.revision >= state.revision {
            *state = new;
        }
    }

    /// `Some(retry_after)` se esta requisição deve ser recusada agora. Leitura (`GET`, `HEAD`, `OPTIONS`) nunca; o que não é
    /// leitura SIM, método desconhecido incluído (falha fechada), salvo a própria chave de saída e a entrada/saída de sessão
    /// (sem elas o administrador não conseguiria desligar a manutenção depois que a sessão dele expirasse).
    pub fn blocks(&self, method: &Method, path: &str) -> Option<u32> {
        let state = self.snapshot();
        if !state.enabled || matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return None;
        }
        let exempt = matches!(
            (method.as_str(), path),
            ("PATCH", "/api/v1/maintenance")
                | ("POST", "/api/v1/auth/login")
                | ("POST", "/api/v1/auth/logout")
        );
        (!exempt).then_some(state.retry_after_seconds)
    }

    /// Uma sessão de AGENT que negociou uma versão menor abaixo do piso não abre (0 = sem piso).
    pub fn agent_below_floor(&self, negotiated_minor: u32) -> bool {
        negotiated_minor < self.snapshot().min_agent_protocol_minor
    }
}

impl Default for Maintenance {
    fn default() -> Self {
        Self::new()
    }
}

/// A subida: lê a linha do banco e a põe em memória. Falha fechada: sem ler o estado o SERVER não sobe (nunca "sem
/// manutenção" por não ter conseguido saber).
pub async fn load(database: &PgPool) -> Result<(), sqlx::Error> {
    load_into(Maintenance::installation(), database).await
}

/// `load` sobre uma instância dada (o processo novo de um teste de reinício).
pub async fn load_into(target: &Maintenance, database: &PgPool) -> Result<(), sqlx::Error> {
    let (enabled, retry_after, floor, revision): (bool, i32, i32, i64) = sqlx::query_as(
        "SELECT enabled, retry_after_seconds, min_agent_protocol_minor, revision FROM tarantula.load_maintenance_state()",
    )
    .fetch_one(database)
    .await?;
    target.apply(Snapshot {
        enabled,
        retry_after_seconds: u32::try_from(retry_after).unwrap_or(RETRY_AFTER_MAX),
        // Piso ilegível seria fechar para sempre os AGENTs: o CHECK do banco o limita a 0..=255 e a API ao que o SERVER fala.
        min_agent_protocol_minor: u32::try_from(floor).unwrap_or(0),
        revision,
    });
    Ok(())
}

/// A camada do HTTP: dentro da `observe` (que vê o `503`) e fora de tudo o mais (que não chega a rodar).
pub(crate) async fn gate(request: Request, next: Next) -> Response {
    gate_with(Maintenance::installation(), request, next).await
}

/// `gate` sobre um estado dado (a suíte do portão usa o seu, sem tocar o da instalação).
pub async fn gate_with(maintenance: &Maintenance, request: Request, next: Next) -> Response {
    match maintenance.blocks(request.method(), request.uri().path()) {
        Some(seconds) => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Maintenance in progress",
            "The installation is in maintenance: reads and health checks keep working, writes are blocked. Retry later.",
            "maintenance",
        )
        .with_retry_after(u64::from(seconds))
        .into_response(),
        None => next.run(request).await,
    }
}

// ---------------------------------------------------------------------------------------------------------
// A API
// ---------------------------------------------------------------------------------------------------------

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/maintenance",
        get(read_state)
            .patch(update_state)
            .layer(DefaultBodyLimit::max(2048)),
    )
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
struct StateRow {
    enabled: bool,
    retry_after_seconds: i32,
    min_agent_protocol_minor: i32,
    revision: i64,
    updated_at_unix_seconds: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    updated_by: Option<String>,
}

/// A resposta: a linha do banco mais o teto do piso (a versão menor mais nova que ESTE SERVER, como configurado, negocia).
#[derive(Serialize, Deserialize)]
struct StateBody {
    #[serde(flatten)]
    state: StateRow,
    server_protocol_minor: u32,
}

#[derive(sqlx::FromRow)]
struct UpdateOutcome {
    updated: bool,
    #[sqlx(flatten)]
    state: StateRow,
}

/// Campo ausente = não muda; presente com `null` = `400` (um `null` explícito não é "deixe como está").
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    #[serde(default, deserialize_with = "present")]
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    retry_after_seconds: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    min_agent_protocol_minor: Option<u32>,
    /// `LIGAR` / `DESLIGAR`, required (and only meaningful) together with `enabled`.
    #[serde(default, deserialize_with = "present")]
    confirmation: Option<String>,
    /// The proof of the person (DEC-139): the fresh TOTP code with the second factor ON, the current password with it OFF.
    #[serde(default, deserialize_with = "present")]
    totp_code: Option<String>,
    #[serde(default, deserialize_with = "present")]
    current_password: Option<String>,
}

/// What the person typed to prove themselves; never logged, never in the fingerprint, never in the audit.
struct Proof {
    totp_code: Option<Zeroizing<String>>,
    current_password: Option<Zeroizing<String>>,
}

/// Mudança validada; também a forma canônica que entra no resumo da idempotência.
#[derive(Serialize)]
struct Change {
    enabled: Option<bool>,
    retry_after_seconds: Option<i32>,
    min_agent_protocol_minor: Option<i32>,
}

impl Change {
    /// `ceiling`: a versão menor efetiva deste SERVER (o que ele realmente negocia), não a constante do binário.
    fn from_patch(patch: &Patch, ceiling: u32) -> Result<Self, Problem> {
        let mut errors = FieldErrors::default();
        // Switching the mode needs the word of its direction; the retry delay and the floor alone do not.
        let word = patch
            .enabled
            .map(|on| if on { CONFIRM_ON } else { CONFIRM_OFF });
        if word.is_some_and(|word| patch.confirmation.as_deref() != Some(word)) {
            errors.add("confirmation", "invalid_value");
        }
        let retry_after = errors.check(
            "retry_after_seconds",
            patch
                .retry_after_seconds
                .map(|seconds| {
                    (RETRY_AFTER_MIN..=RETRY_AFTER_MAX)
                        .contains(&seconds)
                        .then_some(seconds as i32)
                        .ok_or("out_of_range")
                })
                .transpose(),
        );
        let floor = errors.check(
            "min_agent_protocol_minor",
            patch
                .min_agent_protocol_minor
                .map(|minor| {
                    (minor <= ceiling)
                        .then_some(minor as i32)
                        .ok_or("above_server_protocol")
                })
                .transpose(),
        );
        errors.finish()?;
        if patch.enabled.is_none() && retry_after.is_none() && floor.is_none() {
            return Err(Problem::invalid_request());
        }
        Ok(Self {
            enabled: patch.enabled,
            retry_after_seconds: retry_after,
            min_agent_protocol_minor: floor,
        })
    }

    fn fields(&self) -> Vec<&'static str> {
        [
            (self.enabled.is_some(), "enabled"),
            (self.retry_after_seconds.is_some(), "retry_after_seconds"),
            (
                self.min_agent_protocol_minor.is_some(),
                "min_agent_protocol_minor",
            ),
        ]
        .into_iter()
        .filter_map(|(changed, name)| changed.then_some(name))
        .collect()
    }

    /// O nome da ação auditada: ligar e desligar se distinguem de uma mudança de piso ou de prazo.
    fn audit_action(&self) -> &'static str {
        match self.enabled {
            Some(true) => "maintenance.enabled",
            Some(false) => "maintenance.disabled",
            None => "maintenance.updated",
        }
    }
}

fn body_of(state: StateRow) -> StateBody {
    StateBody {
        state,
        server_protocol_minor: Maintenance::installation().server_minor(),
    }
}

fn snapshot_of(state: &StateRow) -> Snapshot {
    Snapshot {
        enabled: state.enabled,
        retry_after_seconds: u32::try_from(state.retry_after_seconds).unwrap_or(RETRY_AFTER_MAX),
        min_agent_protocol_minor: u32::try_from(state.min_agent_protocol_minor).unwrap_or(0),
        revision: state.revision,
    }
}

fn database_problem(error: sqlx::Error) -> Problem {
    match &error {
        sqlx::Error::Database(database) => match database.code().as_deref() {
            Some("42501") => Problem::forbidden(),
            Some("22023" | "23514") => Problem::invalid_request(),
            _ => Problem::unavailable(),
        },
        _ => Problem::unavailable(),
    }
}

fn etag(state: &StateRow) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{}\"", state.revision))]
}

async fn read_state(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    require_installation(
        &Subject::of(&identity),
        InstallationCapability::MaintenanceRead,
    )?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    let current = sqlx::query_as::<_, StateRow>("SELECT * FROM tarantula.read_maintenance_state()")
        .fetch_optional(&mut *transaction)
        .await
        .map_err(database_problem)?
        .ok_or_else(Problem::unavailable)?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::OK, etag(&current), Json(body_of(current))))
}

async fn update_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    patch: Result<Json<Patch>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    require_installation(
        &Subject::of(&identity),
        InstallationCapability::MaintenanceWrite,
    )?;
    // 428 (sem `If-Match`) antes de 400 (corpo ou chave ruins), como os outros recursos.
    let expected_revision = if_match_revision(&headers)?;
    let mut patch = json_body(patch)?;
    let key = idempotency_key(&headers)?;
    let change = Change::from_patch(&patch, Maintenance::installation().server_minor())?;
    let proof = Proof {
        totp_code: patch.totp_code.take().map(Zeroizing::new),
        current_password: patch.current_password.take().map(Zeroizing::new),
    };
    let token_hash = bearer_hash(&headers)?;
    let request_hash = digest(
        &SHA256,
        &serde_json::to_vec(&(expected_revision, &change)).map_err(|_| Problem::unavailable())?,
    );

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    // Per USER (not per key): attempts of one person with any key are serialized, so the throttle of wrong proofs cannot be
    // raced and a code cannot be spent twice. The replay below is still filtered by the key.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:maintenance-update:{}", identity.id))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, saved_body)) = sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key='' AND operation=$2 AND idempotency_key=$3",
    )
    .bind(&identity.id)
    .bind(OPERATION)
    .bind(key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    {
        if saved_hash.as_slice() != request_hash.as_ref() {
            return Err(Problem::conflict());
        }
        let replay: StateBody =
            serde_json::from_value(saved_body).map_err(|_| Problem::unavailable())?;
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Ok((StatusCode::OK, etag(&replay.state), Json(replay)));
    }

    // The replay comes BEFORE the proof is judged: an accepted change stays idempotent after its code was spent.
    if let Proved::No(denied) = prove(&state, &mut transaction, &identity.id, &proof).await? {
        // The failure counted in the login throttle and the denial audited are committed; nothing else was written.
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Err(denied);
    }
    let outcome = sqlx::query_as::<_, UpdateOutcome>(
        "SELECT * FROM tarantula.update_maintenance_state($1,$2,$3,$4)",
    )
    .bind(expected_revision)
    .bind(change.enabled)
    .bind(change.retry_after_seconds)
    .bind(change.min_agent_protocol_minor)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_problem)?;
    if !outcome.updated {
        return Err(Problem::precondition_failed());
    }
    let current = outcome.state;
    let response = body_of(current.clone());
    let saved = serde_json::to_value(&response).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,'',$2,$3,$4,200,$5)")
        .bind(&identity.id)
        .bind(OPERATION)
        .bind(key)
        .bind(request_hash.as_ref())
        .bind(&saved)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    // Nomes dos campos e a nova revisão; os valores ficam fora da trilha (o estado vigente é lido pela própria API).
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,$2,'completed',gen_random_uuid()::text,jsonb_build_object('revision',$3::bigint,'fields',$4::jsonb))")
        .bind(&identity.id)
        .bind(change.audit_action())
        .bind(current.revision)
        .bind(serde_json::json!(change.fields()))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    // Só depois do commit: o estado em memória nunca está à frente do banco.
    Maintenance::installation().apply(snapshot_of(&current));
    Ok((StatusCode::OK, etag(&current), Json(response)))
}

enum Proved {
    Yes,
    /// Wrong or already used: the caller commits (throttle and audit) and answers this.
    No(Problem),
}

fn reauthentication_failed(by_password: bool) -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "Reauthentication failed",
        if by_password {
            "The current password is wrong or absent."
        } else {
            "The code is wrong, absent or was already used."
        },
        "reauthentication_failed",
    )
}

/// DEC-139: the person proves themselves in the transaction of the change. With the second factor ON the proof is a fresh TOTP
/// code (consumed here, so it commits only with the change); with it OFF it is the current password, and the one that does not
/// serve the account is ignored (never "no proof"). The wrong one counts in the login throttle, like the login and the
/// password change, and is audited as `maintenance.denied` (the reason, never the value). A proof missing for the factor of
/// the account is a `400` that counts nothing.
async fn prove(
    state: &AppState,
    transaction: &mut Transaction<'_, Postgres>,
    user_id: &str,
    proof: &Proof,
) -> Result<Proved, Problem> {
    let totp_key = state.totp_key.as_ref().ok_or_else(Problem::unavailable)?;
    let (username, encrypted, last_step, password_hash, mfa_enabled): (
        String,
        Vec<u8>,
        i64,
        String,
        bool,
    ) = sqlx::query_as(
        "SELECT username,encrypted_totp_secret,last_totp_step,password_hash,mfa_enabled FROM tarantula.users WHERE id=$1 AND status='active'",
    )
    .bind(user_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::unauthorized)?;
    // The shape is judged only for the proof that serves the account (DEC-139: the other one is ignored, whatever it is).
    if mfa_enabled {
        match proof.totp_code.as_deref() {
            None => return Err(Problem::invalid_field("totp_code", "required")),
            Some(code) if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) => {
                return Err(Problem::invalid_field("totp_code", "invalid_format"));
            }
            Some(_) => {}
        }
    } else {
        match proof.current_password.as_deref() {
            None => return Err(Problem::invalid_field("current_password", "required")),
            Some(password) if password.is_empty() || password.len() > 1024 => {
                return Err(Problem::invalid_field("current_password", "invalid_format"));
            }
            Some(_) => {}
        }
    }
    if let Some((_, seconds)) =
        sqlx::query_as::<_, (i32, i32)>("SELECT * FROM tarantula.login_throttle_status($1)")
            .bind(&username)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(|_| Problem::unavailable())?
        && seconds > 0
    {
        return Err(Problem::throttled());
    }
    let proved = match (&proof.totp_code, &proof.current_password) {
        (Some(code), _) if mfa_enabled => {
            let secret =
                decrypt_totp_secret(totp_key, &encrypted).map_err(|_| Problem::unavailable())?;
            let totp =
                authenticator(secret.to_vec(), &username).map_err(|_| Problem::unavailable())?;
            match unix_now()
                .ok()
                .and_then(|now| verify_totp(&totp, code, now, last_step))
            {
                Some(step) => {
                    sqlx::query_scalar::<_, bool>("SELECT tarantula.consume_totp_step($1,$2)")
                        .bind(user_id)
                        .bind(i64::try_from(step).map_err(|_| Problem::unavailable())?)
                        .fetch_one(&mut **transaction)
                        .await
                        .map_err(|_| Problem::unavailable())?
                }
                None => false,
            }
        }
        (_, Some(password)) if !mfa_enabled => verify_password(password, &password_hash),
        _ => false,
    };
    if proved {
        sqlx::query("SELECT * FROM tarantula.login_clear_failures($1)")
            .bind(&username)
            .execute(&mut **transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        return Ok(Proved::Yes);
    }
    sqlx::query("SELECT * FROM tarantula.login_failed_attempt($1)")
        .bind(&username)
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,'maintenance.denied','denied',gen_random_uuid()::text,jsonb_build_object('reason',$2::text))")
        .bind(user_id)
        .bind(if mfa_enabled { "invalid_totp" } else { "invalid_password" })
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Proved::No(reauthentication_failed(!mfa_enabled)))
}

// ---------------------------------------------------------------------------------------------------------
// O plano de migração
// ---------------------------------------------------------------------------------------------------------

pub const PLAN_SCHEMA: &str = "tarantula.server.migrate_plan/v1";

/// O veredito de um upgrade, do estado do banco contra o conjunto embutido neste binário.
pub fn plan_verdict(state: &crate::doctor::MigrationState) -> &'static str {
    if !state.dirty.is_empty() || !state.checksum_mismatch.is_empty() {
        "blocked"
    } else if !state.missing_in_binary.is_empty() {
        "schema_ahead"
    } else if !state.pending.is_empty() {
        "upgrade_pending"
    } else {
        "up_to_date"
    }
}

/// Este binário pode servir ESTE banco sem aplicar nada? É a pergunta do rollback: só quando o banco não tem migração
/// que o binário desconhece (esquema à frente), nenhuma alterada nem incompleta. Migração não tem "voltar": com o esquema
/// à frente a volta é restaurar o backup (07-T5), nunca rodar o binário antigo.
pub fn rollback_compatible(state: &crate::doctor::MigrationState) -> bool {
    state.dirty.is_empty()
        && state.checksum_mismatch.is_empty()
        && state.missing_in_binary.is_empty()
}

fn plan_exit_code(verdict: &str) -> i32 {
    match verdict {
        "up_to_date" => 0,
        "upgrade_pending" => 3,
        _ => 4,
    }
}

fn plan_json(
    result: &Result<crate::doctor::MigrationState, &'static str>,
) -> (serde_json::Value, i32) {
    match result {
        Err(code) => (
            serde_json::json!({
                "schema": PLAN_SCHEMA,
                "verdict": "unknown",
                "detail_code": code,
                "rollback_compatible": false,
            }),
            4,
        ),
        Ok(state) => {
            let verdict = plan_verdict(state);
            (
                serde_json::json!({
                    "schema": PLAN_SCHEMA,
                    "verdict": verdict,
                    "rollback_compatible": rollback_compatible(state),
                    "applied": state.applied,
                    "latest_applied": state.latest_applied,
                    "pending": state.pending.iter()
                        .map(|(version, description)| serde_json::json!({"version": version, "description": description}))
                        .collect::<Vec<_>>(),
                    "checksum_mismatch": state.checksum_mismatch,
                    "missing_in_binary": state.missing_in_binary,
                    "dirty": state.dirty,
                }),
                plan_exit_code(verdict),
            )
        }
    }
}

fn plan_text(value: &serde_json::Value) -> String {
    let verdict = value["verdict"].as_str().unwrap_or("unknown");
    let mut text = match verdict {
        "up_to_date" => "Esquema em dia: nada a aplicar.\n".to_owned(),
        "upgrade_pending" => format!(
            "Upgrade pendente: {} migração(ões) a aplicar (ligue a manutenção e faça o backup antes).\n",
            value["pending"].as_array().map_or(0, Vec::len)
        ),
        "schema_ahead" => "Este binário é mais antigo que o esquema do banco: não o inicie (rollback só por restauração do backup).\n".to_owned(),
        "blocked" => "Esquema com migração alterada ou incompleta: nada deve ser aplicado até corrigir.\n".to_owned(),
        _ => format!(
            "Não foi possível ler o esquema ({}).\n",
            value["detail_code"].as_str().unwrap_or("unknown")
        ),
    };
    if let Some(pending) = value["pending"].as_array() {
        for item in pending {
            text.push_str(&format!(
                "  pendente {} {}\n",
                item["version"],
                item["description"].as_str().unwrap_or("")
            ));
        }
    }
    text.push_str(&format!(
        "Este binário é compatível com o esquema do banco (serve sem aplicar nada): {}\n",
        if value["rollback_compatible"].as_bool().unwrap_or(false) {
            "sim"
        } else {
            "não"
        }
    ));
    text
}

/// `tarantula-server migrate plan [--json]`: só leitura (a mesma conexão de `migrate status`). Saída: `0` em dia,
/// `3` upgrade pendente, `4` bloqueado, esquema à frente ou banco ilegível, `2` uso, `1` não escreveu.
pub async fn run_plan(migrator: &sqlx::migrate::Migrator, args: &[String]) -> i32 {
    let json = match args {
        [] => false,
        [flag] if flag == "--json" => true,
        _ => {
            eprintln!("Uso: tarantula-server migrate plan [--json]");
            return 2;
        }
    };
    let result = match std::env::var("TARANTULA_MIGRATION_DATABASE_URL")
        .ok()
        .filter(|url| !url.is_empty())
    {
        None => Err("not_configured"),
        Some(url) => crate::doctor::migration_state(migrator, &url).await,
    };
    let (value, code) = plan_json(&result);
    let body = if json {
        match serde_json::to_string_pretty(&value) {
            Ok(text) => text + "\n",
            Err(_) => return 1,
        }
    } else {
        plan_text(&value)
    };
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    if out
        .write_all(body.as_bytes())
        .and_then(|()| out.flush())
        .is_err()
    {
        return 1;
    }
    code
}

// ---------------------------------------------------------------------------------------------------------
// A saída de emergência e a releitura
// ---------------------------------------------------------------------------------------------------------

/// `tarantula-server maintenance off`: o comando LOCAL que só DESLIGA a manutenção, para o Administrador global que não passa
/// pelo portão (senha a trocar, recuperação de conta: o `POST /auth/password` continua bloqueado). Usa a credencial de
/// manutenção do banco (a do `migrate`); a rotina (migração 0521) incrementa a revisão e audita `maintenance.disabled` com
/// ator `console`. Saída: `0` desligada ou já desligada, `2` uso, `1` não foi possível (código fixo em stderr; a URL nunca).
pub async fn run_command(args: &[String]) -> i32 {
    if args != ["off"] {
        eprintln!("Uso: tarantula-server maintenance off");
        return 2;
    }
    let Some(url) = std::env::var("TARANTULA_MIGRATION_DATABASE_URL")
        .ok()
        .filter(|url| !url.is_empty())
    else {
        eprintln!("Falhou: migration_database_url_missing");
        return 1;
    };
    let Ok(database) = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
    else {
        eprintln!("Falhou: connection_failed");
        return 1;
    };
    match sqlx::query_as::<_, (bool, i64)>(
        "SELECT was_enabled, current_revision FROM tarantula.console_disable_maintenance()",
    )
    .fetch_one(&database)
    .await
    {
        Ok((true, revision)) => println!(
            "Manutenção desligada (revisão {revision}). Um SERVER em execução a relê em até {} s.",
            RELOAD_EVERY.as_secs()
        ),
        Ok((false, revision)) => println!("A manutenção já estava desligada (revisão {revision})."),
        Err(_) => {
            eprintln!("Falhou: routine_failed (o banco está migrado até a 0521?)");
            return 1;
        }
    }
    0
}

/// De quanto em quanto tempo o SERVER relê o estado do banco (a saída de emergência é outro processo).
pub const RELOAD_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// Relê o estado até o desligamento. Falha de leitura mantém o estado em memória (nunca "sem manutenção" por não ter lido);
/// `apply` só aceita revisão igual ou mais nova.
pub async fn run_reload(
    database: PgPool,
    every: std::time::Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(every) => {
                if load_into(Maintenance::installation(), &database).await.is_err() {
                    // Código fixo (nunca URL nem texto do erro); o último estado lido continua valendo.
                    eprintln!("maintenance: reload_failed (mantém o último estado lido)");
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::MigrationState;

    fn on(retry: u32) -> Maintenance {
        let maintenance = Maintenance::new();
        maintenance.apply(Snapshot {
            enabled: true,
            retry_after_seconds: retry,
            min_agent_protocol_minor: 0,
            revision: 2,
        });
        maintenance
    }

    #[test]
    fn only_reads_pass_while_it_is_on_and_everything_passes_while_it_is_off() {
        let maintenance = on(120);
        // Leitura: nunca. Controle positivo do mesmo cenário.
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert_eq!(
                maintenance.blocks(&method, "/api/v1/assets"),
                None,
                "{method}"
            );
        }
        // O resto, inclusive método desconhecido, é recusado com o prazo configurado.
        for method in ["POST", "PUT", "PATCH", "DELETE", "TRACE", "PROPFIND"] {
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            assert_eq!(
                maintenance.blocks(&method, "/api/v1/assets"),
                Some(120),
                "{method}"
            );
        }
        assert_eq!(
            Maintenance::new().blocks(&Method::POST, "/api/v1/assets"),
            None
        );
    }

    #[test]
    fn the_exemptions_are_exactly_three_and_exact() {
        let maintenance = on(60);
        for (method, path) in [
            (Method::PATCH, "/api/v1/maintenance"),
            (Method::POST, "/api/v1/auth/login"),
            (Method::POST, "/api/v1/auth/logout"),
        ] {
            assert_eq!(maintenance.blocks(&method, path), None, "{method} {path}");
        }
        // Parecidas, mas outras: recusadas (método, prefixo, sufixo, caixa, rota irmã).
        for (method, path) in [
            (Method::PUT, "/api/v1/maintenance"),
            (Method::POST, "/api/v1/maintenance"),
            (Method::PATCH, "/api/v1/maintenance/"),
            (Method::PATCH, "/api/v1/maintenance/x"),
            (Method::PATCH, "/api/v1/Maintenance"),
            (Method::POST, "/api/v1/auth/login/x"),
            (Method::POST, "/api/v1/auth/password"),
            (Method::POST, "/api/v1/auth/totp"),
            (Method::DELETE, "/api/v1/auth/sessions/abc"),
            (Method::PATCH, "/api/v1/instance"),
            (Method::POST, "/api/v1/organizations"),
        ] {
            assert_eq!(
                maintenance.blocks(&method, path),
                Some(60),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn an_older_revision_never_undoes_a_newer_one() {
        let maintenance = Maintenance::new();
        let state = |enabled, revision| Snapshot {
            enabled,
            retry_after_seconds: 300,
            min_agent_protocol_minor: 0,
            revision,
        };
        maintenance.apply(state(false, 5));
        maintenance.apply(state(true, 6));
        maintenance.apply(state(false, 5));
        assert!(maintenance.snapshot().enabled);
        maintenance.apply(state(false, 7));
        assert!(!maintenance.snapshot().enabled);
    }

    #[test]
    fn the_agent_floor_is_a_floor_on_the_negotiated_minor() {
        let maintenance = Maintenance::new();
        assert!(
            !maintenance.agent_below_floor(0),
            "sem piso, ninguém é barrado"
        );
        maintenance.apply(Snapshot {
            min_agent_protocol_minor: 4,
            revision: 1,
            ..Snapshot::INITIAL
        });
        for below in [0, 1, 2, 3] {
            assert!(maintenance.agent_below_floor(below), "{below}");
        }
        for ok in [4, 5, 9] {
            assert!(!maintenance.agent_below_floor(ok), "{ok}");
        }
    }

    fn state(pending: &[i64], mismatch: &[i64], missing: &[i64], dirty: &[i64]) -> MigrationState {
        MigrationState {
            applied: 10,
            latest_applied: 100,
            pending: pending.iter().map(|v| (*v, "x".to_owned())).collect(),
            checksum_mismatch: mismatch.to_vec(),
            missing_in_binary: missing.to_vec(),
            dirty: dirty.to_vec(),
        }
    }

    #[test]
    fn the_rollback_fits_only_a_schema_the_binary_knows() {
        // Controle positivo: em dia e com pendente (o binário só é mais antigo que o código novo) cabem.
        assert!(rollback_compatible(&state(&[], &[], &[], &[])));
        assert!(rollback_compatible(&state(&[520], &[], &[], &[])));
        // Esquema à frente, migração alterada ou incompleta: não cabe.
        assert!(!rollback_compatible(&state(&[], &[], &[520], &[])));
        assert!(!rollback_compatible(&state(&[], &[7], &[], &[])));
        assert!(!rollback_compatible(&state(&[], &[], &[], &[9])));
    }

    #[test]
    fn the_verdict_and_the_exit_code_follow_the_worst_finding() {
        for (found, verdict, code) in [
            (state(&[], &[], &[], &[]), "up_to_date", 0),
            (state(&[520], &[], &[], &[]), "upgrade_pending", 3),
            (state(&[520], &[], &[510], &[]), "schema_ahead", 4),
            (state(&[], &[7], &[510], &[]), "blocked", 4),
            (state(&[], &[], &[], &[9]), "blocked", 4),
        ] {
            assert_eq!(plan_verdict(&found), verdict);
            assert_eq!(plan_exit_code(verdict), code, "{verdict}");
        }
        // Banco ilegível: nunca "em dia".
        let (value, code) = plan_json(&Err("connection_failed"));
        assert_eq!((value["verdict"].as_str(), code), (Some("unknown"), 4));
        assert_eq!(value["rollback_compatible"], false);
    }
}
