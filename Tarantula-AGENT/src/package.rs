//! Pacote de operacao assinado do SERVER (02-T13, protocolo 1.3): o lado do AGENT.
//!
//! O SERVER entrega, por organizacao, um retrato COMPLETO do que este AGENT pode fazer: os ativos que
//! atende, as agendas de status (ativas e revogadas), as chaves de host SSH aprovadas e revogadas, os
//! dois interruptores do Telnet e as referencias de credencial por ativo. Aqui, ANTES de gravar
//! qualquer coisa ([`PackageVerifier::verify`]):
//!
//! 1. tamanhos; 2. a assinatura Ed25519 do SERVER sobre os bytes EXATOS do corpo, com uma das ate DUAS
//!    chaves publicas configuradas (rotacao; o `key_id` so ESCOLHE a chave, nunca valida nada) e so
//!    entao o corpo e decodificado; 3. destino: este AGENT e esta organizacao; 4. campos bem formados e
//!    tetos; 5. a validade COMPROVADA no futuro com tempo confiavel (DEC-036: sem ele nada se instala e
//!    a validade nunca e estendida) e uma emissao que nao esta no futuro.
//!
//! So entao [`install`] grava, numa UNICA transacao do SQLite da organizacao: o piso (a revisao do
//! pacote, que so cresce), as chaves de host (com a revisao do SERVER e a do pacote no selo), as
//! agendas (o pacote e AUTORITATIVO para elas: substitui a configuracao na mesma revisao, porque o
//! SERVER nao muda a revisao quando o endereco do ativo muda) e o proprio pacote. Falhou algo no meio,
//! nada muda: o pacote valido anterior segue valendo (nunca se troca um pacote valido por um
//! incompleto). O ACK ao SERVER so sai depois.
//!
//! Erro isolado por secao (revisao A1): uma agenda ruim, ou a secao de chaves de host, e DESCARTADA e
//! contada (`Installed::schedules_rejected`, `host_keys_dropped`), sem recusar as demais secoes; o que a
//! secao descartada autorizava deixa de valer (falha fechada). Os ativos e as referencias de credencial
//! definem o que o AGENT pode operar e o corpo assinado e guardado inteiro: erro neles recusa o pacote.
//!
//! Decisao local de operar ([`gate`], [`PackageView::authorize`]): pacote vencido ou sem tempo
//! confiavel suspende tudo da organizacao; com a politica `organization` (DEC-026) um item vencido
//! sem renovacao (agenda ativa, referencia de credencial) tambem suspende tudo da organizacao; com a
//! politica padrao so o que depende do item vencido. Resultados ja coletados nunca sao tocados; o
//! motivo e o `code()` da [`Suspension`].
//!
//! Sem pacote nenhum jamais instalado, o AGENT segue como antes (agendas sem selo da 1.2): o piso e
//! a linha `operation_package`, que nunca e apagada.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use ring::{
    digest::{SHA256, digest},
    signature::{self, ED25519},
};
use sqlx::Row;
use tarantula_contracts::{
    agent_session::{
        CredentialReference, ExpirationPolicy, OperationPackage, OperationPackageBody,
        OrganizationState, PackageAck,
    },
    operation_package::{
        AGENT_ID_LEN, KEY_ID_LEN, MAX_ASSETS, MAX_BODY_BYTES, MAX_CREDENTIAL_REFERENCES,
        MAX_HOST_KEYS, MAX_ISSUE_SKEW_SECONDS, MAX_PACKAGE_VALIDITY_SECONDS,
        MAX_REVOKED_KEYS_PER_ASSET, MAX_STATUS_SCHEDULES, MIN_PACKAGE_VALIDITY_SECONDS,
        SIGNATURE_LEN, codec::decode_body, signing_input,
    },
};

use crate::{
    collector::{
        host_keys::{
            DeliveredKey, Fingerprint, KeyState, is_canonical_algorithm, replace_delivered,
        },
        telnet::TransportPolicy,
    },
    spool::{OrganizationId, OrganizationStore, ScheduleSource, SpoolError},
    status_scheduler::StatusSchedule,
    trusted_time::{TimeEvidence, TrustedTime, TrustedTimeGuard},
    vault::{ExpirationScope, TimeSource, Validity, judge},
};

/// Por que um pacote nao foi aceito. O `code()` e a lista fechada do `PackageAck` (o SERVER a repete).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageError {
    /// Tamanho, formato, campo fora do teto ou inconsistente com o proprio pacote ou com o estado local.
    Malformed,
    BadSignature,
    /// O `key_id` do pacote nao e o de nenhuma das chaves configuradas (rotacao nao concluida).
    UnknownKey,
    /// Outro AGENT ou outra organizacao.
    WrongDestination,
    /// A validade ja passou.
    Expired,
    /// Sem tempo confiavel (ou intervalo incerto): a validade nao se prova.
    TimeUnproven,
    /// Emitido depois do tempo comprovado (alem da tolerancia).
    NotYetValid,
    /// Revisao que nao avanca sobre o piso (ou igual com outro conteudo).
    Stale,
    StorageFailed,
}

impl PackageError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::BadSignature => "bad_signature",
            Self::UnknownKey => "unknown_key",
            Self::WrongDestination => "wrong_destination",
            Self::Expired => "expired",
            Self::TimeUnproven => "time_unproven",
            Self::NotYetValid => "not_yet_valid",
            Self::Stale => "stale_revision",
            Self::StorageFailed => "storage_failed",
        }
    }
}

impl fmt::Display for PackageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "operation package rejected: {}", self.code())
    }
}

impl std::error::Error for PackageError {}

impl From<sqlx::Error> for PackageError {
    fn from(_: sqlx::Error) -> Self {
        Self::StorageFailed
    }
}

impl From<SpoolError> for PackageError {
    fn from(error: SpoolError) -> Self {
        match error {
            // O pacote contradiz o que o AGENT ja sabe das agendas (revisao menor, conflito).
            SpoolError::InvalidStatusSchedule | SpoolError::StatusScheduleConflict => {
                Self::Malformed
            }
            _ => Self::StorageFailed,
        }
    }
}

impl From<crate::collector::host_keys::HostKeyError> for PackageError {
    fn from(error: crate::collector::host_keys::HostKeyError) -> Self {
        use crate::collector::host_keys::HostKeyError;
        match error {
            HostKeyError::InvalidInput => Self::Malformed,
            _ => Self::StorageFailed,
        }
    }
}

/// Por que uma operacao esta suspensa agora (DEC-026/036). `code()` e estavel e vai para o log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Suspension {
    /// O pacote venceu: nada que dependa dele pode rodar ate chegar outro.
    PackageExpired,
    /// Sem tempo confiavel (ou intervalo incerto): a validade nao se prova (DEC-036).
    TimeUnproven,
    /// Politica `organization`: um item (agenda ativa, referencia de credencial) venceu sem renovacao.
    OrganizationSuspended,
    /// O ativo nao esta entre os que o pacote atribui a este AGENT.
    NotAssigned,
    /// Politica padrao: todas as credenciais do ativo venceram.
    CredentialExpired,
    /// O pacote gravado nao confere com o selo local: falha fechada.
    PackageUnreadable,
    /// O SERVER suspendeu a organizacao (`organization_state` assinado no pacote, DEC-070/071): nenhuma escrita
    /// (nem `offline_ok`) e nenhuma coleta nova. Distinto de `OrganizationSuspended`, que e a politica DEC-026.
    OrganizationSuspendedByServer,
}

impl Suspension {
    pub fn code(self) -> &'static str {
        match self {
            Self::PackageExpired => "package_expired",
            Self::TimeUnproven => "package_time_unproven",
            Self::OrganizationSuspended => "organization_suspended_by_expiry",
            Self::NotAssigned => "asset_not_assigned",
            Self::CredentialExpired => "asset_credentials_expired",
            Self::PackageUnreadable => "package_unreadable",
            Self::OrganizationSuspendedByServer => "organization_suspended",
        }
    }
}

impl fmt::Display for Suspension {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for Suspension {}

// ---- verificacao -------------------------------------------------------------------------------

/// Chaves publicas do SERVER que o AGENT aceita ao mesmo tempo: a atual e a proxima (rotacao).
pub const MAX_TRUSTED_KEYS: usize = 2;

/// O identificador de uma chave: os primeiros bytes do SHA-256 da chave PUBLICA. So ESCOLHE qual das
/// chaves configuradas verifica o pacote; um identificador errado nunca torna um pacote valido.
pub fn key_id_of(public_key: &[u8; 32]) -> [u8; KEY_ID_LEN] {
    let mut id = [0_u8; KEY_ID_LEN];
    id.copy_from_slice(&digest(&SHA256, public_key).as_ref()[..KEY_ID_LEN]);
    id
}

/// O que o AGENT confia: as chaves publicas Ed25519 do SERVER (configuradas, uma ou duas) e a propria
/// identidade.
#[derive(Clone)]
pub struct PackageVerifier {
    server_signing_keys: Vec<[u8; 32]>,
    agent_instance_id: [u8; AGENT_ID_LEN],
}

enum ScheduleEntry {
    Active(StatusSchedule),
    Revoked { schedule_id: String, revision: u64 },
}

/// Um pacote que passou por todas as verificacoes e ainda nao foi gravado.
pub struct VerifiedPackage {
    body_bytes: Vec<u8>,
    signature: Vec<u8>,
    revision: u64,
    valid_until: i64,
    policy: ExpirationScope,
    verified_at_unix: i64,
    schedules: Vec<ScheduleEntry>,
    host_keys: Vec<DeliveredKey>,
    earliest_item_expiry: Option<i64>,
    schedules_rejected: usize,
    host_keys_dropped: bool,
    /// `organization_state` do corpo assinado: qualquer valor que nao seja ATIVO (0) e suspensa (falha fechada).
    organization_suspended: bool,
}

impl fmt::Debug for VerifiedPackage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedPackage")
            .field("revision", &self.revision)
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

impl VerifiedPackage {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn valid_until_unix_seconds(&self) -> i64 {
        self.valid_until
    }
}

impl PackageVerifier {
    pub fn new(server_signing_key: [u8; 32], agent_instance_id: [u8; AGENT_ID_LEN]) -> Self {
        Self {
            server_signing_keys: vec![server_signing_key],
            agent_instance_id,
        }
    }

    /// Com ate `MAX_TRUSTED_KEYS` chaves (a atual e a proxima, na rotacao). `None`: nenhuma, ou mais.
    pub fn with_keys(
        server_signing_keys: &[[u8; 32]],
        agent_instance_id: [u8; AGENT_ID_LEN],
    ) -> Option<Self> {
        (1..=MAX_TRUSTED_KEYS)
            .contains(&server_signing_keys.len())
            .then(|| Self {
                server_signing_keys: server_signing_keys.to_vec(),
                agent_instance_id,
            })
    }

    /// Verifica o pacote recebido para `organization`. Nada e gravado.
    pub fn verify(
        &self,
        organization: &OrganizationId,
        package: &OperationPackage,
        time: &dyn TimeSource,
    ) -> Result<VerifiedPackage, PackageError> {
        // 1. Tamanhos.
        if package.signature.len() != SIGNATURE_LEN
            || package.body.is_empty()
            || package.body.len() > MAX_BODY_BYTES
        {
            return Err(PackageError::Malformed);
        }
        // 2. Autenticidade, antes de decodificar qualquer campo. O `key_id` escolhe a chave; quem valida
        // e a assinatura (um `key_id` que aponta para uma chave que nao assinou da `bad_signature`).
        if package.key_id.len() != KEY_ID_LEN {
            return Err(PackageError::Malformed);
        }
        let key = self
            .server_signing_keys
            .iter()
            .find(|key| key_id_of(key).as_slice() == package.key_id.as_slice())
            .ok_or(PackageError::UnknownKey)?;
        signature::UnparsedPublicKey::new(&ED25519, key)
            .verify(&signing_input(&package.body), &package.signature)
            .map_err(|_| PackageError::BadSignature)?;
        let body = decode_body(&package.body).map_err(|_| PackageError::Malformed)?;
        // 3. Destino: este AGENT, esta organizacao.
        if body.agent_instance_id != self.agent_instance_id
            || body.organization_id != organization.as_str().as_bytes()
        {
            return Err(PackageError::WrongDestination);
        }
        // 4. Campos do proprio pacote.
        let revision = Some(body.package_revision)
            .filter(|revision| (1..=(i64::MAX as u64) / 2).contains(revision))
            .ok_or(PackageError::Malformed)?;
        if body.binding_revision == 0 || body.binding_revision > i64::MAX as u64 {
            return Err(PackageError::Malformed);
        }
        body.valid_until_unix_seconds
            .checked_sub(body.issued_at_unix_seconds)
            .filter(|lifetime| {
                (MIN_PACKAGE_VALIDITY_SECONDS..=MAX_PACKAGE_VALIDITY_SECONDS).contains(lifetime)
            })
            .filter(|_| body.issued_at_unix_seconds >= 0)
            .ok_or(PackageError::Malformed)?;
        let policy = match ExpirationPolicy::try_from(body.expiration_policy) {
            Ok(ExpirationPolicy::AffectedOperations) => ExpirationScope::AffectedOperations,
            Ok(ExpirationPolicy::Organization) => ExpirationScope::Organization,
            _ => return Err(PackageError::Malformed),
        };
        // 5. Validade comprovada (DEC-036) e emissao que nao esta no futuro.
        let now = time.now();
        match judge(body.valid_until_unix_seconds, now) {
            Validity::Valid => {}
            Validity::Expired => return Err(PackageError::Expired),
            Validity::Unproven => return Err(PackageError::TimeUnproven),
        }
        let (earliest, _, latest) = now
            .and_then(|time| time.status_window(0))
            .ok_or(PackageError::TimeUnproven)?;
        if body.issued_at_unix_seconds > latest.saturating_add(MAX_ISSUE_SKEW_SECONDS) {
            return Err(PackageError::NotYetValid);
        }
        let sections = parse_sections(&body, organization)?;
        Ok(VerifiedPackage {
            body_bytes: package.body.clone(),
            signature: package.signature.clone(),
            revision,
            valid_until: body.valid_until_unix_seconds,
            policy,
            verified_at_unix: earliest,
            schedules: sections.schedules,
            host_keys: sections.host_keys,
            earliest_item_expiry: sections.earliest_item_expiry,
            schedules_rejected: sections.schedules_rejected,
            host_keys_dropped: sections.host_keys_dropped,
            organization_suspended: body.organization_state != OrganizationState::Active as i32,
        })
    }
}

struct Sections {
    schedules: Vec<ScheduleEntry>,
    host_keys: Vec<DeliveredKey>,
    earliest_item_expiry: Option<i64>,
    schedules_rejected: usize,
    host_keys_dropped: bool,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Uma agenda ativa do pacote, tipada; `None` se alguma regra falha.
fn parse_active_schedule(
    assignment: &tarantula_contracts::agent_session::StatusScheduleAssignment,
    assets: &HashSet<&str>,
) -> Option<StatusSchedule> {
    let ip: IpAddr = assignment.host.parse().ok()?;
    let port = u16::try_from(assignment.port)
        .ok()
        .filter(|port| *port != 0)?;
    if !assets.contains(assignment.asset_id.as_str()) {
        return None;
    }
    StatusSchedule::new(
        assignment.schedule_id.clone(),
        assignment.revision,
        assignment.asset_id.clone(),
        SocketAddr::new(ip, port),
        assignment.interval_seconds,
        assignment.next_due_at_unix_seconds,
        assignment.expires_at_unix_seconds,
        Duration::from_millis(u64::from(assignment.timeout_millis)),
    )
    .ok()
}

/// As chaves de host do pacote, tipadas. Tudo ou nada: `None` se UMA entrada falha (quem chama
/// descarta a secao inteira: sem chave aprovada nao ha confianca, a falha e fechada).
fn parse_host_keys(
    keys: &[tarantula_contracts::agent_session::HostKeyEntry],
    assets: &HashSet<&str>,
) -> Option<Vec<DeliveredKey>> {
    let mut parsed = Vec::with_capacity(keys.len());
    let mut seen_fingerprints = HashSet::with_capacity(keys.len());
    let mut approved = HashSet::new();
    let mut revoked_per_asset: HashMap<&str, usize> = HashMap::new();
    for key in keys {
        let state = match key.state.as_str() {
            "approved" => KeyState::Approved,
            "revoked" => KeyState::Revoked,
            _ => return None,
        };
        let fingerprint = Fingerprint::parse(&key.fingerprint)?;
        if !assets.contains(key.asset_id.as_str())
            || !is_canonical_algorithm(&key.algorithm)
            || key.revision == 0
            || key.revision > i64::MAX as u64
            || !seen_fingerprints.insert((key.asset_id.as_str(), key.fingerprint.as_str()))
        {
            return None;
        }
        match state {
            KeyState::Approved => {
                if !approved.insert((key.asset_id.as_str(), key.algorithm.as_str())) {
                    return None;
                }
            }
            _ => {
                let count = revoked_per_asset.entry(key.asset_id.as_str()).or_default();
                *count += 1;
                if *count > MAX_REVOKED_KEYS_PER_ASSET {
                    return None;
                }
            }
        }
        parsed.push(DeliveredKey {
            asset_id: key.asset_id.clone(),
            algorithm: key.algorithm.clone(),
            fingerprint,
            state,
            revision: key.revision,
        });
    }
    Some(parsed)
}

/// Valida e tipa cada secao. Ativos e credenciais: uma entrada ruim recusa o pacote inteiro. Agendas e
/// chaves de host: o erro e isolado (ver o topo do modulo). As agendas de COLETA (03-T14) acima dos tetos
/// das suas secoes nao recusam o pacote: elas nao valem (`schedule::parse`) e o resto segue.
fn parse_sections(
    body: &OperationPackageBody,
    organization: &OrganizationId,
) -> Result<Sections, PackageError> {
    let malformed = || PackageError::Malformed;
    if body.assets.len() > MAX_ASSETS
        || body.status_schedules.len() > MAX_STATUS_SCHEDULES
        || body.host_keys.len() > MAX_HOST_KEYS
        || body.credentials.len() > MAX_CREDENTIAL_REFERENCES
    {
        return Err(malformed());
    }
    let mut assets = HashSet::with_capacity(body.assets.len());
    for asset in &body.assets {
        // B7: o engine ID fixado e vazio (ainda nao ha) ou tem 5..32 octetos; outra coisa recusa o pacote (falha fechada).
        if !valid_id(&asset.asset_id)
            || !(asset.site_id.is_empty() || valid_id(&asset.site_id))
            || !(asset.snmp_engine_id.is_empty()
                || tarantula_contracts::snmp_engine::is_valid(&asset.snmp_engine_id))
            || !assets.insert(asset.asset_id.as_str())
        {
            return Err(malformed());
        }
    }

    // Um vencimento anterior a emissao ja estava vencido quando o pacote saiu: nao conta para a
    // politica `organization` (senao um perfil esquecido suspenderia a organizacao para sempre). O
    // filtro e do AGENT, nao do SERVER: uma lista vazia la seria falha aberta.
    let issued_at = body.issued_at_unix_seconds;
    let mut earliest: Option<i64> = None;
    let mut count_expiry = |expires_at: i64| {
        if expires_at > issued_at {
            earliest = Some(earliest.map_or(expires_at, |first| first.min(expires_at)));
        }
    };
    let mut schedules_rejected = 0_usize;
    let mut seen_schedules = HashSet::with_capacity(body.status_schedules.len());
    let mut schedules = Vec::with_capacity(body.status_schedules.len());
    for assignment in &body.status_schedules {
        if assignment.organization_id != organization.as_str().as_bytes()
            || !valid_id(&assignment.schedule_id)
            || !seen_schedules.insert(assignment.schedule_id.as_str())
        {
            schedules_rejected += 1;
            continue;
        }
        match assignment.status.as_str() {
            "revoked" => {
                if assignment.revision == 0 || assignment.revision > i64::MAX as u64 {
                    schedules_rejected += 1;
                    continue;
                }
                schedules.push(ScheduleEntry::Revoked {
                    schedule_id: assignment.schedule_id.clone(),
                    revision: assignment.revision,
                });
            }
            "active" => match parse_active_schedule(assignment, &assets) {
                Some(schedule) => {
                    count_expiry(assignment.expires_at_unix_seconds);
                    schedules.push(ScheduleEntry::Active(schedule));
                }
                None => schedules_rejected += 1,
            },
            _ => schedules_rejected += 1,
        }
    }

    let (host_keys, host_keys_dropped) = match parse_host_keys(&body.host_keys, &assets) {
        Some(keys) => (keys, false),
        None => (Vec::new(), true),
    };

    let mut seen_references = HashSet::with_capacity(body.credentials.len());
    for reference in &body.credentials {
        if !assets.contains(reference.asset_id.as_str())
            || !valid_id(&reference.credential_id)
            || !(1..=100).contains(&reference.priority)
            || reference.secret_revision == 0
            || reference.secret_revision > i64::MAX as u64
            || reference.expires_at_unix_seconds < 0
            || !seen_references.insert((
                reference.asset_id.as_str(),
                reference.credential_id.as_str(),
            ))
        {
            return Err(malformed());
        }
        if reference.expires_at_unix_seconds > 0 {
            count_expiry(reference.expires_at_unix_seconds);
        }
    }
    Ok(Sections {
        schedules,
        host_keys,
        earliest_item_expiry: earliest,
        schedules_rejected,
        host_keys_dropped,
    })
}

// ---- gravacao ----------------------------------------------------------------------------------

/// O que `install` fez.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Installed {
    pub revision: u64,
    /// Agendas gravadas ou revogadas pelo pacote.
    pub schedules_applied: usize,
    /// Agendas do pacote descartadas (mal formadas, ou que contradizem uma revisao mais nova ou uma
    /// revogacao mais nova que o AGENT ja tem): o que cada uma autorizava deixou de valer.
    pub schedules_rejected: usize,
    /// A secao de chaves de host era invalida e foi descartada: nenhuma chave de host e confiavel.
    pub host_keys_dropped: bool,
    /// O pacote ja era o corrente (mesma revisao e mesmos bytes): nada foi regravado.
    pub already_current: bool,
}

fn policy_text(policy: ExpirationScope) -> &'static str {
    match policy {
        ExpirationScope::AffectedOperations => "affected_operations",
        ExpirationScope::Organization => "organization",
    }
}

fn parse_policy(value: &str) -> Option<ExpirationScope> {
    match value {
        "affected_operations" => Some(ExpirationScope::AffectedOperations),
        "organization" => Some(ExpirationScope::Organization),
        _ => None,
    }
}

/// A AAD do selo da linha: organizacao, revisao, validade, politica, primeiro vencimento e o
/// SHA-256 do corpo e da assinatura.
#[allow(clippy::too_many_arguments)]
fn package_aad(
    organization: &str,
    revision: i64,
    valid_until: i64,
    policy: &str,
    earliest: Option<i64>,
    organization_suspended: bool,
    body_sha256: &[u8],
    signature_sha256: &[u8],
) -> Vec<u8> {
    let mut aad = b"tarantula-agent/operation-package/v1".to_vec();
    for part in [organization.as_bytes(), policy.as_bytes()] {
        aad.push(0);
        aad.extend_from_slice(part);
    }
    aad.push(0);
    aad.extend_from_slice(&revision.to_be_bytes());
    aad.extend_from_slice(&valid_until.to_be_bytes());
    aad.extend_from_slice(&earliest.unwrap_or(-1).to_be_bytes());
    // So quando suspensa: o selo de uma linha ativa e o de sempre, e editar a coluna para um lado ou para o outro
    // quebra o selo (a linha vira `PackageUnreadable`, falha fechada).
    if organization_suspended {
        aad.extend_from_slice(b"\0organization-suspended");
    }
    aad.extend_from_slice(body_sha256);
    aad.extend_from_slice(signature_sha256);
    aad
}

/// Grava o pacote verificado, tudo numa transacao: piso, chaves de host, agendas e o pacote. Revisao
/// menor que o piso (ou igual com outros bytes) e `Stale`; a mesma revisao com os mesmos bytes e
/// idempotente. Qualquer falha desfaz TUDO e o pacote anterior segue valendo.
pub async fn install(
    store: &OrganizationStore,
    package: &VerifiedPackage,
) -> Result<Installed, PackageError> {
    let revision = i64::try_from(package.revision).map_err(|_| PackageError::Malformed)?;
    let body_sha256 = digest(&SHA256, &package.body_bytes);
    let signature_sha256 = digest(&SHA256, &package.signature);
    let sealed = store.seal(&package_aad(
        store.organization_id(),
        revision,
        package.valid_until,
        policy_text(package.policy),
        package.earliest_item_expiry,
        package.organization_suspended,
        body_sha256.as_ref(),
        signature_sha256.as_ref(),
    ))?;

    let mut transaction = store.pool().begin().await?;
    let current = sqlx::query(
        "SELECT revision, body_sha256, signature FROM operation_package WHERE singleton = 1",
    )
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(row) = current {
        let floor: i64 = row.try_get("revision")?;
        if revision < floor {
            return Err(PackageError::Stale);
        }
        if revision == floor {
            let same_body: Vec<u8> = row.try_get("body_sha256")?;
            let same_signature: Vec<u8> = row.try_get("signature")?;
            if same_body == body_sha256.as_ref() && same_signature == package.signature {
                return Ok(Installed {
                    revision: package.revision,
                    schedules_applied: 0,
                    schedules_rejected: 0,
                    host_keys_dropped: false,
                    already_current: true,
                });
            }
            return Err(PackageError::Stale);
        }
    }

    replace_delivered(
        &mut transaction,
        store,
        &package.host_keys,
        package.revision,
        package.verified_at_unix,
    )
    .await?;

    // B7: o que o SERVER ja confirmou do engine aprendido passa a ser decidido pelo pacote (que o traz, ou nao, se o
    // administrador limpou o engine); o ainda nao relatado continua valendo localmente.
    sqlx::query("DELETE FROM snmp_engines WHERE kind = 'learned' AND reported = 1")
        .execute(&mut *transaction)
        .await?;

    let mut schedules_applied = 0;
    let mut schedules_rejected = package.schedules_rejected;
    let mut mentioned: BTreeSet<&str> = BTreeSet::new();
    for entry in &package.schedules {
        // Cada agenda num ponto de salvamento: uma que o armazenamento local recusa (revisao mais
        // velha que a conhecida, revogacao mais nova) desfaz so a si mesma, nao o pacote.
        sqlx::query("SAVEPOINT package_schedule")
            .execute(&mut *transaction)
            .await?;
        let (schedule_id, applied) = match entry {
            ScheduleEntry::Active(schedule) => (
                schedule.schedule_id.as_str(),
                store
                    .install_status_schedule_in(
                        &mut transaction,
                        schedule,
                        ScheduleSource::Package(package.revision),
                    )
                    .await,
            ),
            ScheduleEntry::Revoked {
                schedule_id,
                revision,
            } => (
                schedule_id.as_str(),
                store
                    .revoke_status_schedule_in(&mut transaction, schedule_id, *revision)
                    .await,
            ),
        };
        match applied {
            Ok(()) => {
                sqlx::query("RELEASE SAVEPOINT package_schedule")
                    .execute(&mut *transaction)
                    .await?;
                mentioned.insert(schedule_id);
                schedules_applied += 1;
            }
            Err(SpoolError::InvalidStatusSchedule | SpoolError::StatusScheduleConflict) => {
                sqlx::query("ROLLBACK TO SAVEPOINT package_schedule")
                    .execute(&mut *transaction)
                    .await?;
                sqlx::query("RELEASE SAVEPOINT package_schedule")
                    .execute(&mut *transaction)
                    .await?;
                schedules_rejected += 1;
            }
            Err(other) => return Err(other.into()),
        }
    }
    // O pacote e o retrato completo: uma agenda ativa que ele nao menciona (ou que foi descartada acima)
    // deixou de ser atribuida (ex.: o vinculo foi revogado). As ocorrencias em andamento sao canceladas
    // e a agenda sai; as ocorrencias ja concluidas ficam (identidade deterministica) e nenhuma marca de
    // revogacao e criada, porque o SERVER pode atribui-la de novo na mesma revisao.
    let active_locally: Vec<String> =
        sqlx::query_scalar("SELECT schedule_id FROM status_schedules WHERE status = 'active'")
            .fetch_all(&mut *transaction)
            .await?;
    for schedule_id in active_locally
        .iter()
        .filter(|id| !mentioned.contains(id.as_str()))
    {
        sqlx::query(
            "UPDATE status_schedule_runs SET state = 'cancelled', runner_id = NULL WHERE schedule_id = ? AND state = 'running'",
        )
        .bind(schedule_id)
        .execute(&mut *transaction)
        .await?;
        sqlx::query("DELETE FROM status_schedules WHERE schedule_id = ?")
            .bind(schedule_id)
            .execute(&mut *transaction)
            .await?;
    }

    let stored = sqlx::query(
        "INSERT INTO operation_package (singleton, revision, valid_until_unix, expiration_policy, earliest_item_expiry_unix, body, body_sha256, signature, sealed, organization_suspended) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT (singleton) DO UPDATE SET revision = ?1, valid_until_unix = ?2, expiration_policy = ?3, earliest_item_expiry_unix = ?4, body = ?5, body_sha256 = ?6, signature = ?7, sealed = ?8, organization_suspended = ?9 WHERE operation_package.revision < ?1",
    )
    .bind(revision)
    .bind(package.valid_until)
    .bind(policy_text(package.policy))
    .bind(package.earliest_item_expiry)
    .bind(&package.body_bytes)
    .bind(body_sha256.as_ref())
    .bind(&package.signature)
    .bind(sealed)
    .bind(package.organization_suspended)
    .execute(&mut *transaction)
    .await?;
    // O piso so sobe: nenhuma linha afetada e uma revisao que nao avancou (outra instalacao ganhou).
    if stored.rows_affected() != 1 {
        return Err(PackageError::Stale);
    }
    transaction.commit().await?;
    Ok(Installed {
        revision: package.revision,
        schedules_applied,
        schedules_rejected,
        host_keys_dropped: package.host_keys_dropped,
        already_current: false,
    })
}

/// A revisao do pacote instalado (o piso); 0 se nenhum foi instalado. E o que o hello informa.
pub async fn held_revision(store: &OrganizationStore) -> Result<u64, PackageError> {
    let revision: Option<i64> =
        sqlx::query_scalar("SELECT revision FROM operation_package WHERE singleton = 1")
            .fetch_optional(store.pool())
            .await?;
    Ok(revision.map_or(0, |revision| u64::try_from(revision).unwrap_or(0)))
}

/// Um pacote ja foi instalado alguma vez (o AGENT entrou no regime assinado: agendas sem selo da 1.2
/// deixam de valer).
pub async fn has_installed(store: &OrganizationStore) -> Result<bool, PackageError> {
    Ok(held_revision(store).await? > 0)
}

/// Verifica e instala um pacote recebido e devolve o ACK para o SERVER (`None` quando nem a revisao
/// pode ser lida para identificar o ACK). Nada sai antes de a transacao fechar.
pub async fn accept(
    store: &OrganizationStore,
    verifier: &PackageVerifier,
    package: &OperationPackage,
    time: &dyn TimeSource,
) -> (Option<PackageAck>, Result<Installed, PackageError>) {
    let outcome = match OrganizationId::new(store.organization_id()) {
        Ok(organization) => match verifier.verify(&organization, package, time) {
            Ok(verified) => install(store, &verified).await,
            Err(error) => Err(error),
        },
        Err(_) => Err(PackageError::Malformed),
    };
    // A revisao do ACK identifica o pacote para o SERVER; um corpo que nem decodifica nao tem ACK.
    let revision = decode_body(&package.body)
        .map(|body| body.package_revision)
        .unwrap_or(0);
    let ack = (revision > 0).then(|| PackageAck {
        organization_id: store.organization_id().as_bytes().to_vec(),
        package_revision: revision,
        stored: outcome.is_ok(),
        reason_code: outcome
            .as_ref()
            .err()
            .map(|error| error.code().to_owned())
            .unwrap_or_default(),
    });
    (ack, outcome)
}

// ---- leitura e decisao local -------------------------------------------------------------------

/// O resumo que as decisoes locais leem sem decodificar o corpo.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackageSummary {
    pub revision: u64,
    pub valid_until_unix: i64,
    pub expiration: ExpirationScope,
    pub earliest_item_expiry_unix: Option<i64>,
    /// O SERVER suspendeu a organizacao (selado junto com o resto).
    pub organization_suspended: bool,
}

/// O resumo gravado, com o selo conferido; `Ok(None)` se nenhum pacote foi instalado.
async fn read_summary(
    store: &OrganizationStore,
) -> Result<Option<(PackageSummary, Vec<u8>)>, Suspension> {
    let row = sqlx::query(
        "SELECT revision, valid_until_unix, expiration_policy, earliest_item_expiry_unix, body_sha256, signature, sealed, organization_suspended FROM operation_package WHERE singleton = 1",
    )
    .fetch_optional(store.pool())
    .await
    .map_err(|_| Suspension::PackageUnreadable)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let unreadable = |_| Suspension::PackageUnreadable;
    let revision: i64 = row.try_get("revision").map_err(unreadable)?;
    let valid_until: i64 = row.try_get("valid_until_unix").map_err(unreadable)?;
    let policy: String = row.try_get("expiration_policy").map_err(unreadable)?;
    let earliest: Option<i64> = row
        .try_get("earliest_item_expiry_unix")
        .map_err(unreadable)?;
    let body_sha256: Vec<u8> = row.try_get("body_sha256").map_err(unreadable)?;
    let signature: Vec<u8> = row.try_get("signature").map_err(unreadable)?;
    let sealed: Vec<u8> = row.try_get("sealed").map_err(unreadable)?;
    let organization_suspended: bool = row.try_get("organization_suspended").map_err(unreadable)?;
    let expiration = parse_policy(&policy).ok_or(Suspension::PackageUnreadable)?;
    if !store.verify_seal(
        &package_aad(
            store.organization_id(),
            revision,
            valid_until,
            &policy,
            earliest,
            organization_suspended,
            &body_sha256,
            digest(&SHA256, &signature).as_ref(),
        ),
        &sealed,
    ) {
        return Err(Suspension::PackageUnreadable);
    }
    Ok(Some((
        PackageSummary {
            revision: u64::try_from(revision).map_err(|_| Suspension::PackageUnreadable)?,
            valid_until_unix: valid_until,
            expiration,
            earliest_item_expiry_unix: earliest,
            organization_suspended,
        },
        body_sha256,
    )))
}

/// A decisao de DEC-026/036 sobre o pacote inteiro, para o tempo comprovado `time`.
fn evaluate(summary: &PackageSummary, time: Option<TrustedTime>) -> Result<(), Suspension> {
    // Antes do tempo: a suspensao feita pelo SERVER vale mesmo com o tempo nao comprovado (nao e adiamento).
    if summary.organization_suspended {
        return Err(Suspension::OrganizationSuspendedByServer);
    }
    match judge(summary.valid_until_unix, time) {
        Validity::Valid => {}
        Validity::Expired => return Err(Suspension::PackageExpired),
        Validity::Unproven => return Err(Suspension::TimeUnproven),
    }
    if summary.expiration == ExpirationScope::Organization
        && let Some(first) = summary.earliest_item_expiry_unix
    {
        match judge(first, time) {
            Validity::Valid => {}
            Validity::Expired => return Err(Suspension::OrganizationSuspended),
            Validity::Unproven => return Err(Suspension::TimeUnproven),
        }
    }
    Ok(())
}

/// O portao de TODA operacao da organizacao que depende do pacote (o escalonador de status chama
/// antes de reivindicar ocorrencias). Sem pacote jamais instalado: livre (regime da 1.2). Com pacote:
/// selo conferido (senao `PackageUnreadable`, falha fechada) e `evaluate`. Nunca toca resultados.
pub async fn gate(store: &OrganizationStore, time: Option<TrustedTime>) -> Result<(), Suspension> {
    match read_summary(store).await? {
        None => Ok(()),
        Some((summary, _)) => evaluate(&summary, time),
    }
}

/// O pacote corrente, com o selo e o hash do corpo conferidos e o corpo decodificado.
pub struct PackageView {
    summary: PackageSummary,
    body: OperationPackageBody,
}

/// Le o pacote corrente; `Ok(None)` se nenhum foi instalado.
pub async fn load_view(store: &OrganizationStore) -> Result<Option<PackageView>, Suspension> {
    let Some((summary, body_sha256)) = read_summary(store).await? else {
        return Ok(None);
    };
    let body: Vec<u8> =
        sqlx::query_scalar("SELECT body FROM operation_package WHERE singleton = 1")
            .fetch_one(store.pool())
            .await
            .map_err(|_| Suspension::PackageUnreadable)?;
    if digest(&SHA256, &body).as_ref() != body_sha256.as_slice() {
        return Err(Suspension::PackageUnreadable);
    }
    let body = decode_body(&body).map_err(|_| Suspension::PackageUnreadable)?;
    Ok(Some(PackageView { summary, body }))
}

impl PackageView {
    pub fn summary(&self) -> PackageSummary {
        self.summary
    }

    /// O corpo assinado (as agendas de coleta saem dele; 03-T14).
    pub fn body(&self) -> &OperationPackageBody {
        &self.body
    }

    /// Quando o SERVER emitiu o pacote.
    pub fn issued_at(&self) -> i64 {
        self.body.issued_at_unix_seconds
    }

    /// O pacote inteiro ainda vale agora? So a decisao de DEC-026/036 sobre ele (vencimento, politica
    /// `organization`), sem olhar um ativo: o terminal julga o pacote ANTES de ler qualquer campo da
    /// autorizacao (05-T8, passo 1).
    pub fn operational(&self, time: Option<TrustedTime>) -> Result<(), Suspension> {
        evaluate(&self.summary, time)
    }

    pub fn is_assigned(&self, asset_id: &str) -> bool {
        self.body
            .assets
            .iter()
            .any(|asset| asset.asset_id == asset_id)
    }

    pub fn site_of(&self, asset_id: &str) -> Option<&str> {
        self.body
            .assets
            .iter()
            .find(|asset| asset.asset_id == asset_id)
            .map(|asset| asset.site_id.as_str())
            .filter(|site| !site.is_empty())
    }

    /// Os DOIS interruptores do Telnet (DEC-038): o da organizacao e o do ativo. Ativo que o pacote
    /// nao atribui: tudo desligado.
    pub fn transport_policy(&self, asset_id: &str) -> TransportPolicy {
        let telnet_asset_enabled = self
            .body
            .assets
            .iter()
            .find(|asset| asset.asset_id == asset_id)
            .is_some_and(|asset| asset.telnet_asset_enabled);
        TransportPolicy {
            telnet_organization_enabled: self.body.telnet_organization_enabled,
            telnet_asset_enabled,
        }
    }

    /// As referencias de credencial do ativo, a de prioridade 1 primeiro.
    pub fn credential_references(&self, asset_id: &str) -> Vec<&CredentialReference> {
        let mut references: Vec<&CredentialReference> = self
            .body
            .credentials
            .iter()
            .filter(|reference| reference.asset_id == asset_id)
            .collect();
        references.sort_by_key(|reference| (reference.priority, reference.credential_id.clone()));
        references
    }

    /// Pode o AGENT operar neste ativo agora? `evaluate` (pacote vencido, tempo nao comprovado,
    /// politica `organization`), o ativo atribuido e, na politica padrao, o ativo ter ao menos uma
    /// credencial ainda valida (se tem referencias). A credencial em si e do cofre (`vault`).
    pub fn authorize(&self, asset_id: &str, time: Option<TrustedTime>) -> Result<(), Suspension> {
        evaluate(&self.summary, time)?;
        if !self.is_assigned(asset_id) {
            return Err(Suspension::NotAssigned);
        }
        let references = self.credential_references(asset_id);
        if references.is_empty() {
            return Ok(());
        }
        let mut unproven = false;
        for reference in &references {
            if reference.expires_at_unix_seconds == 0 {
                return Ok(());
            }
            match judge(reference.expires_at_unix_seconds, time) {
                Validity::Valid => return Ok(()),
                Validity::Unproven => unproven = true,
                Validity::Expired => {}
            }
        }
        Err(if unproven {
            Suspension::TimeUnproven
        } else {
            Suspension::CredentialExpired
        })
    }
}

// ---- tempo e monitor ---------------------------------------------------------------------------

/// O relogio da verificacao de pacotes e da decisao de operar: amostras AUTENTICADAS (NTS) oferecidas
/// por quem as colhe, passadas pelo `TrustedTimeGuard` a CADA leitura com o relogio monotonico de
/// agora. Uma amostra velha (acima de `MAX_EVIDENCE_AGE`), de outro boot ou que regride deixa de
/// provar qualquer coisa: `now()` devolve `None` e a validade nao se comprova (DEC-036).
pub struct SampledClock {
    guard: std::sync::Mutex<TrustedTimeGuard>,
    latest: std::sync::Mutex<Option<TimeEvidence>>,
}

impl SampledClock {
    pub fn new(boot_id: impl Into<String>) -> Option<Self> {
        Some(Self {
            guard: std::sync::Mutex::new(TrustedTimeGuard::new(boot_id)?),
            latest: std::sync::Mutex::new(None),
        })
    }

    /// Guarda a amostra mais recente (`None` apaga: a fonte falhou, nada se prova a partir de agora).
    pub fn offer(&self, evidence: Option<TimeEvidence>) {
        if let Ok(mut latest) = self.latest.lock() {
            *latest = evidence;
        }
    }
}

impl SampledClock {
    /// O tempo comprovado em `monotonic_now`. O limite superior e ALARGADO pelo tempo monotonico
    /// decorrido desde a amostra mais a deriva (como `NtsTimeSource::sample` faz com uma amostra em
    /// cache): sem isso uma amostra de ate 30 s afirmaria um limite superior que ja passou.
    fn time_at(&self, monotonic_now: std::time::Instant) -> Option<TrustedTime> {
        let evidence = self.latest.lock().ok()?.clone()?;
        let accepted = self
            .guard
            .lock()
            .ok()?
            .accept(Some(&evidence), monotonic_now)?;
        Some(accepted.widened_by(monotonic_now.duration_since(evidence.observed_at())))
    }
}

impl TimeSource for SampledClock {
    fn now(&self) -> Option<TrustedTime> {
        self.time_at(std::time::Instant::now())
    }
}

/// Registra no log, so quando muda, que as operacoes da organizacao foram suspensas pelo pacote (e por
/// que) ou retomadas (DEC-026/036: sinalizar o motivo, nunca estender prazo). Nao toca resultados.
pub async fn run_suspension_monitor(
    store: std::sync::Arc<OrganizationStore>,
    clock: std::sync::Arc<SampledClock>,
    log: crate::log::Logger,
    interval: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    use crate::log::Field;
    let mut last: Option<Suspension> = None;
    let mut ticks = tokio::time::interval(interval.max(Duration::from_millis(1)));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    return;
                }
            }
            _ = ticks.tick() => {
                let state = gate(&store, clock.now()).await.err();
                if state != last {
                    let organization = store.organization_id();
                    match state {
                        Some(reason) => log.warn(
                            "operations_suspended",
                            &[
                                ("organization", Field::Str(organization)),
                                ("reason", Field::Str(reason.code())),
                            ],
                        ),
                        None => log.info(
                            "operations_resumed",
                            &[("organization", Field::Str(organization))],
                        ),
                    }
                    last = state;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ack_codes_are_the_closed_list_of_the_server() {
        for error in [
            PackageError::Malformed,
            PackageError::BadSignature,
            PackageError::UnknownKey,
            PackageError::WrongDestination,
            PackageError::Expired,
            PackageError::TimeUnproven,
            PackageError::NotYetValid,
            PackageError::Stale,
            PackageError::StorageFailed,
        ] {
            assert!(
                [
                    "malformed",
                    "bad_signature",
                    "unknown_key",
                    "wrong_destination",
                    "expired",
                    "time_unproven",
                    "not_yet_valid",
                    "stale_revision",
                    "storage_failed",
                ]
                .contains(&error.code())
            );
        }
    }

    #[test]
    fn the_sampled_clock_widens_the_upper_bound_by_the_monotonic_time_since_the_sample() {
        // Review M2: a sample up to MAX_EVIDENCE_AGE old would otherwise claim an upper bound that has
        // already passed (the lower bound stays: time only advances).
        const NOW_SECONDS: i64 = 1_800_000_000;
        let clock = SampledClock::new("boot").unwrap();
        let now = std::time::Instant::now();
        let sample = |age: Duration| {
            TimeEvidence::authenticated_sample(
                NOW_SECONDS * 1_000,
                NOW_SECONDS * 1_000,
                "boot",
                now - age,
            )
        };
        clock.offer(sample(Duration::ZERO));
        let fresh = clock.time_at(now).expect("fresh sample");
        let (earliest, _, latest) = fresh.status_window(0).unwrap();
        assert_eq!((earliest, latest), (NOW_SECONDS, NOW_SECONDS + 1));
        // The same instant of proof, seen 20 s later, is a 20 s wide interval (plus drift).
        let later = clock
            .time_at(now + Duration::from_secs(20))
            .expect("still fresh");
        let (earliest, _, latest) = later.status_window(0).unwrap();
        assert_eq!(earliest, NOW_SECONDS, "the lower bound does not move");
        assert!(
            (NOW_SECONDS + 20..=NOW_SECONDS + 22).contains(&latest),
            "{latest}"
        );
    }

    #[test]
    fn ids_use_the_stored_alphabet() {
        assert!(valid_id("a-B_9"));
        for bad in ["", "a b", "a/b", "á", &"x".repeat(65)] {
            assert!(!valid_id(bad), "{bad:?}");
        }
    }
}
