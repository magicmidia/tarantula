//! Chaves de host SSH do AGENT (03-T5, DEC-127): o AGENT so entrega credencial a um equipamento
//! cuja chave de host esteja APROVADA para o ativo; qualquer outra chave e recusada antes da
//! autenticacao. Nada aqui aceita mudanca em silencio.
//!
//! * A decisao e uma funcao pura (`evaluate`): chaves conhecidas do ativo + chave vista + politica.
//! * Confianca so vem de uma linha `approved` com a MESMA impressao digital (SHA-256 da chave
//!   publica). Chave de outro algoritmo, candidata, revogada ou desconhecida nunca e confiavel.
//! * Chave diferente da aprovada (ou da candidata fixada, na politica `accept_first_report`) e
//!   `Changed`: falha, vira candidata para o administrador decidir e gera um alerta.
//! * As linhas ficam no SQLite da organizacao com selo AEAD (`OrganizationStore::seal`): o selo
//!   IMPEDE FORJAR (editar uma linha, promover uma candidata, copiar uma linha de outra organizacao
//!   ou ativo) e a linha que nao abre e ignorada, o que so tira confianca. A defesa contra REVERTER
//!   (devolver uma linha antiga que tinha selo valido, por exemplo uma chave aprovada depois
//!   revogada) vem do pacote assinado (02-T13): a `revision` da chave no SERVER e a revisao do
//!   pacote que a gravou entram na AAD do selo, e uma linha aprovada ou revogada so vale quando a
//!   revisao do pacote que a gravou e a do pacote CORRENTE (o piso, que so cresce). Uma linha antiga
//!   devolvida ao arquivo fica com a revisao de um pacote anterior e e ignorada. Restaurar o arquivo
//!   INTEIRO (linhas e piso juntos) nao e detectado: e do ambiente (CONTRATO-OND-03, "Pacote de
//!   operacao"). Apagar linhas so tira confianca.
//! * Qualquer erro de armazenamento recusa a conexao (falha fechada).
//! * Tipos de chave: so a lista canonica (`CANONICAL_ALGORITHMS`), a mesma do SERVER; sinonimos de
//!   assinatura como `rsa-sha2-512` nao sao tipos de chave.
//!
//! A chave aprovada chega ao AGENT pelo pacote assinado do SERVER (`replace_delivered`, chamada por
//! `package::install` na MESMA transacao do pacote). `install` segue como porta local de laboratorio
//! (quem a chama deve ter verificado a origem) e grava com a revisao do pacote corrente.
//!
//! Entrega ao SERVER (A6): a sessao de sincronizacao envia as candidatas e as chaves dos alertas num
//! `HostKeyReport` (`report_batch`, deduplicado, limite por quadro) e so as marca como entregues
//! (`mark_reported`) depois do `HostKeyReportAck` com `stored`. O SERVER grava como candidata pendente e
//! alerta a mudanca; NUNCA aprova: a aprovacao segue manual e auditada.

use std::{future::Future, pin::Pin, sync::Arc};

use crate::spool::{OrganizationStore, package_floor};

/// Candidatas por ativo guardadas ao mesmo tempo; as demais so recusam a conexao (um equipamento
/// hostil nao enche o banco apresentando uma chave nova a cada tentativa).
pub const MAX_CANDIDATES_PER_ASSET: usize = 8;
/// Tipos de chave de host que o AGENT e o SERVER aceitam (o CHECK das migrações repete a lista).
pub const CANONICAL_ALGORITHMS: [&str; 5] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
];

pub fn is_canonical_algorithm(algorithm: &str) -> bool {
    CANONICAL_ALGORITHMS.contains(&algorithm)
}

const FINGERPRINT_LEN: usize = 50;
const FINGERPRINT_PREFIX: &str = "SHA256:";

/// O que fazer com uma chave que ainda nao foi aprovada (configuravel por ativo).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Padrao: recusa e reporta a chave vista para aprovacao.
    Deny,
    /// Guarda a primeira chave vista como candidata FIXADA (nao aprovada) e reporta; uma chave
    /// diferente enquanto a candidata nao e decidida e mudanca (alerta). Tambem nao coleta.
    AcceptFirstReport,
}

impl HostKeyPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::AcceptFirstReport => "accept_first_report",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "deny" => Some(Self::Deny),
            "accept_first_report" => Some(Self::AcceptFirstReport),
            _ => None,
        }
    }
}

/// `SHA256:` + 43 caracteres base64 sem preenchimento (o formato de `ssh-keygen -lf`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Fingerprint(String);

impl Fingerprint {
    pub fn parse(text: &str) -> Option<Self> {
        let body = text.strip_prefix(FINGERPRINT_PREFIX)?;
        (text.len() == FINGERPRINT_LEN
            && body
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/'))
        .then(|| Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyState {
    Candidate,
    Approved,
    Revoked,
}

impl KeyState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::Approved => "approved",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "candidate" => Some(Self::Candidate),
            "approved" => Some(Self::Approved),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownKey {
    pub algorithm: String,
    pub fingerprint: Fingerprint,
    pub state: KeyState,
}

/// A chave que o equipamento apresentou.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenKey {
    pub algorithm: String,
    pub fingerprint: Fingerprint,
}

/// Motivo da recusa. Texto estatico em `code()`: nunca carrega dados do equipamento.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKeyReject {
    /// Diferente da chave que o AGENT esperava: possivel interceptacao ou troca de chave. Alerta.
    Changed { expected: Fingerprint },
    /// Nenhuma chave aprovada (candidata registrada para o administrador).
    Unapproved,
    /// Ja vista e reportada; falta o administrador aprovar.
    PendingApproval,
    /// Chave revogada voltou a ser apresentada. Alerta.
    Revoked,
    /// Certificado de host ou tipo de chave que o AGENT nao avalia.
    UnsupportedKey,
    /// Armazenamento indisponivel: sem como decidir, recusa.
    Unavailable,
}

impl HostKeyReject {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Changed { .. } => "host_key_changed",
            Self::Unapproved => "host_key_unapproved",
            Self::PendingApproval => "host_key_pending_approval",
            Self::Revoked => "host_key_revoked",
            Self::UnsupportedKey => "host_key_unsupported",
            Self::Unavailable => "host_key_store_unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record {
    Nothing,
    /// A chave ja existe: atualiza `last_seen` e `seen_count`.
    BumpSeen,
    AddCandidate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlertKind {
    Changed { expected: Fingerprint },
    RevokedSeen,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub reject: Option<HostKeyReject>,
    pub record: Record,
    pub alert: Option<AlertKind>,
}

/// Decide se `seen` e confiavel para o ativo cujas chaves conhecidas sao `known`. Funcao pura.
pub fn evaluate(known: &[KnownKey], seen: &SeenKey, policy: HostKeyPolicy) -> Evaluation {
    if let Some(key) = known.iter().find(|key| key.fingerprint == seen.fingerprint) {
        return match key.state {
            // Confianca vem exclusivamente daqui: mesma impressao digital E estado aprovado.
            KeyState::Approved => Evaluation {
                reject: None,
                record: Record::BumpSeen,
                alert: None,
            },
            KeyState::Candidate => Evaluation {
                reject: Some(HostKeyReject::PendingApproval),
                record: Record::BumpSeen,
                alert: None,
            },
            KeyState::Revoked => Evaluation {
                reject: Some(HostKeyReject::Revoked),
                record: Record::BumpSeen,
                alert: Some(AlertKind::RevokedSeen),
            },
        };
    }
    let candidates = known
        .iter()
        .filter(|key| key.state == KeyState::Candidate)
        .count();
    let record = if candidates < MAX_CANDIDATES_PER_ASSET {
        Record::AddCandidate
    } else {
        Record::Nothing
    };
    // Com chave aprovada, qualquer outra e mudanca (inclusive de outro algoritmo: o AGENT nao
    // sabe se o equipamento trocou de chave ou se alguem esta no meio). Sem aprovada, a politica
    // `accept_first_report` fixa a candidata e trata a diferente do mesmo jeito.
    let pinned = known
        .iter()
        .find(|key| key.state == KeyState::Approved && key.algorithm == seen.algorithm)
        .or_else(|| known.iter().find(|key| key.state == KeyState::Approved))
        .or_else(|| {
            (policy == HostKeyPolicy::AcceptFirstReport)
                .then(|| known.iter().find(|key| key.state == KeyState::Candidate))
                .flatten()
        });
    match pinned {
        Some(expected) => Evaluation {
            reject: Some(HostKeyReject::Changed {
                expected: expected.fingerprint.clone(),
            }),
            record,
            alert: Some(AlertKind::Changed {
                expected: expected.fingerprint.clone(),
            }),
        },
        None => Evaluation {
            reject: Some(HostKeyReject::Unapproved),
            record,
            alert: None,
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyError {
    InvalidInput,
    /// Uma chave revogada nao volta a outro estado.
    RevokedIsFinal,
    /// Uma chave aprovada nao volta a candidata (como no SERVER).
    CannotDowngrade,
    Store,
}

impl HostKeyError {
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "host_key_invalid_input",
            Self::RevokedIsFinal => "host_key_revoked_is_final",
            Self::CannotDowngrade => "host_key_cannot_downgrade",
            Self::Store => "host_key_store_error",
        }
    }
}

impl From<sqlx::Error> for HostKeyError {
    fn from(_: sqlx::Error) -> Self {
        Self::Store
    }
}

impl From<crate::spool::SpoolError> for HostKeyError {
    fn from(_: crate::spool::SpoolError) -> Self {
        Self::Store
    }
}

/// Quem confere a chave de host durante a negociacao do transporte.
pub trait HostKeyCheck: Send + Sync {
    fn check<'a>(
        &'a self,
        seen: SeenKey,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostKeyReject>> + Send + 'a>>;
}

/// Confere contra o SQLite da organizacao, no nome de um ativo.
pub struct HostKeyBinding {
    store: Arc<OrganizationStore>,
    asset_id: String,
    policy: HostKeyPolicy,
    now_unix: i64,
}

impl HostKeyBinding {
    pub fn new(
        store: Arc<OrganizationStore>,
        asset_id: &str,
        policy: HostKeyPolicy,
        now_unix: i64,
    ) -> Result<Self, HostKeyError> {
        valid_asset_id(asset_id)?;
        Ok(Self {
            store,
            asset_id: asset_id.to_owned(),
            policy,
            now_unix,
        })
    }

    /// Tipos de chave aprovados do ativo: vao para `SshConfig::known_host_key_algorithms`, para a
    /// negociacao oferecer primeiro o que o AGENT conhece (como o OpenSSH com `known_hosts`).
    pub async fn approved_algorithms(&self) -> Result<Vec<String>, HostKeyError> {
        approved_algorithms(&self.store, &self.asset_id).await
    }
}

impl HostKeyCheck for HostKeyBinding {
    fn check<'a>(
        &'a self,
        seen: SeenKey,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostKeyReject>> + Send + 'a>> {
        Box::pin(check(
            &self.store,
            &self.asset_id,
            seen,
            self.policy,
            self.now_unix,
        ))
    }
}

pub(crate) fn valid_asset_id(asset_id: &str) -> Result<(), HostKeyError> {
    if asset_id.is_empty()
        || asset_id.len() > 64
        || !asset_id.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(HostKeyError::InvalidInput);
    }
    Ok(())
}

/// A AAD do selo: a tupla que decide a confianca MAIS a revisao da chave no SERVER e a revisao do
/// pacote que a gravou (v2; as linhas da v1 nao abrem mais).
fn seal_aad(
    organization: &str,
    asset_id: &str,
    key: &KnownKey,
    server_revision: i64,
    package_revision: i64,
) -> Vec<u8> {
    let mut aad = b"tarantula-agent/host-key/v2".to_vec();
    for part in [
        organization,
        asset_id,
        key.algorithm.as_str(),
        key.fingerprint.as_str(),
        key.state.as_str(),
    ] {
        aad.push(0);
        aad.extend_from_slice(part.as_bytes());
    }
    aad.push(0);
    aad.extend_from_slice(&server_revision.to_be_bytes());
    aad.extend_from_slice(&package_revision.to_be_bytes());
    aad
}

/// Chaves do ativo cujo selo confere (as demais sao ignoradas: adulteracao so remove confianca).
/// O piso e as linhas saem da MESMA transacao de leitura: um pacote instalado entre as duas leituras
/// nao pode misturar o piso novo com as linhas antigas.
pub async fn known_keys(
    store: &OrganizationStore,
    asset_id: &str,
) -> Result<Vec<KnownKey>, HostKeyError> {
    let mut connection = store.pool().begin().await?;
    let floor = package_floor(&mut connection).await?;
    let rows = sqlx::query_as::<_, (String, String, String, Vec<u8>, i64, i64)>(
        "SELECT algorithm, fingerprint, state, sealed, server_revision, package_revision FROM host_keys WHERE asset_id = ?",
    )
    .bind(asset_id)
    .fetch_all(&mut *connection)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(
            |(algorithm, fingerprint, state, sealed, server_revision, package_revision)| {
                let key = KnownKey {
                    algorithm,
                    fingerprint: Fingerprint::parse(&fingerprint)?,
                    state: KeyState::parse(&state)?,
                };
                // Uma aprovada ou revogada de um pacote que nao e o corrente e uma linha antiga
                // devolvida ao arquivo: nao vale. Candidata nunca decide confianca.
                let current = key.state == KeyState::Candidate || package_revision == floor;
                (current
                    && store.verify_seal(
                        &seal_aad(
                            store.organization_id(),
                            asset_id,
                            &key,
                            server_revision,
                            package_revision,
                        ),
                        &sealed,
                    ))
                .then_some(key)
            },
        )
        .collect())
}

/// Tipos de chave com chave aprovada no ativo, sem repeticao, na ordem de gravacao.
pub async fn approved_algorithms(
    store: &OrganizationStore,
    asset_id: &str,
) -> Result<Vec<String>, HostKeyError> {
    let mut algorithms: Vec<String> = Vec::new();
    for key in known_keys(store, asset_id).await? {
        if key.state == KeyState::Approved && !algorithms.contains(&key.algorithm) {
            algorithms.push(key.algorithm);
        }
    }
    Ok(algorithms)
}

/// Avalia, persiste o que a avaliacao manda (candidata, contagem, alerta) e devolve o veredito.
pub async fn check(
    store: &OrganizationStore,
    asset_id: &str,
    seen: SeenKey,
    policy: HostKeyPolicy,
    now_unix: i64,
) -> Result<(), HostKeyReject> {
    if !is_canonical_algorithm(&seen.algorithm) {
        return Err(HostKeyReject::UnsupportedKey);
    }
    let persisted = async {
        let known = known_keys(store, asset_id).await?;
        let evaluation = evaluate(&known, &seen, policy);
        apply(store, asset_id, &seen, &evaluation, now_unix).await?;
        Ok::<_, HostKeyError>(evaluation)
    }
    .await
    .map_err(|_| HostKeyReject::Unavailable)?;
    match persisted.reject {
        None => Ok(()),
        Some(reject) => Err(reject),
    }
}

async fn apply(
    store: &OrganizationStore,
    asset_id: &str,
    seen: &SeenKey,
    evaluation: &Evaluation,
    now_unix: i64,
) -> Result<(), HostKeyError> {
    let mut transaction = store.pool().begin().await?;
    match evaluation.record {
        Record::Nothing => {}
        Record::BumpSeen => {
            sqlx::query(
                "UPDATE host_keys SET last_seen_unix = ?, seen_count = seen_count + 1 WHERE asset_id = ? AND fingerprint = ?",
            )
            .bind(now_unix)
            .bind(asset_id)
            .bind(seen.fingerprint.as_str())
            .execute(&mut *transaction)
            .await?;
        }
        Record::AddCandidate => {
            let key = KnownKey {
                algorithm: seen.algorithm.clone(),
                fingerprint: seen.fingerprint.clone(),
                state: KeyState::Candidate,
            };
            let sealed = store.seal(&seal_aad(store.organization_id(), asset_id, &key, 0, 0))?;
            // IGNORE: uma linha adulterada com a mesma chave nao derruba a recusa.
            sqlx::query(
                "INSERT OR IGNORE INTO host_keys (asset_id, algorithm, fingerprint, state, first_seen_unix, last_seen_unix, seen_count, reported, sealed) VALUES (?, ?, ?, 'candidate', ?, ?, 1, 0, ?)",
            )
            .bind(asset_id)
            .bind(&key.algorithm)
            .bind(key.fingerprint.as_str())
            .bind(now_unix)
            .bind(now_unix)
            .bind(sealed)
            .execute(&mut *transaction)
            .await?;
        }
    }
    if let Some(alert) = &evaluation.alert {
        let (kind, expected) = match alert {
            AlertKind::Changed { expected } => ("changed", Some(expected.as_str())),
            AlertKind::RevokedSeen => ("revoked_seen", None),
        };
        // Um alerta por (ativo, tipo, chave vista) ate ser entregue: reconectar nao enche a tabela.
        sqlx::query(
            "INSERT INTO host_key_alerts (asset_id, kind, algorithm, expected_fingerprint, seen_fingerprint, seen_unix) SELECT ?1, ?2, ?3, ?4, ?5, ?6 WHERE NOT EXISTS (SELECT 1 FROM host_key_alerts WHERE asset_id = ?1 AND kind = ?2 AND seen_fingerprint = ?5)",
        )
        .bind(asset_id)
        .bind(kind)
        .bind(&seen.algorithm)
        .bind(expected)
        .bind(seen.fingerprint.as_str())
        .bind(now_unix)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(())
}

/// Grava no AGENT o estado que o SERVER decidiu para uma chave (ver "Lacuna conhecida"). Uma
/// aprovada nova do mesmo algoritmo revoga a anterior; uma revogada nao volta a outro estado.
pub async fn install(
    store: &OrganizationStore,
    asset_id: &str,
    algorithm: &str,
    fingerprint: &Fingerprint,
    state: KeyState,
    now_unix: i64,
) -> Result<(), HostKeyError> {
    valid_asset_id(asset_id)?;
    if !is_canonical_algorithm(algorithm) {
        return Err(HostKeyError::InvalidInput);
    }
    let mut transaction = store.pool().begin().await?;
    let floor = package_floor(&mut transaction).await?;
    let current: Option<(String, String)> = sqlx::query_as(
        "SELECT state, algorithm FROM host_keys WHERE asset_id = ? AND fingerprint = ?",
    )
    .bind(asset_id)
    .bind(fingerprint.as_str())
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some((current_state, current_algorithm)) = &current {
        // A mesma impressao digital nao pertence a dois tipos de chave (o SERVER recusa igual).
        if current_algorithm != algorithm {
            return Err(HostKeyError::InvalidInput);
        }
        if current_state == "revoked" && state != KeyState::Revoked {
            return Err(HostKeyError::RevokedIsFinal);
        }
        if current_state == "approved" && state == KeyState::Candidate {
            return Err(HostKeyError::CannotDowngrade);
        }
    }
    if state == KeyState::Approved {
        let displaced: Vec<(String,)> = sqlx::query_as(
            "SELECT fingerprint FROM host_keys WHERE asset_id = ? AND algorithm = ? AND state = 'approved' AND fingerprint <> ?",
        )
        .bind(asset_id)
        .bind(algorithm)
        .bind(fingerprint.as_str())
        .fetch_all(&mut *transaction)
        .await?;
        for (old,) in displaced {
            let old = Fingerprint::parse(&old).ok_or(HostKeyError::Store)?;
            let key = KnownKey {
                algorithm: algorithm.to_owned(),
                fingerprint: old.clone(),
                state: KeyState::Revoked,
            };
            let sealed =
                store.seal(&seal_aad(store.organization_id(), asset_id, &key, 0, floor))?;
            sqlx::query(
                "UPDATE host_keys SET state = 'revoked', sealed = ?, server_revision = 0, package_revision = ? WHERE asset_id = ? AND fingerprint = ?",
            )
            .bind(sealed)
            .bind(floor)
            .bind(asset_id)
            .bind(old.as_str())
            .execute(&mut *transaction)
            .await?;
        }
    }
    let key = KnownKey {
        algorithm: algorithm.to_owned(),
        fingerprint: fingerprint.clone(),
        state,
    };
    let sealed = store.seal(&seal_aad(store.organization_id(), asset_id, &key, 0, floor))?;
    sqlx::query(
        "INSERT INTO host_keys (asset_id, algorithm, fingerprint, state, first_seen_unix, last_seen_unix, seen_count, reported, sealed, server_revision, package_revision) VALUES (?1, ?2, ?3, ?4, ?5, ?5, 0, 1, ?6, 0, ?7) ON CONFLICT (asset_id, fingerprint) DO UPDATE SET state = ?4, sealed = ?6, reported = 1, server_revision = 0, package_revision = ?7",
    )
    .bind(asset_id)
    .bind(algorithm)
    .bind(fingerprint.as_str())
    .bind(state.as_str())
    .bind(now_unix)
    .bind(sealed)
    .bind(floor)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Uma chave como o pacote a entrega: o estado que o SERVER decidiu e a revisao dela no SERVER.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveredKey {
    pub asset_id: String,
    pub algorithm: String,
    pub fingerprint: Fingerprint,
    pub state: KeyState,
    pub revision: u64,
}

/// Substitui TODAS as chaves aprovadas e revogadas pelas do pacote de revisao `package_revision`,
/// dentro da transacao de quem chama (o pacote inteiro e atomico, `package::install`). As candidatas
/// locais ficam. O pacote e o retrato completo: uma aprovada que ele nao lista deixa de existir.
/// Quem chama ja validou as entradas (ativo, tipo, impressao digital, no maximo uma aprovada por
/// ativo e tipo).
pub(crate) async fn replace_delivered(
    connection: &mut sqlx::SqliteConnection,
    store: &OrganizationStore,
    keys: &[DeliveredKey],
    package_revision: u64,
    now_unix: i64,
) -> Result<(), HostKeyError> {
    let package_revision =
        i64::try_from(package_revision).map_err(|_| HostKeyError::InvalidInput)?;
    sqlx::query("DELETE FROM host_keys WHERE state IN ('approved', 'revoked')")
        .execute(&mut *connection)
        .await?;
    for delivered in keys {
        if delivered.state == KeyState::Candidate || !is_canonical_algorithm(&delivered.algorithm) {
            return Err(HostKeyError::InvalidInput);
        }
        valid_asset_id(&delivered.asset_id)?;
        let server_revision =
            i64::try_from(delivered.revision).map_err(|_| HostKeyError::InvalidInput)?;
        let key = KnownKey {
            algorithm: delivered.algorithm.clone(),
            fingerprint: delivered.fingerprint.clone(),
            state: delivered.state,
        };
        let sealed = store.seal(&seal_aad(
            store.organization_id(),
            &delivered.asset_id,
            &key,
            server_revision,
            package_revision,
        ))?;
        sqlx::query(
            "INSERT INTO host_keys (asset_id, algorithm, fingerprint, state, first_seen_unix, last_seen_unix, seen_count, reported, sealed, server_revision, package_revision) VALUES (?1, ?2, ?3, ?4, ?5, ?5, 0, 1, ?6, ?7, ?8) ON CONFLICT (asset_id, fingerprint) DO UPDATE SET algorithm = ?2, state = ?4, sealed = ?6, reported = 1, server_revision = ?7, package_revision = ?8",
        )
        .bind(&delivered.asset_id)
        .bind(&delivered.algorithm)
        .bind(delivered.fingerprint.as_str())
        .bind(delivered.state.as_str())
        .bind(now_unix)
        .bind(sealed)
        .bind(server_revision)
        .bind(package_revision)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateReport {
    pub asset_id: String,
    pub algorithm: String,
    pub fingerprint: Fingerprint,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
    pub seen_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertReport {
    pub id: i64,
    pub asset_id: String,
    pub kind: &'static str,
    pub algorithm: String,
    pub expected: Option<Fingerprint>,
    pub seen: Fingerprint,
    pub seen_unix: i64,
}

/// O que ainda nao foi entregue ao SERVER (candidatas novas e alertas), em ordem de chegada.
pub async fn pending_reports(
    store: &OrganizationStore,
    limit: u32,
) -> Result<(Vec<CandidateReport>, Vec<AlertReport>), HostKeyError> {
    let limit = i64::from(limit.clamp(1, 1000));
    let candidates = sqlx::query_as::<_, (String, String, String, i64, i64, i64)>(
        "SELECT asset_id, algorithm, fingerprint, first_seen_unix, last_seen_unix, seen_count FROM host_keys WHERE reported = 0 AND state = 'candidate' ORDER BY first_seen_unix, asset_id, fingerprint LIMIT ?",
    )
    .bind(limit)
    .fetch_all(store.pool())
    .await?
    .into_iter()
    .filter_map(|(asset_id, algorithm, fingerprint, first, last, count)| {
        Some(CandidateReport {
            asset_id,
            algorithm,
            fingerprint: Fingerprint::parse(&fingerprint)?,
            first_seen_unix: first,
            last_seen_unix: last,
            seen_count: count,
        })
    })
    .collect();
    let alerts = sqlx::query_as::<_, (i64, String, String, String, Option<String>, String, i64)>(
        "SELECT id, asset_id, kind, algorithm, expected_fingerprint, seen_fingerprint, seen_unix FROM host_key_alerts ORDER BY id LIMIT ?",
    )
    .bind(limit)
    .fetch_all(store.pool())
    .await?
    .into_iter()
    .filter_map(|(id, asset_id, kind, algorithm, expected, seen, seen_unix)| {
        Some(AlertReport {
            id,
            asset_id,
            kind: if kind == "changed" { "changed" } else { "revoked_seen" },
            algorithm,
            expected: expected.as_deref().and_then(Fingerprint::parse),
            seen: Fingerprint::parse(&seen)?,
            seen_unix,
        })
    })
    .collect();
    Ok((candidates, alerts))
}

/// Marca como entregues (so depois de o SERVER confirmar a gravacao): a candidata passa a
/// `reported` e o alerta e apagado.
pub async fn mark_reported(
    store: &OrganizationStore,
    candidates: &[CandidateReport],
    alert_ids: &[i64],
) -> Result<(), HostKeyError> {
    let mut transaction = store.pool().begin().await?;
    for candidate in candidates {
        sqlx::query("UPDATE host_keys SET reported = 1 WHERE asset_id = ? AND fingerprint = ?")
            .bind(&candidate.asset_id)
            .bind(candidate.fingerprint.as_str())
            .execute(&mut *transaction)
            .await?;
    }
    for id in alert_ids {
        sqlx::query("DELETE FROM host_key_alerts WHERE id = ?")
            .bind(id)
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await?;
    Ok(())
}

/// What one `HostKeyReport` carries (A6): the keys seen, deduplicated, and what to mark as delivered when the SERVER
/// confirms it stored them.
#[derive(Debug, Default)]
pub struct ReportBatch {
    /// `(asset_id, algorithm, fingerprint)`, each key once even when several alerts name it.
    pub observations: Vec<(String, String, Fingerprint)>,
    pub candidates: Vec<CandidateReport>,
    pub alert_ids: Vec<i64>,
}

/// Candidates not yet delivered and the keys of the alerts (a different key than the approved one, a revoked one that
/// came back), at most `limit` of each list per call. Order of arrival; nothing is marked here.
pub async fn report_batch(
    store: &OrganizationStore,
    limit: u32,
) -> Result<ReportBatch, HostKeyError> {
    let (candidates, alerts) = pending_reports(store, limit).await?;
    let mut batch = ReportBatch::default();
    let mut push = |asset: &str, algorithm: &str, fingerprint: &Fingerprint| {
        let known = batch
            .observations
            .iter()
            .any(|(a, _, f)| a == asset && f == fingerprint);
        if !known {
            batch
                .observations
                .push((asset.to_owned(), algorithm.to_owned(), fingerprint.clone()));
        }
    };
    for candidate in &candidates {
        push(
            &candidate.asset_id,
            &candidate.algorithm,
            &candidate.fingerprint,
        );
    }
    for alert in &alerts {
        push(&alert.asset_id, &alert.algorithm, &alert.seen);
    }
    batch.alert_ids = alerts.iter().map(|alert| alert.id).collect();
    batch.candidates = candidates;
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(seed: char) -> Fingerprint {
        Fingerprint::parse(&format!("SHA256:{}", seed.to_string().repeat(43))).expect("fp")
    }

    fn known(algorithm: &str, seed: char, state: KeyState) -> KnownKey {
        KnownKey {
            algorithm: algorithm.to_owned(),
            fingerprint: fp(seed),
            state,
        }
    }

    fn seen(algorithm: &str, seed: char) -> SeenKey {
        SeenKey {
            algorithm: algorithm.to_owned(),
            fingerprint: fp(seed),
        }
    }

    const ED: &str = "ssh-ed25519";
    const RSA: &str = "ssh-rsa";

    #[test]
    fn only_an_approved_key_with_the_same_fingerprint_is_trusted() {
        for policy in [HostKeyPolicy::Deny, HostKeyPolicy::AcceptFirstReport] {
            let trusted = evaluate(
                &[known(ED, 'a', KeyState::Approved)],
                &seen(ED, 'a'),
                policy,
            );
            assert_eq!(trusted.reject, None);
            assert_eq!(trusted.alert, None);
            // Mesma impressao digital, mas candidata ou revogada: nunca confiavel.
            for state in [KeyState::Candidate, KeyState::Revoked] {
                let verdict = evaluate(&[known(ED, 'a', state)], &seen(ED, 'a'), policy);
                assert!(verdict.reject.is_some(), "{state:?}");
            }
        }
    }

    #[test]
    fn nothing_known_is_unapproved_in_both_policies_and_is_recorded_as_candidate() {
        for policy in [HostKeyPolicy::Deny, HostKeyPolicy::AcceptFirstReport] {
            let verdict = evaluate(&[], &seen(ED, 'a'), policy);
            assert_eq!(verdict.reject, Some(HostKeyReject::Unapproved));
            assert_eq!(verdict.record, Record::AddCandidate);
            assert_eq!(verdict.alert, None);
        }
    }

    #[test]
    fn a_different_key_than_the_approved_one_is_a_change_with_an_alert() {
        for policy in [HostKeyPolicy::Deny, HostKeyPolicy::AcceptFirstReport] {
            let verdict = evaluate(
                &[known(ED, 'a', KeyState::Approved)],
                &seen(ED, 'b'),
                policy,
            );
            assert_eq!(
                verdict.reject,
                Some(HostKeyReject::Changed { expected: fp('a') })
            );
            assert_eq!(
                verdict.alert,
                Some(AlertKind::Changed { expected: fp('a') })
            );
            assert_eq!(verdict.record, Record::AddCandidate);
        }
    }

    #[test]
    fn a_key_of_another_algorithm_does_not_ride_on_the_approved_one() {
        let verdict = evaluate(
            &[known(ED, 'a', KeyState::Approved)],
            &seen(RSA, 'b'),
            HostKeyPolicy::Deny,
        );
        assert_eq!(
            verdict.reject,
            Some(HostKeyReject::Changed { expected: fp('a') })
        );
        // O algoritmo igual e preferido como referencia do alerta.
        let verdict = evaluate(
            &[
                known(RSA, 'c', KeyState::Approved),
                known(ED, 'a', KeyState::Approved),
            ],
            &seen(ED, 'b'),
            HostKeyPolicy::Deny,
        );
        assert_eq!(
            verdict.reject,
            Some(HostKeyReject::Changed { expected: fp('a') })
        );
    }

    #[test]
    fn accept_first_report_pins_the_candidate_and_deny_does_not() {
        let pinned = [known(ED, 'a', KeyState::Candidate)];
        let pin = evaluate(&pinned, &seen(ED, 'b'), HostKeyPolicy::AcceptFirstReport);
        assert_eq!(
            pin.reject,
            Some(HostKeyReject::Changed { expected: fp('a') })
        );
        assert!(pin.alert.is_some());
        let deny = evaluate(&pinned, &seen(ED, 'b'), HostKeyPolicy::Deny);
        assert_eq!(deny.reject, Some(HostKeyReject::Unapproved));
        assert_eq!(deny.alert, None);
        // A propria candidata e so "pendente", sem alerta.
        let again = evaluate(&pinned, &seen(ED, 'a'), HostKeyPolicy::AcceptFirstReport);
        assert_eq!(again.reject, Some(HostKeyReject::PendingApproval));
        assert_eq!(again.alert, None);
    }

    #[test]
    fn a_revoked_key_that_comes_back_alerts() {
        let verdict = evaluate(
            &[known(ED, 'a', KeyState::Revoked)],
            &seen(ED, 'a'),
            HostKeyPolicy::Deny,
        );
        assert_eq!(verdict.reject, Some(HostKeyReject::Revoked));
        assert_eq!(verdict.alert, Some(AlertKind::RevokedSeen));
    }

    #[test]
    fn candidates_are_capped_per_asset() {
        let many: Vec<KnownKey> = "abcdefgh"
            .chars()
            .map(|seed| known(ED, seed, KeyState::Candidate))
            .collect();
        assert_eq!(many.len(), MAX_CANDIDATES_PER_ASSET);
        let verdict = evaluate(&many, &seen(ED, 'z'), HostKeyPolicy::Deny);
        assert_eq!(verdict.reject, Some(HostKeyReject::Unapproved));
        assert_eq!(verdict.record, Record::Nothing);
        let verdict = evaluate(&many[..7], &seen(ED, 'z'), HostKeyPolicy::Deny);
        assert_eq!(verdict.record, Record::AddCandidate);
    }

    #[test]
    fn fingerprints_have_the_openssh_shape() {
        assert!(Fingerprint::parse(&format!("SHA256:{}", "A".repeat(43))).is_some());
        for bad in [
            format!("SHA256:{}", "A".repeat(42)),
            format!("SHA256:{}", "A".repeat(44)),
            format!("MD5:{}", "A".repeat(46)),
            format!("SHA256:{}=", "A".repeat(42)),
            format!("SHA256:{}\n", "A".repeat(42)),
            String::new(),
        ] {
            assert!(Fingerprint::parse(&bad).is_none(), "{bad:?}");
        }
    }
}
