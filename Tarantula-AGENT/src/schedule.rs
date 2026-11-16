//! Agendas de coleta (config e fatos) executadas do pacote assinado, offline (03-T14; DEC-006,
//! DEC-014, DEC-026, DEC-036, DEC-041).
//!
//! * **A definicao e o pacote.** O SERVER entrega, dentro do pacote de operacao assinado, a ULTIMA
//!   revisao de cada agenda que tem ativo atribuido a este AGENT, os modelos que elas nomeiam e os
//!   deslocamentos dos fusos das expressoes cron ao longo da janela do pacote. Nada mais diz ao
//!   AGENT o que rodar: sem SERVER, a agenda continua ate o pacote ou a autorizacao vencer.
//! * **Os slots sao os do SERVER.** `tarantula_contracts::schedule` e o mesmo codigo dos dois lados:
//!   cron com fuso (lacuna e sobreposicao do horario de verao incluidas), intervalo fixo, identidade
//!   da ocorrencia = hash(organizacao, ativo, agenda, revisao, instante UTC do slot).
//! * **Catch-up de UMA execucao.** Por (agenda, revisao, ativo) existe um cursor: o instante ate o qual
//!   os slots estao contabilizados. Quando o AGENT volta de uma indisponibilidade (processo parado,
//!   tempo sem prova, pacote suspenso) os slots perdidos viram UMA ocorrencia (o mais recente, com a
//!   contagem dos absorvidos) e o cursor anda ate agora: nunca uma tempestade de execucoes atrasadas.
//! * **Revisao so avanca.** `schedule_floor` guarda a maior revisao vista de cada agenda e se ela foi
//!   removida: revisao menor e recusada, e nada ressuscita uma agenda removida (tombstone).
//! * **Tempo e validade.** Nada e materializado sem tempo comprovado (DEC-036), com o pacote vencido ou
//!   suspenso (`package::gate`) ou com a autorizacao da revisao vencida (a do administrador, no pacote);
//!   o cursor nao anda enquanto isso: ao voltar a valer, os slots do intervalo viram UMA execucao.
//!
//! A execucao (credencial do cofre, chave de host aprovada, politica de transporte, coletor) e a de um
//! job do SERVER (`jobs.rs`): aqui so se decide QUANDO e O QUE; o resultado e uma linha de `agent_jobs`
//! com o mesmo id da ocorrencia, que o SERVER adota na proxima sessao.

use std::collections::{BTreeMap, HashMap, HashSet};

use sqlx::Row;
use tarantula_contracts::{
    agent_session::{CollectionScheduleEntry, OperationPackageBody},
    operation_package::{
        MAX_COLLECTION_SCHEDULES, MAX_SCHEDULE_ASSET_REFS, MAX_SCHEDULE_MODEL_BYTES,
        MAX_SCHEDULE_MODELS, MAX_SCHEDULE_ZONES,
    },
    schedule::{self, Cadence, ZoneRules},
};

use crate::{
    spool::OrganizationStore,
    trusted_time::TrustedTime,
    vault::{Validity, judge},
};

/// Tempo maximo de uma ocorrencia em execucao: sem SERVER nao ha lease, entao o AGENT para sozinho
/// (autocerca) depois do mesmo teto que o SERVER aplica a um job (`max_collection_job_seconds`).
pub const MAX_RUN_SECONDS: u64 = 3_600;
/// Um cursor novo comeca no maximo isto antes da emissao do pacote: o que uma agenda perdeu antes de o
/// AGENT conhece-la vira, no maximo, uma execucao.
const CATCH_UP_SECONDS: i64 = 86_400;
/// "Nenhum slot a vista": o cursor so volta a ser olhado quando o pacote muda.
const NEVER: i64 = i64::MAX;
/// Ate onde se procura o proximo slot de um cursor.
const LOOKAHEAD_SECONDS: i64 = 400 * 86_400;
/// Cursores avaliados por agenda e por tick.
const CURSOR_BATCH: i64 = 500;
/// Quanto tempo a memoria de uma ocorrencia ja executada fica (a identidade tambem esta no cursor).
const OCCURRENCE_MEMORY_SECONDS: i64 = 35 * 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Config,
    Facts,
    /// The neighbors table of the asset (05-T5): a job of the SERVER, never an occurrence of a schedule here (`parse` does
    /// not know it).
    Neighbors,
}

impl Kind {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "config" => Some(Self::Config),
            "facts" => Some(Self::Facts),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Facts => "facts",
            Self::Neighbors => "neighbors",
        }
    }

    /// O `kind` do job (e da atribuicao) correspondente.
    pub fn job_kind(self) -> &'static str {
        match self {
            Self::Config => "config.collect",
            Self::Facts => "facts.collect",
            Self::Neighbors => tarantula_contracts::job_kind::NEIGHBORS_COLLECT,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Active,
    Paused,
    Removed,
}

#[derive(Clone, Debug)]
pub struct AssetRef {
    pub asset_id: String,
    /// O pino TLS aprovado do ativo REST (SHA-256 do certificado), se houver.
    pub rest_pin: Option<[u8; 32]>,
    /// A porta de gerencia do ativo (1..=65535); 0: nenhuma, vale a do transporte do modelo.
    pub management_port: u32,
}

/// Uma agenda do pacote, tipada e validada.
#[derive(Clone, Debug)]
pub struct ScheduleDef {
    pub schedule_id: String,
    pub revision: u64,
    pub kind: Kind,
    pub state: State,
    pub model_sha256: [u8; 32],
    pub flow: String,
    pub cadence: Cadence,
    pub zone: ZoneRules,
    /// Nenhum slot antes disto.
    pub starts_at: i64,
    /// Nenhum slot em ou depois disto; 0: sem fim.
    pub ends_at: i64,
    /// A revisao existe a partir daqui: nenhum slot em ou antes disto e dela.
    pub effective_from: i64,
    /// Primeiro segundo SEM a autorizacao do administrador.
    pub authorized_until: i64,
    pub assets: Vec<AssetRef>,
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub defs: Vec<ScheduleDef>,
    /// Entradas descartadas por estarem mal formadas (o que elas autorizavam deixa de valer).
    pub rejected: usize,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Os tetos do pacote para as secoes de agendas. Excesso: as AGENDAS saem do pacote (falha fechada so
/// nelas: `parse` nao devolve nenhuma), mas o pacote continua valendo para o resto (ativos, status,
/// chaves de host, credenciais). O SERVER ja as deixa de fora e audita; isto e a segunda linha.
pub fn within_ceilings(body: &OperationPackageBody) -> bool {
    body.collection_schedules.len() <= MAX_COLLECTION_SCHEDULES
        && body
            .collection_schedules
            .iter()
            .map(|entry| entry.assets.len())
            .sum::<usize>()
            <= MAX_SCHEDULE_ASSET_REFS
        && body.schedule_models.len() <= MAX_SCHEDULE_MODELS
        && body
            .schedule_models
            .iter()
            .map(|model| model.canonical.len())
            .sum::<usize>()
            <= MAX_SCHEDULE_MODEL_BYTES
        && body.schedule_zones.len() <= MAX_SCHEDULE_ZONES
}

fn zones_of(body: &OperationPackageBody) -> HashMap<&str, ZoneRules> {
    body.schedule_zones
        .iter()
        .filter_map(|zone| {
            ZoneRules::new(
                &zone.name,
                zone.valid_from_unix_seconds,
                zone.valid_to_unix_seconds,
                zone.initial_offset_seconds,
                zone.transitions
                    .iter()
                    .map(|transition| (transition.at_unix_seconds, transition.offset_seconds))
                    .collect(),
            )
            .ok()
            .map(|rules| (zone.name.as_str(), rules))
        })
        .collect()
}

fn parse_entry(
    entry: &CollectionScheduleEntry,
    zones: &HashMap<&str, ZoneRules>,
    models: &HashSet<[u8; 32]>,
) -> Option<ScheduleDef> {
    let state = match entry.state.as_str() {
        "active" => State::Active,
        "paused" => State::Paused,
        "removed" => State::Removed,
        _ => return None,
    };
    let kind = Kind::parse(&entry.kind)?;
    let model_sha256: [u8; 32] = entry.model_sha256.as_slice().try_into().ok()?;
    if !valid_id(&entry.schedule_id)
        || entry.revision == 0
        || entry.revision > i64::MAX as u64
        || entry.flow.is_empty()
        || entry.flow.len() > 64
        || entry.starts_at_unix_seconds < 0
        || entry.ends_at_unix_seconds < 0
        || (entry.ends_at_unix_seconds != 0
            && entry.ends_at_unix_seconds <= entry.starts_at_unix_seconds)
        || entry.effective_from_unix_seconds < 0
        || entry.authorized_until_unix_seconds <= 0
    {
        return None;
    }
    // Pausada e removida nao rodam: so o suficiente para o tombstone e a trava de revisao.
    let (cadence, zone) = match entry.cadence.as_str() {
        "cron" => {
            let cadence = Cadence::cron(&entry.cron_expression).ok()?;
            let zone = match zones.get(entry.time_zone.as_str()) {
                Some(zone) => zone.clone(),
                // Sem a regra do fuso so uma agenda que nao roda e aceita (nada e adivinhado).
                None if state != State::Active => ZoneRules::utc(),
                None => return None,
            };
            (cadence, zone)
        }
        "interval" => (
            Cadence::interval(entry.interval_seconds, entry.anchor_unix_seconds).ok()?,
            ZoneRules::utc(),
        ),
        _ => return None,
    };
    let mut seen = HashSet::new();
    let mut assets = Vec::with_capacity(entry.assets.len());
    for asset in &entry.assets {
        if !valid_id(&asset.asset_id) || !seen.insert(asset.asset_id.as_str()) {
            return None;
        }
        let rest_pin = match asset.rest_tls_sha256.len() {
            0 => None,
            32 => Some(asset.rest_tls_sha256.as_slice().try_into().ok()?),
            _ => return None,
        };
        // Uma porta que nao e porta e pacote malformado (a agenda inteira e descartada), nunca "a do modelo".
        if asset.management_port > u32::from(u16::MAX) {
            return None;
        }
        assets.push(AssetRef {
            asset_id: asset.asset_id.clone(),
            rest_pin,
            management_port: asset.management_port,
        });
    }
    if state == State::Active && (assets.is_empty() || !models.contains(&model_sha256)) {
        return None;
    }
    Some(ScheduleDef {
        schedule_id: entry.schedule_id.clone(),
        revision: entry.revision,
        kind,
        state,
        model_sha256,
        flow: entry.flow.clone(),
        cadence,
        zone,
        starts_at: entry.starts_at_unix_seconds,
        ends_at: entry.ends_at_unix_seconds,
        effective_from: entry.effective_from_unix_seconds,
        authorized_until: entry.authorized_until_unix_seconds,
        assets: if state == State::Active {
            assets
        } else {
            Vec::new()
        },
    })
}

fn models_of(body: &OperationPackageBody) -> HashSet<[u8; 32]> {
    body.schedule_models
        .iter()
        .filter_map(|model| model.sha256.as_slice().try_into().ok())
        .collect()
}

/// As agendas do pacote, tipadas. Cada entrada e validada sozinha: uma ruim e descartada e contada. Acima
/// dos tetos das secoes de agenda NENHUMA vale (falha fechada so nelas; o resto do pacote nao e tocado).
pub fn parse(body: &OperationPackageBody) -> Parsed {
    if !within_ceilings(body) {
        return Parsed {
            defs: Vec::new(),
            rejected: body.collection_schedules.len(),
        };
    }
    let zones = zones_of(body);
    let models = models_of(body);
    let mut parsed = Parsed::default();
    let mut seen = HashSet::new();
    for entry in &body.collection_schedules {
        match parse_entry(entry, &zones, &models) {
            Some(def) if seen.insert(def.schedule_id.clone()) => parsed.defs.push(def),
            _ => parsed.rejected += 1,
        }
    }
    parsed
        .defs
        .sort_by(|a, b| a.schedule_id.cmp(&b.schedule_id));
    parsed
}

/// O necessario para executar uma ocorrencia, tirado do pacote.
pub struct Resolved {
    pub kind: Kind,
    pub flow: String,
    pub model_sha256: [u8; 32],
    pub model: Vec<u8>,
    pub authorized_until: i64,
    pub rest_pin: Option<[u8; 32]>,
    /// O endereco do ativo: o da agenda de status ativa do pacote (a mesma fonte dos jobs).
    pub host: String,
    /// A porta de gerencia do ativo na agenda (0: a do modelo), a mesma que o SERVER poe no `JobAssignment`.
    pub port: u32,
}

/// A definicao ativa de (agenda, revisao) e o ativo, com o modelo e o endereco.
pub fn resolve(
    body: &OperationPackageBody,
    schedule_id: &str,
    revision: u64,
    asset_id: &str,
) -> Option<Resolved> {
    // ONE entry is validated (the first valid one of the id, as `parse` keeps it), not the whole section:
    // this runs once per occurrence, and the section holds up to 300 entries and 6 000 asset references.
    if !within_ceilings(body) {
        return None;
    }
    let zones = zones_of(body);
    let models = models_of(body);
    let def = body
        .collection_schedules
        .iter()
        .filter(|entry| entry.schedule_id == schedule_id)
        .find_map(|entry| parse_entry(entry, &zones, &models))
        .filter(|def| def.revision == revision)?;
    if def.state != State::Active {
        return None;
    }
    let asset = def.assets.iter().find(|asset| asset.asset_id == asset_id)?;
    let model = body
        .schedule_models
        .iter()
        .find(|model| model.sha256 == def.model_sha256)?;
    let host = body
        .status_schedules
        .iter()
        .find(|status| status.asset_id == asset_id && status.status == "active")?
        .host
        .clone();
    Some(Resolved {
        kind: def.kind,
        flow: def.flow.clone(),
        model_sha256: def.model_sha256,
        model: model.canonical.clone(),
        authorized_until: def.authorized_until,
        rest_pin: asset.rest_pin,
        host,
        port: asset.management_port,
    })
}

/// As credenciais que as agendas ATIVAS do pacote usam: id do perfil -> maior revisao do segredo que o
/// pacote referencia, em ordem de id (determinista). O indice ativo -> referencias e feito UMA vez: varrer
/// as credenciais do pacote (ate 10 000) para cada ativo das agendas (ate 6 000) seria quadratico.
pub fn wanted_credentials(
    body: &OperationPackageBody,
    defs: &[ScheduleDef],
) -> BTreeMap<String, u64> {
    let mut by_asset: HashMap<&str, Vec<&tarantula_contracts::agent_session::CredentialReference>> =
        HashMap::new();
    for reference in &body.credentials {
        by_asset
            .entry(reference.asset_id.as_str())
            .or_default()
            .push(reference);
    }
    let mut wanted: BTreeMap<String, u64> = BTreeMap::new();
    for asset in defs
        .iter()
        .filter(|def| def.state == State::Active)
        .flat_map(|def| def.assets.iter())
    {
        for reference in by_asset.get(asset.asset_id.as_str()).into_iter().flatten() {
            let revision = wanted.entry(reference.credential_id.clone()).or_default();
            *revision = (*revision).max(reference.secret_revision);
        }
    }
    wanted
}

/// Das credenciais `wanted` (em ordem de id), ate `limit` das que `current` diz que NAO estao em dia: o filtro
/// vem ANTES do limite, de modo que uma copia em dia nunca ocupa o lugar de uma que falta (limitar primeiro
/// deixava de fora, para sempre, as agendas cujas credenciais vinham depois das 64 primeiras em dia). Para de
/// perguntar ao cofre quando acha `limit`.
pub async fn first_missing<F, Fut>(
    wanted: BTreeMap<String, u64>,
    limit: usize,
    mut current: F,
) -> Vec<String>
where
    F: FnMut(String, u64) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut missing = Vec::new();
    for (id, revision) in wanted {
        if missing.len() >= limit {
            break;
        }
        if !current(id.clone(), revision).await {
            missing.push(id);
        }
    }
    missing
}

// ---------------------------------------------------------------------------------------------
// O estado local
// ---------------------------------------------------------------------------------------------

/// Uma execucao a fazer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Occurrence {
    pub id: String,
    pub schedule_id: String,
    pub revision: u64,
    pub asset_id: String,
    pub kind: Kind,
    pub scheduled_at: i64,
    pub absorbed: u64,
}

/// O que um tick fez (diagnostico e testes).
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Tick {
    /// O pacote mudou desde a ultima sincronizacao dos cursores.
    pub synchronized: bool,
    /// Ocorrencias novas materializadas.
    pub created: usize,
    /// Slots perdidos que foram absorvidos pelas ocorrencias novas.
    pub absorbed: u64,
    /// Entradas do pacote recusadas (mal formadas, revisao regressiva, agenda removida revivida).
    pub rejected: usize,
}

async fn synchronized_revision(store: &OrganizationStore) -> Result<i64, sqlx::Error> {
    let found: Option<i64> =
        sqlx::query_scalar("SELECT package_revision FROM schedule_state WHERE singleton = 1")
            .fetch_optional(store.pool())
            .await?;
    Ok(found.unwrap_or(0))
}

/// Sincroniza os cursores com o pacote: trava de revisao (piso e tombstone), cursores novos, cursores
/// e ocorrencias pendentes do que saiu do pacote ou mudou de revisao. Uma transacao.
async fn synchronize(
    store: &OrganizationStore,
    package_revision: i64,
    issued_at: i64,
    defs: &[ScheduleDef],
) -> Result<usize, sqlx::Error> {
    let mut transaction = store.pool().begin().await?;
    let mut rejected = 0;
    let mut active: Vec<&ScheduleDef> = Vec::new();
    let mut live_schedules: HashSet<&str> = HashSet::new();
    for def in defs {
        let floor =
            sqlx::query("SELECT revision, removed FROM schedule_floor WHERE schedule_id = ?")
                .bind(&def.schedule_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if let Some(row) = floor {
            let revision: i64 = row.try_get("revision")?;
            let removed: i64 = row.try_get("removed")?;
            // Uma agenda removida e final; uma revisao menor que a vista nunca volta.
            if removed == 1 && def.state != State::Removed || (def.revision as i64) < revision {
                rejected += 1;
                continue;
            }
        }
        sqlx::query(
            "INSERT INTO schedule_floor (schedule_id, revision, removed) VALUES (?1, ?2, ?3) ON CONFLICT (schedule_id) DO UPDATE SET revision = MAX(schedule_floor.revision, excluded.revision), removed = MAX(schedule_floor.removed, excluded.removed)",
        )
        .bind(&def.schedule_id)
        .bind(def.revision as i64)
        .bind(i64::from(def.state == State::Removed))
        .execute(&mut *transaction)
        .await?;
        live_schedules.insert(def.schedule_id.as_str());
        if def.state == State::Active {
            active.push(def);
        }
    }
    // O pacote e o retrato completo: cursores e ocorrencias ainda nao executadas do que nao esta ativo
    // la (outra revisao, pausada, removida, ausente, ativo que saiu) deixam de existir.
    let existing: Vec<(String, i64, String)> =
        sqlx::query_as("SELECT schedule_id, revision, asset_id FROM schedule_cursors")
            .fetch_all(&mut *transaction)
            .await?;
    let wanted: HashSet<(&str, i64, &str)> = active
        .iter()
        .flat_map(|def| {
            def.assets.iter().map(move |asset| {
                (
                    def.schedule_id.as_str(),
                    def.revision as i64,
                    asset.asset_id.as_str(),
                )
            })
        })
        .collect();
    for (schedule_id, revision, asset_id) in &existing {
        if !wanted.contains(&(schedule_id.as_str(), *revision, asset_id.as_str())) {
            sqlx::query("DELETE FROM schedule_cursors WHERE schedule_id = ? AND revision = ? AND asset_id = ?")
                .bind(schedule_id)
                .bind(revision)
                .bind(asset_id)
                .execute(&mut *transaction)
                .await?;
        }
    }
    let pending: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT schedule_id, revision, asset_id FROM schedule_occurrences WHERE state = 'due'",
    )
    .fetch_all(&mut *transaction)
    .await?;
    for (schedule_id, revision, asset_id) in &pending {
        if !wanted.contains(&(schedule_id.as_str(), *revision, asset_id.as_str())) {
            sqlx::query("DELETE FROM schedule_occurrences WHERE state = 'due' AND schedule_id = ? AND revision = ? AND asset_id = ?")
                .bind(schedule_id)
                .bind(revision)
                .bind(asset_id)
                .execute(&mut *transaction)
                .await?;
        }
    }
    for def in &active {
        let start = def.effective_from.max(issued_at - CATCH_UP_SECONDS);
        for asset in &def.assets {
            sqlx::query(
                "INSERT OR IGNORE INTO schedule_cursors (schedule_id, revision, asset_id, covered_until_unix, next_slot_unix) VALUES (?, ?, ?, ?, 0)",
            )
            .bind(&def.schedule_id)
            .bind(def.revision as i64)
            .bind(&asset.asset_id)
            .bind(start)
            .execute(&mut *transaction)
            .await?;
        }
    }
    // O pacote mudou (zona, validade, autorizacao...): todos os cursores sao avaliados de novo.
    sqlx::query("UPDATE schedule_cursors SET next_slot_unix = 0")
        .execute(&mut *transaction)
        .await?;
    sqlx::query("INSERT INTO schedule_state (singleton, package_revision) VALUES (1, ?1) ON CONFLICT (singleton) DO UPDATE SET package_revision = ?1")
        .bind(package_revision)
        .execute(&mut *transaction)
        .await?;
    // A memoria de ocorrencias ja executadas e limitada.
    sqlx::query("DELETE FROM schedule_occurrences WHERE state = 'taken' AND created_at_unix < ?")
        .bind(issued_at - OCCURRENCE_MEMORY_SECONDS)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(rejected)
}

/// O proximo slot depois de `after`, dentro da vigencia da revisao; `NEVER` se nao ha.
fn next_after(def: &ScheduleDef, after: i64) -> i64 {
    let from = after.max(def.starts_at - 1);
    let found = schedule::next_slot(&def.cadence, &def.zone, from, LOOKAHEAD_SECONDS)
        .ok()
        .flatten();
    match found {
        Some(slot) if slot < def.authorized_until && (def.ends_at == 0 || slot < def.ends_at) => {
            slot
        }
        _ => NEVER,
    }
}

/// Avalia os cursores vencidos de uma agenda ativa e materializa as ocorrencias (UMA por cursor).
async fn evaluate(
    store: &OrganizationStore,
    def: &ScheduleDef,
    time: TrustedTime,
    tick: &mut Tick,
) -> Result<(), sqlx::Error> {
    let now = time.earliest_unix_seconds();
    // A autorizacao do administrador: vencida, a revisao nao roda mais (uma renovacao e outra
    // revisao); sem prova de tempo, espera.
    match judge(def.authorized_until, Some(time)) {
        Validity::Valid => {}
        Validity::Unproven => return Ok(()),
        Validity::Expired => {
            sqlx::query("UPDATE schedule_cursors SET next_slot_unix = ? WHERE schedule_id = ? AND revision = ?")
                .bind(NEVER)
                .bind(&def.schedule_id)
                .bind(def.revision as i64)
                .execute(store.pool())
                .await?;
            return Ok(());
        }
    }
    // The window of the schedule: after its end nothing runs, not even a catch-up of a slot that was
    // inside it (the execution would happen outside the window the administrator gave).
    if def.ends_at != 0 && now >= def.ends_at {
        sqlx::query(
            "UPDATE schedule_cursors SET next_slot_unix = ? WHERE schedule_id = ? AND revision = ?",
        )
        .bind(NEVER)
        .bind(&def.schedule_id)
        .bind(def.revision as i64)
        .execute(store.pool())
        .await?;
        return Ok(());
    }
    // Here `now` is before the end of the authorization and of the window: every slot up to it counts.
    let until = now;
    let rows = sqlx::query(
        "SELECT asset_id, covered_until_unix FROM schedule_cursors WHERE schedule_id = ? AND revision = ? AND next_slot_unix <= ? ORDER BY asset_id LIMIT ?",
    )
    .bind(&def.schedule_id)
    .bind(def.revision as i64)
    .bind(now)
    .bind(CURSOR_BATCH)
    .fetch_all(store.pool())
    .await?;
    for row in rows {
        let asset_id: String = row.try_get("asset_id")?;
        let covered: i64 = row.try_get("covered_until_unix")?;
        let lower = covered.max(def.starts_at - 1);
        // Um erro de calculo (slots demais, regra do fuso fora da janela) nao anda o cursor: tenta-se
        // de novo mais tarde, nunca se inventa um slot.
        let Ok(due) = schedule::due(&def.cadence, &def.zone, lower, until) else {
            sqlx::query("UPDATE schedule_cursors SET next_slot_unix = ? WHERE schedule_id = ? AND revision = ? AND asset_id = ?")
                .bind(now + 300)
                .bind(&def.schedule_id)
                .bind(def.revision as i64)
                .bind(&asset_id)
                .execute(store.pool())
                .await?;
            continue;
        };
        let covered_to = until.max(covered);
        let mut transaction = store.pool().begin().await?;
        if let Some(due) = due {
            let id = schedule::occurrence_id(
                store.organization_id(),
                &asset_id,
                &def.schedule_id,
                def.revision,
                due.slot,
            );
            // Coalescence is per cursor, not per tick: an occurrence of this schedule and asset that has not
            // started yet (every executor was busy, or the SERVER was away) is REPLACED by the newer one, and
            // the slots it stood for (itself and what it had absorbed) are absorbed by the newer one. One
            // execution waits per schedule and asset, however many slots came due meanwhile.
            let older: Option<(String, i64)> = sqlx::query_as(
                "SELECT occurrence_id, absorbed FROM schedule_occurrences WHERE state = 'due' AND schedule_id = ? AND revision = ? AND asset_id = ?",
            )
            .bind(&def.schedule_id)
            .bind(def.revision as i64)
            .bind(&asset_id)
            .fetch_optional(&mut *transaction)
            .await?;
            let older = older.filter(|(older_id, _)| *older_id != id);
            let absorbed = due.absorbed
                + older
                    .as_ref()
                    .map_or(0, |(_, older)| u64::try_from(*older).unwrap_or(0) + 1);
            let inserted = sqlx::query(
                "INSERT OR IGNORE INTO schedule_occurrences (occurrence_id, schedule_id, revision, asset_id, kind, scheduled_at_unix, absorbed, state, created_at_unix) VALUES (?, ?, ?, ?, ?, ?, ?, 'due', ?)",
            )
            .bind(&id)
            .bind(&def.schedule_id)
            .bind(def.revision as i64)
            .bind(&asset_id)
            .bind(def.kind.as_str())
            .bind(due.slot)
            .bind(i64::try_from(absorbed).unwrap_or(i64::MAX))
            .bind(now)
            .execute(&mut *transaction)
            .await?;
            if inserted.rows_affected() == 1 {
                if let Some((older_id, _)) = &older {
                    sqlx::query(
                        "DELETE FROM schedule_occurrences WHERE occurrence_id = ? AND state = 'due'",
                    )
                    .bind(older_id)
                    .execute(&mut *transaction)
                    .await?;
                }
                tick.created += 1;
                tick.absorbed += absorbed;
            }
        }
        sqlx::query("UPDATE schedule_cursors SET covered_until_unix = ?, next_slot_unix = ? WHERE schedule_id = ? AND revision = ? AND asset_id = ?")
            .bind(covered_to)
            .bind(next_after(def, covered_to))
            .bind(&def.schedule_id)
            .bind(def.revision as i64)
            .bind(&asset_id)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
    }
    Ok(())
}

/// Um passo do escalonador local de agendas: com o pacote valido (DEC-026) e o tempo comprovado
/// (DEC-036), sincroniza os cursores se o pacote mudou e materializa o que venceu. Barato quando nada
/// venceu (duas leituras).
pub async fn tick(store: &OrganizationStore, time: TrustedTime) -> Result<Tick, sqlx::Error> {
    let mut report = Tick::default();
    let held = crate::package::held_revision(store)
        .await
        .map_err(|_| sqlx::Error::Protocol("package unreadable".into()))?;
    if held == 0 {
        return Ok(report);
    }
    let held = i64::try_from(held).unwrap_or(i64::MAX);
    let now = time.earliest_unix_seconds();
    let synchronized = synchronized_revision(store).await?;
    let due_keys: Vec<(String, i64)> = if synchronized == held {
        sqlx::query_as(
            "SELECT DISTINCT schedule_id, revision FROM schedule_cursors WHERE next_slot_unix <= ?",
        )
        .bind(now)
        .fetch_all(store.pool())
        .await?
    } else {
        Vec::new()
    };
    if synchronized == held && due_keys.is_empty() {
        return Ok(report);
    }
    // Pacote vencido, tempo nao comprovado ou politica `organization` com item vencido: nada roda e
    // nenhum cursor anda.
    if crate::package::gate(store, Some(time)).await.is_err() {
        return Ok(report);
    }
    let Ok(Some(view)) = crate::package::load_view(store).await else {
        return Ok(report);
    };
    let parsed = parse(view.body());
    report.rejected = parsed.rejected;
    if synchronized != held {
        report.rejected += synchronize(store, held, view.issued_at(), &parsed.defs).await?;
        report.synchronized = true;
    }
    for def in parsed.defs.iter().filter(|def| def.state == State::Active) {
        evaluate(store, def, time, &mut report).await?;
    }
    Ok(report)
}

/// As ocorrencias esperando um executor, as mais antigas primeiro.
pub async fn due_occurrences(
    store: &OrganizationStore,
    limit: i64,
) -> Result<Vec<Occurrence>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT occurrence_id, schedule_id, revision, asset_id, kind, scheduled_at_unix, absorbed FROM schedule_occurrences WHERE state = 'due' ORDER BY scheduled_at_unix, occurrence_id LIMIT ?",
    )
    .bind(limit)
    .fetch_all(store.pool())
    .await?;
    let mut found = Vec::with_capacity(rows.len());
    for row in rows {
        let kind: String = row.try_get("kind")?;
        let (Some(kind), Ok(revision), Ok(absorbed)) = (
            Kind::parse(&kind),
            u64::try_from(row.try_get::<i64, _>("revision")?),
            u64::try_from(row.try_get::<i64, _>("absorbed")?),
        ) else {
            continue;
        };
        found.push(Occurrence {
            id: row.try_get("occurrence_id")?,
            schedule_id: row.try_get("schedule_id")?,
            revision,
            asset_id: row.try_get("asset_id")?,
            kind,
            scheduled_at: row.try_get("scheduled_at_unix")?,
            absorbed,
        });
    }
    Ok(found)
}

/// Descarta uma ocorrencia que nao pode mais ser executada (a agenda saiu do pacote entre a
/// materializacao e a execucao): ela nao tem linha de job e nenhuma deve ser inventada.
pub async fn drop_occurrence(store: &OrganizationStore, id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM schedule_occurrences WHERE occurrence_id = ? AND state = 'due'")
        .bind(id)
        .execute(store.pool())
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spool::OrganizationId;
    use std::time::Instant;
    use tarantula_contracts::agent_session::{
        ScheduleAssetRef, ScheduleModel, ScheduleZoneRules, ZoneTransition,
    };
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    fn utc(year: i64, month: u32, day: u32, hour: i64, minute: i64) -> i64 {
        schedule::days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60
    }

    fn model() -> ScheduleModel {
        ScheduleModel {
            sha256: vec![7; 32],
            canonical: b"{}".to_vec(),
        }
    }

    fn entry(id: &str, revision: u64, state: &str) -> CollectionScheduleEntry {
        CollectionScheduleEntry {
            schedule_id: id.into(),
            revision,
            kind: "config".into(),
            state: state.into(),
            model_sha256: vec![7; 32],
            flow: "dump".into(),
            cadence: "interval".into(),
            cron_expression: String::new(),
            time_zone: String::new(),
            interval_seconds: 3_600,
            anchor_unix_seconds: 0,
            starts_at_unix_seconds: 0,
            ends_at_unix_seconds: 0,
            effective_from_unix_seconds: 1_000,
            authorized_until_unix_seconds: 10_000_000,
            assets: vec![ScheduleAssetRef {
                asset_id: "asset-1".into(),
                rest_tls_sha256: Vec::new(),
                ..Default::default()
            }],
        }
    }

    fn body(entries: Vec<CollectionScheduleEntry>) -> OperationPackageBody {
        OperationPackageBody {
            collection_schedules: entries,
            schedule_models: vec![model()],
            ..OperationPackageBody::default()
        }
    }

    #[test]
    fn a_valid_entry_is_typed_and_a_bad_one_is_dropped_alone() {
        let mut bad_cron = entry("bad-cron", 1, "active");
        bad_cron.cadence = "cron".into();
        bad_cron.cron_expression = "61 * * * *".into();
        bad_cron.time_zone = "UTC".into();
        let mut no_zone = entry("no-zone", 1, "active");
        no_zone.cadence = "cron".into();
        no_zone.cron_expression = "0 2 * * *".into();
        no_zone.time_zone = "America/New_York".into();
        let mut no_model = entry("no-model", 1, "active");
        no_model.model_sha256 = vec![9; 32];
        let mut no_assets = entry("no-assets", 1, "active");
        no_assets.assets.clear();
        let mut short_interval = entry("short", 1, "active");
        short_interval.interval_seconds = 30;
        let mut bad_state = entry("state", 1, "weird");
        bad_state.revision = 1;
        let mut backwards = entry("window", 1, "active");
        backwards.starts_at_unix_seconds = 100;
        backwards.ends_at_unix_seconds = 100;
        let mut bad_pin = entry("pin", 1, "active");
        bad_pin.assets[0].rest_tls_sha256 = vec![1; 5];
        let mut dup_asset = entry("dup", 1, "active");
        dup_asset.assets.push(dup_asset.assets[0].clone());
        let parsed = parse(&body(vec![
            entry("good", 3, "active"),
            bad_cron,
            no_zone,
            no_model,
            no_assets,
            short_interval,
            bad_state,
            backwards,
            bad_pin,
            dup_asset,
            entry("good", 4, "active"),
            entry("tomb", 9, "removed"),
        ]));
        assert_eq!(
            parsed.defs.len(),
            2,
            "{:?}",
            parsed
                .defs
                .iter()
                .map(|d| &d.schedule_id)
                .collect::<Vec<_>>()
        );
        assert_eq!(parsed.rejected, 10);
        assert_eq!(parsed.defs[0].schedule_id, "good");
        assert_eq!(
            parsed.defs[0].revision, 3,
            "the first of a repeated id wins"
        );
        assert_eq!(parsed.defs[1].state, State::Removed);
        assert!(parsed.defs[1].assets.is_empty());
    }

    #[test]
    fn the_zone_of_a_cron_entry_comes_from_the_package_and_nowhere_else() {
        let mut cron = entry("nightly", 1, "active");
        cron.cadence = "cron".into();
        cron.cron_expression = "30 2 * * *".into();
        cron.time_zone = "America/New_York".into();
        let mut package = body(vec![cron]);
        package.schedule_zones = vec![ScheduleZoneRules {
            name: "America/New_York".into(),
            valid_from_unix_seconds: utc(2026, 1, 1, 0, 0),
            valid_to_unix_seconds: utc(2027, 1, 1, 0, 0),
            initial_offset_seconds: -18_000,
            transitions: vec![
                ZoneTransition {
                    at_unix_seconds: utc(2026, 3, 8, 7, 0),
                    offset_seconds: -14_400,
                },
                ZoneTransition {
                    at_unix_seconds: utc(2026, 11, 1, 6, 0),
                    offset_seconds: -18_000,
                },
            ],
        }];
        let parsed = parse(&package);
        assert_eq!(parsed.defs.len(), 1);
        // The slot of the spring gap is the one the SERVER computes from the very same rules.
        let slots = schedule::slots(
            &parsed.defs[0].cadence,
            &parsed.defs[0].zone,
            utc(2026, 3, 7, 12, 0),
            utc(2026, 3, 9, 12, 0),
        )
        .unwrap();
        assert_eq!(slots, vec![utc(2026, 3, 8, 7, 30), utc(2026, 3, 9, 6, 30)]);
        // Rules that are inconsistent (a transition outside the window) drop the entry that needs them.
        package.schedule_zones[0].transitions[1].at_unix_seconds = utc(2028, 1, 1, 0, 0);
        assert_eq!(parse(&package).defs.len(), 0);
    }

    #[test]
    fn the_ceilings_of_the_section_are_checked() {
        assert!(within_ceilings(&body(vec![entry("a", 1, "active")])));
        let many = (0..=MAX_COLLECTION_SCHEDULES)
            .map(|index| entry(&format!("s{index}"), 1, "active"))
            .collect();
        assert!(!within_ceilings(&body(many)));
        let mut big = body(vec![]);
        big.schedule_models = vec![ScheduleModel {
            sha256: vec![1; 32],
            canonical: vec![0; MAX_SCHEDULE_MODEL_BYTES + 1],
        }];
        assert!(!within_ceilings(&big));
    }

    async fn store(label: &str) -> (tempfile::TempDir, OrganizationStore) {
        let directory = tempdir().unwrap();
        let store = OrganizationStore::open(
            directory.path(),
            OrganizationId::new(label).unwrap(),
            Zeroizing::new([41; 32]),
        )
        .await
        .unwrap();
        (directory, store)
    }

    #[tokio::test]
    async fn the_floor_refuses_a_revision_that_goes_back_and_a_removed_schedule_stays_removed() {
        let (_directory, store) = store("org-floor").await;
        let parsed = |entries| parse(&body(entries)).defs;
        assert_eq!(
            synchronize(&store, 1, 5_000, &parsed(vec![entry("s", 5, "active")]))
                .await
                .unwrap(),
            0
        );
        // Revision 4 after 5: refused, and nothing of it is materialized.
        assert_eq!(
            synchronize(&store, 2, 5_000, &parsed(vec![entry("s", 4, "active")]))
                .await
                .unwrap(),
            1
        );
        let kept: Vec<i64> = sqlx::query_scalar("SELECT revision FROM schedule_cursors")
            .fetch_all(store.pool())
            .await
            .unwrap();
        assert!(
            kept.is_empty(),
            "the old cursor of revision 5 left the package and the revision 4 never started"
        );
        // The same revision again is fine (the package is reissued daily); a newer one is too.
        assert_eq!(
            synchronize(&store, 3, 5_000, &parsed(vec![entry("s", 5, "active")]))
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            synchronize(&store, 4, 5_000, &parsed(vec![entry("s", 6, "active")]))
                .await
                .unwrap(),
            0
        );
        // A tombstone is final: no revision brings it back, however high.
        assert_eq!(
            synchronize(&store, 5, 5_000, &parsed(vec![entry("s", 7, "removed")]))
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            synchronize(&store, 6, 5_000, &parsed(vec![entry("s", 8, "active")]))
                .await
                .unwrap(),
            1
        );
        let cursors: i64 = sqlx::query_scalar("SELECT count(*) FROM schedule_cursors")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(cursors, 0);
    }

    fn at(seconds: i64) -> TrustedTime {
        let now = Instant::now();
        let evidence = crate::trusted_time::TimeEvidence::authenticated_sample(
            seconds * 1_000,
            seconds * 1_000,
            "boot-t14",
            now,
        )
        .unwrap();
        crate::trusted_time::TrustedTimeGuard::new("boot-t14")
            .unwrap()
            .accept(Some(&evidence), now)
            .unwrap()
    }

    #[tokio::test]
    async fn a_long_absence_becomes_one_occurrence_with_the_slots_it_absorbed() {
        let (_directory, store) = store("org-catchup").await;
        let mut def = parse(&body(vec![entry("s", 1, "active")])).defs.remove(0);
        def.effective_from = 0;
        def.authorized_until = 100_000_000;
        // The cursor starts a day before the issue; the AGENT was away for ten more hours.
        synchronize(&store, 1, 36 * 3_600, std::slice::from_ref(&def))
            .await
            .unwrap();
        let mut report = Tick::default();
        evaluate(&store, &def, at(46 * 3_600 + 10), &mut report)
            .await
            .unwrap();
        // Interval of one hour from 0: the slots in (12h, 46h10m] are 13h..=46h; one execution, 33 absorbed.
        assert_eq!(report.created, 1);
        assert_eq!(report.absorbed, 33);
        let due = due_occurrences(&store, 10).await.unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].scheduled_at, 46 * 3_600);
        assert_eq!(due[0].absorbed, 33);
        assert_eq!(
            due[0].id,
            schedule::occurrence_id("org-catchup", "asset-1", "s", 1, 46 * 3_600),
            "the identity is the deterministic one"
        );
        // Nothing is created twice: the cursor moved, and the same instant gives nothing.
        let mut again = Tick::default();
        evaluate(&store, &def, at(46 * 3_600 + 20), &mut again)
            .await
            .unwrap();
        assert_eq!(again.created, 0);
        // The next slot is an hour after the last, and it is created when its hour comes. Nobody started the
        // first occurrence, so the new one REPLACES it and absorbs it (and its 33): one waits, 34 absorbed.
        let mut next = Tick::default();
        evaluate(&store, &def, at(47 * 3_600 + 5), &mut next)
            .await
            .unwrap();
        assert_eq!((next.created, next.absorbed), (1, 34));
        let waiting = due_occurrences(&store, 10).await.unwrap();
        assert_eq!(waiting.len(), 1);
        assert_eq!(
            (waiting[0].scheduled_at, waiting[0].absorbed),
            (47 * 3_600, 34)
        );
    }

    #[tokio::test]
    async fn the_authorization_the_window_and_the_start_bound_what_is_materialized() {
        let (_directory, store) = store("org-bounds").await;
        let mut base = parse(&body(vec![entry("s", 1, "active")])).defs.remove(0);
        base.effective_from = 0;
        base.authorized_until = 100_000_000;
        let run = |def: ScheduleDef, now: i64| {
            let store = &store;
            async move {
                synchronize(store, 1, 10 * 3_600, std::slice::from_ref(&def))
                    .await
                    .unwrap();
                let mut report = Tick::default();
                evaluate(store, &def, at(now), &mut report).await.unwrap();
                due_occurrences(store, 10).await.unwrap()
            }
        };
        let clean = || async {
            sqlx::query("DELETE FROM schedule_occurrences")
                .execute(store.pool())
                .await
                .unwrap();
            sqlx::query("DELETE FROM schedule_cursors")
                .execute(store.pool())
                .await
                .unwrap();
        };
        // The authorization of the administrator ends at hour 20. Before it the slots count (catch-up
        // included); once it has ended nothing runs, not even the slot at hour 19 that was never executed.
        let mut limited = base.clone();
        limited.authorized_until = 20 * 3_600;
        let found = run(limited.clone(), 15 * 3_600 + 1_800).await;
        assert_eq!(
            found.iter().map(|o| o.scheduled_at).collect::<Vec<_>>(),
            vec![15 * 3_600]
        );
        clean().await;
        assert!(
            run(limited, 30 * 3_600).await.is_empty(),
            "after the authorization nothing is caught up"
        );
        clean().await;
        // The window ends at hour 15: inside it the slot at hour 14 runs, after it nothing does.
        let mut windowed = base.clone();
        windowed.ends_at = 15 * 3_600;
        let found = run(windowed.clone(), 14 * 3_600 + 1_800).await;
        assert_eq!(
            found.iter().map(|o| o.scheduled_at).collect::<Vec<_>>(),
            vec![14 * 3_600]
        );
        clean().await;
        assert!(
            run(windowed, 30 * 3_600).await.is_empty(),
            "after the window nothing is caught up"
        );
        clean().await;
        // A start in the future: nothing before it.
        let mut later = base.clone();
        later.starts_at = 40 * 3_600;
        assert!(run(later, 30 * 3_600).await.is_empty());
        clean().await;
        // A revision that is already past its authorization materializes nothing at all.
        let mut expired = base;
        expired.authorized_until = 5 * 3_600;
        assert!(run(expired, 30 * 3_600).await.is_empty());
    }

    /// Item 1 of the review: an AGENT away for long does not run one occurrence per slot, and does not stack
    /// them either. One occurrence waits per schedule and asset: the newer replaces the older that has not
    /// started and absorbs it, so the slots that came due are all accounted for (one executed, the rest absorbed).
    #[tokio::test]
    async fn a_newer_occurrence_replaces_the_one_that_has_not_started_and_absorbs_its_slots() {
        let (_directory, store) = store("org-replace").await;
        let mut def = parse(&body(vec![entry("s", 1, "active")])).defs.remove(0);
        def.effective_from = 0;
        def.authorized_until = 100_000_000;
        synchronize(&store, 1, 36 * 3_600, std::slice::from_ref(&def))
            .await
            .unwrap();
        let mut first = Tick::default();
        evaluate(&store, &def, at(46 * 3_600 + 10), &mut first)
            .await
            .unwrap();
        // Slots 13h..=46h of the hourly interval (the cursor starts a day before the issue): 33 absorbed.
        assert_eq!((first.created, first.absorbed), (1, 33));
        // Nobody started it (the executors were busy). Three hours later the slots 47h, 48h and 49h came due.
        let mut second = Tick::default();
        evaluate(&store, &def, at(49 * 3_600 + 10), &mut second)
            .await
            .unwrap();
        let waiting = due_occurrences(&store, 10).await.unwrap();
        assert_eq!(
            waiting.len(),
            1,
            "one execution waits per schedule and asset"
        );
        assert_eq!(waiting[0].scheduled_at, 49 * 3_600);
        // The older one (itself and the 33 it had absorbed) and the two newer slots before the last: 36.
        assert_eq!(waiting[0].absorbed, 36);
        assert_eq!(
            waiting[0].id,
            schedule::occurrence_id("org-replace", "asset-1", "s", 1, 49 * 3_600)
        );
        // Every slot from 13h to 49h is accounted for exactly once: 1 to execute + 36 absorbed = 37.
        assert_eq!(1 + waiting[0].absorbed, 37);
        // The control: an occurrence that already STARTED is not replaced, it is history.
        sqlx::query("UPDATE schedule_occurrences SET state = 'taken'")
            .execute(store.pool())
            .await
            .unwrap();
        let mut third = Tick::default();
        evaluate(&store, &def, at(50 * 3_600 + 10), &mut third)
            .await
            .unwrap();
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT state, occurrence_id FROM schedule_occurrences ORDER BY scheduled_at_unix",
        )
        .fetch_all(store.pool())
        .await
        .unwrap();
        assert_eq!(
            rows.iter()
                .map(|(state, _)| state.as_str())
                .collect::<Vec<_>>(),
            vec!["taken", "due"]
        );
        assert_eq!(due_occurrences(&store, 10).await.unwrap()[0].absorbed, 0);
    }

    #[test]
    fn schedules_over_a_ceiling_of_their_sections_are_not_valid_but_say_nothing_of_the_rest() {
        let many: Vec<CollectionScheduleEntry> = (0..=MAX_COLLECTION_SCHEDULES)
            .map(|index| entry(&format!("s{index}"), 1, "active"))
            .collect();
        let over = body(many);
        let parsed = parse(&over);
        assert!(
            parsed.defs.is_empty(),
            "no schedule is valid over the ceiling"
        );
        assert_eq!(parsed.rejected, MAX_COLLECTION_SCHEDULES + 1);
        assert!(resolve(&over, "s0", 1, "asset-1").is_none());
        // The control: the same entries at the ceiling are valid (it is the ceiling that refuses them).
        let at_the_limit = body(
            (0..MAX_COLLECTION_SCHEDULES)
                .map(|index| entry(&format!("s{index}"), 1, "active"))
                .collect(),
        );
        assert_eq!(parse(&at_the_limit).defs.len(), MAX_COLLECTION_SCHEDULES);
    }

    #[test]
    fn the_assets_management_port_reaches_an_offline_occurrence_and_a_malformed_one_drops_the_entry()
     {
        use tarantula_contracts::agent_session::StatusScheduleAssignment;
        let mut with_port = entry("ported", 1, "active");
        with_port.assets[0].management_port = 2222;
        let mut not_a_port = entry("huge", 1, "active");
        not_a_port.assets[0].management_port = 65_536;
        let mut package = body(vec![with_port, not_a_port, entry("plain", 1, "active")]);
        package.status_schedules = vec![StatusScheduleAssignment {
            asset_id: "asset-1".into(),
            status: "active".into(),
            host: "192.0.2.1".into(),
            ..StatusScheduleAssignment::default()
        }];
        assert_eq!(
            resolve(&package, "ported", 1, "asset-1").map(|r| r.port),
            Some(2222)
        );
        assert_eq!(
            resolve(&package, "plain", 1, "asset-1").map(|r| r.port),
            Some(0)
        );
        assert!(
            resolve(&package, "huge", 1, "asset-1").is_none(),
            "not a port: nothing is run"
        );
        assert_eq!(parse(&package).defs.len(), 2);
    }

    #[test]
    fn resolving_one_occurrence_validates_one_entry_with_the_semantics_of_parse() {
        use tarantula_contracts::agent_session::StatusScheduleAssignment;
        let mut bad_duplicate = entry("dup", 1, "active");
        bad_duplicate.interval_seconds = 30;
        let mut package = body(vec![
            entry("other", 1, "active"),
            bad_duplicate,
            entry("dup", 2, "active"),
            entry("dup", 3, "active"),
        ]);
        package.status_schedules = vec![StatusScheduleAssignment {
            asset_id: "asset-1".into(),
            status: "active".into(),
            host: "192.0.2.1".into(),
            ..StatusScheduleAssignment::default()
        }];
        // The first VALID entry of the id is the one (the invalid first is dropped alone, the third repeats).
        assert!(resolve(&package, "dup", 2, "asset-1").is_some());
        assert!(resolve(&package, "dup", 3, "asset-1").is_none());
        assert!(resolve(&package, "dup", 1, "asset-1").is_none());
        assert!(resolve(&package, "other", 1, "asset-1").is_some());
        assert!(resolve(&package, "other", 1, "asset-2").is_none());
        assert!(resolve(&package, "missing", 1, "asset-1").is_none());
        // And it agrees with `parse` for every id and revision of the package.
        for (id, revision) in [("dup", 2), ("dup", 3), ("other", 1), ("dup", 1)] {
            let by_parse = parse(&package)
                .defs
                .into_iter()
                .any(|def| def.schedule_id == id && def.revision == revision);
            assert_eq!(
                resolve(&package, id, revision, "asset-1").is_some(),
                by_parse,
                "{id} {revision}"
            );
        }
    }

    /// Item 7 (M6): the credentials of the active schedules are indexed by asset ONCE. Scanning every
    /// credential of the package (up to 10 000) for each asset of the schedules (up to 6 000) was 60
    /// million comparisons and clones at every session.
    #[test]
    fn the_credentials_the_schedules_need_are_found_without_scanning_the_package_per_asset() {
        use tarantula_contracts::agent_session::CredentialReference;
        const ASSETS: usize = 6_000;
        let mut package = body(vec![]);
        package.credentials = (0..ASSETS * 5 / 3)
            .map(|index| CredentialReference {
                asset_id: format!("asset-{}", index % ASSETS),
                credential_id: format!("c{:05}", index % 4_000),
                priority: 1 + (index / ASSETS) as u32,
                secret_revision: 1 + (index % 7) as u64,
                expires_at_unix_seconds: 0,
            })
            .collect();
        let mut def = parse(&body(vec![entry("s", 1, "active")])).defs.remove(0);
        def.assets = (0..ASSETS)
            .map(|index| AssetRef {
                asset_id: format!("asset-{index}"),
                rest_pin: None,
                management_port: 0,
            })
            .collect();
        // A paused schedule needs nothing.
        let mut paused = def.clone();
        paused.state = State::Paused;
        paused.assets = vec![AssetRef {
            asset_id: "asset-extra".into(),
            rest_pin: None,
            management_port: 0,
        }];
        package.credentials.push(CredentialReference {
            asset_id: "asset-extra".into(),
            credential_id: "only-for-the-paused".into(),
            priority: 1,
            secret_revision: 1,
            expires_at_unix_seconds: 0,
        });
        let started = Instant::now();
        let wanted = wanted_credentials(&package, &[def, paused]);
        assert!(
            started.elapsed().as_secs() < 3,
            "took {:?}: the index is built once",
            started.elapsed()
        );
        assert_eq!(wanted.len(), 4_000);
        assert!(!wanted.contains_key("only-for-the-paused"));
        // The highest revision of the secret wins for a credential used by several assets.
        let highest = package
            .credentials
            .iter()
            .filter(|reference| reference.credential_id == "c00007")
            .map(|reference| reference.secret_revision)
            .max()
            .unwrap();
        assert_eq!(wanted["c00007"], highest);
        // Deterministic: in order of id.
        assert_eq!(wanted.keys().next().unwrap(), "c00000");
    }

    /// Item 6 (M4): the limit applies AFTER the filter. 100 credentials, the first 70 (by id) already current:
    /// the ones that are missing are the ones asked for, none of them left out behind the current ones.
    #[tokio::test]
    async fn the_credentials_asked_for_are_the_missing_ones_and_the_limit_comes_after_the_filter() {
        let wanted: BTreeMap<String, u64> =
            (0..100).map(|index| (format!("c{index:03}"), 3)).collect();
        let current = |id: String, _revision: u64| async move { id.as_str() < "c070" };
        let asked = first_missing(wanted.clone(), 64, current).await;
        assert_eq!(
            asked,
            (70..100)
                .map(|index| format!("c{index:03}"))
                .collect::<Vec<_>>(),
            "the 30 that are missing, not the first 64 (all current)"
        );
        // Nothing current: the limit applies, in order of id.
        let none = |_: String, _: u64| async { false };
        let asked = first_missing(wanted, 64, none).await;
        assert_eq!(asked.len(), 64);
        assert_eq!(asked[0], "c000");
        assert_eq!(asked[63], "c063");
        // Everything current: nothing is asked.
        let all = |_: String, _: u64| async { true };
        assert!(
            first_missing(
                (0..10).map(|index| (format!("c{index}"), 1)).collect(),
                64,
                all
            )
            .await
            .is_empty()
        );
    }
}
