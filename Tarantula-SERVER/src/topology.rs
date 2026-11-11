//! Topologia no SERVER (05-T5; CONTRATO-OND-05, `ond05/05-T5-topologia-server.md`).
//!
//! * **O grafo** e o conjunto de nos (ativos gerenciados e vizinhos nao gerenciados) e enlaces (cada um com origem,
//!   confianca, instante e estado). Os enlaces observados vem do que CADA equipamento diz ver (a tabela de vizinhos
//!   que o AGENT coleta com o grant de quem pediu); os manuais vem de administrador. **Nada e inventado por
//!   proximidade de IP** e `inferred` existe sem nenhuma regra na v1. Utilizacao de enlace (P-52) nao existe.
//! * **Tudo que um vizinho informa e anuncio de um terceiro, forjavel (M6).** O vinculo vizinho -> ativo e a confianca
//!   `high` so existem com o enlace REVERSO confirmado pela coleta do PROPRIO ativo; anuncio unilateral e `medium` e
//!   sugestao (sem efeito no grafo). O banco repete a regra que pode (`high` so entre ativos, com as duas pontas
//!   observadas; proveniencia obrigatoria; transicoes de pessoa so por pessoa).
//! * **Reconciliacao deterministica.** O estado `active`/`conflict`/`replaced` de um enlace nao observado por pessoa
//!   e DERIVADO do conjunto de observacoes (a ordem de chegada dos relatorios nao muda o resultado final): `replaced`
//!   se a mesma ponta relatou, num relatorio completo mais novo, OUTRO vizinho na mesma porta; `conflict` se uma
//!   ponta tem um enlace manual ou observado por ela mesma e outro enlace nela, de outro par, que alguem afirma.
//!   `rejected`/`removed` sao atos de pessoa e nenhuma observacao os desfaz. `stale` (obsoleto) deriva na leitura.
//! * **Uma transacao por relatorio**, sob uma trava consultiva por organizacao (nenhuma escrita de topologia da
//!   organizacao corre em paralelo): o relatorio entra no fechamento do job, na transacao que o fecha.
//!
//! Limites e prazos sao provisorios (DEC-015: nada aqui e capacidade medida).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use sqlx::{Acquire, Postgres, Transaction};
use tarantula_contracts::neighbors::{self, Neighbor};

use crate::dispatch::{AgentSession, Reply};

type Tx<'a> = Transaction<'a, Postgres>;

/// No maximo 8 nos vizinhos nao vinculados por (ativo relator, porta local) e 256 por ativo relator (M6; escolha do
/// contrato). O excedente e recusado visivelmente (`neighbor_node_limit`); nunca se corta em silencio.
pub const MAX_UNBOUND_PER_PORT: i64 = 8;
pub const MAX_UNBOUND_PER_REPORTER: i64 = 256;
/// Retencao de um no vizinho nao vinculado sem enlace vivo (provisorio).
pub const PURGE_RETENTION_DAYS: i32 = 90;
const PURGE_BATCH: i64 = 200;
pub const DEFAULT_STALE_SECONDS: i64 = 259_200;
/// Grafo: ate 500 nos por resposta; acima de 300 (ou `group=site`) so os agrupamentos por site (S5-9).
pub const MAX_GRAPH_NODES: usize = 500;
pub const GROUP_ABOVE_NODES: usize = 300;
const MAX_LIVE_LINKS_LOADED: i64 = 20_000;
/// Codigo do que o relatorio aceito deixou de fora por causa do teto de nos (contado, nunca em silencio).
pub const NEIGHBOR_NODE_LIMIT: &str = "neighbor_node_limit";

#[derive(Debug, PartialEq, Eq)]
pub enum IngestFailure {
    /// O relatorio e recusado para sempre: nao e o do job, ou foge da forma. O codigo e estavel.
    Rejected(&'static str),
    Unavailable,
}

/// Um erro do banco: uma regra que o banco recusa (CHECK, gatilho, FK) e um relatorio que nunca vai caber; o resto
/// e transitorio.
fn fail(error: sqlx::Error) -> IngestFailure {
    match error
        .as_database_error()
        .and_then(|db| db.code())
        .as_deref()
    {
        Some(code) if code.starts_with("23") || code == "42501" => {
            IngestFailure::Rejected("topology_guard")
        }
        _ => IngestFailure::Unavailable,
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct IngestSummary {
    pub linked: usize,
    pub refused_by_limit: usize,
    pub controls_removed: u32,
    pub conflicts_opened: usize,
    pub conflicts_resolved: usize,
    pub nodes_bound: usize,
}

// ---------------------------------------------------------------------------------------------
// Ingestao (no fechamento do job `neighbors.collect`)
// ---------------------------------------------------------------------------------------------

/// Reconcilia o relatorio de vizinhos do job na transacao que o fecha (o job ja esta `completed` e o AGENT da
/// ficha e o dono: `dispatch` conferiu o lease). O relatorio vale so para o ativo, a tentativa e o AGENT do job.
pub async fn ingest_report(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    agent: &[u8],
    job_id: &str,
    payload: &[u8],
    skew_tolerance_seconds: i64,
) -> Result<IngestSummary, IngestFailure> {
    let parsed =
        neighbors::parse(payload).map_err(|refusal| IngestFailure::Rejected(refusal.code()))?;
    let report = &parsed.report;
    // S5-3: o relatorio e o do job, do ativo do job, da tentativa do job e do AGENT que o segura.
    type JobRow = (Option<String>, i32, Option<String>, Option<i64>);
    let job: Option<JobRow> = sqlx::query_as(
        "SELECT asset_id,attempt,state,floor(extract(epoch from COALESCE(started_at,dispatched_at)))::bigint FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 AND kind='neighbors.collect' AND agent_instance_id=$3",
    )
    .bind(organization_id)
    .bind(job_id)
    .bind(agent)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(fail)?;
    let Some((Some(job_asset), attempt, Some(state), handed_out)) = job else {
        return Err(IngestFailure::Rejected("report_not_the_jobs"));
    };
    if state != "completed"
        || report.job_id != job_id
        || report.asset_id != job_asset
        || report.report_id != format!("{job_id}:{attempt}")
    {
        return Err(IngestFailure::Rejected("report_not_the_jobs"));
    }
    // O instante CENTRAL (nunca depois da chegada; o relogio do AGENT e so evidencia, DEC-036): um relatorio que diz ter
    // sido coletado muito antes de o job ser entregue e ordenado pela chegada.
    let observed: String = sqlx::query_scalar(
        "SELECT LEAST(CASE WHEN $1::bigint < COALESCE($2::bigint, $1::bigint) - $3::bigint THEN clock_timestamp() ELSE to_timestamp($1::double precision) END, clock_timestamp())::text",
    )
    .bind(report.observed_at_unix_seconds)
    .bind(handed_out)
    .bind(skew_tolerance_seconds)
    .fetch_one(&mut **transaction)
    .await
    .map_err(fail)?;
    lock_organization(transaction, organization_id)
        .await
        .map_err(fail)?;
    let stale = ensure_settings(transaction, organization_id)
        .await
        .map_err(fail)?;
    let reporter_node = ensure_asset_node(transaction, organization_id, &job_asset)
        .await
        .map_err(fail)?;
    let link_source = match report.source.as_str() {
        "session_lldp" => "lldp",
        "session_cdp" => "cdp",
        _ => "snmp_lldp_mib",
    };
    let ctx = Ctx {
        organization_id,
        job_id,
        reporter_asset: &job_asset,
        reporter_node: &reporter_node,
        observed: &observed,
        claimed: report.observed_at_unix_seconds,
        link_source,
        observation_source: &report.source,
        complete: report.complete,
    };
    let mut summary = IngestSummary {
        controls_removed: parsed.controls_removed,
        ..IngestSummary::default()
    };
    let mut touched: BTreeSet<String> = BTreeSet::new();
    let mut cited: BTreeSet<String> = BTreeSet::new();
    for neighbor in &report.neighbors {
        match process_entry(transaction, &ctx, neighbor)
            .await
            .map_err(fail)?
        {
            Entry::Linked {
                link_id,
                remote_node,
            } => {
                summary.linked += 1;
                touched.insert(link_id);
                cited.insert(remote_node);
            }
            Entry::Skipped => summary.refused_by_limit += 1,
        }
    }
    // M6: a confianca e o vinculo dependem do que os OUTROS ativos relataram: depois de todas as linhas.
    for link in &touched {
        settle_confidence(transaction, organization_id, link)
            .await
            .map_err(fail)?;
    }
    // Antes de avaliar o vinculo, os enlaces que este relatorio substituiu deixam de ser afirmacao viva do no (o vinculo
    // exige o reverso de TODA afirmacao viva): a porta que mudou de vizinho nao pode barrar o vinculo do novo.
    let (opened, resolved) = settle_states(transaction, organization_id, &touched, stale)
        .await
        .map_err(fail)?;
    summary.nodes_bound = evaluate_bindings(
        transaction,
        organization_id,
        &job_asset,
        &cited,
        stale,
        &mut touched,
    )
    .await
    .map_err(fail)?;
    // De novo, com o que o vinculo religou (as fusoes e os conflitos que ele abre ou fecha).
    let (opened_after, resolved_after) =
        settle_states(transaction, organization_id, &touched, stale)
            .await
            .map_err(fail)?;
    summary.conflicts_opened = opened + opened_after;
    summary.conflicts_resolved = resolved + resolved_after;
    sqlx::query("UPDATE tarantula.topology_settings SET graph_revision=graph_revision+1, latest_observation_at=GREATEST(COALESCE(latest_observation_at,$2::timestamptz),$2::timestamptz) WHERE organization_id=$1")
        .bind(organization_id)
        .bind(&observed)
        .execute(&mut **transaction)
        .await
        .map_err(fail)?;
    if summary.refused_by_limit > 0 {
        audit_system(
            transaction,
            organization_id,
            "topology.ingest_failed",
            "denied",
            json!({"asset_id": job_asset, "refusal_code": NEIGHBOR_NODE_LIMIT, "count": summary.refused_by_limit}),
        )
        .await
        .map_err(fail)?;
    }
    purge_expired_neighbors(transaction, organization_id).await;
    Ok(summary)
}

/// A recusa de um relatorio e auditada FORA da transacao que ele recusou (a recusa a desfaz): so o codigo e o ativo.
pub async fn record_ingest_failed(
    database: &sqlx::PgPool,
    session: &AgentSession<'_>,
    organization_id: &str,
    job_id: &str,
    payload: &[u8],
    completed: bool,
) {
    let Ok(mut transaction) = crate::dispatch::begin(database, session, organization_id).await
    else {
        return;
    };
    // O ativo e o do JOB (o do relatorio e dado do AGENT) e so de um job deste AGENT: a trilha nao e lugar onde uma
    // sessao escreva com ids inventados.
    let job: Option<(Option<String>, i32)> = sqlx::query_as(
        "SELECT asset_id,attempt FROM tarantula.jobs WHERE organization_id=$1 AND id=$2 AND kind='neighbors.collect' AND agent_instance_id=$3",
    )
    .bind(organization_id)
    .bind(job_id)
    .bind(session.agent_id)
    .fetch_optional(&mut *transaction)
    .await
    .unwrap_or(None);
    let Some((Some(asset_id), attempt)) = job else {
        return;
    };
    let refusal_code = failure_code(payload, completed, job_id, &asset_id, attempt);
    let written = audit_system(
        &mut transaction,
        organization_id,
        "topology.ingest_failed",
        "denied",
        json!({"asset_id": asset_id, "job_id": job_id, "refusal_code": refusal_code}),
    )
    .await;
    if written.is_ok() {
        let _ = transaction.commit().await;
    }
}

/// O codigo REAL da recusa, pelos mesmos testes de `ingest_report` e na mesma ordem (a transacao que recusou foi
/// desfeita, e o codigo nao sobrevive a ela): o que o parser recusa; o que nao e do job (ou de um job que nao fechou como
/// concluido); e, passado isso, a regra do banco (`topology_guard`).
fn failure_code(
    payload: &[u8],
    completed: bool,
    job_id: &str,
    job_asset: &str,
    attempt: i32,
) -> &'static str {
    match neighbors::parse(payload) {
        Err(refusal) => refusal.code(),
        Ok(parsed) => {
            let report = &parsed.report;
            if !completed
                || report.job_id != job_id
                || report.asset_id != job_asset
                || report.report_id != format!("{job_id}:{attempt}")
            {
                "report_not_the_jobs"
            } else {
                "topology_guard"
            }
        }
    }
}

/// Para o fechamento do job: so um relatorio que o parser reconhece e do tipo de vizinhos.
pub fn is_neighbors_payload(payload: &[u8]) -> bool {
    payload.starts_with(neighbors::REPORT_PREFIX)
}

pub fn reply_of(failure: &IngestFailure) -> Reply {
    match failure {
        IngestFailure::Rejected(_) => Reply::Rejected,
        IngestFailure::Unavailable => Reply::Unavailable,
    }
}

async fn audit_system(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    action: &str,
    outcome: &str,
    details: Value,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details) VALUES (NULL,$1,$2,$3,gen_random_uuid()::text,$4)")
        .bind(organization_id)
        .bind(action)
        .bind(outcome)
        .bind(details)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
}

struct Ctx<'a> {
    organization_id: &'a str,
    job_id: &'a str,
    reporter_asset: &'a str,
    reporter_node: &'a str,
    observed: &'a str,
    claimed: i64,
    link_source: &'a str,
    observation_source: &'a str,
    complete: bool,
}

enum Entry {
    Linked {
        link_id: String,
        remote_node: String,
    },
    Skipped,
}

/// Uma trava por organizacao: nenhuma escrita de topologia da organizacao corre em paralelo (LICOES 3).
pub(crate) async fn lock_organization(
    transaction: &mut Tx<'_>,
    organization_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:topology:{organization_id}"))
        .execute(&mut **transaction)
        .await
        .map(|_| ())
}

/// A configuracao da organizacao (criada com os padroes na primeira escrita) e a obsolescencia em segundos.
pub(crate) async fn ensure_settings(
    transaction: &mut Tx<'_>,
    organization_id: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query("INSERT INTO tarantula.topology_settings(organization_id) VALUES ($1) ON CONFLICT (organization_id) DO NOTHING")
        .bind(organization_id)
        .execute(&mut **transaction)
        .await?;
    sqlx::query_scalar::<_, i32>(
        "SELECT stale_after_seconds FROM tarantula.topology_settings WHERE organization_id=$1",
    )
    .bind(organization_id)
    .fetch_one(&mut **transaction)
    .await
    .map(i64::from)
}

/// O no do ativo: a identidade e o id do ativo, estavel a renomeacao e a troca de IP.
pub(crate) async fn ensure_asset_node(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    asset_id: &str,
) -> Result<String, sqlx::Error> {
    sqlx::query("INSERT INTO tarantula.topology_nodes(organization_id,kind,asset_id) VALUES ($1,'asset',$2) ON CONFLICT (organization_id, asset_id) WHERE kind='asset' DO NOTHING")
        .bind(organization_id)
        .bind(asset_id)
        .execute(&mut **transaction)
        .await?;
    sqlx::query_scalar(
        "SELECT id FROM tarantula.topology_nodes WHERE organization_id=$1 AND kind='asset' AND asset_id=$2",
    )
    .bind(organization_id)
    .bind(asset_id)
    .fetch_one(&mut **transaction)
    .await
}

/// A ordem canonica do par: a mesma ordem de bytes do `COLLATE "C"` do banco.
fn canonical<'a>(
    first: (&'a str, &'a str),
    second: (&'a str, &'a str),
) -> ((&'a str, &'a str), (&'a str, &'a str), bool) {
    if first <= second {
        (first, second, true)
    } else {
        (second, first, false)
    }
}

async fn process_entry(
    transaction: &mut Tx<'_>,
    ctx: &Ctx<'_>,
    neighbor: &Neighbor,
) -> Result<Entry, sqlx::Error> {
    let Some(remote) = resolve_remote(transaction, ctx, neighbor).await? else {
        return Ok(Entry::Skipped);
    };
    let (a, b, reporter_is_a) = canonical(
        (ctx.reporter_node, neighbor.local_port.as_str()),
        (remote.as_str(), neighbor.remote_port_id.as_str()),
    );
    // Um enlace de uma porta com ela mesma nao e um enlace (um vizinho forjado que se resolve ao proprio relator).
    if a == b {
        return Ok(Entry::Skipped);
    }
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT id FROM tarantula.topology_links WHERE organization_id=$1 AND node_a=$2 AND port_a=$3 AND node_b=$4 AND port_b=$5 AND state<>'removed' FOR UPDATE",
    )
    .bind(ctx.organization_id)
    .bind(a.0)
    .bind(a.1)
    .bind(b.0)
    .bind(b.1)
    .fetch_optional(&mut **transaction)
    .await?;
    let link_id = match existing {
        // `last_observed_at` e a ponta so sobem (GREATEST): uma observacao atrasada nunca rejuvenesce nem recua.
        Some(id) => {
            sqlx::query(if reporter_is_a {
                "UPDATE tarantula.topology_links SET observed_by_a=GREATEST(observed_by_a,$3::timestamptz), last_observed_at=GREATEST(last_observed_at,$3::timestamptz), first_observed_at=COALESCE(first_observed_at,$3::timestamptz) WHERE organization_id=$1 AND id=$2"
            } else {
                "UPDATE tarantula.topology_links SET observed_by_b=GREATEST(observed_by_b,$3::timestamptz), last_observed_at=GREATEST(last_observed_at,$3::timestamptz), first_observed_at=COALESCE(first_observed_at,$3::timestamptz) WHERE organization_id=$1 AND id=$2"
            })
            .bind(ctx.organization_id)
            .bind(&id)
            .bind(ctx.observed)
            .execute(&mut **transaction)
            .await?;
            id
        }
        None => sqlx::query_scalar(if reporter_is_a {
            "INSERT INTO tarantula.topology_links(organization_id,node_a,port_a,node_b,port_b,source,protocol,confidence,observed_by_a,first_observed_at,last_observed_at) VALUES ($1,$2,$3,$4,$5,$6,$7,'medium',$8::timestamptz,$8::timestamptz,$8::timestamptz) RETURNING id"
        } else {
            "INSERT INTO tarantula.topology_links(organization_id,node_a,port_a,node_b,port_b,source,protocol,confidence,observed_by_b,first_observed_at,last_observed_at) VALUES ($1,$2,$3,$4,$5,$6,$7,'medium',$8::timestamptz,$8::timestamptz,$8::timestamptz) RETURNING id"
        })
        .bind(ctx.organization_id)
        .bind(a.0)
        .bind(a.1)
        .bind(b.0)
        .bind(b.1)
        .bind(ctx.link_source)
        .bind(&neighbor.protocol)
        .bind(ctx.observed)
        .fetch_one(&mut **transaction)
        .await?,
    };
    sqlx::query("INSERT INTO tarantula.topology_observations(organization_id,link_id,reporter_asset_id,job_id,source,complete,local_port,remote_chassis_id,remote_port_id,remote_sysname,remote_mgmt_address,observed_at,claimed_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::timestamptz,to_timestamp($13::double precision))")
        .bind(ctx.organization_id)
        .bind(&link_id)
        .bind(ctx.reporter_asset)
        .bind(ctx.job_id)
        .bind(ctx.observation_source)
        .bind(ctx.complete)
        .bind(&neighbor.local_port)
        .bind(&neighbor.remote_chassis_id)
        .bind(&neighbor.remote_port_id)
        .bind(&neighbor.remote_sysname)
        .bind(&neighbor.remote_mgmt_address)
        .bind(ctx.observed)
        .bind(ctx.claimed as f64)
        .execute(&mut **transaction)
        .await?;
    Ok(Entry::Linked {
        link_id,
        remote_node: remote,
    })
}

/// O no remoto do que o relator disse ver: o vizinho conhecido (por chassi; sem chassi, pelo nome), vinculado ou
/// nao, ou um novo. `None`: o teto de nos nao vinculados por (ativo, porta) ou por ativo (M6) recusou.
async fn resolve_remote(
    transaction: &mut Tx<'_>,
    ctx: &Ctx<'_>,
    neighbor: &Neighbor,
) -> Result<Option<String>, sqlx::Error> {
    let found: Option<(String, Option<String>)> = match &neighbor.remote_chassis_id {
        Some(chassis) => {
            sqlx::query_as("SELECT id,bound_asset_id FROM tarantula.topology_nodes WHERE organization_id=$1 AND kind='neighbor' AND chassis_id=$2 FOR UPDATE")
                .bind(ctx.organization_id)
                .bind(chassis)
                .fetch_optional(&mut **transaction)
                .await?
        }
        None => {
            sqlx::query_as("SELECT id,bound_asset_id FROM tarantula.topology_nodes WHERE organization_id=$1 AND kind='neighbor' AND chassis_id IS NULL AND name_key=lower($2) FOR UPDATE")
                .bind(ctx.organization_id)
                .bind(&neighbor.remote_sysname)
                .fetch_optional(&mut **transaction)
                .await?
        }
    };
    // A chave do nome e calculada por UM so `lower()`, o do banco, na busca, no INSERT e no UPDATE: o `to_lowercase` do
    // Rust difere dele (o sigma final), e duas minusculas diferentes davam um no novo a cada relatorio.
    let name = neighbor.remote_sysname.as_deref();
    if let Some((id, bound)) = &found {
        // Nome e endereco mudam no lugar (a identidade fisica nao muda); a ultima vez visto sobe.
        sqlx::query("UPDATE tarantula.topology_nodes SET name=COALESCE($3,name), name_key=COALESCE(lower($3),name_key), mgmt_address=COALESCE($4,mgmt_address), last_seen_at=clock_timestamp() WHERE organization_id=$1 AND id=$2")
            .bind(ctx.organization_id)
            .bind(id)
            .bind(name)
            .bind(&neighbor.remote_mgmt_address)
            .execute(&mut **transaction)
            .await?;
        if let Some(asset) = bound {
            return ensure_asset_node(transaction, ctx.organization_id, asset)
                .await
                .map(Some);
        }
    }
    // Um no nao vinculado (conhecido ou novo) cita o relator: o teto vale para a ASSOCIACAO nova. Conta os nos que o
    // relator CITOU na retencao (pelas observacoes dele), nao so os de enlace vivo: um equipamento que gira o nome a cada
    // coleta deixa enlaces `replaced` e nos sem enlace vivo, e ainda assim ocupa o teto ate a purga.
    let known_id = found.as_ref().map(|(id, _)| id.as_str());
    let (on_port, on_reporter, already): (i64, i64, Option<bool>) = sqlx::query_as(
        "SELECT count(DISTINCT peer.id) FILTER (WHERE observation.local_port=$3), count(DISTINCT peer.id), bool_or(peer.id=$4) FILTER (WHERE observation.local_port=$3) FROM tarantula.topology_observations observation JOIN tarantula.topology_links l ON l.organization_id=observation.organization_id AND l.id=observation.link_id JOIN tarantula.topology_nodes peer ON peer.organization_id=l.organization_id AND peer.id=CASE WHEN l.node_a=$2 THEN l.node_b ELSE l.node_a END AND peer.kind='neighbor' AND peer.bound_asset_id IS NULL WHERE observation.organization_id=$1 AND observation.reporter_asset_id=$5 AND $2 IN (l.node_a,l.node_b) AND observation.observed_at > clock_timestamp() - make_interval(days=>$6)",
    )
    .bind(ctx.organization_id)
    .bind(ctx.reporter_node)
    .bind(&neighbor.local_port)
    .bind(known_id)
    .bind(ctx.reporter_asset)
    .bind(PURGE_RETENTION_DAYS)
    .fetch_one(&mut **transaction)
    .await?;
    if already != Some(true)
        && (on_port >= MAX_UNBOUND_PER_PORT || on_reporter >= MAX_UNBOUND_PER_REPORTER)
    {
        return Ok(None);
    }
    if let Some((id, _)) = found {
        return Ok(Some(id));
    }
    sqlx::query_scalar(
        "INSERT INTO tarantula.topology_nodes(organization_id,kind,chassis_id,chassis_subtype,name,name_key,mgmt_address) VALUES ($1,'neighbor',$2,$3,$4,lower($4),$5) RETURNING id",
    )
    .bind(ctx.organization_id)
    .bind(&neighbor.remote_chassis_id)
    .bind(&neighbor.remote_chassis_subtype)
    .bind(name)
    .bind(&neighbor.remote_mgmt_address)
    .fetch_one(&mut **transaction)
    .await
    .map(Some)
}

/// A confianca derivada das pontas (M6): `high` so com as DUAS pontas observadas, cada uma pela coleta do proprio
/// ativo, entre dois ativos gerenciados; o resto observado e `medium`; manual e `asserted`.
pub(crate) async fn settle_confidence(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    link_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("WITH want AS (SELECT l.id, CASE WHEN l.source='manual' THEN 'asserted' WHEN l.source='inferred' THEN 'low' WHEN l.observed_by_a IS NOT NULL AND l.observed_by_b IS NOT NULL AND NOT EXISTS (SELECT 1 FROM tarantula.topology_nodes n WHERE n.organization_id=l.organization_id AND n.id IN (l.node_a,l.node_b) AND n.kind<>'asset') THEN 'high' ELSE 'medium' END AS confidence FROM tarantula.topology_links l WHERE l.organization_id=$1 AND l.id=$2) UPDATE tarantula.topology_links l SET confidence=want.confidence FROM want WHERE l.organization_id=$1 AND l.id=want.id AND l.confidence<>want.confidence")
        .bind(organization_id)
        .bind(link_id)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
}

// ---------------------------------------------------------------------------------------------
// Vinculo vizinho -> ativo (M6)
// ---------------------------------------------------------------------------------------------

/// O que um no vizinho tem em comum com um ativo do inventario.
#[derive(sqlx::FromRow)]
struct Evidence {
    asset_id: String,
    by_chassis: bool,
    by_address: bool,
    by_name: bool,
}

impl Evidence {
    /// Evidencia FORTE: o chassi igual ao fato `chassis_id` do ativo (inerte ate 05-D1: o fato nao existe na coleta de
    /// producao, L10), ou DOIS atributos independentes (endereco de gestao e nome).
    fn strong(&self) -> bool {
        self.by_chassis || (self.by_address && self.by_name)
    }
}

const EVIDENCE_OF_NODE: &str =
    "SELECT asset_id,by_chassis,by_address,by_name FROM tarantula.topology_evidence($1,$2)";

/// Avalia os nos vizinhos nao vinculados que este relatorio citou e os que o proprio relator poderia ser. Devolve
/// quantos vinculou.
async fn evaluate_bindings(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    reporter_asset: &str,
    cited: &BTreeSet<String>,
    stale: i64,
    touched: &mut BTreeSet<String>,
) -> Result<usize, sqlx::Error> {
    // Os nos vizinhos cujo anuncio combina com o relator (o ativo que acabou de relatar e candidato a ser o vizinho
    // que os OUTROS citaram).
    let like_reporter: Vec<String> =
        sqlx::query_scalar("SELECT * FROM tarantula.topology_nodes_like_asset($1,$2)")
            .bind(organization_id)
            .bind(reporter_asset)
            .fetch_all(&mut **transaction)
            .await?;
    let candidates: BTreeSet<String> = cited.iter().cloned().chain(like_reporter).collect();
    let mut bound = 0;
    for node in candidates {
        let unbound: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.topology_nodes WHERE organization_id=$1 AND id=$2 AND kind='neighbor' AND bound_asset_id IS NULL)",
        )
        .bind(organization_id)
        .bind(&node)
        .fetch_one(&mut **transaction)
        .await?;
        if !unbound {
            continue;
        }
        let evidence: Vec<Evidence> = sqlx::query_as(EVIDENCE_OF_NODE)
            .bind(organization_id)
            .bind(&node)
            .fetch_all(&mut **transaction)
            .await?;
        // Quem relatou o no nao e o ativo que ele e (o proprio anuncio de um ativo nao o confirma).
        let reporters = reporters_of(transaction, organization_id, &node).await?;
        // Um vinculo que uma pessoa desfez (`unbind`) nao volta por evidencia: nem vinculo nem sugestao (A2).
        let refused: BTreeSet<String> = sqlx::query_scalar(
            "SELECT asset_id FROM tarantula.topology_binding_refusals WHERE organization_id=$1 AND node_id=$2",
        )
        .bind(organization_id)
        .bind(&node)
        .fetch_all(&mut **transaction)
        .await?
        .into_iter()
        .collect();
        let candidates: Vec<&Evidence> = evidence
            .iter()
            .filter(|found| {
                !reporters.contains(&found.asset_id) && !refused.contains(&found.asset_id)
            })
            .collect();
        // Mais de um ativo combina: ambiguo, nem sugestao nem vinculo.
        let [only] = candidates.as_slice() else {
            set_suggestion(transaction, organization_id, &node, None).await?;
            continue;
        };
        set_suggestion(transaction, organization_id, &node, Some(&only.asset_id)).await?;
        if only.strong()
            && reverse_confirmed(transaction, organization_id, &node, &only.asset_id, stale).await?
        {
            bind_node(
                transaction,
                organization_id,
                &node,
                &only.asset_id,
                "evidence",
                touched,
            )
            .await?;
            bound += 1;
        }
    }
    Ok(bound)
}

async fn reporters_of(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    node: &str,
) -> Result<BTreeSet<String>, sqlx::Error> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT peer.asset_id FROM tarantula.topology_links l JOIN tarantula.topology_nodes peer ON peer.organization_id=l.organization_id AND peer.id = CASE WHEN l.node_a=$2 THEN l.node_b ELSE l.node_a END AND peer.kind='asset' WHERE l.organization_id=$1 AND $2 IN (l.node_a,l.node_b) AND l.state IN ('active','conflict')",
    )
    .bind(organization_id)
    .bind(node)
    .fetch_all(&mut **transaction)
    .await?;
    Ok(rows.into_iter().collect())
}

async fn set_suggestion(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    node: &str,
    asset: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE tarantula.topology_nodes SET suggested_asset_id=$3 WHERE organization_id=$1 AND id=$2 AND suggested_asset_id IS DISTINCT FROM $3")
        .bind(organization_id)
        .bind(node)
        .bind(asset)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
}

/// O enlace REVERSO: o ativo candidato `target` tem um relatorio COMPLETO dele mesmo, dentro da janela, que lista
/// um ativo que citou o no (por chassi, nome ou endereco que o resolvem a ele), e esse ativo relatou o no
/// ele mesmo, tambem dentro da janela. Sem isto o anuncio, mesmo com chassi igual, e so sugestao (M6).
async fn reverse_confirmed(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    node: &str,
    target: &str,
    stale: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT tarantula.topology_reverse_confirmed($1,$2,$3,$4)")
        .bind(organization_id)
        .bind(node)
        .bind(target)
        .bind(stale as f64)
        .fetch_one(&mut **transaction)
        .await
}

/// Vincula o no vizinho ao ativo: os enlaces do no passam a ligar o no do ativo (os que ja existem do outro lado
/// se fundem e o do no vira `replaced`); a identidade do ativo nao muda. `by`: `evidence` ou `manual`.
pub(crate) async fn bind_node(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    node: &str,
    asset: &str,
    by: &str,
    touched: &mut BTreeSet<String>,
) -> Result<(), sqlx::Error> {
    let asset_node = ensure_asset_node(transaction, organization_id, asset).await?;
    type LinkEnds = (
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
    );
    let links: Vec<LinkEnds> = sqlx::query_as(
        "SELECT id,node_a,port_a,node_b,port_b,observed_by_a::text,observed_by_b::text FROM tarantula.topology_links WHERE organization_id=$1 AND $2 IN (node_a,node_b) AND state<>'removed' ORDER BY id FOR UPDATE",
    )
    .bind(organization_id)
    .bind(node)
    .fetch_all(&mut **transaction)
    .await?;
    sqlx::query("SELECT set_config('tarantula.topology_rebind','on',true)")
        .execute(&mut **transaction)
        .await?;
    for (id, node_a, port_a, node_b, port_b, by_a, by_b) in links {
        // Ponta do no que sai e ponta que fica.
        let (mine, other, mine_observed, other_observed) = if node_a == node {
            (
                (asset_node.as_str(), port_a.as_str()),
                (node_b.as_str(), port_b.as_str()),
                by_a,
                by_b,
            )
        } else {
            (
                (asset_node.as_str(), port_b.as_str()),
                (node_a.as_str(), port_a.as_str()),
                by_b,
                by_a,
            )
        };
        let (a, b, mine_is_a) = canonical(mine, other);
        if a == b {
            // O enlace do no com o proprio ativo: nao e um enlace.
            mark_replaced(transaction, organization_id, &id).await?;
            continue;
        }
        let (observed_a, observed_b) = if mine_is_a {
            (mine_observed, other_observed)
        } else {
            (other_observed, mine_observed)
        };
        let survivor: Option<String> = sqlx::query_scalar(
            "SELECT id FROM tarantula.topology_links WHERE organization_id=$1 AND node_a=$2 AND port_a=$3 AND node_b=$4 AND port_b=$5 AND state<>'removed' AND id<>$6 FOR UPDATE",
        )
        .bind(organization_id)
        .bind(a.0)
        .bind(a.1)
        .bind(b.0)
        .bind(b.1)
        .bind(&id)
        .fetch_optional(&mut **transaction)
        .await?;
        match survivor {
            Some(survivor) => {
                // Funde: as duas pontas observadas ficam no enlace que ja ligava os dois ativos.
                sqlx::query("UPDATE tarantula.topology_links SET observed_by_a=GREATEST(observed_by_a,$3::timestamptz), observed_by_b=GREATEST(observed_by_b,$4::timestamptz), last_observed_at=GREATEST(last_observed_at,$3::timestamptz,$4::timestamptz) WHERE organization_id=$1 AND id=$2")
                    .bind(organization_id)
                    .bind(&survivor)
                    .bind(&observed_a)
                    .bind(&observed_b)
                    .execute(&mut **transaction)
                    .await?;
                mark_replaced(transaction, organization_id, &id).await?;
                touched.insert(survivor);
            }
            None => {
                sqlx::query("UPDATE tarantula.topology_links SET node_a=$3, port_a=$4, node_b=$5, port_b=$6, observed_by_a=$7::timestamptz, observed_by_b=$8::timestamptz, bound_from_node=$9 WHERE organization_id=$1 AND id=$2")
                    .bind(organization_id)
                    .bind(&id)
                    .bind(a.0)
                    .bind(a.1)
                    .bind(b.0)
                    .bind(b.1)
                    .bind(&observed_a)
                    .bind(&observed_b)
                    .bind(node)
                    .execute(&mut **transaction)
                    .await?;
                touched.insert(id);
            }
        }
    }
    sqlx::query("SELECT set_config('tarantula.topology_rebind','',true)")
        .execute(&mut **transaction)
        .await?;
    sqlx::query("UPDATE tarantula.topology_nodes SET bound_asset_id=$3, bound_by=$4, suggested_asset_id=NULL WHERE organization_id=$1 AND id=$2")
        .bind(organization_id)
        .bind(node)
        .bind(asset)
        .bind(by)
        .execute(&mut **transaction)
        .await?;
    for link in touched.clone() {
        settle_confidence(transaction, organization_id, &link).await?;
    }
    audit_system_or_person(
        transaction,
        organization_id,
        by,
        "topology.node_bound",
        json!({"node_id": node, "asset_id": asset, "via": by}),
    )
    .await
}

/// Desfaz o vinculo (ato de pessoa; a API confere a capacidade). Devolve o ativo a que o no estava vinculado, ou `None`
/// se nao estava. (A2) Grava a RECUSA PERSISTENTE do par no -> ativo (a avaliacao de vinculo a respeita: nem vinculo nem
/// sugestao); os enlaces que o vinculo religou voltam ao no vizinho (sem a observacao do proprio ativo, que nao e a do
/// vizinho: a proxima coleta dele a refaz); os que se fundiram a um enlace do ativo voltam a ser derivados e as pontas
/// do que ficou no ativo sao recalculadas das observacoes proprias de cada ponta.
pub(crate) async fn unbind_node(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    node: &str,
    stale: i64,
) -> Result<Option<String>, sqlx::Error> {
    let bound: Option<String> = sqlx::query_scalar(
        "SELECT bound_asset_id FROM tarantula.topology_nodes WHERE organization_id=$1 AND id=$2 AND kind='neighbor' AND bound_asset_id IS NOT NULL FOR UPDATE",
    )
    .bind(organization_id)
    .bind(node)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(asset) = bound else {
        return Ok(None);
    };
    sqlx::query("INSERT INTO tarantula.topology_binding_refusals(organization_id,node_id,asset_id,refused_by) VALUES ($1,$2,$3,tarantula.current_user_id()) ON CONFLICT DO NOTHING")
        .bind(organization_id)
        .bind(node)
        .bind(&asset)
        .execute(&mut **transaction)
        .await?;
    let asset_node = ensure_asset_node(transaction, organization_id, &asset).await?;
    type Moved = (
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        bool,
    );
    let moved: Vec<Moved> = sqlx::query_as(
        "SELECT id,node_a,port_a,node_b,port_b,observed_by_a::text,observed_by_b::text,source='manual' FROM tarantula.topology_links WHERE organization_id=$1 AND bound_from_node=$2 AND state<>'removed' ORDER BY id FOR UPDATE",
    )
    .bind(organization_id)
    .bind(node)
    .fetch_all(&mut **transaction)
    .await?;
    sqlx::query("SELECT set_config('tarantula.topology_rebind','on',true)")
        .execute(&mut **transaction)
        .await?;
    for (id, node_a, port_a, node_b, port_b, by_a, by_b, manual) in moved {
        // A ponta do ativo volta ao vizinho; a outra fica como esta.
        let (restored, other, other_observed) = if node_a == asset_node {
            (
                (node, port_a.as_str()),
                (node_b.as_str(), port_b.as_str()),
                by_b,
            )
        } else {
            (
                (node, port_b.as_str()),
                (node_a.as_str(), port_a.as_str()),
                by_a,
            )
        };
        let (a, b, restored_is_a) = canonical(restored, other);
        let (observed_a, observed_b) = if restored_is_a {
            (None, other_observed)
        } else {
            (other_observed, None)
        };
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tarantula.topology_links WHERE organization_id=$1 AND node_a=$2 AND port_a=$3 AND node_b=$4 AND port_b=$5 AND state<>'removed' AND id<>$6)",
        )
        .bind(organization_id)
        .bind(a.0)
        .bind(a.1)
        .bind(b.0)
        .bind(b.1)
        .bind(&id)
        .fetch_one(&mut **transaction)
        .await?;
        // Sem observacao que o sustente (um enlace observado precisa de uma) ou com o par ja ocupado: fica como historia.
        if a == b || taken || (!manual && observed_a.is_none() && observed_b.is_none()) {
            mark_replaced(transaction, organization_id, &id).await?;
            sqlx::query("UPDATE tarantula.topology_links SET bound_from_node=NULL WHERE organization_id=$1 AND id=$2")
                .bind(organization_id)
                .bind(&id)
                .execute(&mut **transaction)
                .await?;
            continue;
        }
        sqlx::query("UPDATE tarantula.topology_links SET node_a=$3, port_a=$4, node_b=$5, port_b=$6, observed_by_a=$7::timestamptz, observed_by_b=$8::timestamptz, bound_from_node=NULL, confidence=CASE WHEN source='manual' THEN confidence ELSE 'medium' END WHERE organization_id=$1 AND id=$2")
            .bind(organization_id)
            .bind(&id)
            .bind(a.0)
            .bind(a.1)
            .bind(b.0)
            .bind(b.1)
            .bind(&observed_a)
            .bind(&observed_b)
            .execute(&mut **transaction)
            .await?;
    }
    // O que ficou no ativo (as fusoes): as pontas voltam ao que as observacoes PROPRIAS de cada ponta dizem.
    sqlx::query("UPDATE tarantula.topology_links l SET observed_by_a=c.observed_a, observed_by_b=c.observed_b, confidence=CASE WHEN c.observed_a IS NOT NULL AND c.observed_b IS NOT NULL THEN l.confidence ELSE 'medium' END FROM (SELECT x.id, (SELECT max(o.observed_at) FROM tarantula.topology_observations o JOIN tarantula.topology_nodes n ON n.organization_id=x.organization_id AND n.id=x.node_a AND n.kind='asset' WHERE o.organization_id=x.organization_id AND o.link_id=x.id AND o.reporter_asset_id=n.asset_id) AS observed_a, (SELECT max(o.observed_at) FROM tarantula.topology_observations o JOIN tarantula.topology_nodes n ON n.organization_id=x.organization_id AND n.id=x.node_b AND n.kind='asset' WHERE o.organization_id=x.organization_id AND o.link_id=x.id AND o.reporter_asset_id=n.asset_id) AS observed_b FROM tarantula.topology_links x WHERE x.organization_id=$1 AND x.source<>'manual' AND $2 IN (x.node_a,x.node_b) AND x.state IN ('active','conflict')) c WHERE l.organization_id=$1 AND l.id=c.id AND (c.observed_a IS NOT NULL OR c.observed_b IS NOT NULL) AND (l.observed_by_a IS DISTINCT FROM c.observed_a OR l.observed_by_b IS DISTINCT FROM c.observed_b)")
        .bind(organization_id)
        .bind(&asset_node)
        .execute(&mut **transaction)
        .await?;
    sqlx::query("SELECT set_config('tarantula.topology_rebind','',true)")
        .execute(&mut **transaction)
        .await?;
    sqlx::query("UPDATE tarantula.topology_nodes SET bound_asset_id=NULL, bound_by=NULL, suggested_asset_id=NULL WHERE organization_id=$1 AND id=$2")
        .bind(organization_id)
        .bind(node)
        .execute(&mut **transaction)
        .await?;
    // Os estados voltam a ser derivados (os enlaces `replaced` pela fusao reabrem; um conflito que o vinculo escondia
    // reaparece).
    let touched: BTreeSet<String> = sqlx::query_scalar(
        "SELECT id FROM tarantula.topology_links WHERE organization_id=$1 AND state<>'removed' AND source<>'manual' AND ($2 IN (node_a,node_b) OR $3 IN (node_a,node_b))",
    )
    .bind(organization_id)
    .bind(node)
    .bind(&asset_node)
    .fetch_all(&mut **transaction)
    .await?
    .into_iter()
    .collect();
    for link in &touched {
        settle_confidence(transaction, organization_id, link).await?;
    }
    settle_states(transaction, organization_id, &touched, stale).await?;
    Ok(Some(asset))
}

/// A auditoria de um vinculo: o do SERVER (evidencia) nao tem pessoa; o manual e escrito pela API (com o autor).
async fn audit_system_or_person(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    by: &str,
    action: &str,
    details: Value,
) -> Result<(), sqlx::Error> {
    if by == "evidence" {
        audit_system(transaction, organization_id, action, "completed", details).await
    } else {
        Ok(())
    }
}

async fn mark_replaced(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    link: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE tarantula.topology_links SET state='replaced' WHERE organization_id=$1 AND id=$2 AND state IN ('active','conflict') AND source<>'manual'")
        .bind(organization_id)
        .bind(link)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
}

// ---------------------------------------------------------------------------------------------
// Estados derivados: replaced e conflict
// ---------------------------------------------------------------------------------------------

#[derive(sqlx::FromRow, Clone)]
struct Live {
    id: String,
    node_a: String,
    port_a: String,
    manual: bool,
    fresh_a: bool,
    fresh_b: bool,
    asset_a: bool,
    asset_b: bool,
}

const LIVE_AT_ENDPOINT: &str = "SELECT l.id, l.node_a, l.port_a, l.node_b, l.port_b, l.source='manual' AS manual, COALESCE(l.observed_by_a > clock_timestamp()-make_interval(secs=>$4::double precision), false) AS fresh_a, COALESCE(l.observed_by_b > clock_timestamp()-make_interval(secs=>$4::double precision), false) AS fresh_b, na.kind='asset' AS asset_a, nb.kind='asset' AS asset_b, l.state FROM tarantula.topology_links l JOIN tarantula.topology_nodes na ON na.organization_id=l.organization_id AND na.id=l.node_a JOIN tarantula.topology_nodes nb ON nb.organization_id=l.organization_id AND nb.id=l.node_b WHERE l.organization_id=$1 AND l.state IN ('active','conflict') AND na.bound_asset_id IS NULL AND nb.bound_asset_id IS NULL AND ((l.node_a=$2 AND l.port_a=$3) OR (l.node_b=$2 AND l.port_b=$3)) ORDER BY l.id";

async fn live_at(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    node: &str,
    port: &str,
    stale: i64,
) -> Result<Vec<Live>, sqlx::Error> {
    sqlx::query_as(LIVE_AT_ENDPOINT)
        .bind(organization_id)
        .bind(node)
        .bind(port)
        .bind(stale as f64)
        .fetch_all(&mut **transaction)
        .await
}

/// Quem tem autoridade sobre a ponta `(node, port)`: um enlace MANUAL, ou o observado pelo PROPRIO ativo dono da
/// ponta (um `Claim` e o que so o outro lado diz).
fn conflicted_at(group: &[Live], node: &str, port: &str) -> bool {
    let mut manual = 0;
    let mut owner = 0;
    let mut claim = 0;
    for link in group {
        let (owned_asset, owner_fresh) = if link.node_a == node && link.port_a == port {
            (link.asset_a, link.fresh_a)
        } else {
            (link.asset_b, link.fresh_b)
        };
        if link.manual {
            manual += 1;
        } else if owned_asset && owner_fresh {
            owner += 1;
        } else {
            claim += 1;
        }
    }
    group.len() >= 2 && (manual >= 1 || (owner >= 1 && claim >= 1))
}

/// Recalcula `replaced` e `conflict` dos enlaces tocados e dos que dividem uma ponta com eles (um salto). O estado
/// de um enlace que a pessoa decidiu (`rejected`, `removed`) nunca e tocado aqui. Devolve (abertos, resolvidos).
pub(crate) async fn settle_states(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    seeds: &BTreeSet<String>,
    stale: i64,
) -> Result<(usize, usize), sqlx::Error> {
    // O conjunto afetado: os tocados e os que dividem uma ponta com eles.
    let mut affected: BTreeSet<String> = BTreeSet::new();
    let mut ends: BTreeSet<(String, String)> = BTreeSet::new();
    for seed in seeds {
        let row: Option<(String, String, String, String)> = sqlx::query_as(
            "SELECT node_a,port_a,node_b,port_b FROM tarantula.topology_links WHERE organization_id=$1 AND id=$2",
        )
        .bind(organization_id)
        .bind(seed)
        .fetch_optional(&mut **transaction)
        .await?;
        if let Some((node_a, port_a, node_b, port_b)) = row {
            ends.insert((node_a, port_a));
            ends.insert((node_b, port_b));
            affected.insert(seed.clone());
        }
    }
    for (node, port) in &ends {
        let group = live_at(transaction, organization_id, node, port, stale).await?;
        affected.extend(group.iter().map(|link| link.id.clone()));
    }
    // 1. `replaced`: a mesma ponta relatou, num relatorio completo mais novo, OUTRO vizinho na mesma porta. So se a
    //    observacao dessa ponta for mais nova que a ultima daquele enlace; derivado, entao reversivel por uma
    //    observacao ainda mais nova do proprio enlace.
    for id in &affected {
        sqlx::query("UPDATE tarantula.topology_links l SET state=CASE WHEN replaced.flag THEN 'replaced' ELSE 'active' END FROM (SELECT x.id, (EXISTS (SELECT 1 FROM tarantula.topology_nodes n JOIN tarantula.topology_observations o ON o.organization_id=n.organization_id AND o.reporter_asset_id=n.asset_id WHERE n.organization_id=x.organization_id AND n.id=x.node_a AND n.kind='asset' AND o.local_port=x.port_a AND o.complete AND o.link_id<>x.id AND o.observed_at>x.observed_by_a) OR EXISTS (SELECT 1 FROM tarantula.topology_nodes n JOIN tarantula.topology_observations o ON o.organization_id=n.organization_id AND o.reporter_asset_id=n.asset_id WHERE n.organization_id=x.organization_id AND n.id=x.node_b AND n.kind='asset' AND o.local_port=x.port_b AND o.complete AND o.link_id<>x.id AND o.observed_at>x.observed_by_b)) AS flag FROM tarantula.topology_links x WHERE x.organization_id=$1 AND x.id=$2) replaced WHERE l.organization_id=$1 AND l.id=replaced.id AND l.source<>'manual' AND l.state IN ('active','conflict','replaced') AND NOT EXISTS (SELECT 1 FROM tarantula.topology_nodes b WHERE b.organization_id=l.organization_id AND b.id IN (l.node_a,l.node_b) AND b.bound_asset_id IS NOT NULL) AND l.state IS DISTINCT FROM CASE WHEN replaced.flag THEN 'replaced' ELSE CASE WHEN l.state='replaced' THEN 'active' ELSE l.state END END")
            .bind(organization_id)
            .bind(id)
            .execute(&mut **transaction)
            .await?;
    }
    // 2. `conflict`, entre os que continuam vivos (os grupos foram lidos antes: le de novo o que mudou).
    let mut opened = 0;
    let mut resolved = 0;
    let mut checked: BTreeSet<String> = BTreeSet::new();
    for id in &affected {
        if !checked.insert(id.clone()) {
            continue;
        }
        let row: Option<(String, String, String, String, String, bool)> = sqlx::query_as(
            "SELECT node_a,port_a,node_b,port_b,state,source='manual' FROM tarantula.topology_links WHERE organization_id=$1 AND id=$2",
        )
        .bind(organization_id)
        .bind(id)
        .fetch_optional(&mut **transaction)
        .await?;
        let Some((node_a, port_a, node_b, port_b, state, _manual)) = row else {
            continue;
        };
        if !matches!(state.as_str(), "active" | "conflict") {
            continue;
        }
        let mut conflicted = false;
        for (node, port) in [(&node_a, &port_a), (&node_b, &port_b)] {
            let group = live_at(transaction, organization_id, node, port, stale).await?;
            conflicted |= conflicted_at(&group, node, port);
        }
        let wanted = if conflicted { "conflict" } else { "active" };
        if wanted != state {
            sqlx::query("UPDATE tarantula.topology_links SET state=$3 WHERE organization_id=$1 AND id=$2 AND state IN ('active','conflict')")
                .bind(organization_id)
                .bind(id)
                .bind(wanted)
                .execute(&mut **transaction)
                .await?;
            let (action, count) = if conflicted {
                ("topology.conflict_opened", &mut opened)
            } else {
                ("topology.conflict_resolved", &mut resolved)
            };
            *count += 1;
            audit_system(
                transaction,
                organization_id,
                action,
                "completed",
                json!({"link_id": id}),
            )
            .await?;
        }
    }
    Ok((opened, resolved))
}

// ---------------------------------------------------------------------------------------------
// Purga dos nos vizinhos obsoletos (item a item: um item ruim nao para o lote, LICOES 8)
// ---------------------------------------------------------------------------------------------

/// No vizinho nao vinculado, sem enlace `active` ou `conflict`, nao visto ha mais que a retencao: sai com os
/// seus enlaces e observacoes. Cada no em um ponto de salvamento proprio; a falha de um e ignorada (volta no
/// proximo relatorio). Em lotes, ate esvaziar a fila ou ate um lote em que nada saiu: com um lote so, os nos acima
/// dele (a rotacao de nomes de um equipamento hostil produz muitos) ficariam para sempre atras dos mais velhos.
pub async fn purge_expired_neighbors(transaction: &mut Tx<'_>, organization_id: &str) -> usize {
    let mut purged = 0;
    loop {
        let due: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM tarantula.topology_nodes n WHERE organization_id=$1 AND kind='neighbor' AND bound_asset_id IS NULL AND last_seen_at < clock_timestamp() - make_interval(days=>$2) AND NOT EXISTS (SELECT 1 FROM tarantula.topology_links l WHERE l.organization_id=n.organization_id AND n.id IN (l.node_a,l.node_b) AND l.state IN ('active','conflict')) ORDER BY last_seen_at LIMIT $3",
        )
        .bind(organization_id)
        .bind(PURGE_RETENTION_DAYS)
        .bind(PURGE_BATCH)
        .fetch_all(&mut **transaction)
        .await
        .unwrap_or_default();
        let mut round = 0;
        for node in &due {
            let Ok(mut item) = transaction.begin().await else {
                continue;
            };
            let done: Result<bool, sqlx::Error> =
                sqlx::query_scalar("SELECT tarantula.topology_purge_node($1,$2,$3)")
                    .bind(organization_id)
                    .bind(node)
                    .bind(PURGE_RETENTION_DAYS)
                    .fetch_one(&mut *item)
                    .await;
            match done {
                Ok(true) => {
                    if item.commit().await.is_ok() {
                        round += 1;
                    }
                }
                _ => {
                    let _ = item.rollback().await;
                }
            }
        }
        purged += round;
        // Um lote incompleto esvaziou a fila; um lote em que nada saiu nao sairia de novo (sem laco sem fim).
        if round == 0 || i64::try_from(due.len()).unwrap_or(i64::MAX) < PURGE_BATCH {
            return purged;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Leitura (grafo, enlaces, nos)
// ---------------------------------------------------------------------------------------------

/// O que o papel do chamador ve de um vizinho nao gerenciado (S5-14, L4: provisorio, Pergunta 8): o Leitor, e a conta
/// de servico de papel Leitor, nao ve endereco de gestao nem chassi (informacao de reconhecimento de rede).
pub(crate) async fn sees_unmanaged_detail(
    transaction: &mut Tx<'_>,
    subject: &crate::authorization::Subject,
    organization_id: &str,
) -> Result<bool, crate::http::Problem> {
    if let Some(service) = &subject.service {
        return Ok(service.role != crate::authorization::OrganizationRole::Reader);
    }
    let role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM tarantula.memberships WHERE organization_id=$1 AND user_id=$2 AND status='active'",
    )
    .bind(organization_id)
    .bind(&subject.user_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|_| crate::http::Problem::unavailable())?;
    Ok(role.as_deref() != Some("reader"))
}

/// O no, como a API o mostra. `detail`: o vizinho nao gerenciado com endereco e chassi (false para o Leitor).
#[derive(sqlx::FromRow, Clone)]
pub struct NodeRow {
    pub id: String,
    pub kind: String,
    pub asset_id: Option<String>,
    pub name: Option<String>,
    pub site_id: Option<String>,
    pub chassis_id: Option<String>,
    pub mgmt_address: Option<String>,
    pub bound_asset_id: Option<String>,
    pub suggested_asset_id: Option<String>,
    pub bound_by: Option<String>,
    pub last_seen_at: i64,
}

pub const NODE_SELECT: &str = "SELECT n.id, n.kind, n.asset_id, COALESCE(a.hostname, n.name) AS name, a.site_id, n.chassis_id, n.mgmt_address, n.bound_asset_id, n.suggested_asset_id, n.bound_by, floor(extract(epoch from n.last_seen_at))::bigint AS last_seen_at FROM tarantula.topology_nodes n LEFT JOIN tarantula.assets a ON a.organization_id=n.organization_id AND a.id=n.asset_id";

impl NodeRow {
    pub fn json(&self, detail: bool) -> Value {
        let unmanaged = self.kind == "neighbor";
        json!({
            "id": self.id,
            "kind": self.kind,
            "asset_id": self.asset_id,
            "name": self.name,
            "site_id": self.site_id,
            // S5-14: so o vizinho nao gerenciado perde o chassi e o endereco, e so para o Leitor.
            "chassis_id": if unmanaged && !detail { None } else { self.chassis_id.as_ref() },
            "mgmt_address": if unmanaged && !detail { None } else { self.mgmt_address.as_ref() },
            "bound_asset_id": self.bound_asset_id,
            "suggested_asset_id": self.suggested_asset_id,
            "bound_by": self.bound_by,
            "unbound": unmanaged && self.bound_asset_id.is_none(),
            "last_seen_at_unix_seconds": self.last_seen_at,
        })
    }
}

#[derive(sqlx::FromRow, Clone)]
pub struct LinkRow {
    pub id: String,
    pub node_a: String,
    pub port_a: String,
    pub node_b: String,
    pub port_b: String,
    pub source: String,
    pub protocol: Option<String>,
    pub confidence: String,
    pub state: String,
    pub stale: bool,
    pub first_observed_at: Option<i64>,
    pub last_observed_at: Option<i64>,
    pub observed_by_a: Option<i64>,
    pub observed_by_b: Option<i64>,
    pub note: Option<String>,
    pub revision: i64,
    pub name_a: Option<String>,
    pub name_b: Option<String>,
    pub kind_a: String,
    pub kind_b: String,
    pub asset_a: Option<String>,
    pub asset_b: Option<String>,
    pub site_a: Option<String>,
    pub site_b: Option<String>,
}

/// `$1` organizacao, `$2` agora (epoch s), `$3` obsolescencia (s). Os enlaces cujo no e um vizinho JA vinculado sao
/// historia (o enlace foi religado ao no do ativo): nao aparecem.
pub const LINK_SELECT: &str = "SELECT l.id, l.node_a, l.port_a, l.node_b, l.port_b, l.source, l.protocol, CASE WHEN l.confidence='high' AND LEAST(l.observed_by_a,l.observed_by_b) < to_timestamp($2::double precision) - make_interval(secs=>$3::double precision) THEN 'medium' ELSE l.confidence END AS confidence, l.state, (l.source<>'manual' AND l.state='active' AND l.last_observed_at < to_timestamp($2::double precision) - make_interval(secs=>$3::double precision)) AS stale, floor(extract(epoch from l.first_observed_at))::bigint AS first_observed_at, floor(extract(epoch from l.last_observed_at))::bigint AS last_observed_at, floor(extract(epoch from l.observed_by_a))::bigint AS observed_by_a, floor(extract(epoch from l.observed_by_b))::bigint AS observed_by_b, l.note, l.revision, COALESCE(aa.hostname, na.name) AS name_a, COALESCE(ab.hostname, nb.name) AS name_b, na.kind AS kind_a, nb.kind AS kind_b, na.asset_id AS asset_a, nb.asset_id AS asset_b, aa.site_id AS site_a, ab.site_id AS site_b FROM tarantula.topology_links l JOIN tarantula.topology_nodes na ON na.organization_id=l.organization_id AND na.id=l.node_a JOIN tarantula.topology_nodes nb ON nb.organization_id=l.organization_id AND nb.id=l.node_b LEFT JOIN tarantula.assets aa ON aa.organization_id=na.organization_id AND aa.id=na.asset_id LEFT JOIN tarantula.assets ab ON ab.organization_id=nb.organization_id AND ab.id=nb.asset_id WHERE l.organization_id=$1 AND na.bound_asset_id IS NULL AND nb.bound_asset_id IS NULL";

impl LinkRow {
    pub fn json(&self) -> Value {
        let end = |node: &str,
                   port: &str,
                   name: &Option<String>,
                   kind: &str,
                   asset: &Option<String>| {
            json!({"node_id": node, "port": port, "name": name, "kind": kind, "asset_id": asset})
        };
        json!({
            "id": self.id,
            "a": end(&self.node_a, &self.port_a, &self.name_a, &self.kind_a, &self.asset_a),
            "b": end(&self.node_b, &self.port_b, &self.name_b, &self.kind_b, &self.asset_b),
            "source": self.source,
            "protocol": self.protocol,
            "confidence": self.confidence,
            "state": self.state,
            "stale": self.stale,
            "first_observed_at_unix_seconds": self.first_observed_at,
            "last_observed_at_unix_seconds": self.last_observed_at,
            "observed_by_a_unix_seconds": self.observed_by_a,
            "observed_by_b_unix_seconds": self.observed_by_b,
            "note": self.note,
            "revision": self.revision,
        })
    }
}

/// O grafo para a tela (S5-9): nos e enlaces vivos, limitado, agrupado por site quando grande, com `truncated`.
pub struct GraphQuery<'a> {
    pub site: Option<&'a str>,
    pub focus: Option<&'a str>,
    pub depth: usize,
    pub include_stale: bool,
    pub limit: usize,
    pub group_by_site: bool,
    pub expand: Option<&'a str>,
}

pub struct Graph {
    pub body: Value,
    pub node_count: usize,
}

pub async fn graph(
    transaction: &mut Tx<'_>,
    organization_id: &str,
    now: i64,
    stale: i64,
    detail: bool,
    query: &GraphQuery<'_>,
) -> Result<Graph, sqlx::Error> {
    // So o que e vivo e (salvo `include_stale`) nao obsoleto: o que nao entra no grafo continua nos enlaces.
    let links: Vec<LinkRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{LINK_SELECT} AND l.state IN ('active','conflict') AND ($4 OR NOT (l.source<>'manual' AND l.state='active' AND l.last_observed_at < to_timestamp($2::double precision) - make_interval(secs=>$3::double precision))) ORDER BY l.id LIMIT $5"
    )))
    .bind(organization_id)
    .bind(now as f64)
    .bind(stale as f64)
    .bind(query.include_stale)
    .bind(MAX_LIVE_LINKS_LOADED + 1)
    .fetch_all(&mut **transaction)
    .await?;
    let capped = i64::try_from(links.len()).unwrap_or(i64::MAX) > MAX_LIVE_LINKS_LOADED;
    let links: Vec<LinkRow> = links
        .into_iter()
        .take(usize::try_from(MAX_LIVE_LINKS_LOADED).unwrap_or(usize::MAX))
        .collect();
    // Os nos citados pelos enlaces vivos (mais o foco, que pode nao ter enlace).
    let mut wanted: BTreeSet<String> = links
        .iter()
        .flat_map(|link| [link.node_a.clone(), link.node_b.clone()])
        .collect();
    if let Some(focus) = query.focus {
        let focus_node: Option<String> = sqlx::query_scalar(
            "SELECT id FROM tarantula.topology_nodes WHERE organization_id=$1 AND (id=$2 OR (kind='asset' AND asset_id=$2)) LIMIT 1",
        )
        .bind(organization_id)
        .bind(focus)
        .fetch_optional(&mut **transaction)
        .await?;
        wanted.extend(focus_node);
    }
    let all_nodes: Vec<NodeRow> = if wanted.is_empty() {
        Vec::new()
    } else {
        let ids: Vec<String> = wanted.iter().cloned().collect();
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{NODE_SELECT} WHERE n.organization_id=$1 AND n.id=ANY($2) ORDER BY n.id"
        )))
        .bind(organization_id)
        .bind(&ids)
        .fetch_all(&mut **transaction)
        .await?
    };
    let site_of: BTreeMap<&str, Option<&str>> = all_nodes
        .iter()
        .map(|node| (node.id.as_str(), node.site_id.as_deref()))
        .collect();
    // O tipo de cada no, montado UMA vez (o agrupamento nao varre a lista de nos a cada no).
    let is_neighbor: BTreeMap<&str, bool> = all_nodes
        .iter()
        .map(|node| (node.id.as_str(), node.kind == "neighbor"))
        .collect();
    // Foco e profundidade: busca em largura pelos enlaces vivos.
    let mut keep: BTreeSet<String> = wanted.clone();
    if let Some(focus) = query.focus {
        let start: Vec<String> = all_nodes
            .iter()
            .filter(|node| node.id == focus || node.asset_id.as_deref() == Some(focus))
            .map(|node| node.id.clone())
            .collect();
        let mut frontier: BTreeSet<String> = start.iter().cloned().collect();
        let mut reached: BTreeSet<String> = frontier.clone();
        for _ in 0..query.depth.clamp(1, 3) {
            let mut next = BTreeSet::new();
            for link in &links {
                for (from, to) in [(&link.node_a, &link.node_b), (&link.node_b, &link.node_a)] {
                    if frontier.contains(from) && reached.insert(to.clone()) {
                        next.insert(to.clone());
                    }
                }
            }
            frontier = next;
        }
        keep = reached;
    }
    if let Some(site) = query.site {
        // O site pede os ativos do site e os vizinhos que eles citam.
        let in_site: BTreeSet<&str> = all_nodes
            .iter()
            .filter(|node| node.site_id.as_deref() == Some(site))
            .map(|node| node.id.as_str())
            .collect();
        let mut with_neighbors: BTreeSet<String> =
            in_site.iter().map(|id| (*id).to_owned()).collect();
        for link in &links {
            if in_site.contains(link.node_a.as_str()) || in_site.contains(link.node_b.as_str()) {
                with_neighbors.insert(link.node_a.clone());
                with_neighbors.insert(link.node_b.clone());
            }
        }
        keep = keep.intersection(&with_neighbors).cloned().collect();
    }
    let total = keep.len();
    let generated_at = now;
    // Agrupamento por site: so as contagens, e `expand` traz o site (S5-9).
    let grouped = query.group_by_site || (total > GROUP_ABOVE_NODES && query.expand.is_none());
    if grouped && query.expand.is_none() {
        let mut clusters: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for id in &keep {
            let site = site_of
                .get(id.as_str())
                .copied()
                .flatten()
                .unwrap_or("unassigned");
            let kind_is_neighbor = is_neighbor.get(id.as_str()).copied().unwrap_or(false);
            let entry = clusters.entry(site.to_owned()).or_default();
            if kind_is_neighbor {
                entry.1 += 1;
            } else {
                entry.0 += 1;
            }
        }
        let internal: usize = links
            .iter()
            .filter(|link| keep.contains(&link.node_a) && keep.contains(&link.node_b))
            .count();
        return Ok(Graph {
            node_count: total,
            body: json!({
                "nodes": [],
                "links": [],
                "clusters": clusters.iter().map(|(site, (assets, neighbors))| json!({"site_id": if site == "unassigned" { Value::Null } else { json!(site) }, "managed_nodes": assets, "unmanaged_nodes": neighbors})).collect::<Vec<_>>(),
                "grouped": true,
                "node_count": total,
                "link_count": internal,
                "truncated": capped,
                "omitted_nodes": 0,
                "omitted_links": 0,
                "generated_at_unix_seconds": generated_at,
            }),
        });
    }
    if let Some(site) = query.expand {
        keep.retain(|id| match site_of.get(id.as_str()).copied().flatten() {
            Some(node_site) => node_site == site,
            None => site == "unassigned",
        });
    }
    // O limite do conteudo: nos acima do teto saem (e sao CONTADOS, com os enlaces que levavam).
    let limit = query.limit.clamp(1, MAX_GRAPH_NODES);
    let shown: BTreeSet<String> = keep.iter().take(limit).cloned().collect();
    let omitted_nodes = keep.len() - shown.len();
    let shown_links: Vec<&LinkRow> = links
        .iter()
        .filter(|link| shown.contains(&link.node_a) && shown.contains(&link.node_b))
        .collect();
    let omitted_links = links
        .iter()
        .filter(|link| {
            (keep.contains(&link.node_a) || keep.contains(&link.node_b))
                && !(shown.contains(&link.node_a) && shown.contains(&link.node_b))
        })
        .count();
    let nodes: Vec<Value> = all_nodes
        .iter()
        .filter(|node| shown.contains(&node.id))
        .map(|node| node.json(detail))
        .collect();
    Ok(Graph {
        node_count: nodes.len(),
        body: json!({
            "nodes": nodes,
            "links": shown_links.iter().map(|link| link.json()).collect::<Vec<_>>(),
            "clusters": [],
            "grouped": false,
            "node_count": total,
            "link_count": shown_links.len(),
            "truncated": capped || omitted_nodes > 0 || omitted_links > 0,
            "omitted_nodes": omitted_nodes,
            "omitted_links": omitted_links,
            "generated_at_unix_seconds": generated_at,
        }),
    })
}
