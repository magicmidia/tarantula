//! A API da topologia (05-T5), sob `/api/v1/organizations/{o}/`. A autoridade e o SERVER: o PHP so adapta.
//!
//! * Leitura (`topology.read`, todos os papeis): `GET topology/graph` (limitado e agrupavel por site, com ETag),
//!   `topology/links[/{id}]`, `topology/nodes`, `assets/{a}/neighbors`.
//! * Gestao (`topology_link.manage`, so administrador): enlace manual, decisao sobre conflito ou enlace observado,
//!   vinculo manual de um no vizinho a um ativo, ajuste de obsolescencia. Toda mutacao leva `Idempotency-Key`; recurso
//!   com revisao leva `If-Match`.
//! * `POST topology/refresh` e uma OPERACAO sobre equipamento: `collection.run` por ativo, com grant de escopo e
//!   validade para TODOS os papeis (DEC-126 #4). Um job `neighbors.collect` por ativo coberto; o que nao entra vai em
//!   `refused` com o motivo (nada some em silencio) e, se nada entrar, `409` com a lista.
//!
//! `401` -> `404` -> `403` -> `400`; outra organizacao e `404`. O Leitor ve o vizinho nao gerenciado sem endereco de
//! gestao e sem chassi (S5-14). Utilizacao de enlace nao existe (P-52): nenhum campo a expoe.

use std::collections::BTreeSet;

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tarantula_contracts::job_kind;
use tarantula_device_model::{
    Published,
    model::{Capability as ModelCapability, TransportKind},
};

use crate::{
    assets::{
        IdempotencyRecord, decode_cursor, encode_cursor, lock_idempotency, replay, save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, if_match_revision,
        record_member_audit, refresh_session, set_organization_context,
    },
    authorization::{Access, AssetFacts, Capability, Subject, Target, hold_grant, require},
    dispatch::{self, NewCollectionJob},
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
    jobs::{self, Granted, JobError},
    topology::{self, GraphQuery, LINK_SELECT, LinkRow, NODE_SELECT, NodeRow},
};

type Tx = Transaction<'static, Postgres>;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/topology/graph",
            get(get_graph),
        )
        .route(
            "/organizations/{organization_id}/topology/links",
            get(list_links)
                .post(create_link)
                .layer(DefaultBodyLimit::max(4_096)),
        )
        .route(
            "/organizations/{organization_id}/topology/links/{link_id}",
            get(get_link)
                .patch(patch_link)
                .delete(delete_link)
                .layer(DefaultBodyLimit::max(4_096)),
        )
        .route(
            "/organizations/{organization_id}/topology/links/{link_id}/resolve",
            post(resolve_link).layer(DefaultBodyLimit::max(4_096)),
        )
        .route(
            "/organizations/{organization_id}/topology/nodes",
            get(list_nodes),
        )
        .route(
            "/organizations/{organization_id}/topology/nodes/{node_id}/bind",
            post(bind_node).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/topology/nodes/{node_id}/unbind",
            post(unbind_node).layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/topology/refresh",
            post(refresh).layer(DefaultBodyLimit::max(16_384)),
        )
        .route(
            "/organizations/{organization_id}/topology-settings",
            get(get_settings)
                .put(put_settings)
                .layer(DefaultBodyLimit::max(1_024)),
        )
        .route(
            "/organizations/{organization_id}/assets/{asset_id}/neighbors",
            get(asset_neighbors),
        )
}

/// Ativos que um pedido de `refresh` pode nomear (escolha do contrato).
pub const MAX_REFRESH_ASSETS: usize = 50;
const DEFAULT_PAGE: i64 = 50;
const MAX_PAGE: i64 = 100;
const MIN_STALE: i64 = 3_600;
const MAX_STALE: i64 = 2_592_000;

fn token(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn unprocessable(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::UNPROCESSABLE_ENTITY, title, detail, code)
}

fn conflict(title: &'static str, detail: &'static str, code: &'static str) -> Problem {
    Problem::new(StatusCode::CONFLICT, title, detail, code)
}

fn unavailable<E>(_: E) -> Problem {
    Problem::unavailable()
}

// ---------------------------------------------------------------------------------------------
// Abertura e fechamento (leitura e mutacao)
// ---------------------------------------------------------------------------------------------

struct Opened {
    transaction: Tx,
    identity: Identity,
    token_hash: Vec<u8>,
    access: Access,
    subject: Subject,
}

impl Opened {
    async fn commit(mut self) -> Result<(), Problem> {
        refresh_session(&mut self.transaction, &self.identity.id, &self.token_hash).await?;
        self.transaction.commit().await.map_err(unavailable)
    }

    /// Auditoria de uma pessoa (ou do administrador global sem vinculo): ids e contagens, nunca nome nem porta de vizinho.
    async fn audit(
        &mut self,
        organization_id: &str,
        action: &str,
        details: Value,
    ) -> Result<(), Problem> {
        record_member_audit(
            &mut self.transaction,
            &self.identity,
            organization_id,
            action,
            details,
        )
        .await
    }
}

async fn open(
    state: &AppState,
    headers: &HeaderMap,
    organization_id: &str,
    capability: Capability,
) -> Result<Opened, Problem> {
    let identity = authenticate(&state.database, headers).await?;
    let token_hash = bearer_hash(headers)?;
    let mut transaction = state.database.begin().await.map_err(unavailable)?;
    set_organization_context(&mut transaction, &identity, &token_hash, organization_id).await?;
    let subject = Subject::of(&identity);
    let access = require(
        &mut transaction,
        &subject,
        capability,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await?;
    Ok(Opened {
        transaction,
        identity,
        token_hash,
        access,
        subject,
    })
}

/// O que uma mutacao saiu fazendo: a repeticao da mesma chave devolve o recibo.
enum Mutation {
    Replayed(StatusCode, Value),
    Fresh(Box<Opened>, String),
}

async fn begin_mutation(
    mut opened: Opened,
    headers: &HeaderMap,
    organization_id: &str,
    operation: &str,
    request_hash: &[u8],
) -> Result<Mutation, Problem> {
    let key = idempotency_key(headers)?.to_owned();
    lock_idempotency(
        &mut opened.transaction,
        &opened.identity.id,
        organization_id,
        &key,
    )
    .await?;
    if let Some(saved) = replay(
        &mut opened.transaction,
        &opened.identity.id,
        organization_id,
        operation,
        &key,
        request_hash,
    )
    .await?
    {
        opened.commit().await?;
        return Ok(Mutation::Replayed(
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::OK),
            saved.1,
        ));
    }
    Ok(Mutation::Fresh(Box::new(opened), key))
}

async fn save(
    opened: &mut Opened,
    organization_id: &str,
    operation: &str,
    key: &str,
    request_hash: &[u8],
    status: StatusCode,
    body: &Value,
) -> Result<(), Problem> {
    save_idempotency(
        &mut opened.transaction,
        IdempotencyRecord {
            actor_id: &opened.identity.id,
            organization_id,
            operation,
            key,
            request_hash,
            status: i16::try_from(status.as_u16()).unwrap_or(200),
            body,
        },
    )
    .await
}

fn hash_of(parts: &Value) -> Vec<u8> {
    digest(&SHA256, parts.to_string().as_bytes())
        .as_ref()
        .to_vec()
}

fn reply(status: StatusCode, revision: Option<i64>, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Some(revision) = revision
        && let Ok(value) = HeaderValue::from_str(&format!("\"{revision}\""))
    {
        response.headers_mut().insert("ETag", value);
    }
    response
}

// ---------------------------------------------------------------------------------------------
// Leitura
// ---------------------------------------------------------------------------------------------

async fn settings_of(
    transaction: &mut Tx,
    organization_id: &str,
) -> Result<(i64, i64, i64, Option<i64>), Problem> {
    let row: Option<(i32, i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT stale_after_seconds,revision,graph_revision,floor(extract(epoch from latest_observation_at))::bigint FROM tarantula.topology_settings WHERE organization_id=$1",
    )
    .bind(organization_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(unavailable)?;
    Ok(match row {
        Some((stale, revision, graph, latest)) => (i64::from(stale), revision, graph, latest),
        None => (topology::DEFAULT_STALE_SECONDS, 1, 0, None),
    })
}

#[derive(Deserialize)]
struct GraphParams {
    site: Option<String>,
    focus: Option<String>,
    depth: Option<usize>,
    include_stale: Option<bool>,
    limit: Option<usize>,
    group: Option<String>,
    expand: Option<String>,
}

async fn get_graph(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<GraphParams>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let organization_id = path_param(path)?;
    let mut opened = open(&state, &headers, &organization_id, Capability::TopologyRead).await?;
    let params = query_params(query)?;
    let mut errors = FieldErrors::default();
    for (field, value) in [
        ("site", &params.site),
        ("focus", &params.focus),
        ("expand", &params.expand),
    ] {
        if value.as_deref().is_some_and(|value| !token(value)) {
            errors.add(field, "invalid_format");
        }
    }
    if params.depth.is_some_and(|depth| !(1..=3).contains(&depth)) {
        errors.add("depth", "out_of_range");
    }
    if params
        .limit
        .is_some_and(|limit| !(1..=topology::MAX_GRAPH_NODES).contains(&limit))
    {
        errors.add("limit", "out_of_range");
    }
    if params.group.as_deref().is_some_and(|group| group != "site") {
        errors.add("group", "invalid_value");
    }
    errors.finish()?;
    let (stale, _, revision, latest) =
        settings_of(&mut opened.transaction, &organization_id).await?;
    let now = state.now();
    // Dois derivados do relogio que a revisao do grafo nao ve: enlaces observados que ficaram obsoletos e enlaces `high`
    // cuja ponta mais velha venceu (a leitura os mostra como `medium`: decaimento de confianca).
    let (stale_links, decayed_links): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE source<>'manual' AND state='active' AND last_observed_at < to_timestamp($2::double precision) - make_interval(secs=>$3::double precision)), count(*) FILTER (WHERE confidence='high' AND LEAST(observed_by_a,observed_by_b) < to_timestamp($2::double precision) - make_interval(secs=>$3::double precision)) FROM tarantula.topology_links WHERE organization_id=$1",
    )
    .bind(&organization_id)
    .bind(now as f64)
    .bind(stale as f64)
    .fetch_one(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    // O ETag e a revisao do grafo (monotona) mais o que a obsolescencia derivada mudou desde, e o pedido (filtros).
    let query_hash = digest(
        &SHA256,
        json!([
            params.site,
            params.focus,
            params.depth,
            params.include_stale,
            params.limit,
            params.group,
            params.expand,
            opened_detail_marker(&mut opened, &organization_id).await?
        ])
        .to_string()
        .as_bytes(),
    );
    let tag = format!(
        "{revision}.{stale_links}.{decayed_links}.{}",
        query_hash
            .as_ref()
            .iter()
            .take(6)
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let unchanged = headers
        .get("If-None-Match")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim_matches('"') == tag);
    if unchanged {
        opened.commit().await?;
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(value) = HeaderValue::from_str(&format!("\"{tag}\"")) {
            response.headers_mut().insert("ETag", value);
        }
        return Ok(response);
    }
    let detail =
        topology::sees_unmanaged_detail(&mut opened.transaction, &opened.subject, &organization_id)
            .await?;
    let built = topology::graph(
        &mut opened.transaction,
        &organization_id,
        now,
        stale,
        detail,
        &GraphQuery {
            site: params.site.as_deref(),
            focus: params.focus.as_deref(),
            depth: params.depth.unwrap_or(1),
            include_stale: params.include_stale.unwrap_or(false),
            limit: params.limit.unwrap_or(topology::MAX_GRAPH_NODES),
            group_by_site: params.group.as_deref() == Some("site"),
            expand: params.expand.as_deref(),
        },
    )
    .await
    .map_err(unavailable)?;
    let mut body = built.body;
    body["latest_observation_at_unix_seconds"] = json!(latest);
    body["stale_after_seconds"] = json!(stale);
    if !opened.access.member {
        opened
            .audit(
                &organization_id,
                "topology.graph_read",
                json!({"count": built.node_count}),
            )
            .await?;
    }
    opened.commit().await?;
    let mut response = (StatusCode::OK, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&format!("\"{tag}\"")) {
        response.headers_mut().insert("ETag", value);
    }
    Ok(response)
}

/// O corpo muda com o papel (S5-14): o ETag do Leitor e o do administrador nao se confundem.
async fn opened_detail_marker(opened: &mut Opened, organization_id: &str) -> Result<bool, Problem> {
    topology::sees_unmanaged_detail(&mut opened.transaction, &opened.subject, organization_id).await
}

#[derive(Deserialize)]
struct LinkParams {
    cursor: Option<String>,
    limit: Option<u16>,
    state: Option<String>,
    source: Option<String>,
    confidence: Option<String>,
    asset: Option<String>,
    include_stale: Option<bool>,
}

const STATES: [&str; 5] = ["active", "conflict", "rejected", "removed", "replaced"];
const SOURCES: [&str; 5] = ["lldp", "cdp", "snmp_lldp_mib", "inferred", "manual"];
const CONFIDENCES: [&str; 4] = ["high", "medium", "low", "asserted"];

async fn list_links(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<LinkParams>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let organization_id = path_param(path)?;
    let mut opened = open(&state, &headers, &organization_id, Capability::TopologyRead).await?;
    let params = query_params(query)?;
    let mut errors = FieldErrors::default();
    let cursor = match params.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(cursor) => cursor,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    if params
        .state
        .as_deref()
        .is_some_and(|value| !STATES.contains(&value))
    {
        errors.add("state", "invalid_value");
    }
    if params
        .source
        .as_deref()
        .is_some_and(|value| !SOURCES.contains(&value))
    {
        errors.add("source", "invalid_value");
    }
    if params
        .confidence
        .as_deref()
        .is_some_and(|value| !CONFIDENCES.contains(&value))
    {
        errors.add("confidence", "invalid_value");
    }
    if params.asset.as_deref().is_some_and(|value| !token(value)) {
        errors.add("asset", "invalid_format");
    }
    errors.finish()?;
    let limit = i64::from(params.limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE);
    let (stale, ..) = settings_of(&mut opened.transaction, &organization_id).await?;
    let include_stale = params.include_stale.unwrap_or(true);
    let after = cursor.as_ref().map(|(id, _)| id.as_str());
    let mut rows: Vec<LinkRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{LINK_SELECT} AND ($4::text IS NULL OR l.id>$4) AND ($5::text IS NULL OR l.state=$5) AND ($6::text IS NULL OR l.source=$6) AND ($7::text IS NULL OR l.confidence=$7) AND ($8::text IS NULL OR na.asset_id=$8 OR nb.asset_id=$8) AND ($9 OR NOT (l.source<>'manual' AND l.state='active' AND l.last_observed_at < to_timestamp($2::double precision) - make_interval(secs=>$3::double precision))) ORDER BY l.id LIMIT $10"
    )))
    .bind(&organization_id)
    .bind(state.now() as f64)
    .bind(stale as f64)
    .bind(after)
    .bind(&params.state)
    .bind(&params.source)
    .bind(&params.confidence)
    .bind(&params.asset)
    .bind(include_stale)
    .bind(limit + 1)
    .fetch_all(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| rows.last().map(|row| encode_cursor(&row.id, &row.id)))
        .flatten();
    if !opened.access.member {
        opened
            .audit(
                &organization_id,
                "topology.listed",
                json!({"count": rows.len()}),
            )
            .await?;
    }
    opened.commit().await?;
    Ok(Json(json!({
        "data": rows.iter().map(LinkRow::json).collect::<Vec<_>>(),
        "next_cursor": next_cursor,
    })))
}

async fn link_by_id(
    transaction: &mut Tx,
    organization_id: &str,
    link_id: &str,
    now: i64,
    stale: i64,
) -> Result<LinkRow, Problem> {
    sqlx::query_as::<_, LinkRow>(sqlx::AssertSqlSafe(format!("{LINK_SELECT} AND l.id=$4")))
        .bind(organization_id)
        .bind(now as f64)
        .bind(stale as f64)
        .bind(link_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(unavailable)?
        .ok_or_else(Problem::not_found)
}

async fn get_link(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let (organization_id, link_id) = path_param(ids)?;
    let mut opened = open(&state, &headers, &organization_id, Capability::TopologyRead).await?;
    let (stale, ..) = settings_of(&mut opened.transaction, &organization_id).await?;
    let row = link_by_id(
        &mut opened.transaction,
        &organization_id,
        &link_id,
        state.now(),
        stale,
    )
    .await?;
    // Ate 20 observacoes do enlace (o chassi e o endereco do vizinho so para quem os ve).
    let detail =
        topology::sees_unmanaged_detail(&mut opened.transaction, &opened.subject, &organization_id)
            .await?;
    type Observation = (
        String,
        String,
        bool,
        String,
        String,
        Option<String>,
        Option<String>,
        i64,
    );
    let observations: Vec<Observation> = sqlx::query_as(
        "SELECT reporter_asset_id,source,complete,local_port,remote_port_id,remote_chassis_id,remote_mgmt_address,floor(extract(epoch from observed_at))::bigint FROM tarantula.topology_observations WHERE organization_id=$1 AND link_id=$2 ORDER BY observed_at DESC,id DESC LIMIT 20",
    )
    .bind(&organization_id)
    .bind(&link_id)
    .fetch_all(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    let mut body = row.json();
    body["observations"] = observations
        .into_iter()
        .map(|(reporter, source, complete, local, remote_port, chassis, address, at)| {
            json!({
                "reporter_asset_id": reporter, "source": source, "complete": complete, "local_port": local,
                "remote_port": remote_port, "remote_chassis_id": if detail { chassis } else { None },
                "remote_mgmt_address": if detail { address } else { None }, "observed_at_unix_seconds": at,
            })
        })
        .collect();
    if !opened.access.member {
        opened
            .audit(
                &organization_id,
                "topology.link_read",
                json!({"link_id": link_id}),
            )
            .await?;
    }
    opened.commit().await?;
    Ok(reply(StatusCode::OK, Some(row.revision), body))
}

#[derive(Deserialize)]
struct NodeParams {
    cursor: Option<String>,
    limit: Option<u16>,
    kind: Option<String>,
    unbound: Option<bool>,
}

async fn list_nodes(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<NodeParams>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let organization_id = path_param(path)?;
    let mut opened = open(&state, &headers, &organization_id, Capability::TopologyRead).await?;
    let params = query_params(query)?;
    let mut errors = FieldErrors::default();
    let cursor = match params.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(cursor) => cursor,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    if params
        .kind
        .as_deref()
        .is_some_and(|kind| !matches!(kind, "asset" | "neighbor"))
    {
        errors.add("kind", "invalid_value");
    }
    errors.finish()?;
    let limit = i64::from(params.limit.unwrap_or(DEFAULT_PAGE as u16)).clamp(1, MAX_PAGE);
    let detail =
        topology::sees_unmanaged_detail(&mut opened.transaction, &opened.subject, &organization_id)
            .await?;
    let after = cursor.as_ref().map(|(id, _)| id.as_str());
    let mut rows: Vec<NodeRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{NODE_SELECT} WHERE n.organization_id=$1 AND ($2::text IS NULL OR n.id>$2) AND ($3::text IS NULL OR n.kind=$3) AND ($4::boolean IS NULL OR $4 = (n.kind='neighbor' AND n.bound_asset_id IS NULL)) ORDER BY n.id LIMIT $5"
    )))
    .bind(&organization_id)
    .bind(after)
    .bind(&params.kind)
    .bind(params.unbound)
    .bind(limit + 1)
    .fetch_all(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| rows.last().map(|row| encode_cursor(&row.id, &row.id)))
        .flatten();
    if !opened.access.member {
        opened
            .audit(
                &organization_id,
                "topology.listed",
                json!({"count": rows.len()}),
            )
            .await?;
    }
    opened.commit().await?;
    Ok(Json(json!({
        "data": rows.iter().map(|row| row.json(detail)).collect::<Vec<_>>(),
        "next_cursor": next_cursor,
    })))
}

async fn asset_neighbors(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let (organization_id, asset_id) = path_param(ids)?;
    let mut opened = open(&state, &headers, &organization_id, Capability::TopologyRead).await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL)",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_one(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    if !exists {
        return Err(Problem::not_found());
    }
    let (stale, ..) = settings_of(&mut opened.transaction, &organization_id).await?;
    let rows: Vec<LinkRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{LINK_SELECT} AND l.state IN ('active','conflict') AND (na.asset_id=$4 OR nb.asset_id=$4) ORDER BY l.id"
    )))
    .bind(&organization_id)
    .bind(state.now() as f64)
    .bind(stale as f64)
    .bind(&asset_id)
    .fetch_all(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    let last_refresh: Option<i64> = sqlx::query_scalar(
        "SELECT floor(extract(epoch from max(finished_at)))::bigint FROM tarantula.jobs WHERE organization_id=$1 AND asset_id=$2 AND kind='neighbors.collect' AND state='completed'",
    )
    .bind(&organization_id)
    .bind(&asset_id)
    .fetch_one(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    // O vizinho e a ponta que NAO e este ativo, com a sua porta e a deste.
    let data: Vec<Value> = rows
        .iter()
        .map(|link| {
            let mine_is_a = link.asset_a.as_deref() == Some(asset_id.as_str());
            let (port, peer_port, peer_name, peer_kind, peer_asset) = if mine_is_a {
                (&link.port_a, &link.port_b, &link.name_b, &link.kind_b, &link.asset_b)
            } else {
                (&link.port_b, &link.port_a, &link.name_a, &link.kind_a, &link.asset_a)
            };
            let mut value = link.json();
            value["port"] = json!(port);
            value["peer"] = json!({"name": peer_name, "port": peer_port, "kind": peer_kind, "asset_id": peer_asset});
            value
        })
        .collect();
    if !opened.access.member {
        opened
            .audit(
                &organization_id,
                "topology.listed",
                json!({"count": data.len()}),
            )
            .await?;
    }
    opened.commit().await?;
    Ok(Json(
        json!({"data": data, "last_refresh_at_unix_seconds": last_refresh}),
    ))
}

// ---------------------------------------------------------------------------------------------
// Configuracao
// ---------------------------------------------------------------------------------------------

async fn get_settings(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let organization_id = path_param(path)?;
    let mut opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TopologyLinkManage,
    )
    .await?;
    let (stale, revision, ..) = settings_of(&mut opened.transaction, &organization_id).await?;
    if !opened.access.member {
        opened
            .audit(&organization_id, "topology.settings_read", json!({}))
            .await?;
    }
    opened.commit().await?;
    Ok(reply(
        StatusCode::OK,
        Some(revision),
        json!({"stale_after_seconds": stale, "revision": revision}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsInput {
    stale_after_seconds: i64,
}

async fn put_settings(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<SettingsInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let organization_id = path_param(path)?;
    let opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TopologyLinkManage,
    )
    .await?;
    let input = json_body(body)?;
    let expected = if_match_revision(&headers)?;
    if !(MIN_STALE..=MAX_STALE).contains(&input.stale_after_seconds) {
        return Err(Problem::invalid_field(
            "stale_after_seconds",
            "out_of_range",
        ));
    }
    let operation = "topology.settings.put";
    let request_hash = hash_of(&json!([expected, input.stale_after_seconds]));
    let (mut opened, key) =
        match begin_mutation(opened, &headers, &organization_id, operation, &request_hash).await? {
            Mutation::Replayed(status, body) => {
                let revision = body["revision"].as_i64();
                return Ok(reply(status, revision, body));
            }
            Mutation::Fresh(opened, key) => (*opened, key),
        };
    topology::lock_organization(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    topology::ensure_settings(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    let updated: Option<i64> = sqlx::query_scalar(
        "UPDATE tarantula.topology_settings SET stale_after_seconds=$3, revision=revision+1, graph_revision=graph_revision+1, updated_by=$4, updated_at=clock_timestamp() WHERE organization_id=$1 AND revision=$2 RETURNING revision",
    )
    .bind(&organization_id)
    .bind(expected)
    .bind(input.stale_after_seconds as i32)
    .bind(&opened.identity.id)
    .fetch_optional(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    let Some(revision) = updated else {
        return Err(Problem::precondition_failed());
    };
    let body = json!({"stale_after_seconds": input.stale_after_seconds, "revision": revision});
    save(
        &mut opened,
        &organization_id,
        operation,
        &key,
        &request_hash,
        StatusCode::OK,
        &body,
    )
    .await?;
    opened
        .audit(
            &organization_id,
            "topology.settings_updated",
            json!({"revision": revision}),
        )
        .await?;
    opened.commit().await?;
    Ok(reply(StatusCode::OK, Some(revision), body))
}

// ---------------------------------------------------------------------------------------------
// Enlaces manuais e decisoes
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndInput {
    node_id: Option<String>,
    asset_id: Option<String>,
    port: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkInput {
    a: EndInput,
    b: EndInput,
    note: Option<String>,
}

fn clean_text(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.chars().count()) && !value.chars().any(char::is_control)
}

fn validate_end(errors: &mut FieldErrors, which: &'static str, end: &EndInput) {
    if end.node_id.is_some() == end.asset_id.is_some()
        || end.node_id.as_deref().is_some_and(|id| !token(id))
        || end.asset_id.as_deref().is_some_and(|id| !token(id))
    {
        errors.add(which, "exactly_one_of_node_id_or_asset_id");
    }
    if end
        .port
        .as_deref()
        .is_some_and(|port| !clean_text(port, 64))
    {
        errors.add(which, "invalid_port");
    }
}

/// A ponta de um enlace manual: um no da organizacao, ou o no do ativo (criado se ainda nao ha). `None`: nao existe.
async fn resolve_end(
    transaction: &mut Tx,
    organization_id: &str,
    end: &EndInput,
) -> Result<Option<String>, Problem> {
    if let Some(node) = &end.node_id {
        // Um no vizinho ja vinculado e historia: o enlace liga o no do ativo.
        return sqlx::query_scalar(
            "SELECT COALESCE((SELECT asset_node.id FROM tarantula.topology_nodes asset_node WHERE asset_node.organization_id=n.organization_id AND asset_node.kind='asset' AND asset_node.asset_id=n.bound_asset_id), n.id) FROM tarantula.topology_nodes n WHERE n.organization_id=$1 AND n.id=$2",
        )
        .bind(organization_id)
        .bind(node)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(unavailable);
    }
    let Some(asset) = &end.asset_id else {
        return Ok(None);
    };
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL)",
    )
    .bind(organization_id)
    .bind(asset)
    .fetch_one(&mut **transaction)
    .await
    .map_err(unavailable)?;
    if !exists {
        return Ok(None);
    }
    topology::ensure_asset_node(transaction, organization_id, asset)
        .await
        .map(Some)
        .map_err(unavailable)
}

async fn create_link(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<LinkInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let organization_id = path_param(path)?;
    let opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TopologyLinkManage,
    )
    .await?;
    let input = json_body(body)?;
    let mut errors = FieldErrors::default();
    validate_end(&mut errors, "a", &input.a);
    validate_end(&mut errors, "b", &input.b);
    if input
        .note
        .as_deref()
        .is_some_and(|note| !clean_text(note, 500))
    {
        errors.add("note", "invalid_format");
    }
    errors.finish()?;
    let operation = "topology.links.create";
    let request_hash = hash_of(&json!([
        input.a.node_id,
        input.a.asset_id,
        input.a.port,
        input.b.node_id,
        input.b.asset_id,
        input.b.port,
        input.note
    ]));
    let (mut opened, key) =
        match begin_mutation(opened, &headers, &organization_id, operation, &request_hash).await? {
            Mutation::Replayed(status, body) => {
                let revision = body["revision"].as_i64();
                return Ok(reply(status, revision, body));
            }
            Mutation::Fresh(opened, key) => (*opened, key),
        };
    topology::lock_organization(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    let stale = topology::ensure_settings(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    // As pontas da PROPRIA organizacao: um id de outra e um `404`, nao um enlace.
    let (Some(node_a), Some(node_b)) = (
        resolve_end(&mut opened.transaction, &organization_id, &input.a).await?,
        resolve_end(&mut opened.transaction, &organization_id, &input.b).await?,
    ) else {
        return Err(Problem::not_found());
    };
    let (port_a, port_b) = (
        input.a.port.clone().unwrap_or_default(),
        input.b.port.clone().unwrap_or_default(),
    );
    let ((a_node, a_port), (b_node, b_port)) =
        if (node_a.as_str(), port_a.as_str()) <= (node_b.as_str(), port_b.as_str()) {
            (
                (node_a.clone(), port_a.clone()),
                (node_b.clone(), port_b.clone()),
            )
        } else {
            (
                (node_b.clone(), port_b.clone()),
                (node_a.clone(), port_a.clone()),
            )
        };
    if (a_node.as_str(), a_port.as_str()) == (b_node.as_str(), b_port.as_str()) {
        return Err(unprocessable(
            "A link needs two ends",
            "Both ends are the same port of the same node.",
            "same_endpoint",
        ));
    }
    let existing: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.topology_links WHERE organization_id=$1 AND node_a=$2 AND port_a=$3 AND node_b=$4 AND port_b=$5 AND state<>'removed')",
    )
    .bind(&organization_id)
    .bind(&a_node)
    .bind(&a_port)
    .bind(&b_node)
    .bind(&b_port)
    .fetch_one(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    if existing {
        return Err(conflict(
            "Link already exists",
            "A link between these two ends already exists.",
            "link_exists",
        ));
    }
    let link_id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.topology_links(organization_id,node_a,port_a,node_b,port_b,source,confidence,note,created_by) VALUES ($1,$2,$3,$4,$5,'manual','asserted',$6,$7) RETURNING id",
    )
    .bind(&organization_id)
    .bind(&a_node)
    .bind(&a_port)
    .bind(&b_node)
    .bind(&b_port)
    .bind(&input.note)
    .bind(&opened.identity.id)
    .fetch_one(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    // Um enlace manual na mesma porta de um observado, com outro par, abre o conflito (S5-6).
    let seeds: BTreeSet<String> = [link_id.clone()].into();
    topology::settle_states(&mut opened.transaction, &organization_id, &seeds, stale)
        .await
        .map_err(unavailable)?;
    bump_graph(&mut opened.transaction, &organization_id).await?;
    let row = link_by_id(
        &mut opened.transaction,
        &organization_id,
        &link_id,
        state.now(),
        stale,
    )
    .await?;
    let body = row.json();
    save(
        &mut opened,
        &organization_id,
        operation,
        &key,
        &request_hash,
        StatusCode::CREATED,
        &body,
    )
    .await?;
    opened
        .audit(
            &organization_id,
            "topology.link_created",
            json!({"link_id": link_id}),
        )
        .await?;
    opened.commit().await?;
    Ok(reply(StatusCode::CREATED, Some(row.revision), body))
}

async fn bump_graph(transaction: &mut Tx, organization_id: &str) -> Result<(), Problem> {
    sqlx::query("UPDATE tarantula.topology_settings SET graph_revision=graph_revision+1 WHERE organization_id=$1")
        .bind(organization_id)
        .execute(&mut **transaction)
        .await
        .map(|_| ())
        .map_err(unavailable)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkPatch {
    note: String,
}

/// O enlace ainda aceita a mutacao pedida? So um manual muda a nota e so um manual vivo e apagado.
async fn lock_link(
    transaction: &mut Tx,
    organization_id: &str,
    link_id: &str,
    expected: i64,
) -> Result<(String, bool), Problem> {
    let row: Option<(String, bool, i64)> = sqlx::query_as(
        "SELECT state,source='manual',revision FROM tarantula.topology_links WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(link_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(unavailable)?;
    let Some((state, manual, revision)) = row else {
        return Err(Problem::not_found());
    };
    if revision != expected {
        return Err(Problem::precondition_failed());
    }
    Ok((state, manual))
}

async fn patch_link(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<LinkPatch>, JsonRejection>,
) -> Result<Response, Problem> {
    let (organization_id, link_id) = path_param(ids)?;
    let opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TopologyLinkManage,
    )
    .await?;
    let input = json_body(body)?;
    let expected = if_match_revision(&headers)?;
    if !clean_text(&input.note, 500) {
        return Err(Problem::invalid_field("note", "invalid_format"));
    }
    let operation = format!("topology.links.patch:{link_id}");
    let request_hash = hash_of(&json!([expected, input.note]));
    let (mut opened, key) = match begin_mutation(
        opened,
        &headers,
        &organization_id,
        &operation,
        &request_hash,
    )
    .await?
    {
        Mutation::Replayed(status, body) => {
            let revision = body["revision"].as_i64();
            return Ok(reply(status, revision, body));
        }
        Mutation::Fresh(opened, key) => (*opened, key),
    };
    topology::lock_organization(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    let stale = topology::ensure_settings(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    let (link_state, manual) = lock_link(
        &mut opened.transaction,
        &organization_id,
        &link_id,
        expected,
    )
    .await?;
    if !manual || link_state == "removed" {
        return Err(conflict(
            "Link is not manual",
            "Only a live manual link has a note to change.",
            "link_not_manual",
        ));
    }
    sqlx::query("UPDATE tarantula.topology_links SET note=$3 WHERE organization_id=$1 AND id=$2")
        .bind(&organization_id)
        .bind(&link_id)
        .bind(&input.note)
        .execute(&mut *opened.transaction)
        .await
        .map_err(unavailable)?;
    bump_graph(&mut opened.transaction, &organization_id).await?;
    let row = link_by_id(
        &mut opened.transaction,
        &organization_id,
        &link_id,
        state.now(),
        stale,
    )
    .await?;
    let body = row.json();
    save(
        &mut opened,
        &organization_id,
        &operation,
        &key,
        &request_hash,
        StatusCode::OK,
        &body,
    )
    .await?;
    opened
        .audit(
            &organization_id,
            "topology.link_updated",
            json!({"link_id": link_id}),
        )
        .await?;
    opened.commit().await?;
    Ok(reply(StatusCode::OK, Some(row.revision), body))
}

async fn delete_link(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let (organization_id, link_id) = path_param(ids)?;
    let opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TopologyLinkManage,
    )
    .await?;
    let expected = if_match_revision(&headers)?;
    let operation = format!("topology.links.delete:{link_id}");
    let request_hash = hash_of(&json!([expected]));
    let (mut opened, key) = match begin_mutation(
        opened,
        &headers,
        &organization_id,
        &operation,
        &request_hash,
    )
    .await?
    {
        Mutation::Replayed(status, body) => {
            let revision = body["revision"].as_i64();
            return Ok(reply(status, revision, body));
        }
        Mutation::Fresh(opened, key) => (*opened, key),
    };
    topology::lock_organization(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    let stale = topology::ensure_settings(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    let (link_state, manual) = lock_link(
        &mut opened.transaction,
        &organization_id,
        &link_id,
        expected,
    )
    .await?;
    // So o manual se apaga (o historico fica: `removed`); o observado se rejeita (`resolve`).
    if !manual || link_state == "removed" {
        return Err(conflict(
            "Link is not manual",
            "Only a live manual link can be removed; reject an observed one.",
            "link_not_manual",
        ));
    }
    sqlx::query("UPDATE tarantula.topology_links SET state='removed', decided_by=$3, decided_at=clock_timestamp() WHERE organization_id=$1 AND id=$2")
        .bind(&organization_id)
        .bind(&link_id)
        .bind(&opened.identity.id)
        .execute(&mut *opened.transaction)
        .await
        .map_err(unavailable)?;
    // O que dividia uma ponta com ele pode deixar de estar em conflito.
    let seeds: BTreeSet<String> = [link_id.clone()].into();
    topology::settle_states(&mut opened.transaction, &organization_id, &seeds, stale)
        .await
        .map_err(unavailable)?;
    bump_graph(&mut opened.transaction, &organization_id).await?;
    let row = link_by_id(
        &mut opened.transaction,
        &organization_id,
        &link_id,
        state.now(),
        stale,
    )
    .await?;
    let body = row.json();
    save(
        &mut opened,
        &organization_id,
        &operation,
        &key,
        &request_hash,
        StatusCode::OK,
        &body,
    )
    .await?;
    opened
        .audit(
            &organization_id,
            "topology.link_removed",
            json!({"link_id": link_id}),
        )
        .await?;
    opened.commit().await?;
    Ok(reply(StatusCode::OK, Some(row.revision), body))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveInput {
    decision: String,
    note: Option<String>,
}

async fn resolve_link(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<ResolveInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let (organization_id, link_id) = path_param(ids)?;
    let opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TopologyLinkManage,
    )
    .await?;
    let input = json_body(body)?;
    let expected = if_match_revision(&headers)?;
    if !matches!(input.decision.as_str(), "accept" | "reject") {
        return Err(Problem::invalid_field("decision", "invalid_value"));
    }
    if input
        .note
        .as_deref()
        .is_some_and(|note| !clean_text(note, 500))
    {
        return Err(Problem::invalid_field("note", "invalid_format"));
    }
    let operation = format!("topology.links.resolve:{link_id}");
    let request_hash = hash_of(&json!([expected, input.decision, input.note]));
    let (mut opened, key) = match begin_mutation(
        opened,
        &headers,
        &organization_id,
        &operation,
        &request_hash,
    )
    .await?
    {
        Mutation::Replayed(status, body) => {
            let revision = body["revision"].as_i64();
            return Ok(reply(status, revision, body));
        }
        Mutation::Fresh(opened, key) => (*opened, key),
    };
    topology::lock_organization(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    let stale = topology::ensure_settings(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    let (link_state, _) = lock_link(
        &mut opened.transaction,
        &organization_id,
        &link_id,
        expected,
    )
    .await?;
    // `reject`: o enlace deixa o grafo e nenhuma observacao o reabre. `accept`: reabre um rejeitado (ou confirma um
    // conflito) como ativo; a rotina de estados o reavalia na proxima observacao (para encerrar um conflito, rejeite
    // o outro enlace).
    let (wanted, valid) = match (input.decision.as_str(), link_state.as_str()) {
        ("reject", "active" | "conflict" | "replaced") => ("rejected", true),
        ("accept", "rejected" | "conflict" | "replaced") => ("active", true),
        _ => ("", false),
    };
    if !valid {
        return Err(conflict(
            "Nothing to decide",
            "The link is not in a state this decision applies to.",
            "link_state_conflict",
        ));
    }
    sqlx::query("UPDATE tarantula.topology_links SET state=$3, decided_by=$4, decided_at=clock_timestamp(), note=COALESCE($5,note) WHERE organization_id=$1 AND id=$2")
        .bind(&organization_id)
        .bind(&link_id)
        .bind(wanted)
        .bind(&opened.identity.id)
        .bind(&input.note)
        .execute(&mut *opened.transaction)
        .await
        .map_err(unavailable)?;
    let seeds: BTreeSet<String> = [link_id.clone()].into();
    topology::settle_states(&mut opened.transaction, &organization_id, &seeds, stale)
        .await
        .map_err(unavailable)?;
    bump_graph(&mut opened.transaction, &organization_id).await?;
    let row = link_by_id(
        &mut opened.transaction,
        &organization_id,
        &link_id,
        state.now(),
        stale,
    )
    .await?;
    let body = row.json();
    save(
        &mut opened,
        &organization_id,
        &operation,
        &key,
        &request_hash,
        StatusCode::OK,
        &body,
    )
    .await?;
    opened
        .audit(
            &organization_id,
            "topology.link_resolved",
            json!({"link_id": link_id, "decision": input.decision}),
        )
        .await?;
    if link_state == "conflict" {
        opened
            .audit(
                &organization_id,
                "topology.conflict_resolved",
                json!({"link_id": link_id, "decision": input.decision}),
            )
            .await?;
    }
    opened.commit().await?;
    Ok(reply(StatusCode::OK, Some(row.revision), body))
}

// ---------------------------------------------------------------------------------------------
// Vinculo manual de um no vizinho
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindInput {
    asset_id: String,
}

async fn bind_node(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<BindInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let (organization_id, node_id) = path_param(ids)?;
    let opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TopologyLinkManage,
    )
    .await?;
    let input = json_body(body)?;
    if !token(&input.asset_id) {
        return Err(Problem::invalid_field("asset_id", "invalid_format"));
    }
    let operation = format!("topology.nodes.bind:{node_id}");
    let request_hash = hash_of(&json!([input.asset_id]));
    let (mut opened, key) = match begin_mutation(
        opened,
        &headers,
        &organization_id,
        &operation,
        &request_hash,
    )
    .await?
    {
        Mutation::Replayed(status, body) => return Ok(reply(status, None, body)),
        Mutation::Fresh(opened, key) => (*opened, key),
    };
    topology::lock_organization(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    topology::ensure_settings(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    let node: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT kind,bound_asset_id FROM tarantula.topology_nodes WHERE organization_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(&organization_id)
    .bind(&node_id)
    .fetch_optional(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    let Some((kind, bound)) = node else {
        return Err(Problem::not_found());
    };
    let asset_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.assets WHERE organization_id=$1 AND id=$2 AND deleted_at IS NULL)",
    )
    .bind(&organization_id)
    .bind(&input.asset_id)
    .fetch_one(&mut *opened.transaction)
    .await
    .map_err(unavailable)?;
    if !asset_exists {
        return Err(Problem::not_found());
    }
    if kind != "neighbor" || bound.is_some() {
        return Err(conflict(
            "Node cannot be bound",
            "Only an unbound neighbor node is bound to an asset.",
            "node_not_bindable",
        ));
    }
    let mut touched = BTreeSet::new();
    topology::bind_node(
        &mut opened.transaction,
        &organization_id,
        &node_id,
        &input.asset_id,
        "manual",
        &mut touched,
    )
    .await
    .map_err(unavailable)?;
    let stale: i64 = topology::ensure_settings(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    topology::settle_states(&mut opened.transaction, &organization_id, &touched, stale)
        .await
        .map_err(unavailable)?;
    bump_graph(&mut opened.transaction, &organization_id).await?;
    let body = json!({"node_id": node_id, "asset_id": input.asset_id, "bound_by": "manual"});
    save(
        &mut opened,
        &organization_id,
        &operation,
        &key,
        &request_hash,
        StatusCode::OK,
        &body,
    )
    .await?;
    opened
        .audit(
            &organization_id,
            "topology.node_bound",
            json!({"node_id": node_id, "asset_id": input.asset_id, "via": "manual"}),
        )
        .await?;
    opened.commit().await?;
    Ok(reply(StatusCode::OK, None, body))
}

async fn unbind_node(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let (organization_id, node_id) = path_param(ids)?;
    let opened = open(
        &state,
        &headers,
        &organization_id,
        Capability::TopologyLinkManage,
    )
    .await?;
    let operation = format!("topology.nodes.unbind:{node_id}");
    let request_hash = hash_of(&json!([node_id]));
    let (mut opened, key) = match begin_mutation(
        opened,
        &headers,
        &organization_id,
        &operation,
        &request_hash,
    )
    .await?
    {
        Mutation::Replayed(status, body) => return Ok(reply(status, None, body)),
        Mutation::Fresh(opened, key) => (*opened, key),
    };
    topology::lock_organization(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    let stale = topology::ensure_settings(&mut opened.transaction, &organization_id)
        .await
        .map_err(unavailable)?;
    // A recusa persistente do par e a volta dos enlaces ao vizinho vivem na rotina (A2).
    let released =
        topology::unbind_node(&mut opened.transaction, &organization_id, &node_id, stale)
            .await
            .map_err(unavailable)?;
    if released.is_none() {
        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tarantula.topology_nodes WHERE organization_id=$1 AND id=$2)")
            .bind(&organization_id)
            .bind(&node_id)
            .fetch_one(&mut *opened.transaction)
            .await
            .map_err(unavailable)?;
        return Err(if exists {
            conflict(
                "Node is not bound",
                "The node is not bound to an asset.",
                "node_not_bound",
            )
        } else {
            Problem::not_found()
        });
    }
    bump_graph(&mut opened.transaction, &organization_id).await?;
    let body = json!({"node_id": node_id, "unbound": true});
    save(
        &mut opened,
        &organization_id,
        &operation,
        &key,
        &request_hash,
        StatusCode::OK,
        &body,
    )
    .await?;
    opened
        .audit(
            &organization_id,
            "topology.node_unbound",
            json!({"node_id": node_id}),
        )
        .await?;
    opened.commit().await?;
    Ok(reply(StatusCode::OK, None, body))
}

// ---------------------------------------------------------------------------------------------
// Redescobrir (refresh): um job `neighbors.collect` por ativo coberto
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshInput {
    /// Ainda nao ha ligacao ativo -> modelo (a coleta de configuracao tambem o pede): o pedido nomeia o modelo.
    model_sha256: String,
    flow: Option<String>,
    asset_ids: Option<Vec<String>>,
    site_id: Option<String>,
}

struct RefreshAsset {
    facts: AssetFacts,
    has_address: bool,
    decommissioned: bool,
}

/// O fluxo `neighbors.collect` do modelo publicado, sobre SNMP (a v1; a extensao de sessao-texto e a Pergunta 9b).
fn neighbors_flow(
    model: &tarantula_device_model::model::Model,
    wanted: Option<&str>,
) -> Option<String> {
    let usable = |name: &str| {
        model.flows.get(name).is_some_and(|flow| {
            flow.capability == ModelCapability::NeighborsCollect
                && flow.transport == TransportKind::Snmp
        })
    };
    match wanted {
        Some(name) => usable(name).then(|| name.to_owned()),
        None => model
            .flows
            .iter()
            .find(|(name, _)| usable(name))
            .map(|(name, _)| name.clone()),
    }
}

async fn refresh(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<RefreshInput>, JsonRejection>,
) -> Result<Response, Problem> {
    let organization_id = path_param(path)?;
    // O portao da organizacao ANTES do corpo: "pode esta pessoa operar equipamento aqui?" (404 estranho, 403 sem papel
    // ou sem grant de qualquer escopo). Cada ativo e decidido adiante, com o grant que o cobre.
    let identity = authenticate(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?.to_owned();
    let mut transaction = state.database.begin().await.map_err(unavailable)?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let subject = Subject::of(&identity);
    let gate = require(
        &mut transaction,
        &subject,
        Capability::CollectionRun,
        &Target::Organization(&organization_id),
        state.now(),
    )
    .await?;
    let input = json_body(body)?;
    let mut errors = FieldErrors::default();
    if !hex64(&input.model_sha256) {
        errors.add("model_sha256", "invalid_format");
    }
    if input.flow.as_deref().is_some_and(|flow| {
        !(1..=64).contains(&flow.len()) || !flow.bytes().all(|b| b.is_ascii_graphic())
    }) {
        errors.add("flow", "invalid_format");
    }
    match (&input.asset_ids, &input.site_id) {
        (Some(ids), None) => {
            let distinct: BTreeSet<&String> = ids.iter().collect();
            if ids.is_empty()
                || ids.len() > MAX_REFRESH_ASSETS
                || distinct.len() != ids.len()
                || ids.iter().any(|id| !token(id))
            {
                errors.add("asset_ids", "invalid_value");
            }
        }
        (None, Some(site)) => {
            if !token(site) {
                errors.add("site_id", "invalid_format");
            }
        }
        _ => errors.add("asset_ids", "exactly_one_of_asset_ids_or_site_id"),
    }
    errors.finish()?;
    let operation = "topology.refresh";
    let request_hash = hash_of(&json!([
        input.model_sha256,
        input.flow,
        input.asset_ids,
        input.site_id
    ]));
    lock_idempotency(&mut transaction, &identity.id, &organization_id, &key).await?;
    if let Some(saved) = replay(
        &mut transaction,
        &identity.id,
        &organization_id,
        operation,
        &key,
        &request_hash,
    )
    .await?
    {
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction.commit().await.map_err(unavailable)?;
        return Ok(reply(
            StatusCode::from_u16(saved.0 as u16).unwrap_or(StatusCode::ACCEPTED),
            None,
            saved.1,
        ));
    }
    // Um pedido de cada vez por organizacao cria jobs (o teto de jobs abertos e dos ativos).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:collection-ceiling:{organization_id}"))
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
    // O modelo: publicado e valido; o fluxo `neighbors.collect` de SNMP (ausente: nenhum ativo e coletado).
    let model_hash = tarantula_device_model::decode_sha256(&input.model_sha256)
        .ok_or_else(|| Problem::invalid_field("model_sha256", "invalid_format"))?;
    let canonical: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT canonical FROM tarantula.device_models WHERE model_sha256=$1")
            .bind(model_hash.as_slice())
            .fetch_optional(&mut *transaction)
            .await
            .map_err(unavailable)?;
    let canonical = canonical.ok_or_else(|| {
        unprocessable(
            "Unknown model",
            "No published model has this SHA-256.",
            "model_not_found",
        )
    })?;
    let published = Published::open(&canonical, &model_hash).map_err(|_| {
        unprocessable(
            "Unusable model",
            "The published model does not pass validation.",
            "model_invalid",
        )
    })?;
    let flow = neighbors_flow(&published.model, input.flow.as_deref());
    // Os ativos do pedido, TRAVADOS (o site e as tags que a autorizacao le nao mudam ate o fim).
    type Row = (String, Option<String>, Value, String, bool);
    let rows: Vec<Row> = match (&input.asset_ids, &input.site_id) {
        (Some(ids), _) => sqlx::query_as(
            "SELECT id,site_id,tags,status,management_ip IS NOT NULL FROM tarantula.assets WHERE organization_id=$1 AND deleted_at IS NULL AND id=ANY($2) ORDER BY id FOR NO KEY UPDATE",
        )
        .bind(&organization_id)
        .bind(ids)
        .fetch_all(&mut *transaction)
        .await,
        (None, Some(site)) => sqlx::query_as(
            "SELECT id,site_id,tags,status,management_ip IS NOT NULL FROM tarantula.assets WHERE organization_id=$1 AND deleted_at IS NULL AND site_id=$2 ORDER BY id LIMIT $3 FOR NO KEY UPDATE",
        )
        .bind(&organization_id)
        .bind(site)
        .bind((MAX_REFRESH_ASSETS + 1) as i64)
        .fetch_all(&mut *transaction)
        .await,
        (None, None) => Ok(Vec::new()),
    }
    .map_err(unavailable)?;
    if rows.len() > MAX_REFRESH_ASSETS {
        return Err(unprocessable(
            "Too many assets",
            "The site has more assets than one refresh may name; narrow it.",
            "batch_too_large",
        )
        .with_counts(&[("limit", MAX_REFRESH_ASSETS as i64)]));
    }
    if rows.is_empty() && input.site_id.is_some() {
        return Err(unprocessable(
            "No asset matches",
            "The site has no asset in this organization.",
            "no_assets_match",
        ));
    }
    let found: BTreeSet<&str> = rows.iter().map(|row| row.0.as_str()).collect();
    let assets: Vec<RefreshAsset> = rows
        .iter()
        .map(|(id, site_id, tags, status, has_address)| RefreshAsset {
            facts: AssetFacts {
                id: id.clone(),
                site_id: site_id.clone(),
                tags: tags
                    .as_array()
                    .map(|tags| {
                        tags.iter()
                            .filter_map(|tag| tag.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default(),
            },
            has_address: *has_address,
            decommissioned: status == "decommissioned",
        })
        .collect();
    let ids: Vec<String> = assets.iter().map(|asset| asset.facts.id.clone()).collect();
    // Que AGENT serve cada ativo, o minor que ele negociou e se ja ha coleta aberta.
    type Target4 = (String, Option<Vec<u8>>, Option<i32>, bool);
    let targets: Vec<Target4> = sqlx::query_as("SELECT asset_id,serving_agent,negotiated_minor,open_job FROM tarantula.neighbors_refresh_targets($1,$2)")
        .bind(&organization_id)
        .bind(&ids)
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
    let mut accepted: Vec<(&RefreshAsset, String, i64)> = Vec::new();
    let mut refused: Vec<Value> = Vec::new();
    // O que o pedido nomeou e nao existe (ou e de outra organizacao) e recusado como o que nao e autorizado: sem oraculo.
    if let Some(named) = &input.asset_ids {
        for id in named.iter().filter(|id| !found.contains(id.as_str())) {
            refused.push(json!({"asset_id": id, "reason": "not_authorized"}));
        }
    }
    for asset in &assets {
        let reason = 'decide: {
            // 1. A autorizacao, POR ATIVO (DEC-126 #4): o administrador global e o da organizacao tambem precisam do grant.
            let Ok(access) = require(
                &mut transaction,
                &subject,
                Capability::CollectionRun,
                &Target::Asset {
                    organization_id: &organization_id,
                    asset: &asset.facts,
                },
                state.now(),
            )
            .await
            else {
                break 'decide Some("not_authorized");
            };
            let Some(grant) = access.grant_id else {
                break 'decide Some("not_authorized");
            };
            let target = targets.iter().find(|target| target.0 == asset.facts.id);
            let Some(_flow) = &flow else {
                break 'decide Some("model_without_neighbors");
            };
            if asset.decommissioned
                || !asset.has_address
                || target.is_none_or(|target| target.1.is_none())
            {
                break 'decide Some("not_served");
            }
            // O minor negociado (H2): AGENT sem ele ou que nunca pediu trabalho nao recebe o tipo, e nenhum job nasce.
            let minor = target
                .and_then(|target| target.2)
                .and_then(|minor| u32::try_from(minor).ok());
            if !minor.is_some_and(|minor| minor >= job_kind::NEIGHBORS_MIN_MINOR) {
                break 'decide Some("agent_outdated");
            }
            if target.is_some_and(|target| target.3) {
                break 'decide Some("already_running");
            }
            let until = hold_grant(
                &mut transaction,
                &grant,
                Capability::CollectionRun,
                &Target::Asset {
                    organization_id: &organization_id,
                    asset: &asset.facts,
                },
                state.now(),
            )
            .await?;
            accepted.push((asset, grant, until));
            None
        };
        if let Some(reason) = reason {
            refused.push(json!({"asset_id": asset.facts.id, "reason": reason}));
        }
    }
    if accepted.is_empty() {
        // Nada entrou: `409` com a lista (a transacao nao escreveu nada).
        let mut response = (
            StatusCode::CONFLICT,
            Json(json!({
                "type": "about:blank", "title": "Nothing to refresh", "status": 409, "code": "nothing_to_refresh",
                "detail": "No asset of the request could be refreshed; see `refused`.",
                "accepted": [], "refused": refused,
            })),
        )
            .into_response();
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        return Ok(response);
    }
    let flow = flow.unwrap_or_default();
    let echo = json!({"model_sha256": input.model_sha256, "flow": flow, "asset_ids": input.asset_ids, "site_id": input.site_id});
    let (collection_id, created_at): (String, i64) = sqlx::query_as(
        "INSERT INTO tarantula.collection_requests(organization_id,requested_by,mode,request,model_sha256,flow,asset_count) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, floor(extract(epoch from created_at))::bigint",
    )
    .bind(&organization_id)
    .bind(&identity.id)
    .bind(if accepted.len() == 1 && input.site_id.is_none() { "asset" } else { "batch" })
    .bind(&echo)
    .bind(model_hash.as_slice())
    .bind(&flow)
    .bind(accepted.len() as i32)
    .fetch_one(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let granted = Granted::by(&gate);
    let mut receipts = Vec::with_capacity(accepted.len());
    for (asset, grant, until) in &accepted {
        let payload = json!({
            "kind": job_kind::NEIGHBORS_COLLECT,
            "model_sha256": input.model_sha256,
            "flow": flow,
            "transport": "snmp",
            "asset_id": asset.facts.id,
        });
        let receipt = dispatch::accept_collection_job(
            &mut transaction,
            &granted,
            &organization_id,
            &identity.id,
            &NewCollectionJob {
                asset_id: &asset.facts.id,
                collection_id: &collection_id,
                authorized_until_unix: *until,
                grant_id: Some(grant),
                payload: &payload,
            },
        )
        .await
        .map_err(|error| match error {
            JobError::Conflict => conflict(
                "Collection in progress",
                "An asset of the request got an open collection meanwhile; try again.",
                "collection_in_progress",
            ),
            _ => Problem::unavailable(),
        })?;
        receipts.push(json!({"asset_id": asset.facts.id, "job_id": receipt.job_id}));
    }
    let response = json!({
        "id": collection_id,
        "accepted_at_unix_seconds": created_at,
        "accepted": receipts,
        "refused": refused,
    });
    jobs::audit(
        &mut transaction,
        &organization_id,
        Some(&identity.id),
        "topology.refresh_requested",
        "accepted",
        json!({"collection_id": collection_id, "accepted_count": receipts.len(), "refused_count": refused.len()}),
    )
    .await
    .map_err(|_| Problem::unavailable())?;
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation,
            key: &key,
            request_hash: &request_hash,
            status: 202,
            body: &response,
        },
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction.commit().await.map_err(unavailable)?;
    Ok(reply(StatusCode::ACCEPTED, None, response))
}
