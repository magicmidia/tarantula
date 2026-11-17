//! Registro de modelos de equipamento (OND-03, 03-T3; crate `tarantula-device-model`).
//!
//! Modelos pertencem a INSTALACAO (nao a uma organizacao). Leitura: qualquer sessao autenticada,
//! pela API (`GET /models`, `GET /models/{sha256}`) sob a politica de RLS da sessao viva. Escrita:
//! so o console (`tarantula-server models ...`, papel `tarantula_recovery`), pelas rotinas
//! SECURITY DEFINER da migracao 0070; o runtime da API nao tem privilegio de escrita. Um modelo
//! publicado e imutavel e identificado pelo SHA-256 dos bytes canonicos: o mesmo hash e
//! idempotente, o mesmo identificador com outros bytes e a proxima versao, nada e sobrescrito.

use axum::{
    Json, Router,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, PgPool};
use tarantula_device_model as dm;

use crate::{
    assets::{decode_cursor, encode_cursor},
    auth::{authenticate, bearer_hash, refresh_session, set_context},
    http::{AppState, FieldErrors, Problem, path_param, query_params},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/models", get(list_models))
        .route("/models/{model_sha256}", get(get_model))
}

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    model_id: Option<String>,
}

#[derive(Debug, FromRow)]
struct SummaryRow {
    model_sha256: Vec<u8>,
    model_id: String,
    version: i32,
    title: Option<String>,
    vendor: String,
    platform: String,
    family: String,
    published_at_unix: i64,
    maturity: Value,
}

impl SummaryRow {
    fn json(&self) -> Value {
        json!({
            "model_sha256": dm::hex(&self.model_sha256),
            "model_id": self.model_id,
            "version": self.version,
            "title": self.title,
            "vendor": self.vendor,
            "platform": self.platform,
            "family": self.family,
            "published_at_unix_seconds": self.published_at_unix,
            "maturity": self.maturity,
        })
    }
}

const SUMMARY_COLUMNS: &str = "m.model_sha256, m.model_id, m.version, m.title, m.vendor, m.platform, m.family, \
    floor(extract(epoch FROM m.published_at))::bigint AS published_at_unix, \
    COALESCE((SELECT jsonb_object_agg(x.entry, x.state) FROM tarantula.device_model_maturity x \
              WHERE x.model_sha256 = m.model_sha256), '{}'::jsonb) AS maturity";

/// Metadata of every published version, ordered by (model id, version) with a keyset cursor. The
/// content is read one model at a time (`GET /models/{sha256}`).
async fn list_models(
    State(state): State<AppState>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    // Authentication first: an anonymous caller learns nothing about the query rules.
    let identity = authenticate(&state.database, &headers).await?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let limit = i64::from(query.limit.unwrap_or(50).clamp(1, 100));
    let mut errors = FieldErrors::default();
    let cursor = match query.cursor.as_deref().map(decode_cursor).transpose() {
        Ok(Some((model_id, version))) => match version.parse::<i32>() {
            Ok(version) if dm::is_model_id(&model_id) && version > 0 => Some((model_id, version)),
            _ => {
                errors.add("cursor", "invalid_format");
                None
            }
        },
        Ok(None) => None,
        Err(_) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    if query
        .model_id
        .as_deref()
        .is_some_and(|id| !dm::is_model_id(id))
    {
        errors.add("model_id", "invalid_format");
    }
    errors.finish()?;

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    let mut rows = sqlx::query_as::<_, SummaryRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {SUMMARY_COLUMNS} FROM tarantula.device_models m \
         WHERE ($1::text IS NULL OR (m.model_id, m.version) > ($1::text, $2::int4)) \
           AND ($3::text IS NULL OR m.model_id = $3::text) \
         ORDER BY m.model_id, m.version LIMIT $4"
    )))
    .bind(cursor.as_ref().map(|(id, _)| id.as_str()))
    .bind(cursor.as_ref().map(|(_, version)| *version))
    .bind(query.model_id.as_deref())
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more
        .then(|| {
            rows.last()
                .map(|row| encode_cursor(&row.model_id, &row.version.to_string()))
        })
        .flatten();
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let data: Vec<Value> = rows.iter().map(SummaryRow::json).collect();
    Ok(Json(json!({"data": data, "next_cursor": next_cursor})))
}

#[derive(Debug, FromRow)]
struct DetailRow {
    #[sqlx(flatten)]
    summary: SummaryRow,
    canonical: Vec<u8>,
}

#[derive(Debug, FromRow)]
struct EvidenceRow {
    id: i64,
    entry: String,
    kind: String,
    persona: String,
    image_digest: Option<Vec<u8>>,
    result_sha256: Vec<u8>,
    outcome: String,
    recorded_at_unix: i64,
}

/// One immutable version by content hash: metadata, the model document, maturity per entry and the
/// evidence attached so far. The hash is re-checked against the stored bytes before they are served.
async fn get_model(
    State(state): State<AppState>,
    model_sha256: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let model_sha256 = path_param(model_sha256)?;
    let expected = dm::decode_sha256(&model_sha256)
        .ok_or_else(|| Problem::invalid_field("model_sha256", "invalid_format"))?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    let row = sqlx::query_as::<_, DetailRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {SUMMARY_COLUMNS}, m.canonical FROM tarantula.device_models m WHERE m.model_sha256 = $1"
    )))
    .bind(expected.as_slice())
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    let evidence = sqlx::query_as::<_, EvidenceRow>(
        "SELECT e.id, e.entry, e.kind, e.persona, e.image_digest, e.result_sha256, e.outcome, \
                floor(extract(epoch FROM e.recorded_at))::bigint AS recorded_at_unix \
         FROM tarantula.device_model_evidence e WHERE e.model_sha256 = $1 ORDER BY e.id",
    )
    .bind(expected.as_slice())
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    // Never serve bytes that do not match their own hash. (The full rules run where the model is
    // executed, `Published::open`; a later tightening of the rules must not make old versions
    // unreadable for people.)
    if dm::sha256(&row.canonical) != expected {
        return Err(Problem::unavailable());
    }
    let model: Value =
        serde_json::from_slice(&row.canonical).map_err(|_| Problem::unavailable())?;
    let mut body = row.summary.json();
    body["model"] = model;
    body["evidence"] = Value::Array(
        evidence
            .iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "entry": e.entry,
                    "kind": e.kind,
                    "persona": e.persona,
                    "image_digest": e.image_digest.as_deref().map(dm::hex),
                    "result_sha256": dm::hex(&e.result_sha256),
                    "outcome": e.outcome,
                    "recorded_at_unix_seconds": e.recorded_at_unix,
                })
            })
            .collect(),
    );
    Ok((
        StatusCode::OK,
        [("ETag", format!("\"{}\"", dm::hex(&expected)))],
        Json(body),
    ))
}

// ---- registry (console) ------------------------------------------------------------------------

/// Result of publishing: `created = false` means the very same bytes were already published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishOutcome {
    pub model_sha256: [u8; 32],
    pub model_id: String,
    pub version: i32,
    pub created: bool,
}

fn hash_of(bytes: Vec<u8>) -> Result<[u8; 32], sqlx::Error> {
    bytes
        .try_into()
        .map_err(|_| sqlx::Error::Protocol("model hash is not 32 bytes".into()))
}

/// Publishes through the console routine (`tarantula_recovery`); the database recomputes the hash.
pub async fn publish(
    console: &PgPool,
    published: &dm::Published,
) -> Result<PublishOutcome, sqlx::Error> {
    let (hash, model_id, version, created): (Vec<u8>, String, i32, bool) = sqlx::query_as(
        "SELECT model_sha256, model_id, version, created FROM tarantula.publish_device_model_console($1, $2)",
    )
    .bind(published.canonical.as_slice())
    .bind(published.sha256.as_slice())
    .fetch_one(console)
    .await?;
    Ok(PublishOutcome {
        model_sha256: hash_of(hash)?,
        model_id,
        version,
        created,
    })
}

/// The newest published version of `model_id`, reopened through the crate (hash, rules, canonical).
pub async fn latest(
    console: &PgPool,
    model_id: &str,
) -> Result<Option<dm::Published>, Box<dyn std::error::Error>> {
    let row: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT model_sha256, canonical FROM tarantula.latest_device_model_console($1)",
    )
    .bind(model_id)
    .fetch_optional(console)
    .await?;
    row.map(
        |(hash, canonical)| -> Result<dm::Published, Box<dyn std::error::Error>> {
            Ok(dm::Published::open(&canonical, &hash_of(hash)?)?)
        },
    )
    .transpose()
}

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct ListedModel {
    pub model_sha256: Vec<u8>,
    pub model_id: String,
    pub version: i32,
    pub title: Option<String>,
    pub vendor: String,
    pub platform: String,
    pub family: String,
    pub published_at_unix: i64,
}

pub async fn list(console: &PgPool) -> Result<Vec<ListedModel>, sqlx::Error> {
    let mut all = Vec::new();
    let mut after: Option<(String, i32)> = None;
    loop {
        let page: Vec<ListedModel> = sqlx::query_as(
            "SELECT model_sha256, model_id, version, title, vendor, platform, family, published_at_unix \
             FROM tarantula.list_device_models_console($1, $2, 500)",
        )
        .bind(after.as_ref().map(|(id, _)| id.as_str()))
        .bind(after.as_ref().map(|(_, version)| *version))
        .fetch_all(console)
        .await?;
        let full = page.len() == 500;
        after = page
            .last()
            .map(|last| (last.model_id.clone(), last.version));
        all.extend(page);
        if !full {
            return Ok(all);
        }
    }
}

/// Parameters of an evidence (the sanitized result of a laboratory run).
#[derive(Debug, Clone)]
pub struct Evidence<'a> {
    pub model_sha256: [u8; 32],
    pub entry: &'a str,
    /// `simulator` (needs `image_digest`) or `device` (physical equipment; none yet, DEC-113).
    pub kind: &'a str,
    pub persona: &'a str,
    pub image_digest: Option<[u8; 32]>,
    pub result_sha256: [u8; 32],
    /// `passed` or `failed`.
    pub outcome: &'a str,
}

pub async fn attach_evidence(
    console: &PgPool,
    evidence: &Evidence<'_>,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT tarantula.attach_device_model_evidence_console($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(evidence.model_sha256.as_slice())
    .bind(evidence.entry)
    .bind(evidence.kind)
    .bind(evidence.persona)
    .bind(
        evidence
            .image_digest
            .as_ref()
            .map(|digest| digest.as_slice()),
    )
    .bind(evidence.result_sha256.as_slice())
    .bind(evidence.outcome)
    .fetch_one(console)
    .await
}

/// `validated_*` only with the id of a matching, passed evidence (the database refuses otherwise).
pub async fn set_maturity(
    console: &PgPool,
    model_sha256: &[u8; 32],
    entry: &str,
    state: &str,
    evidence_id: Option<i64>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT tarantula.set_device_model_maturity_console($1, $2, $3, $4)")
        .bind(model_sha256.as_slice())
        .bind(entry)
        .bind(state)
        .bind(evidence_id)
        .fetch_one(console)
        .await
}

/// What `apply_device_model_maturity_console` (migration 0611) did with one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// `required`/`in_development` became `validated_simulator`, with the evidence of the manifest.
    Promoted,
    /// Already `validated_simulator`: nothing was written.
    Unchanged,
    /// The operator's own state (`known_failure`, `not_applicable`, `validated_device`) is never overwritten.
    Kept(String),
    /// The model with this hash does not exist in the registry, or does not declare the entry.
    NotDeclared,
}

/// Applies the desired `validated_simulator` of ONE entry through the console routine: one transaction decides and writes
/// (reuses an identical evidence, never downgrades, never overrides a state the operator set).
pub async fn apply_maturity(
    console: &PgPool,
    model_sha256: &[u8; 32],
    entry: &str,
    persona: &str,
    image_digest: &[u8; 32],
    result_sha256: &[u8; 32],
) -> Result<Applied, sqlx::Error> {
    let answer: String = sqlx::query_scalar(
        "SELECT tarantula.apply_device_model_maturity_console($1, $2, $3, $4, $5)",
    )
    .bind(model_sha256.as_slice())
    .bind(entry)
    .bind(persona)
    .bind(image_digest.as_slice())
    .bind(result_sha256.as_slice())
    .fetch_one(console)
    .await?;
    match answer.as_str() {
        "promoted" => Ok(Applied::Promoted),
        "unchanged" => Ok(Applied::Unchanged),
        "not_declared" => Ok(Applied::NotDeclared),
        other => match other.strip_prefix("kept_") {
            Some(state @ ("known_failure" | "not_applicable" | "validated_device")) => {
                Ok(Applied::Kept(state.to_owned()))
            }
            _ => Err(sqlx::Error::Protocol(
                "unknown answer of the maturity routine".into(),
            )),
        },
    }
}

/// The desired registry state (`models/maturity.json`, 07-T15a) and what `apply-maturity` does with it. It is DATA that the
/// laboratory evidence backs: nothing here promotes beyond `validated_simulator`, and nothing applies without the evidence.
pub mod maturity_manifest {
    use std::{collections::HashSet, path::Path};

    use serde::Deserialize;

    use super::dm;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Manifest {
        #[allow(dead_code)]
        note: String,
        state: String,
        kind: String,
        outcome: String,
        evidence_report: String,
        image_digest: String,
        entries: Vec<Entry>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Entry {
        pub model: String,
        pub model_sha256: String,
        pub entry: String,
        pub persona: String,
        pub result_sha256: String,
    }

    /// An entry ready to apply: the hashes are decoded and the shape was checked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Planned {
        pub model: String,
        pub model_sha256: [u8; 32],
        pub entry: String,
        pub persona: String,
        pub result_sha256: [u8; 32],
        /// The laboratory report lists this very entry with this persona and result.
        pub evidenced: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Plan {
        pub image_digest: [u8; 32],
        pub entries: Vec<Planned>,
    }

    const MAX_ENTRIES: usize = 4096;

    /// The shape of the file only (unknown members and wrong types are refused).
    pub fn parse(manifest: &[u8]) -> Result<Manifest, String> {
        serde_json::from_slice(manifest)
            .map_err(|error| format!("manifesto ilegivel: {}", describe(&error)))
    }

    impl Manifest {
        /// The laboratory report the manifest names (`docs/...`, relative to a folder above the manifest).
        pub fn evidence_report(&self) -> &str {
            &self.evidence_report
        }

        /// Checks the manifest (fail closed: any doubt rejects the whole file and nothing is applied). Only
        /// `validated_simulator` / `simulator` / `passed` exist here (`validated_device` is never declared by a file, DEC-113),
        /// SNMP never enters (the AGENT engine does not run it, 07-T15a), a hash that is not 64 lowercase hexadecimals, a repeated
        /// entry and a malformed entry name are refused. `report` is the laboratory report (`evidence_report`): an entry is
        /// `evidenced` only if the report lists it with the same persona and result.
        pub fn plan(self, report: Option<&[u8]>) -> Result<Plan, String> {
            let manifest = self;
            if (&*manifest.state, &*manifest.kind, &*manifest.outcome)
                != ("validated_simulator", "simulator", "passed")
            {
                return Err(
                    "o manifesto so pode declarar validated_simulator / simulator / passed".into(),
                );
            }
            if manifest.entries.is_empty() || manifest.entries.len() > MAX_ENTRIES {
                return Err("o manifesto precisa de 1 a 4096 entradas".into());
            }
            let image_digest = dm::decode_sha256(&manifest.image_digest)
                .ok_or("image_digest invalido: 64 hexadecimais minusculos")?;
            let listed = report.map(listed_by_the_report).transpose()?;
            let mut seen = HashSet::new();
            let mut entries = Vec::with_capacity(manifest.entries.len());
            for item in manifest.entries {
                let model_sha256 = dm::decode_sha256(&item.model_sha256)
                    .ok_or("model_sha256 invalido: 64 hexadecimais minusculos")?;
                let result_sha256 = dm::decode_sha256(&item.result_sha256)
                    .ok_or("result_sha256 invalido: 64 hexadecimais minusculos")?;
                if !valid_entry(&item.entry) {
                    return Err(format!(
                        "entrada invalida (SNMP nunca e validado em simulador): {}",
                        dm::printable(&item.entry, 64)
                    ));
                }
                if item.persona.is_empty()
                    || item.persona.chars().count() > 120
                    || item.persona.chars().any(char::is_control)
                {
                    return Err("persona invalida: 1 a 120 caracteres sem controle".into());
                }
                if !seen.insert((model_sha256, item.entry.clone())) {
                    return Err(format!(
                        "entrada repetida: {} {}",
                        dm::printable(&item.model, 64),
                        dm::printable(&item.entry, 64)
                    ));
                }
                // The report must list the entry AND vouch for the very model bytes and simulator image the manifest names: a
                // changed model or a rebuilt image makes the old evidence stale (07-T15a).
                let evidenced = listed.as_ref().is_some_and(|listed| {
                    listed.entries.contains(&(
                        item.model.clone(),
                        item.entry.clone(),
                        item.persona.clone(),
                        item.result_sha256.clone(),
                    )) && listed.catalog.get(&item.model) == Some(&item.model_sha256)
                        && listed.image.as_deref() == Some(manifest.image_digest.as_str())
                });
                entries.push(Planned {
                    model: item.model,
                    model_sha256,
                    entry: item.entry,
                    persona: item.persona,
                    result_sha256,
                    evidenced,
                });
            }
            Ok(Plan {
                image_digest,
                entries,
            })
        }
    }

    /// `ssh|telnet|rest` +`/capacidade.operacao` (the capacity of the maturity table; `snmp` and the bare transport are
    /// declared by models but never validated here).
    fn valid_entry(entry: &str) -> bool {
        let Some((transport, capability)) = entry.split_once('/') else {
            return false;
        };
        matches!(transport, "ssh" | "telnet" | "rest")
            && matches!(capability.split_once('.'), Some((a, b))
                if !a.is_empty() && !b.is_empty() && capability.bytes().all(|c| c.is_ascii_lowercase() || c == b'.'))
    }

    /// What the laboratory report vouches for: the eligible entries (modelo, entrada, persona, result_sha256), the SHA-256 of
    /// each model of its catalog (`catalogo`) and the image of the simulator (`imagem.image_id_sha256`).
    struct Listed {
        entries: HashSet<(String, String, String, String)>,
        catalog: std::collections::HashMap<String, String>,
        image: Option<String>,
    }

    fn listed_by_the_report(report: &[u8]) -> Result<Listed, String> {
        let report: serde_json::Value = serde_json::from_slice(report)
            .map_err(|error| format!("relatorio de evidencia ilegivel: {}", describe(&error)))?;
        let items = report
            .get("entradas_elegiveis_a_validated_simulator")
            .and_then(serde_json::Value::as_array)
            .ok_or("o relatorio nao tem entradas_elegiveis_a_validated_simulator")?;
        let field = |item: &serde_json::Value, name: &str| {
            item.get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        let entries = items
            .iter()
            .filter_map(|item| {
                Some((
                    field(item, "modelo")?,
                    field(item, "entrada")?,
                    field(item, "persona")?,
                    field(item, "result_sha256")?,
                ))
            })
            .collect();
        let catalog = report
            .get("catalogo")
            .and_then(serde_json::Value::as_array)
            .map(|models| {
                models
                    .iter()
                    .filter_map(|model| Some((field(model, "modelo")?, field(model, "sha256")?)))
                    .collect()
            })
            .unwrap_or_default();
        let image = report
            .get("imagem")
            .and_then(|image| field(image, "image_id_sha256"));
        Ok(Listed {
            entries,
            catalog,
            image,
        })
    }

    /// The report named by the manifest, looked up from the manifest's folder upwards, at most 3 levels and never above the
    /// first folder that holds a `.git` (the repository layout puts `docs/` above `Tarantula-SERVER/models/`). Never follows
    /// an absolute path or `..`.
    pub fn find_report(manifest_path: &Path, name: &str) -> Option<std::path::PathBuf> {
        let relative = Path::new(name);
        if relative.is_absolute()
            || relative
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            return None;
        }
        let mut found = None;
        for dir in manifest_path
            .canonicalize()
            .ok()?
            .ancestors()
            .skip(1)
            .take(3)
        {
            let candidate = dir.join(relative);
            if candidate.is_file() {
                found = Some(candidate);
                break;
            }
            if dir.join(".git").exists() {
                break;
            }
        }
        found
    }

    /// The kind of a JSON error, never its text (it could quote a piece of the file).
    fn describe(error: &serde_json::Error) -> &'static str {
        match error.classify() {
            serde_json::error::Category::Io => "leitura",
            serde_json::error::Category::Syntax => "sintaxe",
            serde_json::error::Category::Data => "campos ou tipos fora do esperado",
            serde_json::error::Category::Eof => "fim inesperado",
        }
    }
}

/// `tarantula-server models validate|publish|list|attach-evidence|set-maturity|apply-maturity`.
pub mod cli {
    use std::{collections::HashMap, env, error::Error, io::Read, path::Path};

    use super::{
        Applied, Evidence, apply_maturity, attach_evidence, dm, latest, list, maturity_manifest,
        publish, set_maturity,
    };

    const USAGE: &str = "uso: tarantula-server models <validate ARQUIVO [--lib DIR] | publish ARQUIVO | list [--json] | attach-evidence HASH --entry E --kind simulator|device --persona TEXTO [--image-digest HEX64] --result HEX64 --outcome passed|failed | set-maturity HASH --entry E --state ESTADO [--evidence-id N] | apply-maturity ARQUIVO>";
    const MAX_LIBRARY_FILES: usize = 256;

    fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
        args.iter()
            .position(|arg| arg == name)
            .and_then(|index| args.get(index + 1))
            .map(String::as_str)
    }

    fn required<'a>(args: &'a [String], name: &str) -> Result<&'a str, Box<dyn Error>> {
        option(args, name).ok_or_else(|| format!("falta {name}").into())
    }

    fn hash_argument(text: Option<&str>) -> Result<[u8; 32], Box<dyn Error>> {
        dm::decode_sha256(text.ok_or("falta o hash (64 hexadecimais minusculos)")?)
            .ok_or_else(|| "hash invalido: 64 hexadecimais minusculos".into())
    }

    /// Reads a regular file of at most the document ceiling (never an unbounded read).
    fn read_limited(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
        let metadata = std::fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(format!("{} nao e um arquivo regular", path.display()).into());
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(dm::limits::MAX_DOCUMENT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > dm::limits::MAX_DOCUMENT_BYTES {
            return Err(dm::ModelError::TooLarge.into());
        }
        Ok(bytes)
    }

    /// Authoring models of a directory, by id, to resolve `extends` without the registry.
    fn load_library(dir: &Path) -> Result<HashMap<String, dm::Model>, Box<dyn Error>> {
        let mut models = HashMap::new();
        let mut seen = 0;
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") || !path.is_file() {
                continue;
            }
            seen += 1;
            if seen > MAX_LIBRARY_FILES {
                return Err("biblioteca com arquivos demais".into());
            }
            let model = dm::parse_source(&read_limited(&path)?)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            if models.insert(model.id.clone(), model).is_some() {
                return Err(
                    format!("identificador repetido na biblioteca: {}", path.display()).into(),
                );
            }
        }
        Ok(models)
    }

    async fn console() -> Result<sqlx::PgPool, Box<dyn Error>> {
        crate::runtime_guard::connect_recovery(&env::var("TARANTULA_RECOVERY_DATABASE_URL")?, 1)
            .await
    }

    fn describe(published: &dm::Published) -> String {
        format!(
            "{} sha256 {} ({} bytes canonicos)",
            published.model.id,
            published.sha256_hex(),
            published.canonical.len()
        )
    }

    pub async fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
        let command = args.first().map(String::as_str);
        let rest = args.get(1..).unwrap_or(&[]);
        match command {
            Some("validate") => {
                let file = rest.first().ok_or(USAGE)?;
                let bytes = read_limited(Path::new(file))?;
                let library = match option(rest, "--lib") {
                    Some(dir) => load_library(Path::new(dir))?,
                    None => HashMap::new(),
                };
                let published = dm::compile(&bytes, &|id| library.get(id).cloned())?;
                println!("valido: {}", describe(&published));
            }
            Some("publish") => {
                let file = rest.first().ok_or(USAGE)?;
                let bytes = read_limited(Path::new(file))?;
                let console = console().await?;
                // Parents come from the registry (already flat); the child records their hashes.
                let source = dm::parse_source(&bytes)?;
                let mut parents = HashMap::new();
                for id in &source.extends {
                    let parent = latest(&console, id)
                        .await?
                        .ok_or_else(|| dm::ModelError::MissingParent(id.clone()))?;
                    parents.insert(id.clone(), parent.model);
                }
                let published = dm::compile(&bytes, &|id| parents.get(id).cloned())?;
                let outcome = publish(&console, &published).await?;
                println!(
                    "{} {} v{} sha256 {}",
                    if outcome.created {
                        "publicado"
                    } else {
                        "ja publicado (sem alteracao)"
                    },
                    outcome.model_id,
                    outcome.version,
                    dm::hex(&outcome.model_sha256)
                );
            }
            Some("list") => {
                let models = list(&console().await?).await?;
                if rest.iter().any(|arg| arg == "--json") {
                    let items: Vec<serde_json::Value> = models
                        .iter()
                        .map(|m| {
                            serde_json::json!({
                                "model_sha256": dm::hex(&m.model_sha256),
                                "model_id": m.model_id,
                                "version": m.version,
                                "title": m.title,
                                "vendor": m.vendor,
                                "platform": m.platform,
                                "family": m.family,
                                "published_at_unix_seconds": m.published_at_unix,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string(&items)?);
                } else {
                    for m in &models {
                        println!(
                            "{} v{} {} {}/{}/{}",
                            m.model_id,
                            m.version,
                            dm::hex(&m.model_sha256),
                            // Names are database text: the routine does not apply the crate's
                            // rules, so they are made printable before reaching the terminal.
                            dm::printable(&m.vendor, 64),
                            dm::printable(&m.platform, 64),
                            dm::printable(&m.family, 64)
                        );
                    }
                }
            }
            Some("attach-evidence") => {
                let kind = required(rest, "--kind")?;
                let image_digest = option(rest, "--image-digest")
                    .map(|text| hash_argument(Some(text)))
                    .transpose()?;
                let evidence = Evidence {
                    model_sha256: hash_argument(rest.first().map(String::as_str))?,
                    entry: required(rest, "--entry")?,
                    kind,
                    persona: required(rest, "--persona")?,
                    image_digest,
                    result_sha256: hash_argument(Some(required(rest, "--result")?))?,
                    outcome: required(rest, "--outcome")?,
                };
                let id = attach_evidence(&console().await?, &evidence).await?;
                println!("evidencia {id} anexada (a maturidade nao mudou; use set-maturity)");
            }
            Some("set-maturity") => {
                let evidence_id = option(rest, "--evidence-id")
                    .map(str::parse::<i64>)
                    .transpose()?;
                let changed = set_maturity(
                    &console().await?,
                    &hash_argument(rest.first().map(String::as_str))?,
                    required(rest, "--entry")?,
                    required(rest, "--state")?,
                    evidence_id,
                )
                .await?;
                println!(
                    "{}",
                    if changed {
                        "maturidade alterada"
                    } else {
                        "maturidade ja era essa"
                    }
                );
            }
            Some("apply-maturity") => {
                let path = Path::new(rest.first().ok_or(USAGE)?);
                let bytes = read_limited(path)?;
                // The laboratory report the manifest names is what makes an entry applicable: without it none is.
                let manifest = maturity_manifest::parse(&bytes)?;
                let report = maturity_manifest::find_report(path, manifest.evidence_report())
                    .map(|found| read_limited(&found))
                    .transpose()?;
                let plan = manifest.plan(report.as_deref())?;
                let console = console().await?;
                let (mut promoted, mut unchanged, mut kept, mut refused) =
                    (0_u32, 0_u32, 0_u32, 0_u32);
                for item in &plan.entries {
                    let name = format!(
                        "{} {}",
                        dm::printable(&item.model, 64),
                        dm::printable(&item.entry, 64)
                    );
                    if !item.evidenced {
                        println!(
                            "sem_evidencia {name} (o relatorio de evidencia nao lista esta entrada com esta persona e este resultado)"
                        );
                        refused += 1;
                        continue;
                    }
                    // One entry that the database refuses does not stop the others (each is its own transaction).
                    let outcome = match apply_maturity(
                        &console,
                        &item.model_sha256,
                        &item.entry,
                        &item.persona,
                        &plan.image_digest,
                        &item.result_sha256,
                    )
                    .await
                    {
                        Ok(outcome) => outcome,
                        Err(error) => {
                            let code = error
                                .as_database_error()
                                .and_then(|database| database.code())
                                .map_or_else(|| "sem_codigo".to_owned(), |code| code.into_owned());
                            println!("erro {name} (codigo do banco {code})");
                            refused += 1;
                            continue;
                        }
                    };
                    match outcome {
                        Applied::Promoted => {
                            println!("promovida {name}");
                            promoted += 1;
                        }
                        Applied::Unchanged => {
                            println!("ja_validada {name}");
                            unchanged += 1;
                        }
                        Applied::Kept(state) => {
                            println!(
                                "mantida {name} (estado {state}: decisao do operador, nao e sobrescrita)"
                            );
                            kept += 1;
                        }
                        Applied::NotDeclared => {
                            println!(
                                "nao_declarada {name} (modelo nao publicado com este hash, ou entrada que ele nao declara)"
                            );
                            refused += 1;
                        }
                    }
                }
                println!(
                    "resumo: {promoted} promovida(s), {unchanged} ja validada(s), {kept} mantida(s), {refused} nao aplicada(s)"
                );
                if refused > 0 {
                    return Err(format!(
                        "{refused} entrada(s) do manifesto nao foi/foram aplicada(s)"
                    )
                    .into());
                }
            }
            _ => return Err(USAGE.into()),
        }
        Ok(())
    }
}
