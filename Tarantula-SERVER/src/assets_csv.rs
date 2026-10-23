//! CSV import and export of assets (01R-T8, roadmap 3.1).
//!
//! Format: UTF-8 (a BOM is tolerated on input and written on output for spreadsheets), RFC 4180
//! quoting, CRLF on output and CRLF or LF on input, one header with exactly the 16 columns of
//! [`COLUMNS`] in any order. Every row is the full desired state of the asset it names: an empty
//! cell clears an optional field, except `display_name` (defaults to the hostname) and `status`
//! (create: `planned`; update: unchanged). `tags` are separated by `;` (`\;` and `\\` escape the
//! two characters). `site` is the NAME of an existing site of the organization. `custom_fields`,
//! the revision and the observed status are not part of the file.
//!
//! Safety: cells that start with `= + - @ TAB CR` leave the export with a leading `'` (OWASP CSV
//! injection) and the import takes that apostrophe off again, so an exported file imports back
//! unchanged. An import is never a way around the operator's limits: a row that CHANGES the tags or
//! the site of an existing asset needs `AssetReclassify` (administrators), exactly like `PATCH`.

use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{BytesRejection, PathRejection, QueryRejection},
    },
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, RETRY_AFTER},
    },
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, Row};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::{
    assets::{
        AssetFilters, IdempotencyRecord, asset_filters, lock_idempotency, normalize_hostname,
        normalize_ip, normalize_status, normalize_tags, optional_text, replay, same_tags,
        save_idempotency,
    },
    auth::{
        Identity, authenticate, bearer_hash, idempotency_key, record_member_audit, refresh_session,
        set_organization_context,
    },
    authorization::{Access, Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, path_param, query_params},
};

/// Rows per request and bytes per request (roadmap 01R: decided by the Gerente).
const MAX_ROWS: usize = 5_000;
const MAX_BYTES: usize = 2 * 1024 * 1024;
/// Rejected rows echoed back by a refused commit.
const MAX_REPORTED_ROWS: usize = 100;
/// Rows the export reads from the database at a time.
const EXPORT_CHUNK: i64 = 500;
/// How long the export waits for a client that stopped reading before it gives up and releases
/// its database connection.
const EXPORT_STALL: Duration = Duration::from_secs(30);
/// How long ONE export may take in total (a slow but moving client cannot keep a connection and
/// a snapshot forever).
const EXPORT_DEADLINE: Duration = Duration::from_secs(600);

const COLUMNS: [&str; 16] = [
    "hostname",
    "display_name",
    "management_ip",
    "vendor",
    "platform",
    "model",
    "serial_number",
    "os_version",
    "site",
    "rack",
    "tenant",
    "asset_role",
    "environment",
    "criticality",
    "status",
    "tags",
];
const HOSTNAME: usize = 0;
const DISPLAY_NAME: usize = 1;
const MANAGEMENT_IP: usize = 2;
const SITE: usize = 8;
const STATUS: usize = 14;
const TAGS: usize = 15;
/// The optional text columns, in the order the SQL below binds them.
const TEXT_COLUMNS: [usize; 11] = [2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13];

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/organizations/{organization_id}/assets/export",
            get(export_assets),
        )
        .route(
            "/organizations/{organization_id}/assets/import",
            post(import_assets).layer(DefaultBodyLimit::max(MAX_BYTES)),
        )
}

// ------------------------------------------------------------------------------------ CSV text

/// `= + - @ TAB CR` start a formula in a spreadsheet; the full-width forms are included because
/// it costs nothing and some importers fold them.
const FORMULA_START: [char; 10] = ['=', '+', '-', '@', '\t', '\r', '＝', '＋', '－', '＠'];

/// A segment (the text between two `;`) that a spreadsheet could take for a formula.
fn starts_formula(segment: &str) -> bool {
    segment.trim_start_matches('\'').starts_with(FORMULA_START)
}

/// A value on its way out. A spreadsheet in a locale that separates cells by `;` splits `a;=cmd`
/// into two cells, so EVERY segment between semicolons is treated like the start of a cell: a
/// dangerous one gets one `'` in front (also when it already begins with apostrophes, so
/// [`restore`] can tell a prefix from data). Applied segment by segment, so it is reversible.
fn neutralize(value: &str) -> String {
    value
        .split(';')
        .map(|segment| {
            if starts_formula(segment) {
                format!("'{segment}")
            } else {
                segment.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// The inverse of [`neutralize`].
fn restore(value: &str) -> String {
    value
        .split(';')
        .map(|segment| match segment.strip_prefix('\'') {
            Some(rest) if starts_formula(segment) => rest,
            _ => segment,
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn write_cell(out: &mut String, value: &str) {
    let value = neutralize(value);
    if value.contains([',', '"', '\r', '\n']) {
        out.push('"');
        out.push_str(&value.replace('"', "\"\""));
        out.push('"');
    } else {
        out.push_str(&value);
    }
}

fn write_row(out: &mut String, cells: &[String]) {
    for (index, cell) in cells.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write_cell(out, cell);
    }
    out.push_str("\r\n");
}

fn join_tags(tags: &Value) -> String {
    tags.as_array()
        .map(|tags| {
            tags.iter()
                .filter_map(Value::as_str)
                .map(|tag| tag.replace('\\', "\\\\").replace(';', "\\;"))
                .collect::<Vec<_>>()
                .join(";")
        })
        .unwrap_or_default()
}

fn split_tags(cell: &str) -> Result<Vec<String>, &'static str> {
    if cell.is_empty() {
        return Ok(Vec::new());
    }
    let (mut tags, mut current) = (Vec::new(), String::new());
    let mut chars = cell.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(escaped @ ('\\' | ';')) => current.push(escaped),
                _ => return Err("invalid_format"),
            },
            ';' => tags.push(std::mem::take(&mut current)),
            other => current.push(other),
        }
    }
    tags.push(current);
    Ok(tags)
}

struct Record {
    /// Physical line (the header is line 1) where the record starts.
    line: usize,
    cells: Vec<String>,
}

type FileError = (&'static str, &'static str);

/// RFC 4180 reader. Refuses what is not text (NUL, invalid UTF-8) and what is not well formed
/// (a quote inside an unquoted cell, text after a closing quote, an unterminated quote, a lone CR),
/// and stops as soon as the file has more rows than a request may carry. Blank lines are skipped.
fn parse_csv(bytes: &[u8]) -> Result<Vec<Record>, FileError> {
    const MALFORMED: FileError = ("file", "malformed_csv");
    if bytes.contains(&0) {
        return Err(("file", "contains_nul"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ("file", "invalid_encoding"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut chars = text.chars().peekable();
    let (mut line, mut records) = (1_usize, Vec::new());
    while chars.peek().is_some() {
        let start = line;
        let (mut cells, mut blank) = (Vec::new(), true);
        loop {
            let mut cell = String::new();
            if chars.peek() == Some(&'"') {
                blank = false;
                chars.next();
                loop {
                    match chars.next() {
                        None => return Err(MALFORMED),
                        Some('"') if chars.peek() == Some(&'"') => {
                            chars.next();
                            cell.push('"');
                        }
                        Some('"') => break,
                        Some(c) => {
                            if c == '\n' {
                                line += 1;
                            }
                            cell.push(c);
                        }
                    }
                }
                if !matches!(chars.peek(), None | Some(',' | '\r' | '\n')) {
                    return Err(MALFORMED);
                }
            } else {
                while let Some(&c) = chars.peek() {
                    match c {
                        ',' | '\r' | '\n' => break,
                        '"' => return Err(MALFORMED),
                        _ => {
                            cell.push(c);
                            chars.next();
                        }
                    }
                }
            }
            blank &= cell.is_empty();
            cells.push(cell);
            // A record wider than the table is refused as soon as it is seen, so a file made of
            // separators never builds a long vector of empty cells.
            if cells.len() > COLUMNS.len() {
                return Err(("file", "too_many_columns"));
            }
            match chars.next() {
                Some(',') => blank = false,
                Some('\r') if chars.next() == Some('\n') => {
                    line += 1;
                    break;
                }
                Some('\n') => {
                    line += 1;
                    break;
                }
                None => break,
                Some(_) => return Err(MALFORMED),
            }
        }
        if blank {
            continue;
        }
        records.push(Record { line: start, cells });
        if records.len() > MAX_ROWS + 1 {
            return Err(("file", "too_many_rows"));
        }
    }
    Ok(records)
}

/// Where each [`COLUMNS`] entry sits in the file: exactly the known columns, each once.
fn header_positions(header: &Record) -> Result<[usize; 16], FileError> {
    let mut positions = [usize::MAX; 16];
    for (index, name) in header.cells.iter().enumerate() {
        let name = name.trim();
        let column = COLUMNS
            .iter()
            .position(|known| *known == name)
            .ok_or(("header", "unknown_column"))?;
        if positions[column] != usize::MAX {
            return Err(("header", "duplicate_column"));
        }
        positions[column] = index;
    }
    if positions.contains(&usize::MAX) {
        return Err(("header", "missing_column"));
    }
    Ok(positions)
}

// ------------------------------------------------------------------------------- row evaluation

type FieldCodes = BTreeMap<&'static str, &'static str>;

fn check<T: Default>(
    errors: &mut FieldCodes,
    field: &'static str,
    result: Result<T, &'static str>,
) -> T {
    result.unwrap_or_else(|code| {
        errors.entry(field).or_insert(code);
        T::default()
    })
}

/// One row, validated with the very functions of `POST /assets`.
struct Candidate {
    hostname: String,
    display_name: String,
    status: Option<String>,
    site: Option<String>,
    tags: Vec<String>,
    texts: [Option<String>; 11],
}

/// `cells` are in [`COLUMNS`] order.
fn candidate(cells: &[String; 16]) -> Result<Candidate, FieldCodes> {
    let mut errors = FieldCodes::new();
    let restored: Vec<String> = cells.iter().map(|cell| restore(cell.trim())).collect();
    let cell = |index: usize| restored[index].as_str();
    let text = |errors: &mut FieldCodes, index: usize, maximum: usize| {
        check(
            errors,
            COLUMNS[index],
            optional_text(Some(cell(index).to_owned()), maximum),
        )
    };
    let hostname = check(
        &mut errors,
        COLUMNS[HOSTNAME],
        normalize_hostname(cell(HOSTNAME)),
    );
    let display_name = text(&mut errors, DISPLAY_NAME, 120).unwrap_or_else(|| hostname.clone());
    // The default is the hostname (up to 253 characters) and the column holds 120.
    if display_name.chars().count() > 120 {
        errors.entry(COLUMNS[DISPLAY_NAME]).or_insert("too_long");
    }
    let mut texts: [Option<String>; 11] = Default::default();
    for (slot, &index) in texts.iter_mut().zip(&TEXT_COLUMNS) {
        *slot = if index == MANAGEMENT_IP {
            let ip = cell(index);
            check(
                &mut errors,
                COLUMNS[index],
                normalize_ip((!ip.is_empty()).then(|| ip.to_owned())),
            )
        } else {
            text(&mut errors, index, 160)
        };
    }
    let site = text(&mut errors, SITE, 160);
    let status = (!cell(STATUS).is_empty()).then(|| {
        check(
            &mut errors,
            COLUMNS[STATUS],
            normalize_status(Some(cell(STATUS))),
        )
    });
    let tags = check(
        &mut errors,
        COLUMNS[TAGS],
        split_tags(cell(TAGS)).and_then(normalize_tags),
    );
    if errors.is_empty() {
        Ok(Candidate {
            hostname,
            display_name,
            status,
            site,
            tags,
            texts,
        })
    } else {
        Err(errors)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Action {
    Create,
    Update,
    Unchanged,
    Reject,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Unchanged => "unchanged",
            Self::Reject => "reject",
        }
    }
}

/// The live asset a row names (locked by a commit).
struct Existing {
    id: String,
    revision: i64,
    display_name: String,
    status: String,
    site_id: Option<String>,
    tags: Value,
    texts: [Option<String>; 11],
}

struct Planned {
    line: usize,
    label: String,
    action: Action,
    errors: FieldCodes,
    candidate: Option<Candidate>,
    site_id: Option<String>,
    existing: Option<Existing>,
}

impl Planned {
    fn report(&self) -> Value {
        json!({
            "line": self.line,
            "hostname": self.label,
            "action": self.action.name(),
            "errors": self.errors,
        })
    }

    fn reject(&mut self, field: &'static str, code: &'static str) {
        self.errors.entry(field).or_insert(code);
        self.action = Action::Reject;
    }
}

macro_rules! existing_sql {
    ($tail:literal) => {
        concat!(
            "SELECT lower(a.hostname),a.id,a.revision,a.display_name,a.status,a.site_id,a.tags,a.management_ip,a.vendor,a.platform,a.model,a.serial_number,a.os_version,a.rack,a.tenant,a.asset_role,a.environment,a.criticality FROM tarantula.assets a WHERE a.organization_id=$1 AND a.deleted_at IS NULL AND lower(a.hostname)=ANY($2) ORDER BY a.id",
            $tail
        )
    };
}

const INSERT: &str = "INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,site_id,tags,management_ip,vendor,platform,model,serial_number,os_version,rack,tenant,asset_role,environment,criticality) VALUES ($1,$2,$3,COALESCE($4::text,'planned'),$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id,revision";
const UPDATE: &str = "UPDATE tarantula.assets SET display_name=$3,status=COALESCE($4::text,status),site_id=$5,tags=$6,management_ip=$7,vendor=$8,platform=$9,model=$10,serial_number=$11,os_version=$12,rack=$13,tenant=$14,asset_role=$15,environment=$16,criticality=$17,revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2 AND revision=$18 AND deleted_at IS NULL RETURNING revision";

/// Decides what each row would do. `lock` (commit) takes a row lock on the assets the file names,
/// so nothing changes between the decision and the write; the dry run takes none.
async fn plan(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    records: Vec<Record>,
    positions: &[usize; 16],
    can_reclassify: bool,
    lock: bool,
) -> Result<Vec<Planned>, Problem> {
    let mut rows: Vec<Planned> = Vec::with_capacity(records.len());
    let mut keys: Vec<Option<String>> = Vec::with_capacity(records.len());
    for record in records {
        let mut planned = Planned {
            line: record.line,
            label: String::new(),
            action: Action::Create,
            errors: FieldCodes::new(),
            candidate: None,
            site_id: None,
            existing: None,
        };
        if record.cells.len() == COLUMNS.len() {
            let cells: [String; 16] =
                std::array::from_fn(|column| record.cells[positions[column]].clone());
            planned.label = cells[HOSTNAME].trim().chars().take(253).collect();
            keys.push(normalize_hostname(cells[HOSTNAME].trim()).ok());
            match candidate(&cells) {
                Ok(candidate) => {
                    planned.label = candidate.hostname.clone();
                    planned.candidate = Some(candidate);
                }
                Err(errors) => {
                    planned.errors = errors;
                    planned.action = Action::Reject;
                }
            }
        } else {
            // The hostname cell wherever the header puts it (it may be missing from a short row).
            planned.label = record
                .cells
                .get(positions[HOSTNAME])
                .map_or_else(String::new, |cell| cell.trim().chars().take(253).collect());
            keys.push(None);
            planned.reject("row", "wrong_column_count");
        }
        rows.push(planned);
    }

    // The same hostname twice in the file: every line that has it is refused.
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for key in keys.iter().flatten() {
        *seen.entry(key.as_str()).or_default() += 1;
    }
    for (row, key) in rows.iter_mut().zip(&keys) {
        if key.as_deref().is_some_and(|key| seen[key] > 1) {
            row.reject("hostname", "duplicate_in_file");
        }
    }

    // Sites are looked up by name, in one statement, and never created.
    let mut names: Vec<String> = rows
        .iter()
        .filter(|row| row.action != Action::Reject)
        .filter_map(|row| row.candidate.as_ref()?.site.clone())
        .collect();
    names.sort();
    names.dedup();
    let sites: HashMap<String, Option<String>> = if names.is_empty() {
        HashMap::new()
    } else {
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT x.n,s.id FROM unnest($2::text[]) AS x(n) LEFT JOIN tarantula.sites s ON s.organization_id=$1 AND lower(s.name)=lower(x.n)",
        )
        .bind(organization_id)
        .bind(&names)
        .fetch_all(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?
        .into_iter()
        .collect()
    };
    for row in rows.iter_mut().filter(|row| row.action != Action::Reject) {
        let Some(name) = row.candidate.as_ref().and_then(|c| c.site.as_ref()) else {
            continue;
        };
        match sites.get(name).cloned().flatten() {
            Some(id) => row.site_id = Some(id),
            None => row.reject("site", "unknown_site"),
        }
    }

    // The live assets the remaining rows name.
    let hostnames: Vec<String> = rows
        .iter()
        .filter(|row| row.action != Action::Reject)
        .filter_map(|row| row.candidate.as_ref().map(|c| c.hostname.clone()))
        .collect();
    let mut existing: HashMap<String, Existing> = HashMap::new();
    if !hostnames.is_empty() {
        let statement = if lock {
            existing_sql!(" FOR NO KEY UPDATE")
        } else {
            existing_sql!("")
        };
        let found = sqlx::query(statement)
            .bind(organization_id)
            .bind(&hostnames)
            .fetch_all(&mut **transaction)
            .await
            .map_err(|error| write_error(&error))?;
        for row in found {
            let read = || -> Result<(String, Existing), sqlx::Error> {
                let mut texts: [Option<String>; 11] = Default::default();
                for (offset, slot) in texts.iter_mut().enumerate() {
                    *slot = row.try_get(7 + offset)?;
                }
                Ok((
                    row.try_get(0)?,
                    Existing {
                        id: row.try_get(1)?,
                        revision: row.try_get(2)?,
                        display_name: row.try_get(3)?,
                        status: row.try_get(4)?,
                        site_id: row.try_get(5)?,
                        tags: row.try_get(6)?,
                        texts,
                    },
                ))
            };
            let (key, asset) = read().map_err(|_| Problem::unavailable())?;
            existing.insert(key, asset);
        }
    }
    for row in rows.iter_mut().filter(|row| row.action != Action::Reject) {
        let Some(candidate) = row.candidate.as_ref() else {
            continue;
        };
        let Some(asset) = existing.remove(&candidate.hostname) else {
            row.action = Action::Create;
            continue;
        };
        let tags_changed = !same_tags(&candidate.tags, &asset.tags);
        let site_changed = row.site_id != asset.site_id;
        let unchanged = candidate.display_name == asset.display_name
            && candidate
                .status
                .as_ref()
                .is_none_or(|status| *status == asset.status)
            && !site_changed
            && !tags_changed
            && candidate.texts == asset.texts;
        row.existing = Some(asset);
        if (tags_changed || site_changed) && !can_reclassify {
            if tags_changed {
                row.reject("tags", "reclassify_forbidden");
            }
            if site_changed {
                row.reject("site", "reclassify_forbidden");
            }
        } else {
            row.action = if unchanged {
                Action::Unchanged
            } else {
                Action::Update
            };
        }
    }
    Ok(rows)
}

fn count(rows: &[Planned], action: Action) -> usize {
    rows.iter().filter(|row| row.action == action).count()
}

// ---------------------------------------------------------------------------------------- import

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportQuery {
    mode: Option<String>,
}

fn body_or_problem(body: Result<Bytes, BytesRejection>) -> Result<Bytes, Problem> {
    body.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            Problem::payload_too_large()
        } else {
            Problem::invalid_request()
        }
    })
}

/// `text/csv`, optionally with `charset=utf-8` and nothing else.
fn is_utf8_csv(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let mut parts = value.split(';').map(str::trim);
            parts
                .next()
                .is_some_and(|media| media.eq_ignore_ascii_case("text/csv"))
                && parts.all(|parameter| {
                    parameter.split_once('=').is_some_and(|(name, value)| {
                        name.trim().eq_ignore_ascii_case("charset")
                            && value.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
                    })
                })
        })
}

fn unsupported_media_type() -> Problem {
    Problem::new(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "Unsupported media type",
        "The body must be text/csv encoded as UTF-8.",
        "unsupported_media_type",
    )
}

/// The inventory moved under the file (a deadlock, a serialization failure, or a site deleted
/// between the lookup and the write): nothing was written and the same file may be sent again.
fn try_again() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Try again",
        "The inventory changed while the file was being applied; nothing was written. Send the file again.",
        "try_again",
    )
}

/// What a failed statement of the import means: a hostname taken meanwhile (unique), or a
/// retryable conflict (deadlock 40P01, serialization 40001, foreign key 23503), else unavailable.
fn write_error(error: &sqlx::Error) -> Problem {
    let code = match error {
        sqlx::Error::Database(database) => database.code(),
        _ => None,
    };
    match code.as_deref() {
        Some("23505") => hostname_in_use(),
        Some("40P01" | "40001" | "23503") => try_again(),
        _ => Problem::unavailable(),
    }
}

fn hostname_in_use() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "Hostname already in use",
        "Another request created an asset with a hostname of this file; run the dry run again.",
        "hostname_in_use",
    )
}

fn problem_json(status: StatusCode, body: &Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    response
}

async fn authorize(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    identity: &Identity,
    capability: Capability,
    organization_id: &str,
) -> Result<Access, Problem> {
    require(
        transaction,
        &Subject::of(identity),
        capability,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await
}

/// `POST .../assets/import?mode=dry-run|commit`. `Idempotency-Key` is required in both modes (the
/// dry run stores nothing). The commit is all or nothing in one transaction.
async fn import_assets(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<ImportQuery>, QueryRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let key = idempotency_key(&headers)?;
    let commit = match query.mode.as_deref() {
        Some("commit") => true,
        Some("dry-run") => false,
        Some(_) => return Err(Problem::invalid_field("mode", "invalid_value")),
        None => return Err(Problem::invalid_field("mode", "required")),
    };
    if !is_utf8_csv(&headers) {
        return Err(unsupported_media_type());
    }
    let body = body_or_problem(body)?;

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::AssetCreate,
        &organization_id,
    )
    .await?;
    authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::AssetUpdate,
        &organization_id,
    )
    .await?;
    // Changing the tags or the site of an existing asset is the administrators': the answer is
    // taken per row, so a refusal here is not an error of the request.
    let can_reclassify = match authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::AssetReclassify,
        &organization_id,
    )
    .await
    {
        Ok(_) => true,
        Err(refusal) => {
            let response = refusal.into_response();
            if response.status() != StatusCode::FORBIDDEN {
                return Ok(response);
            }
            false
        }
    };

    let request_hash = digest(&SHA256, &body);
    if commit {
        lock_idempotency(&mut transaction, &identity.id, &organization_id, key).await?;
        // A retry gets the receipt of the first commit, whatever the file would now say.
        if let Some((status, receipt)) = replay(
            &mut transaction,
            &identity.id,
            &organization_id,
            "assets.import",
            key,
            request_hash.as_ref(),
        )
        .await?
        {
            refresh_session(&mut transaction, &identity.id, &token_hash).await?;
            transaction
                .commit()
                .await
                .map_err(|_| Problem::unavailable())?;
            return Ok((
                StatusCode::from_u16(status as u16).unwrap_or(StatusCode::OK),
                Json(receipt),
            )
                .into_response());
        }
    }

    let mut records =
        parse_csv(&body).map_err(|(field, code)| Problem::invalid_field(field, code))?;
    if records.is_empty() {
        return Err(Problem::invalid_field("file", "empty"));
    }
    let header = records.remove(0);
    let positions =
        header_positions(&header).map_err(|(field, code)| Problem::invalid_field(field, code))?;
    if records.is_empty() {
        return Err(Problem::invalid_field("file", "no_rows"));
    }
    let rows = plan(
        &mut transaction,
        &organization_id,
        records,
        &positions,
        can_reclassify,
        commit,
    )
    .await?;
    let (create, update, unchanged, reject) = (
        count(&rows, Action::Create),
        count(&rows, Action::Update),
        count(&rows, Action::Unchanged),
        count(&rows, Action::Reject),
    );

    if !commit {
        // DEC-105: a global administrator outside the organization reads its inventory.
        if !access.member {
            record_member_audit(
                &mut transaction,
                &identity,
                &organization_id,
                "asset.import_previewed",
                json!({"total": rows.len()}),
            )
            .await?;
        }
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Ok(Json(json!({
            "mode": "dry-run", "total": rows.len(), "create": create, "update": update,
            "unchanged": unchanged, "reject": reject,
            "rows": rows.iter().map(Planned::report).collect::<Vec<_>>(),
        }))
        .into_response());
    }

    if reject > 0 {
        // Nothing was written: dropping the transaction rolls it back.
        let rejected: Vec<Value> = rows
            .iter()
            .filter(|row| row.action == Action::Reject)
            .take(MAX_REPORTED_ROWS)
            .map(Planned::report)
            .collect();
        return Ok(problem_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({
                "type": "about:blank", "title": "Import rejected",
                "status": 422,
                "detail": "At least one row was rejected, so nothing was written. Fix the rows listed and send the file again.",
                "code": "import_rejected",
                "total": rows.len(), "reject": reject,
                "rows": rejected, "rows_truncated": reject > MAX_REPORTED_ROWS,
            }),
        ));
    }

    // ponytail: one statement per changed row (at most 5,000 per request, in one transaction);
    // batch with unnest if imports ever get slow.
    // In hostname order, so two imports with overlapping files take their locks (the unique index
    // entries of the creations) in the same order and cannot deadlock; one audit event per asset.
    let mut writes: Vec<&Planned> = rows
        .iter()
        .filter(|row| matches!(row.action, Action::Create | Action::Update))
        .collect();
    writes.sort_by(|a, b| a.label.cmp(&b.label));
    for row in writes {
        let Some(candidate) = row.candidate.as_ref() else {
            continue;
        };
        let (event, asset_id, revision) = match (row.action, &row.existing) {
            (Action::Create, _) => {
                let mut statement = sqlx::query_as::<_, (String, i64)>(INSERT)
                    .bind(&organization_id)
                    .bind(&candidate.hostname)
                    .bind(&candidate.display_name)
                    .bind(&candidate.status)
                    .bind(&row.site_id)
                    .bind(json!(candidate.tags));
                for text in &candidate.texts {
                    statement = statement.bind(text);
                }
                let (id, revision) = statement
                    .fetch_one(&mut *transaction)
                    .await
                    .map_err(|error| write_error(&error))?;
                ("asset.created", id, revision)
            }
            (Action::Update, Some(asset)) => {
                let mut statement = sqlx::query_scalar::<_, i64>(UPDATE)
                    .bind(&organization_id)
                    .bind(&asset.id)
                    .bind(&candidate.display_name)
                    .bind(&candidate.status)
                    .bind(&row.site_id)
                    .bind(json!(candidate.tags));
                for text in &candidate.texts {
                    statement = statement.bind(text);
                }
                // The row is locked since the lookup, so no row means it moved under us.
                let revision = statement
                    .bind(asset.revision)
                    .fetch_optional(&mut *transaction)
                    .await
                    .map_err(|error| write_error(&error))?
                    .ok_or_else(try_again)?;
                ("asset.updated", asset.id.clone(), revision)
            }
            _ => continue,
        };
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            event,
            json!({"asset_id": asset_id, "revision": revision, "source": "import"}),
        )
        .await?;
    }
    let receipt = json!({
        "mode": "commit", "total": rows.len(), "created": create, "updated": update, "unchanged": unchanged,
    });
    save_idempotency(
        &mut transaction,
        IdempotencyRecord {
            actor_id: &identity.id,
            organization_id: &organization_id,
            operation: "assets.import",
            key,
            request_hash: request_hash.as_ref(),
            status: 200,
            body: &receipt,
        },
    )
    .await?;
    // One event per commit: the counts, never the rows.
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "asset.imported",
        json!({"total": rows.len(), "created": create, "updated": update, "unchanged": unchanged}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(receipt).into_response())
}

// ---------------------------------------------------------------------------------------- export

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportQuery {
    q: Option<String>,
    status: Option<String>,
    observed_status: Option<String>,
    tag: Option<String>,
    site_id: Option<String>,
    vendor: Option<String>,
}

/// The listing's own validation (`assets::AssetFilters`), shared so both mean the same.
fn validate_filters(query: &ExportQuery) -> Result<AssetFilters, Problem> {
    let mut errors = FieldErrors::default();
    let filters = AssetFilters::validate(
        &mut errors,
        [
            query.q.as_deref(),
            query.status.as_deref(),
            query.observed_status.as_deref(),
            query.tag.as_deref(),
            query.site_id.as_deref(),
            query.vendor.as_deref(),
        ],
    );
    errors.finish()?;
    Ok(filters)
}

fn any_filter(filters: &AssetFilters) -> bool {
    filters.status.is_some()
        || filters.observed_status.is_some()
        || filters.search.is_some()
        || filters.tag.is_some()
        || filters.site_id.is_some()
        || filters.vendor.is_some()
}

#[derive(FromRow)]
struct ExportRow {
    sort_key: String,
    id: String,
    hostname: String,
    display_name: String,
    management_ip: Option<String>,
    vendor: Option<String>,
    platform: Option<String>,
    model: Option<String>,
    serial_number: Option<String>,
    os_version: Option<String>,
    site: Option<String>,
    rack: Option<String>,
    tenant: Option<String>,
    asset_role: Option<String>,
    environment: Option<String>,
    criticality: Option<String>,
    status: String,
    tags: Value,
}

/// `$1` organization, `$2/$3` keyset position, `$4`..`$9` the listing's filters, `$10` chunk size.
const EXPORT: &str = concat!(
    "SELECT lower(a.hostname) AS sort_key,a.id,a.hostname,a.display_name,a.management_ip,a.vendor,a.platform,a.model,a.serial_number,a.os_version,s.name AS site,a.rack,a.tenant,a.asset_role,a.environment,a.criticality,a.status,a.tags FROM tarantula.assets a LEFT JOIN tarantula.sites s ON s.organization_id=a.organization_id AND s.id=a.site_id WHERE a.organization_id=$1 AND a.deleted_at IS NULL AND (lower(a.hostname),a.id)>($2,$3) AND ",
    asset_filters!(),
    " ORDER BY lower(a.hostname),a.id LIMIT $10"
);

/// `GET .../assets/export`: the live assets of the organization that match the listing's filters,
/// as CSV. Authorization and the audit trail are settled before the first byte; the rows are then
/// read from ONE snapshot in chunks of [`EXPORT_CHUNK`] and sent as they come, so a large
/// inventory is never held in memory. A failure after the response has started aborts the
/// transfer (the client sees a truncated body, never a file that looks complete).
async fn export_assets(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<ExportQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let filters = validate_filters(&query_params(query)?)?;
    let token_hash = bearer_hash(&headers)?;
    // Each streaming export keeps a database connection until it ends: a bounded number may run,
    // and the slot is taken before anything is opened (it travels into the streaming task).
    let Ok(slot) = state.export_slots.clone().try_acquire_owned() else {
        return Ok(export_busy());
    };
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    let access = authorize(
        &state,
        &mut transaction,
        &identity,
        Capability::AssetRead,
        &organization_id,
    )
    .await?;
    // DEC-105: member reads are not audited; a global administrator outside the organization is.
    if !access.member {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "asset.exported",
            json!({"filtered": any_filter(&filters)}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;

    let (sender, receiver) = mpsc::channel(2);
    tokio::spawn(async move {
        // The slot is released when the task ends: finished, failed, abandoned or out of time.
        let _slot = slot;
        let finished = tokio::time::timeout(
            EXPORT_DEADLINE,
            run_export(
                &state,
                &identity,
                &token_hash,
                &organization_id,
                &filters,
                &sender,
            ),
        )
        .await;
        if !matches!(finished, Ok(Ok(()))) {
            let _ = sender
                .send(Err(std::io::Error::other("export aborted")))
                .await;
        }
    });
    let mut response = Response::new(Body::from_stream(ReceiverStream::new(receiver)));
    let response_headers = response.headers_mut();
    response_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    response_headers.insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"assets.csv\""),
    );
    response_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response_headers.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

type ExportSender = mpsc::Sender<Result<Bytes, std::io::Error>>;

async fn push(sender: &ExportSender, chunk: String) -> Result<(), ()> {
    tokio::time::timeout(EXPORT_STALL, sender.send(Ok(Bytes::from(chunk))))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

fn export_busy() -> Response {
    let mut response = Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Export busy",
        "Too many exports are running right now; try again shortly.",
        "export_busy",
    )
    .into_response();
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("5"));
    response
}

async fn run_export(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
    filters: &AssetFilters,
    sender: &ExportSender,
) -> Result<(), ()> {
    let mut transaction = state.database.begin().await.map_err(|_| ())?;
    // One snapshot for the whole file, and nothing here can write.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *transaction)
        .await
        .map_err(|_| ())?;
    set_organization_context(&mut transaction, identity, token_hash, organization_id)
        .await
        .map_err(|_| ())?;
    // The decision again, in the transaction that reads: whatever happened between the first
    // transaction and this one (suspension, revoked vinculo) ends the export before any row.
    require(
        &mut transaction,
        &Subject::of(identity),
        Capability::AssetRead,
        &Target::Organization(organization_id),
        state.now(),
    )
    .await
    .map_err(|_| ())?;
    let mut head = String::from("\u{feff}");
    write_row(&mut head, &COLUMNS.map(str::to_owned));
    push(sender, head).await?;
    let mut after = (String::new(), String::new());
    loop {
        let rows = sqlx::query_as::<_, ExportRow>(EXPORT)
            .bind(organization_id)
            .bind(&after.0)
            .bind(&after.1)
            .bind(&filters.status)
            .bind(&filters.observed_status)
            .bind(&filters.search)
            .bind(&filters.tag)
            .bind(&filters.site_id)
            .bind(&filters.vendor)
            .bind(EXPORT_CHUNK)
            .fetch_all(&mut *transaction)
            .await
            .map_err(|_| ())?;
        let last = rows.len() < EXPORT_CHUNK as usize;
        let mut chunk = String::new();
        for row in &rows {
            let optional = |value: &Option<String>| value.clone().unwrap_or_default();
            write_row(
                &mut chunk,
                &[
                    row.hostname.clone(),
                    row.display_name.clone(),
                    optional(&row.management_ip),
                    optional(&row.vendor),
                    optional(&row.platform),
                    optional(&row.model),
                    optional(&row.serial_number),
                    optional(&row.os_version),
                    optional(&row.site),
                    optional(&row.rack),
                    optional(&row.tenant),
                    optional(&row.asset_role),
                    optional(&row.environment),
                    optional(&row.criticality),
                    row.status.clone(),
                    join_tags(&row.tags),
                ],
            );
        }
        if let Some(row) = rows.last() {
            after = (row.sort_key.clone(), row.id.clone());
        }
        if !chunk.is_empty() {
            push(sender, chunk).await?;
        }
        if last {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Vec<(usize, Vec<String>)> {
        parse_csv(text.as_bytes())
            .expect("well formed")
            .into_iter()
            .map(|record| (record.line, record.cells))
            .collect()
    }

    fn cells(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn every_formula_prefix_is_neutralized_and_restored() {
        for prefix in ["=", "+", "-", "@", "\t", "\r"] {
            let value = format!("{prefix}SUM(1)");
            let out = neutralize(&value);
            assert_eq!(out, format!("'{value}"), "{prefix:?}");
            assert_eq!(restore(&out), value, "{prefix:?}");
        }
        // Data that merely starts with an apostrophe survives the round trip, also before a
        // formula character.
        for value in ["plain", "'plain", "''", "'=x", "''=x", "a=b", "x-y", ""] {
            assert_eq!(restore(&neutralize(value)), value, "{value:?}");
        }
        assert_eq!(neutralize("plain"), "plain");
        assert_eq!(neutralize("'=x"), "''=x");
    }

    /// Every string over a small alphabet that holds the trouble makers, up to five characters:
    /// the export transformation is reversible, and after it no segment (between `;`, which a
    /// spreadsheet in a `;` locale splits cells at) starts with a formula character.
    #[test]
    fn neutralize_is_a_bijection_and_leaves_no_segment_starting_a_formula() {
        let alphabet = ['\'', '=', ';', 'a', '-', '\t', '＝'];
        let mut values = vec![String::new()];
        let mut layer = vec![String::new()];
        for _ in 0..5 {
            layer = layer
                .iter()
                .flat_map(|prefix| alphabet.iter().map(move |c| format!("{prefix}{c}")))
                .collect();
            values.extend(layer.iter().cloned());
        }
        for value in &values {
            let out = neutralize(value);
            assert_eq!(restore(&out), *value, "{value:?} -> {out:?}");
            for segment in out.split(';') {
                assert!(
                    !segment.starts_with(['=', '+', '-', '@', '\t', '\r', '＝', '＋', '－', '＠']),
                    "{value:?} -> {out:?}"
                );
            }
        }
        for value in [
            "a;=cmd",
            "=tag;@t",
            "';=x",
            "''=a;'+b",
            ";",
            ";;=",
            "＋1;＠x",
        ] {
            assert_eq!(restore(&neutralize(value)), value, "{value:?}");
        }
        assert_eq!(neutralize("a;=cmd"), "a;'=cmd");
        assert_eq!(neutralize("=tag;@t"), "'=tag;'@t");
        assert_eq!(
            neutralize("＝1"),
            "'＝1",
            "full-width forms are neutralized too"
        );
    }

    #[test]
    fn a_record_with_more_cells_than_columns_is_refused_at_once() {
        let commas = ",".repeat(2 * 1024 * 1024 - 8);
        assert_eq!(
            parse_csv(format!("h\n{commas}\n").as_bytes()).err(),
            Some(("file", "too_many_columns"))
        );
        // The limit is the number of columns: 16 cells pass, 17 do not.
        let row = |cells: usize| format!("h\n{}\n", vec!["x"; cells].join(","));
        assert!(parse_csv(row(COLUMNS.len()).as_bytes()).is_ok());
        assert_eq!(
            parse_csv(row(COLUMNS.len() + 1).as_bytes()).err(),
            Some(("file", "too_many_columns"))
        );
    }

    #[test]
    fn a_cell_with_a_separator_a_quote_or_a_newline_is_quoted() {
        let mut out = String::new();
        write_row(
            &mut out,
            &cells(&["a,b", "say \"hi\"", "line\nbreak", "plain", "=cmd"]),
        );
        assert_eq!(
            out,
            "\"a,b\",\"say \"\"hi\"\"\",\"line\nbreak\",plain,'=cmd\r\n"
        );
    }

    #[test]
    fn tags_round_trip_with_the_separator_and_the_escape() {
        let tags = json!(["a", "b;c", "d\\e", "\\;"]);
        assert_eq!(
            split_tags(&join_tags(&tags)).unwrap(),
            ["a", "b;c", "d\\e", "\\;"]
        );
        assert_eq!(split_tags("").unwrap(), Vec::<String>::new());
        assert_eq!(split_tags("x\\y"), Err("invalid_format"));
        assert_eq!(split_tags("x\\"), Err("invalid_format"));
        assert_eq!(
            split_tags("a;;b").unwrap(),
            ["a", "", "b"],
            "empty tags are refused later"
        );
    }

    #[test]
    fn the_reader_follows_rfc_4180_with_lf_crlf_and_a_bom() {
        let expected = vec![
            (1, cells(&["a", "b"])),
            (2, cells(&["x,y", "say \"hi\""])),
            (3, cells(&["", ""])),
        ];
        for text in [
            "a,b\n\"x,y\",\"say \"\"hi\"\"\"\n,\n",
            "a,b\r\n\"x,y\",\"say \"\"hi\"\"\"\r\n,\r\n",
            "\u{feff}a,b\n\"x,y\",\"say \"\"hi\"\"\"\n,",
        ] {
            assert_eq!(parse(text), expected, "{text:?}");
        }
    }

    #[test]
    fn a_quoted_newline_stays_in_the_cell_and_moves_the_line_count() {
        assert_eq!(
            parse("h\n\"a\nb\"\nz\n"),
            vec![
                (1, cells(&["h"])),
                (2, cells(&["a\nb"])),
                (4, cells(&["z"]))
            ]
        );
        assert_eq!(
            parse("h\r\n\"a\r\nb\"\r\nz\r\n"),
            vec![
                (1, cells(&["h"])),
                (2, cells(&["a\r\nb"])),
                (4, cells(&["z"]))
            ]
        );
    }

    #[test]
    fn blank_lines_are_skipped_but_a_quoted_empty_cell_is_a_record() {
        assert_eq!(
            parse("a\n\n\"\"\n\nb\n"),
            vec![(1, cells(&["a"])), (3, cells(&[""])), (5, cells(&["b"]))]
        );
    }

    #[test]
    fn malformed_input_is_refused_not_guessed() {
        for text in [
            "a,\"unterminated\n",
            "a,b\"c\n",
            "\"ab\"c\n",
            "a\rb\n",
            "a,\"b\" \n",
        ] {
            assert_eq!(
                parse_csv(text.as_bytes()).err(),
                Some(("file", "malformed_csv")),
                "{text:?}"
            );
        }
        assert_eq!(parse_csv(b"a\0b").err(), Some(("file", "contains_nul")));
        assert_eq!(
            parse_csv(b"a\xff").err(),
            Some(("file", "invalid_encoding"))
        );
        assert_eq!(
            parse_csv(b"\xff\xfea").err(),
            Some(("file", "invalid_encoding"))
        );
    }

    #[test]
    fn the_row_limit_counts_data_rows_not_the_header() {
        let file = |rows: usize| format!("h\n{}", "x\n".repeat(rows));
        assert_eq!(
            parse_csv(file(MAX_ROWS).as_bytes()).unwrap().len(),
            MAX_ROWS + 1
        );
        assert_eq!(
            parse_csv(file(MAX_ROWS + 1).as_bytes()).err(),
            Some(("file", "too_many_rows"))
        );
    }

    #[test]
    fn the_header_must_be_the_known_columns_once_each_in_any_order() {
        let header = |names: &[&str]| Record {
            line: 1,
            cells: cells(names),
        };
        let mut reversed = COLUMNS;
        reversed.reverse();
        let positions = header_positions(&header(&reversed)).unwrap();
        assert_eq!(positions[HOSTNAME], 15);
        assert_eq!(
            header_positions(&header(&[COLUMNS.as_slice(), &["nope"]].concat())).err(),
            Some(("header", "unknown_column"))
        );
        assert_eq!(
            header_positions(&header(&[COLUMNS.as_slice(), &["tags"]].concat())).err(),
            Some(("header", "duplicate_column"))
        );
        assert_eq!(
            header_positions(&header(&COLUMNS[1..])).err(),
            Some(("header", "missing_column"))
        );
    }
}
