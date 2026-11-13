//! `GET /api/v1/search` (07-T15, DEC-134): the global search of the top bar over assets, organizations and users.
//! The contract is `docs/arquitetura/ond07/07-T15-busca-global.md`. The SERVER is the only place that decides what a
//! person may find: the WEB, the CLI and the TUI send the text and show the rows.
//!
//! Isolation has two layers that both stay: the transaction carries the user, the global flag and the organization
//! (`set_organization_context`), so the forced RLS of `assets`, `users`, `memberships` and `organizations` cuts the rows,
//! and the statement repeats the organization and the membership, so a wrong context would still not widen the answer.
//! The permission of each kind is `authorization::require` (`AssetRead` for assets and `MembershipManage` for users), not
//! a second matrix. Matching is `position(lower(q) in lower(field))`: no `ILIKE`, so `%` and `_` are ordinary characters,
//! and no extension (there is no `pg_trgm`): a scan of the scope, with no index.

use axum::{
    Json, Router,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::{
    assets::optional_id,
    auth::{
        authenticate, bearer_hash, decode_hex, hex, record_member_audit, refresh_session,
        set_context, set_organization_context,
    },
    authorization::{Capability, Subject, Target, require},
    http::{AppState, FieldErrors, Problem, query_params},
    users::clean_text,
};

pub fn routes() -> Router<AppState> {
    Router::new().route("/search", get(search))
}

const DEFAULT_LIMIT: i64 = 20;
const MAX_LIMIT: i64 = 50;
const MIN_QUERY_CHARS: usize = 2;
const MAX_QUERY_CHARS: usize = 64;
const KINDS: [&str; 3] = ["asset", "organization", "user"];

#[derive(Deserialize)]
struct SearchQuery {
    q: Option<String>,
    organization_id: Option<String>,
    r#type: Option<String>,
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(Serialize)]
struct SearchResult {
    r#type: String,
    id: String,
    title: String,
    subtitle: Option<String>,
    status: String,
    organization_id: Option<String>,
    organization_name: Option<String>,
}

#[derive(Serialize)]
struct SearchPage {
    data: Vec<SearchResult>,
    next_cursor: Option<String>,
}

#[derive(FromRow)]
struct Row {
    kind: String,
    id: String,
    title: String,
    subtitle: Option<String>,
    status: String,
    organization_id: Option<String>,
    organization_name: Option<String>,
    relevance: i32,
    sort_key: String,
}

/// `$1` the text, `$2` the organization (null: the installation, global administrator only), `$3/$4/$5` whether to
/// search organizations, assets and users, `$6..$9` the cursor (relevance, lowercase title, kind, id), `$10` the limit.
/// One literal statement: nothing in the SQL text depends on the request.
const STATEMENT: &str = "WITH p AS (SELECT lower($1::text) AS q) \
SELECT kind,id,title,subtitle,status,organization_id,organization_name,relevance,sort_key FROM ( \
  SELECT r.*, \
    CASE WHEN lower(r.title)=p.q OR lower(COALESCE(r.subtitle,''))=p.q THEN 0 \
         WHEN position(p.q in lower(r.title))=1 THEN 1 ELSE 2 END AS relevance, \
    lower(r.title) AS sort_key \
  FROM p CROSS JOIN ( \
    SELECT 'organization'::text AS kind, o.id, o.name AS title, NULL::text AS subtitle, o.status, o.id AS organization_id, o.name AS organization_name \
      FROM tarantula.organizations o CROSS JOIN p \
      WHERE $3 AND position(p.q in lower(o.name))>0 \
    UNION ALL \
    SELECT 'asset', a.id, a.hostname, a.management_ip::text, a.status, a.organization_id, o.name \
      FROM tarantula.assets a \
      JOIN tarantula.organizations o ON o.id=a.organization_id \
      LEFT JOIN tarantula.sites s ON s.organization_id=a.organization_id AND s.id=a.site_id \
      CROSS JOIN p \
      WHERE $4 AND a.deleted_at IS NULL AND ($2::text IS NULL OR a.organization_id=$2) \
        AND (position(p.q in lower(a.hostname))>0 \
          OR position(p.q in lower(a.display_name))>0 \
          OR position(p.q in lower(COALESCE(a.management_ip::text,'')))>0 \
          OR position(p.q in lower(COALESCE(a.vendor,'')))>0 \
          OR position(p.q in lower(COALESCE(a.model,'')))>0 \
          OR position(p.q in lower(COALESCE(s.name,'')))>0 \
          OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(a.tags) tag(value) WHERE position(p.q in lower(tag.value))>0)) \
    UNION ALL \
    SELECT 'user', u.id, u.display_name, u.username, u.status, $2::text, NULL::text \
      FROM tarantula.users u CROSS JOIN p \
      WHERE $5 AND (position(p.q in lower(u.username))>0 OR position(p.q in lower(u.display_name))>0) \
        AND ($2::text IS NULL OR EXISTS (SELECT 1 FROM tarantula.memberships m WHERE m.organization_id=$2 AND m.user_id=u.id AND m.status='active')) \
  ) r \
) ranked \
WHERE $6::int IS NULL OR (relevance,sort_key,kind,id) > ($6,$7,$8,$9) \
ORDER BY relevance,sort_key,kind,id LIMIT $10";

/// Cursor: the position of the last row, as hexadecimal JSON like the other cursors. It carries no scope: whatever it
/// says, the next page is read again under the caller's context and permissions.
fn encode_cursor(row: &Row) -> String {
    hex(
        &serde_json::to_vec(&(row.relevance, &row.sort_key, &row.kind, &row.id))
            .expect("cursor serialization"),
    )
}

fn decode_cursor(value: &str) -> Option<(i32, String, String, String)> {
    if value.len() > 1024 {
        return None;
    }
    let (relevance, key, kind, id): (i32, String, String, String) =
        serde_json::from_slice(&decode_hex(value)?).ok()?;
    ((0..=2).contains(&relevance) && KINDS.contains(&kind.as_str()))
        .then_some((relevance, key, kind, id))
}

async fn search(
    State(state): State<AppState>,
    query: Result<Query<SearchQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<SearchPage>, Problem> {
    // 401 before anything: a malformed query never reaches an unauthenticated caller.
    let identity = authenticate(&state.database, &headers).await?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;

    let mut errors = FieldErrors::default();
    let text = match query
        .q
        .as_deref()
        .map(|raw| clean_text(raw, MAX_QUERY_CHARS))
    {
        Some(Ok(text)) if text.chars().count() < MIN_QUERY_CHARS => {
            errors.add("q", "too_short");
            String::new()
        }
        Some(Ok(text)) => text,
        Some(Err(code)) => {
            errors.add("q", code);
            String::new()
        }
        None => {
            errors.add("q", "required");
            String::new()
        }
    };
    let organization_id = errors.check("organization_id", optional_id(query.organization_id));
    if organization_id.is_none() && !identity.global {
        errors.add("organization_id", "required");
    }
    let only = match query.r#type.as_deref() {
        None => None,
        Some(kind) if KINDS.contains(&kind) => Some(kind),
        Some(_) => {
            errors.add("type", "invalid_value");
            None
        }
    };
    let cursor = match query.cursor.as_deref().map(decode_cursor) {
        None => None,
        Some(Some(cursor)) => Some(cursor),
        Some(None) => {
            errors.add("cursor", "invalid_format");
            None
        }
    };
    errors.finish()?;
    let limit = query
        .limit
        .map_or(DEFAULT_LIMIT, i64::from)
        .clamp(1, MAX_LIMIT);

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    let subject = Subject::of(&identity);
    let mut member = false;
    let mut may_read_users = identity.global;
    match organization_id.as_deref() {
        Some(organization) => {
            set_organization_context(&mut transaction, &identity, &token_hash, organization)
                .await?;
            // The gate of the organization: 404 for one the caller cannot see, 403 for a suspended one.
            let target = Target::Organization(organization);
            member = require(
                &mut transaction,
                &subject,
                Capability::AssetRead,
                &target,
                state.now(),
            )
            .await?
            .member;
            if !identity.global {
                may_read_users = match require(
                    &mut transaction,
                    &subject,
                    Capability::MembershipManage,
                    &target,
                    state.now(),
                )
                .await
                {
                    Ok(_) => true,
                    Err(problem) if problem.status() == StatusCode::FORBIDDEN => false,
                    Err(problem) => return Err(problem),
                };
            }
        }
        None => set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?,
    }
    if only == Some("user") && !may_read_users {
        return Err(Problem::forbidden());
    }
    let wants = |kind: &str| only.is_none_or(|only| only == kind);
    let (search_users, search_assets, search_organizations) = (
        wants("user") && may_read_users,
        wants("asset"),
        wants("organization"),
    );

    let mut rows = sqlx::query_as::<_, Row>(STATEMENT)
        .bind(&text)
        .bind(organization_id.as_deref())
        .bind(search_organizations)
        .bind(search_assets)
        .bind(search_users)
        .bind(cursor.as_ref().map(|value| value.0))
        .bind(cursor.as_ref().map(|value| value.1.as_str()))
        .bind(cursor.as_ref().map(|value| value.2.as_str()))
        .bind(cursor.as_ref().map(|value| value.3.as_str()))
        .bind(limit + 1)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor =
        has_more.then(|| encode_cursor(rows.last().expect("a full page has a last row")));

    // DEC-105: a member's reading leaves nothing; a global administrator without a link (or across the whole
    // installation) leaves one event with the count, never the text they typed (it may have been pasted from a secret).
    if identity.global && !member {
        let details = serde_json::json!({
            "scope": if organization_id.is_some() { "organization" } else { "installation" },
            "count": rows.len(),
        });
        match organization_id.as_deref() {
            Some(organization) => {
                record_member_audit(
                    &mut transaction,
                    &identity,
                    organization,
                    "search.performed",
                    details,
                )
                .await?;
            }
            None => {
                sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,'search.performed','completed',gen_random_uuid()::text,$2)")
                    .bind(&identity.id)
                    .bind(details)
                    .execute(&mut *transaction)
                    .await
                    .map_err(|_| Problem::unavailable())?;
            }
        }
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(SearchPage {
        data: rows
            .into_iter()
            .map(|row| SearchResult {
                r#type: row.kind,
                id: row.id,
                title: row.title,
                subtitle: row.subtitle,
                status: row.status,
                organization_id: row.organization_id,
                organization_name: row.organization_name,
            })
            .collect(),
        next_cursor,
    }))
}
