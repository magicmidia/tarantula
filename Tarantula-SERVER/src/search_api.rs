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

use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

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
/// The statement of the search runs at most this long (a scan of the scope, with no index): 503 `search_timeout`.
pub(crate) const DEFAULT_TIMEOUT_MS: u32 = 3_000;
const KINDS: [&str; 3] = ["asset", "organization", "user"];
/// The reading of a global administrator without a link is audited once per (account, scope) in this window: the box
/// asks again at every pause in the typing, and one event per ask would drown the trail (precedent: `agent_logs_api`).
const AUDIT_WINDOW: Duration = Duration::from_secs(60);
const AUDIT_TABLE_LIMIT: usize = 10_000;

/// Which (account, scope) was audited when (committed). In memory: a restart forgets, and forgetting only means one more
/// event, never fewer. Scope is the organization id, empty for the whole installation.
type AuditTable = Mutex<HashMap<(String, String), Instant>>;

fn audited() -> &'static AuditTable {
    static LAST: OnceLock<AuditTable> = OnceLock::new();
    LAST.get_or_init(Default::default)
}

/// True while the (account, scope) was audited less than `AUDIT_WINDOW` before `now`. A poisoned lock says false: when in
/// doubt, audit.
fn audited_within_window(table: &AuditTable, account: &str, scope: &str, now: Instant) -> bool {
    let Ok(table) = table.lock() else {
        return false;
    };
    table
        .get(&(account.to_owned(), scope.to_owned()))
        .is_some_and(|at| now.saturating_duration_since(*at) < AUDIT_WINDOW)
}

fn audit_mark(table: &AuditTable, account: &str, scope: &str, now: Instant) {
    let Ok(mut table) = table.lock() else {
        return;
    };
    if table.len() >= AUDIT_TABLE_LIMIT {
        table.retain(|_, at| now.saturating_duration_since(*at) < AUDIT_WINDOW);
    }
    // Full of live entries: not marking means the next search audits again (never fewer events).
    if table.len() < AUDIT_TABLE_LIMIT {
        table.insert((account.to_owned(), scope.to_owned()), now);
    }
}

/// The statement ran past `statement_timeout` (SQLSTATE 57014): the client waits and asks again, it is not a fault.
fn search_timeout() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Search timed out",
        "The search took too long. Refine the text and try again shortly.",
        "search_timeout",
    )
    .with_retry_after(5)
}

/// 1 to `MAX_LIMIT`; absent, not a number or past `i64`: the default.
fn page_limit(raw: Option<&str>) -> i64 {
    match raw.map(str::parse::<i64>) {
        Some(Ok(value)) => value.clamp(1, MAX_LIMIT),
        _ => DEFAULT_LIMIT,
    }
}

#[derive(Deserialize)]
struct SearchQuery {
    q: Option<String>,
    organization_id: Option<String>,
    r#type: Option<String>,
    cursor: Option<String>,
    /// Text on purpose: a number out of range (negative, past `u16`, past `i64`) is adjusted, never a 400.
    limit: Option<String>,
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
      WHERE $3 AND ($2::text IS NULL OR o.id=$2) AND position(p.q in lower(o.name))>0 \
        AND NOT tarantula.second_factor_blocked(o.id) \
    UNION ALL \
    SELECT 'asset', a.id, a.hostname, a.management_ip::text, a.status, a.organization_id, o.name \
      FROM tarantula.assets a \
      JOIN tarantula.organizations o ON o.id=a.organization_id \
      LEFT JOIN tarantula.sites s ON s.organization_id=a.organization_id AND s.id=a.site_id \
      CROSS JOIN p \
      WHERE $4 AND a.deleted_at IS NULL AND ($2::text IS NULL OR a.organization_id=$2) \
        AND NOT tarantula.second_factor_blocked(a.organization_id) \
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
    // A control character (NUL above all) is in no title and no id; PostgreSQL would refuse it as a 503.
    let clean = |text: &str| !text.chars().any(char::is_control);
    ((0..=2).contains(&relevance) && KINDS.contains(&kind.as_str()) && clean(&key) && clean(&id))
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
    let limit = page_limit(query.limit.as_deref());

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    // The scan has no index: it runs at most this long (a lock wait counts), then 503 `search_timeout`. Local to the
    // transaction, so the pooled connection goes back as it came.
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(format!("{}ms", state.search_timeout_ms))
        .execute(&mut *transaction)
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
        .map_err(|error| match &error {
            sqlx::Error::Database(database) if database.code().as_deref() == Some("57014") => {
                search_timeout()
            }
            _ => Problem::unavailable(),
        })?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor =
        has_more.then(|| encode_cursor(rows.last().expect("a full page has a last row")));

    // DEC-105: a member's reading leaves nothing; a global administrator without a link (or across the whole
    // installation) leaves one event with the count, never the text they typed (it may have been pasted from a secret).
    // One per account and scope in `AUDIT_WINDOW`: the event carries the count of the first search of the window.
    let audit_scope = organization_id.as_deref().unwrap_or_default();
    let audit_due = identity.global
        && !member
        && !audited_within_window(audited(), &identity.id, audit_scope, Instant::now());
    if audit_due {
        let details = serde_json::json!({
            "scope": if organization_id.is_some() { "organization" } else { "installation" },
            "count": rows.len(),
            "window_seconds": AUDIT_WINDOW.as_secs(),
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
    if audit_due {
        audit_mark(audited(), &identity.id, audit_scope, Instant::now());
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_audit_window_is_per_account_and_scope_and_ends() {
        let table = AuditTable::default();
        let start = Instant::now();
        assert!(!audited_within_window(&table, "u1", "", start));
        audit_mark(&table, "u1", "", start);
        assert!(audited_within_window(
            &table,
            "u1",
            "",
            start + AUDIT_WINDOW - Duration::from_secs(1)
        ));
        // Control: another account, another scope and the end of the window all audit again.
        assert!(!audited_within_window(&table, "u2", "", start));
        assert!(!audited_within_window(&table, "u1", "org-a", start));
        assert!(!audited_within_window(
            &table,
            "u1",
            "",
            start + AUDIT_WINDOW
        ));
    }

    #[test]
    fn the_limit_is_adjusted_to_the_range_and_never_refused() {
        let adjusted: Vec<i64> = [
            None,
            Some("7"),
            Some("-3"),
            Some("0"),
            Some("9999999"),
            Some("abc"),
            Some(""),
        ]
        .into_iter()
        .map(page_limit)
        .collect();
        assert_eq!(adjusted, vec![20, 7, 1, 1, 50, 20, 20]);
    }
}
