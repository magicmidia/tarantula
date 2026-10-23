//! Account profile (01R-T2, DEC-115): read/edit an account (`GET`/`PATCH /users/{id}`), edit the
//! caller's own profile (`PATCH /auth/me`) and the memberships of an account. The login is
//! immutable; the e-mail is optional, stored lowercase and not unique. Authorization is final here:
//! reading or editing ANOTHER account is for the global administrator only, so there is no
//! organization-scoped path to leak across organizations. Secrets never leave the database.

use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, patch},
};
use ring::digest;
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::{Postgres, Transaction};

use crate::{
    assets::{decode_cursor, encode_cursor},
    auth::{
        authenticate, bearer_hash, idempotency_key, if_match_revision, refresh_session, set_context,
    },
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/users/{user_id}",
            get(get_user)
                .patch(patch_user)
                .layer(DefaultBodyLimit::max(4096)),
        )
        .route("/users/{user_id}/memberships", get(list_user_memberships))
        .route(
            "/auth/me",
            patch(patch_me).layer(DefaultBodyLimit::max(4096)),
        )
}

/// sqlx 0.9 only takes static SQL: the column list is a macro so `concat!` can build the queries.
macro_rules! account_columns {
    () => {
        "id,username,email,display_name,is_global_administrator,status,revision,floor(extract(epoch FROM last_login_at))::bigint"
    };
}

type AccountRow = (
    String,
    String,
    Option<String>,
    String,
    bool,
    String,
    i64,
    Option<i64>,
);

/// What the API shows of an account. No credential, factor or session data.
#[derive(Serialize, Deserialize)]
pub(crate) struct Account {
    id: String,
    username: String,
    email: Option<String>,
    display_name: String,
    is_global_administrator: bool,
    status: String,
    revision: i64,
    last_login_at_unix_seconds: Option<i64>,
}

impl From<AccountRow> for Account {
    fn from(row: AccountRow) -> Self {
        Self {
            id: row.0,
            username: row.1,
            email: row.2,
            display_name: row.3,
            is_global_administrator: row.4,
            status: row.5,
            revision: row.6,
            last_login_at_unix_seconds: row.7,
        }
    }
}

fn etag(revision: i64) -> [(&'static str, String); 1] {
    [("ETag", format!("\"{revision}\""))]
}

/// `Some(None)` = the key was present with `null`; `None` = absent.
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchUserRequest {
    status: Option<String>,
    display_name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    email: Option<Option<String>>,
    /// Accepted only to be refused by name: the login is immutable.
    username: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchMeRequest {
    display_name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    email: Option<Option<String>>,
    username: Option<serde_json::Value>,
    status: Option<serde_json::Value>,
    is_global_administrator: Option<serde_json::Value>,
}

/// The profile fields of a request after trimming/lowercasing and validation.
struct Profile {
    display_name: Option<String>,
    /// `Some(None)` clears the e-mail.
    email: Option<Option<String>>,
}

impl Profile {
    fn is_empty(&self) -> bool {
        self.display_name.is_none() && self.email.is_none()
    }

    fn fields(&self) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if self.display_name.is_some() {
            fields.push("display_name");
        }
        if self.email.is_some() {
            fields.push("email");
        }
        fields
    }

    /// Stable text of the normalized request, the part of the idempotency fingerprint that
    /// describes the profile.
    fn fingerprint(&self) -> String {
        format!("{:?}\0{:?}", self.display_name, self.email)
    }
}

fn validate_profile(
    display_name: Option<String>,
    email: Option<Option<String>>,
    errors: &mut FieldErrors,
) -> Profile {
    let display_name = display_name.map(|value| {
        let value = value.trim().to_owned();
        if value.is_empty() {
            errors.add("display_name", "required");
        } else if value.chars().count() > 120 {
            errors.add("display_name", "too_long");
        } else if value.chars().any(char::is_control) {
            errors.add("display_name", "invalid_format");
        }
        value
    });
    let email = email.map(|value| {
        let value = value.map(|value| value.trim().to_lowercase());
        match value {
            Some(value) if value.is_empty() => None,
            Some(value) => {
                if value.len() > 254 {
                    errors.add("email", "too_long");
                } else if !valid_email(&value) {
                    errors.add("email", "invalid_format");
                }
                Some(value)
            }
            None => None,
        }
    });
    Profile {
        display_name,
        email,
    }
}

/// `local@domain` with an RFC 5322 `atext` local part (no leading, trailing or doubled dots) and a
/// DNS-style domain of letters, digits and inner hyphens. Anything fancier (quoted locals, IP
/// literals, internationalized names) is refused rather than guessed at.
fn valid_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    let atext = |character: char| {
        character.is_ascii_alphanumeric() || "!#$%&'*+/=?^_`{|}~-".contains(character)
    };
    (1..=64).contains(&local.len())
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .chars()
            .all(|character| atext(character) || character == '.')
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

async fn begin(state: &AppState) -> Result<Transaction<'static, Postgres>, Problem> {
    state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())
}

async fn commit(transaction: Transaction<'static, Postgres>) -> Result<(), Problem> {
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())
}

async fn audit_global(
    transaction: &mut Transaction<'static, Postgres>,
    actor_id: &str,
    action: &str,
    details: serde_json::Value,
) -> Result<(), Problem> {
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,$2,'completed',gen_random_uuid()::text,$3)")
        .bind(actor_id)
        .bind(action)
        .bind(details)
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(())
}

async fn get_user(
    State(state): State<AppState>,
    user_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let user_id = path_param(user_id)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = begin(&state).await?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    let account: Account = sqlx::query_as::<_, AccountRow>(concat!(
        "SELECT ",
        account_columns!(),
        " FROM tarantula.users WHERE id=$1"
    ))
    .bind(&user_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?
    .into();
    audit_global(
        &mut transaction,
        &identity.id,
        "user.read",
        serde_json::json!({"user_id": account.id}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    commit(transaction).await?;
    Ok((StatusCode::OK, etag(account.revision), Json(account)))
}

async fn patch_user(
    State(state): State<AppState>,
    user_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<PatchUserRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let user_id = path_param(user_id)?;
    let input = json_body(input)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let mut errors = FieldErrors::default();
    if input.username.is_some() {
        errors.add("username", "immutable");
    }
    if input
        .status
        .as_deref()
        .is_some_and(|status| !matches!(status, "active" | "suspended"))
    {
        errors.add("status", "invalid_value");
    }
    let profile = validate_profile(input.display_name, input.email, &mut errors);
    errors.finish()?;
    if input.status.is_none() && profile.is_empty() {
        return Err(Problem::invalid_request());
    }
    let expected_revision = if_match_revision(&headers)?;
    let key = idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let request_hash = digest::digest(
        &digest::SHA256,
        format!(
            "{user_id}\0{expected_revision}\0{:?}\0{}",
            input.status,
            profile.fingerprint()
        )
        .as_bytes(),
    );

    let mut transaction = begin(&state).await?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:user-update:{}:{key}", identity.id))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, saved_body)) = sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key='' AND operation='users.update' AND idempotency_key=$2",
    )
    .bind(&identity.id)
    .bind(key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    {
        if saved_hash.as_slice() != request_hash.as_ref() {
            return Err(Problem::conflict());
        }
        let account: Account =
            serde_json::from_value(saved_body).map_err(|_| Problem::unavailable())?;
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        commit(transaction).await?;
        return Ok((StatusCode::OK, etag(account.revision), Json(account)));
    }

    let (current_revision, target_is_global) = sqlx::query_as::<_, (i64, bool)>(
        "SELECT revision,is_global_administrator FROM tarantula.users WHERE id=$1 FOR UPDATE",
    )
    .bind(&user_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if current_revision != expected_revision {
        return Err(Problem::precondition_failed());
    }
    if target_is_global && input.status.as_deref() == Some("suspended") {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('tarantula:global-admin-lifecycle'))")
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.users WHERE is_global_administrator AND status='active' AND id<>$1")
            .bind(&user_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        if remaining == 0 {
            return Err(Problem::conflict());
        }
    }
    let (email_present, email_value) = match &profile.email {
        Some(value) => (true, value.as_deref()),
        None => (false, None),
    };
    let account: Account = sqlx::query_as::<_, AccountRow>(concat!(
        "UPDATE tarantula.users SET status=COALESCE($2,status),display_name=COALESCE($3,display_name),email=CASE WHEN $4 THEN $5 ELSE email END,revision=revision+1,updated_at=clock_timestamp() WHERE id=$1 AND revision=$6 RETURNING ",
        account_columns!()
    ))
    .bind(&user_id)
    .bind(input.status.as_deref())
    .bind(profile.display_name.as_deref())
    .bind(email_present)
    .bind(email_value)
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::precondition_failed)?
    .into();
    if input.status.as_deref() == Some("suspended") {
        sqlx::query("UPDATE tarantula.sessions SET revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE user_id=$1 AND revoked_at IS NULL")
            .bind(&user_id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    }
    let body = serde_json::to_value(&account).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,'','users.update',$2,$3,200,$4)")
        .bind(&identity.id)
        .bind(key)
        .bind(request_hash.as_ref())
        .bind(&body)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if input.status.is_some() {
        audit_global(
            &mut transaction,
            &identity.id,
            "user.status_changed",
            serde_json::json!({"user_id": account.id, "status": account.status, "revision": account.revision}),
        )
        .await?;
    }
    if !profile.is_empty() {
        // The fields that changed, never their values (names and e-mails are personal data).
        audit_global(
            &mut transaction,
            &identity.id,
            "user.profile_updated",
            serde_json::json!({"user_id": account.id, "fields": profile.fields(), "revision": account.revision}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    commit(transaction).await?;
    Ok((StatusCode::OK, etag(account.revision), Json(account)))
}

async fn patch_me(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<PatchMeRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let input = json_body(input)?;
    let mut errors = FieldErrors::default();
    if input.username.is_some() {
        errors.add("username", "immutable");
    }
    if input.status.is_some() {
        errors.add("status", "not_editable");
    }
    if input.is_global_administrator.is_some() {
        errors.add("is_global_administrator", "not_editable");
    }
    let profile = validate_profile(input.display_name, input.email, &mut errors);
    errors.finish()?;
    if profile.is_empty() {
        return Err(Problem::invalid_request());
    }
    let expected_revision = if_match_revision(&headers)?;
    let key = idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let request_hash = digest::digest(
        &digest::SHA256,
        format!("{expected_revision}\0{}", profile.fingerprint()).as_bytes(),
    );

    let mut transaction = begin(&state).await?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:own-profile:{}:{key}", identity.id))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, saved_body)) = sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key='' AND operation='auth.profile' AND idempotency_key=$2",
    )
    .bind(&identity.id)
    .bind(key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    {
        if saved_hash.as_slice() != request_hash.as_ref() {
            return Err(Problem::conflict());
        }
        let account: Account =
            serde_json::from_value(saved_body).map_err(|_| Problem::unavailable())?;
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        commit(transaction).await?;
        return Ok((StatusCode::OK, etag(account.revision), Json(account)));
    }
    let (email_present, email_value) = match &profile.email {
        Some(value) => (true, value.as_deref()),
        None => (false, None),
    };
    let account: Account = sqlx::query_as::<_, AccountRow>(concat!(
        "UPDATE tarantula.users SET display_name=COALESCE($2,display_name),email=CASE WHEN $3 THEN $4 ELSE email END,revision=revision+1,updated_at=clock_timestamp() WHERE id=$1 AND revision=$5 AND status='active' RETURNING ",
        account_columns!()
    ))
    .bind(&identity.id)
    .bind(profile.display_name.as_deref())
    .bind(email_present)
    .bind(email_value)
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::precondition_failed)?
    .into();
    let body = serde_json::to_value(&account).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,'','auth.profile',$2,$3,200,$4)")
        .bind(&identity.id)
        .bind(key)
        .bind(request_hash.as_ref())
        .bind(&body)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    sqlx::query("SELECT tarantula.record_account_audit('auth.profile_updated',$1)")
        .bind(serde_json::json!({"fields": profile.fields(), "revision": account.revision}))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    commit(transaction).await?;
    Ok((StatusCode::OK, etag(account.revision), Json(account)))
}

#[derive(Deserialize)]
struct PageQuery {
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(Serialize)]
struct UserMembership {
    organization_id: String,
    organization_name: String,
    organization_status: String,
    role: String,
    status: String,
    revision: i64,
}

#[derive(Serialize)]
struct UserMembershipPage {
    data: Vec<UserMembership>,
    next_cursor: Option<String>,
}

async fn list_user_memberships(
    State(state): State<AppState>,
    user_id: Result<Path<String>, PathRejection>,
    query: Result<Query<PageQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<UserMembershipPage>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let user_id = path_param(user_id)?;
    let query = query_params(query)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let token_hash = bearer_hash(&headers)?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let cursor = query.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut transaction = begin(&state).await?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tarantula.users WHERE id=$1)")
            .bind(&user_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    if !exists {
        return Err(Problem::not_found());
    }
    let mut rows = sqlx::query_as::<_, (String, String, String, String, String, i64)>(
        "SELECT membership.organization_id,organization.name,organization.status,membership.role,membership.status,membership.revision FROM tarantula.memberships membership JOIN tarantula.organizations organization ON organization.id=membership.organization_id WHERE membership.user_id=$1 AND ($2::text IS NULL OR (lower(organization.name),organization.id) > (lower($2),$3)) ORDER BY lower(organization.name),organization.id LIMIT $4",
    )
    .bind(&user_id)
    .bind(cursor.as_ref().map(|value| value.0.as_str()))
    .bind(cursor.as_ref().map(|value| value.1.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = rows
        .last()
        .filter(|_| has_more)
        .map(|last| encode_cursor(&last.1, &last.0));
    audit_global(
        &mut transaction,
        &identity.id,
        "user.memberships_listed",
        serde_json::json!({"user_id": user_id, "count": rows.len()}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    commit(transaction).await?;
    Ok(Json(UserMembershipPage {
        data: rows
            .into_iter()
            .map(|row| UserMembership {
                organization_id: row.0,
                organization_name: row.1,
                organization_status: row.2,
                role: row.3,
                status: row.4,
                revision: row.5,
            })
            .collect(),
        next_cursor,
    }))
}

#[cfg(test)]
mod tests {
    use super::valid_email;

    #[test]
    fn email_format_accepts_ordinary_addresses_and_refuses_the_rest() {
        for good in [
            "ana@example.com",
            "a.b+tag@sub.example.org",
            "x@localhost",
            "a_b-c@d-e.f",
        ] {
            assert!(valid_email(good), "{good}");
        }
        for bad in [
            "plain",
            "a@",
            "@b.example",
            "a@b@c.example",
            "a b@c.example",
            "a@b..example",
            "a@-b.example",
            "a@b-.example",
            ".a@b.example",
            "a.@b.example",
            "a..b@c.example",
            "a@b c.example",
            "a@exa_mple.com",
            "\"quoted\"@x.example",
            "a@[1.2.3.4]",
            "é@x.example",
        ] {
            assert!(!valid_email(bad), "{bad}");
        }
    }
}
