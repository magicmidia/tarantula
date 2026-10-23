use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Json,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use totp_rs::{Algorithm, Builder, Secret};
use zeroize::Zeroizing;

use crate::{
    blocked_passwords::BlocklistError,
    credentials::{
        decrypt_totp_secret, encrypt_totp_secret, hash_password, verify_password, verify_totp,
    },
    http::{AppState, FieldErrors, Problem, json_body, path_param, query_params},
};

pub fn routes() -> axum::Router<AppState> {
    axum::Router::new()
        .route(
            "/auth/login",
            post(login).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/auth/password",
            post(change_password).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/auth/totp",
            post(rotate_totp).layer(DefaultBodyLimit::max(4096)),
        )
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me))
        .route(
            "/users",
            get(list_users)
                .post(create_user)
                .layer(DefaultBodyLimit::max(16_384)),
        )
        .route(
            "/users/{user_id}",
            axum::routing::patch(update_user_status).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/organizations",
            get(organizations)
                .post(create_organization)
                .layer(DefaultBodyLimit::max(16_384)),
        )
        .route(
            "/organizations/{organization_id}",
            axum::routing::patch(update_organization_status).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/organizations/{organization_id}/memberships",
            get(list_memberships)
                .post(create_membership)
                .layer(DefaultBodyLimit::max(16_384)),
        )
        .route(
            "/organizations/{organization_id}/memberships/{user_id}",
            axum::routing::patch(update_membership).layer(DefaultBodyLimit::max(16_384)),
        )
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
    totp: String,
}

#[derive(Deserialize)]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
    totp: String,
}

#[derive(Deserialize)]
struct RotateTotpRequest {
    current_password: String,
    current_totp: String,
    new_secret_base32: String,
    new_totp: String,
}

#[derive(Serialize)]
struct LoginResponse {
    token: String,
    token_type: &'static str,
    expires_in: u32,
    /// DEC-108 #3: the account must replace a password never checked remotely before anything else.
    must_change_password: bool,
}

#[derive(Serialize)]
struct UserResponse {
    id: String,
    username: String,
    display_name: String,
    is_global_administrator: bool,
    must_change_password: bool,
    /// DEC-111: only while a change is pending. Where the administrator can switch the check off.
    #[serde(skip_serializing_if = "Option::is_none")]
    password_check_organizations: Option<Vec<PasswordCheckOrganization>>,
}

#[derive(Serialize)]
struct PasswordCheckOrganization {
    id: String,
    name: String,
}

#[derive(Deserialize, Serialize)]
struct OrganizationResponse {
    id: String,
    name: String,
    status: String,
    revision: i64,
}

#[derive(Deserialize, Serialize)]
struct MembershipResponse {
    user_id: String,
    username: String,
    display_name: String,
    role: String,
    status: String,
    revision: i64,
}

#[derive(Deserialize)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(Serialize)]
struct ListPage<T> {
    data: Vec<T>,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct CreateMembershipRequest {
    username: String,
    role: String,
}

#[derive(Deserialize)]
struct UpdateMembershipRequest {
    role: String,
    status: String,
}

#[derive(Clone)]
pub(crate) struct Identity {
    pub(crate) id: String,
    pub(crate) global: bool,
    /// Derived from the database on every request (never session state): the account has an active
    /// link to an active organization with the remote check on and its password was not checked.
    pub(crate) password_change_required: bool,
}

async fn login(
    State(state): State<AppState>,
    input: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let input = json_body(input)?;
    let username = normalize_username(&input.username);
    let password = Zeroizing::new(input.password);
    if username.is_empty() || username.len() > 64 || password.len() > 1024 || input.totp.len() > 16
    {
        return Err(Problem::unauthorized());
    }
    if state.totp_key.is_none() {
        return Err(Problem::unavailable());
    }
    if let Some((_, seconds)) =
        sqlx::query_as::<_, (i32, i32)>("SELECT * FROM tarantula.login_throttle_status($1)")
            .bind(&username)
            .fetch_optional(&state.database)
            .await
            .map_err(|_| Problem::unavailable())?
        && seconds > 0
    {
        return Err(Problem::throttled());
    }

    let account = sqlx::query_as::<_, (String, String, Vec<u8>, i64, bool, String)>(
        "SELECT * FROM tarantula.login_identity($1)",
    )
    .bind(&username)
    .fetch_optional(&state.database)
    .await
    .map_err(|_| Problem::unavailable())?;
    let Some((user_id, password_hash, encrypted_secret, last_step, global, status)) = account
    else {
        let _ = crate::credentials::hash_password("tarantula-placeholder-login-password");
        let _ = sqlx::query("SELECT * FROM tarantula.login_failed_attempt($1)")
            .bind(&username)
            .fetch_optional(&state.database)
            .await;
        return Err(Problem::unauthorized());
    };
    if !verify_password(&password, &password_hash) || status != "active" {
        let _ = sqlx::query("SELECT * FROM tarantula.login_failed_attempt($1)")
            .bind(&username)
            .fetch_optional(&state.database)
            .await;
        return Err(Problem::unauthorized());
    }
    let key = state.totp_key.as_ref().ok_or_else(Problem::unavailable)?;
    let secret = decrypt_totp_secret(key, &encrypted_secret).map_err(|_| Problem::unavailable())?;
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(username.clone())
        .build()
        .map_err(|_| Problem::unavailable())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Problem::unavailable())?
        .as_secs();
    let Some(step) = verify_totp(&totp, &input.totp, now, last_step) else {
        let _ = sqlx::query("SELECT * FROM tarantula.login_failed_attempt($1)")
            .bind(&username)
            .fetch_optional(&state.database)
            .await;
        return Err(Problem::unauthorized());
    };
    let mut token_bytes = Zeroizing::new(vec![0_u8; 32]);
    SystemRandom::new()
        .fill(&mut token_bytes)
        .map_err(|_| Problem::unavailable())?;
    let token = hex(&token_bytes);
    let token_hash = digest::digest(&digest::SHA256, &token_bytes);
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &user_id, global, token_hash.as_ref()).await?;
    let consumed: bool = sqlx::query_scalar("SELECT tarantula.consume_totp_step($1,$2)")
        .bind(&user_id)
        .bind(step as i64)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if !consumed {
        return Err(Problem::unauthorized());
    }
    // DEC-111: the DATABASE marks the session on insert (trigger `sessions_mark_pending`); this
    // call only tells the response what the trigger will decide in this same transaction.
    // (No RETURNING: the SELECT policy of `sessions` cannot see the row of the statement itself.)
    let must_change_password: bool =
        sqlx::query_scalar("SELECT tarantula.password_change_pending($1)")
            .bind(&user_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '8 hours')")
        .bind(token_hash.as_ref()).bind(&user_id).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    sqlx::query("SELECT tarantula.login_clear_failures($1)")
        .bind(&username)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id) VALUES ($1,'auth.login','completed',gen_random_uuid()::text)")
        .bind(&user_id).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((
        StatusCode::OK,
        Json(LoginResponse {
            token,
            token_type: "Bearer",
            expires_in: 8 * 60 * 60,
            must_change_password,
        }),
    ))
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<StatusCode, Problem> {
    let identity = authenticate_unrestricted(&state.database, &headers).await?;
    let hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &hash).await?;
    sqlx::query("UPDATE tarantula.sessions SET revoked_at=clock_timestamp() WHERE token_hash=$1 AND user_id=$2")
        .bind(hash).bind(&identity.id).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id) VALUES ($1,'auth.logout','completed',gen_random_uuid()::text)")
        .bind(&identity.id).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<ChangePasswordRequest>, JsonRejection>,
) -> Result<StatusCode, Problem> {
    let identity = authenticate_unrestricted(&state.database, &headers).await?;
    let input = json_body(input)?;
    let token_hash = bearer_hash(&headers)?;
    let current_password = Zeroizing::new(input.current_password);
    let new_password = Zeroizing::new(input.new_password);
    let totp_code = Zeroizing::new(input.totp);
    crate::password_policy::validate_password(&new_password)
        .map_err(|_| Problem::password_policy())?;
    if current_password.len() > 1024
        || totp_code.len() != 6
        || !totp_code.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(Problem::invalid_request());
    }
    let blocklist = state
        .password_blocklist
        .as_ref()
        .ok_or_else(Problem::unavailable)?;
    match blocklist.validate(&new_password) {
        Ok(()) => {}
        Err(BlocklistError::Blocked) => return Err(Problem::password_blocked()),
        Err(_) => return Err(Problem::unavailable()),
    }
    let totp_key = state.totp_key.as_ref().ok_or_else(Problem::unavailable)?;

    // 1. Short transaction: the account, the throttle, the CURRENT password and the TOTP code,
    //    failures recorded as before, nothing consumed. A caller who cannot prove both factors
    //    never reaches the remote service, and the code is judged at its own time, not after the
    //    network round trip. An advisory lock per account (released at the commit, BEFORE the
    //    network) serializes this Argon2 work and closes the throttle race: parallel guesses
    //    cannot all read the same failure count. It is an advisory lock and not `FOR UPDATE` on
    //    purpose: row locks are granted in queue order, so the update that spends the code after a
    //    refusal would wait behind every queued request and all of them would read the code as
    //    unspent.
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:password-change:{}", identity.id))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    let account = sqlx::query_as::<_, (String, String, Vec<u8>, i64, String)>(
        "SELECT username,password_hash,encrypted_totp_secret,last_totp_step,status FROM tarantula.users WHERE id=$1",
    )
    .bind(&identity.id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::unauthorized)?;
    let (username, password_hash, encrypted_secret, last_step, status) = account;
    if status != "active" {
        return Err(Problem::unauthorized());
    }
    if let Some((_, seconds)) =
        sqlx::query_as::<_, (i32, i32)>("SELECT * FROM tarantula.login_throttle_status($1)")
            .bind(&username)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?
        && seconds > 0
    {
        return Err(Problem::throttled());
    }
    if !verify_password(&current_password, &password_hash) {
        sqlx::query("SELECT * FROM tarantula.login_failed_attempt($1)")
            .bind(&username)
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Err(Problem::password_change_unauthorized());
    }

    let secret =
        decrypt_totp_secret(totp_key, &encrypted_secret).map_err(|_| Problem::unavailable())?;
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(username.clone())
        .build()
        .map_err(|_| Problem::unavailable())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Problem::unavailable())?
        .as_secs();
    let Some(step) = verify_totp(&totp, &totp_code, now, last_step) else {
        sqlx::query("SELECT * FROM tarantula.login_failed_attempt($1)")
            .bind(&username)
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Err(Problem::password_change_unauthorized());
    };
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;

    // 2. DEC-098: the remote check, outside any transaction (no connection is held while the
    //    service answers), after both factors and before the Argon2 work of the new hash.
    //    When the service itself refuses the password the TOTP step is consumed (one code, one
    //    query with a definite answer); when it cannot answer (503) the code stays usable.
    let remote_verified =
        crate::password_check::enforce(&state, &identity, &token_hash, &new_password, step as i64)
            .await?;
    let new_password_hash = hash_password(&new_password).map_err(|_| Problem::unavailable())?;

    // 3. Second transaction: lock the row and confirm that nothing the first one relied on has
    //    moved (the hash and the last TOTP step are compared as stored; no second Argon2). A
    //    concurrent change or reuse of the code answers 409 and changes nothing.
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    let (current_hash, current_step, current_status) = sqlx::query_as::<_, (String, i64, String)>(
        "SELECT password_hash,last_totp_step,status FROM tarantula.users WHERE id=$1 FOR UPDATE",
    )
    .bind(&identity.id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::unauthorized)?;
    if current_status != "active" {
        return Err(Problem::unauthorized());
    }
    if current_hash != password_hash || current_step != last_step {
        return Err(Problem::password_change_conflict());
    }
    let changed: bool = sqlx::query_scalar("SELECT tarantula.change_own_password($1,$2,$3,$4,$5)")
        .bind(&identity.id)
        .bind(new_password_hash)
        .bind(step as i64)
        .bind(&token_hash)
        .bind(remote_verified)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if !changed {
        return Err(Problem::unauthorized());
    }
    sqlx::query("SELECT tarantula.login_clear_failures($1)")
        .bind(&username)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id) VALUES ($1,'auth.password_changed','completed',gen_random_uuid()::text)")
        .bind(&identity.id)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<RotateTotpRequest>, JsonRejection>,
) -> Result<StatusCode, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let input = json_body(input)?;
    let token_hash = bearer_hash(&headers)?;
    let password = Zeroizing::new(input.current_password);
    let current_code = Zeroizing::new(input.current_totp);
    let encoded_secret = Zeroizing::new(input.new_secret_base32);
    let new_code = Zeroizing::new(input.new_totp);
    if password.len() > 1024
        || encoded_secret.len() != 32
        || current_code.len() != 6
        || new_code.len() != 6
        || !current_code.bytes().all(|byte| byte.is_ascii_digit())
        || !new_code.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(Problem::invalid_request());
    }
    let key = state.totp_key.as_ref().ok_or_else(Problem::unavailable)?;
    let new_secret =
        Secret::try_from_base32(encoded_secret.as_str()).map_err(|_| Problem::invalid_request())?;
    if new_secret.as_bytes().len() != 20 {
        return Err(Problem::invalid_request());
    }
    let encrypted_new_secret =
        encrypt_totp_secret(key, new_secret.as_bytes()).map_err(|_| Problem::unavailable())?;

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    let (username, password_hash, encrypted_old_secret, last_step, status) =
        sqlx::query_as::<_, (String, String, Vec<u8>, i64, String)>(
            "SELECT username,password_hash,encrypted_totp_secret,last_totp_step,status FROM tarantula.users WHERE id=$1 FOR UPDATE",
        )
        .bind(&identity.id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?
        .ok_or_else(Problem::unauthorized)?;
    if status != "active" {
        return Err(Problem::unauthorized());
    }
    if let Some((_, seconds)) =
        sqlx::query_as::<_, (i32, i32)>("SELECT * FROM tarantula.login_throttle_status($1)")
            .bind(&username)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?
        && seconds > 0
    {
        return Err(Problem::throttled());
    }
    if !verify_password(&password, &password_hash) {
        sqlx::query("SELECT * FROM tarantula.login_failed_attempt($1)")
            .bind(&username)
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Err(Problem::factor_rotation_unauthorized());
    }

    let old_secret =
        decrypt_totp_secret(key, &encrypted_old_secret).map_err(|_| Problem::unavailable())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Problem::unavailable())?
        .as_secs();
    let old_totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(old_secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(username.clone())
        .build()
        .map_err(|_| Problem::unavailable())?;
    let new_totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(new_secret.as_bytes().to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(username.clone())
        .build()
        .map_err(|_| Problem::invalid_request())?;
    let Some(old_step) = verify_totp(&old_totp, &current_code, now, last_step) else {
        sqlx::query("SELECT * FROM tarantula.login_failed_attempt($1)")
            .bind(&username)
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Err(Problem::factor_rotation_unauthorized());
    };
    let Some(new_step) = verify_totp(&new_totp, &new_code, now, last_step) else {
        sqlx::query("SELECT * FROM tarantula.login_failed_attempt($1)")
            .bind(&username)
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Err(Problem::factor_rotation_unauthorized());
    };
    let changed: bool = sqlx::query_scalar("SELECT tarantula.rotate_own_totp($1,$2,$3,$4,$5)")
        .bind(&identity.id)
        .bind(encrypted_new_secret)
        .bind(last_step)
        .bind(old_step.max(new_step) as i64)
        .bind(&token_hash)
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if !changed {
        return Err(Problem::unauthorized());
    }
    sqlx::query("SELECT tarantula.login_clear_failures($1)")
        .bind(&username)
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id) VALUES ($1,'auth.totp_rotated','completed',gen_random_uuid()::text)")
        .bind(&identity.id).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<UserResponse>, Problem> {
    let identity = authenticate_unrestricted(&state.database, &headers).await?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    let user = sqlx::query_as::<_, (String, String, String, bool)>(
        "SELECT id,username,display_name,is_global_administrator FROM tarantula.users WHERE id=$1",
    )
    .bind(&identity.id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let password_check_organizations = if identity.password_change_required {
        let rows = sqlx::query_as::<_, (String, String)>(
            "SELECT id,name FROM tarantula.password_check_organizations($1)",
        )
        .bind(&identity.id)
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
        Some(
            rows.into_iter()
                .map(|(id, name)| PasswordCheckOrganization { id, name })
                .collect(),
        )
    } else {
        None
    };
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(UserResponse {
        id: user.0,
        username: user.1,
        display_name: user.2,
        is_global_administrator: user.3,
        must_change_password: identity.password_change_required,
        password_check_organizations,
    }))
}

#[derive(Serialize, Deserialize)]
struct AdminUserResponse {
    id: String,
    username: String,
    email: Option<String>,
    display_name: String,
    is_global_administrator: bool,
    status: String,
    revision: i64,
}

#[derive(Deserialize)]
struct CreateUserRequest {
    username: String,
    email: Option<String>,
    display_name: String,
    password: String,
    totp_secret_base32: String,
    totp_code: String,
    is_global_administrator: bool,
}

async fn list_users(
    State(state): State<AppState>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<ListPage<AdminUserResponse>>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let query = query_params(query)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let cursor = query
        .cursor
        .as_deref()
        .map(crate::assets::decode_cursor)
        .transpose()?;
    let users = sqlx::query_as::<_, (String, String, Option<String>, String, bool, String, i64)>(
        "SELECT id,username,email,display_name,is_global_administrator,status,revision FROM tarantula.users WHERE ($1::text IS NULL OR (lower(username),id) > (lower($1),$2)) ORDER BY lower(username),id LIMIT $3",
    )
    .bind(cursor.as_ref().map(|value| value.0.as_str()))
    .bind(cursor.as_ref().map(|value| value.1.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let mut users = users;
    let has_more = users.len() as i64 > limit;
    if has_more {
        users.truncate(limit as usize);
    }
    let next_cursor = has_more.then(|| {
        let last = users.last().expect("non-empty page when has_more");
        crate::assets::encode_cursor(&last.1, &last.0)
    });
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,'user.listed','completed',gen_random_uuid()::text,jsonb_build_object('count',$2))")
        .bind(&identity.id).bind(users.len() as i64).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(ListPage {
        data: users
            .into_iter()
            .map(|row| AdminUserResponse {
                id: row.0,
                username: row.1,
                email: row.2,
                display_name: row.3,
                is_global_administrator: row.4,
                status: row.5,
                revision: row.6,
            })
            .collect(),
        next_cursor,
    }))
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<CreateUserRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let input = json_body(input)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let CreateUserRequest {
        username: raw_username,
        email: raw_email,
        display_name: raw_display_name,
        password: raw_password,
        totp_secret_base32: raw_secret,
        totp_code: raw_code,
        is_global_administrator,
    } = input;
    let password = Zeroizing::new(raw_password);
    let encoded_secret = Zeroizing::new(raw_secret);
    let totp_code = Zeroizing::new(raw_code);
    let username = normalize_username(&raw_username);
    let display_name = raw_display_name.trim();
    let email = raw_email
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let mut errors = FieldErrors::default();
    if username.is_empty() {
        errors.add("username", "required");
    } else if !valid_username(&username) {
        errors.add("username", "invalid_format");
    }
    if display_name.is_empty() {
        errors.add("display_name", "required");
    } else if display_name.chars().count() > 120 {
        errors.add("display_name", "too_long");
    }
    if email.is_some_and(|value| value.len() > 254) {
        errors.add("email", "too_long");
    } else if email.is_some_and(|value| value.chars().any(char::is_control)) {
        errors.add("email", "invalid_format");
    }
    if encoded_secret.len() != 32 {
        errors.add("totp_secret_base32", "invalid_format");
    }
    if totp_code.len() != 6 || !totp_code.bytes().all(|byte| byte.is_ascii_digit()) {
        errors.add("totp_code", "invalid_format");
    }
    errors.finish()?;
    crate::password_policy::validate_password(&password).map_err(|_| Problem::password_policy())?;
    let key = idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let fingerprint = user_request_fingerprint(UserRequestFingerprint {
        actor: &identity.id,
        username: &username,
        email,
        display_name,
        password: &password,
        totp_secret: &encoded_secret,
        global: is_global_administrator,
        key: state.totp_key.as_ref().ok_or_else(Problem::unavailable)?,
    });

    // Replay lookup precedes one-time-code validation so an accepted operation remains
    // idempotent after the TOTP step has been consumed or rolled over.
    if let Some(response) =
        user_creation_replay(&state, &identity, &token_hash, key, &fingerprint).await?
    {
        return Ok((StatusCode::CREATED, Json(response)));
    }

    let blocklist = state
        .password_blocklist
        .as_ref()
        .ok_or_else(Problem::unavailable)?;
    match blocklist.validate(&password) {
        Ok(()) => {}
        Err(BlocklistError::Blocked) => return Err(Problem::password_blocked()),
        Err(_) => return Err(Problem::unavailable()),
    }
    let password_hash = hash_password(&password).map_err(|_| Problem::unavailable())?;
    let secret = Secret::try_from_base32(encoded_secret.as_str())
        .ok()
        .filter(|secret| secret.as_bytes().len() == 20)
        .ok_or_else(|| Problem::invalid_field("totp_secret_base32", "invalid_format"))?;
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.as_bytes().to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(username.clone())
        .build()
        .map_err(|_| Problem::invalid_request())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Problem::unavailable())?
        .as_secs();
    let step = verify_totp(&totp, &totp_code, now, -1).ok_or_else(Problem::unauthorized)?;
    let encrypted_secret = encrypt_totp_secret(
        state.totp_key.as_ref().ok_or_else(Problem::unavailable)?,
        secret.as_bytes(),
    )
    .map_err(|_| Problem::unavailable())?;

    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    lock_user_idempotency(&mut transaction, &identity.id, key).await?;
    if let Some(response) =
        load_user_creation_replay(&mut transaction, &identity.id, key, &fingerprint).await?
    {
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        return Ok((StatusCode::CREATED, Json(response)));
    }
    let created = sqlx::query_as::<_, (String, String, Option<String>, String, bool, String, i64)>(
        "INSERT INTO tarantula.users(username,email,display_name,password_hash,encrypted_totp_secret,last_totp_step,is_global_administrator) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id,username,email,display_name,is_global_administrator,status,revision",
    )
    .bind(&username).bind(email).bind(display_name).bind(password_hash).bind(encrypted_secret).bind(step as i64).bind(is_global_administrator)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| {
        if matches!(&error, sqlx::Error::Database(database) if database.code().as_deref() == Some("23505")) {
            Problem::username_exists()
        } else {
            Problem::unavailable()
        }
    })?;
    let response = AdminUserResponse {
        id: created.0,
        username: created.1,
        email: created.2,
        display_name: created.3,
        is_global_administrator: created.4,
        status: created.5,
        revision: created.6,
    };
    let body = serde_json::to_value(&response).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,'','users.create',$2,$3,201,$4)")
        .bind(&identity.id).bind(key).bind(&fingerprint).bind(&body).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,'user.created','completed',gen_random_uuid()::text,jsonb_build_object('user_id',$2,'is_global_administrator',$3))")
        .bind(&identity.id).bind(&response.id).bind(response.is_global_administrator).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::CREATED, Json(response)))
}

async fn user_creation_replay(
    state: &AppState,
    identity: &Identity,
    token_hash: &[u8],
    key: &str,
    fingerprint: &[u8],
) -> Result<Option<AdminUserResponse>, Problem> {
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, token_hash).await?;
    lock_user_idempotency(&mut transaction, &identity.id, key).await?;
    let response =
        load_user_creation_replay(&mut transaction, &identity.id, key, fingerprint).await?;
    if response.is_some() {
        refresh_session(&mut transaction, &identity.id, token_hash).await?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(response)
}

async fn lock_user_idempotency(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor_id: &str,
    key: &str,
) -> Result<(), Problem> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:user-create:{actor_id}:{key}"))
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(())
}

async fn load_user_creation_replay(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor_id: &str,
    key: &str,
    fingerprint: &[u8],
) -> Result<Option<AdminUserResponse>, Problem> {
    let saved = sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key='' AND operation='users.create' AND idempotency_key=$2")
        .bind(actor_id).bind(key).fetch_optional(&mut **transaction).await.map_err(|_| Problem::unavailable())?;
    let Some((saved_fingerprint, body)) = saved else {
        return Ok(None);
    };
    if saved_fingerprint.as_slice() != fingerprint {
        return Err(Problem::conflict());
    }
    serde_json::from_value(body)
        .map(Some)
        .map_err(|_| Problem::unavailable())
}

struct UserRequestFingerprint<'a> {
    actor: &'a str,
    username: &'a str,
    email: Option<&'a str>,
    display_name: &'a str,
    password: &'a str,
    totp_secret: &'a str,
    global: bool,
    key: &'a [u8; 32],
}

fn user_request_fingerprint(input: UserRequestFingerprint<'_>) -> Vec<u8> {
    let mut payload = Zeroizing::new(Vec::new());
    for field in [
        input.actor.as_bytes(),
        input.username.as_bytes(),
        input.email.unwrap_or("").as_bytes(),
        input.display_name.as_bytes(),
        input.password.as_bytes(),
        input.totp_secret.as_bytes(),
    ] {
        payload.extend_from_slice(&(field.len() as u64).to_be_bytes());
        payload.extend_from_slice(field);
    }
    payload.push(u8::from(input.global));
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, input.key), &payload)
        .as_ref()
        .to_vec()
}

/// Canonical login form (DEC-095): surrounding whitespace removed and lowercased. Every reader
/// or writer of `users.username` and `login_throttles.username` must call this; the database
/// CHECK `users_username_normalized` is the backstop, so the output must always satisfy
/// `lower(btrim(x)) = x` (Unicode lowercasing keeps that true for non-ASCII input as well).
pub fn normalize_username(value: &str) -> String {
    value.trim().to_lowercase()
}

/// Login format shared by account creation and the console bootstrap: 3-64 bytes, lowercase
/// ASCII letters, digits, `.`, `_`, `-`, starting alphanumeric (applied after `normalize_username`).
pub fn valid_username(value: &str) -> bool {
    (3..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

#[derive(Deserialize)]
struct UpdateStatusRequest {
    status: String,
}

async fn update_user_status(
    State(state): State<AppState>,
    user_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<UpdateStatusRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let user_id = path_param(user_id)?;
    let input = json_body(input)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    if !matches!(input.status.as_str(), "active" | "suspended") {
        return Err(Problem::invalid_field("status", "invalid_value"));
    }
    let expected_revision = if_match_revision(&headers)?;
    let key = idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let request_hash = digest::digest(
        &digest::SHA256,
        format!("{user_id}\0{}\0{expected_revision}", input.status).as_bytes(),
    );
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("tarantula:user-status:{}:{}", identity.id, key))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, saved_body)) = sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key='' AND operation='users.status' AND idempotency_key=$2")
        .bind(&identity.id).bind(key).fetch_optional(&mut *transaction).await.map_err(|_| Problem::unavailable())? {
        if saved_hash.as_slice() != request_hash.as_ref() { return Err(Problem::conflict()); }
        let response: AdminUserResponse = serde_json::from_value(saved_body).map_err(|_| Problem::unavailable())?;
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction.commit().await.map_err(|_| Problem::unavailable())?;
        let etag = format!("\"{}\"", response.revision);
        return Ok((StatusCode::OK, [("ETag", etag)], Json(response)));
    }
    let target = sqlx::query_as::<_, (i64, bool)>(
        "SELECT revision,is_global_administrator FROM tarantula.users WHERE id=$1 FOR UPDATE",
    )
    .bind(&user_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if target.0 != expected_revision {
        return Err(Problem::precondition_failed());
    }
    if target.1 && input.status == "suspended" {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('tarantula:global-admin-lifecycle'))")
            .execute(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?;
        let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.users WHERE is_global_administrator AND status='active' AND id<>$1")
            .bind(&user_id).fetch_one(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
        if remaining == 0 {
            return Err(Problem::conflict());
        }
    }
    let row = sqlx::query_as::<_, (String, String, Option<String>, String, bool, String, i64)>(
        "UPDATE tarantula.users SET status=$2,revision=revision+1,updated_at=clock_timestamp() WHERE id=$1 AND revision=$3 RETURNING id,username,email,display_name,is_global_administrator,status,revision")
        .bind(&user_id).bind(&input.status).bind(expected_revision).fetch_optional(&mut *transaction).await.map_err(|_| Problem::unavailable())?.ok_or_else(Problem::precondition_failed)?;
    if input.status == "suspended" {
        sqlx::query("UPDATE tarantula.sessions SET revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE user_id=$1 AND revoked_at IS NULL")
            .bind(&user_id).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    }
    let response = AdminUserResponse {
        id: row.0,
        username: row.1,
        email: row.2,
        display_name: row.3,
        is_global_administrator: row.4,
        status: row.5,
        revision: row.6,
    };
    let body = serde_json::to_value(&response).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,'','users.status',$2,$3,200,$4)")
        .bind(&identity.id).bind(key).bind(request_hash.as_ref()).bind(&body).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,'user.status_changed','completed',gen_random_uuid()::text,jsonb_build_object('user_id',$2,'status',$3,'revision',$4))")
        .bind(&identity.id).bind(&user_id).bind(&response.status).bind(response.revision).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let etag = format!("\"{}\"", response.revision);
    Ok((StatusCode::OK, [("ETag", etag)], Json(response)))
}

async fn update_organization_status(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<UpdateStatusRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let input = json_body(input)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    if !matches!(input.status.as_str(), "active" | "suspended") {
        return Err(Problem::invalid_field("status", "invalid_value"));
    }
    let expected_revision = if_match_revision(&headers)?;
    let key = idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let request_hash = digest::digest(
        &digest::SHA256,
        format!("{organization_id}\0{}\0{expected_revision}", input.status).as_bytes(),
    );
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:organization-status:{}:{}",
            identity.id, key
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, saved_body)) = sqlx::query_as::<_, (Vec<u8>, serde_json::Value)>(
        "SELECT request_hash,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key='' AND operation='organizations.status' AND idempotency_key=$2")
        .bind(&identity.id).bind(key).fetch_optional(&mut *transaction).await.map_err(|_| Problem::unavailable())? {
        if saved_hash.as_slice() != request_hash.as_ref() { return Err(Problem::conflict()); }
        let response: OrganizationResponse = serde_json::from_value(saved_body).map_err(|_| Problem::unavailable())?;
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction.commit().await.map_err(|_| Problem::unavailable())?;
        let etag = format!("\"{}\"", response.revision);
        return Ok((StatusCode::OK, [("ETag", etag)], Json(response)));
    }
    let current: i64 =
        sqlx::query_scalar("SELECT revision FROM tarantula.organizations WHERE id=$1 FOR UPDATE")
            .bind(&organization_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| Problem::unavailable())?
            .ok_or_else(Problem::not_found)?;
    if current != expected_revision {
        return Err(Problem::precondition_failed());
    }
    let row = sqlx::query_as::<_, (String, String, String, i64)>(
        "UPDATE tarantula.organizations SET status=$2,revision=revision+1,updated_at=clock_timestamp() WHERE id=$1 AND revision=$3 RETURNING id,name,status,revision")
        .bind(&organization_id).bind(&input.status).bind(expected_revision).fetch_optional(&mut *transaction).await.map_err(|_| Problem::unavailable())?.ok_or_else(Problem::precondition_failed)?;
    let response = OrganizationResponse {
        id: row.0,
        name: row.1,
        status: row.2,
        revision: row.3,
    };
    let body = serde_json::to_value(&response).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,'','organizations.status',$2,$3,200,$4)")
        .bind(&identity.id).bind(key).bind(request_hash.as_ref()).bind(&body).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details) VALUES ($1,$2,'organization.status_changed','completed',gen_random_uuid()::text,jsonb_build_object('status',$3,'revision',$4))")
        .bind(&identity.id).bind(&organization_id).bind(&response.status).bind(response.revision).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let etag = format!("\"{}\"", response.revision);
    Ok((StatusCode::OK, [("ETag", etag)], Json(response)))
}

async fn organizations(
    State(state): State<AppState>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<ListPage<OrganizationResponse>>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, identity.global, &token_hash).await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let cursor = query
        .cursor
        .as_deref()
        .map(crate::assets::decode_cursor)
        .transpose()?;
    let rows = sqlx::query_as::<_, (String, String, String, i64)>(
        "SELECT id,name,status,revision FROM tarantula.organizations WHERE ($1::text IS NULL OR (lower(name),id) > (lower($1),$2)) ORDER BY lower(name),id LIMIT $3",
    )
    .bind(cursor.as_ref().map(|value| value.0.as_str()))
    .bind(cursor.as_ref().map(|value| value.1.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let mut rows = rows;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more.then(|| {
        let last = rows.last().expect("non-empty page when has_more");
        crate::assets::encode_cursor(&last.1, &last.0)
    });
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(ListPage {
        data: rows
            .into_iter()
            .map(|row| OrganizationResponse {
                id: row.0,
                name: row.1,
                status: row.2,
                revision: row.3,
            })
            .collect(),
        next_cursor,
    }))
}

#[derive(Deserialize)]
struct CreateOrganizationRequest {
    name: String,
}

async fn create_organization(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<CreateOrganizationRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let input = json_body(input)?;
    if !identity.global {
        return Err(Problem::forbidden());
    }
    let name = input.name.trim();
    if name.is_empty() {
        return Err(Problem::invalid_field("name", "required"));
    }
    if name.chars().count() > 160 {
        return Err(Problem::invalid_field("name", "too_long"));
    }
    let idempotency_key = headers
        .get("Idempotency-Key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .ok_or_else(Problem::invalid_request)?;
    let request_hash = digest::digest(&digest::SHA256, name.as_bytes());
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_context(&mut transaction, &identity.id, true, &token_hash).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:idempotency:{}:{}",
            identity.id, idempotency_key
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, status, body)) = sqlx::query_as::<_, (Vec<u8>, i16, serde_json::Value)>(
        "SELECT request_hash,response_status,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key='' AND operation='organizations.create' AND idempotency_key=$2")
        .bind(&identity.id).bind(idempotency_key).fetch_optional(&mut *transaction).await.map_err(|_| Problem::unavailable())? {
        if saved_hash.as_slice() != request_hash.as_ref() { return Err(Problem::conflict()); }
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction.commit().await.map_err(|_| Problem::unavailable())?;
        return Ok((StatusCode::from_u16(status as u16).unwrap_or(StatusCode::CREATED), Json(body)));
    }
    let (id, name, status, revision) = sqlx::query_as::<_, (String, String, String, i64)>(
        "INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id,name,status,revision",
    )
    .bind(name)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let body = serde_json::json!({"id":id,"name":name,"status":status,"revision":revision});
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,organization_id,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,$2,'organizations.create',$3,$4,201,$5)")
        .bind(&identity.id).bind(&id).bind(idempotency_key).bind(request_hash.as_ref()).bind(&body)
        .execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details) VALUES ($1,$2,'organization.created','completed',gen_random_uuid()::text,jsonb_build_object('revision',1))")
        .bind(&identity.id).bind(&id).execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok((StatusCode::CREATED, Json(body)))
}

async fn list_memberships(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Json<ListPage<MembershipResponse>>, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let query = query_params(query)?;
    let token_hash = bearer_hash(&headers)?;
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_can_manage_members(&mut transaction, &identity, &organization_id).await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100) as i64;
    let cursor = query
        .cursor
        .as_deref()
        .map(crate::assets::decode_cursor)
        .transpose()?;
    let rows = sqlx::query_as::<_, (String, String, String, String, String, i64)>(
        "SELECT member.user_id, account.username, account.display_name, member.role, member.status, member.revision FROM tarantula.memberships member JOIN tarantula.users account ON account.id=member.user_id WHERE member.organization_id=$1 AND ($2::text IS NULL OR (lower(account.username),member.user_id) > (lower($2),$3)) ORDER BY lower(account.username),member.user_id LIMIT $4",
    )
    .bind(&organization_id)
    .bind(cursor.as_ref().map(|value| value.0.as_str()))
    .bind(cursor.as_ref().map(|value| value.1.as_str()))
    .bind(limit + 1)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    let mut rows = rows;
    let has_more = rows.len() as i64 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = has_more.then(|| {
        let last = rows.last().expect("non-empty page when has_more");
        crate::assets::encode_cursor(&last.1, &last.0)
    });
    if global_access_without_membership(&mut transaction, &identity, &organization_id).await? {
        record_member_audit(
            &mut transaction,
            &identity,
            &organization_id,
            "membership.listed",
            serde_json::json!({"count": rows.len()}),
        )
        .await?;
    }
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(Json(ListPage {
        data: rows
            .into_iter()
            .map(|row| MembershipResponse {
                user_id: row.0,
                username: row.1,
                display_name: row.2,
                role: row.3,
                status: row.4,
                revision: row.5,
            })
            .collect(),
        next_cursor,
    }))
}

async fn create_membership(
    State(state): State<AppState>,
    organization_id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<CreateMembershipRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let organization_id = path_param(organization_id)?;
    let input = json_body(input)?;
    let username = normalize_username(&input.username);
    let mut errors = FieldErrors::default();
    if username.is_empty() {
        errors.add("username", "required");
    } else if username.len() > 64 {
        errors.add("username", "too_long");
    } else if !valid_username(&username) {
        errors.add("username", "invalid_format");
    }
    if !valid_local_role(&input.role) {
        errors.add("role", "invalid_value");
    }
    errors.finish()?;
    let idempotency_key = idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let request_hash = digest::digest(
        &digest::SHA256,
        format!("{username}\0{}", input.role).as_bytes(),
    );
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_can_manage_members(&mut transaction, &identity, &organization_id).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:idempotency:{}:{}:{}",
            identity.id, organization_id, idempotency_key
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, status, body)) = sqlx::query_as::<_, (Vec<u8>, i16, serde_json::Value)>(
        "SELECT request_hash,response_status,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key=$2 AND operation='memberships.create' AND idempotency_key=$3",
    )
    .bind(&identity.id)
    .bind(&organization_id)
    .bind(idempotency_key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    {
        if saved_hash.as_slice() != request_hash.as_ref() {
            return Err(Problem::conflict());
        }
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        let response = serde_json::from_value::<MembershipResponse>(body)
            .map_err(|_| Problem::unavailable())?;
        let etag = format!("\"{}\"", response.revision);
        return Ok((
            StatusCode::from_u16(status as u16).unwrap_or(StatusCode::CREATED),
            [("ETag", etag)],
            Json(response),
        ));
    }

    let target = sqlx::query_as::<_, (String, String, String, String)>(
        "SELECT id,username,display_name,status FROM tarantula.user_membership_target($1,$2)",
    )
    .bind(&username)
    .bind(&organization_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    if target.3 != "active" {
        return Err(Problem::account_unavailable());
    }
    let (user_id, username, display_name, role, status, revision) = sqlx::query_as::<
        _,
        (String, String, String, String, String, i64),
    >(
        "INSERT INTO tarantula.memberships(organization_id,user_id,role) VALUES ($1,$2,$3) RETURNING user_id,$4::text,$5::text,role,status,revision",
    )
    .bind(&organization_id)
    .bind(&target.0)
    .bind(&input.role)
    .bind(&target.1)
    .bind(&target.2)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| {
        if is_unique_violation(&error) {
            Problem::membership_exists()
        } else {
            Problem::unavailable()
        }
    })?;
    let response = MembershipResponse {
        user_id,
        username,
        display_name,
        role,
        status,
        revision,
    };
    let body = serde_json::to_value(&response).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,organization_id,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,$2,$2,'memberships.create',$3,$4,201,$5)")
        .bind(&identity.id).bind(&organization_id).bind(idempotency_key).bind(request_hash.as_ref()).bind(&body)
        .execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "membership.created",
        serde_json::json!({"user_id": response.user_id, "role": response.role}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let etag = format!("\"{}\"", response.revision);
    Ok((StatusCode::CREATED, [("ETag", etag)], Json(response)))
}

async fn update_membership(
    State(state): State<AppState>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    input: Result<Json<UpdateMembershipRequest>, JsonRejection>,
) -> Result<impl IntoResponse, Problem> {
    let identity = authenticate(&state.database, &headers).await?;
    let (organization_id, user_id) = path_param(ids)?;
    let input = json_body(input)?;
    let mut errors = FieldErrors::default();
    if !valid_local_role(&input.role) {
        errors.add("role", "invalid_value");
    }
    if !matches!(input.status.as_str(), "active" | "revoked") {
        errors.add("status", "invalid_value");
    }
    errors.finish()?;
    let expected_revision = if_match_revision(&headers)?;
    let idempotency_key = idempotency_key(&headers)?;
    let token_hash = bearer_hash(&headers)?;
    let request_hash = digest::digest(
        &digest::SHA256,
        format!(
            "{user_id}\0{}\0{}\0{expected_revision}",
            input.role, input.status
        )
        .as_bytes(),
    );
    let mut transaction = state
        .database
        .begin()
        .await
        .map_err(|_| Problem::unavailable())?;
    set_organization_context(&mut transaction, &identity, &token_hash, &organization_id).await?;
    ensure_can_manage_members(&mut transaction, &identity, &organization_id).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!(
            "tarantula:idempotency:{}:{}:{}",
            identity.id, organization_id, idempotency_key
        ))
        .execute(&mut *transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    if let Some((saved_hash, status, body)) = sqlx::query_as::<_, (Vec<u8>, i16, serde_json::Value)>(
        "SELECT request_hash,response_status,response_body FROM tarantula.organization_idempotency WHERE actor_user_id=$1 AND scope_key=$2 AND operation='memberships.update' AND idempotency_key=$3",
    )
    .bind(&identity.id)
    .bind(&organization_id)
    .bind(idempotency_key)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    {
        if saved_hash.as_slice() != request_hash.as_ref() {
            return Err(Problem::conflict());
        }
        refresh_session(&mut transaction, &identity.id, &token_hash).await?;
        transaction
            .commit()
            .await
            .map_err(|_| Problem::unavailable())?;
        let response = serde_json::from_value::<MembershipResponse>(body)
            .map_err(|_| Problem::unavailable())?;
        let etag = format!("\"{}\"", response.revision);
        return Ok((
            StatusCode::from_u16(status as u16).unwrap_or(StatusCode::OK),
            [("ETag", etag)],
            Json(response),
        ));
    }
    let row = sqlx::query_as::<_, (String, String, i64)>(
        "UPDATE tarantula.memberships member SET role=$3,status=$4,revision=revision+1,updated_at=clock_timestamp() WHERE member.organization_id=$1 AND member.user_id=$2 AND member.revision=$5 RETURNING member.user_id,member.status,member.revision",
    )
    .bind(&organization_id)
    .bind(&user_id)
    .bind(&input.role)
    .bind(&input.status)
    .bind(expected_revision)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::precondition_failed)?;
    let target = sqlx::query_as::<_, (String, String)>(
        "SELECT username,display_name FROM tarantula.user_membership_target_by_id($1,$2)",
    )
    .bind(&user_id)
    .bind(&organization_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|_| Problem::unavailable())?
    .ok_or_else(Problem::not_found)?;
    let response = MembershipResponse {
        user_id: row.0,
        username: target.0,
        display_name: target.1,
        role: input.role,
        status: row.1,
        revision: row.2,
    };
    let body = serde_json::to_value(&response).map_err(|_| Problem::unavailable())?;
    sqlx::query("INSERT INTO tarantula.organization_idempotency(actor_user_id,scope_key,organization_id,operation,idempotency_key,request_hash,response_status,response_body) VALUES ($1,$2,$2,'memberships.update',$3,$4,200,$5)")
        .bind(&identity.id).bind(&organization_id).bind(idempotency_key).bind(request_hash.as_ref()).bind(&body)
        .execute(&mut *transaction).await.map_err(|_| Problem::unavailable())?;
    record_member_audit(
        &mut transaction,
        &identity,
        &organization_id,
        "membership.updated",
        serde_json::json!({"user_id": response.user_id, "role": response.role, "status": response.status, "revision": response.revision}),
    )
    .await?;
    refresh_session(&mut transaction, &identity.id, &token_hash).await?;
    transaction
        .commit()
        .await
        .map_err(|_| Problem::unavailable())?;
    let etag = format!("\"{}\"", response.revision);
    Ok((StatusCode::OK, [("ETag", etag)], Json(response)))
}

fn valid_local_role(role: &str) -> bool {
    matches!(role, "organization_administrator" | "operator" | "reader")
}

pub(crate) fn idempotency_key(headers: &HeaderMap) -> Result<&str, Problem> {
    headers
        .get("Idempotency-Key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .ok_or_else(Problem::invalid_request)
}

pub(crate) fn if_match_revision(headers: &HeaderMap) -> Result<i64, Problem> {
    let value = headers
        .get("If-Match")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(Problem::precondition_required)?;
    let unquoted = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'));
    unquoted
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|revision| *revision > 0)
        .ok_or_else(Problem::invalid_request)
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database_error) if database_error.code().as_deref() == Some("23505"))
}

pub(crate) async fn set_organization_context(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    identity: &Identity,
    token_hash: &[u8],
    organization_id: &str,
) -> Result<(), Problem> {
    set_context(transaction, &identity.id, identity.global, token_hash).await?;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(organization_id)
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(())
}

pub(crate) async fn ensure_can_manage_members(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    identity: &Identity,
    organization_id: &str,
) -> Result<(), Problem> {
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.organizations organization WHERE organization.id=$1 AND (organization.status='active' OR $2)) AND ($2 OR EXISTS(SELECT 1 FROM tarantula.memberships membership WHERE membership.organization_id=$1 AND membership.user_id=$3 AND membership.status='active' AND membership.role='organization_administrator'))",
    )
    .bind(organization_id)
    .bind(identity.global)
    .bind(&identity.id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    if allowed {
        Ok(())
    } else if identity.global {
        Err(Problem::not_found())
    } else {
        Err(Problem::forbidden())
    }
}

/// DEC-105: true when the caller is a global administrator acting WITHOUT an active membership in
/// an active organization (a suspended organization does not count as a membership, DEC-060/067).
/// Member reads are not audited; this access is.
pub(crate) async fn global_access_without_membership(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    identity: &Identity,
    organization_id: &str,
) -> Result<bool, Problem> {
    if !identity.global {
        return Ok(false);
    }
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tarantula.memberships membership JOIN tarantula.organizations organization ON organization.id=membership.organization_id WHERE membership.organization_id=$1 AND membership.user_id=$2 AND membership.status='active' AND organization.status='active')",
    )
    .bind(organization_id)
    .bind(&identity.id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| Problem::unavailable())?;
    Ok(!member)
}

pub(crate) async fn record_member_audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    identity: &Identity,
    organization_id: &str,
    action: &str,
    details: serde_json::Value,
) -> Result<(), Problem> {
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,organization_id,action,outcome,correlation_id,details) VALUES ($1,$2,$3,'completed',gen_random_uuid()::text,$4)")
        .bind(&identity.id)
        .bind(organization_id)
        .bind(action)
        .bind(details)
        .execute(&mut **transaction)
        .await
        .map_err(|_| Problem::unavailable())?;
    Ok(())
}

/// Authenticates the session and refuses it (403 `password_change_required`) while the account
/// owes a password change (DEC-108 #3). Every handler uses this one unless it is on the short
/// list below, so a new route is gated by default.
pub(crate) async fn authenticate(
    database: &PgPool,
    headers: &HeaderMap,
) -> Result<Identity, Problem> {
    let identity = authenticate_unrestricted(database, headers).await?;
    if identity.password_change_required {
        return Err(Problem::password_change_required());
    }
    Ok(identity)
}

/// Same session check without the password-change gate. Only for what the gate must leave open:
/// `GET /auth/me`, `POST /auth/logout`, `POST /auth/password` and the organization switch of the
/// remote check (DEC-063: the administrator's way out when the service is down must not depend on
/// a password that cannot be changed).
pub(crate) async fn authenticate_unrestricted(
    database: &PgPool,
    headers: &HeaderMap,
) -> Result<Identity, Problem> {
    let token_hash = bearer_hash(headers)?;
    let account = sqlx::query_as::<_, (String, bool, String, bool)>(
        "SELECT user_id,is_global_administrator,account_status,tarantula.session_password_change_required($1,user_id) FROM tarantula.resolve_session($1) WHERE expires_at > clock_timestamp() AND last_activity_at > clock_timestamp() - interval '15 minutes'")
        .bind(&token_hash).fetch_optional(database).await.map_err(|_| Problem::unavailable())?;
    let Some((id, global, status, password_change_required)) = account else {
        return Err(Problem::unauthorized());
    };
    if status != "active" {
        return Err(Problem::unauthorized());
    }
    Ok(Identity {
        id,
        global,
        password_change_required,
    })
}

pub(crate) async fn set_context(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
    global: bool,
    session_hash: &[u8],
) -> Result<(), Problem> {
    sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator',$2,true), set_config('tarantula.session_token_hash',$3,true)")
        .bind(user_id).bind(if global {"true"} else {"false"}).bind(hex(session_hash))
        .execute(&mut **transaction).await.map_err(|_| Problem::unavailable())?;
    Ok(())
}

pub(crate) async fn refresh_session(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
    token_hash: &[u8],
) -> Result<(), Problem> {
    sqlx::query("UPDATE tarantula.sessions SET last_activity_at=clock_timestamp() WHERE token_hash=$1 AND user_id=$2 AND revoked_at IS NULL")
        .bind(token_hash).bind(user_id).execute(&mut **transaction).await.map_err(|_| Problem::unauthorized())?;
    Ok(())
}

pub(crate) fn bearer_hash(headers: &HeaderMap) -> Result<Vec<u8>, Problem> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(Problem::unauthorized)?;
    let token = value
        .strip_prefix("Bearer ")
        .ok_or_else(Problem::unauthorized)?;
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Problem::unauthorized());
    }
    let bytes = decode_hex(token).ok_or_else(Problem::unauthorized)?;
    Ok(digest::digest(&digest::SHA256, &bytes).as_ref().to_vec())
}

pub(crate) fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}
/// Strict hexadecimal decoding: ASCII hex digits only and an even length. `from_str_radix` alone
/// would accept a leading `+`, and slicing odd or multi-byte text would panic.
pub(crate) fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::decode_hex;

    #[test]
    fn decode_hex_accepts_only_even_ascii_hex_digits() {
        assert_eq!(decode_hex("00ffAb"), Some(vec![0x00, 0xff, 0xab]));
        assert_eq!(decode_hex(""), Some(vec![]));
        assert_eq!(decode_hex("abc"), None, "odd length");
        assert_eq!(decode_hex("+f"), None, "from_str_radix would accept a sign");
        assert_eq!(decode_hex("a+"), None);
        assert_eq!(decode_hex("é0"), None, "multibyte text must not panic");
        assert_eq!(decode_hex("0é"), None);
        assert_eq!(
            decode_hex("aé0"),
            None,
            "multibyte char straddling a pair boundary"
        );
        assert_eq!(decode_hex("zz"), None);
        assert_eq!(decode_hex(" f"), None);
    }
}
