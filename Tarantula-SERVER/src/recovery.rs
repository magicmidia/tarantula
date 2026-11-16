use std::{io, time::UNIX_EPOCH};

use sqlx::PgPool;

use crate::{
    auth::{normalize_username, valid_username},
    console::{
        ConsoleResult, StdTerminal, Terminal, authenticator, new_authenticator, require_interactive,
    },
    credentials::{decrypt_totp_secret, encrypt_totp_secret, verify_password, verify_totp},
};

pub async fn run(
    database: PgPool,
    encryption_key: [u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    run_with(&mut StdTerminal, &database, &encryption_key).await
}

/// `recover-account` against any terminal. It shows a new TOTP secret, so it refuses to run
/// when the terminal is not interactive (a redirected output would copy the secret).
pub async fn run_with(
    terminal: &mut dyn Terminal,
    database: &PgPool,
    encryption_key: &[u8; 32],
) -> ConsoleResult {
    require_interactive(terminal)?;
    let admin_username = normalize_username(&terminal.read_line("Administrador global: ")?);
    let admin_password = terminal.read_secret("Senha do administrador: ")?;

    let target_username = normalize_username(&terminal.read_line("Conta suspensa a recuperar: ")?);
    if target_username.is_empty() || target_username == admin_username {
        return Err("A conta-alvo deve ser outra conta existente.".into());
    }
    let fresh = new_authenticator(&target_username)?;
    terminal.print_secret(&fresh.display)?;
    let target_code = terminal.read_secret("Código TOTP inicial: ")?;
    let admin_code = terminal.read_secret("Código TOTP do administrador: ")?;

    recover_account(
        database,
        encryption_key,
        RecoveryRequest {
            admin_username: &admin_username,
            admin_password: &admin_password,
            admin_code: &admin_code,
            target_username: &target_username,
            new_secret: &fresh.secret,
            target_code: &target_code,
        },
    )
    .await?;
    terminal.print(
        "Conta recuperada; sessões anteriores revogadas.
",
    )?;
    Ok(())
}

pub struct RecoveryRequest<'a> {
    pub admin_username: &'a str,
    pub admin_password: &'a str,
    pub admin_code: &'a str,
    pub target_username: &'a str,
    pub new_secret: &'a [u8],
    pub target_code: &'a str,
}

/// Why a recovery attempt was refused. `reason` is a static code (never request text) recorded in
/// the `account.recovery_denied` audit event (DEC-105, migration 0029); `message` is what the
/// operator sees and is unchanged from before auditing existed. `actor` is set only once the
/// operator's password was verified (authenticated); `invalid_credentials` and `not_global_admin`
/// have none, and the event carries the typed login as `claimed_operator` instead.
struct Denied {
    reason: &'static str,
    actor: Option<String>,
    message: &'static str,
}

enum Failure {
    Denied(Denied),
    Other(Box<dyn std::error::Error>),
}

impl<E: Into<Box<dyn std::error::Error>>> From<E> for Failure {
    fn from(error: E) -> Self {
        Self::Other(error.into())
    }
}

fn deny(reason: &'static str, actor: Option<&str>, message: &'static str) -> Failure {
    Failure::Denied(Denied {
        reason,
        actor: actor.map(str::to_owned),
        message,
    })
}

const ADMIN_UNAVAILABLE: &str =
    "Credenciais de administrador global inválidas ou conta indisponível.";
const ADMIN_CODE_INVALID: &str = "Código TOTP do administrador inválido ou já utilizado.";

pub async fn recover_account(
    database: &PgPool,
    encryption_key: &[u8; 32],
    request: RecoveryRequest<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Normalize here as well so every caller of the library entry point matches the stored form.
    // Only well-formed logins reach the audit routine: the console passes raw typed text (NUL,
    // escape or bidi characters), and a malformed login cannot name an existing account (0025).
    let target_login =
        Some(normalize_username(request.target_username)).filter(|login| valid_username(login));
    let claimed_operator =
        Some(normalize_username(request.admin_username)).filter(|login| valid_username(login));
    match try_recover(database, encryption_key, request).await {
        Ok(()) => Ok(()),
        Err(Failure::Other(error)) => Err(error),
        Err(Failure::Denied(denied)) => {
            // `try_recover` returned, so its transaction was dropped (rolled back). The denial is
            // recorded in its own transaction so it survives; if that fails the attempt stays
            // denied and the operator sees both facts.
            let recorded = sqlx::query("SELECT tarantula.record_recovery_denial($1,$2,$3,$4)")
                .bind(denied.actor.as_deref())
                .bind(target_login.as_deref())
                .bind(denied.reason)
                .bind(claimed_operator.as_deref())
                .execute(database)
                .await;
            match recorded {
                Ok(_) => Err(denied.message.into()),
                Err(_) => Err(format!(
                    "{} (a tentativa negada não pôde ser registrada na auditoria)",
                    denied.message
                )
                .into()),
            }
        }
    }
}

async fn try_recover(
    database: &PgPool,
    encryption_key: &[u8; 32],
    request: RecoveryRequest<'_>,
) -> Result<(), Failure> {
    let RecoveryRequest {
        admin_username,
        admin_password,
        admin_code,
        target_username,
        new_secret,
        target_code,
    } = request;
    let (admin_username, target_username) = (
        normalize_username(admin_username),
        normalize_username(target_username),
    );
    let (admin_username, target_username) = (admin_username.as_str(), target_username.as_str());
    let mut transaction = database.begin().await?;
    // A malformed login cannot exist (CHECK of 0025) and NUL would make PostgreSQL reject the bind.
    let admin = if valid_username(admin_username) {
        sqlx::query_as::<_, (String, String, Vec<u8>, i64, bool, String)>(
            "SELECT * FROM tarantula.login_identity($1)",
        )
        .bind(admin_username)
        .fetch_optional(&mut *transaction)
        .await?
    } else {
        None
    }
    .ok_or_else(|| deny("invalid_credentials", None, ADMIN_UNAVAILABLE))?;
    let (admin_id, _, _, _, global, status) = admin;
    if !global {
        return Err(deny("not_global_admin", None, ADMIN_UNAVAILABLE));
    }
    if status != "active" {
        return Err(deny("invalid_credentials", None, ADMIN_UNAVAILABLE));
    }

    sqlx::query("SELECT set_config('tarantula.user_id',$1,true), set_config('tarantula.global_administrator','true',true)")
        .bind(&admin_id)
        .execute(&mut *transaction)
        .await?;
    let admin = sqlx::query_as::<_, (String, String, String, Vec<u8>, i64, bool, String, bool)>(
        "SELECT id,username,password_hash,encrypted_totp_secret,last_totp_step,is_global_administrator,status,mfa_enabled FROM tarantula.users WHERE id=$1 FOR UPDATE",
    )
    .bind(&admin_id)
    .fetch_one(&mut *transaction)
    .await?;
    // The only password check: the row is locked, so status and credentials cannot change under us.
    if admin.6 != "active" || !admin.5 || !verify_password(admin_password, &admin.2) {
        return Err(deny("invalid_credentials", None, ADMIN_UNAVAILABLE));
    }
    // DEC-139: the administrator is proved with a TOTP code; an account with the factor off cannot recover another one
    // (the reason is the closest of the closed list; the operator is told the real one).
    if !admin.7 {
        return Err(deny(
            "invalid_totp",
            Some(&admin_id),
            crate::console::ADMIN_MFA_OFF,
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs();
    let admin_secret = decrypt_totp_secret(encryption_key, &admin.3)
        .map_err(|_| io::Error::other("could not decrypt administrator TOTP"))?;
    let admin_totp = authenticator(admin_secret.to_vec(), admin_username)?;
    let admin_step = verify_totp(&admin_totp, admin_code, now, admin.4)
        .ok_or_else(|| deny("invalid_totp", Some(&admin_id), ADMIN_CODE_INVALID))?;

    let target = if valid_username(target_username) {
        sqlx::query_as::<_, (String, String)>(
            "SELECT id,status FROM tarantula.users WHERE username=$1 AND id<>$2 FOR UPDATE",
        )
        .bind(target_username)
        .bind(&admin_id)
        .fetch_optional(&mut *transaction)
        .await?
    } else {
        None
    }
    .ok_or_else(|| {
        deny(
            "target_not_found",
            Some(&admin_id),
            "Conta-alvo inexistente.",
        )
    })?;
    if target.1 != "suspended" {
        return Err(deny(
            "target_not_suspended",
            Some(&admin_id),
            "A conta-alvo precisa estar suspensa antes da recuperação.",
        ));
    }

    let new_totp = authenticator(new_secret.to_vec(), target_username)?;
    let target_step = verify_totp(&new_totp, target_code, now, -1).ok_or_else(|| {
        deny(
            "invalid_target_totp",
            Some(&admin_id),
            "Código TOTP inicial inválido.",
        )
    })?;
    let encrypted_secret = encrypt_totp_secret(encryption_key, new_secret)
        .map_err(|_| io::Error::other("could not encrypt replacement TOTP"))?;
    let consumed: bool = sqlx::query_scalar("SELECT tarantula.consume_totp_step($1,$2)")
        .bind(&admin_id)
        .bind(admin_step as i64)
        .fetch_one(&mut *transaction)
        .await?;
    if !consumed {
        return Err(deny("invalid_totp", Some(&admin_id), ADMIN_CODE_INVALID));
    }
    // The console has no API session, so the sessions policies hide the rows from a plain UPDATE
    // (0023); a restricted routine revokes them (only while the account is still suspended).
    sqlx::query_scalar::<_, i32>("SELECT tarantula.revoke_sessions_of_suspended_user($1)")
        .bind(&target.0)
        .fetch_one(&mut *transaction)
        .await?;
    let reactivated = sqlx::query("UPDATE tarantula.users SET encrypted_totp_secret=$1,last_totp_step=$2,status='active',revision=revision+1,updated_at=clock_timestamp() WHERE id=$3 AND status='suspended'")
        .bind(encrypted_secret)
        .bind(target_step as i64)
        .bind(&target.0)
        .execute(&mut *transaction)
        .await?;
    if reactivated.rows_affected() != 1 {
        // Dropping the transaction rolls everything back, including the session revocation.
        return Err("A conta-alvo não pôde ser reativada; nada foi alterado.".into());
    }
    // DEC-139: the recovery provisions a NEW authenticator and turns the factor ON (a stolen password alone must not open
    // the recovered account); the routine only ever turns it on and returns the previous state, which the audit keeps.
    let was_on: bool = sqlx::query_scalar("SELECT tarantula.recovery_enable_mfa($1)")
        .bind(&target.0)
        .fetch_one(&mut *transaction)
        .await?;
    sqlx::query("INSERT INTO tarantula.audit_events(actor_user_id,action,outcome,correlation_id,details) VALUES ($1,'user.recovered','completed',gen_random_uuid()::text,jsonb_build_object('user_id',$2,'target_mfa_enabled_before',$3::boolean,'target_mfa_enabled',true))")
        .bind(&admin_id)
        .bind(&target.0)
        .bind(was_on)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(())
}
