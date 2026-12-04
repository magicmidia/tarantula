//! The restore fence (07-T5, migration 0510): what `serve` starts on a restored database, `backup status`, and
//! `backup reconcile`, the console flow with which a global administrator releases it.
//!
//! A database restored from a package is `held`: the SERVER started on it serves the administrative API (so a person
//! can look, and cancel what blocks the release) but keeps the AGENT channel (no job is handed out, no event is
//! received, no certificate renewed), the broker, the notifications, the schedules, the changes worker and the job
//! supervisor OFF. The release is explicit and audited, and it needs a restart (the process cannot turn the channel on
//! for itself: the restart is the second key). The console authenticates the administrator itself (login, password,
//! TOTP) like `rotate-recovery-material`; the database re-checks that the actor is an active global administrator and
//! consumes the TOTP step atomically.

use std::io;

use serde::Serialize;
use sqlx::PgPool;

use crate::{
    auth::normalize_username,
    console::{ConsoleResult, StdTerminal, Terminal, authenticator, require_interactive, unix_now},
    credentials::{decrypt_totp_secret, verify_password, verify_totp},
    recovery_material as material,
};

const ADMIN_UNAVAILABLE: &str =
    "Credenciais de administrador global inválidas ou conta indisponível; nada foi alterado.";
const CONFIRMATION: &str = "LIBERAR";

/// Whether this database may dispatch to AGENTs and send anything out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fence {
    Live,
    Held,
}

/// What `serve` starts. A held database starts none of it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Components {
    /// The gRPC channel of the AGENTs and the enrollment listener (and so the artifacts, the retention, the S3 drain,
    /// the Git export and the evaluation workers that live behind them).
    pub agent_channel: bool,
    /// The NATS publisher and every inbox consumer.
    pub broker: bool,
    /// The notifications worker, the schedules, the changes worker, the alert sweeper and the job supervisor.
    pub workers: bool,
}

impl Fence {
    pub const fn components(self) -> Components {
        let on = matches!(self, Self::Live);
        Components {
            agent_channel: on,
            broker: on,
            workers: on,
        }
    }
}

/// The state could not be read: `serve` does not start (fail closed). Usually the database is not migrated to 0510.
#[derive(Debug)]
pub struct FenceError;

impl std::fmt::Display for FenceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("could not read the restore fence (is the database migrated to 0510?)")
    }
}

impl std::error::Error for FenceError {}

/// Anything but `live` is `held` (an empty table too: the function says so).
pub async fn read(database: &PgPool) -> Result<Fence, FenceError> {
    let state: String = sqlx::query_scalar("SELECT tarantula.restore_hold_state()")
        .fetch_one(database)
        .await
        .map_err(|_| FenceError)?;
    Ok(if state == "live" {
        Fence::Live
    } else {
        Fence::Held
    })
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub schema: &'static str,
    pub state: String,
    pub backup_id: Option<String>,
    pub held_at_unix: Option<i64>,
    pub released_at_unix: Option<i64>,
}

/// `backup status`: through the runtime login (the one `serve` uses), read only.
pub async fn status(url: &str) -> Result<Status, &'static str> {
    if url.is_empty() {
        return Err("database_url_missing");
    }
    let pool = crate::runtime_guard::connect_runtime(url, 1)
        .await
        .map_err(|_| "database_unreachable")?;
    let row: (String, Option<String>, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT out_state, out_backup_id, out_held_at, out_released_at FROM tarantula.restore_hold_info()",
    )
    .fetch_one(&pool)
    .await
    .map_err(|_| "restore_fence_unreadable")?;
    Ok(Status {
        schema: "tarantula.server.restore_status/v1",
        state: row.0,
        backup_id: row.1,
        held_at_unix: row.2,
        released_at_unix: row.3,
    })
}

/// `tarantula-server backup reconcile`.
pub async fn run_console() -> i32 {
    let outcome = async {
        let url = std::env::var("TARANTULA_RECOVERY_DATABASE_URL")
            .map_err(|_| "TARANTULA_RECOVERY_DATABASE_URL não está definida")?;
        let key = crate::bootstrap::load_encryption_key()
            .map_err(|_| "TARANTULA_TOTP_KEY ausente ou inválida")?;
        let database = crate::runtime_guard::connect_recovery(&url, 2)
            .await
            .map_err(|_| "não foi possível abrir o banco de recuperação")?;
        crate::credentials::verify_totp_key(&database, &key).await?;
        reconcile(&mut StdTerminal, &database, &key)
            .await
            .map_err(|error| error.to_string())
    }
    .await;
    match outcome {
        Ok(()) => crate::doctor::EXIT_OK,
        Err(message) => {
            eprintln!("backup: {message}");
            crate::doctor::EXIT_FAIL
        }
    }
}

async fn record_denial(database: &PgPool, reason: &str, login: &str) {
    // Best effort: the refusal itself does not depend on the record, and a failure to record is not told to the typist.
    let _ = sqlx::query("SELECT tarantula.record_restore_denial($1, $2)")
        .bind(reason)
        .bind(login)
        .execute(database)
        .await;
}

fn count(summary: &serde_json::Value, key: &str) -> i64 {
    summary
        .get(key)
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0)
}

/// The flow, against any terminal and the recovery pool. Nothing is changed until the very last call: an invalid
/// login, a replayed code, a database that is not held, a job that blocks and a confirmation that is not typed all end
/// with "nothing was changed".
pub async fn reconcile(
    terminal: &mut dyn Terminal,
    database: &PgPool,
    totp_key: &[u8; 32],
) -> ConsoleResult {
    require_interactive(terminal)?;
    let login = normalize_username(&terminal.read_line("Administrador global: ")?);
    let password = terminal.read_secret("Senha do administrador: ")?;
    let code = terminal.read_secret("Código TOTP do administrador: ")?;

    let actor = material::actor_identity(database, &login)
        .await
        .map_err(|_| "não foi possível consultar a conta; nada foi alterado")?;
    let Some(actor) = actor.filter(|actor| verify_password(&password, &actor.password_hash)) else {
        record_denial(database, "invalid_credentials", &login).await;
        return Err(ADMIN_UNAVAILABLE.into());
    };
    if !actor.mfa_enabled {
        return Err(crate::console::ADMIN_MFA_OFF.into());
    }
    let secret = decrypt_totp_secret(totp_key, &actor.encrypted_totp_secret)
        .map_err(|_| io::Error::other("could not decrypt the administrator TOTP"))?;
    let totp = authenticator(secret.to_vec(), &actor.username)?;
    let Some(step) = verify_totp(&totp, code.trim(), unix_now()?, actor.last_totp_step) else {
        record_denial(database, "invalid_totp", &login).await;
        return Err(
            "Código TOTP do administrador inválido ou já utilizado; nada foi alterado.".into(),
        );
    };

    let preview: String = sqlx::query_scalar("SELECT tarantula.restore_reconcile_preview()::text")
        .fetch_one(database)
        .await
        .map_err(|_| "não foi possível resumir o estado restaurado; nada foi alterado")?;
    let summary: serde_json::Value = serde_json::from_str(&preview)?;
    if summary.get("state").and_then(serde_json::Value::as_str) != Some("held") {
        return Err("Este banco não está retido (não foi restaurado, ou já foi reconciliado); nada foi alterado.".into());
    }
    let jobs = summary
        .get("jobs")
        .and_then(serde_json::Value::as_object)
        .map(|jobs| {
            jobs.iter()
                .map(|(state, total)| format!("{state}={}", total.as_i64().unwrap_or(0)))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let moment = |key: &str| {
        summary
            .get(key)
            .and_then(serde_json::Value::as_i64)
            .map_or_else(|| "nenhum".to_owned(), |unix| format!("{unix} (unix)"))
    };
    terminal.print(&format!(
        "Banco restaurado do pacote {} e retido.\n\
         Estado do momento do backup:\n  trabalhos: {}\n  eventos ainda não publicados (outbox): {}\n  \
         último recibo de AGENT: {}\n  última auditoria: {}\n",
        summary
            .get("backup_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("desconhecido"),
        if jobs.is_empty() { "nenhum" } else { jobs.as_str() },
        count(&summary, "outbox_pending"),
        moment("last_receipt_at"),
        moment("last_audit_at"),
    ))?;
    if count(&summary, "changes_to_cancel") > 0 {
        return Err(format!(
            "{} mudança(s) em equipamento ainda poderiam ser entregues ao AGENT (pedida, autorizada ou preparada sem entrega); cancele-as (a API segue no ar) e repita. Nada foi alterado.",
            count(&summary, "changes_to_cancel")
        )
        .into());
    }
    terminal.print(
        "Ao liberar, nenhuma mudança nem trabalho é alterado: os trabalhos de mudança que o backup conhece como entregues ou em execução seguem, depois do reinício, o fluxo normal do worker de mudanças (nunca são repetidos sozinhos). \
         O que o AGENT fez depois do backup não está aqui (RPO = idade do backup).\n\
         Já revogados pela restauração: sessões, tokens de conta de serviço, autorizações de escrita offline e concessões de mudança (change.apply) e de terminal (terminal.open).\n\
         CONFIRA ANTES, porque voltam ao estado do backup: usuários ou organizações suspensos depois dele, vínculos e papéis revogados, senha e TOTP trocados, certificados e vínculos de AGENT revogados e convites de enrolamento.\n",
    )?;
    let typed = terminal.read_line(&format!("Digite {CONFIRMATION} para liberar: "))?;
    if typed.trim() != CONFIRMATION {
        return Err("Confirmação não digitada; nada foi alterado.".into());
    }
    let note =
        terminal.read_line("Observação para a auditoria (obrigatória, até 500 caracteres): ")?;
    let note = note.trim();
    if note.is_empty() || note.chars().count() > 500 || note.chars().any(char::is_control) {
        return Err("Observação ausente ou inválida; nada foi alterado.".into());
    }
    let released = sqlx::query("SELECT tarantula.release_restore_hold($1, $2, $3)")
        .bind(&actor.id)
        .bind(i64::try_from(step)?)
        .bind(note)
        .execute(database)
        .await;
    match released {
        Ok(_) => {
            terminal.print(
                "Restauração reconciliada e registrada na auditoria. REINICIE o SERVER para ligar o canal dos AGENTs e os trabalhos em segundo plano.\n",
            )?;
            Ok(())
        }
        Err(sqlx::Error::Database(error)) => Err(match error.code().as_deref() {
            Some("42501") => "Liberação negada (código TOTP já usado ou conta sem poder); nada foi alterado.",
            Some("55000") => "O banco não está mais retido; nada foi alterado.",
            Some("55006") => "Uma mudança em equipamento surgiu antes da liberação e ainda poderia ser entregue; nada foi alterado.",
            _ => "A liberação falhou; nada foi alterado.",
        }
        .into()),
        Err(_) => Err("A liberação falhou ou a resposta se perdeu; confira com `backup status` antes de repetir.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_database_starts_none_of_what_reaches_an_agent_or_the_outside() {
        let live = Fence::Live.components();
        assert!(live.agent_channel && live.broker && live.workers);
        let held = Fence::Held.components();
        assert!(
            !held.agent_channel,
            "no job is handed out and no event received"
        );
        assert!(
            !held.broker,
            "nothing is published to or consumed from the broker"
        );
        assert!(
            !held.workers,
            "no notification, schedule, change or supervisor pass runs"
        );
    }
}
