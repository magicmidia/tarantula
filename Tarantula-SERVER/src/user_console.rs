//! `tarantula-server user set-mfa --login <login> --on|--off` (07-T19, DEC-139, pedido do dono do produto): liga ou
//! desliga o segundo fator (TOTP) de UMA conta pelo console do SERVER, sem o código TOTP. É o "desligar
//! temporariamente" de uma conta de teste local, e o caminho de volta quando o autenticador se perdeu.
//!
//! O console autentica o operador sozinho: administrador global (login e SENHA; o código TOTP não é pedido, é o que o
//! comando contorna). Exige terminal (a senha é lida mascarada), mostra o efeito e pede a confirmação digitada. O banco
//! confere de novo que o ator é um administrador global ativo, muda a chave, encerra TODAS as sessões da conta e audita
//! (`mfa.disabled`/`mfa.enabled`, `via: console`) numa só transação (`set_user_mfa_console`, migração 0571, papel de
//! recuperação). Uma senha errada é auditada como `account.recovery_denied` (`mfa_console_invalid_credentials`), sem
//! trava (a fronteira é o console no host, como no `rotate-recovery-material`).

use sqlx::PgPool;

use crate::{
    auth::{normalize_username, valid_username},
    console::{ConsoleResult, StdTerminal, Terminal, require_interactive},
    credentials::verify_password,
    recovery_material as material,
};

const ADMIN_UNAVAILABLE: &str =
    "Credenciais de administrador global inválidas ou conta indisponível; nada foi alterado.";
const USAGE: &str = "Uso: tarantula-server user set-mfa --login <login> --on|--off";

/// What the command line asked for.
#[derive(Debug, Eq, PartialEq)]
pub struct Parsed {
    pub login: String,
    pub enable: bool,
}

/// `set-mfa --login <login> (--on|--off)`, in any order; anything else (a repeated, missing or unknown flag) is a usage
/// error and nothing runs.
pub fn parse(args: &[String]) -> Result<Parsed, &'static str> {
    let mut args = args.iter();
    if args.next().map(String::as_str) != Some("set-mfa") {
        return Err(USAGE);
    }
    let (mut login, mut enable) = (None, None);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--login" if login.is_none() => login = Some(args.next().ok_or(USAGE)?.clone()),
            "--on" if enable.is_none() => enable = Some(true),
            "--off" if enable.is_none() => enable = Some(false),
            _ => return Err(USAGE),
        }
    }
    match (login, enable) {
        (Some(login), Some(enable)) => Ok(Parsed { login, enable }),
        _ => Err(USAGE),
    }
}

/// `tarantula-server user ...`.
pub async fn run_command(args: &[String]) -> i32 {
    let parsed = match parse(args) {
        Ok(parsed) => parsed,
        Err(usage) => {
            eprintln!("{usage}");
            return crate::doctor::EXIT_USAGE;
        }
    };
    let outcome = async {
        // Refused before touching the database: the password is read at a masked prompt.
        require_interactive(&StdTerminal).map_err(|error| error.to_string())?;
        let url = std::env::var("TARANTULA_RECOVERY_DATABASE_URL")
            .map_err(|_| "TARANTULA_RECOVERY_DATABASE_URL não está definida".to_owned())?;
        let database = crate::runtime_guard::connect_recovery(&url, 2)
            .await
            .map_err(|_| "não foi possível abrir o banco de recuperação".to_owned())?;
        set_mfa(&mut StdTerminal, &database, &parsed.login, parsed.enable)
            .await
            .map_err(|error| error.to_string())
    }
    .await;
    match outcome {
        Ok(()) => crate::doctor::EXIT_OK,
        Err(message) => {
            eprintln!("user set-mfa: {message}");
            crate::doctor::EXIT_FAIL
        }
    }
}

/// The flow, against any terminal and the recovery pool. Nothing is changed until the very last call: a wrong login or
/// password, a target that does not exist and a confirmation that is not typed all end with "nothing was changed".
pub async fn set_mfa(
    terminal: &mut dyn Terminal,
    database: &PgPool,
    target_login: &str,
    enable: bool,
) -> ConsoleResult {
    require_interactive(terminal)?;
    let target = normalize_username(target_login);
    if !valid_username(&target) {
        return Err("Login da conta inválido; nada foi alterado.".into());
    }
    let operator = normalize_username(&terminal.read_line("Administrador global: ")?);
    let password = terminal.read_secret("Senha do administrador: ")?;
    let actor = material::actor_identity(database, &operator)
        .await
        .map_err(|_| "não foi possível consultar a conta; nada foi alterado")?;
    let Some(actor) = actor.filter(|actor| verify_password(&password, &actor.password_hash)) else {
        // Best effort: the refusal does not depend on the record, and a failure to record is not told to the typist.
        let _ = sqlx::query("SELECT tarantula.record_mfa_console_denial($1)")
            .bind(&operator)
            .execute(database)
            .await;
        return Err(ADMIN_UNAVAILABLE.into());
    };

    let (verb, word) = if enable {
        (
            "LIGAR",
            "O autenticador JÁ cadastrado (o mesmo segredo de antes) volta a valer: se ele foi removido do aplicativo, a conta fica sem como entrar (para trocar o autenticador, ligue pelo Perfil da WEB).",
        )
    } else {
        (
            "DESLIGAR",
            "O login e a reautenticação das operações sensíveis passam a pedir só a senha; a liberação da cerca de restauração e a emissão do material de recuperação ficam indisponíveis para esta conta até religar. O segredo TOTP antigo continua guardado, sem uso.",
        )
    };
    terminal.print(&format!(
        "Vai {verb} o segundo fator (TOTP) da conta `{target}`. {word}\nTODAS as sessões desta conta serão encerradas.\n"
    ))?;
    let typed = terminal.read_line(&format!("Digite {verb} para confirmar: "))?;
    if typed.trim() != verb {
        return Err("Confirmação não digitada; nada foi alterado.".into());
    }
    let outcome: Result<String, sqlx::Error> =
        sqlx::query_scalar("SELECT tarantula.set_user_mfa_console($1, $2, $3)")
            .bind(&actor.id)
            .bind(&target)
            .bind(enable)
            .fetch_one(database)
            .await;
    match outcome.as_deref() {
        Ok("changed") => {
            terminal.print(&format!(
                "Segundo fator da conta `{target}` {}; as sessões da conta foram encerradas e a mudança foi registrada na auditoria.\n",
                if enable { "LIGADO" } else { "DESLIGADO" }
            ))?;
            Ok(())
        }
        Ok("unchanged") => {
            terminal.print(&format!(
                "O segundo fator da conta `{target}` já estava {}; nada foi alterado.\n",
                if enable { "ligado" } else { "desligado" }
            ))?;
            Ok(())
        }
        Ok("target_not_found") => Err("Conta inexistente; nada foi alterado.".into()),
        Ok(_) => Err("Resposta inesperada do banco; confira o estado da conta pelo Perfil.".into()),
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("PTM01") => {
            Err("Alteração recusada: a conta tem vínculo ativo numa organização que exige o segundo fator; ele não pode ser desligado enquanto o vínculo existir. Nada foi alterado.".into())
        }
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("42501") => {
            Err("Alteração negada (a conta do operador deixou de ser administradora global ativa); nada foi alterado.".into())
        }
        Err(_) => Err("A alteração falhou ou a resposta se perdeu; confira o estado da conta antes de repetir.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn the_command_line_names_one_login_and_exactly_one_direction() {
        assert_eq!(
            parse(&words("set-mfa --login teste --off")),
            Ok(Parsed {
                login: "teste".into(),
                enable: false
            })
        );
        assert_eq!(
            parse(&words("set-mfa --on --login teste")),
            Ok(Parsed {
                login: "teste".into(),
                enable: true
            })
        );
        for bad in [
            "",
            "set-mfa",
            "set-mfa --login teste",
            "set-mfa --off",
            "set-mfa --login teste --on --off",
            "set-mfa --login a --login b --on",
            "set-mfa --login",
            "set-mfa --login teste --off extra",
            "outro --login teste --off",
        ] {
            assert!(parse(&words(bad)).is_err(), "{bad:?}");
        }
    }
}
