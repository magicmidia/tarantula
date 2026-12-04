use std::{io, time::Duration};

use sqlx::PgPool;
use zeroize::Zeroizing;

use crate::{
    auth::{decode_hex, normalize_username, valid_username},
    blocked_passwords::{BlocklistError, SignedPasswordBlocklist},
    console::{
        ConsoleResult, StdTerminal, Terminal, new_authenticator, require_interactive,
        show_and_confirm_material, unix_now,
    },
    credentials::{encrypt_totp_secret, hash_password, verify_totp},
    recovery_material::{RecoveryMaterial, RecoveryMaterialError},
};

pub async fn run(database: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let key = load_encryption_key()?;
    crate::credentials::verify_totp_key(&database, &key).await?;
    // Fail before any prompt when the signed list is not usable.
    let blocklist = SignedPasswordBlocklist::from_env()
        .map_err(|_| "A lista assinada de senhas bloqueadas nao esta configurada ou e invalida.")?;
    run_with(&mut StdTerminal, &database, &key, &blocklist).await
}

/// The interactive bootstrap against any terminal. The first administrator and the first
/// recovery material are created by one database call, once the operator has proven the TOTP
/// code and retyped the whole recovery material; nothing is written before that.
pub async fn run_with(
    terminal: &mut dyn Terminal,
    database: &PgPool,
    key: &[u8; 32],
    blocklist: &SignedPasswordBlocklist,
) -> ConsoleResult {
    require_interactive(terminal)?;
    let status: (bool, i32, i32) = sqlx::query_as("SELECT * FROM tarantula.bootstrap_status()")
        .fetch_one(database)
        .await?;
    if status.0 {
        terminal.print(
            "O bootstrap do primeiro administrador já foi concluído.
",
        )?;
        return Ok(());
    }
    if status.2 > 0 {
        terminal.print(&format!(
            "Bootstrap bloqueado por {} segundos após tentativas inválidas.
",
            status.2
        ))?;
        tokio::time::sleep(Duration::from_secs(status.2 as u64)).await;
    }

    let username = normalized_login(&terminal.read_line("Nome de usuário: ")?)?;
    let display_name = terminal.read_line("Nome de exibição: ")?;
    let email = terminal.read_line("E-mail (opcional): ")?;
    if display_name.trim().is_empty() {
        return Err("O nome de exibição é obrigatório.".into());
    }
    let email = email.trim().to_lowercase();
    if !email.is_empty() && !crate::users::valid_email(&email) {
        return Err("O e-mail informado é inválido (use nome@dominio).".into());
    }

    let password = terminal.read_secret("Senha (mínimo 15 caracteres): ")?;
    let confirmation = terminal.read_secret("Confirme a senha: ")?;
    if *password != *confirmation {
        return Err("As senhas não coincidem.".into());
    }
    blocklist.validate(&password).map_err(|error| match error {
        BlocklistError::Blocked => "Esta senha consta na lista local de senhas bloqueadas.",
        _ => "Nao foi possivel validar a lista local de senhas bloqueadas.",
    })?;
    let password_hash = Zeroizing::new(
        hash_password(&password)
            .map_err(|error| io::Error::other(format!("password hashing failed: {error:?}")))?,
    );

    let fresh = new_authenticator(&username)?;
    terminal.print_secret(&fresh.display)?;

    loop {
        let code = terminal.read_secret("Código TOTP de 6 dígitos: ")?;
        if let Some(step) = verify_totp(&fresh.totp, code.trim(), unix_now()?, -1) {
            let ciphertext = encrypt_totp_secret(key, &fresh.secret).map_err(|error| {
                io::Error::other(format!("TOTP secret encryption failed: {error:?}"))
            })?;
            // The first recovery material: shown, retyped in full, and only then committed
            // together with the account.
            let first_material = RecoveryMaterial::generate()?;
            show_and_confirm_material(terminal, &first_material)
                .map_err(|error| format!("{error} Bootstrap não concluído; nada foi gravado."))?;
            let finished = sqlx::query("SELECT tarantula.bootstrap_finish($1,$2,$3,$4,$5,$6,$7)")
                .bind(&username)
                .bind(&email)
                .bind(display_name.trim())
                .bind(password_hash.as_str())
                .bind(ciphertext)
                .bind(step as i64)
                .bind(first_material.digest().stored().as_bytes().as_slice())
                .execute(database)
                .await;
            return match finished {
                Ok(_) => {
                    terminal.print("Primeiro administrador criado com o material de recuperação exibido. O bootstrap foi encerrado.
")?;
                    Ok(())
                }
                Err(error) => match RecoveryMaterialError::from(error) {
                    failed @ RecoveryMaterialError::Database(_) => Err(format!(
                        "{failed} Nada foi gravado: o material de recuperação exibido é inválido; repita o bootstrap."
                    )
                    .into()),
                    _ => Err("Resultado incerto: a resposta do banco foi perdida. Tente entrar (login) com a conta que acabou de digitar, com a senha e o código do autenticador novo: se funcionar, o material de recuperação exibido vale, porque o administrador e o material são gravados juntos numa única transação. Guarde o material exibido até confirmar por login. Se o login não funcionar, repita o bootstrap; se ele disser que já foi concluído, o administrador existe: confirme pelo login antes de descartar o material.".into()),
                },
            };
        }

        let (failures, remaining): (i32, i32) = sqlx::query_as(
            "SELECT failed_attempts, GREATEST(0, COALESCE(EXTRACT(epoch FROM locked_until - clock_timestamp())::integer, 0)) FROM tarantula.bootstrap_failed_attempt()",
        )
        .fetch_one(database)
        .await?;
        if remaining > 0 {
            terminal.print(
                "Código inválido. Limite atingido; bootstrap bloqueado por 15 minutos.
",
            )?;
            tokio::time::sleep(Duration::from_secs(remaining as u64)).await;
            let reset: (bool, i32, i32) =
                sqlx::query_as("SELECT * FROM tarantula.bootstrap_status()")
                    .fetch_one(database)
                    .await?;
            if reset.0 {
                return Err("Bootstrap já concluído em outra sessão.".into());
            }
        } else {
            terminal.print(&format!(
                "Código inválido ({failures}/5). Tente novamente.
"
            ))?;
        }
    }
}

/// The first administrator must be able to log in, so the typed name goes through the same
/// normalization and format check as every other login.
pub fn normalized_login(typed: &str) -> Result<String, &'static str> {
    let username = normalize_username(typed);
    if valid_username(&username) {
        Ok(username)
    } else {
        Err(
            "Nome de usuário inválido: use de 3 a 64 caracteres entre letras minúsculas (a-z), números, ponto, hífen e sublinhado, começando por letra ou número.",
        )
    }
}

pub fn load_encryption_key() -> Result<[u8; 32], Box<dyn std::error::Error>> {
    load_key_from_env("TARANTULA_TOTP_KEY")
}

pub fn load_artifact_key() -> Result<[u8; 32], Box<dyn std::error::Error>> {
    load_key_from_env("TARANTULA_ARTIFACT_KEY")
}

/// Chave mestra da PKI gerenciada (02-T9); independente de TOTP e de artefatos (DEC-082).
pub fn load_pki_key() -> Result<[u8; 32], Box<dyn std::error::Error>> {
    load_key_from_env("TARANTULA_PKI_KEY")
}

/// Chave das credenciais de ativos (03-T9); independente de TOTP, artefatos e PKI. Ausente: o
/// SERVER sobe, mas nao grava segredos (o endpoint responde 503); presente e invalida: nao sobe.
pub fn load_credential_key() -> Result<Option<[u8; 32]>, Box<dyn std::error::Error>> {
    match std::env::var("TARANTULA_CREDENTIAL_KEY") {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error.into()),
        Ok(encoded) => parse_key("TARANTULA_CREDENTIAL_KEY", &Zeroizing::new(encoded)).map(Some),
    }
}

/// `TARANTULA_CREDENTIAL_KEY` must not equal any other key of the installation that is set.
pub fn credential_key_is_independent(credential: &[u8; 32], others: &[Option<[u8; 32]>]) -> bool {
    others.iter().flatten().all(|other| other != credential)
}

fn load_key_from_env(name: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let encoded = Zeroizing::new(std::env::var(name)?);
    parse_key(name, &encoded)
}

pub fn parse_key(name: &str, encoded: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let invalid = || format!("{name} deve conter 64 caracteres hexadecimais.");
    // `decode_hex` is strict (ASCII hex digits only), so multibyte text cannot panic or slip through.
    let decoded = Zeroizing::new(decode_hex(encoded).ok_or_else(invalid)?);
    let key: [u8; 32] = decoded.as_slice().try_into().map_err(|_| invalid())?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::{credential_key_is_independent, parse_key};

    #[test]
    fn the_credential_key_must_differ_from_every_other_key_that_is_set() {
        let credential = [1_u8; 32];
        assert!(credential_key_is_independent(&credential, &[]));
        assert!(credential_key_is_independent(
            &credential,
            &[None, Some([2; 32]), Some([3; 32])]
        ));
        assert!(!credential_key_is_independent(
            &credential,
            &[Some([2; 32]), Some([1; 32])]
        ));
    }

    #[test]
    fn key_parsing_accepts_only_64_ascii_hex_digits_and_never_panics() {
        assert_eq!(parse_key("K", &"ab".repeat(32)).unwrap(), [0xab; 32]);
        for bad in [
            "".to_owned(),
            "ab".repeat(31),
            "ab".repeat(33),
            // 64 bytes, but multibyte: slicing at every second byte used to panic.
            "é".repeat(32),
            format!("é{}", "a".repeat(62)),
            format!("+f{}", "ab".repeat(31)),
        ] {
            assert!(parse_key("K", &bad).is_err(), "{bad:?}");
        }
    }
}
