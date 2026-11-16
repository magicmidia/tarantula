//! Console flows of the recovery material (DEC-097/DEC-107): `recover-with-material` and
//! `rotate-recovery-material`, plus the terminal abstraction shared with `bootstrap` and
//! `recover-account`.
//!
//! The interaction is written against [`Terminal`] (prompts, masked prompts, a TTY check, a
//! screen clear) and the database against [`Backend`], so every flow is exercised by tests with
//! a scripted terminal and a real PostgreSQL, without a PTY (declared limit: the real terminal
//! implementation, `StdTerminal`, is not covered by an automated PTY test, and neither is the
//! effect of clearing the screen in conhost/Windows Terminal/ConPTY).
//!
//! Rules every flow follows:
//! - secrets (RM, new TOTP secret) are only SHOWN through `print_secret`, which refuses when the
//!   terminal is not interactive; every flow also refuses up front, before any prompt;
//! - the RM, passwords and codes are only READ through the masked prompt, never from arguments or
//!   the environment, and are `Zeroizing`; so are the strings built to show a secret;
//! - a new RM is shown, then the screen is cleared and the WHOLE RM must be retyped, and only
//!   then is the database touched; a mistyped RM aborts with nothing changed;
//! - the database calls are single AUTOCOMMIT statements (the functions take a pool);
//! - when the answer to the commit is lost (`Uncertain`), the console asks the database whether
//!   the material it displayed is the ACTIVE one (by its stored digest) instead of guessing; a
//!   "no" never says which material is valid, because another operation may have run since.

use std::{
    io::{self, IsTerminal, Write},
    time::{SystemTime, UNIX_EPOCH},
};

use ring::rand::{SecureRandom, SystemRandom};
use sqlx::PgPool;
use totp_rs::{Algorithm, Builder, Secret, Totp};
use zeroize::Zeroizing;

use crate::{
    auth::{normalize_username, valid_username},
    blocked_passwords::{BlocklistError, SignedPasswordBlocklist},
    credentials::{
        decrypt_totp_secret, encrypt_totp_secret, hash_password, verify_password, verify_totp,
    },
    password_policy::validate_password,
    recovery_material::{
        self as material, ActorIdentity, ConsoleStatus, ConsumeRequest, Denial, LockStatus,
        RecoveryMaterial, RecoveryMaterialError, RotationDenial, StoredDigest,
    },
};

pub type ConsoleResult = Result<(), Box<dyn std::error::Error>>;

pub const NOT_INTERACTIVE: &str = "Este comando mostra ou lê segredos e exige um terminal interativo (entrada e saída padrão ligadas a um terminal); nada foi alterado.";
/// DEC-139: the console flows that prove the administrator with a TOTP code cannot run for an account whose second
/// factor is off (the password is NOT accepted instead: these are the strongest acts of the installation).
pub const ADMIN_MFA_OFF: &str = "O segundo fator (TOTP) desta conta de administrador está desligado e este comando prova o administrador com o código TOTP. Ligue o segundo fator (Perfil da WEB, ou `tarantula-server user set-mfa --on`) e repita; nada foi alterado.";
const MATERIAL_SHOWN_INVALID: &str =
    "O material de recuperação exibido é inválido; o anterior continua válido.";
const TOTP_NOT_VALID: &str =
    "O autenticador TOTP recém-configurado NÃO vale; o TOTP anterior da conta continua.";
const ADMIN_UNAVAILABLE: &str =
    "Credenciais de administrador global inválidas ou conta indisponível; nada foi alterado.";
const ATTEMPTS: usize = 3;

/// A refusal that comes after the new authenticator was displayed.
fn declined(message: &str) -> Box<dyn std::error::Error> {
    format!("{message} {TOTP_NOT_VALID}").into()
}

/// A refusal that comes after the new authenticator AND the new material were displayed.
fn declined_with_material(message: &dyn std::fmt::Display) -> Box<dyn std::error::Error> {
    format!("{message} {MATERIAL_SHOWN_INVALID} {TOTP_NOT_VALID}").into()
}

/// The terminal a console flow talks to.
pub trait Terminal {
    /// Both standard input and standard output are terminals.
    fn is_interactive(&self) -> bool;
    /// Non-secret text.
    fn print(&mut self, text: &str) -> io::Result<()>;
    /// Secret text (the RM, a new TOTP secret). Implementations MUST refuse when the terminal is
    /// not interactive: redirected output would copy the secret into a file or a log.
    fn print_secret(&mut self, text: &str) -> io::Result<()>;
    /// A visible line (logins, confirmations).
    fn read_line(&mut self, prompt: &str) -> io::Result<String>;
    /// A masked line (passwords, codes, the RM). MUST fail clearly without a terminal.
    fn read_secret(&mut self, prompt: &str) -> io::Result<Zeroizing<String>>;
    /// Clears the visible screen (and the scrollback where the platform allows), so a displayed
    /// secret is not left behind.
    fn clear_screen(&mut self) -> io::Result<()>;
}

/// Interactive means BOTH streams are terminals: reading a secret from a pipe or showing one on a
/// redirected output is refused.
pub const fn interactive(stdin_is_terminal: bool, stdout_is_terminal: bool) -> bool {
    stdin_is_terminal && stdout_is_terminal
}

/// The real terminal (standard streams, `rpassword` for masked input).
pub struct StdTerminal;

impl Terminal for StdTerminal {
    fn is_interactive(&self) -> bool {
        interactive(io::stdin().is_terminal(), io::stdout().is_terminal())
    }

    fn print(&mut self, text: &str) -> io::Result<()> {
        let mut out = io::stdout().lock();
        out.write_all(text.as_bytes())?;
        out.flush()
    }

    fn print_secret(&mut self, text: &str) -> io::Result<()> {
        if !self.is_interactive() {
            return Err(io::Error::other(NOT_INTERACTIVE));
        }
        self.print(text)
    }

    fn read_line(&mut self, prompt: &str) -> io::Result<String> {
        self.print(prompt)?;
        let mut value = String::new();
        io::stdin().read_line(&mut value)?;
        Ok(value.trim_end_matches(['\r', '\n']).to_owned())
    }

    fn read_secret(&mut self, prompt: &str) -> io::Result<Zeroizing<String>> {
        if !self.is_interactive() {
            return Err(io::Error::other(NOT_INTERACTIVE));
        }
        rpassword::prompt_password(prompt).map(Zeroizing::new)
    }

    fn clear_screen(&mut self) -> io::Result<()> {
        if !self.is_interactive() {
            return Ok(());
        }
        clear_terminal()
    }
}

/// Windows consoles do not reliably interpret ANSI escapes (conhost without virtual-terminal
/// processing would print them literally), so the console's own `cls` clears the visible buffer.
/// Whether the scrollback of Windows Terminal is cleared too is not verified here.
#[cfg(windows)]
fn clear_terminal() -> io::Result<()> {
    let status = std::process::Command::new("cmd")
        .args(["/C", "cls"])
        .status()?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| io::Error::other("cls failed"))
}

/// ANSI: erase the screen and the scrollback, cursor home.
#[cfg(not(windows))]
fn clear_terminal() -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(b"\x1b[2J\x1b[3J\x1b[H")?;
    out.flush()
}

pub fn require_interactive(terminal: &dyn Terminal) -> ConsoleResult {
    if terminal.is_interactive() {
        Ok(())
    } else {
        Err(NOT_INTERACTIVE.into())
    }
}

pub(crate) fn unix_now() -> Result<u64, io::Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(io::Error::other)
}

pub(crate) fn authenticator(
    secret: Vec<u8>,
    account: &str,
) -> Result<Totp, Box<dyn std::error::Error>> {
    Ok(Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(account.to_owned())
        .build()?)
}

/// A fresh 160-bit TOTP secret, its authenticator and the texts to show (URL, manual key).
pub(crate) struct NewAuthenticator {
    pub secret: Zeroizing<Vec<u8>>,
    pub totp: Totp,
    pub display: Zeroizing<String>,
}

pub(crate) fn new_authenticator(
    account: &str,
) -> Result<NewAuthenticator, Box<dyn std::error::Error>> {
    let mut secret = Zeroizing::new(vec![0_u8; 20]);
    SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| io::Error::other("secure random unavailable"))?;
    let totp = authenticator(secret.to_vec(), account)?;
    let manual = Zeroizing::new(Secret::new(secret.to_vec().into_boxed_slice()).to_base32());
    let url = Zeroizing::new(totp.to_url()?);
    let display = Zeroizing::new(format!(
        "\nConfigure o autenticador da conta. Segredo exibido uma única vez:\n{}\nChave manual: {}\n",
        url.as_str(),
        manual.as_str()
    ));
    Ok(NewAuthenticator {
        secret,
        totp,
        display,
    })
}

/// Reads an RM at the masked prompt and validates it locally (format and verifier): no database,
/// no counted attempt. A few retries for typing errors.
fn read_material(
    terminal: &mut dyn Terminal,
    prompt: &str,
) -> Result<RecoveryMaterial, Box<dyn std::error::Error>> {
    for _ in 0..ATTEMPTS {
        let typed = terminal.read_secret(prompt)?;
        match RecoveryMaterial::parse(&typed) {
            Ok(parsed) => return Ok(parsed),
            Err(error) => terminal.print(&format!("{error} Nenhuma tentativa foi contada.\n"))?,
        }
    }
    Err("Material de recuperação ilegível; nada foi alterado.".into())
}

/// Shows a NEW RM once, clears the screen and requires the whole RM to be retyped. Nothing is
/// written anywhere before this returns `Ok`.
pub fn show_and_confirm_material(
    terminal: &mut dyn Terminal,
    new_material: &RecoveryMaterial,
) -> ConsoleResult {
    let shown = Zeroizing::new(format!(
        "\nNovo material de recuperação (exibido uma única vez):\n\n    {}\n\nGuarde-o fora do SERVER (cofre ou papel). Ele só vale depois da confirmação abaixo e da conclusão do comando.\n",
        new_material.display().as_str()
    ));
    terminal.print_secret(&shown)?;
    terminal.read_line("Pressione Enter depois de guardá-lo; a tela será limpa: ")?;
    terminal.clear_screen()?;
    for _ in 0..ATTEMPTS {
        let typed = terminal
            .read_secret("Digite o novo material de recuperação inteiro para confirmar: ")?;
        match RecoveryMaterial::parse(&typed) {
            Ok(parsed) if parsed.digest().as_bytes() == new_material.digest().as_bytes() => {
                return Ok(());
            }
            _ => terminal.print("O material digitado não confere com o exibido.\n")?,
        }
    }
    Err("Confirmação do material de recuperação falhou; nada foi alterado.".into())
}

/// What the console tells the operator when the answer to the commit was lost. It asks the
/// database one question: is the material I displayed (by its stored digest S) the active one
/// right now? Yes: it is the valid one (it was committed). No: the console does NOT claim the
/// previous one is valid, since another operation may have rotated or recovered in the meantime.
async fn settle_uncertain<B: Backend>(
    terminal: &mut dyn Terminal,
    backend: &B,
    displayed: &StoredDigest,
    success: &str,
    if_not_active: &str,
) -> ConsoleResult {
    terminal
        .print("Resultado incerto: a resposta do banco foi perdida. Consultando o estado...\n")?;
    match backend.is_active(displayed).await {
        Ok(true) => {
            terminal.print(success)?;
            Ok(())
        }
        Ok(false) => Err(format!(
            "O material exibido NÃO está ativo agora. O material anterior pode continuar válido, mas outra operação pode ter alterado o estado: faça login como administrador global e gire o material de recuperação (rotate-recovery-material) antes de depender dele. {if_not_active}"
        )
        .into()),
        Err(_) => Err(format!(
            "Não foi possível determinar qual material vale. Faça login como administrador global e gire o material de recuperação (rotate-recovery-material) antes de depender dele. {if_not_active}"
        )
        .into()),
    }
}

/// The database calls the flows make. Implemented for the pool; tests wrap it to inject faults.
// Not `Send`-bound on purpose: the flows run on the command's own task.
#[allow(async_fn_in_trait)]
pub trait Backend {
    async fn lock_status(&self) -> Result<LockStatus, RecoveryMaterialError>;
    async fn console_status(&self) -> Result<ConsoleStatus, RecoveryMaterialError>;
    async fn is_active(&self, stored: &StoredDigest) -> Result<bool, RecoveryMaterialError>;
    async fn record_denial(&self, reason: Denial, login: &str)
    -> Result<(), RecoveryMaterialError>;
    async fn record_rotation_denial(
        &self,
        reason: RotationDenial,
        claimed_operator: &str,
    ) -> Result<(), RecoveryMaterialError>;
    async fn consume(&self, request: ConsumeRequest<'_>) -> Result<(), RecoveryMaterialError>;
    async fn issue(
        &self,
        material: &RecoveryMaterial,
        actor_user_id: &str,
        actor_totp_step: i64,
    ) -> Result<i64, RecoveryMaterialError>;
    async fn actor_identity(
        &self,
        login: &str,
    ) -> Result<Option<ActorIdentity>, RecoveryMaterialError>;
}

impl Backend for PgPool {
    async fn lock_status(&self) -> Result<LockStatus, RecoveryMaterialError> {
        material::lock_status(self).await
    }
    async fn console_status(&self) -> Result<ConsoleStatus, RecoveryMaterialError> {
        material::console_status(self).await
    }
    async fn is_active(&self, stored: &StoredDigest) -> Result<bool, RecoveryMaterialError> {
        material::is_active(self, stored).await
    }
    async fn record_denial(
        &self,
        reason: Denial,
        login: &str,
    ) -> Result<(), RecoveryMaterialError> {
        material::record_denial(self, reason, login).await
    }
    async fn record_rotation_denial(
        &self,
        reason: RotationDenial,
        claimed_operator: &str,
    ) -> Result<(), RecoveryMaterialError> {
        material::record_rotation_denial(self, reason, claimed_operator).await
    }
    async fn consume(&self, request: ConsumeRequest<'_>) -> Result<(), RecoveryMaterialError> {
        material::consume(self, request).await
    }
    async fn issue(
        &self,
        new_material: &RecoveryMaterial,
        actor_user_id: &str,
        actor_totp_step: i64,
    ) -> Result<i64, RecoveryMaterialError> {
        material::issue(self, new_material, actor_user_id, actor_totp_step).await
    }
    async fn actor_identity(
        &self,
        login: &str,
    ) -> Result<Option<ActorIdentity>, RecoveryMaterialError> {
        material::actor_identity(self, login).await
    }
}

/// Why the signed local blocklist cannot be used, for the operator.
fn blocklist_problem(error: &BlocklistError) -> &'static str {
    match error {
        BlocklistError::NotConfigured => {
            "A lista local assinada de senhas bloqueadas não está configurada (TARANTULA_PASSWORD_BLOCKLIST_PATH e TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY)"
        }
        BlocklistError::InvalidConfiguration => {
            "A configuração da lista local assinada de senhas bloqueadas é inválida (chave pública)"
        }
        _ => "A lista local assinada de senhas bloqueadas está inválida ou indisponível",
    }
}

/// `tarantula-server recover-with-material`.
///
/// Order (DEC-107 review): masked RM -> local format/verifier check (no database, no attempt
/// counted) -> lock status (refuse early) -> target login -> new TOTP secret shown once and
/// proven by a code -> optional new password (local policy and signed list only, no remote
/// lookup; without a usable list the console refuses) -> new RM shown, screen cleared, whole RM
/// retyped -> one `consume` call.
pub async fn recover_with_material<B: Backend>(
    terminal: &mut dyn Terminal,
    backend: &B,
    totp_key: &[u8; 32],
    blocklist: Result<&SignedPasswordBlocklist, &BlocklistError>,
) -> ConsoleResult {
    require_interactive(terminal)?;
    let candidate = read_material(terminal, "Material de recuperação atual: ")?;

    let lock = backend
        .lock_status()
        .await
        .map_err(|error| error.to_string())?;
    if lock.lock_remaining_seconds > 0 {
        return Err(format!(
            "Recuperação por material bloqueada após tentativas inválidas; tente novamente em {} segundos. Nada foi alterado.",
            lock.lock_remaining_seconds
        )
        .into());
    }

    let login =
        normalize_username(&terminal.read_line("Conta de administrador global a recuperar: ")?);
    if !valid_username(&login) {
        return Err("Login inválido; nada foi alterado.".into());
    }

    let fresh = new_authenticator(&login)?;
    terminal.print_secret(&fresh.display)?;
    let mut totp_step = None;
    for _ in 0..ATTEMPTS {
        let code = terminal.read_secret("Código TOTP de 6 dígitos da conta: ")?;
        if let Some(step) = verify_totp(&fresh.totp, code.trim(), unix_now()?, -1) {
            totp_step = Some(step);
            break;
        }
        terminal.print("Código TOTP inválido.\n")?;
        record_best_effort(terminal, backend, Denial::InvalidTargetTotp, &login).await?;
    }
    let Some(totp_step) = totp_step else {
        return Err(declined("Código TOTP inicial inválido; nada foi alterado."));
    };

    let mut password_hash = None;
    if terminal
        .read_line("Definir também uma nova senha para a conta? [s/N]: ")?
        .trim()
        .eq_ignore_ascii_case("s")
    {
        let first = terminal.read_secret("Nova senha (mínimo 15 caracteres): ")?;
        let second = terminal.read_secret("Confirme a nova senha: ")?;
        if *first != *second {
            return Err(declined("As senhas não coincidem; nada foi alterado."));
        }
        if validate_password(&first).is_err() {
            record_best_effort(terminal, backend, Denial::PasswordPolicy, &login).await?;
            return Err(declined(
                "A nova senha não cumpre a política (15 a 1024 bytes); nada foi alterado.",
            ));
        }
        let list = blocklist.map_err(|error| {
            declined(&format!("{}; nada foi alterado.", blocklist_problem(error)))
        })?;
        match list.validate(&first) {
            Ok(()) => {}
            Err(BlocklistError::Blocked) => {
                record_best_effort(terminal, backend, Denial::PasswordBlocked, &login).await?;
                return Err(declined(
                    "Esta senha consta na lista local de senhas bloqueadas; nada foi alterado.",
                ));
            }
            Err(error) => {
                return Err(declined(&format!(
                    "{}; nada foi alterado.",
                    blocklist_problem(&error)
                )));
            }
        }
        password_hash = Some(Zeroizing::new(
            hash_password(&first).map_err(|_| io::Error::other("password hashing failed"))?,
        ));
    }

    let new_material = RecoveryMaterial::generate()?;
    show_and_confirm_material(terminal, &new_material)
        .map_err(|error| declined(&error.to_string()))?;

    let encrypted = encrypt_totp_secret(totp_key, &fresh.secret)
        .map_err(|_| io::Error::other("could not encrypt the TOTP secret"))?;
    let outcome = backend
        .consume(ConsumeRequest {
            candidate: &candidate,
            target_login: &login,
            new_material: &new_material,
            new_encrypted_totp_secret: &encrypted,
            new_totp_step: i64::try_from(totp_step)?,
            new_password_hash: password_hash.as_deref().map(String::as_str),
        })
        .await;
    let success = "Conta recuperada e reativada; sessões anteriores revogadas. O material de recuperação NOVO (exibido) é o válido; o anterior foi consumido.\n";
    match outcome {
        Ok(()) => {
            terminal.print(success)?;
            Ok(())
        }
        Err(error @ RecoveryMaterialError::Denied { .. })
        | Err(error @ RecoveryMaterialError::Database(_)) => Err(declined_with_material(&error)),
        Err(_) => {
            settle_uncertain(
                terminal,
                backend,
                &new_material.digest().stored(),
                success,
                "Guarde o material e o autenticador exibidos até confirmar por login; tente o autenticador novo e depois o anterior.",
            )
            .await
        }
    }
}

/// Audits a denial decided by the console. A failure to record does not hide the denial itself
/// (the caller reports that), but it is shown.
async fn record_best_effort<B: Backend>(
    terminal: &mut dyn Terminal,
    backend: &B,
    reason: Denial,
    login: &str,
) -> ConsoleResult {
    if backend.record_denial(reason, login).await.is_err() {
        terminal.print("(a tentativa negada não pôde ser registrada na auditoria)\n")?;
    }
    Ok(())
}

/// Same for a failed authentication of the administrator who rotates the material.
async fn record_rotation_best_effort<B: Backend>(
    terminal: &mut dyn Terminal,
    backend: &B,
    reason: RotationDenial,
    login: &str,
) -> ConsoleResult {
    if backend.record_rotation_denial(reason, login).await.is_err() {
        terminal.print("(a tentativa negada não pôde ser registrada na auditoria)\n")?;
    }
    Ok(())
}

/// `tarantula-server rotate-recovery-material`: issues the first material of an existing
/// installation or replaces the current one. The console authenticates a global administrator
/// (login, password, TOTP) itself; the database re-checks that the actor is an active global
/// administrator and consumes the TOTP step atomically. There is no way to issue without it.
/// Failed authentications are audited (no lock: the console login is the boundary).
pub async fn rotate_recovery_material<B: Backend>(
    terminal: &mut dyn Terminal,
    backend: &B,
    totp_key: &[u8; 32],
) -> ConsoleResult {
    require_interactive(terminal)?;
    let login = normalize_username(&terminal.read_line("Administrador global: ")?);
    let password = terminal.read_secret("Senha do administrador: ")?;
    let code = terminal.read_secret("Código TOTP do administrador: ")?;

    let actor = backend
        .actor_identity(&login)
        .await
        .map_err(|error| error.to_string())?;
    let Some(actor) = actor.filter(|actor| verify_password(&password, &actor.password_hash)) else {
        record_rotation_best_effort(
            terminal,
            backend,
            RotationDenial::InvalidCredentials,
            &login,
        )
        .await?;
        return Err(ADMIN_UNAVAILABLE.into());
    };
    if !actor.mfa_enabled {
        return Err(ADMIN_MFA_OFF.into());
    }
    let secret = decrypt_totp_secret(totp_key, &actor.encrypted_totp_secret)
        .map_err(|_| io::Error::other("could not decrypt the administrator TOTP"))?;
    let totp = authenticator(secret.to_vec(), &actor.username)?;
    let Some(step) = verify_totp(&totp, code.trim(), unix_now()?, actor.last_totp_step) else {
        record_rotation_best_effort(terminal, backend, RotationDenial::InvalidTotp, &login).await?;
        return Err(
            "Código TOTP do administrador inválido ou já utilizado; nada foi alterado.".into(),
        );
    };

    let before = backend
        .console_status()
        .await
        .map_err(|error| error.to_string())?;
    if before.state == "active" {
        terminal.print(&format!(
            "Já existe material de recuperação (revisão {}); o novo o substituirá e o atual deixará de valer.\n",
            before.revision
        ))?;
    } else {
        terminal.print("Ainda não há material de recuperação; este será o primeiro.\n")?;
    }
    let new_material = RecoveryMaterial::generate()?;
    show_and_confirm_material(terminal, &new_material)?;

    let success = "Material de recuperação emitido. O NOVO (exibido) é o válido; o anterior, se havia, foi invalidado.\n";
    match backend
        .issue(&new_material, &actor.id, i64::try_from(step)?)
        .await
    {
        Ok(_) => {
            terminal.print(success)?;
            Ok(())
        }
        Err(error @ RecoveryMaterialError::Database(_)) => {
            Err(format!("{error} {MATERIAL_SHOWN_INVALID}").into())
        }
        Err(_) => {
            settle_uncertain(
                terminal,
                backend,
                &new_material.digest().stored(),
                success,
                "",
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_terminal_is_interactive_only_when_both_streams_are_terminals() {
        assert!(interactive(true, true));
        assert!(
            !interactive(true, false),
            "a redirected output copies the secret"
        );
        assert!(
            !interactive(false, true),
            "a piped input is not a masked prompt"
        );
        assert!(!interactive(false, false));
    }

    /// The primitive the Windows clear relies on: `cls` succeeds and, unlike an ANSI escape, never
    /// writes an ESC byte to a stream that is not a console (it writes a form feed).
    #[cfg(windows)]
    #[test]
    fn cls_does_not_echo_an_escape_sequence() {
        let output = std::process::Command::new("cmd")
            .args(["/C", "cls"])
            .output()
            .expect("cmd /C cls");
        assert!(output.status.success());
        assert!(!output.stdout.contains(&0x1b));
    }

    #[test]
    fn the_blocklist_problems_are_told_apart() {
        let missing = blocklist_problem(&BlocklistError::NotConfigured);
        let configuration = blocklist_problem(&BlocklistError::InvalidConfiguration);
        let invalid = blocklist_problem(&BlocklistError::InvalidSignature);
        assert!(missing.contains("não está configurada"));
        assert!(
            configuration.contains("configuração")
                && !configuration.contains("não está configurada")
        );
        assert!(
            invalid.contains("inválida ou indisponível")
                && !invalid.contains("não está configurada")
        );
        assert_eq!(invalid, blocklist_problem(&BlocklistError::Unavailable));
    }
}
