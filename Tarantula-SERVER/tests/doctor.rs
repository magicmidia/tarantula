//! Comandos do próprio SERVER (06-T6): `doctor`, `config check` e `migrate status`, pelo binário real.
//!
//! O que se prova: saída sem segredo (varredura com canários, com controle positivo), só leitura
//! (o banco e o disco não mudam), `migrate` recusa o que não é `status`, `config check` concorda com
//! o `serve`, capacidade que falha não rebaixa as outras, códigos de saída e JSON estável.
//!
//! Sem banco: só o que não precisa dele. Com `TARANTULA_TEST_REQUIRE_DB=1` (ou pelo
//! `tools/verificar.py`) rodam também os cenários de banco: o clone principal (`TARANTULA_TEST_*`) e o
//! banco de atualização (`TARANTULA_TEST_UPGRADE_*`, vazio, que a suíte migra e adultera).

mod common;

use std::{
    collections::BTreeSet,
    env, fs,
    net::TcpListener,
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde_json::Value;
use sqlx::{migrate::Migrator, postgres::PgPoolOptions};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
const BIN: &str = env!("CARGO_BIN_EXE_tarantula-server");

type Vars = Vec<(String, String)>;

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|error| panic!("stdout is not JSON ({error}): {}", self.stdout))
    }
    fn all(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

fn command(args: &[&str], vars: &Vars, cwd: &Path) -> Command {
    let mut command = Command::new(BIN);
    command.args(args).current_dir(cwd).stdin(Stdio::null());
    // Nada `TARANTULA_*` do chamador vaza: um banco alheio apontado por engano.
    for (name, _) in env::vars() {
        if name.starts_with("TARANTULA_") {
            command.env_remove(name);
        }
    }
    command.envs(vars.iter().map(|(k, v)| (k, v)));
    command
}

fn run(args: &[&str], vars: &Vars, cwd: &Path) -> Run {
    let output = command(args, vars, cwd).output().expect("run the binary");
    Run {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn hex_key(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn with(vars: &Vars, name: &str, value: &str) -> Vars {
    let mut vars: Vars = vars.iter().filter(|(k, _)| k != name).cloned().collect();
    vars.push((name.to_owned(), value.to_owned()));
    vars
}

fn without(vars: &Vars, name: &str) -> Vars {
    vars.iter().filter(|(k, _)| k != name).cloned().collect()
}

const DB_PASSWORD: &str = "dbpass-CANARY-7731";

/// O mínimo que o `serve` exige (banco, chave TOTP, lista de senhas), todo válido; o banco aponta a
/// uma porta fechada, onde ninguém escuta.
fn minimal_env(dir: &Path) -> Vars {
    let pairs = [
        (
            "TARANTULA_DATABASE_URL",
            format!("postgres://tarantula_login:{DB_PASSWORD}@127.0.0.1:1/tarantula_none"),
        ),
        ("TARANTULA_TOTP_KEY", hex_key(0x11)),
        (
            "TARANTULA_PASSWORD_BLOCKLIST_PATH",
            dir.join("blocklist.txt").to_string_lossy().into_owned(),
        ),
        ("TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY", hex_key(0x66)),
        ("TARANTULA_SERVER_BIND", "127.0.0.1:0".to_owned()),
    ];
    pairs.map(|(k, v)| (k.to_owned(), v)).to_vec()
}

/// Tudo configurado ao mesmo tempo, cada valor sensível com um canário próprio: chaves, senhas, caminhos.
/// Devolve também os canários (o que NUNCA pode aparecer na saída).
fn full_env(dir: &Path) -> (Vars, Vec<String>) {
    let artifacts = dir.join("artifacts-CANARY-dir");
    fs::create_dir_all(&artifacts).unwrap();
    let nats_password = dir.join("natspass-CANARY.txt");
    fs::write(&nats_password, "nats-secret-CANARY-5521\n").unwrap();
    let mut vars = minimal_env(dir);
    let extra = [
        (
            "TARANTULA_RECOVERY_DATABASE_URL",
            format!("postgres://rec:{DB_PASSWORD}2@127.0.0.1:1/tarantula_none"),
        ),
        (
            "TARANTULA_MIGRATION_DATABASE_URL",
            format!("postgres://own:{DB_PASSWORD}3@127.0.0.1:1/tarantula_none"),
        ),
        ("TARANTULA_ARTIFACT_KEY", hex_key(0x22)),
        ("TARANTULA_CREDENTIAL_KEY", hex_key(0x33)),
        ("TARANTULA_PACKAGE_SIGNING_KEY", hex_key(0x44)),
        ("TARANTULA_PKI_KEY", hex_key(0x55)),
        (
            "TARANTULA_PKI_DIR",
            dir.join("pki-CANARY-dir").to_string_lossy().into_owned(),
        ),
        (
            "TARANTULA_AGENT_TLS_CERT",
            dir.join("cert-CANARY.pem").to_string_lossy().into_owned(),
        ),
        (
            "TARANTULA_AGENT_TLS_KEY",
            dir.join("key-CANARY.pem").to_string_lossy().into_owned(),
        ),
        (
            "TARANTULA_ARTIFACT_DIR",
            artifacts.to_string_lossy().into_owned(),
        ),
        ("TARANTULA_NATS_URL", "nats://127.0.0.1:1".to_owned()),
        ("TARANTULA_NATS_USER", "natsuser-CANARY".to_owned()),
        (
            "TARANTULA_NATS_PASSWORD_FILE",
            nats_password.to_string_lossy().into_owned(),
        ),
        ("TARANTULA_SMTP_HOST", "mail.example.org".to_owned()),
        ("TARANTULA_SMTP_FROM", "tarantula@example.org".to_owned()),
        ("TARANTULA_SMTP_USERNAME", "smtpuser-CANARY".to_owned()),
        (
            "TARANTULA_SMTP_PASSWORD",
            "smtp-secret-CANARY-8842".to_owned(),
        ),
        (
            "TARANTULA_ARTIFACT_S3_ENDPOINT",
            "https://s3.example.org".to_owned(),
        ),
        ("TARANTULA_ARTIFACT_S3_REGION", "us-east-1".to_owned()),
        (
            "TARANTULA_ARTIFACT_S3_BUCKET",
            "tarantula-bucket".to_owned(),
        ),
        (
            "TARANTULA_ARTIFACT_S3_ACCESS_KEY_ID",
            "AKIACANARY0001".to_owned(),
        ),
        (
            "TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY",
            "s3-secret-CANARY-9903".to_owned(),
        ),
        (
            "TARANTULA_GIT_EXPORT_ALLOWED_HOSTS",
            "git.example.org".to_owned(),
        ),
    ];
    vars.extend(extra.map(|(k, v)| (k.to_owned(), v)));
    let mut canaries: Vec<String> = vars
        .iter()
        .filter(|(name, _)| {
            !name.ends_with("_BIND") && !name.ends_with("_HOSTS") && !name.ends_with("_FROM")
        })
        .map(|(_, value)| value.clone())
        .collect();
    // Prefixos de chave e trechos que um erro cru de biblioteca traria.
    for byte in [0x11, 0x22, 0x33, 0x44, 0x55, 0x66] {
        canaries.push(hex_key(byte)[..16].to_owned());
    }
    canaries.extend(
        [
            "CANARY",
            "127.0.0.1:1",
            "Connection refused",
            "os error",
            "error returning",
            "pool timed out",
            "tarantula_login",
        ]
        .map(str::to_owned),
    );
    canaries.push(dir.to_string_lossy().into_owned());
    (vars, canaries)
}

fn leaked<'a>(text: &str, canaries: &'a [String]) -> Vec<&'a str> {
    canaries
        .iter()
        .filter(|canary| text.contains(canary.as_str()))
        .map(String::as_str)
        .collect()
}

fn listing(dir: &Path) -> BTreeSet<String> {
    fn walk(dir: &Path, out: &mut BTreeSet<String>) {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let size = entry.metadata().map_or(0, |meta| meta.len());
            out.insert(format!("{}:{size}", path.display()));
            if path.is_dir() {
                walk(&path, out);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(dir, &mut out);
    out
}

fn rules(run: &Run) -> Vec<(String, String, String)> {
    run.json()["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|r| {
            let text = |key: &str| r[key].as_str().unwrap().to_owned();
            (text("rule_id"), text("status"), text("detail_code"))
        })
        .collect()
}

fn rule(run: &Run, id: &str) -> (String, String) {
    let all = rules(run);
    let found = all
        .iter()
        .find(|r| r.0 == id)
        .unwrap_or_else(|| panic!("rule {id} missing in {all:?}"));
    (found.1.clone(), found.2.clone())
}

fn checks(run: &Run) -> Vec<(String, String, String)> {
    run.json()["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .map(|c| {
            let text = |key: &str| c[key].as_str().unwrap().to_owned();
            (text("id"), text("status"), text("detail_code"))
        })
        .collect()
}

fn check(run: &Run, id: &str) -> (String, String) {
    let all = checks(run);
    let found = all
        .iter()
        .find(|c| c.0 == id)
        .unwrap_or_else(|| panic!("check {id} missing in {all:?}"));
    (found.1.clone(), found.2.clone())
}

fn readiness(run: &Run, capability: &str) -> String {
    run.json()["readiness"][capability]
        .as_str()
        .unwrap()
        .to_owned()
}

// ---------------------------------------------------------------------------------------------
// Sem banco
// ---------------------------------------------------------------------------------------------

#[test]
fn the_scanner_finds_a_planted_secret_so_a_clean_sweep_means_something() {
    let canaries = vec![
        "nats-secret-CANARY-5521".to_owned(),
        hex_key(0x11)[..16].to_owned(),
    ];
    assert_eq!(
        leaked("saída com nats-secret-CANARY-5521 dentro", &canaries).len(),
        1
    );
    assert_eq!(
        leaked(&format!("prefixo {}", &hex_key(0x11)[..16]), &canaries).len(),
        1
    );
    assert!(leaked("saída limpa", &canaries).is_empty());
}

#[test]
fn no_command_prints_a_secret_on_success_or_failure_and_none_creates_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let (base, canaries) = full_env(dir.path());
    // Falha por banco inalcançável, por URL ilegível, por chave inválida e por arquivo de segredo ausente.
    let variants: Vec<Vars> = vec![
        base.clone(),
        with(
            &without(&base, "TARANTULA_NATS_URL"),
            "TARANTULA_DATABASE_URL",
            "postgres://u:dbpass-CANARY-7731@@bad host:xyz/db",
        ),
        with(
            &without(&base, "TARANTULA_NATS_URL"),
            "TARANTULA_TOTP_KEY",
            &format!("{}zz", &hex_key(0x11)[..62]),
        ),
        with(
            &base,
            "TARANTULA_NATS_PASSWORD_FILE",
            &dir.path().join("absent-CANARY").to_string_lossy(),
        ),
    ];
    let before = listing(dir.path());
    let mut commands_run = 0;
    for vars in &variants {
        for args in [
            &["doctor"][..],
            &["doctor", "--json"],
            &["config", "check"],
            &["config", "check", "--json"],
            &["migrate", "status"],
            &["migrate", "status", "--json"],
        ] {
            let result = run(args, vars, dir.path());
            commands_run += 1;
            assert!(
                matches!(result.code, 0 | 3 | 4),
                "{args:?} exited {} ({})",
                result.code,
                result.stderr
            );
            let found = leaked(&result.all(), &canaries);
            assert!(
                found.is_empty(),
                "{args:?} leaked {found:?}:\n{}",
                result.all()
            );
        }
    }
    assert_eq!(commands_run, 24);
    assert_eq!(
        listing(dir.path()),
        before,
        "a command created or changed a file"
    );
}

#[test]
fn migrate_refuses_everything_but_status_with_exit_2_and_does_not_even_connect() {
    let dir = tempfile::tempdir().unwrap();
    let vars = with(
        &minimal_env(dir.path()),
        "TARANTULA_MIGRATION_DATABASE_URL",
        "postgres://o:p@127.0.0.1:1/x",
    );
    for args in [
        &["migrate", "statu"][..],
        &["migrate", "qualquercoisa"],
        &["migrate", "--json"],
        &["migrate", "status", "extra"],
        &["migrate", "status", "--offline"],
    ] {
        let result = run(args, &vars, dir.path());
        assert_eq!(result.code, 2, "{args:?}: {}", result.all());
        assert!(
            result.stderr.contains("Uso:"),
            "{args:?}: {}",
            result.stderr
        );
        assert!(
            !result.stderr.contains("stopped"),
            "{args:?} went on to connect"
        );
    }
    // Controle positivo: `migrate` sem argumento segue o caminho que aplica (aqui só chega a tentar
    // conectar, e falha com o código 1 do erro de execução, não com o 2 do uso).
    let apply = run(&["migrate"], &vars, dir.path());
    assert_eq!(apply.code, 1, "{}", apply.all());
    assert!(apply.stderr.contains("stopped"), "{}", apply.stderr);
    // REV2: `migrate` (which APPLIES) says a fixed code, as `migrate status` does, never the text of the library
    // (it can carry the address and the user of the database, and this command holds the owner's credential).
    let secret = with(
        &minimal_env(dir.path()),
        "TARANTULA_MIGRATION_DATABASE_URL",
        "postgres://owner-CANARY:pw-CANARY-77@127.0.0.1:1/db-CANARY",
    );
    let failed = run(&["migrate"], &secret, dir.path());
    assert_eq!(failed.code, 1, "{}", failed.all());
    assert!(
        failed.stderr.contains("stopped: connection_failed"),
        "{}",
        failed.stderr
    );
    for leak in ["CANARY", "127.0.0.1", "os error", "refused"] {
        assert!(!failed.all().contains(leak), "{leak}: {}", failed.all());
    }
}

#[test]
fn a_line_the_doctor_cannot_prove_never_makes_its_group_ready() {
    let dir = tempfile::tempdir().unwrap();
    let (full, _) = full_env(dir.path());
    let result = run(&["doctor", "--json", "--offline"], &full, dir.path());
    // The vault: the doctor only reads, so it checks the shape of the key and cannot prove the registered check.
    assert_eq!(
        check(&result, "credentials.vault"),
        ("skipped".into(), "read_only_no_registration_check".into()),
        "{}",
        result.all()
    );
    assert_eq!(readiness(&result, "credentials"), "unknown");
    // The control: without the key the group is `disabled`, not `unknown` (a line that is not configured is not a
    // line that was not proved).
    let without_key = run(
        &["doctor", "--json", "--offline"],
        &without(&full, "TARANTULA_CREDENTIAL_KEY"),
        dir.path(),
    );
    assert_eq!(
        check(&without_key, "credentials.vault").0,
        "disabled",
        "{}",
        without_key.all()
    );
    assert_eq!(readiness(&without_key, "credentials"), "disabled");

    // A group with a line that WAS proved next to one that was not: `agents` has `package.signing` (configured) and
    // `agents.tls`, whose certificate the internal parser cannot read (it only knows the P-256 profile of the project's
    // PKI). The proved line must not carry the group to `ready`.
    let external = with(
        &without(&without(&full, "TARANTULA_PKI_DIR"), "TARANTULA_PKI_KEY"),
        "TARANTULA_AGENT_CLIENT_CA",
        &dir.path().join("ca.pem").to_string_lossy(),
    );
    let certificate = dir.path().join("cert-CANARY.pem");
    fs::write(
        &certificate,
        "-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let agents = run(&["doctor", "--json", "--offline"], &external, dir.path());
    assert_eq!(
        check(&agents, "agents.tls"),
        ("skipped".into(), "certificate_not_parsable".into()),
        "{}",
        agents.all()
    );
    assert_eq!(
        check(&agents, "package.signing"),
        ("ok".into(), "configured".into())
    );
    assert_eq!(readiness(&agents, "agents"), "unknown");
}

/// 07-T16 (DEC-135): the key that signs the terminal and the write authorizations is the package-signing key. The doctor says
/// whether writing is available, and a key that is set and unusable is a failure, never "disabled".
#[test]
fn the_doctor_says_whether_the_terminal_and_writing_have_their_signing_key() {
    let dir = tempfile::tempdir().unwrap();
    let (full, _) = full_env(dir.path());
    let doctor = |vars: &Vars| run(&["doctor", "--json", "--offline"], vars, dir.path());
    // Control: with the key the line is `ok`.
    let with_key = doctor(&full);
    assert_eq!(
        check(&with_key, "write.signer"),
        ("ok".into(), "configured".into()),
        "{}",
        with_key.all()
    );
    // Without it: disabled with the reason, and the write capability is not declared ready by another line.
    let without_key = doctor(&without(&full, "TARANTULA_PACKAGE_SIGNING_KEY"));
    assert_eq!(
        check(&without_key, "write.signer"),
        ("disabled".into(), "write_unavailable".into()),
        "{}",
        without_key.all()
    );
    // Set and unusable (not 64 hex) or repeating another key: a failure that names the code.
    let repeated = hex_key(0x11);
    for (value, code) in [("zz", "bad_format"), (repeated.as_str(), "not_independent")] {
        let broken = doctor(&with(&full, "TARANTULA_PACKAGE_SIGNING_KEY", value));
        assert_eq!(
            check(&broken, "write.signer"),
            ("fail".into(), code.into()),
            "{}",
            broken.all()
        );
        assert_eq!(broken.code, 4, "a failed line fails the doctor");
    }
}

#[test]
fn usage_errors_exit_2_for_every_command() {
    let dir = tempfile::tempdir().unwrap();
    let vars = minimal_env(dir.path());
    for args in [
        &["doctor", "--bogus"][..],
        &["doctor", "extra"],
        &["config"],
        &["config", "bogus"],
        &["config", "check", "--offline"],
    ] {
        let result = run(args, &vars, dir.path());
        assert_eq!(result.code, 2, "{args:?}: {}", result.all());
        assert!(result.stdout.is_empty(), "{args:?} wrote to stdout");
    }
}

#[test]
fn an_internal_failure_to_write_the_report_exits_1() {
    let dir = tempfile::tempdir().unwrap();
    let vars = minimal_env(dir.path());
    let mut child = command(&["doctor", "--json", "--offline"], &vars, dir.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    drop(child.stdout.take()); // quem lê some: a escrita falha
    assert_eq!(child.wait().unwrap().code(), Some(1));
}

/// Cada recusa do `serve` que o `config check` diz reproduzir: (variável, valor, regra, código, marca na
/// mensagem do `serve`). `None` no valor remove a variável.
fn fixtures() -> Vec<(
    &'static str,
    Option<String>,
    &'static str,
    &'static str,
    &'static str,
)> {
    vec![
        (
            "TARANTULA_TOTP_KEY",
            Some("zz".into()),
            "totp_key",
            "bad_format",
            "TARANTULA_TOTP_KEY",
        ),
        (
            "TARANTULA_SERVER_BIND",
            Some("0.0.0.0:8080".into()),
            "server_bind",
            "not_loopback",
            "loopback only",
        ),
        (
            "TARANTULA_DB_POOL_MAX",
            Some("0".into()),
            "scale_limits",
            "bad_format",
            "TARANTULA_DB_POOL_MAX",
        ),
        (
            "TARANTULA_CREDENTIAL_KEY",
            Some(hex_key(0x11)),
            "credential_key",
            "not_independent",
            "independent",
        ),
        (
            "TARANTULA_PACKAGE_SIGNING_KEY",
            Some(hex_key(0x11)),
            "package_signing_key",
            "not_independent",
            "independent",
        ),
        (
            "TARANTULA_RECORDING_KEY",
            Some("zz".into()),
            "recording_key",
            "bad_format",
            "TARANTULA_RECORDING_KEY",
        ),
        (
            "TARANTULA_RECORDING_KEY",
            Some(hex_key(0x11)),
            "recording_key",
            "not_independent",
            "independent",
        ),
        (
            "TARANTULA_NATS_TOKEN_FILE",
            Some("whatever".into()),
            "messaging_nats",
            "conflict",
            "mutually exclusive",
        ),
        (
            "TARANTULA_SMTP_TLS",
            Some("plain".into()),
            "notifications_smtp",
            "bad_format",
            "TARANTULA_SMTP_TLS",
        ),
        (
            "TARANTULA_AGENT_CLIENT_CA",
            Some("ca.pem".into()),
            "agent_tls",
            "conflict",
            "nao podem",
        ),
        (
            "TARANTULA_PKI_KEY_ONLY_PROBE",
            None,
            "agent_tls",
            "incomplete",
            "juntos",
        ),
        (
            "TARANTULA_ARTIFACT_KEY",
            Some(hex_key(0x11)),
            "artifact_key",
            "not_independent",
            "independent",
        ),
    ]
}

/// Ambiente em que cada fixture é "uma única coisa errada". Com o canal de AGENTs ligado (para as
/// regras que só existem nele) e o modo `external`, para a fixture de conflito de PKI poder se somar.
fn fixture_env(dir: &Path, database: &str) -> Vars {
    let (full, _) = full_env(dir);
    let vars = without(
        &without(&without(&full, "TARANTULA_PKI_DIR"), "TARANTULA_PKI_KEY"),
        "TARANTULA_NATS_USER",
    );
    let vars = without(
        &without(&vars, "TARANTULA_NATS_PASSWORD_FILE"),
        "TARANTULA_ARTIFACT_S3_ENDPOINT",
    );
    let vars = vars
        .into_iter()
        .filter(|(name, _)| !name.starts_with("TARANTULA_ARTIFACT_S3_"))
        .collect::<Vars>();
    let vars = with(&vars, "TARANTULA_DATABASE_URL", database);
    // Modo `external`: a CA do operador.
    let vars = with(
        &vars,
        "TARANTULA_AGENT_CLIENT_CA",
        &dir.join("ca-CANARY.pem").to_string_lossy(),
    );
    with(&vars, "TARANTULA_SERVER_BIND", "127.0.0.1:0")
}

fn overlay(base: &Vars, name: &str, value: &Option<String>) -> Vars {
    match (name, value) {
        // Conflito dos dois modos: acrescenta o diretório gerenciado ao modo `external` já ligado.
        // Usuário e token juntos: as duas credenciais do NATS são exclusivas.
        ("TARANTULA_NATS_TOKEN_FILE", Some(file)) => with(
            &with(base, "TARANTULA_NATS_USER", "natsuser"),
            "TARANTULA_NATS_TOKEN_FILE",
            file,
        ),
        ("TARANTULA_AGENT_CLIENT_CA", _) => with(
            &with(base, "TARANTULA_PKI_DIR", "pki"),
            "TARANTULA_PKI_KEY",
            &hex_key(0x55),
        ),
        // `PKI_DIR` sem `PKI_KEY`: sem CA do operador, só o diretório.
        ("TARANTULA_PKI_KEY_ONLY_PROBE", _) => with(
            &without(base, "TARANTULA_AGENT_CLIENT_CA"),
            "TARANTULA_PKI_DIR",
            "pki",
        ),
        (_, Some(value)) => with(base, name, value),
        (_, None) => without(base, name),
    }
}

#[test]
fn config_check_accepts_a_valid_environment_and_refuses_each_broken_rule_without_the_value() {
    let dir = tempfile::tempdir().unwrap();
    let base = fixture_env(
        dir.path(),
        "postgres://tarantula_login:dbpass-CANARY-7731@127.0.0.1:1/tarantula_none",
    );
    // Controle positivo: o ambiente de base passa inteiro (e cada fixture falha por UMA regra).
    let good = run(&["config", "check", "--json"], &base, dir.path());
    assert_eq!(good.code, 0, "{}", good.all());
    assert_eq!(good.json()["schema"], "tarantula.server.config_check/v1");
    assert!(
        rules(&good).iter().all(|r| r.1 == "ok"),
        "{:?}",
        rules(&good)
    );
    for (name, value, rule_id, detail, _) in fixtures() {
        let vars = overlay(&base, name, &value);
        let result = run(&["config", "check", "--json"], &vars, dir.path());
        assert_eq!(result.code, 4, "{name}: {}", result.all());
        assert_eq!(
            rule(&result, rule_id),
            ("fail".to_owned(), detail.to_owned()),
            "{name}"
        );
        let failing: Vec<_> = rules(&result)
            .into_iter()
            .filter(|r| r.1 == "fail")
            .collect();
        assert_eq!(
            failing.len(),
            1,
            "{name} broke more than one rule: {failing:?}"
        );
        for (_, value) in &vars {
            if value.len() >= 16 && value != "127.0.0.1:0" {
                assert!(
                    !result.all().contains(value.as_str()),
                    "{name} printed a value"
                );
            }
        }
    }
    // Obrigatória ausente: falha fechada, não "provavelmente ok".
    let missing = run(
        &["config", "check", "--json"],
        &without(&base, "TARANTULA_TOTP_KEY"),
        dir.path(),
    );
    assert_eq!(
        rule(&missing, "totp_key"),
        ("fail".to_owned(), "missing".to_owned())
    );
}

#[test]
fn the_json_of_config_check_is_stable() {
    let dir = tempfile::tempdir().unwrap();
    let base = fixture_env(dir.path(), "postgres://u:p@127.0.0.1:1/x");
    let json = run(&["config", "check", "--json"], &base, dir.path()).json();
    let ids: Vec<&str> = json["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["rule_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "database_url",
            "recovery_database_url",
            "migration_database_url",
            "totp_key",
            "credential_key",
            "package_signing_key",
            "recording_key",
            "password_blocklist",
            "server_bind",
            "scale_limits",
            "messaging_nats",
            "notifications_smtp",
            "agent_tls",
            "artifact_key",
            "agent_bind",
            "artifact_limit",
            "retention_interval",
            "artifact_s3",
            "git_export"
        ]
    );
    assert_eq!(json["status"], "ok");
    let mut keys: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["rules", "schema", "status"]);
}

#[test]
fn doctor_with_the_database_down_degrades_only_what_depends_on_it_and_exits_4() {
    let dir = tempfile::tempdir().unwrap();
    let base = minimal_env(dir.path());
    let result = run(&["doctor", "--json"], &base, dir.path());
    assert_eq!(result.code, 4, "{}", result.all());
    assert_eq!(
        check(&result, "database.connect"),
        ("fail".into(), "connection_failed".into())
    );
    assert_eq!(check(&result, "database.clock_skew").0, "skipped");
    assert_eq!(check(&result, "config.valid"), ("ok".into(), "ok".into()));
    assert_eq!(readiness(&result, "administration"), "unavailable");
    // As outras capacidades seguem como estavam: nenhuma é rebaixada pela queda do banco.
    assert_eq!(readiness(&result, "messaging"), "disabled");
    assert_eq!(readiness(&result, "agents"), "disabled");
}

#[test]
fn the_offline_doctor_does_not_touch_the_network_and_its_json_is_stable() {
    let dir = tempfile::tempdir().unwrap();
    // Um NATS configurado que ninguém atende: com `--offline` nem se tenta.
    let vars = with(
        &minimal_env(dir.path()),
        "TARANTULA_NATS_URL",
        "nats://127.0.0.1:1",
    );
    let started = std::time::Instant::now();
    let result = run(&["doctor", "--json", "--offline"], &vars, dir.path());
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "--offline waited for the network"
    );
    assert_eq!(result.code, 0, "{}", result.all());
    let json = result.json();
    assert_eq!(json["schema"], "tarantula.server.doctor/v1");
    assert_eq!(json["build"]["api_version"], "v1");
    let golden: Vec<(String, String, String)> = [
        ("build.version", "ok", "version"),
        ("config.valid", "ok", "ok"),
        ("database.connect", "skipped", "offline"),
        ("database.migrations", "skipped", "offline"),
        ("database.clock_skew", "skipped", "offline"),
        ("time.nts", "skipped", "not_applicable"),
        ("artifacts.dir", "disabled", "agent_channel_off"),
        ("artifacts.space", "disabled", "agent_channel_off"),
        ("artifacts.s3", "disabled", "agent_channel_off"),
        ("credentials.vault", "disabled", "not_configured"),
        ("agents.tls", "disabled", "not_configured"),
        ("package.signing", "disabled", "not_configured"),
        ("write.signer", "disabled", "write_unavailable"),
        ("messaging.nats", "skipped", "offline"),
        ("notifications.smtp", "disabled", "not_configured"),
        ("git_export.config", "disabled", "agent_channel_off"),
        (
            "remote_password_check.config",
            "skipped",
            "stored_in_database",
        ),
    ]
    .map(|(a, b, c)| (a.to_owned(), b.to_owned(), c.to_owned()))
    .to_vec();
    assert_eq!(checks(&result), golden);
    let ready: Vec<(String, String)> = json["readiness"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
        .collect();
    let mut expected: Vec<(String, String)> = [
        ("administration", "unknown"),
        ("agents", "disabled"),
        ("artifacts", "disabled"),
        ("credentials", "disabled"),
        ("git_export", "disabled"),
        ("messaging", "unknown"),
        ("notifications_email", "disabled"),
        ("remote_password_check", "unknown"),
    ]
    .map(|(a, b)| (a.to_owned(), b.to_owned()))
    .to_vec();
    expected.sort();
    let mut ready_sorted = ready;
    ready_sorted.sort();
    assert_eq!(ready_sorted, expected);
}

#[test]
fn the_cwd_stays_empty_for_the_read_only_commands() {
    let dir = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let vars = minimal_env(dir.path());
    for args in [
        &["doctor", "--offline"][..],
        &["config", "check"],
        &["migrate", "status"],
    ] {
        let _ = run(args, &vars, work.path());
    }
    assert!(listing(work.path()).is_empty());
}

// ---------------------------------------------------------------------------------------------
// Com banco
// ---------------------------------------------------------------------------------------------

fn url(name: &str) -> Option<String> {
    env::var(name).ok()
}

async fn owner_pool(url: &str) -> sqlx::PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .connect(url)
        .await
        .unwrap()
}

async fn table_exists(pool: &sqlx::PgPool) -> bool {
    sqlx::query_scalar("SELECT to_regclass('public._sqlx_migrations') IS NOT NULL")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn applied_rows(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM public._sqlx_migrations")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn embedded_count() -> usize {
    MIGRATOR
        .iter()
        .filter(|m| !m.migration_type.is_down_migration())
        .count()
}

#[tokio::test]
async fn migrate_status_reads_the_banks_state_and_never_changes_it() {
    let (Some(owner_url), Some(runtime_url)) = (
        url("TARANTULA_TEST_UPGRADE_MIGRATION_DATABASE_URL"),
        url("TARANTULA_TEST_UPGRADE_DATABASE_URL"),
    ) else {
        common::skip("upgrade database is not configured");
        return;
    };
    let owner = owner_pool(&owner_url).await;
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&owner)
        .await
        .unwrap();
    common::assert_disposable(&owner_url, &name);
    sqlx::query("DROP SCHEMA IF EXISTS tarantula CASCADE")
        .execute(&owner)
        .await
        .unwrap();
    sqlx::query("DROP TABLE IF EXISTS public._sqlx_migrations")
        .execute(&owner)
        .await
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let vars = with(
        &with(
            &minimal_env(dir.path()),
            "TARANTULA_MIGRATION_DATABASE_URL",
            &owner_url,
        ),
        "TARANTULA_DATABASE_URL",
        &runtime_url,
    );
    let status = |args: &[&str]| run(args, &vars, dir.path());
    let total = embedded_count();

    // Banco vazio: tudo pendente (3), e olhar não cria nada.
    let empty = status(&["migrate", "status", "--json"]);
    assert_eq!(empty.code, 3, "{}", empty.all());
    assert_eq!(empty.json()["schema"], "tarantula.server.migrate_status/v1");
    assert_eq!(empty.json()["pending"].as_array().unwrap().len(), total);
    assert!(
        !table_exists(&owner).await,
        "status created _sqlx_migrations"
    );
    // Argumento desconhecido: recusado, e NADA aplicado.
    for args in [
        &["migrate", "bogus"][..],
        &["migrate", "--json"],
        &["migrate", "status", "x"],
    ] {
        assert_eq!(status(args).code, 2);
    }
    assert!(
        !table_exists(&owner).await,
        "an unknown argument applied the migrations"
    );
    // Controle positivo: `migrate` puro aplica.
    let applied = status(&["migrate"]);
    assert_eq!(applied.code, 0, "{}", applied.all());
    assert_eq!(applied_rows(&owner).await as usize, total);
    let current = status(&["migrate", "status", "--json"]);
    assert_eq!(current.code, 0, "{}", current.all());
    assert_eq!(current.json()["applied"], total);
    assert_eq!(current.json()["status"], "ok");

    // Migração pendente (a última some do banco): 3, e nem `status` nem `doctor` a aplicam.
    let last: (i64, String, bool, Vec<u8>, i64) =
        sqlx::query_as("SELECT version, description, success, checksum, execution_time FROM public._sqlx_migrations ORDER BY version DESC LIMIT 1")
            .fetch_one(&owner).await.unwrap();
    sqlx::query("DELETE FROM public._sqlx_migrations WHERE version = $1")
        .bind(last.0)
        .execute(&owner)
        .await
        .unwrap();
    let snapshot = listing(dir.path());
    let pending = status(&["migrate", "status", "--json"]);
    assert_eq!(pending.code, 3, "{}", pending.all());
    assert_eq!(pending.json()["pending"][0]["version"], last.0);
    let doctor = status(&["doctor", "--json"]);
    assert_eq!(
        check(&doctor, "database.migrations"),
        ("warn".into(), "pending".into())
    );
    assert_eq!(doctor.code, 3, "{}", doctor.all());
    assert_eq!(
        applied_rows(&owner).await as usize,
        total - 1,
        "status or doctor applied the pending migration"
    );
    assert_eq!(listing(dir.path()), snapshot);
    // O banco é de leitura mesmo: a conexão do comando recusa escrita.
    let readonly = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(tarantula_server::doctor::read_only(&owner_url).unwrap())
        .await
        .unwrap();
    let shown: String = sqlx::query_scalar("SHOW default_transaction_read_only")
        .fetch_one(&readonly)
        .await
        .unwrap();
    assert_eq!(shown, "on");
    assert!(
        sqlx::query("CREATE TABLE public.doctor_probe(x int)")
            .execute(&readonly)
            .await
            .is_err()
    );
    sqlx::query("INSERT INTO public._sqlx_migrations(version, description, success, checksum, execution_time) VALUES ($1,$2,$3,$4,$5)")
        .bind(last.0).bind(&last.1).bind(last.2).bind(&last.3).bind(last.4)
        .execute(&owner).await.unwrap();

    // Divergência de checksum, migração incompleta e banco mais novo que o binário: 4, cada uma com o seu código.
    let first = 1_i64;
    sqlx::query("UPDATE public._sqlx_migrations SET checksum = '\\x00' WHERE version = $1")
        .bind(first)
        .execute(&owner)
        .await
        .unwrap();
    let mismatch = status(&["migrate", "status", "--json"]);
    assert_eq!(
        (
            mismatch.code,
            mismatch.json()["detail_code"].as_str().unwrap().to_owned()
        ),
        (4, "checksum_mismatch".to_owned())
    );
    assert_eq!(mismatch.json()["checksum_mismatch"][0], first);
    sqlx::query("UPDATE public._sqlx_migrations SET checksum = $2 WHERE version = $1")
        .bind(first)
        .bind(
            MIGRATOR
                .iter()
                .find(|m| m.version == first)
                .unwrap()
                .checksum
                .to_vec(),
        )
        .execute(&owner)
        .await
        .unwrap();
    sqlx::query("UPDATE public._sqlx_migrations SET success = false WHERE version = $1")
        .bind(first)
        .execute(&owner)
        .await
        .unwrap();
    let dirty = status(&["migrate", "status", "--json"]);
    assert_eq!(
        (
            dirty.code,
            dirty.json()["detail_code"].as_str().unwrap().to_owned()
        ),
        (4, "dirty".to_owned())
    );
    sqlx::query("UPDATE public._sqlx_migrations SET success = true WHERE version = $1")
        .bind(first)
        .execute(&owner)
        .await
        .unwrap();
    sqlx::query("INSERT INTO public._sqlx_migrations(version, description, success, checksum, execution_time) VALUES (999999,'future',true,'\\x01',0)")
        .execute(&owner).await.unwrap();
    let ahead = status(&["migrate", "status", "--json"]);
    assert_eq!(
        (
            ahead.code,
            ahead.json()["detail_code"].as_str().unwrap().to_owned()
        ),
        (4, "missing_in_binary".to_owned())
    );
    assert_eq!(ahead.json()["missing_in_binary"][0], 999_999);
    sqlx::query("DELETE FROM public._sqlx_migrations WHERE version = 999999")
        .execute(&owner)
        .await
        .unwrap();

    // Tudo restaurado: em dia de novo (o mesmo comando que acusou os quatro problemas).
    assert_eq!(status(&["migrate", "status"]).code, 0);
    assert_eq!(
        status(&["doctor", "--json"]).code,
        0,
        "doctor on a healthy upgrade database"
    );
}

/// Um clone principal migrado: o login de runtime e o dono. `None` sem banco configurado.
fn main_vars(dir: &Path) -> Option<Vars> {
    let (Some(runtime), Some(owner)) = (
        url("TARANTULA_TEST_DATABASE_URL"),
        url("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
    ) else {
        common::skip("disposable PostgreSQL credentials are not configured");
        return None;
    };
    Some(with(
        &with(&minimal_env(dir), "TARANTULA_DATABASE_URL", &runtime),
        "TARANTULA_MIGRATION_DATABASE_URL",
        &owner,
    ))
}

#[tokio::test]
async fn doctor_is_healthy_with_the_database_up_and_a_stopped_nats_degrades_only_messaging() {
    let dir = tempfile::tempdir().unwrap();
    let Some(base) = main_vars(dir.path()) else {
        return;
    };
    let ok = run(&["doctor", "--json"], &base, dir.path());
    assert_eq!(ok.code, 0, "{}", ok.all());
    assert_eq!(
        check(&ok, "database.connect"),
        ("ok".into(), "connected".into())
    );
    assert_eq!(
        check(&ok, "database.migrations"),
        ("ok".into(), "up_to_date".into())
    );
    assert_eq!(check(&ok, "database.clock_skew").0, "ok");
    assert_eq!(
        check(&ok, "time.nts"),
        ("skipped".into(), "not_applicable".into())
    );
    assert_eq!(readiness(&ok, "administration"), "ready");
    // NATS configurado e parado: a administração segue pronta; só `messaging` degrada (3).
    let down = run(
        &["doctor", "--json"],
        &with(&base, "TARANTULA_NATS_URL", "nats://127.0.0.1:1"),
        dir.path(),
    );
    assert_eq!(down.code, 3, "{}", down.all());
    assert_eq!(
        check(&down, "messaging.nats"),
        ("warn".into(), "unreachable".into())
    );
    assert_eq!(readiness(&down, "messaging"), "degraded");
    assert_eq!(readiness(&down, "administration"), "ready");
    // Controle positivo: com o NATS no ar a mesma configuração fica `ok`.
    if let Some(nats) = url("TARANTULA_TEST_NATS_URL") {
        let up = run(
            &["doctor", "--json"],
            &with(&base, "TARANTULA_NATS_URL", &nats),
            dir.path(),
        );
        assert_eq!(
            check(&up, "messaging.nats"),
            ("ok".into(), "connected".into()),
            "{}",
            up.all()
        );
        assert_eq!(up.code, 0, "{}", up.all());
    } else {
        common::skip("TARANTULA_TEST_NATS_URL is not configured");
    }
}

#[tokio::test]
async fn doctor_refuses_a_privileged_database_login_through_the_runtime_guard() {
    let dir = tempfile::tempdir().unwrap();
    let Some(base) = main_vars(dir.path()) else {
        return;
    };
    let Some(superuser) = url("TARANTULA_TEST_SUPERUSER_DATABASE_URL") else {
        common::skip("TARANTULA_TEST_SUPERUSER_DATABASE_URL is not configured");
        return;
    };
    let result = run(
        &["doctor", "--json"],
        &with(&base, "TARANTULA_DATABASE_URL", &superuser),
        dir.path(),
    );
    assert_eq!(result.code, 4, "{}", result.all());
    assert_eq!(
        check(&result, "database.connect"),
        ("fail".into(), "role_privileged".into())
    );
    assert_eq!(readiness(&result, "administration"), "unavailable");
    assert!(!result.all().contains(&superuser), "the login URL leaked");
}

#[tokio::test]
async fn doctor_never_connects_to_an_inventory_address() {
    let dir = tempfile::tempdir().unwrap();
    let Some(base) = main_vars(dir.path()) else {
        return;
    };
    let owner = owner_pool(&url("TARANTULA_TEST_MIGRATION_DATABASE_URL").unwrap()).await;
    // O listener de armadilha: tudo que conectar nele é contado.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (hits, stop) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(false)),
    );
    let watcher = {
        let (hits, stop) = (Arc::clone(&hits), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if listener.accept().is_ok() {
                    hits.fetch_add(1, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        })
    };
    // Um ativo com endereço de gerência em loopback, um AGENT vinculado e uma agenda que aponta à armadilha.
    let label = common::random_hex();
    let raw = (0..12)
        .map(|i| u8::from_str_radix(&label[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<u8>>();
    let agent_id: Vec<u8> = raw
        .iter()
        .chain(&[0xA1, 0xA2, 0xA3, 0xA4])
        .copied()
        .collect();
    let creator = common::insert_user(&owner, &format!("trap-{label}"), true).await;
    let mut transaction = owner.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let organization: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("trap-{label}"))
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    let asset: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,management_ip,status) VALUES ($1,$2,$2,'127.0.0.1','active') RETURNING id")
        .bind(&organization).bind(format!("trap-{label}")).fetch_one(&mut *transaction).await.unwrap();
    let mut certificate = vec![0xCC_u8; 32];
    certificate[..12].copy_from_slice(&raw);
    sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
        .bind(&agent_id).bind(&certificate).execute(&mut *transaction).await.unwrap();
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(&agent_id).bind(&organization).execute(&mut *transaction).await.unwrap();
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,$5,60,clock_timestamp(),clock_timestamp()+interval '1 hour',2000,$6)")
        .bind(format!("trap-{label}")).bind(&organization).bind(&agent_id).bind(&asset).bind(i32::from(port)).bind(&creator)
        .execute(&mut *transaction).await.unwrap();
    transaction.commit().await.unwrap();

    // `full_env` liga o canal de AGENTs, o S3, o SMTP e o Git: o doctor só confere a configuração deles.
    let (full, _) = full_env(dir.path());
    let mut vars = full.clone();
    for name in ["TARANTULA_DATABASE_URL", "TARANTULA_MIGRATION_DATABASE_URL"] {
        vars = with(
            &vars,
            name,
            &base.iter().find(|(k, _)| k == name).unwrap().1,
        );
    }
    vars = without(
        &without(&without(&vars, "TARANTULA_NATS_URL"), "TARANTULA_NATS_USER"),
        "TARANTULA_NATS_PASSWORD_FILE",
    );
    vars = without(&without(&vars, "TARANTULA_PKI_DIR"), "TARANTULA_PKI_KEY");
    vars = with(
        &vars,
        "TARANTULA_AGENT_CLIENT_CA",
        &dir.path().join("ca.pem").to_string_lossy(),
    );
    let result = run(&["doctor", "--json"], &vars, dir.path());
    assert_eq!(
        check(&result, "database.connect").0,
        "ok",
        "{}",
        result.all()
    );
    // O ramo do S3 e do SMTP foi exercitado (só configuração, sem rede).
    assert_eq!(
        check(&result, "artifacts.s3"),
        ("ok".into(), "configured_not_probed".into())
    );
    assert_eq!(
        check(&result, "notifications.smtp"),
        ("ok".into(), "configured_not_probed".into())
    );
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        hits.load(Ordering::Relaxed),
        0,
        "doctor connected to an inventory address"
    );
    // Controle positivo: o mesmo listener recebe a conexão se o próprio teste o contata.
    std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        hits.load(Ordering::Relaxed),
        1,
        "the trap does not detect a connection"
    );
    stop.store(true, Ordering::Relaxed);
    watcher.join().unwrap();
}

/// Executa o `serve` e espera sair (a configuração errada o encerra antes de abrir porta alguma).
fn serve(vars: &Vars, cwd: &Path) -> Run {
    let mut child = command(&["serve"], vars, cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("serve did not stop: the configuration was accepted");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output().unwrap();
    Run {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[tokio::test]
async fn config_check_and_serve_refuse_the_same_fixtures() {
    let dir = tempfile::tempdir().unwrap();
    let Some(main) = main_vars(dir.path()) else {
        return;
    };
    let database = main
        .iter()
        .find(|(k, _)| k == "TARANTULA_DATABASE_URL")
        .unwrap()
        .1
        .clone();
    let base = fixture_env(dir.path(), &database);
    let good = run(&["config", "check", "--json"], &base, dir.path());
    assert_eq!(good.code, 0, "{}", good.all());
    for (name, value, rule_id, detail, marker) in fixtures() {
        let vars = overlay(&base, name, &value);
        let checked = run(&["config", "check", "--json"], &vars, dir.path());
        assert_eq!(
            rule(&checked, rule_id),
            ("fail".to_owned(), detail.to_owned()),
            "{name}"
        );
        let served = serve(&vars, dir.path());
        assert_eq!(served.code, 1, "{name}: {}", served.all());
        assert!(
            served.stderr.contains(marker),
            "serve refused {name} for another reason than config check ({marker}): {}",
            served.stderr
        );
    }
}
