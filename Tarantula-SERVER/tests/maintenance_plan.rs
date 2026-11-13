//! 07-T6: `tarantula-server migrate plan [--json]` pelo binario real: so leitura, sem a credencial na saida, codigos de saida
//! fixos e o veredito do esquema. Os vereditos `upgrade_pending`, `schema_ahead` e `blocked` sao provados por `maintenance::tests`
//! sobre o mesmo `MigrationState` que o `migrate status` (06-T6) ja prova contra o banco adulterado.

use std::{
    env,
    process::{Command, Stdio},
};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_tarantula-server");

fn plan(args: &[&str], migration_url: Option<&str>) -> (i32, String, String) {
    let mut command = Command::new(BIN);
    command.arg("migrate").args(args).stdin(Stdio::null());
    for (name, _) in env::vars() {
        if name.starts_with("TARANTULA_") {
            command.env_remove(name);
        }
    }
    if let Some(url) = migration_url {
        command.env("TARANTULA_MIGRATION_DATABASE_URL", url);
    }
    let output = command.output().expect("run the binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn the_plan_refuses_what_it_does_not_know_and_does_not_guess_without_a_database() {
    // Uso invalido: 2, antes de qualquer conexao e sem nada em stdout.
    for args in [
        &["plan", "--jsno"][..],
        &["plan", "--json", "x"],
        &["plan", "status"],
    ] {
        let (code, stdout, _) = plan(args, None);
        assert_eq!((code, stdout.as_str()), (2, ""), "{args:?}");
    }
    // Sem a credencial de manutencao: 4 e `unknown` (nunca "em dia").
    let (code, stdout, _) = plan(&["plan", "--json"], None);
    assert_eq!(code, 4);
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        (
            report["schema"].as_str(),
            report["verdict"].as_str(),
            report["detail_code"].as_str(),
            report["rollback_compatible"].as_bool()
        ),
        (
            Some("tarantula.server.migrate_plan/v1"),
            Some("unknown"),
            Some("not_configured"),
            Some(false)
        )
    );
}

#[test]
fn the_plan_of_an_up_to_date_database_is_green_and_never_prints_the_credential() {
    let Ok(url) = env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL") else {
        eprintln!("skip: TARANTULA_TEST_MIGRATION_DATABASE_URL not set");
        assert!(
            env::var("TARANTULA_TEST_REQUIRE_DB").is_err(),
            "banco obrigatorio e ausente"
        );
        return;
    };
    let (code, stdout, stderr) = plan(&["plan", "--json"], Some(&url));
    assert_eq!(code, 0, "{stdout}{stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["verdict"], "up_to_date");
    assert_eq!(report["rollback_compatible"], true);
    assert_eq!(report["pending"], serde_json::json!([]));
    // A URL (com a senha) nunca vai a saida; o canario e a propria URL e o varredor a acha se for impressa.
    assert!(!format!("{stdout}{stderr}").contains(&url));
    assert!(
        format!("{stdout}{url}").contains(&url),
        "controle do varredor"
    );
    // Texto humano: mesma conclusao, sem JSON.
    let (code, text, _) = plan(&["plan"], Some(&url));
    assert_eq!(code, 0);
    assert!(
        text.contains("em dia")
            && text.contains("compatível com o esquema do banco (serve sem aplicar nada): sim"),
        "{text}"
    );
    // Banco inalcancavel: 4, `unknown` e nenhum texto da biblioteca (endereco do banco).
    let (code, stdout, stderr) = plan(
        &["plan", "--json"],
        Some("postgres://alguem:segredo-canario@127.0.0.1:1/x"),
    );
    assert_eq!(code, 4);
    assert!(!format!("{stdout}{stderr}").contains("segredo-canario"));
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["verdict"], "unknown");
    assert_eq!(report["detail_code"], "connection_failed");
}
