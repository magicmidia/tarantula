//! 07-T7: o pacote de diagnostico do AGENT nao carrega segredo nem identificador (binario real, sem rede).

use std::{fs, path::Path, process::Command};

use serde_json::Value;

const INSTANCE_HEX: &str = "c0ffee00112233445566778899aabbcd";
const CANARIES: [&str; 7] = [
    INSTANCE_HEX,
    "canario-org-alfa",
    "canario-org-beta",
    "canario-servidor.interno.example",
    "canario-ca-caminho",
    "canario-arquivo-segredo",
    // Chave publica de verificacao de pacote (64 hex): identifica a instalacao, fica fora.
    "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
];

fn config_text(root: &Path) -> String {
    let state = root.join("estado");
    fs::create_dir_all(state.join("orgs").join("canario-org-alfa")).unwrap();
    fs::create_dir_all(state.join("orgs").join("canario-org-beta")).unwrap();
    fs::create_dir_all(state.join("identity")).unwrap();
    fs::write(
        state
            .join("orgs")
            .join("canario-org-alfa")
            .join("canario-arquivo-segredo.db"),
        vec![7_u8; 3000],
    )
    .unwrap();
    fs::write(
        state.join("identity").join("master.key"),
        b"segredo-mestre-que-nao-pode-sair",
    )
    .unwrap();
    let ca = root.join("canario-ca-caminho.pem");
    fs::write(&ca, "x").unwrap();
    format!(
        r#"
[agent]
instance_id = "{INSTANCE_HEX}"
state_dir = '{}'

[server]
uri = "https://canario-servidor.interno.example:7443"
name = "canario-servidor.interno.example"
root_certificate = '{}'
package_signing_keys = ["{}"]

[time]
nts_ke_server = "time.example"
source_uncertainty_ms = 50

[[organizations]]
id = "canario-org-alfa"
binding_revision = 1

[[organizations]]
id = "canario-org-beta"
binding_revision = 7
"#,
        state.display(),
        ca.display(),
        CANARIES[6]
    )
}

fn write_config(root: &Path, text: &str) -> std::path::PathBuf {
    let path = root.join("agent.toml");
    fs::write(&path, text).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    path
}

fn diag(config: &Path, out: &Path) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_tarantula-agent"))
        .args(["diag", "--config"])
        .arg(config)
        .arg("--out")
        .arg(out)
        .output()
        .unwrap();
    let streams = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code().unwrap(), streams)
}

fn leaks(text: &str) -> Vec<&'static str> {
    CANARIES
        .iter()
        .copied()
        .filter(|canary| text.contains(canary))
        .collect()
}

#[test]
fn the_report_has_the_numbers_and_none_of_the_identifiers() {
    let root = tempfile::tempdir().unwrap();
    let config = write_config(root.path(), &config_text(root.path()));
    let out = root.path().join("diag.json");
    let (code, streams) = diag(&config, &out);
    assert_eq!(code, 0, "{streams}");
    let text = fs::read_to_string(&out).unwrap();
    let report: Value = serde_json::from_str(&text).unwrap();
    // O que o suporte precisa esta la.
    assert_eq!(report["schema"], "tarantula.agent.diag/v1");
    assert_eq!(report["build"]["protocol_major"], 1);
    // O minor do pacote e o MAXIMO do binario (o anunciado depende da configuracao): o rotulo nao finge ser o negociado.
    assert!(report["build"]["protocol_minor_max"].as_u64().unwrap() >= 2);
    assert!(report["build"].get("protocol_minor").is_none());
    assert!(report["build"]["version"].is_string() && report["build"]["os"].is_string());
    assert_eq!(report["config"]["valid"], true);
    assert_eq!(report["settings"]["organizations"], 2);
    assert_eq!(report["settings"]["package_signing_keys"], 1);
    assert_eq!(report["settings"]["server_scheme"], "https");
    assert_eq!(report["state_dir"]["organization_stores"], 2);
    assert_eq!(report["state_dir"]["identity_present"], true);
    assert_eq!(report["state_dir"]["files"], 2);
    // 3000 bytes do banco + o segredo mestre de teste (que entra so como TAMANHO).
    assert_eq!(
        report["state_dir"]["bytes"],
        3000 + b"segredo-mestre-que-nao-pode-sair".len()
    );
    assert!(
        report["state_dir"]["volume_available_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );
    // O que nao pode estar: nenhum canario no arquivo, no stdout nem no stderr, nem o conteudo do segredo.
    assert!(leaks(&text).is_empty(), "{:?}", leaks(&text));
    assert!(leaks(&streams).is_empty(), "{streams}");
    assert!(!text.contains("segredo-mestre"));
    // Controle positivo do varredor: um canario plantado e achado.
    assert_eq!(
        leaks(&format!("{text}canario-org-beta")),
        vec!["canario-org-beta"]
    );
}

#[test]
fn an_invalid_configuration_still_yields_a_report_with_a_fixed_code_and_exit_3() {
    let root = tempfile::tempdir().unwrap();
    // Campo desconhecido com um canario: o erro de sintaxe nunca e repetido no relatorio.
    let bad = format!(
        "{}\ncanario-campo-desconhecido = \"canario-valor\"\n",
        config_text(root.path())
    );
    let config = write_config(root.path(), &bad);
    let out = root.path().join("diag.json");
    let (code, _) = diag(&config, &out);
    assert_eq!(code, 3);
    let text = fs::read_to_string(&out).unwrap();
    let report: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["config"]["valid"], false);
    assert_eq!(report["config"]["detail_code"], "syntax_error");
    assert!(report["settings"].is_null() && report["state_dir"].is_null());
    assert!(!text.contains("canario"), "{text}");
    // Arquivo de configuracao inexistente: outro codigo fixo, ainda um relatorio.
    let out = root.path().join("diag2.json");
    let (code, _) = diag(&root.path().join("nao-existe.toml"), &out);
    assert_eq!(code, 3);
    let report: Value = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(report["config"]["detail_code"], "file_rejected");
}

#[test]
fn an_existing_report_is_never_overwritten_and_misuse_is_exit_2() {
    let root = tempfile::tempdir().unwrap();
    let config = write_config(root.path(), &config_text(root.path()));
    let out = root.path().join("diag.json");
    fs::write(&out, "relatorio anterior").unwrap();
    let (code, _) = diag(&config, &out);
    assert_eq!(code, 1);
    assert_eq!(fs::read_to_string(&out).unwrap(), "relatorio anterior");
    // Uso invalido: sem `--out` ou com um token como argumento.
    for arguments in [
        &["diag", "--config", "x"][..],
        &["diag", "--out", "y"],
        &["diag", "--token", "t"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_tarantula-agent"))
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
    }
}
