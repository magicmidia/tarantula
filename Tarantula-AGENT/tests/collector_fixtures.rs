//! Motor de coleta sobre as fixtures sinteticas do laboratorio (`docs/desenvolvimento/lab-sim`) e o
//! modelo de exemplo do SERVER: redacao de segredos conhecidos, normalizacao e hashes estaveis.

mod collector_support;

use collector_support::*;
use serde_json::{Value, json};
use tarantula_agent::collector::{Collector, FakeTransport, Status};
use tarantula_device_model::compile;

const SECRET_MARK: &str = "REDACTED-SIM-";

const FIXTURES: [&str; 6] = [
    "cisco-ios/running-config.txt",
    "aruba-aoscx/running-config.txt",
    "aruba-os-switch/running-config.txt",
    "huawei-vrp/current-configuration.txt",
    "fortios/full-configuration.txt",
    "junos/display-set.txt",
];

fn redaction_rules() -> Value {
    json!({
        "ios_secret": {"pattern": "^(.*\\bsecret \\d+ )\\S+", "replacement": "${1}<redacted>"},
        "snmp_ios": {"pattern": "^(snmp-server community )\\S+", "replacement": "${1}<redacted>"},
        "snmp_huawei": {"pattern": "^( *snmp-agent community read cipher )\\S+", "replacement": "${1}<redacted>"},
        "snmp_junos": {"pattern": "^(set snmp community )\\S+", "replacement": "${1}<redacted>"},
        "device_password": {"pattern": "((?:plaintext|password ciphertext|irreversible-cipher) )\\S+", "replacement": "${1}<redacted>"},
        "forti": {"pattern": "^( *set (?:psksecret|passwd) )\\S+", "replacement": "${1}<redacted>"},
        "ssh_key": {"pattern": "(ssh-rsa )\"[^\"]*\"", "replacement": "${1}\"<redacted>\""}
    })
}

fn model(rules: Value) -> tarantula_device_model::Published {
    let model = with(
        without_init(base_model()),
        json!({
            "flows": {"dump": {"transport": "ssh", "capability": "config.collect", "steps": [
                {"op": "send", "text": "show running-config"},
                {"op": "capture", "name": "config", "until": UNTIL}
            ]}},
            "facts": {},
            "normalization": {"volatile_lines": ["^! Last configuration change", "^! NVRAM config last updated"]},
            "sanitization": rules,
            "limits": limits(json!({"max_bytes": 4194304, "max_lines": 100000})),
        }),
    );
    publish(&model)
}

fn script(body: &str) -> Vec<tarantula_agent::collector::Event> {
    screen(crlf(&format!("show running-config\n{body}\n{PROMPT}"))).to_vec()
}

#[tokio::test(start_paused = true)]
async fn known_secrets_of_every_fixture_disappear_from_the_sanitized_text_only() {
    let published = model(redaction_rules());
    for path in FIXTURES {
        let body = fixture(path);
        assert!(
            body.contains(SECRET_MARK),
            "{path} deveria ter um segredo sintetico"
        );
        let (result, _) = run(&published, script(&body), "dump").await;
        let outcome = result.unwrap_or_else(|failure| panic!("{path}: {failure}"));
        let capture = &outcome.captures[0];
        assert_eq!(outcome.status, Status::Complete, "{path}");
        assert!(
            capture.normalized.contains(SECRET_MARK),
            "{path}: a normalizada NAO e segura para sair do AGENT"
        );
        assert!(
            !capture.sanitized.contains(SECRET_MARK),
            "{path}: segredo sobrou na sanitizada"
        );
        assert!(capture.sanitized.contains("<redacted>"), "{path}");
        assert_eq!(
            capture.normalized.lines().count(),
            capture.sanitized.lines().count(),
            "{path}: a redacao preserva as linhas"
        );
        assert_ne!(
            capture.hashes.normalized, capture.hashes.sanitized,
            "{path}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn without_redaction_rules_the_fixture_secret_would_leak() {
    // Controle do teste acima: sem regras o segredo passa, entao a ausencia la e mérito da redacao.
    let published = model(json!({}));
    let (result, _) = run(&published, script(&fixture(FIXTURES[0])), "dump").await;
    assert!(
        result.expect("coleta").captures[0]
            .sanitized
            .contains(SECRET_MARK)
    );
}

#[tokio::test(start_paused = true)]
async fn volatile_lines_do_not_change_the_normalized_hash_and_chunking_does_not_matter() {
    let published = model(redaction_rules());
    let body = fixture("cisco-ios/running-config.txt");
    let with_stamp = format!("! Last configuration change at 10:00:00 UTC Mon Jan 1 2026\n{body}");
    let other_stamp = format!("! Last configuration change at 23:59:59 UTC Tue Feb 2 2027\n{body}");
    let mut hashes = Vec::new();
    for text in [&with_stamp, &other_stamp] {
        let (result, _) = run(&published, script(text), "dump").await;
        let capture = result.expect("coleta").captures.remove(0);
        hashes.push((
            capture.hashes.raw,
            capture.hashes.normalized,
            capture.hashes.sanitized,
        ));
    }
    assert_ne!(hashes[0].0, hashes[1].0, "a bruta guarda a diferenca");
    assert_eq!(hashes[0].1, hashes[1].1);
    assert_eq!(hashes[0].2, hashes[1].2);

    // Leituras de 7 bytes (prompt e marcas partidos em qualquer ponto) dao o mesmo resultado.
    let mut tiny = Collector::new(
        &published,
        FakeTransport::new(script(&with_stamp)),
        credentials(),
        tarantula_agent::collector::EngineConfig {
            chunk_bytes: 7,
            ..config()
        },
    )
    .expect("collector");
    let tiny = tiny
        .run_flow("dump")
        .await
        .expect("coleta em pedacos")
        .captures
        .remove(0);
    assert_eq!(
        (
            tiny.hashes.raw,
            tiny.hashes.normalized,
            tiny.hashes.sanitized
        ),
        hashes[0]
    );
}

#[tokio::test(start_paused = true)]
async fn the_example_model_runs_end_to_end_on_a_text_flow() {
    let bytes = std::fs::read(format!(
        "{}/../Tarantula-SERVER/models/examples/cli-minimal.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("exemplo");
    let published = compile(&bytes, &|_| None).expect("modelo de exemplo");
    // `session_init` do exemplo: enable, espera "Password:", envia o segredo, `terminal length 0`.
    let script = vec![
        tarantula_agent::collector::Event::Data(crlf("Ex> enable\nPassword: ")),
        tarantula_agent::collector::Event::Quiet,
        tarantula_agent::collector::Event::Data(crlf(
            "ExampleOS 2.3.4 (simulado)\nuptime 3 days\nex-sw# ",
        )),
        tarantula_agent::collector::Event::Quiet,
    ];
    let mut collector = Collector::new(
        &published,
        FakeTransport::new(script),
        credentials(),
        config(),
    )
    .expect("collector");
    let outcome = collector.run_flow("version").await.expect("coleta");
    assert_eq!(outcome.facts["firmware"], "2.3.4");
    assert!(
        outcome.missing_facts.is_empty(),
        "so os fatos do fluxo `version`: {:?}",
        outcome.missing_facts
    );
    assert_eq!(outcome.steps_log.len(), 6);
}
