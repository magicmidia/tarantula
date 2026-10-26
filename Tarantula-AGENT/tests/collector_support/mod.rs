//! Apoio dos testes do motor de coleta (03-T4): modelos publicados em memoria, roteiros do
//! `FakeTransport` e fixtures do laboratorio lidas por caminho relativo ao repositorio.
#![allow(dead_code)]

use std::time::Duration;

use serde_json::{Value, json};
use tarantula_agent::collector::{
    CollectFailure, CollectionOutcome, Collector, Credentials, EngineConfig, Event, FakeTransport,
    Sent,
};
use tarantula_device_model::{Published, compile};
use zeroize::Zeroizing;

pub const PASSWORD: &str = "pw-S3cr3t-Alpha";
pub const ENABLE: &str = "en-S3cr3t-Beta";
pub const PROMPT: &str = "SIM-IOS-01# ";
pub const UNTIL: &str = "[A-Za-z0-9_-]+# ?$";

pub fn credentials() -> Credentials {
    Credentials {
        username: Some(Zeroizing::new("admin".to_owned())),
        password: Some(Zeroizing::new(PASSWORD.to_owned())),
        enable_secret: Some(Zeroizing::new(ENABLE.to_owned())),
    }
}

pub fn config() -> EngineConfig {
    EngineConfig {
        settle: Duration::from_millis(5),
        chunk_bytes: 4096,
    }
}

/// Modelo de teste: com `session_init` de enable/terminal length e tres fluxos de sessao.
pub fn base_model() -> Value {
    json!({
        "schema": "tarantula.model/v1",
        "id": "test.cli",
        "identity": {"vendor": "Example", "platform": "ExampleOS", "family": "example"},
        "transports": [{"kind": "ssh", "port": 22}, {"kind": "snmp", "snmp_versions": ["v3"]}],
        "session_init": [
            {"op": "send", "text": "enable"},
            {"op": "expect", "pattern": "Password: ?$", "timeout_ms": 1000},
            {"op": "send", "text": "{{enable_secret}}", "secret": true},
            {"op": "expect", "pattern": UNTIL, "timeout_ms": 1000},
            {"op": "send", "text": "terminal length 0"},
            {"op": "expect", "pattern": UNTIL, "timeout_ms": 1000}
        ],
        "flows": {
            "version": {"transport": "ssh", "capability": "facts.collect", "steps": [
                {"op": "send", "text": "show version"},
                {"op": "capture", "name": "output", "until": UNTIL}
            ]},
            "config": {"transport": "ssh", "capability": "config.collect", "steps": [
                {"op": "send", "text": "show running-config"},
                {"op": "capture", "name": "config", "until": UNTIL,
                 "paginate": {"pattern": "--More--", "send": " ", "max_pages": 3}}
            ]},
            "probe": {"transport": "ssh", "capability": "facts.collect", "steps": [
                {"op": "send", "text": "{{password}}", "secret": true},
                {"op": "capture", "name": "output", "until": UNTIL}
            ]},
            "system": {"transport": "snmp", "capability": "facts.collect", "steps": [
                {"op": "snmp_get", "oid": "1.3.6.1.2.1.1.5.0", "capture": "sysname"}
            ]}
        },
        "facts": {
            "firmware": {"from": "version.output",
                "extract": {"by": "regex", "pattern": "Version ([0-9][0-9.a-z]*)", "group": 1}},
            "serial": {"from": "version.output",
                "extract": {"by": "regex", "pattern": "Processor board ID (\\S+)", "group": 1}},
            "missing": {"from": "version.output",
                "extract": {"by": "regex", "pattern": "NoSuchLine (\\S+)", "group": 1}}
        },
        "normalization": {"volatile_lines": ["^! Last configuration change", "uptime is"]},
        "sanitization": {
            "enable_secret": {"pattern": "^(enable secret \\d+ ).+$", "replacement": "${1}<redacted>"},
            "snmp": {"pattern": "^(snmp-server community )\\S+", "replacement": "${1}<redacted>"}
        },
        "capabilities": ["config.collect", "facts.collect"],
        "limits": {"max_bytes": 262144, "max_lines": 5000, "max_duration_ms": 5000, "step_timeout_ms": 1000}
    })
}

/// Modelo sem `session_init` com o fluxo `run` = `send` + `capture` (campos extras em `capture`).
pub fn single_model(capture: Value, limits: Value) -> Value {
    let mut step = json!({"op": "capture", "name": "out", "until": UNTIL});
    step.as_object_mut()
        .expect("objeto")
        .extend(capture.as_object().expect("objeto").clone());
    with(
        without_init(base_model()),
        json!({
            "flows": {"run": {"transport": "ssh", "capability": "facts.collect", "steps": [
                {"op": "send", "text": "show x"}, step
            ]}},
            "facts": {},
            "limits": limits,
        }),
    )
}

pub fn single(capture: Value, limits: Value) -> Published {
    publish(&single_model(capture, limits))
}

pub fn limits(extra: Value) -> Value {
    let mut base = json!({"max_bytes": 262144, "max_lines": 5000, "max_duration_ms": 5000, "step_timeout_ms": 1000});
    base.as_object_mut()
        .expect("objeto")
        .extend(extra.as_object().expect("objeto").clone());
    base
}

pub fn publish(model: &Value) -> Published {
    let bytes = serde_json::to_vec(model).expect("json");
    compile(&bytes, &|_| None).unwrap_or_else(|error| panic!("modelo de teste invalido: {error}"))
}

/// Mescla `patch` no objeto `model` (chaves de topo).
pub fn with(mut model: Value, patch: Value) -> Value {
    let (Some(target), Some(source)) = (model.as_object_mut(), patch.as_object()) else {
        panic!("objetos esperados");
    };
    for (key, value) in source {
        target.insert(key.clone(), value.clone());
    }
    model
}

pub fn without_init(mut model: Value) -> Value {
    model
        .as_object_mut()
        .expect("objeto")
        .remove("session_init");
    model
}

pub fn crlf(text: &str) -> Vec<u8> {
    text.replace("\r\n", "\n")
        .replace('\n', "\r\n")
        .into_bytes()
}

/// O "equipamento" fala e silencia (o silencio confirma o prompt).
pub fn screen(bytes: impl Into<Vec<u8>>) -> [Event; 2] {
    [Event::Data(bytes.into()), Event::Quiet]
}

/// Respostas do login (`session_init` do `base_model`): senha pedida, prompt, prompt.
pub fn login_script() -> Vec<Event> {
    [
        screen(crlf("*** BANNER ***\nSIM-IOS-01> enable\nPassword: ")),
        screen(crlf(&format!("\n{PROMPT}"))),
        screen(crlf(&format!("terminal length 0\n{PROMPT}"))),
    ]
    .into_iter()
    .flatten()
    .collect()
}

pub fn fixture(relative: &str) -> String {
    let path = format!(
        "{}/../docs/desenvolvimento/lab-sim/fixtures/{relative}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("fixture {path}: {error}"))
}

pub fn collector_with<'m>(
    published: &'m Published,
    script: Vec<Event>,
    config: EngineConfig,
) -> Collector<'m, FakeTransport> {
    Collector::new(published, FakeTransport::new(script), credentials(), config).expect("collector")
}

pub fn collector<'m>(published: &'m Published, script: Vec<Event>) -> Collector<'m, FakeTransport> {
    Collector::new(
        published,
        FakeTransport::new(script),
        credentials(),
        config(),
    )
    .expect("collector")
}

pub async fn run(
    published: &Published,
    script: Vec<Event>,
    flow: &str,
) -> (Result<CollectionOutcome, CollectFailure>, Vec<Sent>) {
    let mut collector = collector(published, script);
    let result = collector.run_flow(flow).await;
    (result, collector.transport().sent.clone())
}

/// Nenhum texto retido, registrado ou formatavel pode conter estes segredos.
pub fn assert_no_secret(label: &str, text: &str) {
    for secret in [PASSWORD, ENABLE] {
        assert!(!text.contains(secret), "{label} contem um segredo");
    }
}
