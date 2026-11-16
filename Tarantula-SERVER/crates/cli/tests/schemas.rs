//! Toda saida JSON da CLI valida contra o seu esquema em `schema/*.json` (um validador minimo, so de teste, para o
//! subconjunto `type`/`required`/`properties`/`enum`/`const`/`items`/`additionalProperties`: sem crate nova), e o
//! `doctor`, o `status` e a tabela em texto fazem o que o contrato diz.

#[path = "../../api-client/tests/support/mod.rs"]
mod support;
mod support_io;

use serde_json::Value;
use support::{Answer, Fake, Plan, TOKEN};
use support_io::{ORG, SITE, TestIo, cli, token_file};

fn schema_for(name: &str) -> Value {
    let path = format!("{}/schema/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// `Err(motivo)` quando `value` nao cabe em `schema`.
fn validate(schema: &Value, value: &Value, at: &str) -> Result<(), String> {
    let Some(rules) = schema.as_object() else {
        return Ok(());
    };
    if let Some(expected) = rules.get("const")
        && expected != value
    {
        return Err(format!("{at}: esperado {expected}, veio {value}"));
    }
    if let Some(Value::Array(allowed)) = rules.get("enum")
        && !allowed.contains(value)
    {
        return Err(format!("{at}: {value} fora de {allowed:?}"));
    }
    if let Some(kind) = rules.get("type") {
        let kinds: Vec<&str> = match kind {
            Value::String(k) => vec![k.as_str()],
            Value::Array(ks) => ks.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        let fits = |k: &&str| match *k {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "integer" => value.is_i64() || value.is_u64(),
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            _ => false,
        };
        if !kinds.iter().any(fits) {
            return Err(format!("{at}: tipo {kinds:?}, veio {value}"));
        }
    }
    if let (Some(Value::Array(required)), Some(object)) = (rules.get("required"), value.as_object())
    {
        for name in required.iter().filter_map(Value::as_str) {
            if !object.contains_key(name) {
                return Err(format!("{at}: falta `{name}`"));
            }
        }
    }
    if let (Some(Value::Object(properties)), Some(object)) =
        (rules.get("properties"), value.as_object())
    {
        for (name, inner) in object {
            match properties.get(name) {
                Some(rule) => validate(rule, inner, &format!("{at}.{name}"))?,
                None if rules.get("additionalProperties") == Some(&Value::Bool(false)) => {
                    return Err(format!("{at}: campo `{name}` nao previsto"));
                }
                None => {}
            }
        }
    }
    if let (Some(items), Some(Value::Array(list))) = (rules.get("items"), Some(value)) {
        for (i, item) in list.iter().enumerate() {
            validate(items, item, &format!("{at}[{i}]"))?;
        }
    }
    Ok(())
}

/// Valida a saida (uma linha JSON) contra o esquema que ela mesma anuncia.
fn check(text: &str) -> Value {
    let value: Value =
        serde_json::from_str(text.trim()).unwrap_or_else(|_| panic!("nao e JSON: {text:?}"));
    let name = value["schema"]
        .as_str()
        .and_then(|s| s.strip_prefix("tarantula.cli."))
        .and_then(|s| s.strip_suffix("/v1"))
        .unwrap_or_else(|| panic!("sem `schema`: {text}"));
    validate(&schema_for(name), &value, name).unwrap_or_else(|why| panic!("{why}: {text}"));
    value
}

#[test]
fn the_validator_rejects_what_does_not_fit_and_accepts_what_does() {
    let schema = schema_for("result");
    let good = serde_json::json!({"schema": "tarantula.cli.result/v1", "status": 200, "data": {}, "etag": null});
    assert!(validate(&schema, &good, "r").is_ok());
    let mut bad = good.clone();
    bad["status"] = "200".into();
    assert!(validate(&schema, &bad, "r").is_err(), "tipo errado");
    let mut bad = good.clone();
    bad["extra"] = 1.into();
    assert!(validate(&schema, &bad, "r").is_err(), "campo a mais");
    let mut bad = good;
    bad.as_object_mut().unwrap().remove("etag");
    assert!(validate(&schema, &bad, "r").is_err(), "campo faltando");
}

async fn run(dir: &std::path::Path, mut line: Vec<&str>, base: &[&str]) -> (i32, TestIo) {
    let mut io = TestIo::plain();
    line.extend_from_slice(base);
    let code = cli(&mut io, dir, &line).await;
    (code, io)
}

#[tokio::test]
async fn every_json_output_validates_against_its_schema() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let identity = r#"{"id":"u1","username":"ana","display_name":"Ana","is_global_administrator":false,"revision":1,"must_change_password":false,"mfa_enabled":true}"#;
    let receipt = r#"{"id":"p1","state":"queued","wait_reason":"none","mode":"asset","scope_id":"sc","scope_revision":1,"authorized_until_unix_seconds":1,"created_at_unix_seconds":1}"#;
    let fake = Fake::start(move |_| {
        Plan::Dynamic(Box::new(move |seen| {
            match (seen.method.as_str(), seen.target.as_str()) {
                ("GET", t) if t.contains("/auth/service-token") => Answer::json(
                200,
                r#"{"service_account_id":"sa","name":"ci","organization_id":"o","role":"reader","scopes":["site.read"],"token_id":"t1","hint":"abcd","expires_at_unix_seconds":1,"owner_state":"active"}"#,
            ),
            ("GET", t) if t.contains("/auth/me") => {
                    Answer::json(200, identity).header("etag", "\"1\"")
                }
                ("GET", t) if t.contains("/sites?") || t.ends_with("/sites") => {
                    Answer::json(200, &format!(r#"{{"data":[{SITE}],"next_cursor":"c"}}"#))
                }
                ("GET", t) if t.contains("/sites/") => {
                    Answer::json(200, SITE).header("etag", "\"3\"")
                }
                ("DELETE", _) => Answer::json(200, SITE),
                ("POST", t) if t.contains("/port-checks") => Answer::json(202, receipt),
                ("GET", t) if t.ends_with("/api/v1") => {
                    Answer::json(200, r#"{"name":"tarantula","api_version":"v1"}"#)
                }
                _ => Answer::problem(404, "not_found", "Not found"),
            }
        }))
    })
    .await;
    let url = fake.url();
    let base = ["--server", &url, "--token-file", &token, "-o", ORG];
    for (args, schema, exit) in [
        (vec!["sites", "list"], "tarantula.cli.list/v1", 0),
        (vec!["sites", "get", "s1"], "tarantula.cli.result/v1", 0),
        (
            vec!["sites", "delete", "s1", "--if-match", "1", "--yes"],
            "tarantula.cli.result/v1",
            0,
        ),
        (
            vec!["port-checks", "create", "--set", "ports=[22]"],
            "tarantula.cli.accepted/v1",
            0,
        ),
        (vec!["whoami"], "tarantula.cli.whoami/v1", 0),
        (vec!["doctor"], "tarantula.cli.doctor/v1", 0),
        (vec!["version"], "tarantula.cli.result/v1", 0),
    ] {
        let (code, io) = run(dir.path(), args.clone(), &base).await;
        assert_eq!(code, exit, "{args:?}: {}", io.err);
        assert_eq!(check(&io.out)["schema"], schema, "{args:?}");
    }
    // Erro: stdout vazio e o JSON de erro, valido, em stderr.
    let (code, io) = run(dir.path(), vec!["assets", "get", "nada"], &base).await;
    assert_eq!(code, 6);
    assert!(io.out.is_empty());
    assert_eq!(check(&io.err)["exit_code"], 6);
}

#[tokio::test]
async fn doctor_reports_each_check_and_exits_with_the_code_of_the_first_failure() {
    let dir = support_io::private_dir();
    let fake = Fake::start(|_| {
        Plan::Answer(Answer::json(
            200,
            r#"{"name":"tarantula","api_version":"v1"}"#,
        ))
    })
    .await;
    // Sem credencial: o relatorio sai (stdout) e o codigo e o da primeira falha (4).
    let mut io = TestIo::plain();
    let code = cli(&mut io, dir.path(), &["doctor", "--server", &fake.url()]).await;
    assert_eq!(code, 4, "{}", io.err);
    let report = check(&io.out);
    let status = |id: &str| {
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .map(|c| c["status"].clone())
    };
    assert_eq!(status("api_version"), Some("ok".into()));
    assert_eq!(status("credential"), Some("fail".into()));
    assert_eq!(status("authenticated"), Some("skipped".into()));
    // SERVER fora do ar: falha em `api_version` com o codigo 9.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let token = token_file(dir.path(), TOKEN);
    let mut io = TestIo::plain();
    let code = cli(
        &mut io,
        dir.path(),
        &["doctor", "--server", &closed, "--token-file", &token],
    )
    .await;
    assert_eq!(code, 9, "{}", io.err);
    assert_eq!(
        check(&io.out)["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "api_version")
            .unwrap()["detail_code"],
        "server_unreachable"
    );
    // O doctor nunca imprime a credencial.
    assert!(!io.out.contains(TOKEN) && !io.err.contains(TOKEN));
}

#[tokio::test]
async fn in_a_terminal_a_list_is_a_table_with_textual_state_labels_and_no_escape_codes() {
    let dir = support_io::private_dir();
    let token = token_file(dir.path(), TOKEN);
    let body = r#"{"data":[{"id":"p1","mode":"asset","scope_id":"sc","scope_revision":1,"ip":"10.0.0.1","ports":[22],"state":"failed","results":[],"requested_by":"fw-1","authorized_until_unix_seconds":1,"created_at_unix_seconds":0,"revision":2}],"next_cursor":null}"#;
    let fake = Fake::start(move |_| Plan::Answer(Answer::json(200, body))).await;
    let mut io = TestIo::tty(&[], &[]);
    let code = cli(
        &mut io,
        dir.path(),
        &[
            "port-checks",
            "list",
            "--server",
            &fake.url(),
            "--token-file",
            &token,
            "-o",
            ORG,
        ],
    )
    .await;
    assert_eq!(code, 0, "{}", io.err);
    assert!(
        io.out.contains("ID") && io.out.contains("STATE") && io.out.contains("10.0.0.1"),
        "{}",
        io.out
    );
    assert!(
        io.out.contains("failed [FALHA]"),
        "o estado leva rotulo textual: {}",
        io.out
    );
    assert!(
        io.out.contains("1970-01-01T00:00:00Z"),
        "datas em ISO 8601 UTC: {}",
        io.out
    );
    assert!(!io.out.contains('\u{1b}'), "sem codigo de escape");
    assert!(!io.asked);
}
