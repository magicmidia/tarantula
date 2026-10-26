//! Comportamento publico do crate: leitura estrita, validacao, heranca, forma canonica e hash.
//! Cada teste de recusa nomeia a regra que protege; a mutacao provada (quebrar a regra e ver o
//! teste falhar) esta registrada em `docs/desenvolvimento/QUALIDADE.md`.

use serde_json::{Value, json};
use tarantula_device_model::{
    Form, Issue, ModelError, Published, compile, parse_model, parse_source, pattern, sha256,
    validate,
};

const EXAMPLE: &str = include_str!("../../../models/examples/cli-minimal.json");

fn example() -> Value {
    serde_json::from_str(EXAMPLE).expect("example is JSON")
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("serialize")
}

fn build(value: &Value) -> Result<Published, ModelError> {
    compile(&bytes(value), &|_| None)
}

fn edit(mutate: impl FnOnce(&mut Value)) -> Value {
    let mut value = example();
    mutate(&mut value);
    value
}

/// Troca o valor em `pointer` ou, se for uma chave nova de objeto, a insere.
fn set(value: &mut Value, pointer: &str, new: Value) {
    if let Some(target) = value.pointer_mut(pointer) {
        *target = new;
        return;
    }
    let (parent, key) = pointer.rsplit_once('/').expect("pointer");
    value
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .unwrap_or_else(|| panic!("no object at {parent}"))
        .insert(key.replace("~1", "/").replace("~0", "~"), new);
}

fn remove(value: &mut Value, pointer: &str) {
    let (parent, key) = pointer.rsplit_once('/').expect("pointer");
    let parent = value.pointer_mut(parent).expect("parent");
    match parent {
        Value::Object(map) => {
            map.remove(key).expect("key");
        }
        Value::Array(items) => {
            items.remove(key.parse().expect("index"));
        }
        _ => panic!("cannot remove"),
    }
}

fn issues(result: Result<Published, ModelError>) -> Vec<Issue> {
    match result {
        Err(ModelError::Invalid(issues)) => issues,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[track_caller]
fn assert_issue(result: Result<Published, ModelError>, path: &str, code: &str) {
    let found = issues(result);
    assert!(
        found.iter().any(|i| i.path == path && i.code == code),
        "expected {path}: {code}, found {found:?}"
    );
}

// ---- o exemplo ---------------------------------------------------------------------------------

#[test]
fn the_example_compiles_and_round_trips_to_the_same_bytes_and_hash() {
    let first = build(&example()).expect("example compiles");
    let again = build(&example()).expect("example compiles again");
    assert_eq!(first.canonical, again.canonical);
    assert_eq!(first.sha256, again.sha256);
    assert_eq!(first.sha256, sha256(&first.canonical));
    let opened = Published::open(&first.canonical, &first.sha256).expect("opens");
    assert_eq!(opened.model, first.model);
    // UTF-8 sem BOM, sem espacos, chaves em ordem.
    assert!(!first.canonical.starts_with(&[0xEF, 0xBB, 0xBF]));
    let text = String::from_utf8(first.canonical.clone()).expect("utf-8");
    assert!(text.starts_with("{\"actions\":{"), "{}", &text[..40]);
    assert!(!text.contains("\": ") && !text.contains('\n'));
}

#[test]
fn key_order_and_whitespace_of_the_authoring_file_do_not_change_the_hash() {
    let compact = build(&example()).expect("compiles").sha256;
    let pretty = compile(
        serde_json::to_string_pretty(&example())
            .expect("pretty")
            .as_bytes(),
        &|_| None,
    )
    .expect("compiles")
    .sha256;
    assert_eq!(compact, pretty);
    // Mesmo conteudo escrito com a ordem das chaves invertida no topo.
    let mut reversed = String::from("{");
    let Value::Object(map) = example() else {
        panic!()
    };
    let entries: Vec<String> = map
        .iter()
        .rev()
        .map(|(key, value)| format!("{}:{}", json!(key), value))
        .collect();
    reversed.push_str(&entries.join(","));
    reversed.push('}');
    assert_eq!(
        compile(reversed.as_bytes(), &|_| None)
            .expect("compiles")
            .sha256,
        compact
    );
}

#[test]
fn a_different_model_has_a_different_hash() {
    let base = build(&example()).expect("compiles").sha256;
    let changed = build(&edit(|v| set(v, "/title", json!("Outro titulo"))))
        .expect("compiles")
        .sha256;
    assert_ne!(base, changed);
}

// ---- leitura estrita ---------------------------------------------------------------------------

#[test]
fn unknown_keys_are_refused_at_every_level() {
    for pointer in [
        "",
        "/identity",
        "/detection",
        "/transports/0",
        "/flows/running_config",
        "/flows/running_config/steps/0",
        "/flows/running_config/steps/1/paginate",
        "/facts/hostname",
        "/facts/hostname/extract",
        "/sanitization/enable_secret",
        "/actions/set_description",
        "/actions/set_description/params/text",
        "/actions/set_description/preconditions/0",
        "/limits",
        "/fixtures/0",
        "/normalization",
    ] {
        let mut value = example();
        let target = if pointer.is_empty() {
            &mut value
        } else {
            value.pointer_mut(pointer).expect(pointer)
        };
        target
            .as_object_mut()
            .expect("object")
            .insert("surprise".into(), json!(1));
        match build(&value) {
            Err(ModelError::Parse(message)) => {
                assert!(message.contains("surprise"), "{pointer}: {message}")
            }
            other => panic!("{pointer}: expected Parse, got {other:?}"),
        }
    }
}

#[test]
fn text_taken_from_the_document_is_made_printable_before_it_reaches_a_terminal() {
    // Uma chave desconhecida com sequencia de escape e um nome de fluxo com controle.
    let hostile = edit(|v| {
        v["identity"]["\u{1b}[2J\u{202e}evil"] = json!(1);
    });
    match build(&hostile) {
        Err(ModelError::Parse(message)) => {
            assert!(
                !message.contains('\u{1b}') && !message.contains('\u{202e}'),
                "{message:?}"
            );
            assert!(message.contains("\\u{1b}"), "{message:?}");
        }
        other => panic!("{other:?}"),
    }
    let long_key = "k".repeat(5000);
    let hostile = edit(|v| {
        v["identity"][long_key.as_str()] = json!(1);
    });
    match build(&hostile) {
        Err(ModelError::Parse(message)) => {
            assert!(message.chars().count() < 400, "{}", message.len())
        }
        other => panic!("{other:?}"),
    }
    let hostile = edit(|v| {
        let flow = v["flows"]["version"].clone();
        v["flows"]["bad\u{1b}[31mname"] = flow;
    });
    let found = issues(build(&hostile));
    let issue = found
        .iter()
        .find(|i| i.code == "invalid_name")
        .expect("invalid_name");
    assert!(
        !issue.path.contains('\u{1b}') && issue.path.contains("\\u{1b}"),
        "{:?}",
        issue.path
    );
    assert!(!issue.to_string().contains('\u{1b}'));
}

#[test]
fn a_boolean_parameter_also_refuses_unknown_keys() {
    let with_flag = |extra: Option<(&str, Value)>| {
        edit(|v| {
            let mut param = json!({"type": "boolean"});
            if let Some((key, value)) = extra {
                param[key] = value;
            }
            set(v, "/actions/set_description/params/flag", param);
        })
    };
    assert!(build(&with_flag(None)).is_ok());
    assert!(matches!(
        build(&with_flag(Some(("surprise", json!(1))))),
        Err(ModelError::Parse(_))
    ));
}

#[test]
fn an_unknown_step_op_or_type_tag_is_refused() {
    assert!(matches!(
        build(&edit(|v| set(
            v,
            "/flows/running_config/steps/0/op",
            json!("run_local_shell")
        ))),
        Err(ModelError::Parse(_))
    ));
    assert!(matches!(
        build(&edit(|v| set(
            v,
            "/actions/set_description/params/text/type",
            json!("regex_free")
        ))),
        Err(ModelError::Parse(_))
    ));
}

#[test]
fn required_fields_are_required() {
    for pointer in [
        "/id",
        "/identity",
        "/identity/vendor",
        "/identity/platform",
        "/identity/family",
        "/flows/running_config/transport",
        "/flows/running_config/capability",
        "/flows/running_config/steps",
        "/facts/hostname/from",
        "/facts/hostname/extract",
        "/sanitization/enable_secret/replacement",
        "/actions/set_description/commands",
        "/transports/0/kind",
        "/fixtures/0/sha256",
    ] {
        assert!(
            matches!(
                build(&edit(|v| remove(v, pointer))),
                Err(ModelError::Parse(_))
            ),
            "{pointer}"
        );
    }
}

#[test]
fn an_incompatible_or_missing_schema_version_is_refused_as_such() {
    for schema in [
        json!("tarantula.model/v2"),
        json!("tarantula.model/v0"),
        json!(""),
        json!(1),
    ] {
        match build(&edit(|v| set(v, "/schema", schema))) {
            Err(ModelError::UnsupportedSchema(_)) => {}
            other => panic!("expected UnsupportedSchema, got {other:?}"),
        }
    }
    match build(&edit(|v| remove(v, "/schema"))) {
        Err(ModelError::UnsupportedSchema(found)) => assert_eq!(found, "<missing>"),
        other => panic!("{other:?}"),
    }
    // Um documento de outra versao, com chaves que este esquema nao conhece, e recusado pela
    // versao, nao por "chave desconhecida".
    let v2 = json!({"schema": "tarantula.model/v2", "novel": true});
    assert!(matches!(
        compile(&bytes(&v2), &|_| None),
        Err(ModelError::UnsupportedSchema(_))
    ));
}

#[test]
fn size_depth_and_node_limits_hold_before_anything_else_is_read() {
    let huge = vec![b' '; 256 * 1024 + 1];
    assert_eq!(compile(&huge, &|_| None).unwrap_err(), ModelError::TooLarge);

    let mut deep = String::from("{\"schema\":\"tarantula.model/v1\",\"x\":");
    deep.push_str(&"[".repeat(40));
    deep.push_str(&"]".repeat(40));
    deep.push('}');
    assert_eq!(
        compile(deep.as_bytes(), &|_| None).unwrap_err(),
        ModelError::TooDeep
    );
    // Pouco acima do teto (10 niveis de objeto/lista) tambem cai.
    let mut edge = String::from("{\"schema\":\"tarantula.model/v1\",\"x\":");
    edge.push_str(&"[".repeat(10));
    edge.push_str(&"]".repeat(10));
    edge.push('}');
    assert_eq!(
        compile(edge.as_bytes(), &|_| None).unwrap_err(),
        ModelError::TooDeep
    );

    let wide = format!(
        "{{\"schema\":\"tarantula.model/v1\",\"x\":[{}]}}",
        vec!["1"; 25_000].join(",")
    );
    assert!(wide.len() < 256 * 1024);
    assert_eq!(
        compile(wide.as_bytes(), &|_| None).unwrap_err(),
        ModelError::TooManyNodes
    );
}

#[test]
fn a_repeated_key_is_refused_instead_of_silently_keeping_the_last() {
    // A regra de redacao aparece duas vezes: quem le o arquivo veria a primeira; valeria a ultima.
    let raw = r#"{"schema":"tarantula.model/v1","id":"x","identity":{"vendor":"V","platform":"P","family":"F"},
        "sanitization":{"a":{"pattern":"secret (.+)","replacement":"x"},
                        "a":{"pattern":"nothing to see","replacement":"x"}}}"#;
    assert_eq!(
        compile(raw.as_bytes(), &|_| None).unwrap_err(),
        ModelError::DuplicateKey
    );
    let raw = r#"{"schema":"tarantula.model/v1","id":"x","id":"y","identity":{"vendor":"V","platform":"P","family":"F"}}"#;
    assert_eq!(
        compile(raw.as_bytes(), &|_| None).unwrap_err(),
        ModelError::DuplicateKey
    );
}

#[test]
fn non_integer_numbers_trailing_text_and_a_bom_are_refused() {
    assert_eq!(
        build(&edit(|v| set(v, "/limits/max_bytes", json!(1.5)))).unwrap_err(),
        ModelError::FloatNotAllowed
    );
    let mut with_trailing = bytes(&example());
    with_trailing.extend_from_slice(b" {}");
    assert!(matches!(
        compile(&with_trailing, &|_| None),
        Err(ModelError::Parse(_))
    ));
    let mut with_bom = vec![0xEF, 0xBB, 0xBF];
    with_bom.extend_from_slice(&bytes(&example()));
    assert!(matches!(
        compile(&with_bom, &|_| None),
        Err(ModelError::Parse(_))
    ));
    assert!(matches!(
        compile(b"not json", &|_| None),
        Err(ModelError::Parse(_))
    ));
}

// ---- expressoes regulares ----------------------------------------------------------------------

#[test]
fn the_classic_catastrophic_pattern_is_harmless_because_matching_is_linear() {
    let regex = pattern::compile("(a+)+$").expect("accepted: no backtracking engine behind it");
    let hostile = format!("{}!", "a".repeat(200_000));
    let started = std::time::Instant::now();
    assert!(!regex.is_match(&hostile));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "matching must be linear"
    );
}

#[test]
fn patterns_that_need_a_backtracking_engine_or_blow_up_the_automaton_are_refused() {
    for (source, code) in [
        ("(?=a)b", "pattern_invalid"),
        ("(?<!a)b", "pattern_invalid"),
        (r"(a)\1", "pattern_invalid"),
        ("(", "pattern_invalid"),
        (
            "((((((((((((((((((((a))))))))))))))))))))",
            "pattern_invalid",
        ),
        ("((a{100}){100}){100}", "pattern_too_complex"),
        (r"\w{1000}\w{1000}\w{1000}", "pattern_too_complex"),
        // Tres classes Unicode `\w` ja passam de 128 KiB de programa; `(?-u)` ou `[A-Za-z0-9_]` cabem.
        (r"\w+@\w+\.\w+", "pattern_too_complex"),
        ("a*", "pattern_matches_empty"),
        (r"\b", "pattern_matches_empty"),
        (r"\B", "pattern_matches_empty"),
        (r"a|\b", "pattern_matches_empty"),
        (r"(?m)$", "pattern_matches_empty"),
        (r"x*|y", "pattern_matches_empty"),
        ("^$", "pattern_matches_empty"),
        ("", "pattern_empty"),
        ("a\nb", "pattern_control_character"),
    ] {
        assert_eq!(pattern::compile(source).err(), Some(code), "{source}");
    }
    let long = "a".repeat(513);
    assert_eq!(pattern::compile(&long).err(), Some("pattern_too_long"));
    assert!(pattern::compile(&"a".repeat(512)).is_ok());
    assert!(pattern::compile(r"(?-u)\w+@\w+\.\w+").is_ok());
    assert!(pattern::compile(r"[A-Za-z0-9_]+@[A-Za-z0-9_]+\.[A-Za-z0-9_]+").is_ok());
}

#[test]
fn an_abusive_pattern_in_a_model_is_reported_at_its_path() {
    assert_issue(
        build(&edit(|v| {
            set(v, "/flows/running_config/steps/1/until", json!("(a)\\1"))
        })),
        "flows.running_config.steps[1].until",
        "pattern_invalid",
    );
    assert_issue(
        build(&edit(|v| {
            set(v, "/detection/banner/0", json!("((a{100}){100}){100}"))
        })),
        "detection.banner[0]",
        "pattern_too_complex",
    );
}

#[test]
fn the_number_of_patterns_per_model_is_capped() {
    let many: Vec<Value> = (0..257).map(|i| json!(format!("line {i}x"))).collect();
    let found = issues(build(&edit(|v| {
        set(
            v,
            "/normalization/volatile_lines",
            Value::Array(many.clone()),
        );
    })));
    assert!(
        found.iter().any(|i| i.code == "too_many_items"),
        "{found:?}"
    );
    assert!(
        found.iter().any(|i| i.code == "too_many_regexes"),
        "{found:?}"
    );
}

#[test]
fn redaction_replacements_cannot_hand_the_secret_back() {
    let rule = |pattern: &str, replacement: &str| {
        edit(|v| {
            set(v, "/sanitization/enable_secret/pattern", json!(pattern));
            set(
                v,
                "/sanitization/enable_secret/replacement",
                json!(replacement),
            );
        })
    };
    assert!(build(&rule("^(secret ).+$", "${1}<redacted>")).is_ok());
    assert!(build(&rule("^secret .+$", "<redacted> $$5")).is_ok());
    for (replacement, code) in [
        ("${0}", "replacement_whole_match"),
        ("$0", "replacement_invalid_reference"),
        ("$1", "replacement_invalid_reference"),
        ("${9}", "replacement_unknown_group"),
        ("${name}", "replacement_invalid_reference"),
        ("${1", "replacement_invalid_reference"),
        ("a\nb", "replacement_control_character"),
    ] {
        assert_issue(
            build(&rule("^(secret ).+$", replacement)),
            "sanitization.enable_secret.replacement",
            code,
        );
    }
    // Uma redacao que casa o vazio inseriria o texto novo entre todos os caracteres.
    assert_issue(
        build(&rule("x*", "y")),
        "sanitization.enable_secret.pattern",
        "pattern_matches_empty",
    );
}

// ---- comandos ----------------------------------------------------------------------------------

#[test]
fn commands_with_control_characters_are_refused_but_shell_looking_text_is_not() {
    for bad in [
        "show\0version",
        "show\nreload",
        "show\rreload",
        "show\u{1b}[A",
        "show\tx",
        "show\u{202e}x",
        "show\u{7f}x",
        "show\u{85}x",
    ] {
        assert_issue(
            build(&edit(|v| {
                set(v, "/flows/running_config/steps/0/text", json!(bad))
            })),
            "flows.running_config.steps[0].text",
            "command_control_character",
        );
    }
    assert_issue(
        build(&edit(|v| {
            set(v, "/flows/running_config/steps/0/text", json!(""))
        })),
        "flows.running_config.steps[0].text",
        "command_empty",
    );
    assert_issue(
        build(&edit(|v| {
            set(
                v,
                "/flows/running_config/steps/0/text",
                json!("x".repeat(513)),
            )
        })),
        "flows.running_config.steps[0].text",
        "command_too_long",
    );
    // Texto para a sessao do equipamento: `|`, `;`, `>`, `$(...)` sao so caracteres.
    for ok in [
        "show running-config | include ^hostname",
        "show a; show b",
        "show x > y",
        "show $(id)",
    ] {
        assert!(
            build(&edit(|v| set(
                v,
                "/flows/running_config/steps/0/text",
                json!(ok)
            )))
            .is_ok(),
            "{ok}"
        );
    }
}

#[test]
fn placeholders_are_a_closed_set_and_secrets_must_be_flagged() {
    assert_issue(
        build(&edit(|v| {
            set(
                v,
                "/flows/running_config/steps/0/text",
                json!("show {{interface}}"),
            )
        })),
        "flows.running_config.steps[0].text",
        "placeholder_unknown",
    );
    assert_issue(
        build(&edit(|v| {
            set(
                v,
                "/flows/running_config/steps/0/text",
                json!("show {{oops"),
            )
        })),
        "flows.running_config.steps[0].text",
        "placeholder_unterminated",
    );
    assert_issue(
        build(&edit(|v| {
            set(
                v,
                "/flows/running_config/steps/0/text",
                json!("show {{Bad Name}}"),
            )
        })),
        "flows.running_config.steps[0].text",
        "placeholder_invalid_name",
    );
    assert_issue(
        build(&edit(|v| remove(v, "/session_init/2/secret"))),
        "session_init[2].secret",
        "secret_flag_required",
    );
    assert_issue(
        build(&edit(|v| {
            set(
                v,
                "/actions/set_description/commands/1",
                json!("interface {{undeclared}}"),
            )
        })),
        "actions.set_description.commands[1]",
        "placeholder_unknown",
    );
}

fn text_param(pattern: &str) -> Value {
    edit(|v| {
        set(
            v,
            "/actions/set_description/params/text/pattern",
            json!(pattern),
        )
    })
}

const TEXT_PARAM_PATH: &str = "actions.set_description.params.text.pattern";

fn compiled_text_param(pattern: &str) -> tarantula_device_model::model::Param {
    let published = build(&text_param(pattern)).expect("pattern accepted");
    published.model.actions["set_description"].params["text"].clone()
}

#[test]
fn a_string_parameter_pattern_is_matched_as_a_whole_whatever_its_own_anchors_say() {
    // Sem `^...$`: o validador a embrulha em \A(?:...)\z, entao a ancora textual deixou de ser
    // requisito (e de ser enganavel).
    let unanchored = compiled_text_param("[a-z]+");
    assert!(unanchored.accepts("abc"));
    assert!(!unanchored.accepts("abc def"), "whole value only");
    assert!(!unanchored.accepts("abc\nreload"));
    assert!(!unanchored.accepts(""));
    // O padrao do Senior: `^ok|zz$` ancora so uma alternativa cada; embrulhado, so "ok" e "zz".
    let alternation = compiled_text_param("^ok|zz$");
    assert!(alternation.accepts("ok") && alternation.accepts("zz"));
    for hostile in ["ok\nreload", "ok reload", "okx", "xzz", "zz\n", "\nok"] {
        assert!(!alternation.accepts(hostile), "{hostile:?}");
    }
    // Um padrao que tenta fechar o embrulho e abrir outra alternativa nao compila sozinho.
    assert_issue(
        build(&text_param("a)|(b")),
        TEXT_PARAM_PATH,
        "pattern_invalid",
    );
    assert_issue(
        build(&text_param("(?x) a # c")),
        TEXT_PARAM_PATH,
        "pattern_invalid",
    );
}

#[test]
fn parameter_patterns_that_admit_control_direction_or_invisible_characters_are_refused() {
    for pattern in [
        r"^[a-z\t\x7f]+$",
        r"^[a-z\x{202E}\x{9b}]+$",
        r"^[^;]+$",
        r"^\s+$",
        r"^(?s).+$",
        r"^.+$",
        r"[a-z\x{85}]+",
        r"[a-z\x{2066}-\x{2069}]+",
        r"[a-z\x{200b}]+",
        r"[a-z\x{feff}]+",
        r"[a-z\x{e0041}]+",
        r"[a-z\x00]+",
        r"[a-z\x1b]+",
        r"[a-z\r]+",
    ] {
        assert_issue(
            build(&text_param(pattern)),
            TEXT_PARAM_PATH,
            "pattern_accepts_control_characters",
        );
    }
    assert!(build(&text_param("^[a-z]+$")).is_ok());
    assert!(build(&text_param(r"[a-z0-9 _.-]+")).is_ok());
}

#[test]
fn accepts_refuses_controls_length_and_foreign_values_even_for_a_legitimate_pattern() {
    use tarantula_device_model::model::Param;
    // Montado a mao, sem passar pela validacao: `accepts` e a ultima barreira e nao confia nela.
    let loose = Param::String {
        pattern: ".+".into(),
        max_len: 8,
    };
    assert!(loose.accepts("abc"));
    for hostile in [
        "a\tb",
        "a\u{7f}",
        "a\u{1b}[2J",
        "a\u{9b}",
        "a\u{202e}b",
        "a\nb",
        "a\0",
    ] {
        assert!(!loose.accepts(hostile), "{hostile:?}");
    }
    assert!(
        loose.accepts("12345678") && !loose.accepts("123456789"),
        "max_len counts characters"
    );
    assert!(
        !Param::String {
            pattern: "(".into(),
            max_len: 8
        }
        .accepts("a"),
        "a broken pattern accepts nothing"
    );
    // Um padrao que tenta fechar o embrulho e abrir outra alternativa: nao aceita nada.
    for escaping in ["a)|(b", "x)|(?s:.*"] {
        assert!(
            !Param::String {
                pattern: escaping.into(),
                max_len: 8
            }
            .accepts("axyz"),
            "{escaping}"
        );
    }
    assert!(
        !Param::String {
            pattern: "a".into(),
            max_len: 0
        }
        .accepts("a")
    );
    let integer = Param::Integer { min: -5, max: 10 };
    assert!(integer.accepts("0") && integer.accepts("-5") && integer.accepts("10"));
    for bad in ["11", "-6", "", "1.5", "+3", "01x", "1\n", " 1", "٣"] {
        assert!(!integer.accepts(bad), "{bad:?}");
    }
    let choice = Param::Enum {
        values: vec!["up".into(), "down".into()],
    };
    assert!(
        choice.accepts("up")
            && !choice.accepts("UP")
            && !choice.accepts("up\n")
            && !choice.accepts("u")
    );
    let flag = Param::Boolean {};
    assert!(
        flag.accepts("true")
            && flag.accepts("false")
            && !flag.accepts("True")
            && !flag.accepts("1")
    );
}

#[test]
fn a_boundary_pattern_cannot_be_used_to_redact() {
    // `\b` casa o vazio entre palavras: com um texto de substituicao insere-o no meio do texto.
    assert_issue(
        build(&edit(|v| {
            set(v, "/sanitization/enable_secret/pattern", json!(r"\b"));
            set(v, "/sanitization/enable_secret/replacement", json!("X"));
        })),
        "sanitization.enable_secret.pattern",
        "pattern_matches_empty",
    );
}

#[test]
fn a_model_at_the_regex_limit_still_compiles_with_realistic_heavy_patterns() {
    // 64 + 64 expressoes (todas as listas somadas) com classes Unicode `\w` e `(?i)`: o pior caso
    // de um modelo legitimo no teto de contagem tem de caber nos tetos por expressao.
    let heavy = |n: usize| format!(r"(?i)[A-Za-z0-9_.-]+@\w+ line {n} [0-9]+ \s*(\w+)");
    let volatile: Vec<Value> = (0..64).map(|n| json!(heavy(n))).collect();
    let mut rules = serde_json::Map::new();
    for n in 0..64 {
        rules.insert(
            format!("rule{n}"),
            json!({"pattern": heavy(100 + n), "replacement": "${1}<redacted>"}),
        );
    }
    let model = json!({
        "schema": "tarantula.model/v1", "id": "limit.regexes",
        "identity": {"vendor": "V", "platform": "P", "family": "F"},
        "normalization": {"volatile_lines": volatile},
        "sanitization": rules
    });
    let started = std::time::Instant::now();
    build(&model).expect("128 heavy patterns fit");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    // Um a mais passa do teto de expressoes.
    let mut over = model.clone();
    over["detection"] = json!({"banner": ["one more"]});
    let found = issues(build(&over));
    assert!(
        found.iter().any(|i| i.code == "too_many_regexes"),
        "{found:?}"
    );
}

// ---- referencias cruzadas ----------------------------------------------------------------------

#[test]
fn cross_references_must_resolve() {
    assert_issue(
        build(&edit(|v| {
            set(v, "/facts/hostname/from", json!("system.nothing"))
        })),
        "facts.hostname.from",
        "unknown_capture",
    );
    assert_issue(
        build(&edit(|v| {
            set(v, "/facts/firmware/from", json!("system.sysname"))
        })),
        "facts.firmware.extract",
        "extract_does_not_fit_capture",
    );
    assert_issue(
        build(&edit(|v| set(v, "/facts/firmware/extract/group", json!(3)))),
        "facts.firmware.extract.group",
        "unknown_group",
    );
    assert_issue(
        build(&edit(|v| {
            set(v, "/flows/running_config/transport", json!("telnet"))
        })),
        "flows.running_config.transport",
        "transport_not_declared",
    );
    assert_issue(
        build(&edit(|v| remove(v, "/capabilities/0"))),
        "flows.running_config.capability",
        "capability_not_declared",
    );
    assert_issue(
        build(&edit(|v| {
            set(
                v,
                "/actions/set_description/preconditions/0/fact",
                json!("ghost"),
            )
        })),
        "actions.set_description.preconditions[0].fact",
        "unknown_fact",
    );
    assert_issue(
        build(&edit(|v| {
            set(
                v,
                "/flows/system/steps/0",
                json!({"op": "send", "text": "show x"}),
            )
        })),
        "flows.system.steps[0]",
        "step_not_allowed_for_transport",
    );
    assert_issue(
        build(&edit(|v| {
            v["flows"]["version"]["steps"]
                .as_array_mut()
                .expect("steps")
                .push(json!({"op": "capture", "name": "output", "until": "# ?$"}));
        })),
        "flows.version.steps[2].name",
        "duplicate_capture",
    );
}

#[test]
fn rest_flows_stay_inside_the_declared_path_prefixes() {
    let rest = |path: &str| {
        edit(|v| {
            set(
                v,
                "/transports/1",
                json!({"kind": "rest", "allowed_path_prefixes": ["/api/v2/monitor/"]}),
            );
            set(
                v,
                "/flows/system",
                json!({
                    "transport": "rest", "capability": "facts.collect",
                    "steps": [{"op": "request", "path": path, "capture": "status"}]
                }),
            );
            set(
                v,
                "/facts/hostname",
                json!({
                    "from": "system.status", "extract": {"by": "json_pointer", "pointer": "/results/hostname"}
                }),
            );
            remove(v, "/maturity/snmp");
        })
    };
    assert!(build(&rest("/api/v2/monitor/system/status")).is_ok());
    assert!(build(&rest("/api/v2/monitor/system/status?format=hostname")).is_ok());
    for (path, code) in [
        ("/api/v2/cmdb/system", "path_outside_allowed_prefixes"),
        ("/api/v2/monitor/../cmdb", "invalid_path"),
        ("/api/v2/monitor/%2e%2e/cmdb", "invalid_path"),
        ("https://other.example/api/v2/monitor/x", "invalid_path"),
        ("//other.example/x", "invalid_path"),
        ("/api/v2/monitor/x?a=b c", "invalid_path"),
    ] {
        assert_issue(build(&rest(path)), "flows.system.steps[0].path", code);
    }
}

#[test]
fn rest_and_snmp_transports_carry_their_own_required_fields() {
    assert_issue(
        build(&edit(|v| set(v, "/transports/0", json!({"kind": "rest"})))),
        "transports[0].allowed_path_prefixes",
        "required_for_rest",
    );
    assert_issue(
        build(&edit(|v| set(v, "/transports/1", json!({"kind": "snmp"})))),
        "transports[1].snmp_versions",
        "required_for_snmp",
    );
    assert_issue(
        build(&edit(|v| {
            set(
                v,
                "/transports/0",
                json!({"kind": "ssh", "snmp_versions": ["v2c"]}),
            )
        })),
        "transports[0].snmp_versions",
        "only_for_snmp",
    );
    assert_issue(
        build(&edit(|v| set(v, "/transports/1/kind", json!("ssh")))),
        "transports[1]",
        "duplicate_transport",
    );
}

// ---- limites e maturidade ----------------------------------------------------------------------

#[test]
fn per_step_limits_cannot_exceed_the_model_limits() {
    assert_issue(
        build(&edit(|v| {
            set(
                v,
                "/flows/running_config/steps/1/max_bytes",
                json!(8_388_609),
            )
        })),
        "flows.running_config.steps[1].max_bytes",
        "out_of_range",
    );
    assert_issue(
        build(&edit(|v| {
            set(v, "/flows/running_config/steps/1/timeout_ms", json!(0))
        })),
        "flows.running_config.steps[1].timeout_ms",
        "out_of_range",
    );
    assert_issue(
        build(&edit(|v| {
            set(v, "/limits/max_bytes", json!(64 * 1024 * 1024 + 1))
        })),
        "limits.max_bytes",
        "out_of_range",
    );
    assert_issue(
        build(&edit(|v| {
            set(
                v,
                "/flows/running_config/steps/1/paginate/max_pages",
                json!(0),
            )
        })),
        "flows.running_config.steps[1].paginate.max_pages",
        "out_of_range",
    );
}

#[test]
fn compatibility_cannot_be_declared_without_evidence() {
    // DEC-016/017: "validado" so existe no registro, anexado a uma evidencia.
    for state in ["validated_simulator", "validated_device"] {
        assert_issue(
            build(&edit(|v| set(v, "/maturity/ssh", json!(state)))),
            "maturity.ssh",
            "validated_requires_registry_evidence",
        );
    }
    for state in [
        "required",
        "in_development",
        "known_failure",
        "not_applicable",
    ] {
        assert!(
            build(&edit(|v| set(v, "/maturity/ssh", json!(state)))).is_ok(),
            "{state}"
        );
    }
    assert_issue(
        build(&edit(|v| set(v, "/maturity/telnet", json!("required")))),
        "maturity.telnet",
        "transport_not_declared",
    );
    assert_issue(
        build(&edit(|v| {
            set(v, "/maturity/ssh~1restore.config", json!("required"))
        })),
        "maturity.ssh/restore.config",
        "invalid_entry",
    );
    assert_issue(
        build(&edit(|v| {
            set(v, "/maturity/ssh~1neighbors.collect", json!("required"))
        })),
        "maturity.ssh/neighbors.collect",
        "no_flow_for_entry",
    );
}

// ---- heranca -----------------------------------------------------------------------------------

fn parent(id: &str) -> Value {
    json!({
        "schema": "tarantula.model/v1", "id": id,
        "identity": {"vendor": "Base", "platform": "BaseOS", "family": "base"},
        "transports": [{"kind": "ssh"}],
        "flows": {"config": {"transport": "ssh", "capability": "config.collect", "steps": [
            {"op": "send", "text": "show running-config"},
            {"op": "capture", "name": "text", "until": "# ?$"}]}},
        "sanitization": {"password": {"pattern": "(password )\\S+", "replacement": "${1}<redacted>"}},
        "capabilities": ["config.collect"],
        "maturity": {"ssh": "required"}
    })
}

fn child(id: &str, extends: &[&str]) -> Value {
    json!({
        "schema": "tarantula.model/v1", "id": id, "extends": extends,
        "identity": {"vendor": "Kid", "platform": "KidOS", "family": "kid"}
    })
}

fn catalog_of(models: Vec<Value>) -> impl Fn(&str) -> Option<tarantula_device_model::Model> {
    move |id: &str| {
        models
            .iter()
            .find(|m| m["id"] == id)
            .map(|m| parse_source(&bytes(m)).expect("catalog model"))
    }
}

#[test]
fn a_child_inherits_merges_and_records_where_it_came_from() {
    let base = parent("vendor.base");
    let catalog = catalog_of(vec![base.clone()]);
    let mut kid = child("vendor.kid", &["vendor.base"]);
    kid["flows"] = json!({"config": {"transport": "ssh", "capability": "config.collect", "steps": [
        {"op": "send", "text": "show configuration"},
        {"op": "capture", "name": "text", "until": "> ?$"}]}});
    kid["sanitization"] =
        json!({"snmp": {"pattern": "(community )\\S+", "replacement": "${1}<redacted>"}});
    kid["maturity"] = json!({"ssh": "in_development"});
    let published = compile(&bytes(&kid), &catalog).expect("compiles");
    let model = &published.model;
    assert!(model.extends.is_empty());
    assert_eq!(model.identity.vendor, "Kid");
    assert_eq!(model.transports.len(), 1, "transports inherited");
    // O fluxo do filho sobrepoe o do pai; a redacao do pai continua valendo e a do filho se soma.
    let Some(flow) = model.flows.get("config") else {
        panic!()
    };
    assert!(
        matches!(&flow.steps[0], tarantula_device_model::model::Step::Send { text, .. } if text == "show configuration")
    );
    assert!(model.sanitization.contains_key("password") && model.sanitization.contains_key("snmp"));
    // Maturidade e do proprio modelo, nao herdada.
    assert_eq!(model.maturity.len(), 1);
    let resolved = model.resolved.as_ref().expect("provenance");
    assert_eq!(resolved.depth, 1);
    assert_eq!(resolved.from[0].id, "vendor.base");
    let base_hash = compile(&bytes(&base), &|_| None)
        .expect("base compiles")
        .sha256;
    assert_eq!(
        resolved.from[0].sha256,
        tarantula_device_model::hex(&base_hash)
    );
    // A forma publicada nao tem `extends` e reabre com o proprio hash.
    Published::open(&published.canonical, &published.sha256).expect("opens");
}

#[test]
fn a_child_can_override_but_never_remove_an_inherited_redaction() {
    let catalog = catalog_of(vec![parent("vendor.base")]);
    let mut kid = child("vendor.kid", &["vendor.base"]);
    kid["sanitization"] =
        json!({"password": {"pattern": "(password )\\S+", "replacement": "${1}<hidden>"}});
    let published = compile(&bytes(&kid), &catalog).expect("compiles");
    assert_eq!(
        published.model.sanitization["password"].replacement,
        "${1}<hidden>"
    );
    // Nao existe sintaxe para remover: a regra herdada permanece quando o filho nao a menciona.
    let plain =
        compile(&bytes(&child("vendor.kid", &["vendor.base"])), &catalog).expect("compiles");
    assert!(plain.model.sanitization.contains_key("password"));
}

#[test]
fn inheritance_cycles_are_refused_including_a_model_extending_itself() {
    let a = child("cycle.a", &["cycle.b"]);
    let b = child("cycle.b", &["cycle.c"]);
    let c = child("cycle.c", &["cycle.a"]);
    let catalog = catalog_of(vec![a.clone(), b, c]);
    match compile(&bytes(&a), &catalog) {
        Err(ModelError::InheritanceCycle(path)) => {
            assert_eq!(path, ["cycle.a", "cycle.b", "cycle.c", "cycle.a"]);
        }
        other => panic!("expected a cycle, got {other:?}"),
    }
    assert_issue(
        compile(&bytes(&child("self.ref", &["self.ref"])), &|_| None),
        "extends[0]",
        "extends_self",
    );
}

#[test]
fn inheritance_depth_is_capped() {
    // m0 -> m1 -> ... -> m5: o filho tem profundidade 5, acima do teto de 4.
    let mut models: Vec<Value> = (1..=5)
        .map(|i| child(&format!("m{i}"), &[&format!("m{}", i + 1)]))
        .collect();
    models.push(parent("m6"));
    let top = child("m0", &["m1"]);
    assert_eq!(
        compile(&bytes(&top), &catalog_of(models.clone())).unwrap_err(),
        ModelError::InheritanceTooDeep
    );
    // m1 -> ... -> m6: profundidade 5 (m1 enxerga m2..m6) tambem passa do teto; m2 -> m6 cabe (4).
    let ok = compile(&bytes(&child("m2", &["m3"])), &catalog_of(models.clone()));
    assert!(ok.is_ok(), "{ok:?}");
    let limit = compile(&bytes(&models[1]), &catalog_of(models));
    assert_eq!(limit.unwrap().model.resolved.expect("resolved").depth, 4);
}

#[test]
fn a_published_base_already_at_the_maximum_depth_cannot_be_extended_again() {
    // No registro os modelos-base ja estao planos; a profundidade vem da proveniencia gravada.
    let flat = |depth: u64| {
        let mut model = parent("vendor.base");
        model["resolved"] =
            json!({"from": [{"id": "vendor.root", "sha256": "0".repeat(64)}], "depth": depth});
        parse_model(&bytes(&model)).expect("flat parent")
    };
    let kid = bytes(&child("vendor.kid", &["vendor.base"]));
    let at_limit = flat(4);
    assert_eq!(
        compile(&kid, &|_| Some(at_limit.clone())).unwrap_err(),
        ModelError::InheritanceTooDeep
    );
    let below = flat(3);
    let published = compile(&kid, &|_| Some(below.clone())).expect("depth 4 fits");
    assert_eq!(published.model.resolved.expect("resolved").depth, 4);
}

#[test]
fn a_missing_base_model_is_refused_and_authoring_cannot_forge_provenance() {
    assert_eq!(
        compile(&bytes(&child("vendor.kid", &["ghost"])), &|_| None).unwrap_err(),
        ModelError::MissingParent("ghost".into())
    );
    let mut forged = child("vendor.kid", &[]);
    forged["resolved"] =
        json!({"from": [{"id": "vendor.base", "sha256": "0".repeat(64)}], "depth": 1});
    assert_issue(
        compile(&bytes(&forged), &|_| None),
        "resolved",
        "resolved_forbidden_in_source",
    );
    // A forma publicada nao admite `extends` sobrando.
    let unresolved = parse_model(&bytes(&child("vendor.kid", &["vendor.base"]))).expect("parses");
    assert!(matches!(
        validate(&unresolved, Form::Published),
        Err(ModelError::Invalid(_))
    ));
}

// ---- hash e forma canonica ---------------------------------------------------------------------

#[test]
fn bytes_that_do_not_match_the_expected_hash_are_refused() {
    let published = build(&example()).expect("compiles");
    let mut wrong = published.sha256;
    wrong[0] ^= 1;
    assert_eq!(
        Published::open(&published.canonical, &wrong).unwrap_err(),
        ModelError::HashMismatch
    );
    let mut tampered = published.canonical.clone();
    let at = tampered.iter().position(|b| *b == b'E').expect("a letter");
    tampered[at] = b'F';
    assert_eq!(
        Published::open(&tampered, &published.sha256).unwrap_err(),
        ModelError::HashMismatch
    );
    assert_eq!(
        Published::open(&vec![b'0'; 256 * 1024 + 1], &published.sha256).unwrap_err(),
        ModelError::TooLarge
    );
}

#[test]
fn bytes_with_a_valid_hash_but_not_in_canonical_form_are_refused() {
    let published = build(&example()).expect("compiles");
    let pretty = serde_json::to_vec_pretty(
        &serde_json::from_slice::<Value>(&published.canonical).expect("json"),
    )
    .expect("pretty");
    assert_eq!(
        Published::open(&pretty, &sha256(&pretty)).unwrap_err(),
        ModelError::NotCanonical
    );
}

#[test]
fn published_bytes_that_are_unsafe_are_refused_even_with_a_matching_hash() {
    // Quem publica fora do fluxo (banco adulterado) nao ganha confianca so por ter o hash certo.
    let mut value =
        serde_json::from_slice::<Value>(&build(&example()).expect("compiles").canonical)
            .expect("json");
    set(
        &mut value,
        "/flows/running_config/steps/1/until",
        json!("(a)\\1"),
    );
    let forged = canonical_of(&value);
    assert!(matches!(
        Published::open(&forged, &sha256(&forged)),
        Err(ModelError::Invalid(_))
    ));
}

fn canonical_of(value: &Value) -> Vec<u8> {
    tarantula_device_model::canonical_bytes(value).expect("canonical")
}

#[test]
fn names_of_the_vocabularies_match_the_serialized_ones() {
    use tarantula_device_model::model::{Capability, Maturity, TransportKind};
    for kind in TransportKind::VARIANTS {
        assert_eq!(serde_json::to_value(kind).unwrap(), json!(kind.as_str()));
        assert_eq!(TransportKind::parse(kind.as_str()), Some(kind));
    }
    for capability in Capability::VARIANTS {
        assert_eq!(
            serde_json::to_value(capability).unwrap(),
            json!(capability.as_str())
        );
        assert_eq!(Capability::parse(capability.as_str()), Some(capability));
    }
    for (index, name) in Maturity::ALL.iter().enumerate() {
        let state: Maturity = serde_json::from_value(json!(name)).expect("known state");
        assert_eq!(state as usize, index);
        assert_eq!(state.as_str(), *name);
    }
}
