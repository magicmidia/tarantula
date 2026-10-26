//! Golden file do esquema JSON e deriva entre esquema e tipo Rust.
//!
//! * `the_committed_schema_is_what_the_crate_generates`: o arquivo em `protocol/schemas` e a saida de
//!   `schema::json_schema()`. Para regerar: `TARANTULA_UPDATE_GOLDEN=1 cargo test -p tarantula-device-model --test schema`.
//! * Deriva do tipo: cada estrutura Rust (com `deny_unknown_fields`) declara os campos que aceita na
//!   propria mensagem de erro de "campo desconhecido"; o conjunto tem de ser igual as propriedades do
//!   esquema, nos dois sentidos.
//! * Um validador minimo (so as palavras-chave que o esquema usa) confere que os modelos validos do
//!   repositorio passam e que uma chave a mais ou um campo obrigatorio a menos nao passam.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use tarantula_device_model::{
    model::{
        Action, Detection, Extract, Fact, FirmwareRange, FixtureRef, Flow, Identity, Limits, Model,
        Normalization, Paginate, Param, Precondition, Redaction, Resolved, ResolvedParent, Step,
        Transport,
    },
    schema::json_schema,
};

const EXAMPLE: &str = include_str!("../../../models/examples/cli-minimal.json");

fn golden_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../protocol/schemas/device-model.v1.schema.json")
}

#[test]
fn the_committed_schema_is_what_the_crate_generates() {
    let generated = json_schema();
    let mut text = serde_json::to_string_pretty(&generated).expect("pretty");
    text.push('\n');
    if std::env::var("TARANTULA_UPDATE_GOLDEN").as_deref() == Ok("1") {
        std::fs::write(golden_path(), &text).expect("write golden");
    }
    let committed = std::fs::read_to_string(golden_path())
        .expect("committed schema (run with TARANTULA_UPDATE_GOLDEN=1 to create it)");
    let committed: Value = serde_json::from_str(&committed).expect("committed schema is JSON");
    assert_eq!(
        committed, generated,
        "protocol/schemas/device-model.v1.schema.json is stale: regenerate it with TARANTULA_UPDATE_GOLDEN=1"
    );
}

/// Campos que o tipo aceita, lidos do erro de campo desconhecido (`deny_unknown_fields`).
fn accepted_fields<T: serde::de::DeserializeOwned>(extra: Value) -> BTreeSet<String> {
    let mut sample = json!({"zzz_unknown_field": 1});
    if let (Some(target), Some(fixed)) = (sample.as_object_mut(), extra.as_object()) {
        for (key, value) in fixed {
            target.insert(key.clone(), value.clone());
        }
    }
    let message = match serde_json::from_value::<T>(sample) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("{} accepted an unknown field", std::any::type_name::<T>()),
    };
    let after = message.split("expected").nth(1).unwrap_or("");
    after
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

fn schema_properties(definition: &Value) -> BTreeSet<String> {
    definition["properties"]
        .as_object()
        .expect("properties")
        .keys()
        .cloned()
        .collect()
}

fn root_or_def<'a>(schema: &'a Value, name: &str) -> &'a Value {
    if name == "Model" {
        schema
    } else {
        &schema["$defs"][name]
    }
}

/// Propriedades de cada ramo de um `oneOf` marcado por `tag` (sem a propria marca), por valor da marca.
fn branches(schema: &Value, name: &str, tag: &str) -> Vec<(String, BTreeSet<String>)> {
    root_or_def(schema, name)["oneOf"]
        .as_array()
        .expect("oneOf")
        .iter()
        .map(|branch| {
            let mut properties = schema_properties(branch);
            properties.remove(tag);
            (
                branch["properties"][tag]["const"]
                    .as_str()
                    .expect("tag const")
                    .to_owned(),
                properties,
            )
        })
        .collect()
}

#[test]
fn every_struct_of_the_schema_has_exactly_the_fields_of_its_rust_type() {
    let schema = json_schema();
    macro_rules! same {
        ($name:literal, $ty:ty) => {
            assert_eq!(
                schema_properties(root_or_def(&schema, $name)),
                accepted_fields::<$ty>(json!({})),
                "schema and Rust type diverge on {}",
                $name
            );
        };
    }
    same!("Model", Model);
    same!("Identity", Identity);
    same!("FirmwareRange", FirmwareRange);
    same!("Detection", Detection);
    same!("Transport", Transport);
    same!("Paginate", Paginate);
    same!("Flow", Flow);
    same!("Fact", Fact);
    same!("Normalization", Normalization);
    same!("Redaction", Redaction);
    same!("Action", Action);
    same!("Precondition", Precondition);
    same!("Limits", Limits);
    same!("FixtureRef", FixtureRef);
    same!("Resolved", Resolved);
    same!("ResolvedParent", ResolvedParent);

    for (tag, fields) in branches(&schema, "Step", "op") {
        assert_eq!(
            fields,
            accepted_fields::<Step>(json!({"op": tag})),
            "Step.{tag}"
        );
    }
    for (tag, fields) in branches(&schema, "Extract", "by") {
        assert_eq!(
            fields,
            accepted_fields::<Extract>(json!({"by": tag})),
            "Extract.{tag}"
        );
    }
    for (tag, fields) in branches(&schema, "Param", "type") {
        assert_eq!(
            fields,
            accepted_fields::<Param>(json!({"type": tag})),
            "Param.{tag}"
        );
    }
    // Todos os ramos do tipo existem no esquema (nenhuma variante esquecida).
    assert_eq!(branches(&schema, "Step", "op").len(), 6);
    assert_eq!(branches(&schema, "Extract", "by").len(), 3);
    assert_eq!(branches(&schema, "Param", "type").len(), 4);
}

#[test]
fn the_required_lists_match_what_the_type_demands() {
    // Um objeto vazio so e aceito pelo tipo se o esquema nao exigir nada.
    let schema = json_schema();
    for (name, empty_ok) in [
        ("Model", false),
        ("Identity", false),
        ("FirmwareRange", true),
        ("Detection", true),
        ("Transport", false),
        ("Paginate", false),
        ("Flow", false),
        ("Fact", false),
        ("Normalization", true),
        ("Redaction", false),
        ("Action", false),
        ("Precondition", false),
        ("Limits", true),
        ("FixtureRef", false),
        ("Resolved", false),
        ("ResolvedParent", false),
    ] {
        let required = root_or_def(&schema, name)["required"]
            .as_array()
            .map_or(0, Vec::len);
        assert_eq!(required == 0, empty_ok, "{name}");
    }
    assert!(serde_json::from_value::<FirmwareRange>(json!({})).is_ok());
    assert!(serde_json::from_value::<Limits>(json!({})).is_ok());
    assert!(serde_json::from_value::<Detection>(json!({})).is_ok());
    assert!(serde_json::from_value::<Normalization>(json!({})).is_ok());
    assert!(serde_json::from_value::<Identity>(json!({})).is_err());
}

// ---- validador minimo --------------------------------------------------------------------------

fn resolve<'a>(root: &'a Value, schema: &'a Value) -> &'a Value {
    match schema.get("$ref").and_then(Value::as_str) {
        Some(path) => {
            let mut node = root;
            for part in path.trim_start_matches("#/").split('/') {
                node = &node[part];
            }
            node
        }
        None => schema,
    }
}

fn accepts(root: &Value, schema: &Value, value: &Value) -> bool {
    let schema = resolve(root, schema);
    if let Some(constant) = schema.get("const")
        && constant != value
    {
        return false;
    }
    if let Some(options) = schema.get("enum").and_then(Value::as_array)
        && !options.contains(value)
    {
        return false;
    }
    if let Some(branches) = schema.get("oneOf").and_then(Value::as_array) {
        return branches
            .iter()
            .filter(|branch| accepts(root, branch, value))
            .count()
            == 1;
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("object") => {
            let Some(object) = value.as_object() else {
                return false;
            };
            let properties = schema.get("properties").and_then(Value::as_object);
            let extra = schema.get("additionalProperties");
            for (key, item) in object {
                let declared = properties.and_then(|p| p.get(key));
                let ok = match (declared, extra) {
                    (Some(rule), _) => accepts(root, rule, item),
                    (None, Some(Value::Bool(false))) => false,
                    (None, Some(rule)) if rule.is_object() => accepts(root, rule, item),
                    (None, _) => true,
                };
                if !ok {
                    return false;
                }
            }
            schema
                .get("required")
                .and_then(Value::as_array)
                .is_none_or(|required| {
                    required
                        .iter()
                        .all(|key| object.contains_key(key.as_str().unwrap_or("")))
                })
        }
        Some("array") => {
            let Some(items) = value.as_array() else {
                return false;
            };
            let within = schema
                .get("maxItems")
                .and_then(Value::as_u64)
                .is_none_or(|max| items.len() as u64 <= max)
                && schema
                    .get("minItems")
                    .and_then(Value::as_u64)
                    .is_none_or(|min| items.len() as u64 >= min);
            within
                && schema
                    .get("items")
                    .is_none_or(|rule| items.iter().all(|item| accepts(root, rule, item)))
        }
        Some("string") => value.is_string(),
        Some("boolean") => value.is_boolean(),
        Some("integer") => value.is_i64() || value.is_u64(),
        _ => true,
    }
}

#[test]
fn the_schema_accepts_valid_models_and_rejects_foreign_keys_and_missing_required_fields() {
    let schema = json_schema();
    let example: Value = serde_json::from_str(EXAMPLE).expect("example");
    assert!(
        accepts(&schema, &schema, &example),
        "the example must satisfy the schema"
    );

    let mut extra_key = example.clone();
    extra_key["flows"]["running_config"]["steps"][0]["surprise"] = json!(1);
    assert!(!accepts(&schema, &schema, &extra_key));

    let mut missing = example.clone();
    missing["identity"]
        .as_object_mut()
        .expect("identity")
        .remove("vendor");
    assert!(!accepts(&schema, &schema, &missing));

    let mut wrong_op = example.clone();
    wrong_op["flows"]["running_config"]["steps"][0]["op"] = json!("run_local_shell");
    assert!(!accepts(&schema, &schema, &wrong_op));

    let mut wrong_enum = example.clone();
    wrong_enum["maturity"]["ssh"] = json!("certified");
    assert!(!accepts(&schema, &schema, &wrong_enum));

    let mut wrong_schema_id = example;
    wrong_schema_id["schema"] = json!("tarantula.model/v2");
    assert!(!accepts(&schema, &schema, &wrong_schema_id));
}
