//! Escrita em equipamento (04-T6, Pergunta 6): `error_patterns` e `prompt` por acao, aditivos em
//! `tarantula.model/v1`. Sem os dois a acao so e declarada (a prévia do SERVER a bloqueia com
//! `action_not_writable`); com os dois, o AGENT sabe onde termina um comando e como uma recusa aparece.
//! Cada teste de recusa tem o controle positivo no mesmo cenario.

use serde_json::{Value, json};
use tarantula_device_model::{ModelError, Published, compile};

const EXAMPLE: &str = include_str!("../../../models/examples/cli-minimal.json");

fn example() -> Value {
    serde_json::from_str(EXAMPLE).expect("example is JSON")
}

fn build(value: &Value) -> Result<Published, ModelError> {
    compile(&serde_json::to_vec(value).expect("serialize"), &|_| None)
}

fn set(value: &mut Value, pointer: &str, new: Value) {
    if let Some(target) = value.pointer_mut(pointer) {
        *target = new;
        return;
    }
    let (parent, key) = pointer.rsplit_once('/').expect("pointer");
    value
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .expect("object")
        .insert(key.to_owned(), new);
}

fn writable() -> Value {
    let mut value = example();
    set(
        &mut value,
        "/actions/set_description/error_patterns",
        json!(["% Invalid input", "% Incomplete command"]),
    );
    set(
        &mut value,
        "/actions/set_description/prompt",
        json!("[A-Za-z0-9_.-]+(\\([^)]*\\))?# ?$"),
    );
    value
}

#[track_caller]
fn assert_issue(result: Result<Published, ModelError>, path: &str, code: &str) {
    match result {
        Err(ModelError::Invalid(found)) => assert!(
            found.iter().any(|i| i.path == path && i.code == code),
            "expected {path}: {code}, found {found:?}"
        ),
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[test]
fn only_an_action_that_says_how_a_rejection_shows_and_where_the_prompt_is_can_be_written() {
    let plain = build(&example()).expect("compiles");
    assert!(!plain.model.actions["set_description"].is_writable());
    let open = build(&writable()).expect("a writable action compiles");
    assert!(open.model.actions["set_description"].is_writable());
    // Aditivo: os modelos existentes nao mudam (campo ausente nao e serializado); acrescentar os
    // campos muda o modelo (outro hash), nao o esquema.
    assert_ne!(plain.sha256, open.sha256);
    assert!(!String::from_utf8_lossy(&plain.canonical).contains("error_patterns"));
    let reopened = Published::open(&open.canonical, &open.sha256).expect("canonical form holds");
    assert!(reopened.model.actions["set_description"].is_writable());
    // Um dos dois sem o outro: o modelo e recusado (falha fechada), nunca "meio gravavel".
    let mut only_prompt = example();
    set(
        &mut only_prompt,
        "/actions/set_description/prompt",
        json!("# ?$"),
    );
    assert_issue(
        build(&only_prompt),
        "actions.set_description.prompt",
        "prompt_needs_error_patterns",
    );
    let mut only_patterns = example();
    set(
        &mut only_patterns,
        "/actions/set_description/error_patterns",
        json!(["% Invalid"]),
    );
    assert_issue(
        build(&only_patterns),
        "actions.set_description.error_patterns",
        "error_patterns_need_prompt",
    );
}

#[test]
fn error_patterns_and_the_prompt_are_regular_expressions_under_the_same_ceilings() {
    for (pointer, bad, path) in [
        (
            "/actions/set_description/error_patterns/0",
            json!("(a)\\1"),
            "actions.set_description.error_patterns[0]",
        ),
        (
            "/actions/set_description/error_patterns/1",
            json!("x*"),
            "actions.set_description.error_patterns[1]",
        ),
        (
            "/actions/set_description/prompt",
            json!("(?=a)b"),
            "actions.set_description.prompt",
        ),
    ] {
        let mut value = writable();
        set(&mut value, pointer, bad);
        match build(&value) {
            Err(ModelError::Invalid(found)) => assert!(
                found.iter().any(|issue| issue.path == path),
                "{pointer}: {found:?}"
            ),
            other => panic!("{pointer}: expected Invalid, got {other:?}"),
        }
    }
    let patterns = |count: usize| json!((0..count).map(|n| format!("e{n}")).collect::<Vec<_>>());
    let mut seventeen = writable();
    set(
        &mut seventeen,
        "/actions/set_description/error_patterns",
        patterns(17),
    );
    assert_issue(
        build(&seventeen),
        "actions.set_description.error_patterns",
        "too_many_items",
    );
    // Controle positivo: 16 passam.
    let mut sixteen = writable();
    set(
        &mut sixteen,
        "/actions/set_description/error_patterns",
        patterns(16),
    );
    assert!(build(&sixteen).is_ok());
}

#[test]
fn an_empty_list_is_the_same_as_an_absent_one_so_nothing_is_writable_by_omission() {
    let mut empty = example();
    set(
        &mut empty,
        "/actions/set_description/error_patterns",
        json!([]),
    );
    let published = build(&empty).expect("empty list is the same as absent");
    assert!(!published.model.actions["set_description"].is_writable());
    assert_eq!(
        published.sha256,
        build(&example()).expect("compiles").sha256
    );
}
