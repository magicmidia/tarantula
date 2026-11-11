//! 04-T6: a regra `changes::Writable` lida do modelo ASSINADO (`error_patterns` + `prompt`), sem banco.
//! Em producao `nothing_is_writable` segue sendo a regra (T7 e o Gerente decidem); aqui so se prova que a
//! leitura da extensao esta pronta e que o que nao diz como uma recusa aparece continua nao gravavel.

use serde_json::{Value, json};
use tarantula_device_model::{Published, compile};
use tarantula_server::changes::{Writable, nothing_is_writable, writable_by_model};

const EXAMPLE: &str = include_str!("../models/examples/cli-minimal.json");

fn model(extend: bool) -> Published {
    let mut value: Value = serde_json::from_str(EXAMPLE).expect("example");
    if extend {
        let action = value
            .pointer_mut("/actions/set_description")
            .and_then(Value::as_object_mut)
            .expect("action");
        action.insert("error_patterns".into(), json!(["% Invalid input"]));
        action.insert("prompt".into(), json!("# ?$"));
    }
    compile(&serde_json::to_vec(&value).expect("json"), &|_| None).expect("compiles")
}

#[test]
fn an_action_is_writable_only_when_the_signed_model_says_how_a_rejection_shows() {
    let rule: Writable = writable_by_model;
    assert!(rule(&model(true), "set_description"), "controle positivo");
    assert!(!rule(&model(false), "set_description"));
    assert!(!rule(&model(true), "ghost"), "ação inexistente");
    // O padrão de produção segue fechado mesmo para o modelo que declara tudo.
    assert!(!nothing_is_writable(&model(true), "set_description"));
}
