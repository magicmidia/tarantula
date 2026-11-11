//! 04-T7, prova de interoperacao (revisao do Senior 8a): o *digest* dos comandos que o SERVER assina
//! (`render_commands` + `action_digest`, o que `write_authorizations::issue` grava) e o que o AGENT recalcula do
//! modelo assinado (`Plan::build` + `Plan::digest`) sao o MESMO para parametros inteiro, enum, booleano e texto com
//! `{}` (inclusive um valor que parece um marcador, que nunca e reexpandido), e os dois recusam os mesmos valores.
//! A ponta a ponta com o SERVER real (envelope emitido por `issue`, gRPC, relatorio) esta em `jobs_e2e.rs`, que
//! tem o banco, o SERVER e o AGENT reais.

mod change_support;
mod collector_support;

use std::collections::BTreeMap;

use change_support::{ERROR_PATTERNS, WRITE_PROMPT, telnet_model_at};
use serde_json::{Value, json};
use tarantula_agent::change_executor::Plan;
use tarantula_contracts::{change::render_commands, write_authorization::action_digest};
use tarantula_device_model::{Published, parse_source};

/// O modelo de teste com uma acao que tem os quatro tipos de parametro, todos usados nos comandos.
fn mix_model() -> Published {
    let base = telnet_model_at(23, Some("digest-crosscheck"), true, 5_000);
    let mut document: Value = serde_json::from_slice(&base.canonical).expect("canonical JSON");
    document["actions"] = json!({"mix": {
        "transport": "telnet",
        "params": {
            "vlan": {"type": "integer", "min": 1, "max": 4094},
            "mode": {"type": "enum", "values": ["access", "trunk"]},
            "label": {"type": "string", "pattern": "^[A-Za-z0-9{}% _.-]+$", "max_len": 40},
            "on": {"type": "boolean"}
        },
        "commands": [
            "configure terminal",
            "interface vlan {{vlan}}",
            "switchport mode {{mode}}",
            "description {{label}} {{label}}",
            "shutdown {{on}}",
            "end"
        ],
        "error_patterns": ERROR_PATTERNS,
        "prompt": WRITE_PROMPT
    }});
    let model = parse_source(document.to_string().as_bytes()).expect("the model parses");
    Published::from_model(model).expect("the model is valid")
}

fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn full(vlan: &str, mode: &str, label: &str, on: &str) -> BTreeMap<String, String> {
    values(&[("vlan", vlan), ("mode", mode), ("label", label), ("on", on)])
}

#[test]
fn the_digest_the_server_signs_is_the_digest_the_agent_recomputes() {
    let published = mix_model();
    let action = published.model.actions.get("mix").expect("the action");
    for case in [
        full("10", "access", "plain", "false"),
        full("4094", "trunk", "a{b}c", "true"),
        // a value that looks like a placeholder is text, never expanded again (on either side)
        full("1", "access", "{{vlan}}", "false"),
        full("-0", "access", "x", "false"),
    ] {
        let server = render_commands(action, &case);
        let agent = Plan::build(&published, &[("mix".to_owned(), case.clone())]);
        match (server, agent) {
            (Ok(commands), Ok(plan)) => {
                assert_eq!(
                    action_digest(std::slice::from_ref(&commands)),
                    plan.digest(),
                    "the SERVER and the AGENT render {case:?} alike: {commands:?}"
                );
                if case["label"] == "{{vlan}}" {
                    assert!(
                        commands
                            .iter()
                            .any(|c| c == "description {{vlan}} {{vlan}}"),
                        "{commands:?}"
                    );
                }
            }
            // `-0` is not a canonical integer: both refuse it (the SERVER does not sign what the AGENT cannot run)
            (Err(_), Err(code)) => assert_eq!(code, "digest_mismatch", "{case:?}"),
            (server, agent) => panic!(
                "the two sides disagree on {case:?}: server {:?}, agent {:?}",
                server.map(|_| "rendered"),
                agent.map(|_| "planned")
            ),
        }
    }
}

#[test]
fn what_the_server_refuses_to_render_the_agent_refuses_to_run_and_the_other_way_round() {
    let published = mix_model();
    let action = published.model.actions.get("mix").expect("the action");
    let valid = full("10", "access", "ok", "true");
    // Control: the valid set renders on both sides.
    assert!(render_commands(action, &valid).is_ok());
    assert!(Plan::build(&published, &[("mix".to_owned(), valid.clone())]).is_ok());
    for (name, bad) in [
        ("vlan", "010"),
        ("vlan", "0"),
        ("vlan", "4095"),
        ("vlan", "1\nshutdown"),
        ("mode", "bogus"),
        ("mode", "access\n"),
        ("label", "a\nb"),
        ("label", "a\u{202e}b"),
        ("label", ""),
        ("on", "yes"),
    ] {
        let mut case = valid.clone();
        case.insert(name.to_owned(), bad.to_owned());
        assert!(
            render_commands(action, &case).is_err(),
            "the SERVER renders {name}={bad:?}"
        );
        assert!(
            Plan::build(&published, &[("mix".to_owned(), case)]).is_err(),
            "the AGENT plans {name}={bad:?}"
        );
    }
}
