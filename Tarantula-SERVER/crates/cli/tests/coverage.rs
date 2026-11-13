//! A paridade da CLI (06-T4): toda operacao da OpenAPI tem comando (ou isencao documentada), despacho e linha no
//! manifesto `parity.json`; toda folha do `clap` esta no manifesto e todo comando do manifesto existe na arvore;
//! nenhum argumento aceita o VALOR de um segredo. A ponta Python (manifesto <-> OpenAPI) e a 06-T7.

use std::collections::{BTreeMap, BTreeSet};

use clap::{ArgAction, Command};
use serde_json::Value;
use tarantula_cli::{
    dispatch, local,
    table::{COMMANDS, Cmd},
    tree::{self, LOCAL, Leaf},
};

const OPENAPI: &str = include_str!("../../../protocol/admin.openapi.yaml");
const MANIFEST: &str = include_str!("../parity.json");

struct Op {
    method: String,
    path: String,
    ok: u16,
}

/// `operationId -> (metodo, rota, 2xx)`, lendo o YAML por linhas (o mesmo subconjunto do `tests/contract.rs`).
fn openapi() -> BTreeMap<String, Op> {
    let mut ops = BTreeMap::new();
    let (mut path, mut method, mut current): (String, String, Option<String>) = Default::default();
    for line in OPENAPI.lines() {
        let indent = line.len() - line.trim_start().len();
        let text = line.trim();
        if indent == 2 && text.starts_with('/') && text.ends_with(':') {
            path = text.trim_end_matches(':').to_owned();
            current = None;
        } else if indent == 4 && ["get:", "post:", "put:", "patch:", "delete:"].contains(&text) {
            method = text.trim_end_matches(':').to_uppercase();
            current = None;
        } else if indent == 6 && text.starts_with("operationId:") {
            let id = text["operationId:".len()..].trim().to_owned();
            ops.insert(
                id.clone(),
                Op {
                    method: method.clone(),
                    path: path.clone(),
                    ok: 0,
                },
            );
            current = Some(id);
        } else if let Some(id) = &current
            && let Some(rest) = text.strip_prefix('\'')
            && rest.len() > 3
            && rest[3..].starts_with("':")
            && let code = &rest[..3]
            && code.starts_with('2')
            && let Some(op) = ops.get_mut(id)
            && op.ok == 0
        {
            op.ok = code.parse().unwrap();
        }
    }
    ops
}

fn manifest() -> BTreeMap<String, Value> {
    let doc: Value = serde_json::from_str(MANIFEST).unwrap();
    doc["operations"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// A operacao e isenta de comando da CLI (`exempt.cli` no manifesto, descrita em `exemptions`).
fn cli_exempt(entry: &Value) -> bool {
    entry["exempt"]["cli"].is_string()
}

#[test]
fn every_exemption_named_in_the_manifest_is_described_with_reason_and_decision() {
    let all: Value = serde_json::from_str(MANIFEST).unwrap();
    for (id, entry) in all["operations"].as_object().unwrap() {
        for (surface, code) in entry["exempt"].as_object().into_iter().flatten() {
            let described = &all["exemptions"][code.as_str().unwrap()];
            assert!(
                described["text"].as_str().is_some_and(|t| t.len() > 20)
                    && described["decision"].is_string(),
                "{id}: a isenção {code} ({surface}) não está descrita em `exemptions`"
            );
        }
    }
}

#[test]
fn every_openapi_operation_has_a_command_a_dispatch_and_a_manifest_entry() {
    let ops = openapi();
    assert!(
        ops.len() >= 250,
        "o leitor de YAML achou so {} operacoes",
        ops.len()
    );
    let table: BTreeSet<&str> = COMMANDS.iter().map(|c| c.op).collect();
    let dispatched: BTreeSet<&str> = dispatch::operations().collect();
    let manifest = manifest();
    for id in ops.keys() {
        assert!(manifest.contains_key(id), "{id}: sem linha em parity.json");
        if cli_exempt(&manifest[id]) {
            // Isencao documentada (`exemptions` do manifesto): sem comando, sem despacho.
            assert!(!table.contains(id.as_str()), "{id}: isenta e com comando");
            continue;
        }
        assert!(
            table.contains(id.as_str()),
            "{id}: sem comando na tabela (nem isencao)"
        );
        assert!(
            dispatched.contains(id.as_str()) || local::handles(id),
            "{id}: sem despacho"
        );
    }
    for id in &table {
        assert!(
            ops.contains_key(*id),
            "{id}: comando sem operacao na OpenAPI (rota removida?)"
        );
    }
    for id in manifest.keys() {
        assert!(
            ops.contains_key(id),
            "{id}: entrada obsoleta em parity.json"
        );
    }
    // Nada despachado a mais, e o que e local nao tem despacho generico (uma so rota por operacao).
    for id in &dispatched {
        assert!(ops.contains_key(*id), "{id}: despacho sem operacao");
        assert!(
            !local::handles(id),
            "{id}: tratada em local e tambem no despacho"
        );
    }
}

#[test]
fn the_table_agrees_with_the_openapi_on_method_success_status_and_path_parameters() {
    let ops = openapi();
    for cmd in COMMANDS {
        let op = &ops[cmd.op];
        assert_eq!(cmd.method, op.method, "{}: metodo", cmd.op);
        assert_eq!(cmd.ok, op.ok, "{}: status de sucesso", cmd.op);
        let params: Vec<&str> = op.path.split('/').filter(|s| s.starts_with('{')).collect();
        let org = params.contains(&"{organizationId}");
        assert_eq!(cmd.org, org, "{}: organizacao na rota", cmd.op);
        assert_eq!(
            cmd.params.len(),
            params.len() - usize::from(org),
            "{}: identificadores de caminho",
            cmd.op
        );
    }
}

fn leaves() -> BTreeMap<String, Option<&'static Cmd>> {
    tree::leaves()
        .into_iter()
        .map(|(words, leaf)| {
            (
                words,
                match leaf {
                    Leaf::Api(cmd) => Some(cmd),
                    Leaf::Local(_) => None,
                },
            )
        })
        .collect()
}

#[test]
fn the_manifest_and_the_command_tree_name_the_same_commands_no_ghosts() {
    let manifest = manifest();
    let leaves = leaves();
    let local: BTreeSet<&str> = LOCAL.iter().map(|(w, _)| *w).collect();
    // Todo comando do manifesto existe na arvore (a operacao `getOwnServiceToken` divide `whoami`: de proposito).
    for (id, entry) in &manifest {
        let Some(words) = entry["cli"].as_str() else {
            assert!(cli_exempt(entry), "{id}: sem comando e sem isencao `cli`");
            continue;
        };
        assert!(
            leaves.contains_key(words),
            "{id}: o comando `{words}` do manifesto nao existe na arvore"
        );
    }
    // Toda folha da arvore e de uma operacao do manifesto ou um comando local declarado (nenhum comando fantasma).
    let in_manifest: BTreeSet<&str> = manifest
        .values()
        .filter_map(|e| e["cli"].as_str())
        .collect();
    for (words, cmd) in &leaves {
        match cmd {
            Some(_) => assert!(
                in_manifest.contains(words.as_str()),
                "`{words}`: folha sem entrada no manifesto"
            ),
            None => assert!(
                local.contains(words.as_str()),
                "`{words}`: folha local nao declarada"
            ),
        }
    }
    // O manifesto concorda com a tabela, operacao por operacao (a unica excecao e o `whoami` compartilhado).
    for cmd in COMMANDS {
        let want = manifest[cmd.op]["cli"].as_str().unwrap();
        assert!(
            !cli_exempt(&manifest[cmd.op]),
            "{}: isenta e com comando",
            cmd.op
        );
        assert_eq!(
            want,
            if cmd.op == "getOwnServiceToken" {
                "whoami"
            } else {
                cmd.words
            },
            "{}",
            cmd.op
        );
    }
}

#[test]
fn the_tree_is_a_valid_clap_command_and_no_word_is_both_a_leaf_and_a_branch() {
    tree::build().debug_assert();
    let words: Vec<String> = leaves().into_keys().collect();
    for a in &words {
        for b in &words {
            assert!(
                a == b || !b.starts_with(&format!("{a} ")),
                "`{a}` e folha e ramo (`{b}`)"
            );
        }
    }
}

const SECRETISH: [&str; 6] = [
    "password",
    "secret",
    "token",
    "totp",
    "private",
    "community",
];

fn walk(command: &Command, path: &str, out: &mut Vec<String>) {
    for arg in command.get_arguments() {
        let id = arg.get_id().as_str().to_lowercase();
        let long = arg.get_long().unwrap_or("").to_lowercase();
        if !SECRETISH.iter().any(|w| id.contains(w) || long.contains(w)) {
            continue;
        }
        // Um posicional que e o IDENTIFICADOR de um registro (`token-id`) nao carrega segredo.
        if arg.get_long().is_none() && id.ends_with("-id") {
            continue;
        }
        // So FONTE de segredo: booleano `*-stdin`, ou caminho `*-file`/`*-out`. O que recebe o valor e proibido.
        let is_flag = matches!(arg.get_action(), ArgAction::SetTrue | ArgAction::SetFalse);
        let is_source = (is_flag && long.ends_with("-stdin"))
            || (!is_flag && (long.ends_with("-file") || long.ends_with("-out")));
        if !is_source {
            out.push(format!("{path} --{long} (id {id})"));
        }
    }
    for sub in command.get_subcommands() {
        walk(sub, &format!("{path} {}", sub.get_name()), out);
    }
}

#[test]
fn no_argument_takes_a_secret_value() {
    let mut offenders = Vec::new();
    walk(&tree::build(), "tarantula", &mut offenders);
    assert!(
        offenders.is_empty(),
        "argumento que aceita o valor de um segredo: {offenders:?}"
    );
    // Controle positivo: o detector acha um `--password VALOR` plantado.
    let planted = Command::new("x").arg(
        clap::Arg::new("password")
            .long("password")
            .value_name("VALOR"),
    );
    let mut found = Vec::new();
    walk(&planted, "x", &mut found);
    assert_eq!(
        found.len(),
        1,
        "o detector precisa achar o argumento plantado"
    );
}
