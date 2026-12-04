//! Catalogo inicial de modelos (03-T19): `Tarantula-SERVER/models/catalog/*.json`.
//!
//! Prova, sem laboratorio, que cada modelo do catalogo e valido e publicavel (hash estavel por
//! golden file), que as fixtures citadas sao as do laboratorio, que os fatos e as redacoes batem
//! com as fixtures, que o catalogo so le (nenhuma escrita, nenhuma acao) e que modelos hostis
//! derivados dele sao recusados. A execucao contra as personas do laboratorio e do AGENT
//! (`Tarantula-AGENT/tests/catalog_lab.rs`) e do runner de evidencia; nada aqui declara
//! compatibilidade com equipamento (DEC-016/017/113).
//!
//! Golden: `TARANTULA_UPDATE_GOLDEN=1 cargo test -p tarantula-device-model --test catalog` regrava
//! `models/catalog.sha256` (mudar um byte de um modelo muda o hash: a revisao ve a diferenca).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
};

use regex::Regex;
use serde_json::{Value, json};
use tarantula_device_model::{
    Model, ModelError, Published, compile,
    model::{Capability, Extract, Step, TransportKind},
    parse_model, parse_source, pattern, sha256_hex,
};

fn models_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models")
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/desenvolvimento/lab-sim/fixtures")
}

/// Arquivos de autoria do catalogo, por identificador.
fn sources() -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(models_dir().join("catalog")).expect("pasta do catalogo") {
        let path = entry.expect("entrada").path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let bytes = std::fs::read(&path).expect("modelo");
        let id = parse_source(&bytes)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .id;
        assert_eq!(
            path.file_stem().and_then(|s| s.to_str()),
            Some(id.as_str()),
            "o nome do arquivo e o identificador do modelo"
        );
        out.insert(id, bytes);
    }
    out
}

fn library(sources: &BTreeMap<String, Vec<u8>>) -> HashMap<String, Model> {
    sources
        .iter()
        .map(|(id, bytes)| (id.clone(), parse_source(bytes).expect("fonte")))
        .collect()
}

fn catalog() -> BTreeMap<String, Published> {
    let sources = sources();
    let lib = library(&sources);
    sources
        .iter()
        .map(|(id, bytes)| {
            let published = compile(bytes, &|parent| lib.get(parent).cloned())
                .unwrap_or_else(|e| panic!("{id}: {e}"));
            (id.clone(), published)
        })
        .collect()
}

fn expectations() -> Value {
    let text =
        std::fs::read_to_string(models_dir().join("expectations.json")).expect("expectations");
    serde_json::from_str(&text).expect("expectations e JSON")
}

fn lf(path: &Path) -> String {
    String::from_utf8(std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
        .expect("UTF-8")
        .replace("\r\n", "\n")
}

const EXPECTED_IDS: [&str; 11] = [
    "aruba.aoscx",
    "aruba.os-switch",
    "aruba.os-switch.telnet",
    "cisco.ios",
    "cisco.ios.telnet",
    "fortinet.fortios",
    "huawei.vrp",
    "huawei.vrp.telnet",
    "juniper.junos",
    "mikrotik.routeros",
    "snmp.generic",
];

// ---- publicacao e hash ---------------------------------------------------------------------------

#[test]
fn the_catalog_has_the_seven_families_and_every_model_publishes_and_reopens() {
    let catalog = catalog();
    let ids: Vec<&str> = catalog.keys().map(String::as_str).collect();
    assert_eq!(ids, EXPECTED_IDS);
    let families: BTreeSet<&str> = catalog
        .values()
        .map(|p| p.model.identity.family.as_str())
        .collect();
    for family in [
        "cisco-ios",
        "fortigate",
        "aruba-aoscx",
        "aruba-os-switch",
        "junos",
        "routeros",
        "huawei-vrp",
        "snmp-generic",
    ] {
        assert!(families.contains(family), "familia ausente: {family}");
    }
    for (id, published) in &catalog {
        let reopened = Published::open(&published.canonical, &published.sha256)
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(reopened.model, published.model, "{id}");
        assert!(
            published.model.extends.is_empty(),
            "{id}: publicado e plano"
        );
    }
}

#[test]
fn variants_record_the_exact_hash_of_the_base_they_were_built_on() {
    let catalog = catalog();
    for (variant, parent) in [
        ("cisco.ios.telnet", "cisco.ios"),
        ("aruba.os-switch.telnet", "aruba.os-switch"),
        ("huawei.vrp.telnet", "huawei.vrp"),
    ] {
        let resolved = catalog[variant]
            .model
            .resolved
            .as_ref()
            .expect("proveniencia");
        assert_eq!(resolved.depth, 1, "{variant}");
        assert_eq!(resolved.from.len(), 1);
        assert_eq!(resolved.from[0].id, parent);
        assert_eq!(
            resolved.from[0].sha256,
            catalog[parent].sha256_hex(),
            "{variant}"
        );
    }
    for base in ["cisco.ios", "fortinet.fortios", "snmp.generic"] {
        assert!(catalog[base].model.resolved.is_none(), "{base}");
    }
}

#[test]
fn golden_hashes_of_the_published_models_are_stable() {
    let catalog = catalog();
    let mut text = String::new();
    for (id, published) in &catalog {
        text.push_str(&format!("{} {}\n", published.sha256_hex(), id));
    }
    let path = models_dir().join("catalog.sha256");
    if std::env::var("TARANTULA_UPDATE_GOLDEN").as_deref() == Ok("1") {
        std::fs::write(&path, &text).expect("grava o golden");
    }
    let committed = std::fs::read_to_string(&path)
        .expect("golden (rode com TARANTULA_UPDATE_GOLDEN=1 para cria-lo)")
        .replace("\r\n", "\n");
    assert_eq!(
        committed, text,
        "o hash de algum modelo mudou: confira a mudanca e regrave com TARANTULA_UPDATE_GOLDEN=1"
    );
}

#[test]
fn no_model_declares_compatibility_it_has_no_evidence_for() {
    for (id, published) in catalog() {
        assert!(!published.model.maturity.is_empty(), "{id}");
        for (entry, state) in &published.model.maturity {
            assert_eq!(
                serde_json::to_value(state).unwrap(),
                json!("in_development"),
                "{id}/{entry}: a maturidade validada so nasce no registro, com evidencia"
            );
        }
    }
}

// ---- fixtures -----------------------------------------------------------------------------------

#[test]
fn model_fixture_references_are_the_lab_fixtures_by_hash() {
    let expectations = expectations();
    let map: BTreeMap<String, String> =
        serde_json::from_value(expectations["fixtures"].clone()).expect("mapa de fixtures");
    for (id, published) in catalog() {
        assert!(!published.model.fixtures.is_empty(), "{id}: sem fixtures");
        for fixture in &published.model.fixtures {
            let relative = map
                .get(&fixture.id)
                .unwrap_or_else(|| panic!("{id}: fixture sem caminho: {}", fixture.id));
            let text = lf(&fixtures_dir().join(relative));
            assert_eq!(
                fixture.sha256,
                sha256_hex(text.as_bytes()),
                "{id}: a fixture {} mudou (ou o hash do modelo esta velho)",
                fixture.id
            );
        }
    }
}

#[test]
fn every_flow_with_an_expected_output_cites_a_fixture_the_model_declares() {
    let catalog = catalog();
    let expectations = expectations();
    for (model_id, flows) in expectations["flows"].as_object().expect("flows") {
        let model = &catalog[model_id.as_str()].model;
        let declared: BTreeSet<&str> = model.fixtures.iter().map(|f| f.id.as_str()).collect();
        for (flow, expected) in flows.as_object().expect("fluxos") {
            assert!(
                model.flows.contains_key(flow),
                "{model_id}: fluxo {flow} nao existe"
            );
            let fixture = expected["fixture"].as_str().expect("fixture");
            assert!(
                declared.contains(fixture),
                "{model_id}/{flow}: {fixture} nao declarada"
            );
            for fact in expected["facts"].as_object().expect("fatos").keys() {
                let declared_fact = model
                    .facts
                    .get(fact)
                    .unwrap_or_else(|| panic!("{model_id}: fato {fact} nao existe"));
                assert!(
                    declared_fact.from.starts_with(&format!("{flow}.")),
                    "{model_id}: o fato {fact} sai do fluxo {}, nao de {flow}",
                    declared_fact.from
                );
            }
        }
    }
}

// ---- fatos, redacao, normalizacao e deteccao sobre as fixtures -----------------------------------

const SYNTHETIC_PUBLIC_KEY_MARK: &str = "REDACTED-SIM-CHAVE-PUBLICA";

/// O que o motor faz com o texto de uma captura, na ordem do contrato: linhas volateis ocultadas,
/// redacoes em ordem alfabetica, por linha (`Redactor::apply`).
fn sanitized(model: &Model, normalized_text: &str) -> String {
    let volatile: Vec<Regex> = model
        .normalization
        .volatile_lines
        .iter()
        .map(|p| pattern::compile(p).expect("volatil"))
        .collect();
    let rules: Vec<(Regex, &str)> = model
        .sanitization
        .values()
        .map(|r| {
            (
                pattern::compile(&r.pattern).expect("redacao"),
                r.replacement.as_str(),
            )
        })
        .collect();
    let mut out = String::new();
    for line in normalized_text.lines() {
        if volatile.iter().any(|v| v.is_match(line)) {
            continue;
        }
        let mut line = line.to_owned();
        for (regex, replacement) in &rules {
            line = regex.replace_all(&line, *replacement).into_owned();
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

#[test]
fn facts_extracted_from_the_sanitized_fixtures_are_the_expected_ones() {
    let catalog = catalog();
    let expectations = expectations();
    let map = &expectations["fixtures"];
    let mut checked = 0;
    for (model_id, flows) in expectations["flows"].as_object().expect("flows") {
        let model = &catalog[model_id.as_str()].model;
        for (flow, expected) in flows.as_object().expect("fluxos") {
            let relative = map[expected["fixture"].as_str().unwrap()].as_str().unwrap();
            let text = sanitized(model, &lf(&fixtures_dir().join(relative)));
            for (fact, want) in expected["facts"].as_object().expect("fatos") {
                let extract = &model.facts[fact].extract;
                let got = match extract {
                    Extract::Regex {
                        pattern: source,
                        group,
                    } => {
                        let regex = pattern::compile(source).expect("fato");
                        text.lines().find_map(|line| {
                            regex
                                .captures(line)
                                .and_then(|c| c.get(usize::from(*group)))
                                .map(|m| m.as_str().trim().to_owned())
                        })
                    }
                    Extract::JsonPointer { pointer } => {
                        serde_json::from_str::<Value>(&text).ok().and_then(|v| {
                            v.pointer(pointer)
                                .and_then(|v| v.as_str().map(str::to_owned))
                        })
                    }
                    // `oid` precisa do agente SNMP: o runner de evidencia o exercita no laboratorio.
                    Extract::Oid { .. } => continue,
                };
                assert_eq!(
                    got.as_deref(),
                    want.as_str(),
                    "{model_id}/{flow}: fato {fact}"
                );
                checked += 1;
            }
        }
    }
    assert!(checked >= 30, "poucos fatos conferidos: {checked}");
}

#[test]
fn redaction_rules_remove_every_synthetic_secret_of_the_config_fixtures() {
    let catalog = catalog();
    let expectations = expectations();
    let mut configs = 0;
    for (model_id, flows) in expectations["flows"].as_object().expect("flows") {
        let model = &catalog[model_id.as_str()].model;
        for (flow, expected) in flows.as_object().expect("fluxos") {
            if model.flows[flow].capability != Capability::ConfigCollect {
                continue;
            }
            let relative = expectations["fixtures"][expected["fixture"].as_str().unwrap()]
                .as_str()
                .unwrap();
            let raw = lf(&fixtures_dir().join(relative));
            let out = sanitized(model, &raw);
            // A chave PUBLICA de autorizacao do Junos nao e segredo e nao e redigida de proposito:
            // esconde-la esconderia, num diff, a troca de quem pode entrar no equipamento.
            let leftover = out
                .lines()
                .filter(|l| l.contains("REDACTED-SIM-") && !l.contains(SYNTHETIC_PUBLIC_KEY_MARK))
                .count();
            assert_eq!(leftover, 0, "{model_id}/{flow}: segredo sintetico sobrou");
            if raw.contains("REDACTED-SIM-") && !model_id.starts_with("mikrotik") {
                assert!(
                    out.contains("<redacted>") || raw.contains(SYNTHETIC_PUBLIC_KEY_MARK),
                    "{model_id}"
                );
            }
            configs += 1;
        }
    }
    assert!(configs >= 8, "poucas configuracoes conferidas: {configs}");
}

#[test]
fn without_its_redaction_rules_a_catalog_model_would_leak_the_fixture_secret() {
    // Controle do teste acima: tirar as regras faz o segredo sintetico sobreviver.
    let catalog = catalog();
    let mut model = catalog["cisco.ios"].model.clone();
    model.sanitization.clear();
    let raw = lf(&fixtures_dir().join("cisco-ios/running-config.txt"));
    assert!(sanitized(&model, &raw).contains("REDACTED-SIM-"));
    assert!(!sanitized(&catalog["cisco.ios"].model, &raw).contains("REDACTED-SIM-"));
}

fn oid_matches_prefix(oid: &str, prefix: &str) -> bool {
    oid == prefix || oid.starts_with(&format!("{prefix}."))
}

#[test]
fn detection_recognizes_its_own_persona_and_not_the_others_by_enterprise_oid() {
    let catalog = catalog();
    let personas = [
        ("cisco.ios", "1.3.6.1.4.1.9.1.2290"),
        ("aruba.aoscx", "1.3.6.1.4.1.47196.4.1.1.3"),
        ("huawei.vrp", "1.3.6.1.4.1.2011.2.239.5"),
    ];
    for (owner, oid) in personas {
        for (id, published) in &catalog {
            let matches = published
                .model
                .detection
                .sys_object_id
                .iter()
                .any(|prefix| oid_matches_prefix(oid, prefix));
            let family_of_owner = &catalog[owner].model.identity.family;
            let expected = published.model.identity.family == *family_of_owner
                || published.model.identity.family == "snmp-generic";
            assert_eq!(matches, expected, "{id} x {oid}");
        }
    }
    // Prompt: o prompt de cada persona casa o padrao do modelo (linha inteira).
    let expectations = expectations();
    for (id, prompt) in expectations["prompts"].as_object().expect("prompts") {
        let whole = |source: &str| Regex::new(&format!(r"\A(?:{source})\z")).expect("prompt");
        let patterns = &catalog[id.as_str()].model.detection.prompt;
        assert!(
            patterns
                .iter()
                .any(|p| whole(p).is_match(prompt.as_str().unwrap())),
            "{id}: prompt {prompt} nao reconhecido"
        );
    }
}

// ---- somente leitura ----------------------------------------------------------------------------

/// Comandos de leitura permitidos, linha inteira. O que nao casa nenhum e recusado, ainda que nao
/// tenha cara de escrita: a lista de permissao e a barreira; a lista de palavras e a segunda.
const ALLOWED_COMMANDS: [&str; 8] = [
    r"show [A-Za-z0-9 _./:-]+( \| display set)?",
    r"display [A-Za-z0-9 _./:-]+",
    r"get [a-z0-9 _-]+",
    r"/export",
    r"/(system resource|interface|ip neighbor) print( terse)?",
    r"terminal length 0",
    r"enable",
    r"\{\{(username|password|enable_secret)\}\}",
];

const WRITE_WORDS: [&str; 30] = [
    "configure",
    "conf",
    "write",
    "wr",
    "copy",
    "delete",
    "erase",
    "reload",
    "reboot",
    "restart",
    "commit",
    "rollback",
    "load",
    "save",
    "format",
    "clear",
    "shutdown",
    "no",
    "request",
    "test",
    "debug",
    "upgrade",
    "install",
    "system-view",
    "reset",
    "tftp",
    "scp",
    "ftp",
    "set",
    "unset",
];

fn tokens_of(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
        .filter(|t| !t.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn check_step(allowed: &[Regex], found: &mut Vec<String>, place: &str, step: &Step) {
    let Step::Send { text, .. } = step else {
        return;
    };
    if !allowed.iter().any(|a| a.is_match(text)) {
        found.push(format!(
            "{place}: comando fora da lista de permissao: {text}"
        ));
    }
    // `| display set` (filtro de saida do Junos) e leitura; as demais palavras de escrita nao valem.
    let probe = text.replace("| display set", "");
    if tokens_of(&probe)
        .iter()
        .any(|t| WRITE_WORDS.contains(&t.as_str()))
    {
        found.push(format!("{place}: palavra de escrita: {text}"));
    }
}

/// As UNICAS acoes de escrita que o catalogo pode declarar: (modelo, acao, transporte, comandos). So existe uma, a
/// VLAN do Cisco IOS, porque so ela tem persona de escrita que a prova (`cisco-ios-write`, E3, nunca equipamento).
/// Acao nova no catalogo exige persona que a prove e uma linha aqui; o resto do catalogo continua so leitura.
const APPROVED_WRITES: [(&str, &str, TransportKind, [&str; 4]); 2] = [
    (
        "cisco.ios",
        "set_vlan",
        TransportKind::Ssh,
        ["configure terminal", "vlan {{id}}", "name {{name}}", "end"],
    ),
    (
        "cisco.ios.telnet",
        "set_vlan",
        TransportKind::Telnet,
        ["configure terminal", "vlan {{id}}", "name {{name}}", "end"],
    ),
];

/// Id de VLAN 2-4094 sem as reservadas do IOS (1 e 1002-1005), sem zero a esquerda.
const VLAN_ID_PATTERN: &str = "^(?:[2-9]|[1-9][0-9]|[1-9][0-9][0-9]|1000|1001|100[6-9]|10[1-9][0-9]|1[1-9][0-9][0-9]|[23][0-9][0-9][0-9]|40[0-8][0-9]|409[0-4])$";

/// Os `params`, as `error_patterns` e o `prompt` de `set_vlan` ficam FIXADOS (falha fechada: afrouxar o id para aceitar VLAN
/// reservada, ou tirar o `^%` das recusas, reprova o catalogo).
fn pins_set_vlan_contract(action: &tarantula_device_model::model::Action) -> bool {
    serde_json::to_value(&action.params).ok()
        == Some(json!({
            "id": {"type": "string", "pattern": VLAN_ID_PATTERN, "max_len": 4},
            "name": {"type": "string", "pattern": "^[A-Za-z0-9_-]+$", "max_len": 32},
        }))
        && action.error_patterns
            == [
                "(?m)^% Invalid input",
                "(?m)^% Incomplete command",
                "(?m)^%",
                "(?m)not allowed|[Rr]ejected",
            ]
        && action.prompt.as_deref() == Some("[A-Za-z0-9_-]+(\\([^)]*\\))?# ?$")
}

fn read_only_violations(model: &Model) -> Vec<String> {
    let allowed: Vec<Regex> = ALLOWED_COMMANDS
        .iter()
        .map(|c| Regex::new(&format!(r"\A(?:{c})\z")).expect("lista de permissao"))
        .collect();
    let mut found = Vec::new();
    for (name, action) in &model.actions {
        let approved = APPROVED_WRITES
            .iter()
            .any(|(id, approved, transport, commands)| {
                *id == model.id
                    && approved == name
                    && *transport == action.transport
                    && action.commands == *commands
                    && pins_set_vlan_contract(action)
            });
        // Aprovada nao basta: precisa ser gravavel (sem `error_patterns`/`prompt` o SERVER a bloquearia e o AGENT a
        // recusaria) e so sobre sessao de texto.
        if !approved || !action.is_writable() {
            found.push("actions".to_owned());
        }
    }
    if model.capabilities.contains(&Capability::ConfigRestore) {
        found.push("capability config.restore".to_owned());
    }
    for (i, step) in model.session_init.iter().enumerate() {
        check_step(&allowed, &mut found, &format!("session_init[{i}]"), step);
    }
    for (name, flow) in &model.flows {
        if flow.capability == Capability::ConfigRestore {
            found.push(format!("{name}: capacidade de restauracao"));
        }
        for (i, step) in flow.steps.iter().enumerate() {
            check_step(
                &allowed,
                &mut found,
                &format!("flows.{name}.steps[{i}]"),
                step,
            );
        }
    }
    found
}

#[test]
fn the_catalog_only_reads() {
    for (id, published) in catalog() {
        assert_eq!(
            read_only_violations(&published.model),
            Vec::<String>::new(),
            "{id}"
        );
        // Todo REST do catalogo e GET por contrato; os prefixos nao podem ser a raiz.
        for transport in &published.model.transports {
            if transport.kind == TransportKind::Rest {
                assert!(
                    transport.allowed_path_prefixes.iter().all(|p| p.len() > 5),
                    "{id}: prefixo REST largo demais"
                );
            }
        }
    }
}

fn cisco_value() -> Value {
    serde_json::from_slice(&sources()["cisco.ios"]).expect("json")
}

fn violations_of(value: &Value) -> Vec<String> {
    read_only_violations(&parse_model(&serde_json::to_vec(value).unwrap()).expect("modelo"))
}

#[test]
fn a_write_command_in_a_read_model_is_caught() {
    // Cada comando de escrita (ou que muda a fronteira do comando) inserido num fluxo de leitura
    // precisa ser apontado pela politica. Se alguem afrouxar a lista, este teste falha.
    for hostile in [
        "configure terminal",
        "conf t",
        "write memory",
        "copy running-config startup-config",
        "delete flash:config.text",
        "reload",
        "show version ; reload",
        "show version | tee x",
        "show version && reload",
        "set system host-name x",
        "commit",
        "/system reset-configuration",
        "system-view",
        "show run\treload",
        "erase startup-config",
        "show clear counters",
    ] {
        let mut value = cisco_value();
        value["flows"]["version"]["steps"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"op": "send", "text": hostile}));
        assert!(
            !violations_of(&value).is_empty(),
            "comando hostil aceito num modelo de leitura: {hostile:?}"
        );
    }
    // E o modelo legitimo continua limpo (controle do teste).
    assert!(violations_of(&cisco_value()).is_empty());

    let mut with_action = cisco_value();
    with_action["actions"] = json!({"set_description": {
        "transport": "ssh", "params": {"text": {"type": "boolean"}}, "commands": ["configure terminal"]
    }});
    assert!(violations_of(&with_action).contains(&"actions".to_owned()));
    // A unica escrita aprovada e a VLAN do IOS, com ESSES comandos e gravavel: um comando a mais, uma acao a mais ou sem
    // `error_patterns`/`prompt` a barram.
    let mut extra_command = cisco_value();
    extra_command["actions"]["set_vlan"]["commands"]
        .as_array_mut()
        .unwrap()
        .insert(3, json!("write memory"));
    assert!(violations_of(&extra_command).contains(&"actions".to_owned()));
    let mut extra_action = cisco_value();
    extra_action["actions"]["set_hostname"] = extra_action["actions"]["set_vlan"].clone();
    assert!(violations_of(&extra_action).contains(&"actions".to_owned()));
    let mut not_writable = cisco_value();
    not_writable["actions"]["set_vlan"]
        .as_object_mut()
        .unwrap()
        .remove("error_patterns");
    assert!(violations_of(&not_writable).contains(&"actions".to_owned()));
    // Os `params` e as recusas fixados: id largo (aceita VLAN reservada) ou sem o `^%` reprovam.
    let mut wide_id = cisco_value();
    wide_id["actions"]["set_vlan"]["params"]["id"] =
        json!({"type": "integer", "min": 1, "max": 4094});
    assert!(violations_of(&wide_id).contains(&"actions".to_owned()));
    let mut no_warning = cisco_value();
    no_warning["actions"]["set_vlan"]["error_patterns"] =
        json!(["(?m)^% Invalid input", "(?m)^% Incomplete command"]);
    assert!(violations_of(&no_warning).contains(&"actions".to_owned()));
    let mut elsewhere = serde_json::from_slice::<Value>(&sources()["fortinet.fortios"]).unwrap();
    elsewhere["actions"] = cisco_value()["actions"].clone();
    assert!(violations_of(&elsewhere).contains(&"actions".to_owned()));
    let mut with_restore = cisco_value();
    with_restore["capabilities"] = json!(["config.restore"]);
    assert!(!violations_of(&with_restore).is_empty());
}

// ---- modelos malformados e hostis derivados do catalogo --------------------------------------------

fn compile_value(value: &Value, lib: &HashMap<String, Model>) -> Result<Published, ModelError> {
    compile(&serde_json::to_vec(value).unwrap(), &|id| {
        lib.get(id).cloned()
    })
}

fn issue_codes(result: Result<Published, ModelError>) -> Vec<&'static str> {
    match result {
        Err(ModelError::Invalid(issues)) => issues.into_iter().map(|i| i.code).collect(),
        other => panic!("esperava Invalid, veio {other:?}"),
    }
}

#[test]
fn hostile_variants_of_a_catalog_model_are_refused() {
    let none = HashMap::new();
    // regex abusiva: programa compilado enorme, aninhamento acima do teto, lookaround, backreference
    for (pattern_text, code) in [
        ("((a{100}){100}){100}", "pattern_too_complex"),
        (
            "((((((((((((((((((((a))))))))))))))))))))",
            "pattern_invalid",
        ),
        ("(?=x)y", "pattern_invalid"),
        ("(a)\\1", "pattern_invalid"),
        ("a*", "pattern_matches_empty"),
    ] {
        let mut value = cisco_value();
        value["sanitization"]["enable"]["pattern"] = json!(pattern_text);
        assert!(
            issue_codes(compile_value(&value, &none)).contains(&code),
            "{pattern_text}: esperava {code}"
        );
    }
    // chave desconhecida em qualquer nivel
    let mut unknown = cisco_value();
    unknown["flows"]["version"]["steps"][0]["shell"] = json!("rm -rf /");
    assert!(matches!(
        compile_value(&unknown, &none),
        Err(ModelError::Parse(_))
    ));
    let mut unknown_top = cisco_value();
    unknown_top["evil"] = json!(1);
    assert!(matches!(
        compile_value(&unknown_top, &none),
        Err(ModelError::Parse(_))
    ));
    // maturidade validada declarada no proprio documento
    let mut validated = cisco_value();
    validated["maturity"]["ssh"] = json!("validated_simulator");
    assert!(
        issue_codes(compile_value(&validated, &none))
            .contains(&"validated_requires_registry_evidence")
    );
    // segredo sem a marca `secret`
    let mut leaky = cisco_value();
    leaky["session_init"][3]["secret"] = json!(false);
    assert!(issue_codes(compile_value(&leaky, &none)).contains(&"secret_flag_required"));
    // REST fora do prefixo permitido
    let forti: Value = serde_json::from_slice(&sources()["fortinet.fortios"]).unwrap();
    let mut outside = forti.clone();
    outside["flows"]["rest_status"]["steps"][0]["path"] = json!("/api/v2/cmdb/system/admin");
    assert!(issue_codes(compile_value(&outside, &none)).contains(&"path_outside_allowed_prefixes"));
    // caractere de controle em comando
    let mut control = cisco_value();
    control["flows"]["version"]["steps"][0]["text"] = json!("show version\nreload");
    assert!(issue_codes(compile_value(&control, &none)).contains(&"command_control_character"));
    // documento acima do teto
    let mut big = serde_json::to_vec(&cisco_value()).unwrap();
    big.extend(std::iter::repeat_n(b' ', 300 * 1024));
    assert_eq!(compile(&big, &|_| None).unwrap_err(), ModelError::TooLarge);
}

#[test]
fn inheritance_cycles_and_excess_depth_among_catalog_models_are_refused() {
    let base = cisco_value();
    let with = |id: &str, extends: &[&str]| {
        let mut v = base.clone();
        v["id"] = json!(id);
        v["extends"] = json!(extends);
        v
    };
    // ciclo a -> b -> a
    let a = with("t.a", &["t.b"]);
    let b = with("t.b", &["t.a"]);
    let lib: HashMap<String, Model> = [&a, &b]
        .iter()
        .map(|v| {
            let m = parse_source(&serde_json::to_vec(v).unwrap()).unwrap();
            (m.id.clone(), m)
        })
        .collect();
    assert!(matches!(
        compile_value(&a, &lib),
        Err(ModelError::InheritanceCycle(_))
    ));
    // cadeia t.0 -> t.1 -> ... -> t.5 (cinco geracoes acima do teto de 4)
    let mut lib = HashMap::new();
    for depth in 1..=5 {
        let extends: Vec<String> = if depth < 5 {
            vec![format!("t.{}", depth + 1)]
        } else {
            vec![]
        };
        let refs: Vec<&str> = extends.iter().map(String::as_str).collect();
        let v = with(&format!("t.{depth}"), &refs);
        let m = parse_source(&serde_json::to_vec(&v).unwrap()).unwrap();
        lib.insert(m.id.clone(), m);
    }
    let top = with("t.0", &["t.1"]);
    assert_eq!(
        compile_value(&top, &lib).unwrap_err(),
        ModelError::InheritanceTooDeep
    );
    // base ausente
    assert!(matches!(
        compile_value(&with("t.x", &["t.nao-existe"]), &HashMap::new()),
        Err(ModelError::MissingParent(_))
    ));
}

// ---- maturidade validada em simulador (07-T15a) ----------------------------------------------------
//
// `models/maturity.json` e o registro desejado do estado `validated_simulator`. Ele so pode conter
// uma entrada que o laboratorio exercitou de fato: TODOS os fluxos nao-SNMP do modelo naquela entrada
// (`<transporte>/<capacidade>`) rodaram pelo motor do AGENT contra a persona do modelo e passaram, para o
// hash ATUAL do modelo. O teste rederiva esse conjunto do relatorio de evidencia E3 e exige igualdade
// exata (nem a mais, nem a menos). Nunca e compatibilidade com equipamento (DEC-016/113).

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../")
}

fn json_file(path: &Path) -> Value {
    serde_json::from_str(&lf(path)).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn text_of(value: impl serde::Serialize) -> String {
    serde_json::to_value(value)
        .expect("valor")
        .as_str()
        .expect("texto")
        .to_string()
}

type Key = (String, String);

/// Entradas (modelo, entrada) elegiveis, com a persona que as exercitou.
fn eligible_entries(
    catalog: &BTreeMap<String, Published>,
    expectations: &Value,
    report: &Value,
) -> BTreeMap<Key, String> {
    let runs = report["execucoes"].as_array().expect("execucoes");
    let mut out = BTreeMap::new();
    for (id, published) in catalog {
        let hash = published.sha256_hex();
        let mut by_entry: BTreeMap<String, Vec<&String>> = BTreeMap::new();
        for (name, flow) in &published.model.flows {
            let transport = text_of(flow.transport);
            if transport == "snmp" {
                continue; // o motor do AGENT nao executa SNMP: nunca elegivel
            }
            let entry = format!("{transport}/{}", text_of(flow.capability));
            by_entry.entry(entry).or_default().push(name);
        }
        for (entry, names) in by_entry {
            let transport = entry.split('/').next().expect("transporte");
            let Some(persona) =
                expectations["personas"][id.as_str()][transport]["persona"].as_str()
            else {
                continue; // sem persona para o modelo neste transporte
            };
            let exercised = names.iter().all(|name| {
                let mine: Vec<&Value> = runs
                    .iter()
                    .filter(|r| {
                        r["model_id"] == id.as_str()
                            && r["model_sha256"] == hash.as_str()
                            && r["transport"] == transport
                            && r["flow"] == name.as_str()
                            && r["persona"] == persona
                            && r["executor"]
                                .as_str()
                                .is_some_and(|e| e.starts_with("motor do AGENT"))
                    })
                    .collect();
                !mine.is_empty() && mine.iter().all(|r| r["status"] == "passed")
            });
            if exercised {
                out.insert((id.clone(), entry), persona.to_string());
            }
        }
    }
    out
}

fn is_hex64(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn manifest_and_report() -> (Value, Value) {
    let manifest = json_file(&models_dir().join("maturity.json"));
    let report =
        json_file(&repo_root().join(manifest["evidence_report"].as_str().expect("relatorio")));
    (manifest, report)
}

fn keyed<'a>(rows: &'a Value, model: &str, entry: &str) -> BTreeMap<Key, &'a Value> {
    rows.as_array()
        .expect("lista")
        .iter()
        .map(|e| {
            (
                (
                    e[model].as_str().expect("modelo").to_string(),
                    e[entry].as_str().expect("entrada").to_string(),
                ),
                e,
            )
        })
        .collect()
}

#[test]
fn validated_simulator_entries_are_exactly_the_ones_the_lab_exercised() {
    let catalog = catalog();
    let (manifest, report) = manifest_and_report();

    // A evidencia em si: catalogo validado, motor sem falha de execucao, imagem a mesma do manifesto.
    assert_eq!(report["validacao_do_catalogo"]["aprovado"], true);
    assert_eq!(report["motor_do_agent"]["codigo"], 0);
    assert_eq!(report["motor_do_agent"]["falha_de_execucao"], false);
    assert!(is_hex64(&manifest["image_digest"]));
    assert_eq!(
        manifest["image_digest"],
        report["imagem"]["image_id_sha256"]
    );
    // Somente o que o registro aceita para evidencia de simulador; nunca equipamento.
    assert_eq!(manifest["state"], "validated_simulator");
    assert_eq!(manifest["kind"], "simulator");
    assert_eq!(manifest["outcome"], "passed");

    let derived = eligible_entries(&catalog, &expectations(), &report);
    let listed = keyed(&manifest["entries"], "model", "entry");
    assert_eq!(
        manifest["entries"].as_array().unwrap().len(),
        listed.len(),
        "entrada repetida no manifesto"
    );
    assert_eq!(
        listed.keys().cloned().collect::<BTreeSet<_>>(),
        derived.keys().cloned().collect::<BTreeSet<_>>(),
        "o manifesto promove (ou omite) entrada que o laboratorio nao exercitou por inteiro"
    );

    let suggested = keyed(
        &report["entradas_elegiveis_a_validated_simulator"],
        "modelo",
        "entrada",
    );
    for (key, row) in &listed {
        let (id, entry) = key;
        let published = &catalog[id];
        assert!(
            !entry.starts_with("snmp"),
            "{id}/{entry}: SNMP nunca e elegivel"
        );
        assert!(
            published.model.maturity.contains_key(entry),
            "{id}/{entry}: o modelo nao declara a entrada (o registro recusaria a evidencia)"
        );
        assert_eq!(
            row["model_sha256"],
            published.sha256_hex().as_str(),
            "{id}/{entry}: hash do modelo"
        );
        assert_eq!(
            row["persona"],
            derived[key].as_str(),
            "{id}/{entry}: persona"
        );
        assert!(is_hex64(&row["result_sha256"]), "{id}/{entry}");
        let reported = suggested
            .get(key)
            .unwrap_or_else(|| panic!("{id}/{entry}: ausente da lista do runner"));
        assert_eq!(
            row["result_sha256"], reported["result_sha256"],
            "{id}/{entry}"
        );
        assert_eq!(row["persona"], reported["persona"], "{id}/{entry}");
    }
}

/// O que o IOS responde quando RECUSA ou AVISA conta como falha (falha fechada), e o `id` nunca leva a VLAN reservada.
#[test]
fn the_cisco_set_vlan_treats_warnings_as_failures_and_never_takes_a_reserved_vlan() {
    let catalog = catalog();
    for id in ["cisco.ios", "cisco.ios.telnet"] {
        let action = &catalog[id].model.actions["set_vlan"];
        let refused = |text: &str| {
            action
                .error_patterns
                .iter()
                .any(|p| pattern::compile(p).expect("padrao").is_match(text))
        };
        for text in [
            "%Default VLAN 1 may not have its name changed.\n",
            "VTP VLAN configuration not allowed when device is in CLIENT mode.\n",
            "% Invalid input detected at '^' marker.\n",
            "Request rejected\n",
        ] {
            assert!(refused(text), "{id}: nao recusou {text:?}");
        }
        assert!(
            !refused("SIM-IOS-W01(config-vlan)# "),
            "{id}: eco de prompt"
        );
        let id_param = &action.params["id"];
        for bad in [
            "0", "1", "1002", "1003", "1004", "1005", "4095", "01", "-5", "10 0", "100\n",
        ] {
            assert!(!id_param.accepts(bad), "{id}: aceitou {bad:?}");
        }
        for good in [
            "2", "99", "100", "1001", "1006", "2999", "3001", "4089", "4094",
        ] {
            assert!(id_param.accepts(good), "{id}: recusou {good:?}");
        }
    }
}

#[test]
fn an_entry_with_a_flow_the_lab_did_not_pass_is_not_eligible() {
    let catalog = catalog();
    let expectations = expectations();
    let (_, report) = manifest_and_report();
    let key = |m: &str, e: &str| (m.to_string(), e.to_string());

    // Controles do relatorio real: o fluxo `chassis` do Junos nao tem persona, logo `ssh/facts.collect`
    // (version + chassis) fica de fora; interfaces do ArubaOS-Switch nao rodou; SNMP e REST do
    // RouterOS (sem persona) tambem nao entram.
    let base = eligible_entries(&catalog, &expectations, &report);
    assert!(base.contains_key(&key("juniper.junos", "ssh/config.collect")));
    assert!(!base.contains_key(&key("juniper.junos", "ssh/facts.collect")));
    assert!(!base.contains_key(&key("aruba.os-switch", "ssh/interfaces.collect")));
    assert!(!base.keys().any(|(_, e)| e.starts_with("snmp")));
    assert!(
        !base
            .keys()
            .any(|(m, e)| m == "mikrotik.routeros" && e.starts_with("rest"))
    );

    // Um fluxo que falhou, persona trocada, hash de modelo diferente ou executor que nao e o motor
    // derrubam a entrada (com o controle positivo irmao acima).
    let target = key("cisco.ios", "ssh/config.collect");
    assert!(base.contains_key(&target));
    let changed = |what: &dyn Fn(&mut Value)| {
        let mut other = report.clone();
        for run in other["execucoes"].as_array_mut().unwrap() {
            if run["model_id"] == "cisco.ios" && run["flow"] == "running_config" {
                what(run);
            }
        }
        eligible_entries(&catalog, &expectations, &other)
    };
    assert!(!changed(&|r| r["status"] = json!("failed")).contains_key(&target));
    assert!(!changed(&|r| r["persona"] = json!("telnet-cisco-ios")).contains_key(&target));
    assert!(!changed(&|r| r["model_sha256"] = json!("0".repeat(64))).contains_key(&target));
    assert!(
        !changed(&|r| r["executor"] = json!("cliente Net-SNMP do laboratorio"))
            .contains_key(&target)
    );
}
