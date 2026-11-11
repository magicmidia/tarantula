//! Provas do nucleo: cada tipo de regra com controle positivo, dado ausente nunca e conformidade,
//! tempo injetado dos dois lados do instante, determinismo e permutacao, orcamento e evidencia.

use serde_json::{Value, json};

use super::*;
use crate::policy;

const NOW: i64 = 1_800_000_000;
const VERSION: [u8; 16] = [7; 16];
/// A ultima coleta bem-sucedida dos testes (os fatos dos testes vieram nela).
const COLLECTED: i64 = NOW - 10;

fn compiled(rules: Value, max_age: Option<u32>) -> Compiled {
    let mut document = json!({
        "schema": "tarantula.policy/v1", "name": "P", "scope": {"all": true}, "mode": "alert",
        "frequency_seconds": 3600, "default_severity": "medium", "rules": rules
    });
    if let Some(age) = max_age {
        document["max_data_age_seconds"] = json!(age);
    }
    let parsed = policy::parse(document.to_string().as_bytes()).expect("a valid policy");
    Compiled::new(parsed.policy, parsed.sha256)
}

fn config(text: &str) -> ConfigInput<'_> {
    ConfigInput::Present(Config {
        version_id: &VERSION,
        text,
        observed_at: NOW - 60,
        received_at: Some(NOW - 60),
        last_attempt_failed: false,
    })
}

fn no_secret(_: &str) -> bool {
    false
}

fn run(
    compiled: &Compiled,
    config: ConfigInput<'_>,
    facts: &[Fact],
    exceptions: &[Exception],
) -> Vec<RuleResult> {
    run_at(compiled, config, facts, exceptions, NOW)
}

fn run_at(
    compiled: &Compiled,
    config: ConfigInput<'_>,
    facts: &[Fact],
    exceptions: &[Exception],
    at: i64,
) -> Vec<RuleResult> {
    let input = AssetInput {
        organization_id: "org",
        asset_id: "asset",
        policy_id: "policy",
        revision: 1,
        config,
        collection: Some(Collection {
            observed_at: COLLECTED,
            received_at: None,
        }),
        facts,
        exceptions,
    };
    evaluate(compiled, &input, at, &no_secret)
}

fn one(rule: Value, text: &str) -> RuleResult {
    let mut results = run(&compiled(json!([rule]), None), config(text), &[], &[]);
    assert_eq!(results.len(), 1);
    results.remove(0)
}

fn fact(name: &str, value: Value, observed_at: i64) -> Fact {
    Fact {
        name: name.to_owned(),
        value,
        observed_at,
        received_at: None,
    }
}

fn lines_rule(kind: &str, texts: &[(&str, &str)]) -> Value {
    json!({"id": "r", "title": "t", "kind": kind,
        "lines": texts.iter().map(|(t, m)| json!({"text": t, "match": m})).collect::<Vec<_>>()})
}

#[test]
fn lines_present_and_absent_have_both_outcomes() {
    let text = "hostname sw1\nntp server 192.0.2.1\n";
    let present = lines_rule("lines_present", &[("ntp server 192.0.2.1", "exact")]);
    assert_eq!(one(present, text).outcome, Outcome::Compliant);
    let missing = lines_rule(
        "lines_present",
        &[
            ("ntp server 192.0.2.1", "exact"),
            ("ntp server 192.0.2.9", "exact"),
        ],
    );
    let result = one(missing, text);
    assert_eq!(result.outcome, Outcome::Violation);
    assert_eq!(result.explanation.code, "line_missing");
    assert_eq!(result.explanation.params["indexes"], json!([1]));
    let absent = lines_rule("lines_absent", &[("^snmp-server community", "regex")]);
    assert_eq!(one(absent.clone(), text).outcome, Outcome::Compliant);
    let result = one(absent, "a\nsnmp-server community public\nb\n");
    assert_eq!(result.outcome, Outcome::Violation);
    assert_eq!(
        result.evidence.lines,
        vec![(2, "snmp-server community public".to_owned())]
    );
}

#[test]
fn exact_compares_the_whole_line_without_the_edge_spaces() {
    let rule = lines_rule("lines_present", &[("no ip http server", "exact")]);
    assert_eq!(
        one(rule.clone(), "  no ip http server  \n").outcome,
        Outcome::Compliant
    );
    assert_eq!(
        one(rule, "no ip http server enable\n").outcome,
        Outcome::Violation
    );
}

#[test]
fn count_checks_each_limit() {
    let text = "ntp a\nx\nntp b\nntp c\n";
    let rule = |min: Option<u32>, max: Option<u32>| {
        let mut rule = json!({"id": "r", "title": "t", "kind": "count", "pattern": "^ntp "});
        if let Some(min) = min {
            rule["min"] = json!(min);
        }
        if let Some(max) = max {
            rule["max"] = json!(max);
        }
        rule
    };
    assert_eq!(
        one(rule(Some(3), Some(3)), text).outcome,
        Outcome::Compliant
    );
    let low = one(rule(Some(4), None), text);
    assert_eq!(
        (low.outcome, low.explanation.code),
        (Outcome::Violation, "count_out_of_range")
    );
    assert_eq!(low.explanation.params["found"], json!(3));
    assert_eq!(one(rule(None, Some(2)), text).outcome, Outcome::Violation);
    assert_eq!(one(rule(None, Some(3)), text).outcome, Outcome::Compliant);
}

#[test]
fn blocks_by_indent_and_by_delimiter() {
    let text = "interface Gi1\n shutdown\n description up\ninterface Gi2\n no shutdown\n!\n";
    let present = |contains: &str, forbids: &str| {
        json!({"id": "r", "title": "t", "kind": "block_present", "open": "^interface Gi2$",
            "extent": {"by": "indent"},
            "contains": [{"text": contains, "match": "exact"}],
            "forbids": [{"text": forbids, "match": "exact"}]})
    };
    assert_eq!(
        one(present("no shutdown", "shutdown"), text).outcome,
        Outcome::Compliant
    );
    // Gi2 nao contem `description up` e a de Gi1 nao abre o bloco pedido.
    let missing = one(present("description up", "shutdown"), text);
    assert_eq!(missing.explanation.code, "block_line_missing");
    let none = json!({"id": "r", "title": "t", "kind": "block_present", "open": "^interface Gi9$", "extent": {"by": "indent"}});
    assert_eq!(one(none, text).explanation.code, "block_missing");
    // Delimitador: o bloco vai ate a linha `!` (excluida).
    let delimited = |forbid: &str| {
        json!({"id": "r", "title": "t", "kind": "block_present", "open": "^interface Gi1$",
            "extent": {"by": "delimiter", "close": "^interface"},
            "forbids": [{"text": forbid, "match": "exact"}]})
    };
    assert_eq!(
        one(delimited("no shutdown"), text).outcome,
        Outcome::Compliant
    );
    let forbidden = one(delimited("shutdown"), text);
    assert_eq!(forbidden.explanation.code, "block_line_forbidden");
    assert_eq!(forbidden.evidence.lines, vec![(2, " shutdown".to_owned())]);
    let unterminated = json!({"id": "r", "title": "t", "kind": "block_present", "open": "^interface Gi2$",
        "extent": {"by": "delimiter", "close": "^never$"}});
    let result = one(unterminated, text);
    assert_eq!(
        (result.outcome, result.reason),
        (Outcome::Error, Some("block_unterminated"))
    );
    let absent = |open: &str| json!({"id": "r", "title": "t", "kind": "block_absent", "open": open, "extent": {"by": "indent"}});
    assert_eq!(
        one(absent("^interface Gi9$"), text).outcome,
        Outcome::Compliant
    );
    let present_block = one(absent("^interface Gi1$"), text);
    assert_eq!(present_block.outcome, Outcome::Violation);
    assert_eq!(
        present_block.evidence.lines,
        vec![(1, "interface Gi1".to_owned())]
    );
}

#[test]
fn every_fact_operator_has_both_outcomes_and_a_wrong_type_is_an_error() {
    let facts = [
        fact("fw", json!("15.2"), NOW - 10),
        fact("n", json!(5), NOW - 10),
        fact("up", json!(true), NOW - 10),
        fact("nothing", json!(null), NOW - 10),
    ];
    let check = |rule: Value| {
        let rule = json!({"id": "r", "title": "t", "kind": "fact", "fact": rule["f"], "op": rule["op"], "value": rule["v"]});
        let mut rule = rule;
        if rule["value"].is_null() {
            rule.as_object_mut().expect("object").remove("value");
        }
        run(
            &compiled(json!([rule]), None),
            ConfigInput::Missing,
            &facts,
            &[],
        )
        .remove(0)
    };
    let cases = [
        (
            json!({"f": "fw", "op": "equals", "v": "15.2"}),
            Outcome::Compliant,
        ),
        (
            json!({"f": "fw", "op": "equals", "v": "15.3"}),
            Outcome::Violation,
        ),
        (
            json!({"f": "fw", "op": "not_equals", "v": "15.3"}),
            Outcome::Compliant,
        ),
        (
            json!({"f": "fw", "op": "in", "v": ["15.1", "15.2"]}),
            Outcome::Compliant,
        ),
        (
            json!({"f": "fw", "op": "in", "v": ["15.1"]}),
            Outcome::Violation,
        ),
        (
            json!({"f": "fw", "op": "matches", "v": "^15\\."}),
            Outcome::Compliant,
        ),
        (
            json!({"f": "fw", "op": "matches", "v": "^16\\."}),
            Outcome::Violation,
        ),
        (json!({"f": "n", "op": "gte", "v": 5}), Outcome::Compliant),
        (json!({"f": "n", "op": "gte", "v": 6}), Outcome::Violation),
        (json!({"f": "n", "op": "lte", "v": 5}), Outcome::Compliant),
        (json!({"f": "n", "op": "lte", "v": 4}), Outcome::Violation),
        (
            json!({"f": "up", "op": "equals", "v": true}),
            Outcome::Compliant,
        ),
        (
            json!({"f": "up", "op": "equals", "v": false}),
            Outcome::Violation,
        ),
        // `present`/`absent` olham a CHAVE na ultima coleta (ver `present_and_absent_judge_the_key_...`).
        (json!({"f": "fw", "op": "present"}), Outcome::Compliant),
        (json!({"f": "nothing", "op": "present"}), Outcome::Compliant),
        (json!({"f": "nothing", "op": "absent"}), Outcome::Violation),
        (json!({"f": "fw", "op": "absent"}), Outcome::Violation),
        (json!({"f": "ghost", "op": "present"}), Outcome::Violation),
        // Tipo inesperado: erro, nunca violacao.
        (json!({"f": "n", "op": "equals", "v": "5"}), Outcome::Error),
        (json!({"f": "fw", "op": "gte", "v": 1}), Outcome::Error),
        (json!({"f": "n", "op": "matches", "v": "5"}), Outcome::Error),
        // Fato que nunca foi coletado: dado insuficiente para quem le o valor.
        (
            json!({"f": "ghost", "op": "equals", "v": "x"}),
            Outcome::InsufficientData,
        ),
        // ... mas a chave que nao veio na ultima coleta fresca esta, de fato, ausente.
        (json!({"f": "ghost", "op": "absent"}), Outcome::Compliant),
    ];
    for (rule, expected) in cases {
        let result = check(rule.clone());
        assert_eq!(result.outcome, expected, "{rule}: {:?}", result.explanation);
    }
}

#[test]
fn missing_data_is_never_compliance() {
    let rule = lines_rule("lines_absent", &[("telnet", "exact")]);
    let rules = compiled(json!([rule]), None);
    let missing = run(&rules, ConfigInput::Missing, &[], &[]).remove(0);
    assert_eq!(
        (missing.outcome, missing.reason),
        (Outcome::InsufficientData, Some("no_version"))
    );
    // O controle positivo: com a configuracao a mesma regra e conforme.
    assert_eq!(
        run(&rules, config("hostname a\n"), &[], &[])
            .remove(0)
            .outcome,
        Outcome::Compliant
    );
    let unreadable = run(
        &rules,
        ConfigInput::Unreadable {
            version_id: &VERSION,
        },
        &[],
        &[],
    )
    .remove(0);
    assert_eq!(
        (unreadable.outcome, unreadable.reason),
        (Outcome::Error, Some("version_unreadable"))
    );
}

#[test]
fn the_age_of_the_data_is_judged_by_the_collection_not_by_the_version() {
    let rules = compiled(
        json!([lines_rule("lines_absent", &[("telnet", "exact")])]),
        Some(3_600),
    );
    let text = "hostname a\n";
    let at = |observed: i64, received: Option<i64>, failed: bool, now: i64| {
        let config = ConfigInput::Present(Config {
            version_id: &VERSION,
            text,
            observed_at: observed,
            received_at: received,
            last_attempt_failed: failed,
        });
        run_at(&rules, config, &[], &[], now).remove(0)
    };
    // Uma coleta de ha 3 600 s ainda vale; ha 3 601 s, nao (a versao pode ser de meses atras: so a
    // coleta conta).
    assert_eq!(
        at(NOW - 3_600, None, false, NOW).outcome,
        Outcome::Compliant
    );
    let stale = at(NOW - 3_601, None, false, NOW);
    assert_eq!(
        (stale.outcome, stale.reason),
        (Outcome::InsufficientData, Some("stale"))
    );
    let failed = at(NOW - 3_601, None, true, NOW);
    assert_eq!(failed.reason, Some("collection_failed"));
    // Relogio adiantado do AGENT: o recebimento antigo vence o observado "novo".
    let skewed = at(NOW + 3_600, Some(NOW - 7_200), false, NOW);
    assert_eq!(skewed.outcome, Outcome::InsufficientData);
    // Sem recebimento, um observado do futuro nao rejuvenesce alem da propria avaliacao.
    assert_eq!(
        at(NOW + 86_400, None, false, NOW).outcome,
        Outcome::Compliant
    );
    assert_eq!(
        at(NOW + 86_400, None, false, NOW + 3_601 + 86_400).outcome,
        Outcome::InsufficientData
    );
}

#[test]
fn a_stale_fact_is_insufficient_and_a_fresh_one_decides() {
    let rules = compiled(
        json!([{"id": "r", "title": "t", "kind": "fact", "fact": "fw", "op": "equals", "value": "1"}]),
        Some(60),
    );
    let at = |observed: i64| {
        run(
            &rules,
            ConfigInput::Missing,
            &[fact("fw", json!("1"), observed)],
            &[],
        )
        .remove(0)
    };
    assert_eq!(at(NOW - 60).outcome, Outcome::Compliant);
    assert_eq!(at(NOW - 61).reason, Some("stale"));
}

#[test]
fn an_exception_exempts_until_its_instant_and_never_becomes_compliance() {
    let rules = compiled(
        json!([lines_rule("lines_absent", &[("telnet", "exact")])]),
        None,
    );
    let text = "telnet\n";
    let exception = |valid_until: i64, rule: Option<&str>| Exception {
        id: "e1".to_owned(),
        rule_id: rule.map(str::to_owned),
        valid_until,
    };
    let result = |exceptions: &[Exception], at: i64| {
        run_at(&rules, config(text), &[], exceptions, at).remove(0)
    };
    // Sem excecao: violacao (controle positivo).
    assert_eq!(result(&[], NOW).outcome, Outcome::Violation);
    let valid = result(&[exception(NOW + 1, None)], NOW);
    assert_eq!(
        (valid.outcome, valid.reason),
        (Outcome::NotApplicable, Some("excepted"))
    );
    assert_eq!(valid.explanation.params["exception_id"], json!("e1"));
    // No instante exato e depois, a excecao venceu; antes, vale.
    assert_eq!(
        result(&[exception(NOW, None)], NOW).outcome,
        Outcome::Violation
    );
    assert_eq!(
        result(&[exception(NOW, None)], NOW - 1).outcome,
        Outcome::NotApplicable
    );
    assert_eq!(
        result(&[exception(NOW - 100, Some("r"))], NOW).outcome,
        Outcome::Violation
    );
    // Excecao de uma regra que nao existe na revisao: ignorada.
    assert_eq!(
        result(&[exception(NOW + 100, Some("gone"))], NOW).outcome,
        Outcome::Violation
    );
    assert_eq!(
        result(&[exception(NOW + 100, Some("r"))], NOW).outcome,
        Outcome::NotApplicable
    );
}

#[test]
fn when_decides_applicability_and_an_undecidable_when_is_not_compliance() {
    let rule = json!({"id": "r", "title": "t", "kind": "lines_present",
        "lines": [{"text": "x", "match": "exact"}],
        "when": [{"fact": "role", "op": "equals", "value": "core"}]});
    let rules = compiled(json!([rule]), None);
    let facts = |role: &str| vec![fact("role", json!(role), NOW - 5)];
    let core = run(&rules, config("x\n"), &facts("core"), &[]).remove(0);
    assert_eq!(core.outcome, Outcome::Compliant);
    let edge = run(&rules, config("y\n"), &facts("edge"), &[]).remove(0);
    assert_eq!(
        (edge.outcome, edge.reason),
        (Outcome::NotApplicable, Some("when_false"))
    );
    let unknown = run(&rules, config("x\n"), &[], &[]).remove(0);
    assert_eq!(
        (unknown.outcome, unknown.reason),
        (Outcome::InsufficientData, Some("fact_missing"))
    );
}

#[test]
fn the_same_input_gives_the_same_bytes_whatever_the_order_of_the_rules() {
    let rule = |id: &str, text: &str| {
        lines_rule("lines_present", &[(text, "exact")])
            .as_object()
            .cloned()
            .map(|mut map| {
                map.insert("id".to_owned(), json!(id));
                Value::Object(map)
            })
            .expect("object")
    };
    let forward = compiled(
        json!([rule("a", "x"), rule("b", "y"), rule("c", "z")]),
        None,
    );
    let backward = compiled(
        json!([rule("c", "z"), rule("b", "y"), rule("a", "x")]),
        None,
    );
    let text = "x\nz\n";
    let first = run(&forward, config(text), &[], &[]);
    assert_eq!(first, run(&forward, config(text), &[], &[]));
    assert_eq!(first, run(&backward, config(text), &[], &[]));
    assert_eq!(
        first.iter().map(|r| r.rule_id.as_str()).collect::<Vec<_>>(),
        ["a", "b", "c"]
    );
    // O instante nao entra na impressao digital; a revisao e a versao entram.
    let later = run_at(&forward, config(text), &[], &[], NOW + 5);
    assert_eq!(first[0].fingerprint, later[0].fingerprint);
    let input = |revision: i64, version: &'static [u8]| AssetInput {
        organization_id: "org",
        asset_id: "asset",
        policy_id: "policy",
        revision,
        config: ConfigInput::Present(Config {
            version_id: version,
            text,
            observed_at: NOW - 60,
            received_at: None,
            last_attempt_failed: false,
        }),
        collection: None,
        facts: &[],
        exceptions: &[],
    };
    let base = evaluate(&forward, &input(1, &[7; 16]), NOW, &no_secret);
    let other_revision = evaluate(&forward, &input(2, &[7; 16]), NOW, &no_secret);
    let other_version = evaluate(&forward, &input(1, &[8; 16]), NOW, &no_secret);
    assert_ne!(base[0].fingerprint, other_revision[0].fingerprint);
    assert_ne!(base[0].fingerprint, other_version[0].fingerprint);
    // Outcome diferente com a mesma versao: outra impressao digital (a de `b` e `violation`).
    assert_ne!(base[0].fingerprint, base[1].fingerprint);
}

#[test]
fn a_fact_rule_ignores_the_configuration_version_and_follows_the_fact() {
    let rules = compiled(
        json!([{"id": "r", "title": "t", "kind": "fact", "fact": "fw", "op": "equals", "value": "1"}]),
        None,
    );
    let facts = [fact("fw", json!("1"), NOW - 10)];
    let with_config = run(&rules, config("a\n"), &facts, &[]);
    let without = run(&rules, ConfigInput::Missing, &facts, &[]);
    assert_eq!(with_config[0].fingerprint, without[0].fingerprint);
    // A fact collected AGAIN with the same value (a newer `observed_at`) is not a change: the fingerprint
    // follows the VALUE, and a collection every hour must not write a change every hour.
    let newer = [fact("fw", json!("1"), NOW - 5)];
    assert_eq!(
        with_config[0].fingerprint,
        run(&rules, ConfigInput::Missing, &newer, &[])[0].fingerprint
    );
    // The control: the rule reads the value, so another value that still satisfies the rule is another
    // fingerprint (the `in` operator accepts both).
    let rules = compiled(
        json!([{"id": "r", "title": "t", "kind": "fact", "fact": "fw", "op": "in", "value": ["1", "2"]}]),
        None,
    );
    let one = run(&rules, ConfigInput::Missing, &facts, &[]);
    let two = run(
        &rules,
        ConfigInput::Missing,
        &[fact("fw", json!("2"), NOW - 10)],
        &[],
    );
    assert_eq!(
        (one[0].outcome, two[0].outcome),
        (Outcome::Compliant, Outcome::Compliant)
    );
    assert_ne!(one[0].fingerprint, two[0].fingerprint);
    // `present` looks at the key only: a new value of a present key is no change for it.
    let present = compiled(
        json!([{"id": "r", "title": "t", "kind": "fact", "fact": "fw", "op": "present"}]),
        None,
    );
    let first = run(&present, ConfigInput::Missing, &facts, &[]);
    let other_value = run(
        &present,
        ConfigInput::Missing,
        &[fact("fw", json!("9"), NOW - 10)],
        &[],
    );
    assert_eq!(first[0].fingerprint, other_value[0].fingerprint);
}

#[test]
fn present_and_absent_judge_the_key_in_the_last_fresh_collection() {
    let rule = |op: &str| json!({"id": "r", "title": "t", "kind": "fact", "fact": "fw", "op": op});
    let judge = |op: &str, collection: Option<Collection>, facts: &[Fact], at: i64| {
        let rules = compiled(json!([rule(op)]), Some(3_600));
        let input = AssetInput {
            organization_id: "org",
            asset_id: "asset",
            policy_id: "policy",
            revision: 1,
            config: ConfigInput::Missing,
            collection,
            facts,
            exceptions: &[],
        };
        let mut results = evaluate(&rules, &input, at, &no_secret);
        let result = results.remove(0);
        (result.outcome, result.reason)
    };
    let collected = |at: i64| {
        Some(Collection {
            observed_at: at,
            received_at: None,
        })
    };
    let came = [fact("fw", json!("15.2"), NOW - 60)];
    // The key came in the last collection: present; and `absent` is the violation.
    assert_eq!(
        judge("present", collected(NOW - 60), &came, NOW),
        (Outcome::Compliant, None)
    );
    assert_eq!(
        judge("absent", collected(NOW - 60), &came, NOW).0,
        Outcome::Violation
    );
    // A fresh collection that did NOT bring the key (the fact is the value of an older collection, or
    // never existed): the key is absent; this is a decision, not a lack of data.
    assert_eq!(
        judge("absent", collected(NOW - 30), &came, NOW),
        (Outcome::Compliant, None)
    );
    assert_eq!(
        judge("present", collected(NOW - 30), &came, NOW).0,
        Outcome::Violation
    );
    assert_eq!(
        judge("absent", collected(NOW - 30), &[], NOW).0,
        Outcome::Compliant
    );
    // No collection, or an old one: nothing is known (never `compliant`, even for `absent`).
    for op in ["present", "absent"] {
        assert_eq!(
            judge(op, None, &came, NOW),
            (Outcome::InsufficientData, Some("fact_missing")),
            "{op}"
        );
        assert_eq!(
            judge(op, collected(NOW - 3_601), &came, NOW),
            (Outcome::InsufficientData, Some("stale")),
            "{op}"
        );
    }
    // The control of the age: exactly at the ceiling it still decides.
    assert_eq!(
        judge("absent", collected(NOW - 3_600), &[], NOW).0,
        Outcome::Compliant
    );
    // A key whose value is JSON `null` is present (the key came).
    assert_eq!(
        judge(
            "present",
            collected(NOW - 60),
            &[fact("fw", json!(null), NOW - 60)],
            NOW
        )
        .0,
        Outcome::Compliant
    );
}

#[test]
fn block_present_needs_every_block_that_opens_unless_any_is_chosen() {
    // `vty 0 4` carries telnet; `vty 5 15` is clean: the clean one must not hide the dirty one.
    let text = "line vty 0 4\n transport input telnet\nline vty 5 15\n transport input ssh\n";
    let rule = |quantifier: Option<&str>| {
        let mut rule = json!({"id": "r", "title": "t", "kind": "block_present", "open": "^line vty",
            "extent": {"by": "indent"},
            "forbids": [{"text": "transport input telnet", "match": "exact"}]});
        if let Some(quantifier) = quantifier {
            rule["quantifier"] = json!(quantifier);
        }
        rule
    };
    let default = one(rule(None), text);
    assert_eq!(default.outcome, Outcome::Violation);
    assert_eq!(default.explanation.code, "block_line_forbidden");
    assert_eq!(default.explanation.params["block_line_no"], json!(1));
    assert_eq!(
        default.evidence.lines,
        vec![(2, " transport input telnet".to_owned())]
    );
    assert_eq!(one(rule(Some("all")), text).outcome, Outcome::Violation);
    // The old behaviour is the explicit choice.
    assert_eq!(one(rule(Some("any")), text).outcome, Outcome::Compliant);
    // The controls: every block clean passes under both; the DIRTY block last is found too; no block
    // at all is `block_missing` under both.
    let clean = "line vty 0 4\n transport input ssh\nline vty 5 15\n transport input ssh\n";
    assert_eq!(one(rule(None), clean).outcome, Outcome::Compliant);
    assert_eq!(one(rule(Some("any")), clean).outcome, Outcome::Compliant);
    let dirty_last = "line vty 0 4\n transport input ssh\nline vty 5 15\n transport input telnet\n";
    let found = one(rule(None), dirty_last);
    assert_eq!(found.outcome, Outcome::Violation);
    assert_eq!(found.explanation.params["block_line_no"], json!(3));
    for quantifier in [None, Some("any")] {
        assert_eq!(
            one(rule(quantifier), "hostname a\n").explanation.code,
            "block_missing"
        );
    }
    // `contains` follows the same rule: one block without the wanted line fails `all`.
    let wanting = |quantifier: Option<&str>| {
        let mut rule = rule(quantifier);
        rule.as_object_mut().expect("object").remove("forbids");
        rule["contains"] = json!([{"text": "transport input ssh", "match": "exact"}]);
        rule
    };
    assert_eq!(one(wanting(None), text).outcome, Outcome::Violation);
    assert_eq!(one(wanting(Some("any")), text).outcome, Outcome::Compliant);
}

#[test]
fn an_empty_configuration_is_no_proof_of_absence() {
    let absent = lines_rule("lines_absent", &[("telnet", "exact")]);
    let block_absent = json!({"id": "r", "title": "t", "kind": "block_absent", "open": "^line vty", "extent": {"by": "indent"}});
    let count_max = json!({"id": "r", "title": "t", "kind": "count", "pattern": "^ntp ", "max": 2});
    let count_min = json!({"id": "r", "title": "t", "kind": "count", "pattern": "^ntp ", "min": 1});
    let present = lines_rule("lines_present", &[("ntp server 1", "exact")]);
    for blank in ["", "\n\n", "  \n\t\n"] {
        for rule in [&absent, &block_absent, &count_max] {
            let result = one(rule.clone(), blank);
            assert_eq!(
                (result.outcome, result.reason),
                (Outcome::InsufficientData, Some("empty_configuration")),
                "{rule}"
            );
        }
        // What does not pass for lack of lines is judged as before.
        assert_eq!(one(count_min.clone(), blank).outcome, Outcome::Violation);
        assert_eq!(one(present.clone(), blank).outcome, Outcome::Violation);
    }
    // The controls: with content the very same rules decide.
    let content = "hostname a\n";
    for rule in [&absent, &block_absent, &count_max] {
        assert_eq!(
            one(rule.clone(), content).outcome,
            Outcome::Compliant,
            "{rule}"
        );
    }
}

#[test]
fn the_evidence_fits_the_check_of_the_database_whatever_the_escaping() {
    // The text the database measures is the jsonb printed form: compact JSON + a space after `:` and `,`.
    let sample = json!({"a": 1, "b": [1, 2, null], "c": "\"x\\\n", "d": {}, "e": []});
    assert_eq!(
        jsonb_text_len(&sample),
        r#"{"a": 1, "b": [1, 2, null], "c": "\"x\\\n", "d": {}, "e": []}"#.len()
    );
    // 20 lines of 256 characters, all of them escaped (`"`, `\`, a control): each costs 2 bytes per
    // character in the JSON, which is what the old count (the raw length + 24) did not see.
    for hostile in ['"', '\\', '\u{1}'] {
        let line = format!("leak {}", hostile.to_string().repeat(300));
        let rules = compiled(
            json!([lines_rule("lines_absent", &[("^leak ", "regex")])]),
            None,
        );
        let text = format!("{line}\n").repeat(30);
        let result = run(&rules, config(&text), &[], &[]).remove(0);
        let size = jsonb_text_len(&result.evidence_json());
        assert!(size <= MAX_EVIDENCE_BYTES, "{hostile:?}: {size} bytes");
        assert!(size <= 4096);
        // It is visible, not silent, and what is kept is a prefix of the matching lines.
        assert!(!result.evidence.lines.is_empty());
        assert!(result.evidence.omitted > 0);
        assert_eq!(result.evidence.lines.len() + result.evidence.omitted, 30);
        assert_eq!(
            result
                .evidence
                .lines
                .iter()
                .map(|l| l.0)
                .collect::<Vec<_>>(),
            (1..=result.evidence.lines.len()).collect::<Vec<_>>()
        );
    }
}

#[test]
fn a_pair_the_server_cannot_evaluate_is_recorded_as_error_for_every_rule() {
    let rules = compiled(
        json!([lines_rule("lines_absent", &[("telnet", "exact")]), {"id": "a", "title": "t", "kind": "fact", "fact": "fw", "op": "present"}]),
        None,
    );
    let input = AssetInput {
        organization_id: "org",
        asset_id: "asset",
        policy_id: "policy",
        revision: 3,
        config: ConfigInput::Missing,
        collection: None,
        facts: &[],
        exceptions: &[],
    };
    let results = evaluate_failed(&rules, &input, "database");
    assert_eq!(
        results
            .iter()
            .map(|r| (r.rule_id.as_str(), r.outcome, r.reason))
            .collect::<Vec<_>>(),
        [
            ("a", Outcome::Error, Some("database")),
            ("r", Outcome::Error, Some("database"))
        ]
    );
    // It is a result like any other: a fingerprint that differs from the honest one.
    let honest = evaluate(&rules, &input, NOW, &no_secret);
    assert_ne!(results[1].fingerprint, honest[1].fingerprint);
}

#[test]
fn the_work_budget_is_counted_by_the_engine_and_never_by_a_clock() {
    let rule =
        |id: &str| json!({"id": id, "title": "t", "kind": "count", "pattern": "^a", "min": 1});
    let text = "a\n".repeat(10);
    let small = Limits {
        max_work_units: 25,
        ..Limits::default()
    };
    let eval = |rules: Value| {
        let compiled = compiled(rules, None);
        let input = AssetInput {
            organization_id: "org",
            asset_id: "asset",
            policy_id: "policy",
            revision: 1,
            config: config(&text),
            collection: None,
            facts: &[],
            exceptions: &[],
        };
        evaluate_with(&compiled, &input, NOW, &small, &no_secret)
    };
    // 10 linhas por regra: as duas primeiras cabem (20), a terceira estoura (25).
    let results = eval(json!([rule("a"), rule("b"), rule("c"), rule("d")]));
    let outcomes: Vec<_> = results.iter().map(|r| (r.outcome, r.reason)).collect();
    assert_eq!(
        outcomes,
        [
            (Outcome::Compliant, None),
            (Outcome::Compliant, None),
            (Outcome::Error, Some("work_budget_exceeded")),
            (Outcome::Error, Some("work_budget_exceeded")),
        ]
    );
    // Mesma saida em outra execucao e com a ordem do documento trocada.
    assert_eq!(
        results,
        eval(json!([rule("a"), rule("b"), rule("c"), rule("d")]))
    );
    assert_eq!(
        results,
        eval(json!([rule("d"), rule("c"), rule("b"), rule("a")]))
    );
}

#[test]
fn an_input_above_the_ceilings_is_an_error_and_a_hostile_pattern_stays_inside_the_budget() {
    let rule = lines_rule("lines_absent", &[("telnet", "exact")]);
    let rules = compiled(json!([rule]), None);
    let text = "a\n".repeat(5);
    let input = |text: &'static str| AssetInput {
        organization_id: "org",
        asset_id: "asset",
        policy_id: "policy",
        revision: 1,
        config: config(text),
        collection: None,
        facts: &[],
        exceptions: &[],
    };
    let limits = Limits {
        max_input_lines: 4,
        ..Limits::default()
    };
    let leaked: &'static str = Box::leak(text.into_boxed_str());
    let result = evaluate_with(&rules, &input(leaked), NOW, &limits, &no_secret).remove(0);
    assert_eq!(
        (result.outcome, result.reason),
        (Outcome::Error, Some("input_too_large"))
    );
    let bytes = Limits {
        max_input_bytes: 4,
        ..Limits::default()
    };
    assert_eq!(
        evaluate_with(&rules, &input(leaked), NOW, &bytes, &no_secret)[0].reason,
        Some("input_too_large")
    );
    // Exatamente no teto de linhas ainda avalia (controle positivo).
    let at_limit = Limits {
        max_input_lines: 5,
        ..Limits::default()
    };
    assert_eq!(
        evaluate_with(&rules, &input(leaked), NOW, &at_limit, &no_secret)[0].outcome,
        Outcome::Compliant
    );
    // `(a+)+$` sobre uma linha longa e adversaria termina (tempo linear) dentro do orcamento.
    let nasty = compiled(
        json!([{"id": "r", "title": "t", "kind": "count", "pattern": "(a+)+$", "min": 1}]),
        None,
    );
    let long = format!("{}!", "a".repeat(200_000));
    let result = run(&nasty, config(&long), &[], &[]).remove(0);
    assert_eq!(result.outcome, Outcome::Violation);
}

#[test]
fn a_broken_pattern_is_an_error_and_never_compliance() {
    let mut rules = compiled(
        json!([lines_rule("lines_absent", &[("^ok", "regex")])]),
        None,
    );
    // Documento adulterado depois de validado: a fonte nao compila.
    rules.policy.rules[0].lines.as_mut().expect("lines")[0].text = "(".to_owned();
    let rules = Compiled::new(rules.policy.clone(), [0; 32]);
    let result = run(&rules, config("a\n"), &[], &[]).remove(0);
    assert_eq!(
        (result.outcome, result.reason),
        (Outcome::Error, Some("pattern_invalid"))
    );
}

#[test]
fn evidence_is_bounded_visible_and_never_carries_what_looks_like_a_secret() {
    let rule = lines_rule("lines_absent", &[("^leak ", "regex")]);
    let rules = compiled(json!([rule]), None);
    let mut text = String::new();
    for index in 0..30 {
        text.push_str(&format!("leak line {index}\n"));
    }
    let results = run(&rules, config(&text), &[], &[]);
    let evidence = &results[0].evidence;
    assert_eq!(evidence.lines.len(), MAX_EVIDENCE_LINES);
    assert_eq!(evidence.omitted, 10);
    assert_eq!(results[0].explanation.params["found"], json!(30));
    // Uma linha com segredo e trocada, contada e nao aparece em lugar nenhum do resultado.
    let secret = "leak password hunter2hunter2\n";
    let input = AssetInput {
        organization_id: "org",
        asset_id: "asset",
        policy_id: "policy",
        revision: 1,
        config: config(secret),
        collection: None,
        facts: &[],
        exceptions: &[],
    };
    let suspicious = |line: &str| line.contains("password");
    let redacted = evaluate(&rules, &input, NOW, &suspicious).remove(0);
    assert_eq!(redacted.outcome, Outcome::Violation);
    assert_eq!(redacted.evidence.lines, vec![(1, REDACTED_LINE.to_owned())]);
    assert_eq!(redacted.evidence.redacted, 1);
    assert!(!redacted.evidence_json().to_string().contains("hunter2"));
    // Linha longa: truncada, com controle escapado.
    let long = format!("leak {}\u{1b}[31m\n", "x".repeat(400));
    let truncated = run(&rules, config(&long), &[], &[]).remove(0);
    let shown = &truncated.evidence.lines[0].1;
    assert!(shown.chars().count() <= MAX_EVIDENCE_LINE_CHARS + 3);
    assert!(shown.ends_with("..."));
    // O texto total de evidencia respeita o teto de bytes: o que nao couber e contado.
    let wide = format!("leak {}\n", "é".repeat(250)).repeat(15);
    let bounded = run(&rules, config(&wide), &[], &[]).remove(0);
    assert!(bounded.evidence.lines.len() < 15 && bounded.evidence.omitted > 0);
    assert!(
        serde_json::to_vec(&bounded.evidence_json())
            .expect("json")
            .len()
            <= 4096
    );
}

/// MEASUREMENT, not a proof (run with `-- --ignored --nocapture`): the worst case the work budget admits,
/// 400 000 lines against 128 expressions (51 200 000 units, under the ceiling of 64 000 000). The time
/// depends on the machine and the profile; the budget does not.
#[test]
#[ignore = "measurement: run on demand"]
fn measure_the_worst_case_the_work_budget_admits() {
    let rule = |id: &str, first: usize, count: usize| {
        json!({"id": id, "title": "t", "kind": "lines_absent",
            "lines": (first..first + count)
                .map(|n| json!({"text": format!("^(no )?legacy-feature-{n}\\b"), "match": "regex"}))
                .collect::<Vec<_>>()})
    };
    let rules = compiled(
        json!([rule("a", 0, 50), rule("b", 50, 50), rule("c", 100, 28)]),
        None,
    );
    let mut text = String::with_capacity(20 * 1024 * 1024);
    for n in 0..MAX_INPUT_LINES {
        text.push_str("interface Gi1/0/");
        text.push_str(&(n % 48).to_string());
        text.push_str("  uplink\n");
    }
    assert!(text.len() <= MAX_INPUT_BYTES, "{} bytes", text.len());
    let started = std::time::Instant::now();
    let results = run(&rules, config(&text), &[], &[]);
    let elapsed = started.elapsed();
    assert!(
        results.iter().all(|r| r.outcome == Outcome::Compliant),
        "{:?}",
        results
            .iter()
            .map(|r| (r.outcome, r.reason))
            .collect::<Vec<_>>()
    );
    eprintln!(
        "measure: lines={} bytes={} regexes=128 units~{} elapsed={:.2}s profile={}",
        MAX_INPUT_LINES,
        text.len(),
        MAX_INPUT_LINES as u64 * 128,
        elapsed.as_secs_f64(),
        if cfg!(debug_assertions) {
            "dev"
        } else {
            "release"
        }
    );
}
