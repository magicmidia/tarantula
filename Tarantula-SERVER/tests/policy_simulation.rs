//! 04-T4: simulation of a policy and candidates of rules.
//!
//! The simulation answers "if I publish this, how many assets violate each rule?" without any effect: it runs
//! the SAME engine as production (`evaluation::compute_for`), keeps exact counters and at most N hits per rule,
//! lives one hour, is limited to 2 per organization and 1 per policy, and is cancelled between batches. The
//! candidates are pure functions of the sanitized text: lines as exact text, never a pattern of the device,
//! never a correction; a suspicious line and a volatile line never become one. The pure parts run without a
//! database; the rest needs the disposable PostgreSQL (`TARANTULA_TEST_REQUIRE_DB=1`). Every refusal has a
//! control that is accepted in the same scenario.

mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::sync::{Arc, Mutex};

use axum::{Router, http::StatusCode};
use evaluation_support::{Lab, now};
use org_fixture::{Person, call_on, key};
use serde_json::{Value, json};
use tarantula_contracts::policy;
use tarantula_server::{
    evaluation,
    policy_simulation::{
        self, Candidates, MAX_CANDIDATES, Options, Outcome, from_diff, from_reference,
        hit_evidence, parse_tolerant,
    },
};

// =================================================================================================
// Pure: the candidates
// =================================================================================================

/// Every candidate is a rule the parser of the draft accepts, unselected, with exact lines and no correction.
fn assert_safe_candidates(found: &Candidates) {
    let mut ids = std::collections::BTreeSet::new();
    for candidate in &found.candidates {
        let rule = &candidate.rule;
        assert!(
            ids.insert(rule["id"].as_str().expect("id").to_owned()),
            "ids are unique"
        );
        assert_eq!(candidate.json()["selected"], json!(false));
        assert!(rule.get("remediation").is_none() && rule.get("auto").is_none());
        assert!(matches!(
            rule["kind"].as_str(),
            Some("lines_present" | "lines_absent" | "block_present")
        ));
        let mut texts: Vec<&Value> = rule["lines"].as_array().into_iter().flatten().collect();
        texts.extend(rule["contains"].as_array().into_iter().flatten());
        assert!(!texts.is_empty());
        for line in texts {
            assert_eq!(
                line["match"],
                json!("exact"),
                "the text of a device is never a pattern"
            );
        }
        let document = json!({
            "schema": policy::SCHEMA_ID, "name": "c", "scope": {"all": true}, "mode": "alert",
            "frequency_seconds": 300, "default_severity": "low", "rules": [rule]
        });
        assert!(
            policy::parse(document.to_string().as_bytes()).is_ok(),
            "{rule}"
        );
    }
}

fn dump(found: &Candidates) -> String {
    found
        .candidates
        .iter()
        .map(|candidate| candidate.rule.to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

const REFERENCE: &str = concat!(
    "hostname sw1
",
    "ntp server 192.0.2.1
",
    "ntp server 192.0.2.2
",
    "interface GigabitEthernet0/1.100 [uplink]
",
    " description uplink
",
    " switchport mode trunk
",
    "enable secret Sup3rS3cret
",
    "interface GigabitEthernet0/2
",
    " description guest
",
    " username admin password hunter2
",
    "ntp clock-period 17179869
",
    "line vty 0 4
",
    " transport input ssh
",
);

#[test]
fn a_reference_becomes_unselected_exact_candidates_without_the_secret_or_the_volatile_line() {
    let volatile = vec!["^ntp clock-period".to_owned()];
    let found = from_reference(REFERENCE, &volatile).expect("candidates");
    assert_safe_candidates(&found);
    // Lines of a keyword are one rule; a block is a block_present whose header is escaped whole.
    let kinds: Vec<(&str, Vec<String>)> = found
        .candidates
        .iter()
        .map(|candidate| {
            let rule = &candidate.rule;
            let key = if rule["kind"] == "block_present" {
                "contains"
            } else {
                "lines"
            };
            (
                rule["kind"].as_str().expect("kind"),
                rule[key]
                    .as_array()
                    .expect("lines")
                    .iter()
                    .map(|line| line["text"].as_str().expect("text").to_owned())
                    .collect(),
            )
        })
        .collect();
    assert!(kinds.contains(&("lines_present", vec!["hostname sw1".to_owned()])));
    assert!(kinds.contains(&(
        "lines_present",
        vec![
            "ntp server 192.0.2.1".to_owned(),
            "ntp server 192.0.2.2".to_owned()
        ]
    )));
    assert!(kinds.contains(&(
        "block_present",
        vec![
            "description uplink".to_owned(),
            "switchport mode trunk".to_owned()
        ]
    )));
    assert!(kinds.contains(&("block_present", vec!["transport input ssh".to_owned()])));
    // The line of a secret is dropped, and the block with a secret in its body goes whole.
    assert_eq!(found.skipped_sensitive, 2);
    let everything = dump(&found);
    for leaked in [
        "Sup3rS3cret",
        "hunter2",
        "description guest",
        "GigabitEthernet0/2",
    ] {
        assert!(!everything.contains(leaked), "{leaked}");
    }
    // The volatile line is dropped and counted. Control: the ordinary lines are in (the scan did not
    // blank everything).
    assert_eq!(found.skipped_volatile, 1);
    assert!(!everything.contains("clock-period"));
    assert!(everything.contains("hostname sw1") && everything.contains("transport input ssh"));
    assert_eq!((found.omitted, found.skipped_invalid), (0, 0));
}

#[test]
fn a_secret_in_the_header_of_a_block_is_caught_even_where_the_escaped_pattern_hides_it() {
    // The escaped header is a pattern, and the scan of the draft reads a word with a metacharacter as a
    // pattern, not as a value: only the scan of the raw LINE sees this password.
    let text = "username admin password h.unter2\n privilege 15\nhostname sw1\n";
    let found = from_reference(text, &[]).expect("candidates");
    assert_eq!(found.skipped_sensitive, 1);
    assert!(!dump(&found).contains("h.unter2") && !dump(&found).contains("privilege"));
    // Control: the ordinary line next to it is a candidate.
    assert!(dump(&found).contains("hostname sw1"));
}

#[test]
fn the_header_of_a_block_is_escaped_so_nothing_of_the_device_is_a_pattern() {
    let found = from_reference(REFERENCE, &[]).expect("candidates");
    let block = found
        .candidates
        .iter()
        .find(|candidate| candidate.rule["kind"] == "block_present")
        .expect("a block");
    let open = block.rule["open"].as_str().expect("open");
    let regex = tarantula_device_model::pattern::compile(open).expect("compiles");
    // It matches that line (and the indentation around it) and nothing else: the `.` is a dot, the `[...]` text.
    assert!(regex.is_match("interface GigabitEthernet0/1.100 [uplink]"));
    for other in [
        "interface GigabitEthernet0/1x100 [uplink]",
        "interface GigabitEthernet0/1.100 u",
        "interface GigabitEthernet0/1.100 [uplink] extra",
    ] {
        assert!(!regex.is_match(other), "{other}");
    }
}

#[test]
fn candidates_are_capped_and_the_rest_is_counted() {
    let mut text = String::new();
    for n in 0..250 {
        text.push_str(&format!("interface Port{n}\n description d{n}\n"));
    }
    let found = from_reference(&text, &[]).expect("candidates");
    assert_safe_candidates(&found);
    assert_eq!(
        (found.candidates.len(), found.omitted),
        (MAX_CANDIDATES, 50)
    );
    // Control: under the ceiling nothing is omitted.
    let few = from_reference(&text.lines().take(20).collect::<Vec<_>>().join("\n"), &[])
        .expect("candidates");
    assert_eq!((few.candidates.len(), few.omitted), (10, 0));
}

#[test]
fn a_volatile_header_takes_its_block_with_it_and_a_bad_model_pattern_fails_closed() {
    let text = "clock timezone UTC\n offset 0\nhostname sw1\n";
    let found = from_reference(text, &["^clock ".to_owned()]).expect("candidates");
    assert_eq!(found.skipped_volatile, 1);
    assert!(!dump(&found).contains("offset"));
    assert!(dump(&found).contains("hostname sw1"));
    // A pattern the contract refuses is an error, never skipped.
    assert!(from_reference(text, &["(?=x)".to_owned()]).is_err());
}

#[test]
fn a_difference_becomes_added_and_removed_lines_without_the_secret_or_the_volatile_line() {
    let from = "hostname sw1\nntp server 1.1.1.1\nsnmp-server community public RO\nclock 10:00\n";
    let to = "hostname sw1\nntp server 2.2.2.2\nenable secret Sup3rS3cret\nclock 11:00\nlogging host 10.0.0.9\n";
    let found = from_diff(from, to, &["^clock ".to_owned()]).expect("candidates");
    assert_safe_candidates(&found);
    let by_kind = |kind: &str| -> Vec<String> {
        found
            .candidates
            .iter()
            .filter(|candidate| candidate.rule["kind"] == kind)
            .flat_map(|candidate| {
                candidate.rule["lines"]
                    .as_array()
                    .expect("lines")
                    .iter()
                    .map(|line| line["text"].as_str().expect("text").to_owned())
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    assert_eq!(
        by_kind("lines_present"),
        ["ntp server 2.2.2.2", "logging host 10.0.0.9"]
    );
    assert_eq!(by_kind("lines_absent"), ["ntp server 1.1.1.1"]);
    // One secret added and one removed, two clock lines hidden by the model.
    assert_eq!((found.skipped_sensitive, found.skipped_volatile), (2, 2));
    let everything = dump(&found);
    assert!(!everything.contains("Sup3rS3cret") && !everything.contains("public RO"));
    assert!(!everything.contains("clock"));
    // The same text on both sides has nothing to propose.
    let same = from_diff(to, to, &[]).expect("candidates");
    assert!(same.candidates.is_empty());
}

#[test]
fn a_line_the_comparison_shows_escaped_is_not_verbatim_and_is_not_a_candidate() {
    let found = from_diff("a\n", "a\nbanner \u{7} x\nnormal line\n", &[]).expect("candidates");
    assert_eq!(found.skipped_invalid, 1);
    assert!(dump(&found).contains("normal line") && !dump(&found).contains("banner"));
}

// =================================================================================================
// Pure: the document, the evidence
// =================================================================================================

fn good_rule(id: &str) -> Value {
    json!({"id": id, "title": "t", "kind": "lines_present", "lines": [{"text": "x", "match": "exact"}]})
}

fn bad_rule(id: &str) -> Value {
    // A look-ahead is refused by the contract of the patterns.
    json!({"id": id, "title": "t", "kind": "lines_present", "lines": [{"text": "(?=x)", "match": "regex"}]})
}

fn document(rules: Value) -> Vec<u8> {
    json!({
        "schema": policy::SCHEMA_ID, "name": "n", "scope": {"all": true}, "mode": "alert",
        "frequency_seconds": 3600, "default_severity": "low", "rules": rules
    })
    .to_string()
    .into_bytes()
}

#[test]
fn a_rule_that_does_not_parse_fails_alone_and_a_document_that_does_not_fails_the_simulation() {
    let (parsed, issues) =
        parse_tolerant(&document(json!([good_rule("a"), good_rule("b")]))).expect("parses");
    assert_eq!((parsed.policy.rules.len(), issues.len()), (2, 0));
    let (parsed, issues) = parse_tolerant(&document(json!([
        good_rule("a"),
        bad_rule("b"),
        good_rule("c")
    ])))
    .expect("the good ones are kept");
    let kept: Vec<&str> = parsed.policy.rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(kept, ["a", "c"]);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].pointer, "/rules/1");
    // Nothing valid, or a defect that is not a rule's: the simulation cannot be judged by halves.
    assert_eq!(
        parse_tolerant(&document(json!([bad_rule("a")]))).err(),
        Some("no_valid_rules")
    );
    let mut broken: Value =
        serde_json::from_slice(&document(json!([good_rule("a")]))).expect("json");
    broken["scope"] = json!({});
    assert!(parse_tolerant(broken.to_string().as_bytes()).is_err());
}

#[test]
fn the_evidence_of_a_hit_keeps_five_lines_and_says_how_many_it_left_out() {
    use tarantula_contracts::evaluation::{
        AssetInput, Collection, Compiled, Config, ConfigInput, evaluate,
    };
    // A rule that fails on a configuration of 40 matching lines: the engine keeps up to 20, the hit 5.
    let document = policy::parse(&document(json!([{
        "id": "no_x", "title": "no x", "kind": "lines_absent", "lines": [{"text": "x", "match": "regex"}]
    }])))
    .expect("policy");
    let compiled = Compiled::new(document.policy, document.sha256);
    let text = "x\n".repeat(40);
    let at = 1_000_000;
    let input = AssetInput {
        organization_id: "o",
        asset_id: "a",
        policy_id: "p",
        revision: 1,
        config: ConfigInput::Present(Config {
            version_id: &[7; 16],
            text: &text,
            observed_at: at - 10,
            received_at: Some(at - 10),
            last_attempt_failed: false,
        }),
        collection: Some(Collection {
            observed_at: at - 10,
            received_at: Some(at - 10),
        }),
        facts: &[],
        exceptions: &[],
    };
    let results = evaluate(&compiled, &input, at, &|_| false);
    let engine = &results[0].evidence;
    assert!(
        engine.lines.len() > 5,
        "the engine keeps more than five lines"
    );
    let hit = hit_evidence(&results[0]);
    assert_eq!(hit["lines"].as_array().expect("lines").len(), 5);
    assert_eq!(
        hit["omitted"].as_u64().expect("omitted") as usize,
        engine.omitted + engine.lines.len() - 5
    );
}

// =================================================================================================
// With the database
// =================================================================================================

fn ntp() -> Value {
    json!({"id": "ntp", "title": "NTP", "kind": "lines_present",
        "lines": [{"text": "ntp server 192.0.2.1", "match": "exact"}]})
}

fn telnet() -> Value {
    json!({"id": "telnet", "title": "Telnet off", "kind": "lines_absent",
        "lines": [{"text": "transport input telnet", "match": "exact"}]})
}

fn firmware() -> Value {
    json!({"id": "fw", "title": "Firmware", "kind": "fact", "fact": "firmware", "op": "equals", "value": "15.2"})
}

fn mtu() -> Value {
    json!({"id": "mtu", "title": "MTU", "kind": "fact", "fact": "mtu", "op": "gte", "value": 1500})
}

fn conditional() -> Value {
    json!({"id": "cond", "title": "edge only", "kind": "lines_present",
        "lines": [{"text": "x", "match": "exact"}],
        "when": [{"fact": "role", "op": "equals", "value": "edge"}]})
}

fn app(lab: &Lab) -> Router {
    let backend = lab.backend.clone();
    common::app_with_state(lab.env.db.runtime.clone(), move |state| {
        state.with_artifact_backend(backend)
    })
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    who: Option<&Person>,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, Value) {
    let (status, _, body) = call_on(
        app,
        method,
        uri,
        who.map(|p| p.token.as_str()),
        headers,
        body,
    )
    .await;
    (status, body)
}

/// Asks for a simulation (`source` is `"draft"` or `{"revision": n}`) with a fresh key.
async fn ask(
    lab: &Lab,
    app: &Router,
    who: &Person,
    policy: &str,
    source: Value,
) -> (StatusCode, Value) {
    call(
        app,
        "POST",
        &format!("{}/policies/{policy}/simulate", lab.base()),
        Some(who),
        &[("Idempotency-Key", &key())],
        json!({"source": source}),
    )
    .await
}

async fn asked(lab: &Lab, app: &Router, policy: &str, source: Value) -> String {
    let (status, body) = ask(lab, app, &lab.admin, policy, source).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    body["id"].as_str().expect("id").to_owned()
}

async fn run(lab: &Lab, id: &str, options: &Options) -> Outcome {
    policy_simulation::process(&lab.env.db.runtime, &lab.backend, &lab.org, id, options)
        .await
        .expect("processes")
}

async fn read(
    lab: &Lab,
    app: &Router,
    who: &Person,
    policy: &str,
    id: &str,
) -> (StatusCode, Value) {
    call(
        app,
        "GET",
        &format!("{}/policies/{policy}/simulations/{id}", lab.base()),
        Some(who),
        &[],
        Value::Null,
    )
    .await
}

fn rule<'a>(view: &'a Value, id: &str) -> &'a Value {
    view["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|rule| rule["rule_id"] == id)
        .unwrap_or_else(|| panic!("rule {id} in {view}"))
}

fn counts(view: &Value, id: &str) -> [u64; 5] {
    let counts = &rule(view, id)["counts"];
    [
        "compliant",
        "violation",
        "not_applicable",
        "insufficient_data",
        "error",
    ]
    .map(|outcome| counts[outcome].as_u64().expect(outcome))
}

/// Two assets and a draft over five rules:
///   a (core): ntp ok, telnet violated, firmware ok, mtu is a string (error), role core (cond not applicable)
///   b (core, special): ntp missing, no telnet, firmware old, no mtu (insufficient data), role core
/// and another active policy that covers `special` (so b is "covered elsewhere").
struct World {
    lab: Lab,
    app: Router,
    policy: String,
    a: String,
    b: String,
}

async fn world() -> Option<World> {
    let lab = Lab::new().await?;
    let app = app(&lab);
    let policy = lab
        .policy(
            Lab::doc(json!([ntp(), telnet(), firmware(), mtu(), conditional()])),
            false,
        )
        .await;
    let a = lab.asset(&["core"]).await;
    let b = lab.asset(&["core", "special"]).await;
    lab.collect(
        &a,
        "hostname sw1\nntp server 192.0.2.1\ntransport input telnet\n",
        &[
            ("firmware", json!("15.2")),
            ("role", json!("core")),
            ("mtu", json!("abc")),
        ],
        now() - 60,
    )
    .await;
    lab.collect(
        &b,
        "hostname sw2\n",
        &[("firmware", json!("12.0")), ("role", json!("core"))],
        now() - 60,
    )
    .await;
    let mut other = Lab::doc(json!([ntp()]));
    other["scope"] = json!({"tags_any": ["special"]});
    lab.policy(other, true).await;
    Some(World {
        lab,
        app,
        policy,
        a,
        b,
    })
}

/// A digest of everything a simulation must NOT touch, for the organization of the lab.
async fn canonical_snapshot(lab: &Lab) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for table in [
        "compliance_results",
        "compliance_asset_state",
        "compliance_changes",
        "compliance_daily",
        "alerts",
        "alert_events",
        "evaluation_runs",
        "outbox",
        "inbox",
        "jobs",
        "policies",
        "policy_revisions",
        "policy_state",
        "policy_exceptions",
    ] {
        let mut tx = lab.env.owner().await;
        let digest: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) FROM tarantula.{table} t WHERE t.organization_id=$1"
        )))
        .bind(&lab.org)
        .fetch_one(&mut *tx)
        .await
        .unwrap_or_else(|error| panic!("{table}: {error}"));
        out.push((table.to_owned(), digest));
    }
    out
}

// -------------------------------------------------------------------------------------------------
// 1. The answer: exact counts per rule and outcome, the affected list, "covered elsewhere"
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_simulation_counts_every_rule_by_the_five_outcomes_and_lists_who_is_affected() {
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    let (status, ask_body) = ask(lab, app, &lab.admin, &w.policy, json!("draft")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{ask_body}");
    assert_eq!(ask_body["status"], json!("running"));
    let id = ask_body["id"].as_str().expect("id").to_owned();
    // Batches of one asset: the answer does not depend on how the scope is paged.
    let options = Options {
        batch: 1,
        ..Options::default()
    };
    assert_eq!(
        run(lab, &id, &options).await,
        Outcome::Completed {
            evaluated: 2,
            errored: 0
        }
    );
    let (status, view) = read(lab, app, &lab.admin, &w.policy, &id).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["status"], json!("completed"));
    assert_eq!(view["assets_in_scope"], json!(2));
    // "Already covered by another policy": only b is in the scope of the other one.
    assert_eq!(view["assets_covered_elsewhere"], json!(1));
    // [compliant, violation, not_applicable, insufficient_data, error]
    assert_eq!(counts(&view, "ntp"), [1, 1, 0, 0, 0]);
    assert_eq!(counts(&view, "telnet"), [1, 1, 0, 0, 0]);
    assert_eq!(counts(&view, "fw"), [1, 1, 0, 0, 0]);
    assert_eq!(counts(&view, "mtu"), [0, 0, 0, 1, 1]);
    assert_eq!(counts(&view, "cond"), [0, 0, 2, 0, 0]);
    // Each of the five outcomes is present somewhere (insufficient data in plain sight, not as compliance).
    for position in 0..5 {
        assert!(
            ["ntp", "telnet", "fw", "mtu", "cond"]
                .iter()
                .any(|id| counts(&view, id)[position] > 0),
            "outcome {position}"
        );
    }
    assert_eq!(rule(&view, "mtu")["affected"], json!(2));
    assert_eq!(rule(&view, "cond")["affected"], json!(0));
    assert_eq!(rule(&view, "ntp")["truncated"], json!(false));
    // The affected pairs: violations, insufficient data and errors (not the compliant, not the n/a).
    let base = format!(
        "{}/policies/{}/simulations/{id}/affected",
        lab.base(),
        w.policy
    );
    let pairs = |body: &Value| -> Vec<(String, String, String)> {
        body["data"]
            .as_array()
            .expect("data")
            .iter()
            .map(|row| {
                (
                    row["rule_id"].as_str().expect("rule").to_owned(),
                    row["asset_id"].as_str().expect("asset").to_owned(),
                    row["outcome"].as_str().expect("outcome").to_owned(),
                )
            })
            .collect()
    };
    let mut expected = vec![
        ("fw".to_owned(), w.b.clone(), "violation".to_owned()),
        ("mtu".to_owned(), w.a.clone(), "error".to_owned()),
        (
            "mtu".to_owned(),
            w.b.clone(),
            "insufficient_data".to_owned(),
        ),
        ("ntp".to_owned(), w.b.clone(), "violation".to_owned()),
        ("telnet".to_owned(), w.a.clone(), "violation".to_owned()),
    ];
    expected.sort();
    let (status, all) = call(app, "GET", &base, Some(&lab.admin), &[], Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{all}");
    assert_eq!(pairs(&all), expected);
    // The evidence is the sanitized line, with its number, and at most five lines.
    let telnet_row = all["data"]
        .as_array()
        .expect("data")
        .iter()
        .find(|row| row["rule_id"] == "telnet")
        .expect("telnet");
    assert_eq!(
        telnet_row["evidence"]["lines"],
        json!([{"line_no": 3, "text": "transport input telnet"}])
    );
    assert!(
        telnet_row["evidence"]["lines"]
            .as_array()
            .expect("lines")
            .len()
            <= 5
    );
    // Filters and the cursor.
    let (_, only) = call(
        app,
        "GET",
        &format!("{base}?outcome=violation"),
        Some(&lab.admin),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(pairs(&only).len(), 3);
    let (_, one_rule) = call(
        app,
        "GET",
        &format!("{base}?rule=mtu"),
        Some(&lab.admin),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(pairs(&one_rule).len(), 2);
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let uri = match &cursor {
            Some(cursor) => format!("{base}?limit=2&cursor={cursor}"),
            None => format!("{base}?limit=2"),
        };
        let (status, page) = call(app, "GET", &uri, Some(&lab.admin), &[], Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        seen.extend(pairs(&page));
        pages += 1;
        match page["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    assert_eq!((pages, seen), (3, expected));
    for bad in [
        "cursor=zz",
        "outcome=compliant",
        "rule=NOT%20A%20RULE",
        "limit=abc",
    ] {
        let (status, _) = call(
            app,
            "GET",
            &format!("{base}?{bad}"),
            Some(&lab.admin),
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

// -------------------------------------------------------------------------------------------------
// 2. No effect; the same engine as production
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_simulation_changes_nothing_the_product_keeps() {
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    // A published policy too: the simulation of its published revision must leave production untouched (it is
    // the case where the engine of production WOULD write a result).
    let published_policy = lab.policy(Lab::doc(json!([ntp(), telnet()])), true).await;
    let before = canonical_snapshot(lab).await;
    let audit_before = lab.env.audit(&lab.org).await.len();
    // The artifacts are the only thing besides the database the engine reads: count them, and nothing else.
    let reads = Arc::new(Mutex::new(0_u32));
    for asset in [&w.a, &w.b] {
        let reads = reads.clone();
        lab.fake.on_read(
            lab.sanitized_artifact(asset).await,
            Box::new(move || *reads.lock().expect("lock") += 1),
        );
    }
    for (policy, source) in [
        (&w.policy, json!("draft")),
        (&published_policy, json!({"revision": 1})),
    ] {
        let id = asked(lab, app, policy, source).await;
        assert!(matches!(
            run(lab, &id, &Options::default()).await,
            Outcome::Completed { .. }
        ));
    }
    // Compliance, runs, the outbox, the inbox, the jobs and the policies are byte for byte what they were.
    assert_eq!(canonical_snapshot(lab).await, before);
    assert_eq!(
        *reads.lock().expect("lock"),
        4,
        "one read per asset and simulation"
    );
    // What was written: the simulation (and its audit), nothing of the domain.
    let audit = lab.env.audit(&lab.org).await;
    assert_eq!(audit.len(), audit_before + 2);
    assert!(
        audit[audit_before..]
            .iter()
            .all(|(action, _)| action == "policy.simulated")
    );
    // Control: the production evaluation of the same asset DOES change what the snapshot sees.
    let production = lab.policy(Lab::doc(json!([telnet()])), true).await;
    let published = canonical_snapshot(lab).await;
    lab.evaluate(&w.a, &production, None)
        .await
        .expect("evaluates");
    assert_ne!(canonical_snapshot(lab).await, published);
}

#[tokio::test]
async fn the_same_input_gives_the_same_result_in_the_simulation_and_in_production() {
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    // The draft is published: the simulation of the published revision, then the real evaluation.
    let policy = lab
        .policy(
            Lab::doc(json!([ntp(), telnet(), firmware(), mtu(), conditional()])),
            true,
        )
        .await;
    let id = asked(lab, app, &policy, json!({"revision": 1})).await;
    assert!(matches!(
        run(lab, &id, &Options::default()).await,
        Outcome::Completed { .. }
    ));
    for asset in [&w.a, &w.b] {
        lab.evaluate(asset, &policy, None).await.expect("evaluates");
    }
    let mut tx = lab.env.owner().await;
    let recorded: Vec<(String, String, String, Option<String>, Value)> = sqlx::query_as(
        "SELECT rule_id,asset_id,outcome,reason,evidence FROM tarantula.compliance_results WHERE organization_id=$1 AND policy_id=$2 ORDER BY rule_id,asset_id",
    )
    .bind(&lab.org)
    .bind(&policy)
    .fetch_all(&mut *tx)
    .await
    .expect("results");
    let simulated: Vec<(String, String, String, Option<String>, Value)> = sqlx::query_as(
        "SELECT rule_id,asset_id,outcome,reason,evidence FROM tarantula.policy_simulation_hits WHERE simulation_id=$1 ORDER BY rule_id,asset_id",
    )
    .bind(&id)
    .fetch_all(&mut *tx)
    .await
    .expect("hits");
    // Every result production recorded that needs attention is a hit with the very same verdict, reason and
    // evidence; and every hit is one of them. (Compliant and not-applicable are in the counters.)
    let attention: Vec<_> = recorded
        .into_iter()
        .filter(|(_, _, outcome, _, _)| {
            matches!(
                outcome.as_str(),
                "violation" | "insufficient_data" | "error"
            )
        })
        .collect();
    assert_eq!(simulated.len(), 5);
    assert_eq!(simulated, attention);
    // And the engine asked directly (the read-only entry production's own writer uses) agrees on all ten.
    let mut transaction = lab.env.db.runtime.begin().await.expect("tx");
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&lab.org)
        .execute(&mut *transaction)
        .await
        .expect("context");
    let view = read(lab, app, &lab.admin, &policy, &id).await.1;
    let mut from_engine: std::collections::BTreeMap<String, [u64; 5]> = Default::default();
    for asset in [&w.a, &w.b] {
        let computed = evaluation::compute_pair(
            &mut transaction,
            &lab.backend,
            &lab.org,
            asset,
            &policy,
            None,
        )
        .await
        .expect("computes")
        .expect("a published revision");
        for result in &computed.results {
            let slot = match result.outcome.as_str() {
                "compliant" => 0,
                "violation" => 1,
                "not_applicable" => 2,
                "insufficient_data" => 3,
                _ => 4,
            };
            from_engine.entry(result.rule_id.clone()).or_default()[slot] += 1;
        }
    }
    for (rule_id, expected) in from_engine {
        assert_eq!(counts(&view, &rule_id), expected, "{rule_id}");
    }
}

// -------------------------------------------------------------------------------------------------
// 3. Limits: 2 per organization, 1 per policy, idempotency
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn at_most_two_simulations_per_organization_and_one_per_policy() {
    let Some(lab) = Lab::new().await else { return };
    let app = app(&lab);
    let doc = || Lab::doc(json!([ntp()]));
    let (p1, p2, p3) = (
        lab.policy(doc(), false).await,
        lab.policy(doc(), false).await,
        lab.policy(doc(), false).await,
    );
    let first_key = key();
    let (status, first) = call(
        &app,
        "POST",
        &format!("{}/policies/{p1}/simulate", lab.base()),
        Some(&lab.admin),
        &[("Idempotency-Key", &first_key)],
        json!({"source": "draft"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    // The same policy: one at a time.
    assert_eq!(
        ask(&lab, &app, &lab.admin, &p1, json!("draft")).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // The same key and body: the same simulation, and it never counts against the limits.
    let (status, again) = call(
        &app,
        "POST",
        &format!("{}/policies/{p1}/simulate", lab.base()),
        Some(&lab.admin),
        &[("Idempotency-Key", &first_key)],
        json!({"source": "draft"}),
    )
    .await;
    assert_eq!((status, &again["id"]), (StatusCode::ACCEPTED, &first["id"]));
    // The same key with another body is a conflict.
    let (status, _) = call(
        &app,
        "POST",
        &format!("{}/policies/{p1}/simulate", lab.base()),
        Some(&lab.admin),
        &[("Idempotency-Key", &first_key)],
        json!({"source": {"revision": 1}}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    // A second policy is the second one of the organization; a third is refused.
    let second = asked(&lab, &app, &p2, json!("draft")).await;
    let (status, body) = ask(&lab, &app, &lab.admin, &p3, json!("draft")).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("simulation_busy"))
    );
    // Another organization is not affected.
    let other_policy = {
        let mut document = Lab::doc(json!([ntp()]));
        lab.policy_in(
            &lab.other_org.clone(),
            &lab.other_admin.id.clone(),
            &mut document,
            false,
        )
        .await
    };
    let (status, _) = call(
        &app,
        "POST",
        &format!(
            "/api/v1/organizations/{}/policies/{other_policy}/simulate",
            lab.other_org
        ),
        Some(&lab.other_admin),
        &[("Idempotency-Key", &key())],
        json!({"source": "draft"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    // Control: when one ends, the third is accepted.
    assert!(matches!(
        run(&lab, &second, &Options::default()).await,
        Outcome::Completed { .. }
    ));
    assert_eq!(
        ask(&lab, &app, &lab.admin, &p3, json!("draft")).await.0,
        StatusCode::ACCEPTED
    );
    // Cancelling frees the place too: p1's simulation is cancelled and p1 can be simulated again.
    let (status, cancelled) = call(
        &app,
        "POST",
        &format!(
            "{}/policies/{p1}/simulations/{}/cancel",
            lab.base(),
            first["id"].as_str().expect("id")
        ),
        Some(&lab.admin),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(
        (status, cancelled["status"].as_str()),
        (StatusCode::OK, Some("cancelled"))
    );
    assert_eq!(
        ask(&lab, &app, &lab.admin, &p1, json!("draft")).await.0,
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn only_a_draft_that_exists_or_a_published_revision_can_be_simulated() {
    let Some(lab) = Lab::new().await else { return };
    let app = app(&lab);
    let published = lab.policy(Lab::doc(json!([ntp()])), true).await;
    // No draft (the only revision is published), no such revision, a bad source.
    for (source, expected) in [
        (json!("draft"), StatusCode::NOT_FOUND),
        (json!({"revision": 9}), StatusCode::NOT_FOUND),
        (json!({"revision": 0}), StatusCode::BAD_REQUEST),
        (json!("published"), StatusCode::BAD_REQUEST),
        (json!({"revision": 1, "extra": 1}), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            ask(&lab, &app, &lab.admin, &published, source.clone())
                .await
                .0,
            expected,
            "{source}"
        );
    }
    // Control: the published revision is simulated.
    assert_eq!(
        ask(&lab, &app, &lab.admin, &published, json!({"revision": 1}))
            .await
            .0,
        StatusCode::ACCEPTED
    );
}

// -------------------------------------------------------------------------------------------------
// 4. Cancelling, between batches
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_cancellation_is_honored_between_batches_and_leaves_what_was_done() {
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    // Five assets in scope, batches of two: the cancellation arrives while the third is read (the first of
    // the second batch), so the second batch is the last one.
    let mut assets = vec![w.a.clone(), w.b.clone()];
    for _ in 0..3 {
        let asset = lab.asset(&["core"]).await;
        lab.collect(&asset, "hostname x\n", &[], now() - 60).await;
        assets.push(asset);
    }
    assets.sort();
    let id = asked(lab, app, &w.policy, json!("draft")).await;
    let handle = tokio::runtime::Handle::current();
    let (migration, simulation) = (lab.env.db.migration.clone(), id.clone());
    lab.fake.on_read(
        lab.sanitized_artifact(&assets[2]).await,
        Box::new(move || {
            handle.block_on(async {
                sqlx::query(
                    "UPDATE tarantula.policy_simulations SET cancel_requested=true WHERE id=$1",
                )
                .bind(&simulation)
                .execute(&migration)
                .await
                .expect("cancel");
            });
        }),
    );
    let options = Options {
        batch: 2,
        ..Options::default()
    };
    assert_eq!(run(lab, &id, &options).await, Outcome::Cancelled);
    let (_, view) = read(lab, app, &lab.admin, &w.policy, &id).await;
    assert_eq!(view["status"], json!("cancelled"));
    // Two full batches, not the fifth asset.
    assert_eq!(view["assets_evaluated"], json!(4));
    // What it found is there (no orphan, no half batch): the pairs of the four assets only.
    let mut tx = lab.env.owner().await;
    let hit_assets: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT asset_id FROM tarantula.policy_simulation_hits WHERE simulation_id=$1",
    )
    .bind(&id)
    .fetch_all(&mut *tx)
    .await
    .expect("hits");
    assert!(hit_assets.iter().all(|asset| assets[..4].contains(asset)));
    drop(tx);
    // Control: the same scope without the cancellation walks all five.
    lab.fake
        .on_read(lab.sanitized_artifact(&assets[2]).await, Box::new(|| {}));
    let again = asked(lab, app, &w.policy, json!("draft")).await;
    assert_eq!(
        run(lab, &again, &options).await,
        Outcome::Completed {
            evaluated: 5,
            errored: 0
        }
    );
}

#[tokio::test]
async fn cancelling_by_the_api_is_idempotent_and_a_final_simulation_cannot_be_cancelled() {
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    let id = asked(lab, app, &w.policy, json!("draft")).await;
    let uri = format!(
        "{}/policies/{}/simulations/{id}/cancel",
        lab.base(),
        w.policy
    );
    // Nobody holds it: it is cancelled at once, and asking again is the same answer.
    let (status, body) = call(app, "POST", &uri, Some(&lab.admin), &[], Value::Null).await;
    assert_eq!(
        (status, body["status"].as_str()),
        (StatusCode::OK, Some("cancelled"))
    );
    let (status, again) = call(app, "POST", &uri, Some(&lab.admin), &[], Value::Null).await;
    assert_eq!(
        (status, &again["status"]),
        (StatusCode::OK, &body["status"])
    );
    // A cancelled simulation is not run by the worker.
    assert_eq!(run(lab, &id, &Options::default()).await, Outcome::NotRun);
    // One that completed is final: cancelling it is a conflict. Control: the one above answered.
    let done = asked(lab, app, &w.policy, json!("draft")).await;
    assert!(matches!(
        run(lab, &done, &Options::default()).await,
        Outcome::Completed { .. }
    ));
    let uri = format!(
        "{}/policies/{}/simulations/{done}/cancel",
        lab.base(),
        w.policy
    );
    let (status, body) = call(app, "POST", &uri, Some(&lab.admin), &[], Value::Null).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("simulation_final"))
    );
}

// -------------------------------------------------------------------------------------------------
// 5. The ceiling of hits: the counters stay exact
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn past_the_ceiling_of_hits_the_counters_stay_exact_and_the_view_says_truncated() {
    let Some(lab) = Lab::new().await else { return };
    let app = app(&lab);
    let policy = lab.policy(Lab::doc(json!([telnet()])), false).await;
    for _ in 0..3 {
        let asset = lab.asset(&["core"]).await;
        lab.collect(&asset, "transport input telnet\n", &[], now() - 60)
            .await;
    }
    // A ceiling of two hits per rule for three violations.
    let id = asked(&lab, &app, &policy, json!("draft")).await;
    let options = Options {
        max_hits_per_rule: 2,
        ..Options::default()
    };
    assert!(matches!(
        run(&lab, &id, &options).await,
        Outcome::Completed { .. }
    ));
    let (_, view) = read(&lab, &app, &lab.admin, &policy, &id).await;
    assert_eq!(
        counts(&view, "telnet"),
        [0, 3, 0, 0, 0],
        "the count is exact"
    );
    assert_eq!(rule(&view, "telnet")["kept"], json!(2));
    assert_eq!(rule(&view, "telnet")["truncated"], json!(true));
    let (_, listed) = call(
        &app,
        "GET",
        &format!("{}/policies/{policy}/simulations/{id}/affected", lab.base()),
        Some(&lab.admin),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(listed["data"].as_array().expect("data").len(), 2);
    // Control: with the ceiling not reached nothing is truncated and every violation is kept.
    let whole = asked(&lab, &app, &policy, json!("draft")).await;
    assert!(matches!(
        run(&lab, &whole, &Options::default()).await,
        Outcome::Completed { .. }
    ));
    let (_, full) = read(&lab, &app, &lab.admin, &policy, &whole).await;
    assert_eq!(rule(&full, "telnet")["kept"], json!(3));
    assert_eq!(rule(&full, "telnet")["truncated"], json!(false));
}

#[tokio::test]
async fn the_database_refuses_more_than_five_thousand_hits_of_a_rule_whatever_the_worker_says() {
    let Some(lab) = Lab::new().await else { return };
    let app = app(&lab);
    let policy = lab.policy(Lab::doc(json!([ntp()])), false).await;
    let id = asked(&lab, &app, &policy, json!("draft")).await;
    let mut owner = lab.env.owner().await;
    let assets: Vec<String> = sqlx::query_scalar(
        "INSERT INTO tarantula.assets(organization_id,hostname,display_name,status) SELECT $1,'bulk'||g||'.example.net','bulk'||g,'active' FROM generate_series(1,5001) g RETURNING id",
    )
    .bind(&lab.org)
    .fetch_all(&mut *owner)
    .await
    .expect("assets");
    owner.commit().await.expect("commit");
    // The worker's claim (attempt 1), as the system.
    let system = || async {
        let mut tx = lab.env.db.runtime.begin().await.expect("tx");
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&lab.org)
            .execute(&mut *tx)
            .await
            .expect("context");
        tx
    };
    let mut tx = system().await;
    let claimed: Option<(String,)> =
        sqlx::query_as("SELECT r_policy_id FROM tarantula.policy_simulation_claim($1,$2,300)")
            .bind(&lab.org)
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await
            .expect("claim");
    tx.commit().await.expect("commit");
    assert!(claimed.is_some());
    let hit = |asset: &str| {
        json!({"rule_id": "ntp", "asset_id": asset, "outcome": "violation", "severity": "low",
            "reason": null, "evidence": {"explanation": {"code": "x", "params": {}}, "lines": [], "omitted": 0, "redacted": 0}})
    };
    // `kept`: what the counters say the rule keeps after this call (the database checks it).
    let progress = |hits: Vec<Value>, kept: u64| {
        let (org, id) = (lab.org.clone(), id.clone());
        async move {
            let mut tx = system().await;
            let result = sqlx::query_scalar::<_, bool>(
                "SELECT tarantula.policy_simulation_progress($1,$2,1,NULL,0,0,0,$3,$4,300)",
            )
            .bind(org)
            .bind(id)
            .bind(json!({"ntp": {"kept": kept}}))
            .bind(Value::Array(hits))
            .fetch_one(&mut *tx)
            .await;
            if result.is_ok() {
                tx.commit().await.expect("commit");
            }
            result
        }
    };
    // 5 000 are accepted, in the parts a worker writes (the control); one more is refused and leaves nothing
    // behind.
    for (from, to) in [(0, 2000), (2000, 4000), (4000, 5000)] {
        assert!(
            progress(assets[from..to].iter().map(|a| hit(a)).collect(), to as u64)
                .await
                .is_ok(),
            "{from}..{to}"
        );
    }
    let refused = progress(vec![hit(&assets[5000])], 5001)
        .await
        .expect_err("over the ceiling");
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("22023")
    );
    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.policy_simulation_hits WHERE simulation_id=$1",
    )
    .bind(&id)
    .fetch_one(&lab.env.db.migration)
    .await
    .expect("count");
    assert_eq!(kept, 5000);
}

// -------------------------------------------------------------------------------------------------
// 6. Expiry: one hour, purged item by item, nothing orphaned
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_expired_simulation_is_gone_with_its_hits_and_one_that_fails_does_not_stop_the_others() {
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    let simulate_expired = |running: bool| {
        let (org, policy, admin, a) = (
            lab.org.clone(),
            w.policy.clone(),
            lab.admin.id.clone(),
            w.a.clone(),
        );
        let migration = lab.env.db.migration.clone();
        async move {
            // A finished simulation whose hour has passed, with one hit (inserted as the schema owner).
            let id: String = sqlx::query_scalar(
                "INSERT INTO tarantula.policy_simulations(organization_id,policy_id,source,source_revision,document,scope,created_by,status,finished_at,expires_at) \
                 SELECT $1,$2,'draft',1,r.canonical,'{\"all\":true}'::jsonb,$3,CASE WHEN $4 THEN 'running' ELSE 'completed' END,CASE WHEN $4 THEN NULL ELSE clock_timestamp() END,clock_timestamp()-interval '1 minute' \
                 FROM tarantula.policy_revisions r WHERE r.policy_id=$2 AND r.revision=1 RETURNING id",
            )
            .bind(&org)
            .bind(&policy)
            .bind(&admin)
            .bind(running)
            .fetch_one(&migration)
            .await
            .expect("expired simulation");
            sqlx::query("INSERT INTO tarantula.policy_simulation_hits(organization_id,simulation_id,rule_id,asset_id,outcome,severity,evidence) VALUES ($1,$2,'ntp',$3,'violation','low','{}'::jsonb)")
                .bind(&org)
                .bind(&id)
                .bind(&a)
                .execute(&migration)
                .await
                .expect("hit");
            id
        }
    };
    let (good_one, bad, good_two, stuck) = (
        simulate_expired(false).await,
        simulate_expired(false).await,
        simulate_expired(false).await,
        simulate_expired(true).await,
    );
    // A live one is not touched; an expired one is not readable even before it is purged.
    let live = asked(lab, app, &w.policy, json!("draft")).await;
    let (status, _) = read(lab, app, &lab.admin, &w.policy, &good_one).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = read(lab, app, &lab.admin, &w.policy, &live).await;
    assert_eq!(status, StatusCode::OK);
    // A simulation still `running` after its hour is nobody's: the worker does not take it, and it does not
    // count against the limits (the `live` one above was accepted for the same policy).
    assert_eq!(run(lab, &stuck, &Options::default()).await, Outcome::NotRun);
    // The middle one cannot be removed (a trigger refuses its hit): the others are.
    let mut owner = lab.env.owner().await;
    sqlx::query("CREATE FUNCTION tarantula.simulation_test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.simulation_id = TG_ARGV[0] THEN RAISE EXCEPTION 'test refuses' USING ERRCODE = '42501'; END IF; RETURN OLD; END $$")
        .execute(&mut *owner)
        .await
        .expect("function");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER simulation_test_refuse BEFORE DELETE ON tarantula.policy_simulation_hits FOR EACH ROW EXECUTE FUNCTION tarantula.simulation_test_refuse('{bad}')"
    )))
    .execute(&mut *owner)
    .await
    .expect("trigger");
    owner.commit().await.expect("commit");
    let (removed, failed) = policy_simulation::purge_expired(&lab.env.db.runtime)
        .await
        .expect("purges");
    let left = |id: &str| {
        let (id, pool) = (id.to_owned(), lab.env.db.migration.clone());
        async move {
            let simulations: i64 =
                sqlx::query_scalar("SELECT count(*) FROM tarantula.policy_simulations WHERE id=$1")
                    .bind(&id)
                    .fetch_one(&pool)
                    .await
                    .expect("count");
            let hits: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM tarantula.policy_simulation_hits WHERE simulation_id=$1",
            )
            .bind(&id)
            .fetch_one(&pool)
            .await
            .expect("count");
            (simulations, hits)
        }
    };
    // Other tests of this file may have expired ones too (they share the database): at least these.
    assert!(
        removed >= 2 && failed >= 1,
        "{removed} removed, {failed} failed"
    );
    assert_eq!(left(&good_one).await, (0, 0));
    assert_eq!(left(&good_two).await, (0, 0));
    assert_eq!(
        left(&stuck).await.0,
        0,
        "an expired one is purged whatever its state"
    );
    assert_eq!(left(&bad).await, (1, 1), "the one that failed is intact");
    assert_eq!(left(&live).await.0, 1, "a live one is never purged");
    // Control: without the trigger the failed one goes too.
    let mut owner = lab.env.owner().await;
    sqlx::query("DROP TRIGGER simulation_test_refuse ON tarantula.policy_simulation_hits")
        .execute(&mut *owner)
        .await
        .expect("drop trigger");
    sqlx::query("DROP FUNCTION tarantula.simulation_test_refuse()")
        .execute(&mut *owner)
        .await
        .expect("drop function");
    owner.commit().await.expect("commit");
    policy_simulation::purge_expired(&lab.env.db.runtime)
        .await
        .expect("purges");
    assert_eq!(left(&bad).await, (0, 0));
}

// -------------------------------------------------------------------------------------------------
// 7. The document: a rule that does not parse fails alone
// -------------------------------------------------------------------------------------------------

/// A draft whose canonical bytes are `document` as written (a stored document an older parser accepted).
async fn raw_draft(lab: &Lab, mut document: Value) -> String {
    let name = policies_support::unique_name("raw");
    document["name"] = json!(name);
    let mut tx = lab.env.owner_as(&lab.admin.id).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.policies(organization_id,name,created_by) VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(&lab.org)
    .bind(&name)
    .bind(&lab.admin.id)
    .fetch_one(&mut *tx)
    .await
    .expect("policy");
    sqlx::query("INSERT INTO tarantula.policy_state(policy_id,organization_id) VALUES ($1,$2)")
        .bind(&id)
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .expect("state");
    sqlx::query("INSERT INTO tarantula.policy_revisions(organization_id,policy_id,revision,status,canonical) VALUES ($1,$2,1,'draft',$3)")
        .bind(&lab.org)
        .bind(&id)
        .bind(document.to_string().into_bytes())
        .execute(&mut *tx)
        .await
        .expect("revision");
    tx.commit().await.expect("commit");
    id
}

#[tokio::test]
async fn a_rule_that_does_not_parse_is_reported_with_its_pointer_and_the_others_are_counted() {
    let Some(lab) = Lab::new().await else { return };
    let app = app(&lab);
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, "transport input telnet\n", &[], now() - 60)
        .await;
    let policy = raw_draft(&lab, Lab::doc(json!([ntp(), bad_rule("broken"), telnet()]))).await;
    let id = asked(&lab, &app, &policy, json!("draft")).await;
    assert!(matches!(
        run(&lab, &id, &Options::default()).await,
        Outcome::Completed {
            evaluated: 1,
            errored: 0
        }
    ));
    let (_, view) = read(&lab, &app, &lab.admin, &policy, &id).await;
    assert_eq!(view["status"], json!("completed"));
    assert_eq!(
        view["parse_errors"],
        json!([{"pointer": "/rules/1", "code": view["parse_errors"][0]["code"]}])
    );
    assert!(view["parse_errors"][0]["code"].is_string());
    let ids: Vec<&str> = view["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|rule| rule["rule_id"].as_str().expect("id"))
        .collect();
    assert_eq!(
        ids,
        ["ntp", "telnet"],
        "the broken rule is reported, not evaluated"
    );
    assert_eq!(counts(&view, "telnet"), [0, 1, 0, 0, 0]);
    // A document that is wrong as a whole fails the simulation, with the pointer of the document.
    let mut broken = Lab::doc(json!([ntp()]));
    broken["scope"] = json!({});
    let whole = raw_draft(&lab, broken).await;
    let failed = asked(&lab, &app, &whole, json!("draft")).await;
    assert_eq!(
        run(&lab, &failed, &Options::default()).await,
        Outcome::Failed("document_invalid")
    );
    let (_, view) = read(&lab, &app, &lab.admin, &whole, &failed).await;
    assert_eq!(
        (
            view["status"].as_str(),
            view["error_code"].as_str(),
            view["parse_errors"][0]["pointer"].as_str()
        ),
        (Some("failed"), Some("document_invalid"), Some(""))
    );
}

// -------------------------------------------------------------------------------------------------
// 8. Who may: `policy.manage`, and nobody else's simulation
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_simulation_is_for_administrators_and_never_for_another_organization() {
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    let id = asked(lab, app, &w.policy, json!("draft")).await;
    assert!(matches!(
        run(lab, &id, &Options::default()).await,
        Outcome::Completed { .. }
    ));
    let base = format!("{}/policies/{}", lab.base(), w.policy);
    let uris = [
        ("GET", format!("{base}/simulations/{id}"), Value::Null),
        (
            "GET",
            format!("{base}/simulations/{id}/affected"),
            Value::Null,
        ),
        (
            "POST",
            format!("{base}/simulate"),
            json!({"source": "draft"}),
        ),
        (
            "POST",
            format!("{base}/simulations/{id}/cancel"),
            Value::Null,
        ),
    ];
    // `policy.read` is not enough: the operator and the reader are refused on every route; the administrator
    // and the global administrator are let in (the control).
    for (method, uri, body) in &uris {
        for person in [&lab.operator, &lab.reader] {
            let (status, _) = call(
                app,
                method,
                uri,
                Some(person),
                &[("Idempotency-Key", &key())],
                body.clone(),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        }
        let (status, _) = call(app, method, uri, None, &[], body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
    for person in [&lab.admin, &lab.global] {
        let (status, _) = read(lab, app, person, &w.policy, &id).await;
        assert_eq!(status, StatusCode::OK);
    }
    // The administrator of ANOTHER organization neither finds it by the path of this one nor by its own.
    let foreign = &lab.other_admin;
    let (status, _) = read(lab, app, foreign, &w.policy, &id).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "this organization's path");
    let own_path = format!(
        "/api/v1/organizations/{}/policies/{}/simulations/{id}",
        lab.other_org, w.policy
    );
    let (status, _) = call(app, "GET", &own_path, Some(foreign), &[], Value::Null).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "its own path, this simulation's id"
    );
    // The rows themselves: the database shows an administrator only its own organization (RLS), and shows
    // an operator nothing. The control is the administrator reading what is there.
    let count = |person: &Person, org: &str, global: bool| {
        let lab = &lab;
        let (person, org) = (person.clone(), org.to_owned());
        async move {
            let mut tx = lab.env.runtime_tx(&person, global, &org).await;
            let simulations: i64 =
                sqlx::query_scalar("SELECT count(*) FROM tarantula.policy_simulations")
                    .fetch_one(&mut *tx)
                    .await
                    .expect("count");
            let hits: i64 =
                sqlx::query_scalar("SELECT count(*) FROM tarantula.policy_simulation_hits")
                    .fetch_one(&mut *tx)
                    .await
                    .expect("count");
            (simulations, hits)
        }
    };
    let (own, own_hits) = count(&lab.admin, &lab.org, false).await;
    assert!(own >= 1 && own_hits >= 1);
    assert_eq!(count(&lab.other_admin, &lab.other_org, false).await, (0, 0));
    assert_eq!(
        count(&lab.other_admin, &lab.org, false).await,
        (0, 0),
        "a foreign context sees nothing either"
    );
    assert_eq!(count(&lab.operator, &lab.org, false).await, (0, 0));
    assert_eq!(count(&lab.reader, &lab.org, false).await, (0, 0));
}

#[tokio::test]
async fn the_global_administrator_without_a_membership_is_audited_when_it_reads_a_simulation() {
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    let id = asked(lab, app, &w.policy, json!("draft")).await;
    let reads = |audit: Vec<(String, Value)>| {
        audit
            .iter()
            .filter(|(action, _)| action == "policy.simulation_read")
            .count()
    };
    read(lab, app, &lab.admin, &w.policy, &id).await;
    assert_eq!(
        reads(lab.env.audit(&lab.org).await),
        0,
        "a member is not audited for reading"
    );
    let (status, _) = read(lab, app, &lab.global, &w.policy, &id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reads(lab.env.audit(&lab.org).await), 1);
}

// -------------------------------------------------------------------------------------------------
// 9. The database: only the routines write, and a stale worker cannot
// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_tables_are_written_only_by_the_routines_and_a_worker_that_lost_the_simulation_cannot_write()
 {
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    let id = asked(lab, app, &w.policy, json!("draft")).await;
    let code = |error: &sqlx::Error| {
        error
            .as_database_error()
            .and_then(|e| e.code())
            .map(|code| code.into_owned())
    };
    // The application role only reads: no INSERT/UPDATE/DELETE/TRUNCATE on either table.
    for sql in [
        "INSERT INTO tarantula.policy_simulation_hits(organization_id,simulation_id,rule_id,asset_id,outcome,severity,evidence) VALUES ('x','x','ntp','x','violation','low','{}')",
        "UPDATE tarantula.policy_simulations SET cancel_requested=true",
        "DELETE FROM tarantula.policy_simulations",
        "TRUNCATE tarantula.policy_simulation_hits",
    ] {
        let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
        let error = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&mut *tx)
            .await
            .expect_err(sql);
        assert_eq!(code(&error).as_deref(), Some("42501"), "{sql}");
    }
    // The owner cannot change what a simulation is, nor a final one, nor rewrite a hit.
    let mut owner = lab.env.owner().await;
    let error = sqlx::query("UPDATE tarantula.policy_simulations SET expires_at=expires_at+interval '1 day' WHERE id=$1")
        .bind(&id)
        .execute(&mut *owner)
        .await
        .expect_err("renewal");
    assert_eq!(code(&error).as_deref(), Some("42501"));
    drop(owner);
    // A person's session cannot call the worker's routines (even an administrator's); the control is the
    // system context, which can (and is fenced by the attempt).
    let person = |sql: &'static str| {
        let (lab, id) = (&lab, id.clone());
        async move {
            let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
            sqlx::query(sql)
                .bind(&lab.org)
                .bind(&id)
                .execute(&mut *tx)
                .await
                .expect_err(sql)
        }
    };
    for sql in [
        "SELECT tarantula.policy_simulation_renew($1,$2,1,300)",
        "SELECT tarantula.policy_simulation_finish($1,$2,1,'completed',NULL,'[]'::jsonb)",
        "SELECT tarantula.policy_simulation_delete($1,$2)",
    ] {
        assert_eq!(code(&person(sql).await).as_deref(), Some("42501"), "{sql}");
    }
    let system = |sql: &'static str| {
        let (lab, id) = (&lab, id.clone());
        async move {
            let mut tx = lab.env.db.runtime.begin().await.expect("tx");
            sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
                .bind(&lab.org)
                .execute(&mut *tx)
                .await
                .expect("context");
            let result = sqlx::query(sql)
                .bind(&lab.org)
                .bind(&id)
                .execute(&mut *tx)
                .await;
            if result.is_ok() {
                tx.commit().await.expect("commit");
            }
            result
        }
    };
    // Claim as attempt 1; a renewal of attempt 7 (not this worker's) is refused, attempt 1 is accepted.
    let claimed = system("SELECT * FROM tarantula.policy_simulation_claim($1,$2,300)").await;
    assert!(claimed.is_ok());
    for stale in [
        "SELECT tarantula.policy_simulation_renew($1,$2,7,300)",
        "SELECT tarantula.policy_simulation_finish($1,$2,7,'completed',NULL,'[]'::jsonb)",
        "SELECT tarantula.policy_simulation_scope_assets($1,$2,7,NULL,10)",
    ] {
        assert_eq!(
            code(&system(stale).await.expect_err(stale)).as_deref(),
            Some("PTS04"),
            "{stale}"
        );
    }
    assert!(
        system("SELECT tarantula.policy_simulation_renew($1,$2,1,300)")
            .await
            .is_ok()
    );
    assert!(
        system("SELECT tarantula.policy_simulation_finish($1,$2,1,'completed',NULL,'[]'::jsonb)")
            .await
            .is_ok()
    );
    // Final is final: nothing writes it any more, not even the attempt that finished it.
    assert_eq!(
        code(
            &system("SELECT tarantula.policy_simulation_renew($1,$2,1,300)")
                .await
                .expect_err("final")
        )
        .as_deref(),
        Some("PTS04")
    );
}

#[tokio::test]
async fn a_worker_whose_lease_was_taken_over_stops_without_finishing_the_simulation() {
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    let mut assets = [w.a.clone(), w.b.clone()];
    assets.sort();
    let id = asked(lab, app, &w.policy, json!("draft")).await;
    // While the first asset is read, the lease "expires" and another worker claims the simulation.
    let handle = tokio::runtime::Handle::current();
    let (migration, runtime, org, simulation) = (
        lab.env.db.migration.clone(),
        lab.env.db.runtime.clone(),
        lab.org.clone(),
        id.clone(),
    );
    lab.fake.on_read(
        lab.sanitized_artifact(&assets[0]).await,
        Box::new(move || {
            handle.block_on(async {
                sqlx::query("UPDATE tarantula.policy_simulations SET claimed_until=clock_timestamp()-interval '1 minute' WHERE id=$1")
                    .bind(&simulation)
                    .execute(&migration)
                    .await
                    .expect("expire");
                let mut tx = runtime.begin().await.expect("tx");
                sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
                    .bind(&org)
                    .execute(&mut *tx)
                    .await
                    .expect("context");
                sqlx::query("SELECT * FROM tarantula.policy_simulation_claim($1,$2,300)")
                    .bind(&org)
                    .bind(&simulation)
                    .execute(&mut *tx)
                    .await
                    .expect("takeover");
                tx.commit().await.expect("commit");
            });
        }),
    );
    assert_eq!(run(lab, &id, &Options::default()).await, Outcome::Lost);
    let (_, view) = read(lab, app, &lab.admin, &w.policy, &id).await;
    assert_eq!(
        view["status"],
        json!("running"),
        "the new holder owns the end of it"
    );
    assert_eq!(
        view["assets_evaluated"],
        json!(0),
        "the stale worker wrote nothing"
    );
}

// -------------------------------------------------------------------------------------------------
// 10. Candidates over the API
// -------------------------------------------------------------------------------------------------

/// Publishes a model like `collection_support::model_document("ssh")` that also marks `patterns` volatile.
async fn model_with_volatile(lab: &Lab, patterns: &[&str]) -> [u8; 32] {
    use tarantula_device_model::{Published, parse_source};
    let document = json!({
        "schema": "tarantula.model/v1",
        "id": format!("sim-{}", common::random_hex()),
        "identity": {"vendor": "v", "platform": "p", "family": "f"},
        "transports": [{"kind": "ssh"}],
        "flows": {"dump": {"transport": "ssh", "capability": "config.collect", "steps": [
            {"op": "send", "text": "show running-config"},
            {"op": "capture", "name": "config", "until": "[A-Za-z0-9_-]+# ?$"}]}},
        "capabilities": ["config.collect"],
        "normalization": {"volatile_lines": patterns}
    });
    let model = parse_source(document.to_string().as_bytes()).expect("model parses");
    let canonical = Published::from_model(model)
        .expect("model is valid")
        .canonical;
    let mut tx = lab.env.owner().await;
    sqlx::query("SELECT * FROM tarantula.publish_device_model_console($1, NULL)")
        .bind(&canonical)
        .execute(&mut *tx)
        .await
        .expect("publish");
    tx.commit().await.expect("commit");
    collection_support::sha(&canonical)
}

async fn versions(lab: &Lab, asset: &str) -> Vec<String> {
    let mut tx = lab.env.owner().await;
    sqlx::query_scalar(
        "SELECT encode(id,'hex') FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2 ORDER BY sequence_number",
    )
    .bind(&lab.org)
    .bind(asset)
    .fetch_all(&mut *tx)
    .await
    .expect("versions")
}

fn candidates_of(body: &Value) -> Vec<&Value> {
    body["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .collect()
}

#[tokio::test]
async fn a_reference_is_imported_from_the_sanitized_version_and_nothing_is_stored() {
    let Some(mut lab) = Lab::new().await else {
        return;
    };
    lab.model = model_with_volatile(&lab, &["^ntp clock-period"]).await;
    let app = app(&lab);
    let policy = lab.policy(Lab::doc(json!([ntp()])), false).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, REFERENCE, &[], now() - 60).await;
    let before = canonical_snapshot(&lab).await;
    let uri = format!("{}/policies/{policy}/import-reference", lab.base());
    // Default: the current version.
    let (status, body) = call(
        &app,
        "POST",
        &uri,
        Some(&lab.admin),
        &[],
        json!({"asset_id": asset}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let everything = body.to_string();
    assert!(everything.contains("hostname sw1") && everything.contains("transport input ssh"));
    for leaked in ["Sup3rS3cret", "hunter2", "clock-period"] {
        assert!(!everything.contains(leaked), "{leaked}");
    }
    assert_eq!(
        (
            body["skipped_sensitive"].as_u64(),
            body["skipped_volatile"].as_u64()
        ),
        (Some(2), Some(1))
    );
    assert!(
        candidates_of(&body)
            .iter()
            .all(|c| c["selected"] == json!(false))
    );
    // Nothing is stored: no policy, draft, simulation or compliance table moved.
    assert_eq!(canonical_snapshot(&lab).await, before);
    // The same version named explicitly gives the same candidates (control for the explicit path).
    let version = versions(&lab, &asset).await.remove(0);
    let (status, named) = call(
        &app,
        "POST",
        &uri,
        Some(&lab.admin),
        &[],
        json!({"asset_id": asset, "version_id": version}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(named["candidates"], body["candidates"]);
    // The audit has identifiers and counts, never a line.
    let audit = lab.env.audit(&lab.org).await;
    let imported: Vec<&(String, Value)> = audit
        .iter()
        .filter(|(a, _)| a == "policy.reference_imported")
        .collect();
    assert_eq!(imported.len(), 2);
    assert_eq!(imported[0].1["skipped_sensitive"], json!(2));
    let all_audit = serde_json::to_string(&audit).expect("audit");
    for leaked in ["Sup3rS3cret", "hunter2", "hostname sw1"] {
        assert!(!all_audit.contains(leaked), "{leaked}");
    }
}

#[tokio::test]
async fn candidates_need_policy_manage_and_the_asset_and_version_of_the_organization() {
    let Some(lab) = Lab::new().await else { return };
    let app = app(&lab);
    let policy = lab.policy(Lab::doc(json!([ntp()])), false).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, REFERENCE, &[], now() - 90).await;
    lab.collect(
        &asset,
        &format!("{REFERENCE}logging host 10.0.0.9\n"),
        &[],
        now() - 60,
    )
    .await;
    let versions = versions(&lab, &asset).await;
    assert_eq!(versions.len(), 2);
    let foreign_asset = lab.env.asset(&lab.other_org, "active", &["core"]).await;
    let base = format!("{}/policies/{policy}", lab.base());
    let import = |asset: &str, version: Option<&str>| match version {
        Some(version) => json!({"asset_id": asset, "version_id": version}),
        None => json!({"asset_id": asset}),
    };
    let diff = |asset: &str, from: &str, to: &str| json!({"asset_id": asset, "from_version": from, "to_version": to});
    // Roles, on both routes. The operator and the reader hold `policy.read` and `artifact.read` and still
    // cannot (a simulation is the administrators'); the administrator, and the global one, can.
    for (route, body) in [
        ("import-reference", import(&asset, None)),
        ("from-diff", diff(&asset, &versions[0], &versions[1])),
    ] {
        let uri = format!("{base}/{route}");
        for person in [&lab.operator, &lab.reader] {
            let (status, _) = call(&app, "POST", &uri, Some(person), &[], body.clone()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{route}");
        }
        let (status, _) = call(&app, "POST", &uri, None, &[], body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        for person in [&lab.admin, &lab.global] {
            let (status, answer) = call(&app, "POST", &uri, Some(person), &[], body.clone()).await;
            assert_eq!(status, StatusCode::OK, "{route} {answer}");
        }
        // Another organization's administrator: not found, by this organization's path.
        let (status, _) = call(
            &app,
            "POST",
            &uri,
            Some(&lab.other_admin),
            &[],
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{route}");
    }
    // An asset of another organization, an unknown one, and a version that is not the asset's: 404.
    let other_version = {
        let other_asset = lab.env.asset(&lab.other_org, "active", &["core"]).await;
        lab.collect_in(
            &lab.other_org.clone(),
            &lab.other_agent.clone(),
            &other_asset,
            "hostname z\n",
            &[],
            now() - 60,
            None,
        )
        .await;
        let mut tx = lab.env.owner().await;
        let id: String = sqlx::query_scalar("SELECT encode(id,'hex') FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2")
            .bind(&lab.other_org)
            .bind(&other_asset)
            .fetch_one(&mut *tx)
            .await
            .expect("version");
        id
    };
    let uri = format!("{base}/import-reference");
    for body in [
        import(&foreign_asset, None),
        import("no-such-asset", None),
        import(&asset, Some(&other_version)),
        import(&asset, Some(&"0".repeat(32))),
    ] {
        let (status, _) = call(&app, "POST", &uri, Some(&lab.admin), &[], body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }
    let uri = format!("{base}/from-diff");
    for body in [
        diff(&foreign_asset, &versions[0], &versions[1]),
        diff(&asset, &versions[0], &other_version),
        diff(&asset, &other_version, &versions[1]),
    ] {
        let (status, _) = call(&app, "POST", &uri, Some(&lab.admin), &[], body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }
    // A malformed body or version id is a 400, an asset with no version yet a 422.
    let (status, _) = call(
        &app,
        "POST",
        &uri,
        Some(&lab.admin),
        &[],
        json!({"asset_id": asset}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &app,
        "POST",
        &uri,
        Some(&lab.admin),
        &[],
        diff(&asset, "xyz", &versions[1]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let bare = lab.asset(&["core"]).await;
    let (status, body) = call(
        &app,
        "POST",
        &format!("{base}/import-reference"),
        Some(&lab.admin),
        &[],
        import(&bare, None),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("no_version"))
    );
}

#[tokio::test]
async fn a_version_whose_sanitized_artifact_was_purged_is_gone() {
    let Some(lab) = Lab::new().await else { return };
    let app = app(&lab);
    let policy = lab.policy(Lab::doc(json!([ntp()])), false).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, REFERENCE, &[], now() - 60).await;
    let uri = format!("{}/policies/{policy}/import-reference", lab.base());
    let body = json!({"asset_id": asset});
    assert_eq!(
        call(&app, "POST", &uri, Some(&lab.admin), &[], body.clone())
            .await
            .0,
        StatusCode::OK
    );
    let artifact = lab.sanitized_artifact(&asset).await;
    let mut owner = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.config_artifacts SET state='purged',purged_at=clock_timestamp() WHERE id=$1")
        .bind(artifact.as_slice())
        .execute(&mut *owner)
        .await
        .expect("purge");
    owner.commit().await.expect("commit");
    let (status, answer) = call(&app, "POST", &uri, Some(&lab.admin), &[], body).await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::GONE, Some("version_gone"))
    );
}

#[tokio::test]
async fn candidates_from_a_difference_drop_the_secret_and_the_volatile_lines_and_audit_only_counts()
{
    let Some(mut lab) = Lab::new().await else {
        return;
    };
    lab.model = model_with_volatile(&lab, &["^clock "]).await;
    let app = app(&lab);
    let policy = lab.policy(Lab::doc(json!([ntp()])), false).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(
        &asset,
        "hostname sw1\nntp server 1.1.1.1\nsnmp-server community public RO\nclock 10:00\n",
        &[],
        now() - 90,
    )
    .await;
    lab.collect(
        &asset,
        "hostname sw1\nntp server 2.2.2.2\nenable secret Sup3rS3cret\nclock 11:00\nlogging host 10.0.0.9\n",
        &[],
        now() - 60,
    )
    .await;
    let versions = versions(&lab, &asset).await;
    let before = canonical_snapshot(&lab).await;
    let (status, body) = call(
        &app,
        "POST",
        &format!("{}/policies/{policy}/from-diff", lab.base()),
        Some(&lab.admin),
        &[],
        json!({"asset_id": asset, "from_version": versions[0], "to_version": versions[1]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let kinds: Vec<(&str, usize)> = candidates_of(&body)
        .iter()
        .map(|c| {
            (
                c["rule"]["kind"].as_str().expect("kind"),
                c["rule"]["lines"].as_array().expect("lines").len(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            ("lines_present", 1),
            ("lines_present", 1),
            ("lines_absent", 1)
        ]
    );
    let everything = body.to_string();
    for leaked in ["Sup3rS3cret", "public RO", "clock"] {
        assert!(!everything.contains(leaked), "{leaked}");
    }
    assert!(
        everything.contains("ntp server 2.2.2.2") && everything.contains("logging host 10.0.0.9")
    );
    assert_eq!(
        (
            body["skipped_sensitive"].as_u64(),
            body["skipped_volatile"].as_u64()
        ),
        (Some(2), Some(2))
    );
    assert_eq!(canonical_snapshot(&lab).await, before, "nothing is stored");
    let audit = lab.env.audit(&lab.org).await;
    let generated: Vec<&Value> = audit
        .iter()
        .filter(|(action, _)| action == "policy.diff_generated")
        .map(|(_, details)| details)
        .collect();
    assert_eq!(generated.len(), 1);
    assert_eq!(generated[0]["count"], json!(3));
    let all_audit = serde_json::to_string(&audit).expect("audit");
    for leaked in ["Sup3rS3cret", "ntp server", "logging host"] {
        assert!(!all_audit.contains(leaked), "{leaked}");
    }
}

#[tokio::test]
async fn a_secret_planted_in_a_simulated_configuration_is_nowhere_the_simulation_wrote_or_answered()
{
    let Some(lab) = Lab::new().await else { return };
    let app = app(&lab);
    let secret = "Sup3rS3cretPlanted";
    // A rule whose evidence would be the line itself: the engine must redact it before anything is kept.
    let policy = lab
        .policy(
            Lab::doc(
                json!([{"id": "no_secret_line", "title": "no enable secret", "kind": "lines_absent",
                "lines": [{"text": "enable secret", "match": "regex"}]}]),
            ),
            false,
        )
        .await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(
        &asset,
        &format!("hostname sw1\nenable secret {secret}\n"),
        &[],
        now() - 60,
    )
    .await;
    let id = asked(&lab, &app, &policy, json!("draft")).await;
    assert!(matches!(
        run(&lab, &id, &Options::default()).await,
        Outcome::Completed { .. }
    ));
    let (_, view) = read(&lab, &app, &lab.admin, &policy, &id).await;
    let (_, listed) = call(
        &app,
        "GET",
        &format!("{}/policies/{policy}/simulations/{id}/affected", lab.base()),
        Some(&lab.admin),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(counts(&view, "no_secret_line"), [0, 1, 0, 0, 0]);
    let mut stored = String::new();
    let mut tx = lab.env.owner().await;
    for table in ["policy_simulations", "policy_simulation_hits"] {
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT t::text FROM tarantula.{table} t WHERE t.organization_id=$1"
        )))
        .bind(&lab.org)
        .fetch_all(&mut *tx)
        .await
        .expect("rows");
        stored.push_str(&rows.join("\n"));
    }
    let answers = format!(
        "{view}{listed}{stored}{}",
        serde_json::to_string(&lab.env.audit(&lab.org).await).expect("audit")
    );
    assert!(!answers.contains(secret), "the secret leaked");
    // Control: the sweep CAN see it. The same text planted in a column of the table is found.
    sqlx::query("INSERT INTO tarantula.policy_simulation_hits(organization_id,simulation_id,rule_id,asset_id,outcome,severity,evidence) VALUES ($1,$2,'planted',$3,'violation','low',jsonb_build_object('planted',$4::text))")
        .bind(&lab.org)
        .bind(&id)
        .bind(&asset)
        .bind(secret)
        .execute(&mut *tx)
        .await
        .expect("plant");
    let planted: Vec<String> = sqlx::query_scalar(
        "SELECT t::text FROM tarantula.policy_simulation_hits t WHERE t.simulation_id=$1",
    )
    .bind(&id)
    .fetch_all(&mut *tx)
    .await
    .expect("rows");
    assert!(planted.join("\n").contains(secret));
}

/// Measurement, not a gate (`-- --ignored --nocapture`): a reference of the largest size the route reads
/// (4 MiB) with as many distinct first words as lines, the worst case for the grouping.
#[test]
#[ignore = "measurement"]
fn measure_a_reference_of_four_mebibytes_of_distinct_words() {
    let mut text = String::new();
    let mut n = 0_u32;
    while text.len() < 4 * 1024 * 1024 - 64 {
        text.push_str(&format!("word{n} value {n}\n"));
        n += 1;
    }
    let started = std::time::Instant::now();
    let found = from_reference(&text, &["^clock ".to_owned()]).expect("candidates");
    println!(
        "perf: {} lines, {} bytes, {} candidates, {} omitted, {:?} (profile dev)",
        n,
        text.len(),
        found.candidates.len(),
        found.omitted,
        started.elapsed()
    );
}

// =================================================================================================
// Review of the Senior (migration 0221)
// =================================================================================================

/// `how_many` assets of the organization that violate `telnet` (one hit each), by id.
async fn violators(lab: &Lab, how_many: usize) -> Vec<String> {
    let mut assets = Vec::new();
    for _ in 0..how_many {
        let asset = lab.asset(&["core"]).await;
        lab.collect(&asset, "transport input telnet\n", &[], now() - 60)
            .await;
        assets.push(asset);
    }
    assets.sort();
    assets
}

/// While the artifact is read, the lease of the simulation "expires" and another worker takes it over: the
/// worker that is reading finds out at its next write and stops (`Outcome::Lost`).
fn lose_the_lease_on_read(lab: &Lab, artifact: [u8; 16], simulation: &str) {
    let handle = tokio::runtime::Handle::current();
    let (migration, runtime, org, simulation) = (
        lab.env.db.migration.clone(),
        lab.env.db.runtime.clone(),
        lab.org.clone(),
        simulation.to_owned(),
    );
    lab.fake.on_read(
        artifact,
        Box::new(move || {
            handle.block_on(async {
                sqlx::query("UPDATE tarantula.policy_simulations SET claimed_until=clock_timestamp()-interval '1 minute' WHERE id=$1")
                    .bind(&simulation)
                    .execute(&migration)
                    .await
                    .expect("expire");
                let mut tx = runtime.begin().await.expect("tx");
                sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
                    .bind(&org)
                    .execute(&mut *tx)
                    .await
                    .expect("context");
                sqlx::query("SELECT * FROM tarantula.policy_simulation_claim($1,$2,300)")
                    .bind(&org)
                    .bind(&simulation)
                    .execute(&mut *tx)
                    .await
                    .expect("takeover");
                tx.commit().await.expect("commit");
            });
        }),
    );
}

/// What a simulation stored so far: the resume point, assets evaluated, hits and the evidence bytes of its
/// row, and the evidence bytes of its hits as the database measures them.
async fn stored(lab: &Lab, simulation: &str) -> (Option<String>, i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT s.resume_after, s.assets_evaluated, (SELECT count(*) FROM tarantula.policy_simulation_hits h WHERE h.simulation_id=s.id), s.evidence_bytes, \
         (SELECT COALESCE(sum(octet_length(h.evidence::text)),0)::bigint FROM tarantula.policy_simulation_hits h WHERE h.simulation_id=s.id) \
         FROM tarantula.policy_simulations s WHERE s.id=$1",
    )
    .bind(simulation)
    .fetch_one(&lab.env.db.migration)
    .await
    .expect("stored")
}

#[tokio::test]
async fn a_batch_is_written_in_parts_and_a_restart_resumes_after_the_last_part_with_exact_counts() {
    // The worker loses the simulation while it reads the third asset of ONE batch of five. What it already
    // WROTE is what survives: with a write per part (more than one hit, or more than one byte, waiting) the
    // first two assets are in the database; with one write per batch (the control) nothing is. One
    // organization per scenario (an organization holds two live simulations at most).
    for (label, options, written) in [
        (
            "hits",
            Options {
                flush_hits: 1,
                ..Options::default()
            },
            2,
        ),
        (
            "bytes",
            Options {
                flush_bytes: 1,
                ..Options::default()
            },
            2,
        ),
        (
            "control: the defaults write at the end of the batch",
            Options::default(),
            0,
        ),
    ] {
        let Some(lab) = Lab::new().await else { return };
        let app = app(&lab);
        let assets = violators(&lab, 5).await;
        let third = lab.sanitized_artifact(&assets[2]).await;
        let policy = lab.policy(Lab::doc(json!([telnet()])), false).await;
        let id = asked(&lab, &app, &policy, json!("draft")).await;
        lose_the_lease_on_read(&lab, third, &id);
        assert_eq!(run(&lab, &id, &options).await, Outcome::Lost, "{label}");
        let (resume_after, evaluated, hits, _, _) = stored(&lab, &id).await;
        assert_eq!((evaluated, hits), (written, written), "{label}");
        assert_eq!(
            resume_after,
            (written > 0).then(|| assets[1].clone()),
            "{label}"
        );
        if label != "hits" {
            continue;
        }
        // A restart (the new holder died too) resumes after the second asset: the other three are evaluated
        // once, and the totals are those of five assets, never double counted.
        lab.fake.on_read(third, Box::new(|| {}));
        sqlx::query("UPDATE tarantula.policy_simulations SET claimed_until=clock_timestamp()-interval '1 minute' WHERE id=$1")
            .bind(&id)
            .execute(&lab.env.db.migration)
            .await
            .expect("expire");
        assert_eq!(
            run(&lab, &id, &options).await,
            Outcome::Completed {
                evaluated: 3,
                errored: 0
            }
        );
        let (_, view) = read(&lab, &app, &lab.admin, &policy, &id).await;
        assert_eq!(view["assets_evaluated"], json!(5));
        assert_eq!(counts(&view, "telnet"), [0, 5, 0, 0, 0]);
        assert_eq!(rule(&view, "telnet")["kept"], json!(5));
        assert_eq!(rule(&view, "telnet")["truncated"], json!(false));
        let (_, evaluated, hits, row_bytes, hit_bytes) = stored(&lab, &id).await;
        assert_eq!((evaluated, hits), (5, 5));
        assert!(
            row_bytes > 0 && row_bytes == hit_bytes,
            "{row_bytes} vs {hit_bytes}"
        );
    }
}

#[tokio::test]
async fn a_simulation_keeps_evidence_up_to_its_ceiling_and_the_rest_is_truncated_with_exact_counts()
{
    let Some(lab) = Lab::new().await else { return };
    let app = app(&lab);
    let policy = lab.policy(Lab::doc(json!([telnet()])), false).await;
    violators(&lab, 4).await;
    // Control: the default ceiling keeps all four, and every hit weighs the same as the database measures.
    let whole = asked(&lab, &app, &policy, json!("draft")).await;
    assert!(matches!(
        run(&lab, &whole, &Options::default()).await,
        Outcome::Completed { .. }
    ));
    let (_, full) = read(&lab, &app, &lab.admin, &policy, &whole).await;
    assert_eq!(rule(&full, "telnet")["kept"], json!(4));
    assert_eq!(rule(&full, "telnet")["truncated"], json!(false));
    let (_, _, hits, row_bytes, hit_bytes) = stored(&lab, &whole).await;
    assert!(hits == 4 && row_bytes == hit_bytes && hit_bytes % 4 == 0);
    let size = hit_bytes / 4;
    // A ceiling of exactly two hits keeps two (the measure of the worker is the one of the database), and
    // one byte less keeps one: the counters stay exact and the rule says `truncated`.
    for (ceiling, kept) in [(2 * size, 2_u64), (2 * size - 1, 1)] {
        let id = asked(&lab, &app, &policy, json!("draft")).await;
        let options = Options {
            max_evidence_bytes: ceiling as u64,
            ..Options::default()
        };
        assert!(matches!(
            run(&lab, &id, &options).await,
            Outcome::Completed { .. }
        ));
        let (_, view) = read(&lab, &app, &lab.admin, &policy, &id).await;
        assert_eq!(
            counts(&view, "telnet"),
            [0, 4, 0, 0, 0],
            "ceiling {ceiling}"
        );
        assert_eq!(
            rule(&view, "telnet")["kept"],
            json!(kept),
            "ceiling {ceiling}"
        );
        assert_eq!(rule(&view, "telnet")["truncated"], json!(true));
        let (_, _, hits, row_bytes, hit_bytes) = stored(&lab, &id).await;
        assert_eq!(hits as u64, kept);
        assert_eq!(row_bytes, hit_bytes);
        assert!(row_bytes <= ceiling);
    }
}

/// The system's context (no person) in the organization of the lab.
async fn system_tx(lab: &Lab) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = lab.env.db.runtime.begin().await.expect("tx");
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&lab.org)
        .execute(&mut *tx)
        .await
        .expect("context");
    tx
}

fn code_of(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|e| e.code())
        .map(|code| code.into_owned())
}

/// A simulation asked for and claimed by the system (attempt 1), with `count` assets that have no work of
/// their own: the rows a worker would write hits for.
async fn claimed_with_assets(lab: &Lab, count: i64) -> (String, Vec<String>) {
    let app = app(lab);
    let policy = lab.policy(Lab::doc(json!([ntp()])), false).await;
    let id = asked(lab, &app, &policy, json!("draft")).await;
    let mut owner = lab.env.owner().await;
    let assets: Vec<String> = sqlx::query_scalar(
        "INSERT INTO tarantula.assets(organization_id,hostname,display_name,status) SELECT $1,'rev'||g||'.example.net','rev'||g,'active' FROM generate_series(1,$2) g RETURNING id",
    )
    .bind(&lab.org)
    .bind(count)
    .fetch_all(&mut *owner)
    .await
    .expect("assets");
    owner.commit().await.expect("commit");
    let mut tx = system_tx(lab).await;
    let claimed: Option<(String,)> =
        sqlx::query_as("SELECT r_policy_id FROM tarantula.policy_simulation_claim($1,$2,300)")
            .bind(&lab.org)
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await
            .expect("claim");
    tx.commit().await.expect("commit");
    assert!(claimed.is_some());
    (id, assets)
}

/// `progress` as attempt 1 with `rules` rules (`r0001`...) hit on each of `assets`, `declared` the `kept`
/// every rule declares; the evidence of each hit is `padding` bytes of text. Built in the database.
async fn progress_of(
    lab: &Lab,
    id: &str,
    assets: &[String],
    rules: std::ops::RangeInclusive<i32>,
    declared: i32,
    padding: i32,
) -> Result<bool, sqlx::Error> {
    let mut tx = system_tx(lab).await;
    let result = sqlx::query_scalar::<_, bool>(
        "SELECT tarantula.policy_simulation_progress($1,$2,1,NULL,0,0,0, \
           (SELECT COALESCE(jsonb_object_agg('r'||lpad(g::text,4,'0'), jsonb_build_object('kept', $5::int)), '{}'::jsonb) FROM generate_series($3::int,$4::int) g), \
           (SELECT COALESCE(jsonb_agg(jsonb_build_object('rule_id','r'||lpad(g::text,4,'0'),'asset_id',a,'outcome','violation','severity','low','reason',NULL,'evidence',jsonb_build_object('p',repeat('a',$6::int)))), '[]'::jsonb) \
              FROM generate_series($3::int,$4::int) g CROSS JOIN unnest($7::text[]) AS a), 300)",
    )
    .bind(&lab.org)
    .bind(id)
    .bind(*rules.start())
    .bind(*rules.end())
    .bind(declared)
    .bind(padding)
    .bind(assets)
    .fetch_one(&mut *tx)
    .await;
    if result.is_ok() {
        tx.commit().await.expect("commit");
    }
    result
}

#[tokio::test]
async fn the_database_checks_what_arrives_and_not_the_counter_the_worker_declares() {
    let Some(lab) = Lab::new().await else { return };
    let (id, assets) = claimed_with_assets(&lab, 2).await;
    let first = &assets[..1];
    // Control: one hit of one rule that declares one kept is what a worker writes.
    assert!(progress_of(&lab, &id, first, 1..=1, 1, 10).await.is_ok());
    // The same hit again would make two kept (the primary key refuses it anyway), so use the other asset and
    // lie: declaring that the rule keeps one (the stored count) when two will be stored, or three, or the
    // stored one while none arrives, or a rule the call has no hit for, or a rule it does not declare.
    let second = &assets[1..];
    for (what, declared) in [("fewer than stored + arriving", 1), ("more", 3)] {
        let refused = progress_of(&lab, &id, second, 1..=1, declared, 10)
            .await
            .expect_err(what);
        assert_eq!(code_of(&refused).as_deref(), Some("22023"), "{what}");
    }
    // An inflated counter of a rule nothing arrives for (rule 2 never kept anything).
    let mut tx = system_tx(&lab).await;
    let inflated = sqlx::query_scalar::<_, bool>(
        "SELECT tarantula.policy_simulation_progress($1,$2,1,NULL,0,0,0,'{\"r0001\":{\"kept\":1},\"r0002\":{\"kept\":7}}'::jsonb,'[]'::jsonb,300)",
    )
    .bind(&lab.org)
    .bind(&id)
    .fetch_one(&mut *tx)
    .await
    .expect_err("inflated");
    assert_eq!(code_of(&inflated).as_deref(), Some("22023"));
    drop(tx);
    // A hit of a rule the counters do not declare.
    let mut tx = system_tx(&lab).await;
    let undeclared = sqlx::query_scalar::<_, bool>(
        "SELECT tarantula.policy_simulation_progress($1,$2,1,NULL,0,0,0,'{\"r0001\":{\"kept\":1}}'::jsonb,jsonb_build_array(jsonb_build_object('rule_id','r0009','asset_id',$3::text,'outcome','violation','severity','low','reason',NULL,'evidence','{}'::jsonb)),300)",
    )
    .bind(&lab.org)
    .bind(&id)
    .bind(&second[0])
    .fetch_one(&mut *tx)
    .await
    .expect_err("undeclared");
    assert_eq!(code_of(&undeclared).as_deref(), Some("22023"));
    drop(tx);
    // Control: the honest second hit (stored 1 + arriving 1 = declared 2) is accepted, and nothing refused left
    // a trace: two hits are stored.
    assert!(progress_of(&lab, &id, second, 1..=1, 2, 10).await.is_ok());
    let (_, _, hits, _, _) = stored(&lab, &id).await;
    assert_eq!(hits, 2);
}

#[tokio::test]
async fn a_single_write_carries_at_most_two_thousand_hits() {
    let Some(lab) = Lab::new().await else { return };
    let (id, assets) = claimed_with_assets(&lab, 1).await;
    // 2 001 hits of 2 001 rules, each rule declaring its own `kept`: valid in every way but the size of the call.
    let refused = progress_of(&lab, &id, &assets, 1..=2001, 1, 10)
        .await
        .expect_err("too many");
    assert_eq!(code_of(&refused).as_deref(), Some("22023"));
    // Control: 2 000 are accepted.
    assert!(
        progress_of(&lab, &id, &assets, 1..=2000, 1, 10)
            .await
            .is_ok()
    );
    let (_, _, hits, _, _) = stored(&lab, &id).await;
    assert_eq!(hits, 2000);
}

/// Measurement of the cost is in the test below: 27 calls of 600 hits of about 4 KiB each.
#[tokio::test]
async fn the_database_refuses_a_simulation_that_passes_its_evidence_ceiling_whatever_the_worker_says()
 {
    let Some(lab) = Lab::new().await else { return };
    let (id, assets) = claimed_with_assets(&lab, 28).await;
    // Each hit weighs 4 089 bytes of `evidence::text`; a call of 600 rules on one asset is 2 453 400 bytes. The
    // ceiling is 64 MiB + 1 MiB (68 157 440): 27 calls are accepted (66 241 800), the 28th is not.
    for (n, asset) in assets.iter().enumerate().take(27) {
        let call = progress_of(
            &lab,
            &id,
            std::slice::from_ref(asset),
            1..=600,
            n as i32 + 1,
            4080,
        )
        .await;
        assert!(call.is_ok(), "call {}: {call:?}", n + 1);
    }
    let (_, _, hits, row_bytes, hit_bytes) = stored(&lab, &id).await;
    assert_eq!(
        (hits, row_bytes, hit_bytes),
        (27 * 600, 27 * 600 * 4089, 27 * 600 * 4089)
    );
    let refused = progress_of(&lab, &id, &assets[27..], 1..=600, 28, 4080)
        .await
        .expect_err("past the ceiling");
    assert_eq!(code_of(&refused).as_deref(), Some("22023"));
    // The refusal left nothing behind.
    let (_, _, hits, row_bytes, _) = stored(&lab, &id).await;
    assert_eq!((hits, row_bytes), (27 * 600, 27 * 600 * 4089));
}

#[tokio::test]
async fn the_listings_and_the_claim_of_the_worker_are_the_systems_and_a_stale_attempt_cannot_write()
{
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    let id = asked(lab, app, &w.policy, json!("draft")).await;
    // A person (an administrator of the organization) is refused by every routine of the worker, the listings
    // across organizations included; the system's context is not (the controls).
    let person = |sql: &'static str| {
        let id = id.clone();
        async move {
            let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
            sqlx::query(sql)
                .bind(&lab.org)
                .bind(&id)
                .execute(&mut *tx)
                .await
        }
    };
    for sql in [
        "SELECT * FROM tarantula.policy_simulation_claim($1,$2,300)",
        "SELECT * FROM tarantula.policy_simulation_scope_assets($1,$2,1,NULL,10)",
        "SELECT tarantula.policy_simulation_progress($1,$2,1,NULL,0,0,0,'{}'::jsonb,'[]'::jsonb,300)",
    ] {
        let error = person(sql).await.expect_err(sql);
        assert_eq!(code_of(&error).as_deref(), Some("42501"), "{sql}");
    }
    for sql in [
        "SELECT * FROM tarantula.policy_simulations_open(10)",
        "SELECT * FROM tarantula.policy_simulations_expired(10)",
    ] {
        let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
        let error = sqlx::query(sql).execute(&mut *tx).await.expect_err(sql);
        assert_eq!(code_of(&error).as_deref(), Some("42501"), "{sql}");
        drop(tx);
        // The global administrator is a person too.
        let mut tx = lab.env.runtime_tx(&lab.global, true, &lab.org).await;
        let error = sqlx::query(sql).execute(&mut *tx).await.expect_err(sql);
        assert_eq!(code_of(&error).as_deref(), Some("42501"), "global {sql}");
        drop(tx);
        // Control: the system lists them.
        let mut tx = lab.env.db.runtime.begin().await.expect("tx");
        assert!(
            sqlx::query(sql).execute(&mut *tx).await.is_ok(),
            "system {sql}"
        );
        drop(tx);
    }
    let listed: Vec<(String,)> =
        sqlx::query_as("SELECT r_id FROM tarantula.policy_simulations_open(1000)")
            .fetch_all(&lab.env.db.runtime)
            .await
            .expect("open");
    assert!(listed.iter().any(|(listed,)| *listed == id));
    // The system claims it once; a second claim of a live lease takes nothing.
    let claim = || async {
        let mut tx = system_tx(lab).await;
        let rows = sqlx::query("SELECT * FROM tarantula.policy_simulation_claim($1,$2,300)")
            .bind(&lab.org)
            .bind(&id)
            .fetch_all(&mut *tx)
            .await
            .expect("claim");
        tx.commit().await.expect("commit");
        rows.len()
    };
    assert_eq!((claim().await, claim().await), (1, 0));
    // A worker of another attempt cannot read the scope or write progress; attempt 1 can.
    for (sql, attempt) in [
        (
            "SELECT * FROM tarantula.policy_simulation_scope_assets($1,$2,$3,NULL,10)",
            7,
        ),
        (
            "SELECT tarantula.policy_simulation_progress($1,$2,$3,NULL,0,0,0,'{}'::jsonb,'[]'::jsonb,300)",
            7,
        ),
        (
            "SELECT * FROM tarantula.policy_simulation_scope_assets($1,$2,$3,NULL,10)",
            1,
        ),
        (
            "SELECT tarantula.policy_simulation_progress($1,$2,$3,NULL,0,0,0,'{}'::jsonb,'[]'::jsonb,300)",
            1,
        ),
    ] {
        let mut tx = system_tx(lab).await;
        let result = sqlx::query(sql)
            .bind(&lab.org)
            .bind(&id)
            .bind(attempt)
            .execute(&mut *tx)
            .await;
        match attempt {
            7 => assert_eq!(
                code_of(&result.expect_err(sql)).as_deref(),
                Some("PTS04"),
                "{sql}"
            ),
            _ => assert!(result.is_ok(), "{sql}: {result:?}"),
        }
    }
}

#[tokio::test]
async fn without_an_artifact_storage_a_simulation_is_not_accepted_and_leaves_nothing() {
    let Some(w) = world().await else { return };
    let lab = &w.lab;
    let without = common::app(lab.env.db.runtime.clone());
    let uri = format!("{}/policies/{}/simulate", lab.base(), w.policy);
    let one_key = key();
    let headers = [("Idempotency-Key", one_key.as_str())];
    let (status, body) = call(
        &without,
        "POST",
        &uri,
        Some(&lab.admin),
        &headers,
        json!({"source": "draft"}),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], json!("artifact_storage_unavailable"));
    // Control: with the storage the same request (same key: nothing was recorded) is accepted, and it is the
    // only simulation of the policy (the refusal did not take the policy's place).
    let (status, body) = call(
        &w.app,
        "POST",
        &uri,
        Some(&lab.admin),
        &headers,
        json!({"source": "draft"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.policy_simulations WHERE policy_id=$1")
            .bind(&w.policy)
            .fetch_one(&lab.env.db.migration)
            .await
            .expect("count");
    assert_eq!(count, 1);
}

#[tokio::test]
async fn a_version_that_points_at_another_representation_or_another_asset_is_never_read() {
    let Some(w) = world().await else { return };
    let (lab, app) = (&w.lab, &w.app);
    let uri = format!("{}/policies/{}/import-reference", lab.base(), w.policy);
    let import = || async {
        call(
            app,
            "POST",
            &uri,
            Some(&lab.admin),
            &[],
            json!({"asset_id": w.a}),
        )
        .await
    };
    // Control: the version of the asset is its sanitized representation, and it is read.
    let (status, body) = import().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let artifact = lab.sanitized_artifact(&w.a).await;
    let original_sha: String = sqlx::query_scalar(
        "SELECT encode(sha256,'hex') FROM tarantula.config_artifacts WHERE id=$1",
    )
    .bind(artifact.as_slice())
    .fetch_one(&lab.env.db.migration)
    .await
    .expect("sha");
    // The identity of an artifact is immutable by a trigger: the test lifts it for ONE transaction (nobody
    // else sees it lifted) to plant what a corrupted or hostile row would say.
    let edit = |clause: String| {
        let (migration, org) = (lab.env.db.migration.clone(), lab.org.clone());
        async move {
            let mut tx = migration.begin().await.expect("tx");
            sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                .execute(&mut *tx)
                .await
                .expect("context");
            for sql in [
                "ALTER TABLE tarantula.config_artifacts DISABLE TRIGGER config_artifacts_guard"
                    .to_owned(),
                format!(
                    "UPDATE tarantula.config_artifacts SET {clause} WHERE organization_id=$1 AND id=$2"
                ),
                "ALTER TABLE tarantula.config_artifacts ENABLE TRIGGER config_artifacts_guard"
                    .to_owned(),
            ] {
                let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.clone()));
                if sql.starts_with("UPDATE") {
                    query = query.bind(&org).bind(artifact.as_slice());
                }
                query.execute(&mut *tx).await.expect("plant");
            }
            tx.commit().await.expect("commit");
        }
    };
    // The artifact the version names says it is the normalized representation (which may hold what the model
    // missed): nothing of it is read. (The hash is changed too, so the row does not collide with the real
    // normalized one.)
    edit("representation='normalized', sha256=decode(repeat('ab',32),'hex')".to_owned()).await;
    let (status, body) = import().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    edit(format!(
        "representation='sanitized', sha256=decode('{original_sha}','hex')"
    ))
    .await;
    // The artifact belongs to another asset: not read either.
    edit(format!("asset_id='{}'", w.b)).await;
    let (status, body) = import().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    // Control: put back, it is read again.
    edit(format!("asset_id='{}'", w.a)).await;
    let (status, _) = import().await;
    assert_eq!(status, StatusCode::OK);
}

// =================================================================================================
// Pure, review of the Senior: an import is bounded whatever the input looks like
// =================================================================================================

#[test]
fn a_hostile_reference_of_minimal_refused_blocks_is_refused_before_the_parser_compiles_anything() {
    // Each block is a header and one line the document refuses (an invisible character): 5 000 of them.
    let hostile = "a\n \u{200b}\n".repeat(5_000);
    let found = from_reference(&hostile, &[]).expect("candidates");
    assert_eq!(found.parse_attempts, 0, "no pattern was compiled for them");
    assert_eq!(
        (found.candidates.len(), found.skipped_invalid, found.omitted),
        (0, 5_000, 0)
    );
    // Control: the same shape with ordinary lines reaches the parser once per candidate, and is accepted.
    let ordinary: String = (0..150)
        .map(|n| format!("interface Port{n}\n description d{n}\n"))
        .collect();
    let found = from_reference(&ordinary, &[]).expect("candidates");
    assert_safe_candidates(&found);
    assert_eq!(
        (
            found.candidates.len(),
            found.parse_attempts,
            found.skipped_invalid
        ),
        (150, 150, 0)
    );
    // The refused ones between good ones cost nothing and take nobody's place; the good ones stop at the
    // ceiling and the parser is never asked more often than there are candidates.
    let mixed = format!("{hostile}{}", {
        let more: String = (0..300)
            .map(|n| format!("interface Eth{n}\n description e{n}\n"))
            .collect();
        more
    });
    let found = from_reference(&mixed, &[]).expect("candidates");
    assert_eq!(
        (
            found.candidates.len(),
            found.parse_attempts,
            found.skipped_invalid,
            found.omitted
        ),
        (MAX_CANDIDATES, MAX_CANDIDATES, 5_000, 100)
    );
    assert!(found.parse_attempts <= policy_simulation::MAX_PARSE_ATTEMPTS);
}

#[test]
fn a_line_or_a_header_the_document_cannot_hold_is_refused_without_the_parser() {
    // A line of a configuration that is too long for a rule, a header too long for a pattern (every
    // character is escaped, so it grows), a header with a control character: all invalid, none parsed.
    let long_line = format!("hostname {}", "x".repeat(600));
    let long_header = format!("{}\n description d\n", "[".repeat(300));
    let control = "banner\u{7}x\n description d\n";
    for (what, text) in [
        ("line", long_line),
        ("header", long_header),
        ("control", control.to_owned()),
    ] {
        let found = from_reference(&text, &[]).expect("candidates");
        assert_eq!(found.parse_attempts, 0, "{what}");
        assert!(
            found.candidates.is_empty() && found.skipped_invalid >= 1,
            "{what}"
        );
    }
    // Control: a line and a header of the largest size the document accepts are candidates.
    let largest = format!(
        "hostname {}\ninterface {}\n description d\n",
        "x".repeat(500),
        "y".repeat(400)
    );
    let found = from_reference(&largest, &[]).expect("candidates");
    assert_eq!(
        (found.candidates.len(), found.parse_attempts),
        (2, 2),
        "{}",
        dump(&found)
    );
}

/// Measurement, not a gate (`-- --ignored --nocapture`): 4 MiB of the minimal refused blocks, the worst case of
/// the import before the review (each one used to compile a pattern).
#[test]
#[ignore = "measurement"]
fn measure_four_mebibytes_of_minimal_refused_blocks() {
    let block = "a\n \u{200b}\n";
    let text = block.repeat(4 * 1024 * 1024 / block.len());
    let started = std::time::Instant::now();
    let found = from_reference(&text, &[]).expect("candidates");
    println!(
        "perf: {} bytes, {} refused, {} parse attempts, {:?} (profile dev)",
        text.len(),
        found.skipped_invalid,
        found.parse_attempts,
        started.elapsed()
    );
}
