//! 04-T3: measurement of the evaluation on a disposable database (DEC-015: the 10 000 assets x 60 rules of
//! the contract is a HYPOTHESIS, not a capacity). The number of assets comes from `EVAL_PERF_ASSETS`
//! (default 12, so that the suite stays fast); the result goes to stderr and, when
//! `EVAL_PERF_OUT` names a file, to it. What it asserts is only what must hold at ANY size: every pair
//! is evaluated, the second pass writes nothing, and the trail has one change per rule.

mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::time::Instant;

use evaluation_support::{Lab, now};
use serde_json::{Value, json};
use tarantula_server::evaluation::{Options, RunOutcome, process_run};

/// 60 rules of the four kinds the engine has.
fn rules() -> Value {
    let mut rules = Vec::new();
    for index in 0..20 {
        rules.push(
            json!({"id": format!("p{index}"), "title": "present", "kind": "lines_present",
            "lines": [{"text": format!("ntp server 192.0.2.{index}"), "match": "exact"}]}),
        );
        rules.push(
            json!({"id": format!("a{index}"), "title": "absent", "kind": "lines_absent",
            "lines": [{"text": format!("^(no )?service legacy-{index}\\b"), "match": "regex"}]}),
        );
    }
    for index in 0..10 {
        rules.push(
            json!({"id": format!("c{index}"), "title": "count", "kind": "count",
            "pattern": format!("^interface Gi1/0/{index}\\d*$"), "min": 1}),
        );
        rules.push(
            json!({"id": format!("f{index}"), "title": "fact", "kind": "fact",
            "fact": "firmware", "op": "matches", "value": format!("^15\\.{index}")}),
        );
    }
    Value::Array(rules)
}

/// About 300 lines, in the shape of a switch configuration.
fn configuration(variant: usize) -> String {
    let mut text = format!("hostname sw{variant}\n");
    for index in 0..20 {
        text.push_str(&format!("ntp server 192.0.2.{index}\n"));
    }
    for index in 0..120 {
        text.push_str(&format!("interface Gi1/0/{index}\n description port {index}\n switchport mode access\n no shutdown\n"));
    }
    text
}

#[tokio::test]
async fn measure_the_evaluation_of_many_assets_by_sixty_rules() {
    let Some(lab) = Lab::new().await else { return };
    let assets: usize = std::env::var("EVAL_PERF_ASSETS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(12);
    let mut ids = Vec::with_capacity(assets);
    let setup = Instant::now();
    for index in 0..assets {
        let asset = lab.asset(&["core"]).await;
        lab.collect(
            &asset,
            &configuration(index),
            &[("firmware", json!("15.3(2)"))],
            now() - 60,
        )
        .await;
        ids.push(asset);
    }
    let setup = setup.elapsed();
    let policy = lab.policy(Lab::doc(rules()), true).await;
    let run = lab
        .run(&policy, 1, "pending")
        .await
        .expect("the run of the publication");
    let options = Options {
        batch: 200,
        ..Options::default()
    };
    let started = Instant::now();
    let done = process_run(&lab.env.db.runtime, &lab.backend, &lab.org, &run, &options).await;
    let first = started.elapsed();
    assert_eq!(
        done,
        Ok(RunOutcome::Finished {
            evaluated: assets as i64,
            errored: 0,
            aborted: 0
        })
    );
    let rows = lab
        .count(
            "SELECT count(*) FROM tarantula.compliance_results WHERE organization_id=$1",
            &[&lab.org],
        )
        .await;
    let changes = lab
        .count(
            "SELECT count(*) FROM tarantula.compliance_changes WHERE organization_id=$1",
            &[&lab.org],
        )
        .await;
    assert_eq!(
        (rows, changes),
        ((assets * 60) as i64, (assets * 60) as i64)
    );
    // The second pass: the same inputs, so nothing is written but the stamp of each pair.
    let again = tarantula_server::evaluation::request_run(
        &lab.env.db.runtime,
        &lab.org,
        &policy,
        "schedule",
    )
    .await
    .expect("run");
    let started = Instant::now();
    let done = process_run(
        &lab.env.db.runtime,
        &lab.backend,
        &lab.org,
        &again,
        &options,
    )
    .await;
    let second = started.elapsed();
    assert_eq!(
        done,
        Ok(RunOutcome::Finished {
            evaluated: assets as i64,
            errored: 0,
            aborted: 0
        })
    );
    let after = lab
        .count(
            "SELECT count(*) FROM tarantula.compliance_changes WHERE organization_id=$1",
            &[&lab.org],
        )
        .await;
    assert_eq!(after, changes, "the second pass records no change");
    let line = format!(
        "perf: assets={assets} rules=60 pairs={} setup={:.1}s first_pass={:.2}s ({:.1} assets/s, {:.0} results/s, {changes} changes) second_pass={:.2}s ({:.1} assets/s) profile={}",
        assets * 60,
        setup.as_secs_f64(),
        first.as_secs_f64(),
        assets as f64 / first.as_secs_f64(),
        (assets * 60) as f64 / first.as_secs_f64(),
        second.as_secs_f64(),
        assets as f64 / second.as_secs_f64(),
        if cfg!(debug_assertions) {
            "dev"
        } else {
            "release"
        },
    );
    eprintln!("{line}");
    if let Ok(path) = std::env::var("EVAL_PERF_OUT") {
        std::fs::write(path, format!("{line}\n")).expect("write the measurement");
    }
    drop(ids);
}
