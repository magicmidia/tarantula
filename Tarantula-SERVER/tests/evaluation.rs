//! 04-T3: the evaluation of policies (DEC-015/105/129, CONTRATO-OND-04). What this proves against the real
//! database: every outcome is explained and a re-evaluation of the same inputs changes nothing (no row
//! rewritten, no change recorded); missing or old data is never conformance, and a stable configuration that
//! is collected every hour is judged by its COLLECTION, not by the age of its version; an exception exempts
//! until its instant and the violation that follows it is recorded again (no unique key on the fingerprint);
//! the evidence never carries a secret; a run evaluates the scope in batches, resumes, is cancelled and
//! survives a bad asset and a slow one (the watchdog records nothing); the consumer of the ingestion events
//! is idempotent; one organization never reads or writes another's results; and the tables hold their
//! guards against the application role and against the owner.

mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use std::time::Duration;

use evaluation_support::{GOOD, Lab, now};
use serde_json::{Value, json};
use tarantula_server::{
    config_ingest::Outcome as Ingest,
    evaluation::{self, Options},
};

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

fn outcome_of(result: &(String, Option<String>)) -> (&str, Option<&str>) {
    (result.0.as_str(), result.1.as_deref())
}

// -------------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_outcome_is_explained_and_the_same_inputs_change_nothing() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&["core"]).await;
    let conditional = json!({"id": "cond", "title": "edge only", "kind": "lines_present",
        "lines": [{"text": "x", "match": "exact"}],
        "when": [{"fact": "role", "op": "equals", "value": "edge"}]});
    let mtu = json!({"id": "mtu", "title": "MTU", "kind": "fact", "fact": "mtu", "op": "gte", "value": 1500});
    let policy = lab
        .policy(
            Lab::doc(json!([ntp(), telnet(), firmware(), mtu, conditional])),
            true,
        )
        .await;
    lab.collect(
        &asset,
        "hostname sw1\nntp server 192.0.2.1\ntransport input telnet\n",
        &[("firmware", json!("15.2")), ("role", json!("core"))],
        now() - 60,
    )
    .await;
    let first = lab
        .evaluate(&asset, &policy, None)
        .await
        .expect("evaluates");
    assert_eq!((first.changed, first.unchanged, first.removed), (5, 0, 0));
    let results = lab.results(&asset, &policy).await;
    let by_rule = |rule: &str| {
        results
            .iter()
            .find(|(id, _, _)| id == rule)
            .map(|(_, outcome, reason)| (outcome.clone(), reason.clone()))
            .expect("rule")
    };
    assert_eq!(outcome_of(&by_rule("ntp")), ("compliant", None));
    assert_eq!(outcome_of(&by_rule("telnet")), ("violation", None));
    assert_eq!(outcome_of(&by_rule("fw")), ("compliant", None));
    assert_eq!(
        outcome_of(&by_rule("mtu")),
        ("insufficient_data", Some("fact_missing"))
    );
    assert_eq!(
        outcome_of(&by_rule("cond")),
        ("not_applicable", Some("when_false"))
    );
    // The violation is explained by a code and carries the sanitized line, with its number.
    let mut tx = lab.env.owner().await;
    let evidence: Value = sqlx::query_scalar(
        "SELECT evidence FROM tarantula.compliance_results WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3 AND rule_id='telnet'",
    )
    .bind(&lab.org)
    .bind(&asset)
    .bind(&policy)
    .fetch_one(&mut *tx)
    .await
    .expect("evidence");
    assert_eq!(evidence["explanation"]["code"], json!("line_present"));
    assert_eq!(
        evidence["lines"],
        json!([{"line_no": 3, "text": "transport input telnet"}])
    );
    drop(tx);
    // Re-evaluating with the same inputs: nothing is written (the version of every row is the same) and no
    // change is recorded; only the stamp of the pair moves.
    let xmin = |lab: &Lab| {
        let (org, asset, policy) = (lab.org.clone(), asset.clone(), policy.clone());
        let pool = lab.env.db.migration.clone();
        async move {
            let mut tx = pool.begin().await.expect("tx");
            sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                .execute(&mut *tx)
                .await
                .expect("ctx");
            sqlx::query_scalar::<_, String>(
                "SELECT string_agg(xmin::text,',' ORDER BY rule_id) FROM tarantula.compliance_results WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3",
            )
            .bind(org)
            .bind(asset)
            .bind(policy)
            .fetch_one(&mut *tx)
            .await
            .expect("xmin")
        }
    };
    let before = xmin(&lab).await;
    let stamp = |lab: &Lab| {
        let (org, asset, policy) = (lab.org.clone(), asset.clone(), policy.clone());
        let pool = lab.env.db.migration.clone();
        async move {
            let mut tx = pool.begin().await.expect("tx");
            sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                .execute(&mut *tx)
                .await
                .expect("ctx");
            sqlx::query_scalar::<_, i64>(
                "SELECT floor(extract(epoch FROM last_evaluated_at))::bigint FROM tarantula.compliance_asset_state WHERE organization_id=$1 AND asset_id=$2 AND policy_id=$3",
            )
            .bind(org)
            .bind(asset)
            .bind(policy)
            .fetch_one(&mut *tx)
            .await
            .expect("stamp")
        }
    };
    let stamped = stamp(&lab).await;
    let second = lab
        .evaluate(&asset, &policy, Some(now() + 5))
        .await
        .expect("again");
    assert_eq!(
        (second.changed, second.unchanged, second.removed),
        (0, 5, 0)
    );
    assert_eq!(xmin(&lab).await, before);
    assert!(stamp(&lab).await > stamped);
    assert_eq!(
        lab.count(
            "SELECT count(*) FROM tarantula.compliance_changes WHERE organization_id=$1 AND asset_id=$2",
            &[&lab.org, &asset]
        )
        .await,
        5
    );
}

#[tokio::test]
async fn missing_or_old_data_is_never_conformance_and_a_stable_configuration_stays_valid() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(json!([ntp(), firmware()])), true).await;
    // No version, no fact: nothing is compliant.
    let bare = lab.asset(&["core"]).await;
    lab.evaluate(&bare, &policy, None).await.expect("bare");
    let results = lab.results(&bare, &policy).await;
    assert_eq!(
        outcome_of(&(results[0].1.clone(), results[0].2.clone())),
        ("insufficient_data", Some("fact_missing"))
    );
    assert_eq!(
        outcome_of(&(results[1].1.clone(), results[1].2.clone())),
        ("insufficient_data", Some("no_version"))
    );
    // Collected once, eight days ago: older than the 7 days of the default: insufficient, not compliant.
    let old = lab.asset(&["core"]).await;
    lab.collect(
        &old,
        GOOD,
        &[("firmware", json!("15.2"))],
        now() - 8 * 86_400,
    )
    .await;
    lab.evaluate(&old, &policy, None).await.expect("old");
    assert_eq!(
        outcome_of(&lab.outcome(&old, &policy, "ntp").await),
        ("insufficient_data", Some("stale"))
    );
    assert_eq!(
        outcome_of(&lab.outcome(&old, &policy, "fw").await),
        ("insufficient_data", Some("stale"))
    );
    // The same configuration, its version eight days old, collected successfully half an hour ago (nothing
    // changed, so no version and no `version_created` event): the age is that of the COLLECTION.
    let stable = lab.asset(&["core"]).await;
    lab.collect(
        &stable,
        GOOD,
        &[("firmware", json!("15.2"))],
        now() - 8 * 86_400,
    )
    .await;
    let refreshed = lab
        .collect(&stable, GOOD, &[("firmware", json!("15.2"))], now() - 1_800)
        .await;
    assert_eq!(refreshed.outcome, Ingest::Unchanged);
    lab.evaluate(&stable, &policy, None).await.expect("stable");
    assert_eq!(
        outcome_of(&lab.outcome(&stable, &policy, "ntp").await),
        ("compliant", None)
    );
    assert_eq!(
        outcome_of(&lab.outcome(&stable, &policy, "fw").await),
        ("compliant", None)
    );
    // A failed attempt on top of an old version says why it cannot decide.
    let failing = lab.asset(&["core"]).await;
    lab.collect(&failing, GOOD, &[], now() - 8 * 86_400).await;
    lab.fail(&failing, now() - 60, "auth_failed").await;
    lab.evaluate(&failing, &policy, None)
        .await
        .expect("failing");
    assert_eq!(
        outcome_of(&lab.outcome(&failing, &policy, "ntp").await),
        ("insufficient_data", Some("collection_failed"))
    );
}

#[tokio::test]
async fn a_violation_that_returns_after_an_exception_is_recorded_again() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&["core"]).await;
    let policy = lab.policy(Lab::doc(json!([telnet()])), true).await;
    lab.collect(&asset, "transport input telnet\n", &[], now() - 60)
        .await;
    lab.evaluate(&asset, &policy, None).await.expect("first");
    let exception = lab.exception(&policy, &asset, Some("telnet"), 3_600).await;
    lab.evaluate(&asset, &policy, Some(now() + 1))
        .await
        .expect("excepted");
    assert_eq!(
        outcome_of(&lab.outcome(&asset, &policy, "telnet").await),
        ("not_applicable", Some("excepted"))
    );
    lab.revoke_exception(&exception).await;
    lab.evaluate(&asset, &policy, Some(now() + 2))
        .await
        .expect("again");
    assert_eq!(
        outcome_of(&lab.outcome(&asset, &policy, "telnet").await),
        ("violation", None)
    );
    // Same version, same evidence: the third state has the fingerprint of the first, and it IS recorded.
    let trail = lab.changes(&asset, &policy, "telnet").await;
    assert_eq!(
        trail.iter().map(|c| c.1.as_str()).collect::<Vec<_>>(),
        ["violation", "not_applicable", "violation"]
    );
    assert_eq!(trail[0].3, trail[2].3);
    assert_ne!(trail[0].3, trail[1].3);
    assert_eq!(
        trail[2].2, trail[1].3,
        "the change starts from the CURRENT fingerprint"
    );
}

#[tokio::test]
async fn an_exception_is_valid_until_its_instant_a_missing_rule_is_ignored_and_the_sweep_ends_it() {
    let Some(lab) = Lab::new().await else { return };
    let asset = lab.asset(&["core"]).await;
    let policy = lab.policy(Lab::doc(json!([telnet(), ntp()])), true).await;
    lab.collect(&asset, "transport input telnet\n", &[], now() - 60)
        .await;
    // Valid for 20 s: judged at +5 s it exempts, judged at +30 s (the instant is an argument) it does not.
    lab.exception(&policy, &asset, Some("telnet"), 20).await;
    lab.exception(&policy, &asset, Some("ghost_rule"), 3_600)
        .await;
    lab.evaluate(&asset, &policy, Some(now() + 5))
        .await
        .expect("inside");
    assert_eq!(
        outcome_of(&lab.outcome(&asset, &policy, "telnet").await),
        ("not_applicable", Some("excepted"))
    );
    assert_eq!(
        outcome_of(&lab.outcome(&asset, &policy, "ntp").await),
        ("violation", None)
    );
    lab.evaluate(&asset, &policy, Some(now() + 30))
        .await
        .expect("after");
    assert_eq!(
        outcome_of(&lab.outcome(&asset, &policy, "telnet").await),
        ("violation", None)
    );
    // The sweep re-evaluates a pair whose result still says `excepted` although nothing exempts it now.
    let swept = lab.asset(&["core"]).await;
    lab.collect(&swept, "transport input telnet\n", &[], now() - 60)
        .await;
    lab.exception(&policy, &swept, None, 2).await;
    lab.evaluate(&swept, &policy, None).await.expect("excepted");
    assert_eq!(
        outcome_of(&lab.outcome(&swept, &policy, "telnet").await),
        ("not_applicable", Some("excepted"))
    );
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    let done = evaluation::sweep_expired_exceptions(
        &lab.env.db.runtime,
        &lab.backend,
        &Options::default(),
    )
    .await
    .expect("sweep");
    assert!(done >= 1);
    assert_eq!(
        outcome_of(&lab.outcome(&swept, &policy, "telnet").await),
        ("violation", None)
    );
}

#[tokio::test]
async fn an_altered_or_oversized_artifact_is_an_error_and_never_compliance() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(json!([telnet()])), true).await;
    let good = lab.asset(&["core"]).await;
    lab.collect(&good, "hostname a\n", &[], now() - 60).await;
    lab.evaluate(&good, &policy, None).await.expect("good");
    assert_eq!(
        outcome_of(&lab.outcome(&good, &policy, "telnet").await),
        ("compliant", None)
    );
    // The bytes the store serves are not the ones the database hashed.
    let altered = lab.asset(&["core"]).await;
    lab.collect(&altered, "hostname b\n", &[], now() - 60).await;
    let artifact: Vec<u8> = sqlx::query_scalar(
        "SELECT sanitized_artifact_id FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2",
    )
    .bind(&lab.org)
    .bind(&altered)
    .fetch_one(&lab.env.db.migration)
    .await
    .expect("artifact");
    lab.fake.tamper(artifact.try_into().expect("16 bytes"));
    lab.evaluate(&altered, &policy, None)
        .await
        .expect("altered");
    assert_eq!(
        outcome_of(&lab.outcome(&altered, &policy, "telnet").await),
        ("error", Some("version_unreadable"))
    );
    // A configuration larger than the ceiling is not even read.
    let huge = lab.asset(&["core"]).await;
    lab.collect_sized(&huge, "hostname c\n", now() - 60, 16 * 1024 * 1024 + 1)
        .await;
    lab.evaluate(&huge, &policy, None).await.expect("huge");
    assert_eq!(
        outcome_of(&lab.outcome(&huge, &policy, "telnet").await),
        ("error", Some("input_too_large"))
    );
}

/// Counts the rows of every table that could hold what a result or a run produces, with `needle` in them.
async fn sweep_for(lab: &Lab, needle: &str) -> i64 {
    let mut total = 0;
    for table in [
        "compliance_results",
        "compliance_changes",
        "compliance_asset_state",
        "compliance_daily",
        "evaluation_runs",
        "audit_events",
        "outbox",
    ] {
        let sql =
            format!("SELECT count(*) FROM tarantula.{table} t WHERE t::text LIKE '%' || $1 || '%'");
        let mut tx = lab.env.owner().await;
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(needle)
            .fetch_one(&mut *tx)
            .await
            .expect("sweep");
        total += count;
    }
    total
}

#[tokio::test]
async fn the_evidence_never_carries_a_secret_anywhere() {
    let Some(lab) = Lab::new().await else { return };
    let secret = format!("hunter2-{}", common::random_hex());
    let secret = secret.as_str();
    let asset = lab.asset(&["core"]).await;
    let leaking = json!({"id": "enable", "title": "No enable secret", "kind": "lines_absent",
        "lines": [{"text": "^enable secret ", "match": "regex"}]});
    let policy = lab.policy(Lab::doc(json!([leaking, telnet()])), true).await;
    // The sanitized representation should not hold it, but this is the net under the redaction.
    lab.collect(
        &asset,
        &format!("hostname sw\nenable secret {secret}\nbanner ok\n"),
        &[],
        now() - 60,
    )
    .await;
    lab.evaluate(&asset, &policy, None)
        .await
        .expect("evaluates");
    assert_eq!(
        outcome_of(&lab.outcome(&asset, &policy, "enable").await),
        ("violation", None)
    );
    let mut tx = lab.env.owner().await;
    let evidence: Value = sqlx::query_scalar(
        "SELECT evidence FROM tarantula.compliance_results WHERE organization_id=$1 AND asset_id=$2 AND rule_id='enable'",
    )
    .bind(&lab.org)
    .bind(&asset)
    .fetch_one(&mut *tx)
    .await
    .expect("evidence");
    drop(tx);
    assert_eq!(
        evidence["lines"],
        json!([{"line_no": 2, "text": "[redacted:suspected_secret]"}])
    );
    assert_eq!(evidence["redacted"], json!(1));
    // Every table that could hold it, and what the API answers.
    assert_eq!(sweep_for(&lab, secret).await, 0);
    let (status, body) = lab
        .get(
            &lab.reader,
            &format!("{}/assets/{asset}/compliance", lab.base()),
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert!(!body.to_string().contains(secret));
    assert!(body.to_string().contains("redacted:suspected_secret"));
    // The control: the sweep FINDS it when it is planted where the evidence goes.
    let mut tx = lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.compliance_results(organization_id,asset_id,policy_id,rule_id,outcome,severity,fingerprint,evidence,policy_revision,since) VALUES ($1,$2,$3,'planted','violation','low',$4,$5,1,clock_timestamp())")
        .bind(&lab.org)
        .bind(&asset)
        .bind(&policy)
        .bind(evaluation_support::sha(b"planted").as_slice())
        .bind(json!({"lines": [{"line_no": 1, "text": secret}]}))
        .execute(&mut *tx)
        .await
        .expect("plant");
    tx.commit().await.expect("commit plant");
    assert!(sweep_for(&lab, secret).await >= 1);
}
