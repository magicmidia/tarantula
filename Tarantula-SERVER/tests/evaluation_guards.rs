//! 04-T3: what the database itself guarantees about the compliance tables. The application role only reads;
//! the owner cannot rewrite or truncate the trail, the closed-day aggregate or a final run, and cannot write
//! a result again with the same fingerprint; the routines demand the organization context; every function
//! of the area has a fixed search_path and no `EXECUTE` for PUBLIC; row security is FORCED; a slower worker
//! with older inputs, a revision that is no longer current and an incomplete set of results cannot write; a
//! rule that left the revision leaves the current state on record; and the closed-day aggregate is rebuilt
//! from the trail, once, and never changes.

mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use evaluation_support::{GOOD, Lab, now};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use tarantula_server::evaluation::{self, EvaluationError};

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

/// The SQLSTATE of the first statement of `sql` that fails in `tx`, or `None` when it runs.
async fn state_of(tx: &mut Transaction<'static, Postgres>, sql: &str) -> Option<String> {
    match sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&mut **tx)
        .await
    {
        Ok(_) => None,
        Err(sqlx::Error::Database(error)) => error.code().map(|code| code.to_string()),
        Err(other) => panic!("not a database error: {other}"),
    }
}

/// A policy with a result of one asset in the tables.
async fn seeded() -> Option<(Lab, String, String)> {
    let lab = Lab::new().await?;
    let policy = lab.policy(Lab::doc(json!([ntp(), telnet()])), true).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(
        &asset,
        "ntp server 192.0.2.1\ntransport input telnet\n",
        &[],
        now() - 60,
    )
    .await;
    lab.evaluate(&asset, &policy, None)
        .await
        .expect("evaluates");
    Some((lab, policy, asset))
}

const TABLES: [(&str, &str); 5] = [
    (
        "compliance_results",
        "UPDATE tarantula.compliance_results SET since = since",
    ),
    (
        "compliance_asset_state",
        "UPDATE tarantula.compliance_asset_state SET policy_revision = policy_revision",
    ),
    (
        "compliance_changes",
        "UPDATE tarantula.compliance_changes SET severity = severity",
    ),
    (
        "compliance_daily",
        "UPDATE tarantula.compliance_daily SET total = total",
    ),
    (
        "evaluation_runs",
        "UPDATE tarantula.evaluation_runs SET attempts = attempts",
    ),
];

/// The rows of `compliance_results` that a member of the organization sees (runtime role, its context).
async fn visible(lab: &Lab) -> i64 {
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    sqlx::query_scalar("SELECT count(*) FROM tarantula.compliance_results")
        .fetch_one(&mut *tx)
        .await
        .expect("count")
}

#[tokio::test]
async fn the_application_role_only_reads_the_compliance_tables() {
    let Some((lab, _, _)) = seeded().await else {
        return;
    };
    for (table, update) in TABLES {
        let writes = [
            update.to_owned(),
            format!("INSERT INTO tarantula.{table} DEFAULT VALUES"),
            format!("DELETE FROM tarantula.{table}"),
            format!("TRUNCATE tarantula.{table}"),
        ];
        for sql in &writes {
            let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
            assert_eq!(
                state_of(&mut tx, sql).await.as_deref(),
                Some("42501"),
                "{sql}"
            );
        }
        // The control: the same role, the same context, reads.
        let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
        let read = format!("SELECT count(*) FROM tarantula.{table}");
        assert_eq!(state_of(&mut tx, &read).await, None);
    }
}

#[tokio::test]
async fn the_owner_cannot_rewrite_the_history_a_final_run_or_a_result_with_the_same_fingerprint() {
    let Some((lab, policy, asset)) = seeded().await else {
        return;
    };
    // The control first: the owner CAN insert a change (it is the routine's own act) and a daily row.
    let mut tx = lab.env.owner().await;
    sqlx::query("INSERT INTO tarantula.compliance_changes(organization_id,asset_id,policy_id,rule_id,from_outcome,to_outcome,to_fingerprint,policy_revision,severity) VALUES ($1,'planted',$2,'ntp',NULL,'compliant',$3,1,'low')")
        .bind(&lab.org)
        .bind(&policy)
        .bind(evaluation_support::sha(b"p").as_slice())
        .execute(&mut *tx)
        .await
        .expect("insert");
    sqlx::query("INSERT INTO tarantula.compliance_daily(organization_id,day,policy_id,severity,outcome,total) VALUES ($1,DATE '2001-01-01',$2,'low','compliant',1)")
        .bind(&lab.org)
        .bind(&policy)
        .execute(&mut *tx)
        .await
        .expect("insert daily");
    tx.commit().await.expect("commit");
    for sql in [
        "UPDATE tarantula.compliance_changes SET severity='low'",
        "DELETE FROM tarantula.compliance_changes",
        "TRUNCATE tarantula.compliance_changes",
        "UPDATE tarantula.compliance_daily SET total=2",
        "DELETE FROM tarantula.compliance_daily",
        "TRUNCATE tarantula.compliance_daily",
        "TRUNCATE tarantula.compliance_results",
        "TRUNCATE tarantula.compliance_asset_state",
        "TRUNCATE tarantula.evaluation_runs",
        "DELETE FROM tarantula.evaluation_runs",
    ] {
        let mut tx = lab.env.owner().await;
        assert_eq!(
            state_of(&mut tx, sql).await.as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    // A result is written again only with ANOTHER fingerprint, and never moves to another identity.
    let mut tx = lab.env.owner().await;
    assert_eq!(
        state_of(
            &mut tx,
            "UPDATE tarantula.compliance_results SET since=clock_timestamp()"
        )
        .await
        .as_deref(),
        Some("42501")
    );
    let mut tx = lab.env.owner().await;
    assert_eq!(
        state_of(&mut tx, "UPDATE tarantula.compliance_results SET fingerprint=sha256('other'::bytea),rule_id='ntp'").await.as_deref(),
        Some("42501"),
        "the identity is part of the guard"
    );
    let mut tx = lab.env.owner().await;
    assert_eq!(
        state_of(&mut tx, "UPDATE tarantula.compliance_results SET fingerprint=sha256('other'::bytea) WHERE rule_id='ntp'").await,
        None,
        "the control: another fingerprint is a write"
    );
    drop(tx);
    // A run: pending -> running is a move, running -> pending is not, and a final run is final.
    let run = lab
        .run(&policy, 1, "pending")
        .await
        .expect("the run of the publication");
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.evaluation_runs SET status='running',claimed_until=clock_timestamp() WHERE id=$1")
        .bind(&run)
        .execute(&mut *tx)
        .await
        .expect("pending -> running");
    assert_eq!(
        state_of(
            &mut tx,
            "UPDATE tarantula.evaluation_runs SET status='pending' WHERE status='running'"
        )
        .await
        .as_deref(),
        Some("42501")
    );
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.evaluation_runs SET status='running',claimed_until=clock_timestamp() WHERE id=$1")
        .bind(&run)
        .execute(&mut *tx)
        .await
        .expect("again");
    sqlx::query("UPDATE tarantula.evaluation_runs SET status='finished',finished_at=clock_timestamp() WHERE id=$1")
        .bind(&run)
        .execute(&mut *tx)
        .await
        .expect("finish");
    tx.commit().await.expect("commit");
    let mut tx = lab.env.owner().await;
    assert_eq!(
        state_of(
            &mut tx,
            "UPDATE tarantula.evaluation_runs SET attempts=9 WHERE status='finished'"
        )
        .await
        .as_deref(),
        Some("42501")
    );
    let _ = asset;
}

#[tokio::test]
async fn the_routines_need_the_context_the_catalog_is_closed_and_row_security_is_forced() {
    let Some((lab, policy, asset)) = seeded().await else {
        return;
    };
    let call =
        "SELECT * FROM tarantula.compliance_record($1,$2,$3,1,clock_timestamp(),'[{}]'::jsonb)";
    // The context is another organization's: refused. No context at all: refused.
    let mut tx = lab
        .env
        .runtime_tx(&lab.other_admin, false, &lab.other_org)
        .await;
    let refused = sqlx::query(call)
        .bind(&lab.org)
        .bind(&asset)
        .bind(&policy)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(&refused, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("PTA20")),
        "{refused:?}"
    );
    drop(tx);
    let mut bare = lab.env.db.runtime.begin().await.expect("tx");
    let refused = sqlx::query(call)
        .bind(&lab.org)
        .bind(&asset)
        .bind(&policy)
        .execute(&mut *bare)
        .await;
    assert!(
        matches!(&refused, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("PTA20")),
        "{refused:?}"
    );
    drop(bare);
    // A session of a person never writes: the writers are the work of the consumer and the worker. The
    // control is the very same call without a user (the consumer's context), which the evaluation suites make.
    for sql in [
        "SELECT * FROM tarantula.compliance_record($1,$2,$3,1,clock_timestamp(),'[{}]'::jsonb)",
        "SELECT tarantula.evaluation_run_claim($1,$2||$3,60)",
        "SELECT tarantula.evaluation_run_finish($1,$2||$3,1,'finished')",
        "SELECT tarantula.evaluation_run_renew($1,$2||$3,1,60)",
        "SELECT tarantula.evaluation_run_progress($1,$2||$3,1,NULL,0,0,0,60)",
        "SELECT tarantula.compliance_prune_scope($1,$3,1,10) WHERE $2::text IS NOT NULL",
        "SELECT tarantula.compliance_retired_sweep(10) WHERE $1::text <> $2::text AND $3::text IS NOT NULL",
        "SELECT tarantula.compliance_daily_rollup($1,DATE '2001-01-01') WHERE $2::text <> $3::text",
    ] {
        let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
        let refused = sqlx::query(sql)
            .bind(&lab.org)
            .bind(&asset)
            .bind(&policy)
            .execute(&mut *tx)
            .await;
        assert!(
            matches!(&refused, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42501")),
            "{sql}: {refused:?}"
        );
    }
    // The internal helpers are not callable by the application role.
    let mut tx = lab.env.runtime_tx(&lab.admin, false, &lab.org).await;
    assert_eq!(
        state_of(
            &mut tx,
            "SELECT tarantula.compliance_in_scope('{}'::jsonb,'[]'::jsonb,NULL,NULL)"
        )
        .await
        .as_deref(),
        Some("42501")
    );
    drop(tx);
    // Every function of the area: a fixed search_path and no EXECUTE for PUBLIC.
    let functions: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT p.proname::text, COALESCE(array_to_string(p.proconfig,',') LIKE '%search_path=%',false), has_function_privilege('public', p.oid, 'EXECUTE') \
         FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace \
         WHERE n.nspname='tarantula' AND (p.proname LIKE 'compliance\\_%' OR p.proname LIKE 'evaluation\\_%')",
    )
    .fetch_all(&lab.env.db.migration)
    .await
    .expect("catalog");
    assert!(
        functions.len() >= 20,
        "the whole area is checked ({} functions)",
        functions.len()
    );
    for (name, fixed, public) in &functions {
        assert!(*fixed, "{name} has no fixed search_path");
        assert!(!*public, "{name} is executable by PUBLIC");
    }
    // Row security is enabled AND forced on every table of the area.
    let tables: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT c.relname::text,c.relrowsecurity,c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='tarantula' AND c.relname IN ('compliance_results','compliance_asset_state','compliance_changes','compliance_daily','evaluation_runs')",
    )
    .fetch_all(&lab.env.db.migration)
    .await
    .expect("tables");
    assert_eq!(tables.len(), 5);
    assert!(
        tables
            .iter()
            .all(|(_, enabled, forced)| *enabled && *forced),
        "{tables:?}"
    );
    // Reading follows the policies: the context and an ACTIVE organization.
    assert_eq!(
        visible(&lab).await,
        2,
        "the control: a member of an active organization reads"
    );
    lab.env.set_org_status(&lab.org, "suspended").await;
    assert_eq!(
        visible(&lab).await,
        0,
        "a suspended organization is not readable by its members"
    );
    lab.env.set_org_status(&lab.org, "active").await;
    assert_eq!(visible(&lab).await, 2);
}

#[tokio::test]
async fn an_older_evaluation_a_far_instant_a_stale_revision_and_an_incomplete_set_cannot_write() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab.policy(Lab::doc(json!([ntp(), telnet()])), true).await;
    let asset = lab.asset(&["core"]).await;
    lab.collect(&asset, GOOD, &[], now() - 60).await;
    // A newer evaluation is recorded; one with an older instant (a slower worker) is refused, and the
    // control with a newer one is not.
    lab.evaluate(&asset, &policy, Some(now() + 30))
        .await
        .expect("newer");
    assert_eq!(
        lab.evaluate(&asset, &policy, Some(now())).await,
        Err(EvaluationError::Newer)
    );
    lab.evaluate(&asset, &policy, Some(now() + 31))
        .await
        .expect("newest");
    // The instant comes from the central clock: far from it, in either direction, is refused.
    assert_eq!(
        lab.evaluate(&asset, &policy, Some(now() - 3_600)).await,
        Err(EvaluationError::Invalid)
    );
    assert_eq!(
        lab.evaluate(&asset, &policy, Some(now() + 3_600)).await,
        Err(EvaluationError::Invalid)
    );
    // Revision 2 replaces `telnet` by `fw`.
    assert_eq!(
        lab.publish_next(&policy, Lab::doc(json!([ntp(), firmware()])))
            .await,
        2
    );
    let stale = |sql: &'static str| {
        let (lab, policy, asset) = (&lab, policy.clone(), asset.clone());
        async move {
            let mut tx = lab.env.db.runtime.begin().await.expect("tx");
            sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
                .bind(&lab.org)
                .execute(&mut *tx)
                .await
                .expect("ctx");
            match sqlx::query(sql)
                .bind(&lab.org)
                .bind(&asset)
                .bind(&policy)
                .execute(&mut *tx)
                .await
            {
                Ok(_) => None,
                Err(sqlx::Error::Database(e)) => e.code().map(|c| c.to_string()),
                Err(other) => panic!("{other}"),
            }
        }
    };
    // The revision a worker started with is no longer the current one; and the results are exactly the
    // rules of the revision (one missing is refused).
    assert_eq!(
        stale(
            "SELECT * FROM tarantula.compliance_record($1,$2,$3,1,clock_timestamp(),'[{}]'::jsonb)"
        )
        .await
        .as_deref(),
        Some("PTA41")
    );
    assert_eq!(
        stale("SELECT * FROM tarantula.compliance_record($1,$2,$3,2,clock_timestamp(),'[{\"rule_id\":\"ntp\"}]'::jsonb)").await.as_deref(),
        Some("PTA42")
    );
    // The new revision is evaluated: `fw` has no fact (insufficient), `ntp` stays, `telnet` is removed from
    // the current state and the removal is on record.
    let report = lab
        .evaluate(&asset, &policy, Some(now() + 32))
        .await
        .expect("revision 2");
    assert_eq!((report.removed, report.changed), (1, 2));
    let rules: Vec<String> = lab
        .results(&asset, &policy)
        .await
        .into_iter()
        .map(|(rule, _, _)| rule)
        .collect();
    assert_eq!(rules, ["fw", "ntp"]);
    let trail = lab.changes(&asset, &policy, "telnet").await;
    assert_eq!(trail.last().map(|c| c.1.as_str()), Some("removed"));
    assert_eq!(trail.last().and_then(|c| c.3.clone()), None);
    // A policy that does not exist in the organization is nothing to evaluate, not an error.
    assert!(
        lab.evaluate(&asset, "no-such-policy", None)
            .await
            .expect("skipped")
            .skipped
    );
    let _ = evaluation::BATCH;
}

#[tokio::test]
async fn the_closed_day_aggregate_is_rebuilt_from_the_trail_once_and_never_changes() {
    let Some(lab) = Lab::new().await else { return };
    let policy = lab
        .policy(Lab::doc(json!([ntp(), telnet(), firmware()])), true)
        .await;
    // Two days of history planted in the trail (the trail is append-only: the owner can insert).
    let plant = |rule: &'static str,
                 from: Option<&'static str>,
                 to: &'static str,
                 severity: &'static str,
                 days_ago: i32| {
        let (lab, policy) = (&lab, policy.clone());
        async move {
            let mut tx = lab.env.owner().await;
            sqlx::query("INSERT INTO tarantula.compliance_changes(organization_id,asset_id,policy_id,rule_id,from_outcome,to_outcome,to_fingerprint,policy_revision,severity,at) VALUES ($1,'planted-asset',$2,$3,$4,$5,CASE WHEN $5='removed' THEN NULL ELSE sha256(convert_to($3||$5,'UTF8')) END,1,$6,(((clock_timestamp() AT TIME ZONE 'UTC')::date - $7::int)::timestamp + interval '12 hours') AT TIME ZONE 'UTC')")
                .bind(&lab.org)
                .bind(&policy)
                .bind(rule)
                .bind(from)
                .bind(to)
                .bind(severity)
                .bind(days_ago)
                .execute(&mut *tx)
                .await
                .expect("plant");
            tx.commit().await.expect("commit");
        }
    };
    plant("ntp", None, "violation", "critical", 2).await;
    plant("telnet", None, "violation", "low", 2).await;
    plant("ntp", Some("violation"), "compliant", "critical", 1).await;
    plant("fw", None, "compliant", "medium", 1).await;
    plant("telnet", Some("violation"), "removed", "low", 1).await;
    let pool = &lab.env.db.runtime;
    let inserted = evaluation::rollup_closed_days(pool).await.expect("rollup");
    assert!(inserted >= 4);
    let daily = |lab: &Lab| {
        let org = lab.org.clone();
        let pool = lab.env.db.migration.clone();
        async move {
            let mut tx = pool.begin().await.expect("tx");
            sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                .execute(&mut *tx)
                .await
                .expect("ctx");
            sqlx::query_as::<_, (i32, String, String, i32)>(
                "SELECT (((clock_timestamp() AT TIME ZONE 'UTC')::date) - day)::int,severity,outcome,total FROM tarantula.compliance_daily WHERE organization_id=$1 ORDER BY day,severity,outcome",
            )
            .bind(org)
            .fetch_all(&mut *tx)
            .await
            .expect("daily")
        }
    };
    // The state at the END of each day: two days ago both rules violated; yesterday `ntp` is compliant,
    // `fw` is new and `telnet` is gone (a removed rule is not counted).
    let expected = vec![
        (2, "critical".to_owned(), "violation".to_owned(), 1),
        (2, "low".to_owned(), "violation".to_owned(), 1),
        (1, "critical".to_owned(), "compliant".to_owned(), 1),
        (1, "medium".to_owned(), "compliant".to_owned(), 1),
    ];
    let mut found = daily(&lab).await;
    found.sort_by_key(|row| (-row.0, row.1.clone()));
    assert_eq!(found, expected);
    // A second pass inserts nothing for this organization, and the rows never change (the owner too).
    evaluation::rollup_closed_days(pool).await.expect("again");
    assert_eq!(daily(&lab).await.len(), 4);
    let mut tx = lab.env.owner().await;
    assert_eq!(
        state_of(
            &mut tx,
            "UPDATE tarantula.compliance_daily SET total=total+1"
        )
        .await
        .as_deref(),
        Some("42501")
    );
    // Only a CLOSED day is aggregated: today and the future are refused.
    for offset in ["0", "1"] {
        // The consumer's context: the organization and no user (a session is refused before the day).
        let mut tx = lab.env.db.runtime.begin().await.expect("tx");
        sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
            .bind(&lab.org)
            .execute(&mut *tx)
            .await
            .expect("ctx");
        let refused = sqlx::query("SELECT tarantula.compliance_daily_rollup($1,(clock_timestamp() AT TIME ZONE 'UTC')::date + $2::int)")
            .bind(&lab.org)
            .bind(offset.parse::<i32>().expect("int"))
            .execute(&mut *tx)
            .await;
        assert!(
            matches!(&refused, Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("PTA45")),
            "{offset}: {refused:?}"
        );
    }
    // The summary shows the trend, labelled UTC, with the percentage over what was decided.
    let (status, body) = lab
        .get(
            &lab.reader,
            &format!("{}/compliance/summary?days=7", lab.base()),
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let trend = body["trend"].as_array().expect("trend");
    assert_eq!(trend.len(), 2);
    assert_eq!(
        (
            trend[0]["violation"].clone(),
            trend[0]["percent_compliant"].clone()
        ),
        (json!(2), json!(0.0))
    );
    assert_eq!(
        (
            trend[1]["compliant"].clone(),
            trend[1]["percent_compliant"].clone()
        ),
        (json!(2), json!(100.0))
    );
    assert!(trend[0]["day"].as_str().expect("day") < trend[1]["day"].as_str().expect("day"));
}
