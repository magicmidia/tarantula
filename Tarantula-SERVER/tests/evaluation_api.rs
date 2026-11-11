//! 04-T3: the read API of the compliance results. Every member reads (`policy.read`); the administrator
//! without a membership is audited; the answers are paged by an opaque cursor; the percentage counts only
//! `compliant / (compliant + violation)` and shows `insufficient_data` beside it; the divergences are the
//! outcome transitions (a compliant result that only moved to a newer version is not one); one
//! organization never reads another's results; nothing in an answer is a hash of content.

mod collection_support;
mod common;
mod evaluation_support;
mod org_fixture;
mod policies_support;

use axum::http::StatusCode;
use evaluation_support::{Lab, now};
use serde_json::{Value, json};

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

/// Asset A violates `telnet`, passes `ntp` and has no firmware fact; asset B passes both lines.
struct World {
    lab: Lab,
    policy: String,
    a: String,
    b: String,
}

async fn world() -> Option<World> {
    let lab = Lab::new().await?;
    let policy = lab
        .policy(Lab::doc(json!([ntp(), telnet(), firmware()])), true)
        .await;
    let a = lab.asset(&["core"]).await;
    let b = lab.asset(&["core"]).await;
    lab.collect(
        &a,
        "ntp server 192.0.2.1\ntransport input telnet\n",
        &[],
        now() - 60,
    )
    .await;
    lab.collect(&b, "ntp server 192.0.2.1\n", &[], now() - 60)
        .await;
    lab.evaluate(&a, &policy, None).await.expect("a");
    lab.evaluate(&b, &policy, None).await.expect("b");
    Some(World { lab, policy, a, b })
}

fn rows(body: &Value) -> Vec<(String, String)> {
    body["data"]
        .as_array()
        .expect("data")
        .iter()
        .map(|row| {
            (
                row["rule_id"].as_str().expect("rule").to_owned(),
                row["outcome"].as_str().expect("outcome").to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn every_member_reads_the_results_the_global_administrator_is_audited_and_nothing_is_a_hash()
{
    let Some(w) = world().await else { return };
    let lab = &w.lab;
    let uri = format!("{}/assets/{}/compliance", lab.base(), w.a);
    let (status, admin) = lab.get(&lab.admin, &uri).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        rows(&admin),
        [
            ("fw".into(), "insufficient_data".into()),
            ("ntp".into(), "compliant".into()),
            ("telnet".into(), "violation".into())
        ]
    );
    for person in [&lab.operator, &lab.reader] {
        let (status, body) = lab.get(person, &uri).await;
        assert_eq!((status, &body), (StatusCode::OK, &admin));
    }
    // The shape: the evidence carries the explanation and the lines, never a hash of content.
    let telnet = admin["data"][2].clone();
    assert_eq!(telnet["policy_id"], json!(w.policy));
    assert_eq!(
        telnet["evidence"]["explanation"]["code"],
        json!("line_present")
    );
    assert_eq!(
        telnet["evidence"]["lines"][0]["text"],
        json!("transport input telnet")
    );
    assert!(
        telnet["since_unix_seconds"].as_i64().is_some()
            && telnet["last_evaluated_at_unix_seconds"].as_i64().is_some()
    );
    assert!(!admin.to_string().contains("sha256"));
    // Members are not audited for reading; the global administrator without a membership is.
    let reads = |actions: Vec<(String, Value)>| {
        actions
            .iter()
            .filter(|(action, _)| action == "compliance.read")
            .count()
    };
    assert_eq!(reads(lab.env.audit(&lab.org).await), 0);
    let (status, body) = lab.get(&lab.global, &uri).await;
    assert_eq!((status, &body), (StatusCode::OK, &admin));
    assert_eq!(reads(lab.env.audit(&lab.org).await), 1);
    // No session: 401 on every route, before anything else.
    for path in [
        format!("assets/{}/compliance", w.a),
        format!("policies/{}/results", w.policy),
        "compliance/summary".to_owned(),
        "compliance/changes".to_owned(),
    ] {
        let (status, _, _) = lab
            .env
            .call(
                "GET",
                &format!("{}/{path}", lab.base()),
                None,
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
}

#[tokio::test]
async fn a_page_is_a_cursor_away_and_a_bad_one_is_refused() {
    let Some(w) = world().await else { return };
    let lab = &w.lab;
    let base = format!("{}/assets/{}/compliance", lab.base(), w.a);
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let uri = match &cursor {
            Some(cursor) => format!("{base}?limit=2&cursor={cursor}"),
            None => format!("{base}?limit=2"),
        };
        let (status, body) = lab.get(&lab.reader, &uri).await;
        assert_eq!(status, StatusCode::OK);
        seen.extend(rows(&body).into_iter().map(|(rule, _)| rule));
        pages += 1;
        match body["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    assert_eq!(
        (pages, seen),
        (
            2,
            vec!["fw".to_owned(), "ntp".to_owned(), "telnet".to_owned()]
        )
    );
    for bad in ["cursor=zz", "limit=abc", "policy=not%20a%20token"] {
        let (status, _) = lab.get(&lab.reader, &format!("{base}?{bad}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    // The resource: an unknown asset, and an asset of the other organization, are 404.
    let foreign = lab.env.asset(&lab.other_org, "active", &["core"]).await;
    for asset in ["no-such-asset", foreign.as_str()] {
        let (status, _) = lab
            .get(
                &lab.reader,
                &format!("{}/assets/{asset}/compliance", lab.base()),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{asset}");
    }
}

#[tokio::test]
async fn the_results_of_a_policy_are_those_of_its_current_revision_and_filter() {
    let Some(w) = world().await else { return };
    let lab = &w.lab;
    let uri = format!("{}/policies/{}/results", lab.base(), w.policy);
    let (status, all) = lab.get(&lab.operator, &uri).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(all["data"].as_array().expect("data").len(), 6);
    for (query, expected) in [
        ("outcome=violation", vec![("telnet", &w.a)]),
        (
            "rule=ntp&outcome=compliant",
            vec![("ntp", &w.a), ("ntp", &w.b)],
        ),
    ] {
        let (status, body) = lab.get(&lab.operator, &format!("{uri}?{query}")).await;
        assert_eq!(status, StatusCode::OK, "{query}");
        let mut found: Vec<(String, String)> = body["data"]
            .as_array()
            .expect("data")
            .iter()
            .map(|r| {
                (
                    r["rule_id"].as_str().expect("r").to_owned(),
                    r["asset_id"].as_str().expect("a").to_owned(),
                )
            })
            .collect();
        found.sort();
        let mut expected: Vec<(String, String)> = expected
            .into_iter()
            .map(|(r, a)| (r.to_owned(), a.clone()))
            .collect();
        expected.sort();
        assert_eq!(found, expected, "{query}");
    }
    for bad in [
        "outcome=maybe",
        "severity=high",
        "rule=NOT_AN_ID",
        "site=a%20b",
    ] {
        let (status, _) = lab.get(&lab.operator, &format!("{uri}?{bad}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (status, _) = lab
        .get(
            &lab.operator,
            &format!("{}/policies/no-such/results", lab.base()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A new revision is the current one at once, and its results are the NEW evaluation: until the assets
    // are evaluated again the old rows are history, not state.
    lab.publish_next(&w.policy, Lab::doc(json!([ntp(), telnet(), firmware()])))
        .await;
    let (_, empty) = lab.get(&lab.operator, &uri).await;
    assert!(empty["data"].as_array().expect("data").is_empty());
    lab.evaluate(&w.a, &w.policy, Some(now() + 2))
        .await
        .expect("again");
    let (_, again) = lab.get(&lab.operator, &uri).await;
    assert_eq!(again["data"].as_array().expect("data").len(), 3);
    assert_eq!(again["data"][0]["policy_revision"], json!(2));
}

#[tokio::test]
async fn the_percentage_counts_only_what_was_decided_and_insufficient_data_is_shown_beside_it() {
    let Some(w) = world().await else { return };
    let lab = &w.lab;
    let uri = format!("{}/compliance/summary", lab.base());
    let (status, body) = lab.get(&lab.reader, &uri).await;
    assert_eq!(status, StatusCode::OK);
    // A: ntp compliant, telnet violation, fw insufficient; B: ntp and telnet compliant, fw insufficient.
    let totals = &body["totals"];
    assert_eq!(
        (
            &totals["compliant"],
            &totals["violation"],
            &totals["insufficient_data"],
            &totals["not_applicable"],
            &totals["error"]
        ),
        (&json!(3), &json!(1), &json!(2), &json!(0), &json!(0))
    );
    assert_eq!(
        totals["percent_compliant"],
        json!(75.0),
        "3 of the 4 decided; the 2 undecided are not in it"
    );
    assert_eq!(body["time_zone"], json!("UTC"));
    assert_eq!(body["by_severity"]["medium"]["compliant"], json!(3));
    assert_eq!(body["by_policy"][0]["policy_id"], json!(w.policy));
    assert_eq!(body["by_policy"][0]["violation"], json!(1));
    // A site filter narrows the counts (asset B alone) and has no trend (the daily aggregate has no site).
    let site = lab.env.site(&lab.org).await;
    let mut tx = lab.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET site_id=$3 WHERE organization_id=$1 AND id=$2")
        .bind(&lab.org)
        .bind(&w.b)
        .bind(&site)
        .execute(&mut *tx)
        .await
        .expect("site");
    tx.commit().await.expect("commit");
    let (_, narrow) = lab.get(&lab.reader, &format!("{uri}?site={site}")).await;
    assert_eq!(narrow["totals"]["compliant"], json!(2));
    assert_eq!(narrow["totals"]["violation"], json!(0));
    assert_eq!(narrow["totals"]["percent_compliant"], json!(100.0));
    assert!(narrow["trend"].is_null());
    assert!(body["trend"].as_array().is_some());
    // Nothing decided is `null`, never a number: a policy with no result at all.
    let (_, none) = lab
        .get(&lab.reader, &format!("{uri}?policy=no-such-policy"))
        .await;
    assert_eq!(none["totals"]["percent_compliant"], Value::Null);
    for bad in ["days=0", "days=366", "site=a%20b"] {
        let (status, _) = lab.get(&lab.reader, &format!("{uri}?{bad}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (status, _) = lab.get(&lab.global, &uri).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        lab.env
            .audit(&lab.org)
            .await
            .iter()
            .any(|(action, _)| action == "compliance.summary_read")
    );
}

#[tokio::test]
async fn the_divergences_are_outcome_transitions_not_a_newer_version_of_the_same_state() {
    let Some(w) = world().await else { return };
    let lab = &w.lab;
    let uri = format!("{}/compliance/changes", lab.base());
    let (status, all) = lab.get(&lab.reader, &uri).await;
    assert_eq!(status, StatusCode::OK);
    // First evaluations: every rule of both assets went from nothing to its outcome.
    assert_eq!(all["data"].as_array().expect("data").len(), 6);
    assert!(
        all["data"]
            .as_array()
            .expect("data")
            .iter()
            .all(|c| c["from_outcome"].is_null())
    );
    let (_, violations) = lab
        .get(&lab.reader, &format!("{uri}?outcome=violation"))
        .await;
    assert_eq!(violations["data"].as_array().expect("data").len(), 1);
    assert_eq!(violations["data"][0]["rule_id"], json!("telnet"));
    // B gets a NEW version that is still compliant: the table records the change of fingerprint (the
    // version is part of it) but there is no divergence to show.
    let before = lab
        .count(
            "SELECT count(*) FROM tarantula.compliance_changes WHERE organization_id=$1",
            &[&lab.org],
        )
        .await;
    lab.collect(&w.b, "hostname b\nntp server 192.0.2.1\n", &[], now() - 30)
        .await;
    lab.evaluate(&w.b, &w.policy, Some(now() + 2))
        .await
        .expect("b again");
    let after = lab
        .count(
            "SELECT count(*) FROM tarantula.compliance_changes WHERE organization_id=$1",
            &[&lab.org],
        )
        .await;
    assert!(after > before, "the newer version is recorded in the trail");
    let (_, still) = lab.get(&lab.reader, &uri).await;
    assert_eq!(still["data"].as_array().expect("data").len(), 6);
    // A real transition shows: A stops violating.
    lab.collect(&w.a, "ntp server 192.0.2.1\n", &[], now() - 20)
        .await;
    lab.evaluate(&w.a, &w.policy, Some(now() + 3))
        .await
        .expect("a again");
    let (_, moved) = lab
        .get(
            &lab.reader,
            &format!("{uri}?asset={}&policy={}", w.a, w.policy),
        )
        .await;
    let newest = &moved["data"][0];
    assert_eq!(
        (
            newest["rule_id"].clone(),
            newest["from_outcome"].clone(),
            newest["to_outcome"].clone()
        ),
        (json!("telnet"), json!("violation"), json!("compliant"))
    );
    // Paged by cursor, newest first.
    let (_, first) = lab.get(&lab.reader, &format!("{uri}?limit=2")).await;
    let cursor = first["next_cursor"]
        .as_str()
        .expect("a second page")
        .to_owned();
    let (_, second) = lab
        .get(&lab.reader, &format!("{uri}?limit=2&cursor={cursor}"))
        .await;
    let ids = |body: &Value| -> Vec<i64> {
        body["data"]
            .as_array()
            .expect("data")
            .iter()
            .map(|c| c["id"].as_i64().expect("id"))
            .collect()
    };
    assert!(
        ids(&first)
            .iter()
            .all(|id| ids(&second).iter().all(|later| later < id))
    );
    let (status, _) = lab.get(&lab.reader, &format!("{uri}?outcome=maybe")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn one_organization_never_reads_or_writes_anothers_results() {
    let Some(w) = world().await else { return };
    let lab = &w.lab;
    // The other organization has the same rule ids and its own asset, policy and results.
    let mut document = Lab::doc(json!([ntp(), telnet(), firmware()]));
    let other_policy = lab
        .policy_in(&lab.other_org, &lab.other_admin.id, &mut document, true)
        .await;
    let other_asset = lab.env.asset(&lab.other_org, "active", &["core"]).await;
    lab.collect_in(
        &lab.other_org,
        &lab.other_agent,
        &other_asset,
        "ntp server 192.0.2.1\n",
        &[],
        now() - 60,
        None,
    )
    .await;
    lab.evaluate_in(&lab.other_org, &other_asset, &other_policy, None)
        .await
        .expect("other");
    let own = format!("{}/assets/{}/compliance", lab.base(), w.a);
    let theirs = format!(
        "/api/v1/organizations/{}/assets/{other_asset}/compliance",
        lab.other_org
    );
    // Each reads its own; the other's path is a 404 (an organization that is not yours), and an asset of
    // the other organization named inside your own path is a 404 too.
    assert_eq!(lab.get(&lab.admin, &own).await.0, StatusCode::OK);
    assert_eq!(lab.get(&lab.other_admin, &theirs).await.0, StatusCode::OK);
    assert_eq!(
        lab.get(&lab.other_admin, &own).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(lab.get(&lab.admin, &theirs).await.0, StatusCode::NOT_FOUND);
    let inside = format!("{}/assets/{other_asset}/compliance", lab.base());
    assert_eq!(lab.get(&lab.admin, &inside).await.0, StatusCode::NOT_FOUND);
    let other_results = format!("{}/policies/{other_policy}/results", lab.base());
    assert_eq!(
        lab.get(&lab.admin, &other_results).await.0,
        StatusCode::NOT_FOUND
    );
    // The summaries do not add up across organizations.
    let (_, mine) = lab
        .get(&lab.admin, &format!("{}/compliance/summary", lab.base()))
        .await;
    assert_eq!(mine["totals"]["compliant"], json!(3));
    // Row security: a member of one organization, with ITS context, sees none of the other's rows.
    let mut tx = lab
        .env
        .runtime_tx(&lab.other_admin, false, &lab.other_org)
        .await;
    let (seen, foreign): (i64, i64) = sqlx::query_as(
        "SELECT count(*),count(*) FILTER (WHERE organization_id=$1) FROM tarantula.compliance_results",
    )
    .bind(&lab.org)
    .fetch_one(&mut *tx)
    .await
    .expect("rls");
    assert_eq!(
        (seen, foreign),
        (3, 0),
        "the control: it sees its own 3 rows, and none of the other's"
    );
    drop(tx);
    // Writing: the routine refuses a context that is not the organization it is asked to write.
    assert_eq!(
        lab.evaluate_mismatched(&lab.other_org, &lab.org, &w.a, &w.policy, None)
            .await,
        Err(tarantula_server::evaluation::EvaluationError::Context)
    );
    assert_eq!(
        lab.evaluate_mismatched(&lab.org, &lab.org, &other_asset, &w.policy, None)
            .await,
        Err(tarantula_server::evaluation::EvaluationError::AssetNotFound)
    );
    assert_eq!(
        lab.evaluate_in(&lab.org, &w.a, &other_policy, None)
            .await
            .map(|r| r.skipped),
        Ok(true)
    );
}
