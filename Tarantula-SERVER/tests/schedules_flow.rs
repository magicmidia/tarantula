//! 03-T14, the flow between the SERVER and the AGENT, against the real database: the zone rules the
//! package carries, which AGENT gets which schedule, the package itself, the adoption of an occurrence
//! executed offline (and every claim that must be refused), facts, running now and the history.
// Test fixtures read whole rows and take the many parts of a schedule: tuples and long signatures here
// are plainer than a struct nobody else uses.
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

mod collection_support;
mod common;
mod org_fixture;
mod schedule_support;

use axum::http::StatusCode;
use collection_support::{Channel, doc, hex, serve_asset, sha, success_payload};
use org_fixture::key;
use ring::signature::{ED25519, UnparsedPublicKey};
use schedule_support::{Scene, next_run, path, quoted, scene};
use serde_json::{Value, json};
use tarantula_contracts::{
    agent_session::OperationPackageBody,
    operation_package::{codec::decode_body, signing_input},
    schedule::{self, Cadence, ZoneRules, days_from_civil},
};
use tarantula_server::{
    credential_delivery::PackageSigner,
    dispatch::{self, AgentSession, DispatchConfig, Finish, Outcome, Reply, TicketAsk},
    operation_package::OperationPackages,
    schedules::{self, ClaimReply, ClaimRequest, ZoneLookupError, zone_rules},
};

fn utc(year: i64, month: u32, day: u32, hour: i64, minute: i64) -> i64 {
    days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60
}

async fn rules_of(s: &Scene, zone: &str) -> Result<ZoneRules, ZoneLookupError> {
    let mut tx = s.env.db.runtime.begin().await.unwrap();
    zone_rules(&mut tx, zone, utc(2026, 1, 1, 0, 0), utc(2027, 1, 1, 0, 0)).await
}

// ---------------------------------------------------------------------------------------------
// Zones
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_zone_rules_are_those_of_the_time_zone_database_and_only_of_real_zones() {
    let Some(s) = scene().await else { return };
    // The instants of 2026 that the countries published: the oracle is not our own code.
    let new_york = rules_of(&s, "America/New_York").await.unwrap();
    assert_eq!(new_york.initial_offset(), -18_000);
    assert_eq!(
        new_york.transitions(),
        [
            (utc(2026, 3, 8, 7, 0), -14_400),
            (utc(2026, 11, 1, 6, 0), -18_000)
        ]
    );
    let berlin = rules_of(&s, "Europe/Berlin").await.unwrap();
    assert_eq!(
        berlin.transitions(),
        [
            (utc(2026, 3, 29, 1, 0), 7_200),
            (utc(2026, 10, 25, 1, 0), 3_600)
        ]
    );
    let lord_howe = rules_of(&s, "Australia/Lord_Howe").await.unwrap();
    assert_eq!(lord_howe.initial_offset(), 39_600);
    assert_eq!(
        lord_howe.transitions(),
        [
            (utc(2026, 4, 4, 15, 0), 37_800),
            (utc(2026, 10, 3, 15, 30), 39_600)
        ]
    );
    let sao_paulo = rules_of(&s, "America/Sao_Paulo").await.unwrap();
    assert_eq!(
        (sao_paulo.initial_offset(), sao_paulo.transitions().len()),
        (-10_800, 0)
    );
    assert_eq!(rules_of(&s, "UTC").await.unwrap().initial_offset(), 0);
    // Not a zone of the database: unknown (a POSIX rule and a path included), never a guess.
    for bad in [
        "Mars/Olympus_Mons",
        "EST5EDT,M3.2.0,M11.1.0",
        "../etc",
        "",
        "America/New York",
    ] {
        assert_eq!(
            rules_of(&s, bad).await.err(),
            Some(ZoneLookupError::Unknown),
            "{bad:?}"
        );
    }
    // An unknown zone does not poison the transaction it asked in.
    let mut tx = s.env.db.runtime.begin().await.unwrap();
    assert!(zone_rules(&mut tx, "Nope/Zone", 0, 86_400).await.is_err());
    assert!(zone_rules(&mut tx, "UTC", 0, 86_400).await.is_ok());
}

#[tokio::test]
async fn the_dst_gap_and_overlap_are_the_same_slots_on_both_sides() {
    let Some(s) = scene().await else { return };
    let rules = rules_of(&s, "America/New_York").await.unwrap();
    // Spring: 02:30 local does not exist on 2026-03-08; it runs once at 03:30 EDT (07:30Z).
    let spring = schedule::slots(
        &Cadence::cron("30 2 * * *").unwrap(),
        &rules,
        utc(2026, 3, 7, 0, 0),
        utc(2026, 3, 10, 0, 0),
    )
    .unwrap();
    assert_eq!(
        spring,
        vec![
            utc(2026, 3, 7, 7, 30),
            utc(2026, 3, 8, 7, 30),
            utc(2026, 3, 9, 6, 30)
        ]
    );
    // Autumn: 01:30 local happens twice on 2026-11-01; it runs once, the first time (05:30Z).
    let autumn = schedule::slots(
        &Cadence::cron("30 1 * * *").unwrap(),
        &rules,
        utc(2026, 10, 31, 0, 0),
        utc(2026, 11, 3, 0, 0),
    )
    .unwrap();
    assert_eq!(
        autumn,
        vec![
            utc(2026, 10, 31, 5, 30),
            utc(2026, 11, 1, 5, 30),
            utc(2026, 11, 2, 6, 30)
        ]
    );
    // The schedule created through the API reports the same next run the code computes from the rules.
    let asset = s.asset().await;
    let created = s
        .create(s.cron(&asset, "30 1 * * *", "America/New_York"))
        .await;
    let next = next_run(&created);
    let window = rules_of(&s, "America/New_York").await.unwrap();
    let now = common::now() as i64;
    let expected = schedule::next_slot(
        &Cadence::cron("30 1 * * *").unwrap(),
        &window,
        now.max(utc(2026, 1, 1, 0, 0)),
        400 * 86_400,
    );
    // (The window of the test zone ends in 2027; the API's window is the current one.)
    if now < utc(2026, 12, 1, 0, 0) {
        assert_eq!(Some(next), expected.unwrap());
    }
}

// ---------------------------------------------------------------------------------------------
// What the package says
// ---------------------------------------------------------------------------------------------

async fn snapshot(s: &Scene, agent: &[u8]) -> Option<Value> {
    let mut tx = s.env.db.runtime.begin().await.unwrap();
    schedules::package_snapshot(&mut tx, agent, 1, &s.org, common::now() as i64)
        .await
        .expect("snapshot")
        .map(|found| serde_json::to_value(found).expect("json"))
}

fn assets_of(entry: &Value) -> Vec<String> {
    entry["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|asset| asset["asset_id"].as_str().unwrap().to_owned())
        .collect()
}

fn entry<'a>(snapshot: &'a Value, schedule: &str) -> &'a Value {
    snapshot["schedules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["schedule_id"] == schedule)
        .unwrap_or_else(|| panic!("{schedule} not in {snapshot}"))
}

/// A served asset with tags, site and model.
async fn inventory(s: &Scene, tags: &[&str], site: Option<&str>, model: Option<&str>) -> String {
    let mut tx = s.env.owner().await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.assets(organization_id,hostname,display_name,status,management_ip,tags,site_id,model) VALUES ($1,$2,$2,'active','192.0.2.9',$3,$4,$5) RETURNING id",
    )
    .bind(&s.org)
    .bind(format!("inv{}.example.net", common::random_hex()))
    .bind(json!(tags))
    .bind(site)
    .bind(model)
    .fetch_one(&mut *tx)
    .await
    .expect("asset");
    tx.commit().await.unwrap();
    serve_asset(&s.env, &s.org, &s.agent, &id, &s.admin.id).await;
    id
}

#[tokio::test]
async fn a_schedule_goes_only_to_the_agent_elected_for_the_asset() {
    let Some(s) = scene().await else { return };
    let rival = s.env.agent(&s.org).await;
    let asset = s.asset().await;
    serve_asset(&s.env, &s.org, &rival, &asset, &s.admin.id).await;
    let id = s.create(s.interval(&asset, 3600)).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Two AGENTs serve the asset: the one with the lowest id collects it, the other is told nothing.
    let (winner, loser) = if s.agent < rival {
        (s.agent.clone(), rival.clone())
    } else {
        (rival.clone(), s.agent.clone())
    };
    let given = snapshot(&s, &winner)
        .await
        .expect("the elected AGENT gets the schedule");
    assert_eq!(assets_of(entry(&given, &id)), vec![asset.clone()]);
    assert!(
        snapshot(&s, &loser).await.is_none(),
        "the other AGENT is not told"
    );
    // When the elected one stops serving the asset, the other takes over at its next package.
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_status_schedules SET status='revoked',revision=revision+1 WHERE agent_instance_id=$1 AND asset_id=$2")
        .bind(&winner)
        .bind(&asset)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(snapshot(&s, &winner).await.is_none());
    assert!(snapshot(&s, &loser).await.is_some());
}

#[tokio::test]
async fn a_filter_follows_the_inventory_by_site_tag_and_model() {
    let Some(s) = scene().await else { return };
    let site = s.env.site(&s.org).await;
    let other_site = s.env.site(&s.org).await;
    let core_in_site = inventory(&s, &["core"], Some(&site), Some("CX-9000")).await;
    let core_elsewhere = inventory(&s, &["core"], Some(&other_site), Some("cx-9000")).await;
    let edge_in_site = inventory(&s, &["edge"], Some(&site), Some("EX-1")).await;
    let untagged = inventory(&s, &[], None, None).await;
    let by_tag = s
        .create(json!({
            "name": "Core", "kind": "config", "model_sha256": hex(&s.config_model),
            "filter": {"tag": "core"}, "valid_for_seconds": 3600,
            "cadence": {"type": "interval", "seconds": 3600},
        }))
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let by_site_and_tag = s
        .create(json!({
            "name": "Site core", "kind": "config", "model_sha256": hex(&s.config_model),
            "filter": {"site_id": site, "tag": "core"}, "valid_for_seconds": 3600,
            "cadence": {"type": "interval", "seconds": 3600},
        }))
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let by_model = s
        .create(json!({
            "name": "Model", "kind": "config", "model_sha256": hex(&s.config_model),
            "filter": {"model": "Cx-9000"}, "valid_for_seconds": 3600,
            "cadence": {"type": "interval", "seconds": 3600},
        }))
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let given = snapshot(&s, &s.agent).await.unwrap();
    let sorted = |mut list: Vec<String>| {
        list.sort();
        list
    };
    assert_eq!(
        sorted(assets_of(entry(&given, &by_tag))),
        sorted(vec![core_in_site.clone(), core_elsewhere.clone()])
    );
    assert_eq!(
        assets_of(entry(&given, &by_site_and_tag)),
        vec![core_in_site.clone()]
    );
    // The model matches without regard to case.
    assert_eq!(
        sorted(assets_of(entry(&given, &by_model))),
        sorted(vec![core_in_site.clone(), core_elsewhere.clone()])
    );
    let _ = (edge_in_site, untagged);
    // The inventory moves: the asset leaves the filter at the next package.
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET tags='[\"edge\"]'::jsonb WHERE id=$1")
        .bind(&core_elsewhere)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let moved = snapshot(&s, &s.agent).await.unwrap();
    assert_eq!(assets_of(entry(&moved, &by_tag)), vec![core_in_site]);
}

#[tokio::test]
async fn paused_and_removed_schedules_carry_no_assets_and_unusable_assets_stay_out() {
    let Some(s) = scene().await else { return };
    let usable = s.asset().await;
    let decommissioned = s.asset().await;
    let deleted = s.asset().await;
    let id = s
        .create(json!({
            "name": "All", "kind": "config", "model_sha256": hex(&s.config_model),
            "filter": {"tag": "all"}, "valid_for_seconds": 3600,
            "cadence": {"type": "interval", "seconds": 3600},
        }))
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET tags='[\"all\"]'::jsonb WHERE id=ANY($1)")
        .bind(vec![
            usable.clone(),
            decommissioned.clone(),
            deleted.clone(),
        ])
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned' WHERE id=$1")
        .bind(&decommissioned)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.assets SET deleted_at=clock_timestamp(),deleted_by=$2,status='decommissioned' WHERE id=$1")
        .bind(&deleted)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let given = snapshot(&s, &s.agent).await.unwrap();
    assert_eq!(assets_of(entry(&given, &id)), vec![usable.clone()]);
    assert_eq!(entry(&given, &id)["state"], "active");
    assert!(
        given["models"]
            .as_array()
            .unwrap()
            .contains(&json!(hex(&s.config_model)))
    );
    // Paused: the entry stays (so the AGENT stops) with no asset; its model is no longer carried.
    let (status, _) = s.act("POST", &id, "/pause", 1, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let paused = snapshot(&s, &s.agent).await.unwrap();
    assert_eq!(entry(&paused, &id)["state"], "paused");
    assert_eq!(entry(&paused, &id)["revision"], 2);
    assert!(assets_of(entry(&paused, &id)).is_empty());
    assert!(paused["models"].as_array().unwrap().is_empty());
    // Removed: a tombstone with the revision, still no asset.
    let (status, _) = s.act("DELETE", &id, "", 2, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let removed = snapshot(&s, &s.agent).await.unwrap();
    assert_eq!(entry(&removed, &id)["state"], "removed");
    assert_eq!(entry(&removed, &id)["revision"], 3);
    assert!(assets_of(entry(&removed, &id)).is_empty());
}

#[tokio::test]
async fn the_snapshot_is_only_for_the_current_session_of_an_agent_of_the_organization() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    s.create(s.cron(&asset, "0 2 * * *", "America/Sao_Paulo"))
        .await;
    let given = snapshot(&s, &s.agent).await.unwrap();
    // Cron schedules bring their zone with the window of the package.
    assert_eq!(given["zones"][0]["name"], "America/Sao_Paulo");
    let day = common::now() as i64 / 86_400 * 86_400;
    assert_eq!(
        given["zones"][0]["valid_from"],
        day - schedules::ZONE_LEAD_SECONDS
    );
    assert_eq!(
        given["zones"][0]["valid_to"],
        day + schedules::ZONE_LAG_SECONDS
    );
    // An older session (another epoch) gets nothing.
    let mut tx = s.env.db.runtime.begin().await.unwrap();
    let old = schedules::package_snapshot(&mut tx, &s.agent, 99, &s.org, common::now() as i64)
        .await
        .unwrap();
    assert!(old.is_none());
    drop(tx);
    // Another organization's AGENT gets nothing of this one, and this AGENT nothing in the other.
    let other_org = s.env.org("sched-snap-other").await;
    let other_agent = s.env.agent(&other_org).await;
    let mut tx = s.env.db.runtime.begin().await.unwrap();
    let foreign =
        schedules::package_snapshot(&mut tx, &other_agent, 1, &s.org, common::now() as i64)
            .await
            .unwrap();
    assert!(foreign.is_none(), "an AGENT bound to another organization");
    drop(tx);
    let mut tx = s.env.db.runtime.begin().await.unwrap();
    let none = schedules::package_snapshot(&mut tx, &s.agent, 1, &other_org, common::now() as i64)
        .await
        .unwrap();
    assert!(none.is_none());
    drop(tx);
    // A suspended organization issues an empty document: the AGENT drops what it had.
    s.env.set_org_status(&s.org, "suspended").await;
    assert!(snapshot(&s, &s.agent).await.is_none());
}

#[tokio::test]
async fn the_signed_package_carries_the_schedules_the_models_and_the_zones() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let nightly = s
        .create(s.cron(&asset, "30 1 * * *", "America/New_York"))
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let packages = OperationPackages::new(PackageSigner::from_seed(&[0x61; 32]).unwrap());
    let issue = |held: u64| {
        let packages = &packages;
        let s = &s;
        async move {
            packages
                .package_for(&s.env.db.runtime, &s.agent, 1, &s.org, held)
                .await
                .expect("package_for")
                .expect("a package")
        }
    };
    let first = issue(0).await;
    UnparsedPublicKey::new(&ED25519, &packages.public_key())
        .verify(
            &signing_input(&first.package.body),
            &first.package.signature,
        )
        .expect("signed");
    let body: OperationPackageBody = decode_body(&first.package.body).unwrap();
    assert_eq!(body.collection_schedules.len(), 1);
    let entry = &body.collection_schedules[0];
    assert_eq!(
        (entry.schedule_id.as_str(), entry.revision),
        (nightly.as_str(), 1)
    );
    assert_eq!(
        (
            entry.kind.as_str(),
            entry.state.as_str(),
            entry.cadence.as_str()
        ),
        ("config", "active", "cron")
    );
    assert_eq!(entry.cron_expression, "30 1 * * *");
    assert_eq!(entry.time_zone, "America/New_York");
    assert_eq!(entry.model_sha256, s.config_model.to_vec());
    assert_eq!(entry.assets.len(), 1);
    assert_eq!(entry.assets[0].asset_id, asset);
    assert!(entry.authorized_until_unix_seconds > body.issued_at_unix_seconds);
    // The model travels by its bytes, and they are the published ones.
    assert_eq!(body.schedule_models.len(), 1);
    assert_eq!(sha(&body.schedule_models[0].canonical), s.config_model);
    // The zone covers the whole validity of the package (the AGENT evaluates offline inside it).
    assert_eq!(body.schedule_zones.len(), 1);
    let zone = &body.schedule_zones[0];
    assert_eq!(zone.name, "America/New_York");
    assert!(zone.valid_from_unix_seconds <= body.issued_at_unix_seconds - 2 * 86_400);
    assert!(zone.valid_to_unix_seconds >= body.valid_until_unix_seconds + 86_400);
    // Nothing changed: the same package (same revision) is served again; a new schedule is a new revision.
    let again = issue(first.revision).await;
    assert_eq!(again.revision, first.revision);
    assert_eq!(again.package.body, first.package.body);
    s.create(s.interval(&asset, 7200)).await;
    let changed = issue(first.revision).await;
    assert_eq!(changed.revision, first.revision + 1);
    let body: OperationPackageBody = decode_body(&changed.package.body).unwrap();
    assert_eq!(body.collection_schedules.len(), 2);
    // No schedule, no section: an organization without schedules has the package it always had.
    let quiet = s.env.org("sched-quiet").await;
    let quiet_agent = s.env.agent(&quiet).await;
    let plain = packages
        .package_for(&s.env.db.runtime, &quiet_agent, 1, &quiet, 0)
        .await
        .unwrap()
        .unwrap();
    let body: OperationPackageBody = decode_body(&plain.package.body).unwrap();
    assert!(
        body.collection_schedules.is_empty()
            && body.schedule_models.is_empty()
            && body.schedule_zones.is_empty()
    );
}

// ---------------------------------------------------------------------------------------------
// Adopting an occurrence
// ---------------------------------------------------------------------------------------------

/// A schedule inserted as the administrator would, but with the phase and the validity under the test's
/// control: the first slot is `slot_in` seconds from now, the authorization lasts `valid_for`.
async fn direct_schedule(
    s: &Scene,
    kind: &str,
    model: &[u8; 32],
    flow: &str,
    asset: &str,
    slot_in: i64,
    valid_for: i64,
    ends_in: Option<i64>,
) -> (String, i64) {
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.schedules(organization_id,kind,created_by) VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(&s.org)
    .bind(kind)
    .bind(&s.admin.id)
    .fetch_one(&mut *tx)
    .await
    .expect("schedule");
    let slot: i64 = sqlx::query_scalar(
        "INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,ends_at,authorized_by,authorized_at,authorized_until,changed_by) VALUES ($1,$2,1,'Direct','active',$3,$4,$5,'interval',60,date_trunc('second',clock_timestamp())+make_interval(secs=>$6::double precision),clock_timestamp(),CASE WHEN $8::double precision IS NULL THEN NULL ELSE clock_timestamp()+make_interval(secs=>$8::double precision) END,$9,clock_timestamp(),clock_timestamp()+make_interval(secs=>$7::double precision),$9) RETURNING floor(extract(epoch from anchor_at))::bigint",
    )
    .bind(&s.org)
    .bind(&id)
    .bind(model.as_slice())
    .bind(flow)
    .bind(asset)
    .bind(slot_in as f64)
    .bind(valid_for as f64)
    .bind(ends_in.map(|seconds| seconds as f64))
    .bind(&s.admin.id)
    .fetch_one(&mut *tx)
    .await
    .expect("revision");
    tx.commit().await.expect("commit");
    (id, slot)
}

struct JobRow {
    state: String,
    token: i64,
    holder: Option<String>,
    kind: String,
    requested_by: Option<String>,
    grant: Option<String>,
}

async fn job(s: &Scene, id: &str) -> Option<JobRow> {
    let row: Option<(String, i64, Option<String>, String, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT state,fencing_token,lease_holder,kind,requested_by,grant_id FROM tarantula.jobs WHERE id=$1")
            .bind(id)
            .fetch_optional(&mut *s.env.owner().await)
            .await
            .expect("job");
    row.map(|(state, token, holder, kind, requested_by, grant)| JobRow {
        state,
        token,
        holder,
        kind,
        requested_by,
        grant,
    })
}

async fn executions(s: &Scene, id: &str) -> Value {
    let (status, _, body) = s
        .call(
            "GET",
            &format!("schedules/{id}/executions"),
            &s.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn commit_artifacts(s: &Scene, job: &str, token: i64, document: &collection_support::Doc) {
    let session = s.session();
    for (representation, content) in [
        ("raw", &document.raw),
        ("normalized", &document.normalized),
        ("sanitized", &document.sanitized),
    ] {
        let grant = dispatch::issue_ticket(
            &s.env.db.runtime,
            &s.channel.config,
            &session,
            &s.org,
            &TicketAsk {
                job_id: job,
                fencing_token: token,
                representation,
                sha256: sha(content),
                size: content.len() as u64,
            },
        )
        .await
        .unwrap_or_else(|reply| panic!("ticket for {representation}: {reply:?}"));
        let result = s
            .channel
            .upload(&s.agent, &s.org, &grant.token[..], content)
            .await;
        assert!(Channel::committed(&result), "{result:?}");
    }
}

fn facts_payload(asset: &str, job: &str, attempt: i32, observed: i64, facts: Value) -> Vec<u8> {
    let mut payload = b"TARANTULA_AGENT_FACTS_V1\n".to_vec();
    payload.extend_from_slice(
        json!({
            "asset_id": asset,
            "report_id": format!("{job}:{attempt}"),
            "job_id": job,
            "observed_at_unix_seconds": observed,
            "duration_ms": 10,
            "outcome": "succeeded",
            "facts": facts,
        })
        .to_string()
        .as_bytes(),
    );
    payload
}

async fn finish(
    s: &Scene,
    job: &str,
    token: i64,
    outcome: Outcome,
    code: &str,
    report: Option<&[u8]>,
) -> Reply {
    dispatch::finish(
        &s.env.db.runtime,
        &DispatchConfig::default(),
        &s.session(),
        &s.org,
        job,
        token,
        &Finish {
            outcome,
            code,
            report,
        },
    )
    .await
}

#[tokio::test]
async fn an_occurrence_executed_offline_becomes_a_running_job_and_its_result_enters_normally() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let created = s.create(s.interval(&asset, 60)).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let slot = next_run(&created);
    let occurrence = schedule::occurrence_id(&s.org, &asset, &id, 1, slot);
    // No job exists for the slot: the SERVER was absent when it came due.
    assert!(job(&s, &occurrence).await.is_none());
    let reply = s.claim(&id, 1, &asset, slot).await;
    assert!(
        matches!(
            reply,
            ClaimReply::Adopted {
                token: 1,
                lease_seconds: 120
            }
        ),
        "{reply:?}"
    );
    // The job IS the occurrence: its id, running, held by the AGENT under token 1, a collection job
    // of the asset that nobody requested (no person, no grant): the schedule's own authority.
    let adopted = job(&s, &occurrence).await.expect("the adopted job");
    assert_eq!(adopted.state, "running");
    assert_eq!(adopted.token, 1);
    assert_eq!(adopted.holder.as_deref(), Some(hex(&s.agent).as_str()));
    assert_eq!(adopted.kind, "config.collect");
    assert!(adopted.requested_by.is_none() && adopted.grant.is_none());
    // The history says it, with the slot and nothing absorbed.
    let history = executions(&s, &id).await;
    assert_eq!(history["data"][0]["id"], occurrence);
    assert_eq!(history["data"][0]["source"], "scheduled");
    assert_eq!(history["data"][0]["scheduled_at_unix_seconds"], slot);
    assert_eq!(history["data"][0]["state"], "running");
    // The audit trail has it as the SERVER's own act.
    assert!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .any(|(action, details)| action == "schedule.occurrence_claimed"
                && details["job_id"] == occurrence.as_str())
    );
    // Asking again (the reply was lost) gives the same job and token, and nothing new.
    let again = s.claim(&id, 1, &asset, slot).await;
    assert!(
        matches!(again, ClaimReply::Adopted { token: 1, .. }),
        "{again:?}"
    );
    assert_eq!(
        s.one(
            "SELECT count(*) FROM tarantula.jobs WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1
    );
    // From here it is a job like any other: renew, tickets, upload, close with the report.
    let session = s.session();
    let renewed = dispatch::progress(
        &s.env.db.runtime,
        &DispatchConfig::default(),
        &session,
        &s.org,
        &occurrence,
        1,
        99,
    )
    .await;
    assert!(matches!(renewed, Reply::Ok { .. }), "{renewed:?}");
    let document = doc("sched");
    commit_artifacts(&s, &occurrence, 1, &document).await;
    let report = success_payload(
        &asset,
        &occurrence,
        1,
        common::now() as i64,
        &s.config_model,
        &document,
    );
    let closed = finish(
        &s,
        &occurrence,
        1,
        Outcome::Completed,
        "collected",
        Some(&report),
    )
    .await;
    assert!(matches!(closed, Reply::Ok { .. }), "{closed:?}");
    assert_eq!(job(&s, &occurrence).await.unwrap().state, "completed");
    assert_eq!(
        s.one("SELECT count(*) FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2", &[&s.org, &asset]).await,
        1,
        "the configuration became a version through the ingestion of 03-T12"
    );
    let history = executions(&s, &id).await;
    assert_eq!(history["data"][0]["state"], "completed");
    assert_eq!(history["data"][0]["result"]["outcome"], "changed");
    // A claim for a job already closed is not an occurrence to report again.
    assert_eq!(s.claim(&id, 1, &asset, slot).await, ClaimReply::Stale);
}

#[tokio::test]
async fn a_coalesced_occurrence_records_how_many_slots_it_absorbed() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let created = s.create(s.interval(&asset, 60)).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let slot = next_run(&created);
    let occurrence = schedule::occurrence_id(&s.org, &asset, &id, 1, slot);
    let reply = schedules::claim(
        &s.env.db.runtime,
        &s.session(),
        &ClaimRequest {
            organization_id: &s.org,
            occurrence_id: &occurrence,
            schedule_id: &id,
            revision: 1,
            asset_id: &asset,
            slot,
            absorbed: 11,
        },
        120,
    )
    .await;
    assert!(matches!(reply, ClaimReply::Adopted { .. }), "{reply:?}");
    assert_eq!(executions(&s, &id).await["data"][0]["absorbed_slots"], 11);
}

#[tokio::test]
async fn a_claim_that_is_not_a_legitimate_occurrence_creates_nothing() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let created = s.create(s.interval(&asset, 60)).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let slot = next_run(&created);
    let jobs = |label: &'static str| {
        let s = &s;
        let asset = asset.clone();
        async move {
            let count = s
                .one(
                    "SELECT count(*) FROM tarantula.jobs WHERE asset_id=$1",
                    &[&asset],
                )
                .await;
            assert_eq!(count, 0, "{label} created a job");
        }
    };
    // A slot that the cadence does not have (30 s into a 60 s interval): rolled back, audited.
    assert_eq!(s.claim(&id, 1, &asset, slot + 30).await, ClaimReply::Stale);
    jobs("a slot off the cadence").await;
    assert!(
        s.env
            .audit(&s.org)
            .await
            .iter()
            .any(|(action, details)| action == "schedule.occurrence_refused"
                && details["reason"] == "not_a_slot")
    );
    // An id that is not the deterministic one for what the claim names.
    let forged = schedules::claim(
        &s.env.db.runtime,
        &s.session(),
        &ClaimRequest {
            organization_id: &s.org,
            occurrence_id: &"0".repeat(32),
            schedule_id: &id,
            revision: 1,
            asset_id: &asset,
            slot,
            absorbed: 0,
        },
        120,
    )
    .await;
    assert_eq!(forged, ClaimReply::Stale);
    jobs("a forged id").await;
    // A slot of the cadence that is too far ahead (nothing can have executed it) or before the schedule existed.
    assert_eq!(
        s.claim(&id, 1, &asset, slot + 3_600).await,
        ClaimReply::Stale
    );
    let anchor = created["cadence"]["anchor_unix_seconds"].as_i64().unwrap();
    assert_eq!(s.claim(&id, 1, &asset, anchor).await, ClaimReply::Stale);
    jobs("a slot out of the life of the revision").await;
    // A revision that does not exist, a schedule that does not exist, an asset the schedule does not name.
    assert_eq!(s.claim(&id, 2, &asset, slot).await, ClaimReply::Stale);
    assert_eq!(
        s.claim("no-such-schedule", 1, &asset, slot).await,
        ClaimReply::Stale
    );
    let stranger = s.asset().await;
    assert_eq!(s.claim(&id, 1, &stranger, slot).await, ClaimReply::Stale);
    jobs("an unknown revision, schedule or asset").await;
    // An AGENT that does not serve the asset (its assignment was withdrawn).
    let outsider = s.env.agent(&s.org).await;
    let reply = schedules::claim(
        &s.env.db.runtime,
        &AgentSession {
            agent_id: &outsider,
            epoch: 1,
        },
        &ClaimRequest {
            organization_id: &s.org,
            occurrence_id: &schedule::occurrence_id(&s.org, &asset, &id, 1, slot),
            schedule_id: &id,
            revision: 1,
            asset_id: &asset,
            slot,
            absorbed: 0,
        },
        120,
    )
    .await;
    assert_eq!(reply, ClaimReply::Stale);
    jobs("an AGENT that does not serve the asset").await;
    // A session that is not the current one, and an organization the AGENT is not bound to.
    let old = schedules::claim(
        &s.env.db.runtime,
        &AgentSession {
            agent_id: &s.agent,
            epoch: 99,
        },
        &ClaimRequest {
            organization_id: &s.org,
            occurrence_id: &schedule::occurrence_id(&s.org, &asset, &id, 1, slot),
            schedule_id: &id,
            revision: 1,
            asset_id: &asset,
            slot,
            absorbed: 0,
        },
        120,
    )
    .await;
    assert_eq!(old, ClaimReply::Refused);
    jobs("an old session").await;
    // The legitimate claim still works after all that (nothing was consumed).
    assert!(matches!(
        s.claim(&id, 1, &asset, slot).await,
        ClaimReply::Adopted { .. }
    ));
    // Another AGENT cannot take over a job this one holds.
    let rival = schedules::claim(
        &s.env.db.runtime,
        &AgentSession {
            agent_id: &outsider,
            epoch: 1,
        },
        &ClaimRequest {
            organization_id: &s.org,
            occurrence_id: &schedule::occurrence_id(&s.org, &asset, &id, 1, slot),
            schedule_id: &id,
            revision: 1,
            asset_id: &asset,
            slot,
            absorbed: 0,
        },
        120,
    )
    .await;
    assert_eq!(rival, ClaimReply::Stale);
}

#[tokio::test]
async fn a_slot_outside_the_window_or_the_authorization_of_its_revision_is_refused() {
    let Some(s) = scene().await else { return };
    // The first slot is 30 s ahead. With an authorization of one hour and no window it is adopted;
    // with an authorization that ends in 2 s, or a window that ends in 10 s, it is not.
    let asset = s.asset().await;
    let (good, slot) = direct_schedule(
        &s,
        "config",
        &s.config_model,
        "dump",
        &asset,
        30,
        3_600,
        None,
    )
    .await;
    assert!(matches!(
        s.claim(&good, 1, &asset, slot).await,
        ClaimReply::Adopted { .. }
    ));
    let asset = s.asset().await;
    let (expired, slot) =
        direct_schedule(&s, "config", &s.config_model, "dump", &asset, 30, 2, None).await;
    assert_eq!(s.claim(&expired, 1, &asset, slot).await, ClaimReply::Stale);
    let asset = s.asset().await;
    let (ended, slot) = direct_schedule(
        &s,
        "config",
        &s.config_model,
        "dump",
        &asset,
        30,
        3_600,
        Some(10),
    )
    .await;
    assert_eq!(s.claim(&ended, 1, &asset, slot).await, ClaimReply::Stale);
}

#[tokio::test]
async fn only_a_revision_that_was_active_can_be_claimed_and_an_old_one_stays_claimable_until_it_expires()
 {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let created = s.create(s.interval(&asset, 60)).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let slot = next_run(&created);
    // Revision 2 is a pause: the AGENT that has not heard of it still runs revision 1, which is
    // accepted until the authorization of that revision ends (the removal of a schedule at the centre
    // does not reach an AGENT that is away); revision 2 itself has no occurrences.
    let (status, paused) = s.act("POST", &id, "/pause", 1, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(paused["revision"], 2);
    assert_eq!(
        s.claim(&id, 2, &asset, slot).await,
        ClaimReply::Stale,
        "a paused revision has no occurrences"
    );
    assert!(matches!(
        s.claim(&id, 1, &asset, slot).await,
        ClaimReply::Adopted { .. }
    ));
}

#[tokio::test]
async fn a_suspended_organization_keeps_the_result_waiting_and_a_busy_asset_is_asked_again_later() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let created = s.create(s.interval(&asset, 60)).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let slot = next_run(&created);
    // A manual collection is open on the asset: the adoption waits (the AGENT keeps its result).
    let (status, run) = {
        let key = key();
        let (status, _, body) = s
            .call(
                "POST",
                &format!("schedules/{id}/run"),
                &s.admin,
                &[("Idempotency-Key", &key)],
                Value::Null,
            )
            .await;
        (status, body)
    };
    assert_eq!(status, StatusCode::ACCEPTED, "{run}");
    assert_eq!(s.claim(&id, 1, &asset, slot).await, ClaimReply::Unavailable);
    // Suspended: not Stale (the AGENT must not drop what it collected), unavailable.
    s.env.set_org_status(&s.org, "suspended").await;
    assert_eq!(s.claim(&id, 1, &asset, slot).await, ClaimReply::Unavailable);
}

// ---------------------------------------------------------------------------------------------
// Facts
// ---------------------------------------------------------------------------------------------

/// A facts job adopted from a fresh schedule on a fresh asset: (asset, job id).
async fn facts_job(s: &Scene) -> (String, String) {
    let asset = s.asset().await;
    let (id, slot) = direct_schedule(
        s,
        "facts",
        &s.facts_model,
        "version",
        &asset,
        30,
        3_600,
        None,
    )
    .await;
    assert!(matches!(
        s.claim(&id, 1, &asset, slot).await,
        ClaimReply::Adopted { .. }
    ));
    let occurrence = schedule::occurrence_id(&s.org, &asset, &id, 1, slot);
    assert_eq!(job(s, &occurrence).await.unwrap().kind, "facts.collect");
    (asset, occurrence)
}

async fn stored_facts(s: &Scene, asset: &str) -> Vec<(String, Value, i64)> {
    sqlx::query_as::<_, (String, Value, i64)>(
        "SELECT name,value,floor(extract(epoch from observed_at))::bigint FROM tarantula.asset_facts WHERE organization_id=$1 AND asset_id=$2 ORDER BY name",
    )
    .bind(&s.org)
    .bind(asset)
    .fetch_all(&mut *s.env.owner().await)
    .await
    .unwrap()
}

#[tokio::test]
async fn a_facts_report_that_is_not_the_jobs_or_not_well_formed_stores_nothing() {
    let Some(s) = scene().await else { return };
    let now = common::now() as i64;
    let stranger = s.asset().await;
    let cases: Vec<(&str, Box<dyn Fn(&str, &str) -> Vec<u8>>)> = vec![
        (
            "another asset",
            Box::new(move |_, job| facts_payload(&stranger, job, 1, now, json!({"model": "CX"}))),
        ),
        (
            "another job",
            Box::new(move |asset, _| {
                facts_payload(asset, "not-this-job", 1, now, json!({"model": "CX"}))
            }),
        ),
        (
            "another attempt",
            Box::new(move |asset, job| facts_payload(asset, job, 2, now, json!({"model": "CX"}))),
        ),
        (
            "a bad name",
            Box::new(move |asset, job| facts_payload(asset, job, 1, now, json!({"Bad Name": "x"}))),
        ),
        (
            "a null",
            Box::new(move |asset, job| facts_payload(asset, job, 1, now, json!({"a": null}))),
        ),
        (
            "a hidden character",
            Box::new(move |asset, job| {
                facts_payload(asset, job, 1, now, json!({"a": "x\u{202e}y"}))
            }),
        ),
        (
            "too many facts",
            Box::new(move |asset, job| {
                let many: serde_json::Map<String, Value> =
                    (0..65).map(|i| (format!("f{i}"), json!(i))).collect();
                facts_payload(asset, job, 1, now, Value::Object(many))
            }),
        ),
        (
            "not a facts report",
            Box::new(move |_, _| b"garbage".to_vec()),
        ),
    ];
    for (label, build) in &cases {
        // A refused report closes the job as failed: every case gets a job of its own.
        let (asset, occurrence) = facts_job(&s).await;
        let report = build(&asset, &occurrence);
        let reply = finish(
            &s,
            &occurrence,
            1,
            Outcome::Completed,
            "collected",
            Some(&report),
        )
        .await;
        assert_eq!(reply, Reply::Rejected, "{label}");
        assert!(
            stored_facts(&s, &asset).await.is_empty(),
            "{label} stored a fact"
        );
        assert_eq!(
            job(&s, &occurrence).await.unwrap().state,
            "failed",
            "{label}"
        );
    }
    // A completion with no report at all is a success with no evidence.
    let (_, occurrence) = facts_job(&s).await;
    assert_eq!(
        finish(&s, &occurrence, 1, Outcome::Completed, "collected", None).await,
        Reply::Rejected
    );
    // A failed facts job reports its code and stores nothing.
    let (asset, occurrence) = facts_job(&s).await;
    let mut failed = b"TARANTULA_AGENT_FACTS_V1\n".to_vec();
    failed.extend_from_slice(
        json!({"asset_id": asset, "report_id": format!("{occurrence}:1"), "job_id": occurrence,
               "observed_at_unix_seconds": now, "outcome": "failed", "error_code": "authentication_failed"})
            .to_string()
            .as_bytes(),
    );
    let closed = finish(
        &s,
        &occurrence,
        1,
        Outcome::Failed,
        "authentication_failed",
        Some(&failed),
    )
    .await;
    assert!(matches!(closed, Reply::Ok { .. }), "{closed:?}");
    assert!(stored_facts(&s, &asset).await.is_empty());
    assert_eq!(job(&s, &occurrence).await.unwrap().state, "failed");
}

#[tokio::test]
async fn facts_are_stored_with_the_last_observation_winning_and_no_configuration_appears() {
    let Some(s) = scene().await else { return };
    let now = common::now() as i64;
    let (asset, first) = facts_job(&s).await;
    let report = facts_payload(
        &asset,
        &first,
        1,
        now,
        json!({"model": "CX-9000", "firmware": "9.1", "cpu.count": 4, "interfaces": ["a", "b"]}),
    );
    let closed = finish(
        &s,
        &first,
        1,
        Outcome::Completed,
        "collected",
        Some(&report),
    )
    .await;
    assert!(matches!(closed, Reply::Ok { .. }), "{closed:?}");
    let stored = stored_facts(&s, &asset).await;
    assert_eq!(
        stored
            .iter()
            .map(|(name, _, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["cpu.count", "firmware", "interfaces", "model"]
    );
    assert_eq!(stored[3].1, json!("CX-9000"));
    assert_eq!(
        s.one("SELECT count(*) FROM tarantula.config_versions WHERE organization_id=$1 AND asset_id=$2", &[&s.org, &asset]).await,
        0,
        "facts are not a configuration"
    );
    // A second occurrence on the same asset (another schedule, after the first closed) that reports an
    // OLDER observation does not replace the newer value, but a name it brings is stored.
    let (other_id, other_slot) = direct_schedule(
        &s,
        "facts",
        &s.facts_model,
        "version",
        &asset,
        30,
        3_600,
        None,
    )
    .await;
    assert!(matches!(
        s.claim(&other_id, 1, &asset, other_slot).await,
        ClaimReply::Adopted { .. }
    ));
    let second = schedule::occurrence_id(&s.org, &asset, &other_id, 1, other_slot);
    let older = facts_payload(
        &asset,
        &second,
        1,
        now - 3_600,
        json!({"model": "OLD", "extra": "new name"}),
    );
    let closed = finish(
        &s,
        &second,
        1,
        Outcome::Completed,
        "collected",
        Some(&older),
    )
    .await;
    assert!(matches!(closed, Reply::Ok { .. }), "{closed:?}");
    let after = stored_facts(&s, &asset).await;
    assert_eq!(
        after.iter().find(|(name, _, _)| name == "model").unwrap().1,
        json!("CX-9000"),
        "an older observation never replaces a newer one"
    );
    assert!(after.iter().any(|(name, _, _)| name == "extra"));
    // A facts report cannot close a configuration job.
    let config_asset = s.asset().await;
    let (config_id, config_slot) = direct_schedule(
        &s,
        "config",
        &s.config_model,
        "dump",
        &config_asset,
        30,
        3_600,
        None,
    )
    .await;
    assert!(matches!(
        s.claim(&config_id, 1, &config_asset, config_slot).await,
        ClaimReply::Adopted { .. }
    ));
    let config_job = schedule::occurrence_id(&s.org, &config_asset, &config_id, 1, config_slot);
    let wrong = facts_payload(&config_asset, &config_job, 1, now, json!({"model": "X"}));
    assert_eq!(
        finish(
            &s,
            &config_job,
            1,
            Outcome::Completed,
            "collected",
            Some(&wrong)
        )
        .await,
        Reply::Rejected
    );
    // Nor a configuration report close a facts job.
    let (facts_asset, facts_occurrence) = facts_job(&s).await;
    let report = success_payload(
        &facts_asset,
        &facts_occurrence,
        1,
        now,
        &s.facts_model,
        &doc("x"),
    );
    assert_eq!(
        finish(
            &s,
            &facts_occurrence,
            1,
            Outcome::Completed,
            "collected",
            Some(&report)
        )
        .await,
        Reply::Rejected
    );
}

// ---------------------------------------------------------------------------------------------
// Running now
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn running_now_creates_the_jobs_as_the_administrator_without_any_grant_of_an_operator() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let created = s
        .create(json!({
            "name": "Facts", "kind": "facts", "model_sha256": hex(&s.facts_model),
            "asset_id": asset, "valid_for_seconds": 3600,
            "cadence": {"type": "interval", "seconds": 3600},
        }))
        .await;
    let id = created["id"].as_str().unwrap().to_owned();
    // An operator, even with a grant of collection over the organization, cannot run a schedule.
    collection_support::grant_collection(
        &s.env,
        &s.org,
        &s.operator.id,
        &s.admin.id,
        collection_support::GrantScope::Organization,
        3600,
    )
    .await;
    let key_one = key();
    let (status, _, _) = s
        .call(
            "POST",
            &format!("schedules/{id}/run"),
            &s.operator,
            &[("Idempotency-Key", &key_one)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // The administrator can: 202 with the receipt, a job per asset.
    let (status, _, receipt) = s
        .call(
            "POST",
            &format!("schedules/{id}/run"),
            &s.admin,
            &[("Idempotency-Key", &key_one)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    assert_eq!(receipt["kind"], "facts");
    let job_id = receipt["jobs"][0]["id"].as_str().unwrap().to_owned();
    let made = job(&s, &job_id).await.unwrap();
    assert_eq!(made.kind, "facts.collect");
    assert_eq!(made.requested_by.as_deref(), Some(s.admin.id.as_str()));
    assert!(
        made.grant.is_none(),
        "the schedule's authorization, not a grant"
    );
    // Repeating the request with the same key is the same receipt and creates nothing.
    let (status, _, again) = s
        .call(
            "POST",
            &format!("schedules/{id}/run"),
            &s.admin,
            &[("Idempotency-Key", &key_one)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(again["jobs"][0]["id"], json!(job_id));
    assert_eq!(
        s.one(
            "SELECT count(*) FROM tarantula.jobs WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        1
    );
    // Another run while the asset has an open collection: nothing to collect.
    let key_two = key();
    let (status, _, busy) = s
        .call(
            "POST",
            &format!("schedules/{id}/run"),
            &s.admin,
            &[("Idempotency-Key", &key_two)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{busy}");
    assert_eq!(busy["code"], "nothing_to_collect");
    // The AGENT is handed the job with the kind and the facts flow, and runs it like any other.
    let offer = dispatch::poll(
        &s.env.db.runtime,
        &DispatchConfig::default(),
        &s.session(),
        &s.org,
        8,
    )
    .await
    .unwrap();
    assert_eq!(offer.len(), 1);
    assert_eq!(offer[0].kind, "facts.collect");
    assert_eq!(offer[0].flow, "version");
    assert!(matches!(
        dispatch::start(
            &s.env.db.runtime,
            &DispatchConfig::default(),
            &s.session(),
            &s.org,
            &job_id,
            offer[0].fencing_token
        )
        .await,
        Reply::Ok { .. }
    ));
    let report = facts_payload(
        &asset,
        &job_id,
        1,
        common::now() as i64,
        json!({"model": "CX"}),
    );
    let closed = finish(
        &s,
        &job_id,
        offer[0].fencing_token,
        Outcome::Completed,
        "collected",
        Some(&report),
    )
    .await;
    assert!(matches!(closed, Reply::Ok { .. }), "{closed:?}");
    // The history shows the manual run, who asked and what became of the job.
    let history = executions(&s, &id).await;
    assert_eq!(history["data"][0]["source"], "manual");
    assert_eq!(history["data"][0]["state"], "completed");
    // A manual job lives no longer than the authorization of the schedule.
    let until: i64 = sqlx::query_scalar("SELECT floor(extract(epoch from authorized_until))::bigint FROM tarantula.jobs WHERE id=$1")
        .bind(&job_id)
        .fetch_one(&mut *s.env.owner().await)
        .await
        .unwrap();
    assert!(
        until
            <= created["authorization"]["authorized_until_unix_seconds"]
                .as_i64()
                .unwrap()
    );
    let _ = (path(&s.org, ""), quoted(1));
}

#[tokio::test]
async fn running_needs_an_active_authorized_schedule_with_assets() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let id = s.create(s.interval(&asset, 3600)).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // No usable asset: decommissioned.
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned' WHERE id=$1")
        .bind(&asset)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let key = key();
    let (status, _, body) = s
        .call(
            "POST",
            &format!("schedules/{id}/run"),
            &s.admin,
            &[("Idempotency-Key", &key)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "no_assets_match");
    // A schedule of a status kind is not run here.
    let status_asset = s.asset().await;
    serve_asset(&s.env, &s.org, &s.agent, &status_asset, &s.admin.id).await;
    let legacy: String = sqlx::query_scalar(
        "SELECT schedule_id FROM tarantula.agent_status_schedules WHERE asset_id=$1",
    )
    .bind(&status_asset)
    .fetch_one(&mut *s.env.owner().await)
    .await
    .unwrap();
    let key = self::key();
    let (status, _, body) = s
        .call(
            "POST",
            &format!("schedules/{legacy}/run"),
            &s.admin,
            &[("Idempotency-Key", &key)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "legacy_status_schedule");
}

// ---------------------------------------------------------------------------------------------
// History, catalog and isolation
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_history_pages_by_cursor_newest_first_and_never_crosses_organizations() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let created = s.create(s.interval(&asset, 60)).await;
    let id = created["id"].as_str().unwrap().to_owned();
    // Three executions: one scheduled and two manual (each manual after the previous closed).
    let slot = next_run(&created);
    assert!(matches!(
        s.claim(&id, 1, &asset, slot).await,
        ClaimReply::Adopted { .. }
    ));
    let occurrence = schedule::occurrence_id(&s.org, &asset, &id, 1, slot);
    let document = doc("history");
    commit_artifacts(&s, &occurrence, 1, &document).await;
    let report = success_payload(
        &asset,
        &occurrence,
        1,
        common::now() as i64,
        &s.config_model,
        &document,
    );
    assert!(matches!(
        finish(
            &s,
            &occurrence,
            1,
            Outcome::Completed,
            "collected",
            Some(&report)
        )
        .await,
        Reply::Ok { .. }
    ));
    for _ in 0..2 {
        let key = key();
        let (status, _, receipt) = s
            .call(
                "POST",
                &format!("schedules/{id}/run"),
                &s.admin,
                &[("Idempotency-Key", &key)],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
        let job_id = receipt["jobs"][0]["id"].as_str().unwrap().to_owned();
        let mut tx = s.env.owner().await;
        sqlx::query(
            "UPDATE tarantula.jobs SET state='cancelled',cancel_requested_at=NULL WHERE id=$1",
        )
        .bind(&job_id)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (status, _, first) = s
        .call(
            "GET",
            &format!("schedules/{id}/executions?limit=2"),
            &s.reader,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["data"].as_array().unwrap().len(), 2);
    assert_eq!(first["data"][0]["source"], "manual");
    let cursor = first["next_cursor"].as_str().expect("a cursor").to_owned();
    let (_, _, second) = s
        .call(
            "GET",
            &format!("schedules/{id}/executions?limit=2&cursor={cursor}"),
            &s.reader,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(second["data"].as_array().unwrap().len(), 1);
    assert_eq!(second["data"][0]["id"], occurrence);
    assert!(second["next_cursor"].is_null());
    let (_, _, only_manual) = s
        .call(
            "GET",
            &format!("schedules/{id}/executions?source=manual"),
            &s.reader,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(only_manual["data"].as_array().unwrap().len(), 2);
    // A forged cursor and an unknown filter are 400; another organization's administrator sees 404.
    for bad in ["cursor=zz", "source=other"] {
        let (status, _, _) = s
            .call(
                "GET",
                &format!("schedules/{id}/executions?{bad}"),
                &s.reader,
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let other_org = s.env.org("sched-hist-other").await;
    let other_admin = s
        .env
        .person(
            "sched-hist-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let (status, _, _) = s
        .env
        .call(
            "GET",
            &path(&other_org, &format!("schedules/{id}/executions")),
            Some(&other_admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, _, theirs) = s
        .env
        .call(
            "GET",
            &path(&other_org, "schedules"),
            Some(&other_admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert!(theirs["data"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn the_listing_pages_by_cursor_and_shows_status_schedules_read_only() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    // The asset is served by a status schedule (kind status) and has two collection schedules.
    for name in ["a", "b"] {
        let mut body = s.interval(&asset, 3600);
        body["name"] = json!(name);
        s.create(body).await;
    }
    let status_id: String = sqlx::query_scalar(
        "SELECT schedule_id FROM tarantula.agent_status_schedules WHERE asset_id=$1",
    )
    .bind(&asset)
    .fetch_one(&mut *s.env.owner().await)
    .await
    .unwrap();
    let (status, _, all) = s
        .call("GET", "schedules?limit=100", &s.admin, &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    let items = all["data"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let legacy = items
        .iter()
        .find(|item| item["id"] == status_id)
        .expect("the status schedule");
    assert_eq!(legacy["kind"], "status");
    assert_eq!(legacy["managed_by"], "status_schedules");
    assert_eq!(legacy["target"]["asset_id"], asset);
    // Cursor over the three, two at a time.
    let (_, _, one) = s
        .call("GET", "schedules?limit=2", &s.admin, &[], Value::Null)
        .await;
    assert_eq!(one["data"].as_array().unwrap().len(), 2);
    let cursor = one["next_cursor"].as_str().unwrap();
    let (_, _, two) = s
        .call(
            "GET",
            &format!("schedules?limit=2&cursor={cursor}"),
            &s.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(two["data"].as_array().unwrap().len(), 1);
    // Filters.
    let (_, _, only_status) = s
        .call("GET", "schedules?kind=status", &s.admin, &[], Value::Null)
        .await;
    assert_eq!(only_status["data"].as_array().unwrap().len(), 1);
    let (_, _, only_config) = s
        .call("GET", "schedules?kind=config", &s.admin, &[], Value::Null)
        .await;
    assert_eq!(only_config["data"].as_array().unwrap().len(), 2);
    for bad in ["kind=other", "state=other", "cursor=zz", "asset_id=a%20b"] {
        let (status, _, _) = s
            .call(
                "GET",
                &format!("schedules?{bad}"),
                &s.admin,
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    // Status schedules are visible to administrators only (as they always were); an operator sees the others.
    let (_, _, member) = s
        .call("GET", "schedules?limit=100", &s.operator, &[], Value::Null)
        .await;
    assert_eq!(member["data"].as_array().unwrap().len(), 2);
    // Never written here.
    for (method, tail) in [
        ("PUT", ""),
        ("DELETE", ""),
        ("POST", "/pause"),
        ("POST", "/resume"),
    ] {
        let (status, body) = s
            .act(
                method,
                &status_id,
                tail,
                1,
                if method == "PUT" {
                    s.interval(&asset, 3600)
                } else {
                    Value::Null
                },
            )
            .await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{method} {tail}: {body}"
        );
        assert_eq!(body["code"], "legacy_status_schedule");
    }
    let (status, _, body) = s
        .call(
            "GET",
            &format!("schedules/{status_id}/executions"),
            &s.admin,
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["data"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn organizations_do_not_reach_each_others_schedules_by_any_door() {
    let Some(s) = scene().await else { return };
    let asset = s.asset().await;
    let id = s.create(s.interval(&asset, 60)).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let other_org = s.env.org("sched-iso").await;
    let other_admin = s
        .env
        .person(
            "sched-iso-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    // By the API, with the identifiers of this organization under the other's path: 404, nothing changes.
    for (method, tail) in [
        ("GET", ""),
        ("PUT", ""),
        ("DELETE", ""),
        ("POST", "/pause"),
        ("POST", "/run"),
        ("GET", "/executions"),
    ] {
        let (status, _, _) = s
            .env
            .call(
                method,
                &path(&other_org, &format!("schedules/{id}{tail}")),
                Some(&other_admin.token),
                &[("Idempotency-Key", &key()), ("If-Match", "\"1\"")],
                if method == "PUT" {
                    s.interval(&asset, 3600)
                } else {
                    Value::Null
                },
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}{tail}");
    }
    assert_eq!(s.get(&id).await["revision"], 1);
    // By the database, as the other organization's administrator: no row of this one is readable.
    let mut tx = s.env.runtime_tx(&other_admin, false, &other_org).await;
    let seen: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.schedule_revisions WHERE schedule_id=$1",
    )
    .bind(&id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(seen, 0);
    let seen: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.schedule_catalog WHERE schedule_id=$1")
            .bind(&id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(seen, 0);
    drop(tx);
    // A schedule of the other organization naming this one's asset is refused at creation, and its
    // revision cannot be inserted by hand for a schedule that is not its organization's.
    let (status, _, _) = s
        .env
        .call(
            "POST",
            &path(&other_org, "schedules"),
            Some(&other_admin.token),
            &[("Idempotency-Key", &key())],
            s.interval(&asset, 3600),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut tx = s.env.runtime_tx(&other_admin, false, &other_org).await;
    let forged = sqlx::query("INSERT INTO tarantula.schedule_revisions(organization_id,schedule_id,revision,name,state,model_sha256,flow,asset_id,cadence,interval_seconds,anchor_at,starts_at,authorized_by,authorized_at,authorized_until,changed_by) VALUES ($1,$2,2,'x','paused',$3,'dump','a','interval',60,clock_timestamp(),clock_timestamp(),$4,clock_timestamp(),clock_timestamp()+interval '1 hour',$4)")
        .bind(&other_org)
        .bind(&id)
        .bind(s.config_model.as_slice())
        .bind(&other_admin.id)
        .execute(&mut *tx)
        .await;
    assert!(
        forged.is_err(),
        "a revision for another organization's schedule"
    );
    drop(tx);
    // And a claim in the name of the other organization for this one's schedule is not an occurrence.
    let other_agent = s.env.agent(&other_org).await;
    let created = s.get(&id).await;
    let slot = next_run(&created);
    let reply = schedules::claim(
        &s.env.db.runtime,
        &AgentSession {
            agent_id: &other_agent,
            epoch: 1,
        },
        &ClaimRequest {
            organization_id: &other_org,
            occurrence_id: &schedule::occurrence_id(&other_org, &asset, &id, 1, slot),
            schedule_id: &id,
            revision: 1,
            asset_id: &asset,
            slot,
            absorbed: 0,
        },
        120,
    )
    .await;
    assert_eq!(reply, ClaimReply::Stale);
    assert_eq!(
        s.one(
            "SELECT count(*) FROM tarantula.jobs WHERE asset_id=$1",
            &[&asset]
        )
        .await,
        0
    );
    let _ = (Cadence::interval(60, 0), ZoneRules::utc());
}
