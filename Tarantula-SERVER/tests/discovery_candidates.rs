//! 05-T2: the candidates of discovery, against the real database (TARANTULA_TEST_REQUIRE_DB=1): one live row per
//! (organization, AGENT, IP) that never merges across organizations or sites; the match with the inventory
//! (strong rules by serial and chassis, the weak rule by IP restricted to the site) keeps the ambiguity and links
//! nothing by itself; the register is idempotent and creates ONE asset even under a race; `link` fills only what is
//! empty; ignore and restore are idempotent and never touch a registered candidate.
//!
//! The strong rule by chassis (`chassis_id`) is proved with a FIXTURE that writes the fact: the fact is not
//! collected anywhere in the SERVER today (05-D1), so the rule is inert in production until it is.

mod common;
mod discovery_support;
mod org_fixture;

use std::time::Duration;

use axum::http::StatusCode;
use discovery_support::{Answer, GrantScope, Scene, host, hosts, scene};
use serde_json::{Value, json};

async fn granted() -> Option<Scene> {
    let s = scene().await?;
    s.grant(&s.operator.id, GrantScope::Organization, 3_600)
        .await;
    Some(s)
}

fn with_serial(ip: &str, serial: &str) -> Value {
    json!({"ip": ip, "via": "icmp", "snmp": {"version": "v3", "credential_id": "c", "serial": serial}})
}

/// The scope reads SNMP evidence: it needs the protocol and a credential of the purpose `discovery`.
async fn snmp_scope(s: &Scene, site: Option<&str>, range: &str) -> String {
    let (status, _, credential) = s
        .post(
            &s.admin.token,
            "credentials",
            json!({"name": format!("c-{}", common::random_hex()), "type": "snmp_v3", "username": "monitor", "purpose": "discovery", "secret": {"auth_password": "authauth1", "priv_password": "privpriv1"}}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{credential}");
    let mut body = s.scope_body(&format!("snmp-{}", common::random_hex()), &[range]);
    body["protocols"] = json!(["icmp", "snmp"]);
    body["tcp_ports"] = json!([]);
    body["snmp_credentials"] = json!([credential["id"]]);
    if let Some(site) = site {
        body["site_id"] = json!(site);
    }
    let scope = s.scope_with(body).await;
    scope["id"].as_str().unwrap().to_owned()
}

/// The credential id the evidence names must be the scope's: rewrite the placeholder `c` of the fixtures.
async fn credential_of(s: &Scene, scope: &str) -> String {
    let (_, _, body) = s
        .get(&s.admin.token, &format!("discovery-scopes/{scope}"))
        .await;
    body["snmp_credentials"][0].as_str().unwrap().to_owned()
}

fn evidence(credential: &str, list: Vec<Value>) -> String {
    hosts(list).replace(
        "\"credential_id\":\"c\"",
        &format!("\"credential_id\":\"{credential}\""),
    )
}

async fn facts(s: &Scene, asset: &str, name: &str, value: Value) {
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.asset_facts(organization_id,asset_id,name,value,observed_at,collection_id) VALUES ($1,$2,$3,$4,clock_timestamp(),$5)")
        .bind(&s.org)
        .bind(asset)
        .bind(name)
        .bind(value)
        .bind(org_fixture::random_bytes(16))
        .execute(&mut *tx)
        .await
        .expect("fact fixture");
    tx.commit().await.expect("commit fact");
}

#[tokio::test]
async fn a_candidate_is_known_only_by_exactly_one_strong_match_and_ambiguity_is_never_resolved_by_itself()
 {
    let Some(s) = granted().await else { return };
    let site_a = s.env.site(&s.org).await;
    let site_b = s.env.site(&s.org).await;
    let scope = snmp_scope(&s, Some(&site_a), "10.70.0.0/24").await;
    let credential = credential_of(&s, &scope).await;
    // The inventory.
    let known = s.asset_with(Some("SN-1234"), None, Some(&site_a)).await;
    let spaced = s.asset_with(Some("AB 99"), None, None).await;
    let dup1 = s.asset_with(Some("DUP-1"), None, None).await;
    let dup2 = s.asset_with(Some("DUP-1"), None, None).await;
    let serial_of_a = s.asset_with(Some("SA-1"), None, None).await;
    let ip_of_b = s.asset_with(None, Some("10.70.0.4"), Some(&site_a)).await;
    let only_ip = s.asset_with(None, Some("10.70.0.5"), Some(&site_a)).await;
    let other_site = s.asset_with(None, Some("10.70.0.6"), Some(&site_b)).await;
    let same_site = s.asset_with(None, Some("10.70.0.7"), Some(&site_a)).await;
    let no_site = s.asset_with(None, Some("10.70.0.8"), None).await;
    let gone = s.asset_with(Some("GONE-1"), None, None).await;
    {
        let mut tx = s.env.owner().await;
        sqlx::query("UPDATE tarantula.assets SET deleted_at=clock_timestamp(),deleted_by=$2,status='decommissioned' WHERE id=$1")
            .bind(&gone)
            .bind(&s.admin.id)
            .execute(&mut *tx)
            .await
            .expect("delete");
        tx.commit().await.unwrap();
    }
    let batch = evidence(
        &credential,
        vec![
            with_serial("10.70.0.1", " sn-1234 "),
            with_serial("10.70.0.2", "ab99"),
            with_serial("10.70.0.3", "DUP-1"),
            with_serial("10.70.0.4", "SA-1"),
            host("10.70.0.5"),
            host("10.70.0.6"),
            host("10.70.0.7"),
            host("10.70.0.8"),
            host("10.70.0.9"),
            with_serial("10.70.0.10", "GONE-1"),
            with_serial("10.70.0.11", "UNKNOWN-1"),
        ],
    );
    s.observe(&scope, &["10.70.0.0/24"], &batch).await;
    let state = |c: &Value| {
        (
            c["state"].as_str().unwrap().to_owned(),
            c["match_kind"].as_str().map(str::to_owned),
        )
    };
    let by = |ip: &str| {
        let s = &s;
        let ip = ip.to_owned();
        async move { s.candidate(&ip).await }
    };
    // Known: ONE asset by the strong rule, the serial compared without case and spaces, nobody else by any rule.
    let c = by("10.70.0.1").await;
    assert_eq!(state(&c), ("known".into(), Some("serial".into())));
    assert_eq!(c["matched_asset_ids"], json!([known]));
    let c = by("10.70.0.2").await;
    assert_eq!(state(&c), ("known".into(), Some("serial".into())));
    assert_eq!(c["matched_asset_ids"], json!([spaced]));
    // Ambiguous: two assets share the serial; the serial of one and the IP of another; only the IP.
    let c = by("10.70.0.3").await;
    assert_eq!(state(&c), ("ambiguous".into(), Some("multiple".into())));
    let mut matched: Vec<String> = c["matched_asset_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    matched.sort();
    let mut expected = vec![dup1.clone(), dup2.clone()];
    expected.sort();
    assert_eq!(matched, expected);
    let c = by("10.70.0.4").await;
    assert_eq!(state(&c), ("ambiguous".into(), Some("conflict".into())));
    assert_eq!(c["matched_asset_ids"].as_array().unwrap().len(), 2);
    let _ = (&serial_of_a, &ip_of_b);
    let c = by("10.70.0.5").await;
    assert_eq!(
        state(&c),
        ("ambiguous".into(), Some("ip_only".into())),
        "an address alone never identifies"
    );
    assert_eq!(c["matched_asset_ids"], json!([only_ip]));
    // M5: the same private range repeats between sites: an asset of ANOTHER site (or of none) is not the match of
    // an address seen in the site of the scope; the control is the asset of the same site, the line above.
    assert_eq!(
        state(&by("10.70.0.6").await),
        ("new".into(), None),
        "an asset of another site"
    );
    assert_eq!(
        state(&by("10.70.0.8").await),
        ("new".into(), None),
        "an asset with no site"
    );
    let c = by("10.70.0.7").await;
    assert_eq!(state(&c), ("ambiguous".into(), Some("ip_only".into())));
    assert_eq!(c["matched_asset_ids"], json!([same_site]));
    let _ = (&other_site, &no_site);
    // New: nobody; a deleted asset is nobody either.
    assert_eq!(state(&by("10.70.0.9").await), ("new".into(), None));
    assert_eq!(
        state(&by("10.70.0.10").await),
        ("new".into(), None),
        "a deleted asset does not match"
    );
    assert_eq!(state(&by("10.70.0.11").await), ("new".into(), None));
    // Nothing is linked by itself: no candidate is registered, no asset was touched.
    assert_eq!(
        s.count("SELECT count(*) FROM tarantula.discovery_candidates WHERE organization_id=$1 AND state='registered'", &[&s.org]).await,
        0
    );

    // The ambiguity is PRESERVED by new observations (the inventory did not change): it does not become `known`,
    // and the count of sightings grows.
    s.observe(
        &scope,
        &["10.70.0.0/24"],
        &evidence(
            &credential,
            vec![
                with_serial("10.70.0.3", "DUP-1"),
                host("10.70.0.5"),
                with_serial("10.70.0.1", "sn-1234"),
            ],
        ),
    )
    .await;
    let c = by("10.70.0.3").await;
    assert_eq!(
        (state(&c), c["seen_count"].as_i64()),
        (("ambiguous".into(), Some("multiple".into())), Some(2))
    );
    assert_eq!(state(&by("10.70.0.5").await).0, "ambiguous");
    assert_eq!(state(&by("10.70.0.1").await).0, "known");
    // A candidate that was `new` becomes ambiguous when the inventory gains an asset with its address (recomputed).
    let late = s.asset_with(None, Some("10.70.0.9"), Some(&site_a)).await;
    s.observe(
        &scope,
        &["10.70.0.0/24"],
        &evidence(&credential, vec![host("10.70.0.9")]),
    )
    .await;
    let c = by("10.70.0.9").await;
    assert_eq!(
        (state(&c), &c["matched_asset_ids"]),
        (("ambiguous".into(), Some("ip_only".into())), &json!([late]))
    );
}

#[tokio::test]
async fn a_change_of_identity_at_an_address_is_signalled_and_the_chassis_rule_is_proved_with_a_fixture()
 {
    let Some(s) = granted().await else { return };
    let scope = snmp_scope(&s, None, "10.72.0.0/24").await;
    let credential = credential_of(&s, &scope).await;
    s.observe(
        &scope,
        &["10.72.0.0/24"],
        &evidence(&credential, vec![with_serial("10.72.0.30", "X-1")]),
    )
    .await;
    let first = s.candidate("10.72.0.30").await;
    assert!(first["identity_changed_at_unix_seconds"].is_null());
    // The same address now shows ANOTHER serial: the change is marked (the device may have been swapped).
    s.observe(
        &scope,
        &["10.72.0.0/24"],
        &evidence(&credential, vec![with_serial("10.72.0.30", "Y-2")]),
    )
    .await;
    let second = s.candidate("10.72.0.30").await;
    assert!(
        second["identity_changed_at_unix_seconds"].is_i64(),
        "{second}"
    );
    // An ignored candidate stays ignored while its identity is the same, and comes back when it changes.
    let (status, _, ignored) = s
        .send(
            "POST",
            &format!(
                "discovery-candidates/{}/ignore",
                second["id"].as_str().unwrap()
            ),
            &s.operator.token,
            &[("If-Match", &format!("\"{}\"", second["revision"]))],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, ignored["state"].as_str()),
        (StatusCode::OK, Some("ignored"))
    );
    s.observe(
        &scope,
        &["10.72.0.0/24"],
        &evidence(&credential, vec![with_serial("10.72.0.30", "Y-2")]),
    )
    .await;
    assert_eq!(
        s.candidate("10.72.0.30").await["state"],
        "ignored",
        "the same identity stays ignored"
    );
    s.observe(
        &scope,
        &["10.72.0.0/24"],
        &evidence(&credential, vec![with_serial("10.72.0.30", "Z-3")]),
    )
    .await;
    assert_eq!(
        s.candidate("10.72.0.30").await["state"],
        "new",
        "another identity is a new question"
    );

    // The strong rule 2 (chassis), with a fixture that writes the fact `chassis_id` (05-D1: inert in production).
    let switch = s.asset_with(None, None, None).await;
    facts(&s, &switch, "chassis_id", json!("00:11:22:33:44:55")).await;
    let chassis = json!({"ip": "10.72.0.40", "via": "icmp", "snmp": {"version": "v3", "credential_id": credential, "chassis_id": "00:11:22:33:44:55"}});
    s.observe(&scope, &["10.72.0.0/24"], &hosts(vec![chassis]))
        .await;
    let c = s.candidate("10.72.0.40").await;
    assert_eq!(
        (c["state"].as_str(), c["match_kind"].as_str()),
        (Some("known"), Some("chassis"))
    );
    assert_eq!(c["matched_asset_ids"], json!([switch]));
}

#[tokio::test]
async fn the_same_address_seen_by_two_agents_or_in_two_sites_is_two_candidates_that_never_merge() {
    let Some(s) = granted().await else { return };
    let site_a = s.env.site(&s.org).await;
    let site_b = s.env.site(&s.org).await;
    let agent_b = s.second_agent().await;
    // Two scopes over the SAME private range, one per site, each served by its own AGENT.
    let mut body = s.scope_body("site-a", &["10.71.0.0/24"]);
    body["site_id"] = json!(site_a);
    let scope_a = s.scope_with(body).await["id"].as_str().unwrap().to_owned();
    let mut body = s.scope_body("site-b", &["10.71.0.0/24"]);
    body["agent_id"] = json!(discovery_support::hex(&agent_b));
    body["site_id"] = json!(site_b);
    let scope_b = s.scope_with(body).await["id"].as_str().unwrap().to_owned();
    // The inventory has an asset of site A at that address.
    let asset = s.asset_with(None, Some("10.71.0.7"), Some(&site_a)).await;
    s.observe(&scope_a, &["10.71.0.0/24"], &hosts(vec![host("10.71.0.7")]))
        .await;
    s.observe_as(
        &agent_b,
        &scope_b,
        &["10.71.0.0/24"],
        &hosts(vec![host("10.71.0.7")]),
    )
    .await;
    let (_, _, all) = s
        .get(&s.admin.token, "discovery-candidates?network=10.71.0.7/32")
        .await;
    let rows = all["data"].as_array().unwrap();
    assert_eq!(
        rows.len(),
        2,
        "one candidate per (organization, AGENT, IP): {all}"
    );
    assert_ne!(rows[0]["id"], rows[1]["id"]);
    let of_site = |site: &str| {
        rows.iter()
            .find(|row| row["site_id"] == site)
            .unwrap_or_else(|| panic!("no row of {site}"))
            .clone()
    };
    // The asset of site A matches the address seen in site A, and does NOT match the same address seen in site B.
    let a = of_site(&site_a);
    let b = of_site(&site_b);
    assert_eq!(
        (a["state"].as_str(), a["matched_asset_ids"].clone()),
        (Some("ambiguous"), json!([asset]))
    );
    assert_eq!(
        (b["state"].as_str(), b["matched_asset_ids"].clone()),
        (Some("new"), json!([])),
        "a candidate of site B never matches by IP an asset of site A"
    );
    // The same AGENT seeing the same address through another scope is the SAME candidate (it is not duplicated).
    s.observe(&scope_a, &["10.71.0.0/24"], &hosts(vec![host("10.71.0.7")]))
        .await;
    let (_, _, all) = s
        .get(&s.admin.token, "discovery-candidates?network=10.71.0.7/32")
        .await;
    assert_eq!(all["data"].as_array().unwrap().len(), 2);
    assert_eq!(of_site_count(&s, &site_a).await, 2, "seen twice");
}

async fn of_site_count(s: &Scene, site: &str) -> i64 {
    s.count(
        "SELECT seen_count FROM tarantula.discovery_candidates WHERE organization_id=$1 AND site_id=$2",
        &[&s.org, site],
    )
    .await
}

async fn register(s: &Scene, token: &str, candidate: &Value, body: Value) -> Answer {
    let id = candidate["id"].as_str().unwrap();
    let revision = format!("\"{}\"", candidate["revision"]);
    s.send(
        "POST",
        &format!("discovery-candidates/{id}/register"),
        token,
        &[("If-Match", &revision)],
        body,
    )
    .await
}

async fn assets_named(s: &Scene, hostname: &str) -> i64 {
    // The inventory has no policy for the owner: read it in the global context the fixtures use.
    let mut tx = s.env.owner().await;
    sqlx::query_scalar("SELECT count(*) FROM tarantula.assets WHERE organization_id=$1 AND lower(hostname)=lower($2)")
        .bind(&s.org)
        .bind(hostname)
        .fetch_one(&mut *tx)
        .await
        .expect("count")
}

#[tokio::test]
async fn registering_creates_one_asset_from_the_candidate_and_the_second_call_returns_the_same_one()
{
    let Some(s) = granted().await else { return };
    let site = s.env.site(&s.org).await;
    let scope = snmp_scope(&s, Some(&site), "10.73.0.0/24").await;
    let credential = credential_of(&s, &scope).await;
    s.observe(
        &scope,
        &["10.73.0.0/24"],
        &evidence(
            &credential,
            vec![with_serial("10.73.0.5", "NEW-SN-1"), host("10.73.0.6")],
        ),
    )
    .await;
    let candidate = s.candidate("10.73.0.5").await;
    assert_eq!(candidate["state"], "new");
    // A reader may not; an operator may (`asset.create` by role); a stale If-Match is a 412; the control is below.
    let hostname = format!("sw-{}", common::random_hex());
    let draft =
        json!({"resolution": "create", "asset": {"hostname": hostname, "use_serial": true}});
    assert_eq!(
        register(&s, &s.reader.token, &candidate, draft.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let mut stale = candidate.clone();
    stale["revision"] = json!(99);
    assert_eq!(
        register(&s, &s.operator.token, &stale, draft.clone())
            .await
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        assets_named(&s, &hostname).await,
        0,
        "nothing was created by the refusals"
    );
    let (status, _, answer) = register(&s, &s.operator.token, &candidate, draft.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let asset_id = answer["asset_id"].as_str().unwrap().to_owned();
    assert_eq!(answer["candidate"]["state"], "registered");
    // The asset is made of the candidate: its address, the serial the person confirmed and the site of the scope.
    let (status, _, asset) = s.get(&s.admin.token, &format!("assets/{asset_id}")).await;
    assert_eq!(status, StatusCode::OK, "{asset}");
    assert_eq!(
        (
            asset["management_ip"].as_str(),
            asset["serial_number"].as_str(),
            asset["site_id"].as_str()
        ),
        (Some("10.73.0.5"), Some("NEW-SN-1"), Some(site.as_str()))
    );
    // The second call (another key, the stale If-Match of the first, same resolution): the same asset, nothing new.
    let (status, _, again) = register(
        &s,
        &s.operator.token,
        &candidate,
        json!({"resolution": "create", "asset": {"hostname": "another-name"}}),
    )
    .await;
    assert_eq!(
        (status, again["asset_id"].as_str()),
        (StatusCode::OK, Some(asset_id.as_str())),
        "{again}"
    );
    assert_eq!(assets_named(&s, "another-name").await, 0);
    // The serial is the person's to confirm: without `use_serial` the asset gets none.
    let other = s.candidate("10.73.0.6").await;
    let (status, _, answer) = register(&s, &s.operator.token, &other, json!({"resolution": "create", "asset": {"hostname": format!("sw-{}", common::random_hex())}})).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let (_, _, asset) = s
        .get(
            &s.admin.token,
            &format!("assets/{}", answer["asset_id"].as_str().unwrap()),
        )
        .await;
    assert!(asset["serial_number"].is_null());
    // The audit trail and the event: ids only.
    let audit = s.env.audit(&s.org).await;
    assert!(audit.iter().any(
        |(action, details)| action == "discovery.candidate_registered"
            && details["asset_id"] == json!(asset_id)
            && details["resolution"] == "create"
    ));
}

#[tokio::test]
async fn two_registrations_racing_for_one_candidate_end_in_one_asset() {
    let Some(s) = granted().await else { return };
    let scope = s.scope_id(&["10.74.0.0/24"]).await;
    s.observe(&scope, &["10.74.0.0/24"], &hosts(vec![host("10.74.0.5")]))
        .await;
    let candidate = s.candidate("10.74.0.5").await;
    let id = candidate["id"].as_str().unwrap().to_owned();
    let hostname = format!("race-{}", common::random_hex());
    // A transaction holds the candidate: both registrations arrive and wait for it (no timing decides the outcome,
    // the lock does). Then it lets go.
    let mut holder = s.env.owner().await;
    sqlx::query("SELECT 1 FROM tarantula.discovery_candidates WHERE id=$1 FOR UPDATE")
        .bind(&id)
        .fetch_one(&mut *holder)
        .await
        .expect("hold");
    let spawn = |n: u32| {
        let app = s.env.app.clone();
        let url = s.url(&format!("discovery-candidates/{id}/register"));
        let token = s.operator.token.clone();
        let revision = format!("\"{}\"", candidate["revision"]);
        let body = json!({"resolution": "create", "asset": {"hostname": hostname}});
        let key = format!("race-{n}-{}", common::random_hex());
        tokio::spawn(async move {
            org_fixture::call_on(
                &app,
                "POST",
                &url,
                Some(&token),
                &[("Idempotency-Key", &key), ("If-Match", &revision)],
                body,
            )
            .await
        })
    };
    let (first, second) = (spawn(1), spawn(2));
    tokio::time::sleep(Duration::from_millis(500)).await;
    holder.rollback().await.expect("release");
    let mut statuses = vec![first.await.unwrap().0, second.await.unwrap().0];
    statuses.sort();
    assert_eq!(
        statuses,
        vec![StatusCode::OK, StatusCode::CREATED],
        "one creates, the other is told the same"
    );
    assert_eq!(assets_named(&s, &hostname).await, 1, "a single asset");
}

#[tokio::test]
async fn create_is_refused_over_a_known_candidate_an_ignored_one_and_an_unacknowledged_ambiguity() {
    let Some(s) = granted().await else { return };
    let site = s.env.site(&s.org).await;
    let scope = snmp_scope(&s, Some(&site), "10.75.0.0/24").await;
    let credential = credential_of(&s, &scope).await;
    let known = s.asset_with(Some("KNOWN-9"), None, None).await;
    let only_ip = s.asset_with(None, Some("10.75.0.6"), Some(&site)).await;
    s.observe(
        &scope,
        &["10.75.0.0/24"],
        &evidence(
            &credential,
            vec![
                with_serial("10.75.0.5", "KNOWN-9"),
                host("10.75.0.6"),
                host("10.75.0.7"),
            ],
        ),
    )
    .await;
    let new_name = || format!("n-{}", common::random_hex());
    // known: use `link` (409 already_known).
    let c = s.candidate("10.75.0.5").await;
    let (status, _, answer) = register(
        &s,
        &s.operator.token,
        &c,
        json!({"resolution": "create", "asset": {"hostname": new_name()}}),
    )
    .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::CONFLICT, Some("already_known"))
    );
    // ambiguous: only with the person's acknowledgement (the control: with it, it is created).
    let c = s.candidate("10.75.0.6").await;
    let (status, _, answer) = register(
        &s,
        &s.operator.token,
        &c,
        json!({"resolution": "create", "asset": {"hostname": new_name()}}),
    )
    .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::CONFLICT, Some("ambiguity_not_acknowledged"))
    );
    let (status, _, answer) = register(&s, &s.operator.token, &c, json!({"resolution": "create", "asset": {"hostname": new_name()}, "acknowledge_ambiguity": true})).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    // ignored: restored first; a hostname already taken is a 409; a body that is not a registration is a 400.
    let c = s.candidate("10.75.0.7").await;
    let (_, _, ignored) = s
        .send(
            "POST",
            &format!("discovery-candidates/{}/ignore", c["id"].as_str().unwrap()),
            &s.operator.token,
            &[("If-Match", &format!("\"{}\"", c["revision"]))],
            Value::Null,
        )
        .await;
    let (status, _, answer) = register(
        &s,
        &s.operator.token,
        &ignored,
        json!({"resolution": "create", "asset": {"hostname": new_name()}}),
    )
    .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::CONFLICT, Some("candidate_ignored")),
        "{answer}"
    );
    let (_, _, restored) = s
        .send(
            "POST",
            &format!("discovery-candidates/{}/restore", c["id"].as_str().unwrap()),
            &s.operator.token,
            &[("If-Match", &format!("\"{}\"", ignored["revision"]))],
            Value::Null,
        )
        .await;
    assert_eq!(restored["state"], "new");
    let taken = s.env.asset(&s.org, "active", &[]).await;
    let (_, _, taken_asset) = s.get(&s.admin.token, &format!("assets/{taken}")).await;
    let (status, _, answer) = register(
        &s,
        &s.operator.token,
        &restored,
        json!({"resolution": "create", "asset": {"hostname": taken_asset["hostname"]}}),
    )
    .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::CONFLICT, Some("hostname_taken")),
        "{answer}"
    );
    assert_eq!(
        register(
            &s,
            &s.operator.token,
            &restored,
            json!({"resolution": "create"})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(register(&s, &s.operator.token, &restored, json!({"resolution": "create", "asset": {"hostname": new_name(), "management_ip": "10.9.9.9"}})).await.0, StatusCode::BAD_REQUEST, "the address is the candidate's, never typed");
    let _ = (known, only_ip);
}

#[tokio::test]
async fn link_fills_only_what_is_empty_never_overwrites_and_names_an_asset_the_match_found() {
    let Some(s) = granted().await else { return };
    let site = s.env.site(&s.org).await;
    let scope = snmp_scope(&s, Some(&site), "10.76.0.0/24").await;
    let credential = credential_of(&s, &scope).await;
    // An asset that has the address but no serial: linking fills the serial.
    let empty = s.asset_with(None, Some("10.76.0.5"), Some(&site)).await;
    // An asset that has the address AND another serial: linking never overwrites it.
    let full = s
        .asset_with(Some("S-OLD"), Some("10.76.0.6"), Some(&site))
        .await;
    let stranger = s.asset_with(None, Some("10.76.0.99"), Some(&site)).await;
    s.observe(
        &scope,
        &["10.76.0.0/24"],
        &evidence(
            &credential,
            vec![
                with_serial("10.76.0.5", "S-FILL"),
                with_serial("10.76.0.6", "S-NEW"),
            ],
        ),
    )
    .await;
    let c = s.candidate("10.76.0.5").await;
    assert_eq!(c["state"], "ambiguous");
    // An asset the match did not name is refused (and so is a reader).
    let (status, _, answer) = register(
        &s,
        &s.operator.token,
        &c,
        json!({"resolution": "link", "asset_id": stranger}),
    )
    .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("asset_not_matched"))
    );
    assert_eq!(
        register(
            &s,
            &s.reader.token,
            &c,
            json!({"resolution": "link", "asset_id": empty})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, _, linked) = register(
        &s,
        &s.operator.token,
        &c,
        json!({"resolution": "link", "asset_id": empty}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{linked}");
    assert_eq!(linked["filled"], json!(["serial_number"]));
    assert_eq!(linked["candidate"]["state"], "registered");
    let (_, _, asset) = s.get(&s.admin.token, &format!("assets/{empty}")).await;
    assert_eq!(
        (
            asset["serial_number"].as_str(),
            asset["management_ip"].as_str()
        ),
        (Some("S-FILL"), Some("10.76.0.5"))
    );
    // Never overwrites.
    let c = s.candidate("10.76.0.6").await;
    let (status, _, linked) = register(
        &s,
        &s.operator.token,
        &c,
        json!({"resolution": "link", "asset_id": full}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{linked}");
    assert_eq!(linked["filled"], json!([]));
    let (_, _, asset) = s.get(&s.admin.token, &format!("assets/{full}")).await;
    assert_eq!(
        asset["serial_number"], "S-OLD",
        "what the inventory had is kept"
    );
    // A second link of the same candidate to the same asset is the same answer.
    let (status, _, again) = register(
        &s,
        &s.operator.token,
        &c,
        json!({"resolution": "link", "asset_id": full}),
    )
    .await;
    assert_eq!(
        (status, again["asset_id"].as_str()),
        (StatusCode::OK, Some(full.as_str()))
    );
}

#[tokio::test]
async fn ignore_and_restore_are_idempotent_and_never_touch_a_registered_candidate() {
    let Some(s) = granted().await else { return };
    let scope = s.scope_id(&["10.77.0.0/24"]).await;
    s.observe(
        &scope,
        &["10.77.0.0/24"],
        &hosts(vec![host("10.77.0.5"), host("10.77.0.6")]),
    )
    .await;
    let c = s.candidate("10.77.0.5").await;
    let id = c["id"].as_str().unwrap().to_owned();
    let call = |token: String, action: &'static str, revision: Value| {
        let s = &s;
        let id = id.clone();
        async move {
            s.send(
                "POST",
                &format!("discovery-candidates/{id}/{action}"),
                &token,
                &[("If-Match", &format!("\"{revision}\""))],
                Value::Null,
            )
            .await
        }
    };
    assert_eq!(
        call(s.reader.token.clone(), "ignore", c["revision"].clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, headers, ignored) =
        call(s.operator.token.clone(), "ignore", c["revision"].clone()).await;
    assert_eq!(
        (status, ignored["state"].as_str()),
        (StatusCode::OK, Some("ignored"))
    );
    assert!(headers.contains_key("etag"));
    // Again (even with the old revision): still ignored, nothing else changes.
    let (status, _, again) = call(s.operator.token.clone(), "ignore", c["revision"].clone()).await;
    assert_eq!(
        (status, again["revision"].clone()),
        (StatusCode::OK, ignored["revision"].clone())
    );
    // A stale revision on a change that DOES change something is a 412.
    assert_eq!(
        call(s.operator.token.clone(), "restore", c["revision"].clone())
            .await
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    let (status, _, restored) = call(
        s.operator.token.clone(),
        "restore",
        ignored["revision"].clone(),
    )
    .await;
    assert_eq!(
        (status, restored["state"].as_str()),
        (StatusCode::OK, Some("new"))
    );
    // Registered: final.
    let (status, _, registered) = register(&s, &s.operator.token, &restored, json!({"resolution": "create", "asset": {"hostname": format!("r-{}", common::random_hex())}})).await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let (status, _, answer) = call(
        s.operator.token.clone(),
        "ignore",
        registered["candidate"]["revision"].clone(),
    )
    .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::CONFLICT, Some("candidate_registered"))
    );
    // And the database itself: the owner cannot undo a registration, nor take the link away.
    let mut tx = s.env.owner().await;
    let error = sqlx::query("UPDATE tarantula.discovery_candidates SET state='new',registered_asset_id=NULL,registered_resolution=NULL WHERE id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .expect_err("registered is final");
    assert!(discovery_support::code_of(&error).is_some());
    // The ignored state came from the audit: ids only.
    let audit = s.env.audit(&s.org).await;
    for action in [
        "discovery.candidate_ignored",
        "discovery.candidate_restored",
    ] {
        assert!(
            audit
                .iter()
                .any(|(name, details)| name == action && details["candidate_id"] == json!(id)),
            "{action}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// REV2 (review of the Senior)
// ---------------------------------------------------------------------------------------------

/// The actions the audit trail of the organization holds for this asset.
async fn audit_of_asset(s: &Scene, asset: &str) -> Vec<(String, Value)> {
    s.env
        .audit(&s.org)
        .await
        .into_iter()
        .filter(|(_, details)| details["asset_id"] == json!(asset))
        .collect()
}

#[tokio::test]
async fn link_goes_through_the_inventory_update_audited_and_only_to_an_asset_without_a_site_or_of_the_candidates_site()
 {
    let Some(s) = granted().await else { return };
    let site_a = s.env.site(&s.org).await;
    let site_b = s.env.site(&s.org).await;
    let scope = snmp_scope(&s, Some(&site_a), "10.78.0.0/24").await;
    let nosite_scope = snmp_scope(&s, None, "10.78.1.0/24").await;
    let credential = credential_of(&s, &scope).await;
    let nosite_credential = credential_of(&s, &nosite_scope).await;
    // The same serial number names an asset of ANOTHER site: the strong rule ignores the site, so the candidate is
    // `known`, and the link must still be refused (the same private range repeats between sites).
    let other_site = s.asset_with(Some("S-B"), None, Some(&site_b)).await;
    let same_site = s.asset_with(Some("S-A"), None, Some(&site_a)).await;
    let without_site = s.asset_with(Some("S-N"), None, None).await;
    s.observe(
        &scope,
        &["10.78.0.0/24"],
        &evidence(
            &credential,
            vec![
                with_serial("10.78.0.5", "S-B"),
                with_serial("10.78.0.6", "S-A"),
                with_serial("10.78.0.7", "S-N"),
            ],
        ),
    )
    .await;
    let c = s.candidate("10.78.0.5").await;
    assert_eq!(c["state"], "known", "{c}");
    let (status, _, answer) = register(
        &s,
        &s.operator.token,
        &c,
        json!({"resolution": "link", "asset_id": other_site}),
    )
    .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("asset_site_mismatch")
        ),
        "{answer}"
    );
    let (_, _, untouched) = s.get(&s.admin.token, &format!("assets/{other_site}")).await;
    assert_eq!(
        untouched["management_ip"],
        Value::Null,
        "the asset of another site was not touched"
    );
    // The controls: the asset of the candidate's own site, and an asset without a site, are linked.
    let c = s.candidate("10.78.0.6").await;
    let (status, _, linked) = register(
        &s,
        &s.operator.token,
        &c,
        json!({"resolution": "link", "asset_id": same_site}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{linked}");
    assert_eq!(linked["filled"], json!(["management_ip"]));
    let c = s.candidate("10.78.0.7").await;
    let (status, _, linked) = register(
        &s,
        &s.operator.token,
        &c,
        json!({"resolution": "link", "asset_id": without_site}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{linked}");
    // The update is the inventory's: audited as `asset.updated` (who, which revision, that it came from discovery).
    let trail = audit_of_asset(&s, &same_site).await;
    assert!(
        trail
            .iter()
            .any(|(action, details)| action == "asset.updated"
                && details["source"] == "discovery"
                && details["revision"]
                    .as_i64()
                    .is_some_and(|revision| revision >= 2)),
        "{trail:?}"
    );
    // A candidate of a scope WITHOUT a site does not link to an asset that has one.
    let with_site = s.asset_with(Some("S-W"), None, Some(&site_a)).await;
    s.observe(
        &nosite_scope,
        &["10.78.1.0/24"],
        &evidence(&nosite_credential, vec![with_serial("10.78.1.5", "S-W")]),
    )
    .await;
    let c = s.candidate("10.78.1.5").await;
    assert_eq!(c["site_id"], Value::Null);
    let (status, _, answer) = register(
        &s,
        &s.operator.token,
        &c,
        json!({"resolution": "link", "asset_id": with_site}),
    )
    .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("asset_site_mismatch")
        )
    );
}

#[tokio::test]
async fn creating_an_asset_from_a_candidate_is_audited_as_the_inventory_audits_a_creation() {
    let Some(s) = granted().await else { return };
    let scope = s.scope_id(&["10.78.2.0/24"]).await;
    s.observe(&scope, &["10.78.2.0/24"], &hosts(vec![host("10.78.2.5")]))
        .await;
    let c = s.candidate("10.78.2.5").await;
    let (status, _, created) = register(
        &s,
        &s.operator.token,
        &c,
        json!({"resolution": "create", "asset": {"hostname": format!("n{}.example.net", common::random_hex())}}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let asset = created["asset_id"].as_str().unwrap().to_owned();
    let trail = audit_of_asset(&s, &asset).await;
    assert!(
        trail
            .iter()
            .any(|(action, details)| action == "asset.created" && details["source"] == "discovery"),
        "{trail:?}"
    );
}

#[tokio::test]
async fn the_detail_of_a_candidate_shows_an_operator_only_the_observations_of_the_sites_it_covers()
{
    let Some(s) = granted().await else { return };
    let site_a = s.env.site(&s.org).await;
    let site_b = s.env.site(&s.org).await;
    // ONE AGENT serves two sites with the SAME range: one candidate row (organization, AGENT, IP), observed twice.
    let mut body_a = s.scope_body("twin-a", &["10.79.0.0/24"]);
    body_a["site_id"] = json!(site_a);
    let scope_a = s.scope_with(body_a).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut body_b = s.scope_body("twin-b", &["10.79.0.0/24"]);
    body_b["site_id"] = json!(site_b);
    let scope_b = s.scope_with(body_b).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let run_a = s
        .observe(&scope_a, &["10.79.0.0/25"], &hosts(vec![host("10.79.0.5")]))
        .await
        .run_id;
    s.observe(&scope_b, &["10.79.0.0/25"], &hosts(vec![host("10.79.0.5")]))
        .await;
    let c = s.candidate("10.79.0.5").await;
    assert_eq!(
        s.candidates().await.len(),
        1,
        "one candidate for the address"
    );
    let id = c["id"].as_str().unwrap();
    // The control: an administrator sees both observations.
    let (_, _, whole) = s
        .get(&s.admin.token, &format!("discovery-candidates/{id}"))
        .await;
    assert_eq!(whole["observations"].as_array().map(Vec::len), Some(2));
    // An operator holding the grant of site A only: the candidate is visible (one observation is of its site), the
    // observation of site B is not.
    let narrow = s
        .env
        .person("disc-narrow", Some((&s.org, "operator")))
        .await;
    s.grant(&narrow.id, GrantScope::Site(site_a), 3_600).await;
    let (status, _, seen) = s
        .get(&narrow.token, &format!("discovery-candidates/{id}"))
        .await;
    assert_eq!(status, StatusCode::OK, "{seen}");
    let observations = seen["observations"].as_array().expect("observations");
    assert_eq!(observations.len(), 1, "{seen}");
    assert_eq!(observations[0]["run_id"], json!(run_a));
}

#[tokio::test]
async fn the_database_re_checks_a_registration_the_api_already_decided() {
    let Some(s) = granted().await else { return };
    let site_a = s.env.site(&s.org).await;
    let site_b = s.env.site(&s.org).await;
    let scope = snmp_scope(&s, Some(&site_a), "10.80.0.0/24").await;
    let credential = credential_of(&s, &scope).await;
    let matched = s.asset_with(Some("S-M"), None, Some(&site_a)).await;
    let stranger = s.asset_with(Some("S-X"), None, Some(&site_a)).await;
    let elsewhere = s.asset_with(Some("S-E"), None, Some(&site_b)).await;
    let doomed = s.asset_with(Some("S-D"), None, Some(&site_a)).await;
    s.observe(
        &scope,
        &["10.80.0.0/24"],
        &evidence(
            &credential,
            vec![
                with_serial("10.80.0.5", "S-M"),
                with_serial("10.80.0.6", "S-E"),
                with_serial("10.80.0.7", "S-D"),
                with_serial("10.80.0.8", "S-FREE"),
            ],
        ),
    )
    .await;
    let commit = |candidate: String, resolution: &'static str, asset: String| {
        let s = &s;
        async move {
            let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
            sqlx::query_scalar::<_, i64>("SELECT tarantula.discovery_register_commit($1,$2,$3)")
                .bind(candidate)
                .bind(resolution)
                .bind(asset)
                .fetch_one(&mut *tx)
                .await
                .map_err(|error| discovery_support::code_of(&error))
            // Dropped: rolled back, so every call sees the same candidates.
        }
    };
    let id = |ip: &'static str| {
        let s = &s;
        async move { s.candidate(ip).await["id"].as_str().unwrap().to_owned() }
    };
    let known = id("10.80.0.5").await;
    // The control: the asset the match named, of the candidate's own site: the database accepts.
    assert!(commit(known.clone(), "link", matched.clone()).await.is_ok());
    // An asset the match did not name; `create` over a candidate that is already `known`.
    assert_eq!(
        commit(known.clone(), "link", stranger.clone()).await,
        Err(Some("PTA47".into()))
    );
    assert_eq!(
        commit(known.clone(), "create", stranger).await,
        Err(Some("PTA47".into()))
    );
    // An asset named by the match but of another site.
    assert_eq!(
        commit(id("10.80.0.6").await, "link", elsewhere).await,
        Err(Some("PTA47".into()))
    );
    // An asset the match named that was deleted since.
    let doomed_candidate = id("10.80.0.7").await;
    assert!(
        commit(doomed_candidate.clone(), "link", doomed.clone())
            .await
            .is_ok()
    );
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.assets SET status='decommissioned',deleted_at=clock_timestamp(),deleted_by=$2 WHERE id=$1")
        .bind(&doomed)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .expect("delete");
    tx.commit().await.expect("commit");
    assert_eq!(
        commit(doomed_candidate, "link", doomed).await,
        Err(Some("PTA47".into()))
    );
    // An ignored candidate is not open.
    let free = id("10.80.0.8").await;
    let (status, _, _) = s
        .send(
            "POST",
            &format!("discovery-candidates/{free}/ignore"),
            &s.operator.token,
            &[(
                "If-Match",
                &format!("\"{}\"", s.candidate("10.80.0.8").await["revision"]),
            )],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        commit(free, "create", matched).await,
        Err(Some("PTA43".into()))
    );
}
