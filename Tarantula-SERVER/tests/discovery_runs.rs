//! 05-T2: the RUN of a discovery, against the real database (TARANTULA_TEST_REQUIRE_DB=1). A run never reaches
//! outside its scope (API, trigger of the database), needs a grant of its scope for EVERY role, is stopped by
//! visible ceilings, is seen only by those the grants cover (L4), and its scope reaches the AGENT only by the
//! signed package. Each refusal sits next to its control (the permitted case in the same scene).

mod common;
mod discovery_support;
mod org_fixture;

use axum::http::StatusCode;
use discovery_support::{GrantScope, Running, Scene, code_of, host, hosts, scene};
use org_fixture::{TestClock, key};
use serde_json::{Value, json};
use tarantula_contracts::operation_package::{check_ond05_sections, codec::decode_body};
use tarantula_server::{
    credential_delivery::PackageSigner, discovery, dispatch::Reply,
    operation_package::OperationPackages,
};

/// A discovery job written straight into the database (what the API does through `jobs::accept`).
async fn raw_job(s: &Scene, requester: &str) -> String {
    let mut tx = s.env.owner_as(requester).await;
    let id: String = sqlx::query_scalar("INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by) VALUES ($1,'discovery.run','{}'::jsonb,$2) RETURNING id")
        .bind(&s.org)
        .bind(requester)
        .fetch_one(&mut *tx)
        .await
        .expect("job fixture");
    tx.commit().await.expect("commit job");
    id
}

const RAW_RUN: &str = "INSERT INTO tarantula.discovery_runs(organization_id,scope_id,scope_revision,agent_instance_id,job_id,targets,tcp_ports,protocols,effective_hosts,grant_id,authorized_until,requested_by) VALUES ($1,$2,1,$3,$4,$5::text[]::cidr[],ARRAY[22],ARRAY['icmp'],$6,'grant',clock_timestamp()+interval '1 hour',$7)";

async fn raw_run(
    s: &Scene,
    scope: &str,
    targets: &[&str],
    hosts: i32,
    as_runtime: bool,
) -> Result<(), sqlx::Error> {
    let job = raw_job(s, &s.operator.id).await;
    let targets: Vec<String> = targets.iter().map(|t| (*t).to_owned()).collect();
    if as_runtime {
        let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
        sqlx::query(RAW_RUN)
            .bind(&s.org)
            .bind(scope)
            .bind(&s.agent)
            .bind(&job)
            .bind(&targets)
            .bind(hosts)
            .bind(&s.operator.id)
            .execute(&mut *tx)
            .await
            .map(|_| ())
    } else {
        let mut tx = s.env.owner_as(&s.operator.id).await;
        sqlx::query(RAW_RUN)
            .bind(&s.org)
            .bind(scope)
            .bind(&s.agent)
            .bind(&job)
            .bind(&targets)
            .bind(hosts)
            .bind(&s.operator.id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }
}

#[tokio::test]
async fn a_run_outside_the_scope_is_refused_by_the_api_and_by_the_trigger_and_inside_it_is_accepted()
 {
    let Some(s) = scene().await else { return };
    s.grant(&s.operator.id, GrantScope::Organization, 3_600)
        .await;
    let mut body = s.scope_body("forged", &["10.20.0.0/24"]);
    body["exclude"] = json!(["10.20.0.128/25"]);
    let scope = s.scope_with(body).await;
    let id = scope["id"].as_str().unwrap();

    // Layer 1 (the API): the forged JSON is a plain request; every shape of "not inside" is a 422 and costs nothing.
    for (targets, code) in [
        (vec!["10.20.1.0/24"], "target_out_of_scope"),
        (vec!["10.20.0.0/23"], "target_out_of_scope"),
        (vec!["0.0.0.0/0"], "target_out_of_scope"),
        (vec!["10.0.0.0/8"], "target_out_of_scope"),
        (vec!["10.20.0.0/24", "10.20.1.0/25"], "target_out_of_scope"),
        (vec!["127.0.0.1/32"], "target_out_of_scope"),
        (vec!["10.20.0.128/25"], "no_effective_hosts"),
        (vec!["10.20.0.1/24"], "cidr_invalid"),
        (vec!["::1/128"], "ipv6_unsupported"),
    ] {
        let (status, _, answer) = s.request_run(&s.operator.token, id, &targets).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{targets:?}: {answer}"
        );
        assert_eq!(answer["code"], code, "{targets:?}");
    }
    // A port or a protocol the scope does not have is refused too (a run narrows, never widens).
    let (status, _, answer) = s
        .post(
            &s.operator.token,
            "discovery-runs",
            json!({"scope_id": id, "targets": ["10.20.0.0/25"], "tcp_ports": [80]}),
        )
        .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("port_invalid"))
    );
    let (status, _, answer) = s
        .post(
            &s.operator.token,
            "discovery-runs",
            json!({"scope_id": id, "targets": ["10.20.0.0/25"], "protocols": ["snmp"]}),
        )
        .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("protocol_invalid"))
    );
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.discovery_runs WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        0,
        "nothing was accepted"
    );

    // Layer 2 (the database): the owner and the runtime meet the same wall (the trigger, and no privilege).
    let error = raw_run(&s, id, &["10.20.1.0/24"], 10, false)
        .await
        .expect_err("owner: outside the scope");
    assert_eq!(code_of(&error).as_deref(), Some("42501"));
    let error = raw_run(&s, id, &["10.20.0.0/23"], 10, false)
        .await
        .expect_err("owner: the parent of the scope");
    assert_eq!(code_of(&error).as_deref(), Some("42501"));
    let error = raw_run(&s, id, &["10.20.0.0/24"], 10, true)
        .await
        .expect_err("runtime: no privilege");
    assert_eq!(code_of(&error).as_deref(), Some("42501"));
    // The control, on this same scope and path: a target inside it (the exclusion leaves the count) is accepted, and
    // the number of hosts is the database's (the 10 the caller wrote is overwritten by 128).
    raw_run(&s, id, &["10.20.0.0/24"], 10, false)
        .await
        .expect("the owner may insert a run INSIDE the scope");
    let stored = s
        .count(
            "SELECT effective_hosts::bigint FROM tarantula.discovery_runs WHERE scope_id=$1",
            &[id],
        )
        .await;
    assert_eq!(
        stored, 128,
        "the effective hosts are the database's own count"
    );
}

#[tokio::test]
async fn a_run_needs_a_grant_of_its_scope_for_every_role_and_a_grant_of_the_wrong_kind_covers_nothing()
 {
    let Some(s) = scene().await else { return };
    let site_a = s.env.site(&s.org).await;
    let site_b = s.env.site(&s.org).await;
    let asset = s.env.asset(&s.org, "active", &[]).await;
    let scope_for = |site: &str, allow: &str| {
        let mut body = s.scope_body(&format!("g-{}", common::random_hex()), &[allow]);
        body["site_id"] = json!(site);
        body
    };
    let scope_a = s.scope_with(scope_for(&site_a, "10.21.0.0/24")).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scope_b = s.scope_with(scope_for(&site_b, "10.21.1.0/24")).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ask = |token: String, scope: String, target: &'static str| {
        let s = &s;
        async move {
            s.post(
                &token,
                "discovery-runs",
                json!({"scope_id": scope, "targets": [target]}),
            )
            .await
        }
    };
    // The reader and every role without a grant: 403 (administrators included: DEC-126 #4).
    let global = s.env.global_person("disc-global").await;
    for (name, token) in [
        ("reader", s.reader.token.clone()),
        ("org administrator", s.admin.token.clone()),
        ("operator", s.operator.token.clone()),
        ("global administrator", global.token.clone()),
    ] {
        let answer = ask(token, scope_a.clone(), "10.21.0.0/25").await;
        assert_eq!(
            answer.0,
            StatusCode::FORBIDDEN,
            "{name} without a grant: {}",
            answer.2
        );
    }
    // A grant by tag and by asset covers NO scope of discovery (a scope names no asset).
    s.grant(&s.operator.id, GrantScope::Tag("core".into()), 3_600)
        .await;
    s.grant(&s.operator.id, GrantScope::Asset(asset), 3_600)
        .await;
    assert_eq!(
        ask(s.operator.token.clone(), scope_a.clone(), "10.21.0.0/25")
            .await
            .0,
        StatusCode::NOT_FOUND,
        "tag and asset grants cover no scope: the person does not see it"
    );
    // The grant of a SITE covers the scopes of that site only.
    s.grant(&s.operator.id, GrantScope::Site(site_a.clone()), 3_600)
        .await;
    assert_eq!(
        ask(s.operator.token.clone(), scope_b.clone(), "10.21.1.0/25")
            .await
            .0,
        StatusCode::NOT_FOUND,
        "the grant of site A does not cover site B: a scope of site B does not exist for this person"
    );
    let accepted = ask(s.operator.token.clone(), scope_a.clone(), "10.21.0.0/25").await;
    assert_eq!(
        accepted.0,
        StatusCode::ACCEPTED,
        "the control: the same grant covers its own site: {}",
        accepted.2
    );
    // The organization administrator and the global administrator operate like everybody: with a grant issued by
    // ANOTHER administrator, through their own active vinculo.
    s.grant(&s.admin.id, GrantScope::Organization, 3_600).await;
    let admin_run = ask(s.admin.token.clone(), scope_b.clone(), "10.21.1.0/25").await;
    assert_eq!(
        admin_run.0,
        StatusCode::ACCEPTED,
        "an administrator holding a grant: {}",
        admin_run.2
    );
    s.env.link(&global.id, &s.org, "operator").await;
    assert_eq!(
        ask(global.token.clone(), scope_a.clone(), "10.21.0.0/25")
            .await
            .0,
        StatusCode::FORBIDDEN,
        "a vinculo is not a grant"
    );
    // The grant of ANOTHER operator is not mine: once the two slots are free the second operator is accepted on a
    // scope the first one could not use, and the first is still refused there.
    for run in [
        accepted.2["id"].as_str().unwrap(),
        admin_run.2["id"].as_str().unwrap(),
    ] {
        assert_eq!(s.cancel(&s.admin.token, run).await.0, StatusCode::OK);
    }
    // The control for the global administrator: its own vinculo AND a grant of another administrator.
    s.grant(&global.id, GrantScope::Organization, 3_600).await;
    let global_run = ask(global.token.clone(), scope_a.clone(), "10.21.0.0/25").await;
    assert_eq!(
        global_run.0,
        StatusCode::ACCEPTED,
        "a global administrator holding a grant: {}",
        global_run.2
    );
    assert_eq!(
        s.cancel(&s.admin.token, global_run.2["id"].as_str().unwrap())
            .await
            .0,
        StatusCode::OK
    );
    let other = s
        .env
        .person("disc-operator2", Some((&s.org, "operator")))
        .await;
    s.grant(&other.id, GrantScope::Organization, 3_600).await;
    assert_eq!(
        ask(s.operator.token.clone(), scope_b.clone(), "10.21.1.0/25")
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let answer = ask(other.token.clone(), scope_b.clone(), "10.21.1.0/25").await;
    assert_eq!(answer.0, StatusCode::ACCEPTED, "{}", answer.2);
}

#[tokio::test]
async fn an_expired_grant_decides_the_run_and_a_receipt_already_given_is_replayed() {
    let Some(s) = scene().await else { return };
    let scope = s.scope_id(&["10.22.0.0/24"]).await;
    s.grant(&s.operator.id, GrantScope::Organization, 120).await;
    let clock = TestClock::at(common::now() as i64);
    let app = s.env.app_with_clock(&clock);
    let ask = |idempotency: String| {
        let app = app.clone();
        let url = s.url("discovery-runs");
        let token = s.operator.token.clone();
        let body = json!({"scope_id": scope, "targets": ["10.22.0.0/25"]});
        async move {
            org_fixture::call_on(
                &app,
                "POST",
                &url,
                Some(&token),
                &[("Idempotency-Key", &idempotency)],
                body,
            )
            .await
        }
    };
    // Inside the window: accepted, and the run keeps the validity of the grant (the first second WITHOUT it).
    let same_key = key();
    let (status, _, accepted) = ask(same_key.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    let until = accepted["authorized_until_unix_seconds"].as_i64().unwrap();
    assert!(
        (until - common::now() as i64 - 120).abs() <= 2,
        "the validity is the grant's: {until}"
    );
    // The same person and the same key after the grant ended: the receipt is replayed (nothing is created again).
    clock.set(until + 10);
    let (status, _, replayed) = ask(same_key).await;
    assert_eq!(
        (status, &replayed["id"]),
        (StatusCode::ACCEPTED, &accepted["id"]),
        "{replayed}"
    );
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.discovery_runs WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        1
    );
    // Another key, after the grant ended: 403 (the clock of the decision is the injected one).
    let (status, _, answer) = ask(key()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
}

#[tokio::test]
async fn the_ceilings_of_a_run_and_of_the_organization_are_visible_refusals() {
    let Some(s) = scene().await else { return };
    s.grant(&s.operator.id, GrantScope::Organization, 3_600)
        .await;
    let mut wide = s.scope_body("wide", &["10.30.0.0/19"]);
    wide["max_hosts"] = json!(4096);
    let wide = s.scope_with(wide).await["id"].as_str().unwrap().to_owned();
    // 4097 effective hosts: 422; 4096: accepted (the same scope, the same grant).
    let (status, _, answer) = s
        .post(
            &s.operator.token,
            "discovery-runs",
            json!({"scope_id": wide, "targets": ["10.30.0.0/20", "10.30.16.1/32"]}),
        )
        .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("over_host_limit"))
    );
    let (status, _, first) = s
        .post(
            &s.operator.token,
            "discovery-runs",
            json!({"scope_id": wide, "targets": ["10.30.0.0/20"]}),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{first}");
    assert_eq!(first["effective_hosts"], 4096);
    // One open run per scope (429), two per organization (429): a third scope is refused while two are open.
    let (status, _, answer) = s
        .post(
            &s.operator.token,
            "discovery-runs",
            json!({"scope_id": wide, "targets": ["10.30.0.0/24"]}),
        )
        .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (
            StatusCode::TOO_MANY_REQUESTS,
            Some("discovery_limit_reached")
        ),
        "{answer}"
    );
    let two = s.scope_id(&["10.31.0.0/24"]).await;
    let three = s.scope_id(&["10.32.0.0/24"]).await;
    let (status, _, second) = s
        .post(
            &s.operator.token,
            "discovery-runs",
            json!({"scope_id": two, "targets": ["10.31.0.0/24"]}),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{second}");
    let (status, _, answer) = s
        .post(
            &s.operator.token,
            "discovery-runs",
            json!({"scope_id": three, "targets": ["10.32.0.0/24"]}),
        )
        .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (
            StatusCode::TOO_MANY_REQUESTS,
            Some("discovery_limit_reached")
        )
    );
    // The control: cancelling one frees the slot, and the same request is accepted.
    assert_eq!(
        s.cancel(&s.operator.token, first["id"].as_str().unwrap())
            .await
            .0,
        StatusCode::OK
    );
    let (status, _, answer) = s
        .post(
            &s.operator.token,
            "discovery-runs",
            json!({"scope_id": three, "targets": ["10.32.0.0/24"]}),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
}

#[tokio::test]
async fn an_operator_reads_only_what_its_own_grants_cover_and_an_administrator_reads_all() {
    let Some(s) = scene().await else { return };
    let site_a = s.env.site(&s.org).await;
    let site_b = s.env.site(&s.org).await;
    let make = |site: Option<&str>, range: &str| {
        let mut body = s.scope_body(&format!("l4-{}", common::random_hex()), &[range]);
        if let Some(site) = site {
            body["site_id"] = json!(site);
        }
        body
    };
    let a = s.scope_with(make(Some(&site_a), "10.40.0.0/24")).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let b = s.scope_with(make(Some(&site_b), "10.40.1.0/24")).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let nosite = s.scope_with(make(None, "10.40.2.0/24")).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let wide = s.env.person("disc-wide", Some((&s.org, "operator"))).await;
    s.grant(&wide.id, GrantScope::Organization, 3_600).await;
    // One run per scope, each by the operator with the organization grant; the AGENT discovers a host in each.
    let mut seen: Vec<(String, &str)> = Vec::new();
    for (scope, range, ip) in [
        (&a, "10.40.0.0/24", "10.40.0.9"),
        (&b, "10.40.1.0/24", "10.40.1.9"),
        (&nosite, "10.40.2.0/24", "10.40.2.9"),
    ] {
        let (status, _, run) = s.request_run(&wide.token, scope, &[range]).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{run}");
        s.acknowledge_package(&s.agent).await;
        let offers = s.poll(5).await;
        let offer = &offers[0];
        assert!(matches!(
            s.start(&offer.job_id, offer.fencing_token).await,
            Reply::Ok { .. }
        ));
        assert!(matches!(
            s.batch(
                &offer.job_id,
                offer.fencing_token,
                1,
                &hosts(vec![host(ip)])
            )
            .await,
            Reply::Ok { .. }
        ));
        let running = Running {
            run_id: run["id"].as_str().unwrap().to_owned(),
            job_id: offer.job_id.clone(),
            token: offer.fencing_token,
        };
        assert!(matches!(s.complete(&running).await, Reply::Ok { .. }));
        seen.push((running.run_id, ip));
    }
    // The operator whose grant is of site A.
    s.grant(&s.operator.id, GrantScope::Site(site_a.clone()), 3_600)
        .await;
    let ids = |body: &Value| -> Vec<String> {
        body["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let (_, _, scopes) = s.get(&s.operator.token, "discovery-scopes").await;
    assert_eq!(
        ids(&scopes),
        vec![a.clone()],
        "only the scope of the site of its grant"
    );
    for hidden in [&b, &nosite] {
        assert_eq!(
            s.get(&s.operator.token, &format!("discovery-scopes/{hidden}"))
                .await
                .0,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        s.get(&s.operator.token, &format!("discovery-scopes/{a}"))
            .await
            .0,
        StatusCode::OK
    );
    let (_, _, runs) = s.get(&s.operator.token, "discovery-runs").await;
    assert_eq!(ids(&runs), vec![seen[0].0.clone()]);
    for (hidden, _) in &seen[1..] {
        assert_eq!(
            s.get(&s.operator.token, &format!("discovery-runs/{hidden}"))
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            s.get(
                &s.operator.token,
                &format!("discovery-runs/{hidden}/candidates")
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
    }
    let (_, _, visible) = s.get(&s.operator.token, "discovery-candidates").await;
    assert_eq!(visible["data"].as_array().unwrap().len(), 1);
    assert_eq!(visible["data"][0]["ip"], seen[0].1);
    let hidden = s.candidate(seen[1].1).await;
    let hidden_id = hidden["id"].as_str().unwrap();
    assert_eq!(
        s.get(
            &s.operator.token,
            &format!("discovery-candidates/{hidden_id}")
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    // Triage of a candidate the person cannot see is a 404 too (with its If-Match, as the contract says).
    let revision = format!("\"{}\"", hidden["revision"]);
    let (status, _, _) = s
        .send(
            "POST",
            &format!("discovery-candidates/{hidden_id}/ignore"),
            &s.operator.token,
            &[("If-Match", &revision)],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The operator with no grant sees an empty list (200, not 403); the administrator and the operator with the
    // organization grant see everything (the controls).
    let nobody = s
        .env
        .person("disc-nobody", Some((&s.org, "operator")))
        .await;
    let (status, _, empty) = s.get(&nobody.token, "discovery-scopes").await;
    assert_eq!(
        (status, empty["data"].as_array().unwrap().len()),
        (StatusCode::OK, 0)
    );
    for token in [&s.admin.token, &wide.token] {
        let (_, _, all) = s.get(token, "discovery-scopes").await;
        assert_eq!(all["data"].as_array().unwrap().len(), 3);
        let (_, _, all) = s.get(token, "discovery-runs").await;
        assert_eq!(all["data"].as_array().unwrap().len(), 3);
    }
}

#[tokio::test]
async fn one_organization_never_reaches_the_discovery_of_another() {
    let Some(a) = scene().await else { return };
    let b = discovery_support::world(
        org_fixture::Env {
            db: common::Db {
                migration: a.env.db.migration.clone(),
                runtime: a.env.db.runtime.clone(),
            },
            app: a.env.app.clone(),
        },
        Default::default(),
    )
    .await;
    for (scene, range) in [(&a, "10.45.0.0/24"), (&b, "10.45.0.0/24")] {
        scene
            .grant(&scene.operator.id, GrantScope::Organization, 3_600)
            .await;
        let scope = scene.scope_id(&[range]).await;
        let running = scene.running(&scope, &[range]).await;
        assert!(matches!(
            scene
                .batch(
                    &running.job_id,
                    running.token,
                    1,
                    &hosts(vec![host("10.45.0.7")])
                )
                .await,
            Reply::Ok { .. }
        ));
    }
    // The same range in two organizations: two candidates, each seen only by its own organization.
    let from_a = a.candidates().await;
    let from_b = b.candidates().await;
    assert_eq!((from_a.len(), from_b.len()), (1, 1));
    assert_ne!(from_a[0]["id"], from_b[0]["id"], "never merged");
    // By id, through the other organization's path (the administrator of B reaches B only): 404 in every shape.
    let scope_a = a.get(&a.admin.token, "discovery-scopes").await.2["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let run_a = a.get(&a.admin.token, "discovery-runs").await.2["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let candidate_a = from_a[0]["id"].as_str().unwrap().to_owned();
    for (kind, id) in [
        ("discovery-scopes", &scope_a),
        ("discovery-runs", &run_a),
        ("discovery-candidates", &candidate_a),
    ] {
        // Its own path with the foreign id: not found; the foreign path with its own token: not found either.
        assert_eq!(
            b.get(&b.admin.token, &format!("{kind}/{id}")).await.0,
            StatusCode::NOT_FOUND,
            "{kind}"
        );
        let (status, _, _) = a
            .env
            .call(
                "GET",
                &format!("/api/v1/organizations/{}/{kind}/{id}", a.org),
                Some(&b.admin.token),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{kind} through the other path"
        );
        // The control: the owner of the id reads it.
        assert_eq!(
            a.get(&a.admin.token, &format!("{kind}/{id}")).await.0,
            StatusCode::OK
        );
    }
    // Row level security: a context of B sees none of A (the runtime, as the handlers set it).
    let mut tx = b.env.runtime_tx(&b.admin, false, &b.org).await;
    for table in [
        "discovery_scopes",
        "discovery_scope_revisions",
        "discovery_runs",
        "discovery_candidates",
        "discovery_observations",
    ] {
        let sql = format!("SELECT count(*) FROM tarantula.{table} WHERE organization_id=$1");
        let foreign: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(&a.org)
            .fetch_one(&mut *tx)
            .await
            .expect("count");
        assert_eq!(foreign, 0, "{table}");
    }
}

/// The scopes of the package of an AGENT: enabled ones with their lists, tombstones without, none for another
/// AGENT, empty for a suspended organization, and a scope change is a NEW revision of the signed package.
#[tokio::test]
async fn the_scopes_reach_the_agent_only_through_the_signed_package() {
    let Some(s) = scene().await else { return };
    let other_agent = s.second_agent().await;
    let packages = OperationPackages::new(PackageSigner::from_seed(&[0x57; 32]).expect("signer"));
    let issue = |held: u64| {
        let packages = &packages;
        let s = &s;
        async move {
            packages
                .package_for(&s.env.db.runtime, &s.agent, 1, &s.org, held)
                .await
                .expect("package")
                .expect("issued")
        }
    };
    // No scope at all: the package is what it was before discovery existed (no scope in it).
    let first = issue(0).await;
    assert!(
        decode_body(&first.package.body)
            .unwrap()
            .discovery_scopes
            .is_empty()
    );

    let enabled = s.scope(&["10.46.0.0/24"]).await;
    let disabled = s.scope(&["10.46.1.0/24"]).await;
    let removed = s.scope(&["10.46.2.0/24"]).await;
    let put = |id: &str, revision: i64, state: &str, scope: &Value| {
        let mut body = s.scope_body(scope["name"].as_str().unwrap(), &["10.46.1.0/24"]);
        body["state"] = json!(state);
        let path = format!("discovery-scopes/{id}");
        let rev = format!("\"{revision}\"");
        let s = &s;
        async move {
            let answer = s
                .send("PUT", &path, &s.admin.token, &[("If-Match", &rev)], body)
                .await;
            assert_eq!(answer.0, StatusCode::OK, "{}", answer.2);
        }
    };
    put(disabled["id"].as_str().unwrap(), 1, "disabled", &disabled).await;
    let (status, _, _) = s
        .send(
            "DELETE",
            &format!("discovery-scopes/{}", removed["id"].as_str().unwrap()),
            &s.admin.token,
            &[("If-Match", "\"1\"")],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let second = issue(first.revision).await;
    assert!(
        second.revision > first.revision,
        "a scope change is a new revision"
    );
    let body = decode_body(&second.package.body).unwrap();
    assert_eq!(check_ond05_sections(&body), Ok(()));
    let by_id = |id: &str| {
        body.discovery_scopes
            .iter()
            .find(|scope| scope.scope_id == id)
            .unwrap_or_else(|| panic!("scope {id} is in the package"))
    };
    let entry = by_id(enabled["id"].as_str().unwrap());
    assert_eq!(
        (entry.state.as_str(), entry.revision, entry.allow.clone()),
        ("enabled", 1, vec!["10.46.0.0/24".to_owned()])
    );
    assert_eq!(entry.tcp_ports, vec![22, 23]);
    assert_eq!(entry.protocols, vec!["icmp", "tcp", "ssh_banner"]);
    assert!(!entry.allow_snmp_v2c, "v2c is off unless asked");
    // A tombstone carries no list: the AGENT stops using the scope.
    for (scope, state) in [(&disabled, "disabled"), (&removed, "removed")] {
        let tombstone = by_id(scope["id"].as_str().unwrap());
        assert_eq!(tombstone.state, state);
        assert!(
            tombstone.allow.is_empty()
                && tombstone.exclude.is_empty()
                && tombstone.credentials.is_empty()
        );
    }
    // The same content is served again with the same revision (no new revision per session).
    assert_eq!(issue(second.revision).await.revision, second.revision);
    // Another AGENT of the organization holds none of these scopes.
    let mut tx = s.env.db.runtime.begin().await.unwrap();
    let none = discovery::package_scopes(&mut tx, &other_agent, 1, &s.org)
        .await
        .unwrap();
    assert!(
        none.is_none(),
        "an AGENT with no scope of its own gets none"
    );
    // A suspended organization issues an EMPTY package: it authorizes nothing (the scopes leave it).
    s.env.set_org_status(&s.org, "suspended").await;
    let suspended = issue(second.revision).await;
    assert!(suspended.revision > second.revision);
    assert!(
        decode_body(&suspended.package.body)
            .unwrap()
            .discovery_scopes
            .is_empty()
    );
}

// ---------------------------------------------------------------------------------------------
// REV2 (review of the Senior)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_person_cannot_tell_the_scope_of_another_site_from_a_scope_that_does_not_exist() {
    let Some(s) = scene().await else { return };
    let site_a = s.env.site(&s.org).await;
    let site_b = s.env.site(&s.org).await;
    let scope_in = |site: &str, name: &str, range: &str| {
        let mut body = s.scope_body(name, &[range]);
        body["site_id"] = json!(site);
        body
    };
    let scope_a = s
        .scope_with(scope_in(&site_a, "order-a", "10.25.0.0/24"))
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let scope_b = s
        .scope_with(scope_in(&site_b, "order-b", "10.25.1.0/24"))
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    s.grant(&s.operator.id, GrantScope::Site(site_a), 3_600)
        .await;
    let ask = |scope: String, targets: Vec<&'static str>| {
        let s = &s;
        async move {
            let (status, _, body) = s.request_run(&s.operator.token, &scope, &targets).await;
            (status, body["code"].as_str().map(str::to_owned))
        }
    };
    // A scope of site B, whatever the body (valid, outside the scope, not even a CIDR), and a scope that is not there:
    // ONE answer, 404, with the same code: nothing tells them apart.
    let unseen = [
        ask(scope_b.clone(), vec!["10.25.1.0/25"]).await,
        ask(scope_b.clone(), vec!["10.99.0.0/24"]).await,
        ask(scope_b.clone(), vec!["not-a-cidr"]).await,
        ask("no-such-scope".into(), vec!["10.25.1.0/25"]).await,
    ];
    for answer in &unseen {
        assert_eq!(answer.0, StatusCode::NOT_FOUND, "{unseen:?}");
    }
    assert!(
        unseen.iter().all(|answer| answer == &unseen[0]),
        "{unseen:?}"
    );
    // The controls, on the scope of ITS site: the body is judged (422), and a valid one is accepted.
    assert_eq!(
        ask(scope_a.clone(), vec!["10.99.0.0/24"]).await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("target_out_of_scope".into())
        )
    );
    assert_eq!(
        ask(scope_a, vec!["10.25.0.0/25"]).await.0,
        StatusCode::ACCEPTED
    );
    // An administrator SEES the scope of site B but holds no grant: 403 before the body is judged (never 422).
    let (status, _, answer) = s
        .request_run(&s.admin.token, &scope_b, &["10.99.0.0/24"])
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
}

#[tokio::test]
async fn the_database_does_not_trust_the_clock_the_api_decided_with() {
    let Some(s) = scene().await else { return };
    let scope = s.scope_id(&["10.26.0.0/24"]).await;
    // A grant that ended 30 seconds ago and one that lives.
    let ended = s.grant(&s.operator.id, GrantScope::Organization, -30).await;
    let live = s
        .grant(&s.operator.id, GrantScope::Organization, 3_600)
        .await;
    let create = |grant: String, until_seconds: i64| {
        let (s, scope) = (&s, scope.clone());
        async move {
            let job = raw_job(s, &s.operator.id).await;
            let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
            sqlx::query_scalar::<_, String>("SELECT run_id FROM tarantula.discovery_run_create($1,gen_random_uuid()::text,$2,$3,ARRAY['10.26.0.0/25']::cidr[],'{}'::integer[],ARRAY['icmp'],$4,clock_timestamp()+make_interval(secs=>$5::double precision))")
                .bind(&s.org)
                .bind(scope)
                .bind(job)
                .bind(grant)
                .bind(until_seconds as f64)
                .fetch_one(&mut *tx)
                .await
                .map_err(|error| code_of(&error))
            // Dropped: rolled back.
        }
    };
    // `p_authorized_until` equal to the end of the grant that ended: the comparison with the grant alone passes it;
    // the clock of the database does not.
    assert_eq!(create(ended, -30).await, Err(Some("PTA40".into())));
    // The control: the live grant, with a validity inside it.
    assert!(create(live, 100).await.is_ok());
}
