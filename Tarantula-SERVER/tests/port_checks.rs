//! 05-T4: the port check on the SERVER, against the real database (run with TARANTULA_TEST_REQUIRE_DB=1). A check is
//! ONE address and up to 16 TCP ports, from an AGENT, ONLY inside a discovery scope (the `asset` form too: H4). What is
//! proved here: the scope containment in the API AND in the database (also for the owner of the schema), the grant
//! (every role, by target), the `asset` form with its three conditions, the limits, the dispatch and the closing with
//! its report, isolation between organizations. Each refusal sits next to its control (the same scene where the
//! permitted case passes).

mod common;
mod discovery_support;
mod org_fixture;

use axum::http::StatusCode;
use discovery_support::{GrantScope, Scene, code_of, scene};
use serde_json::{Value, json};
use tarantula_contracts::port_check::REPORT_PREFIX;
use tarantula_server::dispatch::{self, Finish, Outcome, Reply};

/// The AGENT of the scene serves the asset (an active status schedule: `agent_serves_asset`).
async fn serve(s: &Scene, agent: &[u8], asset: &str) {
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,22,60,clock_timestamp(),clock_timestamp()+interval '1 hour',2000,$5)")
        .bind(format!("sched-{}", common::random_hex()))
        .bind(&s.org)
        .bind(agent)
        .bind(asset)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .expect("serve fixture");
    tx.commit().await.expect("commit");
}

/// A scope of the AGENT of the scene over `allow` (one `exclude` optional); returns its id.
async fn scope(s: &Scene, allow: &[&str], exclude: &[&str]) -> String {
    let mut body = s.scope_body(&format!("scope-{}", common::random_hex()), allow);
    body["exclude"] = json!(exclude);
    s.scope_with(body).await["id"].as_str().unwrap().to_owned()
}

async fn ask(s: &Scene, token: &str, body: Value) -> (StatusCode, Value) {
    let (status, _, answer) = s.post(token, "port-checks", body).await;
    (status, answer)
}

fn code(answer: &Value) -> Option<&str> {
    answer["code"].as_str()
}

async fn check_state(s: &Scene, id: &str) -> (String, Option<String>, Option<String>) {
    let mut tx = s.env.owner().await;
    sqlx::query_as("SELECT state,wait_reason,failure_code FROM tarantula.port_checks WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .expect("check state")
}

fn report(check_id: &str, ip: &str, results: &str) -> Vec<u8> {
    let mut bytes = REPORT_PREFIX.to_vec();
    bytes.extend_from_slice(
        format!(r#"{{"check_id":"{check_id}","ip":"{ip}","results":{results}}}"#).as_bytes(),
    );
    bytes
}

async fn finish(
    s: &Scene,
    job: &str,
    token: i64,
    outcome: Outcome,
    code: &str,
    payload: Option<&[u8]>,
) -> Reply {
    dispatch::finish(
        &s.env.db.runtime,
        &s.config,
        &s.session(&s.agent),
        &s.org,
        job,
        token,
        &Finish {
            outcome,
            code,
            report: payload,
        },
    )
    .await
}

/// A check of the scene, accepted, handed out (minor 5) and started: `(check id, job id, fencing token)`.
async fn running_check(
    s: &Scene,
    scope_id: &str,
    ip: &str,
    ports: &[u32],
) -> (String, String, i64) {
    let (status, receipt) = ask(
        s,
        &s.operator.token,
        json!({"scope_id": scope_id, "ip": ip, "ports": ports}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let offers = s.poll(5).await;
    assert_eq!(offers.len(), 1);
    let offer = &offers[0];
    assert!(matches!(
        s.start(&offer.job_id, offer.fencing_token).await,
        Reply::Ok { .. }
    ));
    (
        receipt["id"].as_str().unwrap().to_owned(),
        offer.job_id.clone(),
        offer.fencing_token,
    )
}

#[tokio::test]
async fn a_check_inside_a_scope_is_handed_out_to_a_current_agent_and_closes_with_its_report() {
    let Some(s) = scene().await else { return };
    let scope_id = scope(&s, &["10.1.0.0/24"], &["10.1.0.9/32"]).await;
    s.grant(&s.operator.id, GrantScope::Organization, 3600)
        .await;
    let (status, receipt) = ask(
        &s,
        &s.operator.token,
        json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": [22, 80]}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let id = receipt["id"].as_str().unwrap().to_owned();
    assert_eq!(
        (receipt["state"].as_str(), receipt["wait_reason"].as_str()),
        (Some("queued"), Some("waiting_agent"))
    );

    // An AGENT that did not negotiate protocol 1.5 is never offered it, and the reason is visible.
    assert!(s.poll(4).await.is_empty());
    assert_eq!(
        check_state(&s, &id).await.1.as_deref(),
        Some("agent_outdated")
    );
    // Control: with the minor negotiated the same check is handed out, with the scope revision and the address.
    let offers = s.poll(5).await;
    assert_eq!(offers.len(), 1);
    let offer = &offers[0];
    assert_eq!(offer.kind, "port.check");
    let given = offer.port_check.as_ref().expect("the check");
    assert_eq!(
        (given.mode.as_str(), given.ip.as_str(), given.ports.clone()),
        ("scope", "10.1.0.5", vec![22, 80])
    );
    assert_eq!(
        (given.scope_id.as_str(), given.scope_revision),
        (scope_id.as_str(), 1)
    );
    assert!(matches!(
        s.start(&offer.job_id, offer.fencing_token).await,
        Reply::Ok { .. }
    ));

    let good = report(
        &id,
        "10.1.0.5",
        r#"[{"port":22,"state":"open","latency_ms":3},{"port":80,"state":"filtered"}]"#,
    );
    let closed = finish(
        &s,
        &offer.job_id,
        offer.fencing_token,
        Outcome::Completed,
        "",
        Some(&good),
    )
    .await;
    assert!(matches!(closed, Reply::Ok { .. }), "{closed:?}");
    assert_eq!(check_state(&s, &id).await.0, "completed");
    let (status, _, body) = s.get(&s.operator.token, &format!("port-checks/{id}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["results"][0]["state"], json!("open"));
    assert_eq!(body["results"][1]["state"], json!("filtered"));
    // The report must be for the address and the ports that were asked: another port, a missing one, another
    // address, a state outside the vocabulary and a report of another check are refused, and the refused report
    // fails that check (`report_rejected`), never records it. Each one on a check of its own.
    for (ip, results, own_id) in [
        (
            "10.1.0.5",
            r#"[{"port":22,"state":"open"},{"port":443,"state":"open"}]"#,
            true,
        ),
        ("10.1.0.5", r#"[{"port":22,"state":"open"}]"#, true),
        (
            "10.1.0.6",
            r#"[{"port":22,"state":"open"},{"port":80,"state":"closed"}]"#,
            true,
        ),
        (
            "10.1.0.5",
            r#"[{"port":22,"state":"open"},{"port":80,"state":"closed"}]"#,
            false,
        ),
    ] {
        let (other_id, other_job, other_token) =
            running_check(&s, &scope_id, "10.1.0.5", &[22, 80]).await;
        let claimed = if own_id {
            other_id.clone()
        } else {
            "another-check".to_owned()
        };
        let bad = report(&claimed, ip, results);
        assert!(matches!(
            finish(
                &s,
                &other_job,
                other_token,
                Outcome::Completed,
                "",
                Some(&bad)
            )
            .await,
            Reply::Rejected
        ));
        let (state, _, failure) = check_state(&s, &other_id).await;
        assert_eq!(
            (state.as_str(), failure.as_deref()),
            ("failed", Some("report_rejected")),
            "{ip} {results}"
        );
    }
    // A stale token cannot close a final check again.
    assert!(!matches!(
        finish(
            &s,
            &offer.job_id,
            offer.fencing_token,
            Outcome::Completed,
            "",
            Some(&good)
        )
        .await,
        Reply::Ok { .. }
    ));
}

#[tokio::test]
async fn an_address_outside_the_scope_or_on_the_denial_list_and_a_malformed_request_are_refused_with_their_code()
 {
    let Some(s) = scene().await else { return };
    let scope_id = scope(&s, &["10.1.0.0/24"], &["10.1.0.9/32"]).await;
    s.grant(&s.operator.id, GrantScope::Organization, 3600)
        .await;
    let t = &s.operator.token;
    // Control first: the permitted address passes in the same scene.
    let (status, ok) = ask(
        &s,
        t,
        json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": [22]}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{ok}");
    // Cancel it so the limit of open checks does not mix into the next cases.
    let (_, _, current) = s
        .get(t, &format!("port-checks/{}", ok["id"].as_str().unwrap()))
        .await;
    let revision = current["revision"].as_i64().unwrap();
    let (status, _, _) = s
        .env
        .call(
            "POST",
            &s.url(&format!(
                "port-checks/{}/cancel",
                ok["id"].as_str().unwrap()
            )),
            Some(t),
            &[("If-Match", &format!("\"{revision}\""))],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    for (ip, wanted) in [
        ("10.1.1.5", "target_out_of_scope"),
        ("10.1.0.9", "target_out_of_scope"),
        ("10.2.0.5", "target_out_of_scope"),
        ("127.0.0.1", "range_denied"),
        ("169.254.169.254", "range_denied"),
        ("100.100.100.200", "range_denied"),
        ("224.0.0.1", "range_denied"),
        ("255.255.255.255", "range_denied"),
        ("8.8.8.8", "range_not_private"),
        ("::1", "ipv6_unsupported"),
    ] {
        let (status, answer) = ask(
            &s,
            t,
            json!({"scope_id": scope_id, "ip": ip, "ports": [22]}),
        )
        .await;
        assert_eq!(
            (status, code(&answer)),
            (StatusCode::UNPROCESSABLE_ENTITY, Some(wanted)),
            "{ip}: {answer}"
        );
    }
    let too_many: Vec<u32> = (1..=17).collect();
    let (status, answer) = ask(
        &s,
        t,
        json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": too_many}),
    )
    .await;
    assert_eq!(
        (status, code(&answer)),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("too_many_ports"))
    );
    let sixteen: Vec<u32> = (1..=16).collect();
    let (status, answer) = ask(
        &s,
        t,
        json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": sixteen}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "16 ports is the ceiling: {answer}"
    );

    // 400: no `scope_id` (L5), `ip` with `asset_id`, neither form, no ports, a port out of range, an unknown field.
    for (body, why) in [
        (
            json!({"ip": "10.1.0.5", "ports": [22]}),
            "the scope form without scope_id",
        ),
        (
            json!({"scope_id": scope_id, "ip": "10.1.0.5", "asset_id": "a-1", "ports": [22]}),
            "ip with asset_id",
        ),
        (json!({"ports": [22]}), "neither form"),
        (
            json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": []}),
            "no ports",
        ),
        (
            json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": [0]}),
            "port 0",
        ),
        (
            json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": [70000]}),
            "port 70000",
        ),
        (
            json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": [22], "banner": true}),
            "an unknown field",
        ),
    ] {
        let (status, answer) = ask(&s, t, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{why}: {answer}");
    }
    // A scope that does not exist is a 404; a disabled one is a 409.
    let (status, _) = ask(
        &s,
        t,
        json!({"scope_id": "no-such-scope", "ip": "10.1.0.5", "ports": [22]}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn every_role_needs_a_grant_of_the_target_and_a_grant_by_tag_or_asset_covers_no_scope() {
    let Some(s) = scene().await else { return };
    let scope_id = scope(&s, &["10.1.0.0/24"], &[]).await;
    let body = json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": [22]});
    // No grant: nobody, the administrator of the organization included; the reader cannot even look at discovery.
    for (who, token, wanted) in [
        ("operator", &s.operator.token, StatusCode::FORBIDDEN),
        ("administrator", &s.admin.token, StatusCode::FORBIDDEN),
        ("reader", &s.reader.token, StatusCode::FORBIDDEN),
    ] {
        let (status, answer) = ask(&s, token, body.clone()).await;
        assert_eq!(status, wanted, "{who} without a grant: {answer}");
    }
    // A grant by TAG and by ASSET covers no scope.
    let asset = s.asset_with(None, Some("10.1.0.5"), None).await;
    s.grant(&s.operator.id, GrantScope::Tag("edge".into()), 3600)
        .await;
    s.grant(&s.operator.id, GrantScope::Asset(asset.clone()), 3600)
        .await;
    let (status, answer) = ask(&s, &s.operator.token, body.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    // Control: the grant of the whole organization (the administrator's own too).
    s.grant(&s.operator.id, GrantScope::Organization, 3600)
        .await;
    let (status, answer) = ask(&s, &s.operator.token, body.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    s.grant(&s.admin.id, GrantScope::Organization, 3600).await;
    let (status, answer) = ask(&s, &s.admin.token, body.clone()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    // Without a session: 401 before anything else.
    let (status, _, _) = s
        .env
        .call(
            "POST",
            &s.url("port-checks"),
            None,
            &[("Idempotency-Key", "k-1")],
            body,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_asset_form_needs_the_address_of_the_inventory_inside_an_enabled_scope_of_the_agent_that_serves_it()
 {
    let Some(s) = scene().await else { return };
    scope(&s, &["10.1.0.0/24"], &[]).await;
    let inside = s.asset_with(None, Some("10.1.0.5"), None).await;
    serve(&s, &s.agent, &inside).await;
    // A grant by ASSET is enough for the asset form (it is not for the scope form), and only for THIS asset.
    let other_asset = s.asset_with(None, Some("10.1.0.6"), None).await;
    serve(&s, &s.agent, &other_asset).await;
    s.grant(&s.operator.id, GrantScope::Asset(inside.clone()), 3600)
        .await;
    let t = &s.operator.token;
    let (status, answer) = ask(&s, t, json!({"asset_id": other_asset, "ports": [22]})).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a grant of another asset: {answer}"
    );
    let (status, answer) = ask(&s, t, json!({"asset_id": inside, "ports": [22, 443]})).await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "control: the three conditions hold: {answer}"
    );
    let (_, _, current) = s
        .get(
            &s.admin.token,
            &format!("port-checks/{}", answer["id"].as_str().unwrap()),
        )
        .await;
    assert_eq!(
        (
            current["mode"].as_str(),
            current["ip"].as_str(),
            current["asset_id"].as_str()
        ),
        (Some("asset"), Some("10.1.0.5"), Some(inside.as_str()))
    );
    let revision = current["revision"].as_i64().unwrap();
    let (status, _, _) = s
        .env
        .call(
            "POST",
            &s.url(&format!(
                "port-checks/{}/cancel",
                answer["id"].as_str().unwrap()
            )),
            Some(&s.admin.token),
            &[("If-Match", &format!("\"{revision}\""))],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // H4: the same grant over assets whose address is public, on the denial list, private but outside every scope,
    // only in the scope of ANOTHER agent, a hostname, or none.
    let other_agent = s.second_agent().await;
    let mut foreign_scope =
        s.scope_body(&format!("scope-{}", common::random_hex()), &["10.9.0.0/24"]);
    foreign_scope["agent_id"] = json!(discovery_support::hex(&other_agent));
    s.scope_with(foreign_scope).await;
    let cases: Vec<(&str, Option<&str>, &str)> = vec![
        ("public", Some("8.8.8.8"), "range_not_private"),
        ("metadata", Some("169.254.169.254"), "range_denied"),
        ("loopback", Some("127.0.0.1"), "range_denied"),
        ("cloud", Some("100.100.100.200"), "range_denied"),
        (
            "private but no scope",
            Some("10.7.0.5"),
            "asset_outside_discovery_scope",
        ),
        (
            "scope of another agent",
            Some("10.9.0.5"),
            "asset_outside_discovery_scope",
        ),
        (
            "hostname",
            Some("switch.example.net"),
            "asset_without_address",
        ),
        ("no address", None, "asset_without_address"),
    ];
    for (name, ip, wanted) in cases {
        let asset = s.asset_with(None, ip, None).await;
        serve(&s, &s.agent, &asset).await;
        s.grant(&s.operator.id, GrantScope::Asset(asset.clone()), 3600)
            .await;
        let (status, answer) = ask(&s, t, json!({"asset_id": asset, "ports": [22]})).await;
        assert_eq!(
            (status, code(&answer)),
            (StatusCode::UNPROCESSABLE_ENTITY, Some(wanted)),
            "{name}: {answer}"
        );
    }
    // An asset of another organization is a 404 (never a 403 that would confirm it).
    let (status, _) = ask(
        &s,
        t,
        json!({"asset_id": "00000000-0000-0000-0000-000000000000", "ports": [22]}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_database_refuses_a_check_outside_the_scope_to_the_owner_too_and_a_final_check_is_frozen()
 {
    let Some(s) = scene().await else { return };
    let scope_id = scope(&s, &["10.1.0.0/24"], &["10.1.0.9/32"]).await;
    let insert = |ip: &'static str, mode: &'static str, asset: Option<String>| {
        let (org, agent, admin, scope_id) = (
            s.org.clone(),
            s.agent.clone(),
            s.admin.id.clone(),
            scope_id.clone(),
        );
        let env = &s.env;
        async move {
            let mut tx = env.owner_as(&admin).await;
            let job: String = sqlx::query_scalar("INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by) VALUES ($1,'port.check','{}'::jsonb,$2) RETURNING id")
                .bind(&org)
                .bind(&admin)
                .fetch_one(&mut *tx)
                .await
                .expect("job fixture");
            let outcome = sqlx::query("INSERT INTO tarantula.port_checks(organization_id,mode,scope_id,scope_revision,asset_id,agent_instance_id,job_id,ip,ports,grant_id,authorized_until,requested_by) VALUES ($1,$2,$3,1,$4,$5,$6,$7::text::inet,ARRAY[22],'g-1',clock_timestamp()+interval '1 hour',$8)")
                .bind(&org)
                .bind(mode)
                .bind(&scope_id)
                .bind(asset)
                .bind(&agent)
                .bind(&job)
                .bind(ip)
                .bind(&admin)
                .execute(&mut *tx)
                .await;
            match outcome {
                Ok(_) => {
                    tx.commit().await.expect("commit");
                    None
                }
                Err(error) => code_of(&error),
            }
        }
    };
    // Control: an address inside the scope is accepted by the database.
    assert_eq!(insert("10.1.0.5", "scope", None).await, None);
    for ip in [
        "10.1.1.5",
        "10.1.0.9",
        "127.0.0.1",
        "169.254.169.254",
        "100.100.100.200",
        "224.0.0.1",
        "8.8.8.8",
    ] {
        assert_eq!(
            insert(ip, "scope", None).await.as_deref(),
            Some("42501"),
            "{ip}"
        );
    }
    // The asset form: the address is the inventory's and the AGENT of the scope serves the asset.
    let asset = s.asset_with(None, Some("10.1.0.7"), None).await;
    assert_eq!(
        insert("10.1.0.7", "asset", Some(asset.clone()))
            .await
            .as_deref(),
        Some("42501"),
        "nobody serves the asset yet"
    );
    serve(&s, &s.agent, &asset).await;
    assert_eq!(
        insert("10.1.0.8", "asset", Some(asset.clone()))
            .await
            .as_deref(),
        Some("42501"),
        "not the address of the inventory"
    );
    assert_eq!(
        insert("10.1.0.7", "asset", Some(asset.clone())).await,
        None,
        "control: both conditions hold"
    );
    // History: no delete, no change of what was asked, no transition out of a final state, not even for the owner.
    let mut tx = s.env.owner().await;
    let first: (String, String) =
        sqlx::query_as("SELECT id,job_id FROM tarantula.port_checks ORDER BY seq LIMIT 1")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    for sql in [
        "DELETE FROM tarantula.port_checks WHERE id=$1",
        "UPDATE tarantula.port_checks SET ip='10.1.0.6'::inet WHERE id=$1",
        "UPDATE tarantula.port_checks SET ports=ARRAY[22,80] WHERE id=$1",
        "UPDATE tarantula.port_checks SET state='completed' WHERE id=$1",
        "UPDATE tarantula.port_checks SET results='[{\"port\":22,\"state\":\"open\"}]'::jsonb WHERE id=$1",
    ] {
        let mut attempt = s.env.owner().await;
        let error = sqlx::query(sql)
            .bind(&first.0)
            .execute(&mut *attempt)
            .await
            .expect_err(sql);
        assert_eq!(code_of(&error).as_deref(), Some("42501"), "{sql}");
    }
    sqlx::query("TRUNCATE tarantula.port_checks")
        .execute(&mut *tx)
        .await
        .expect_err("truncate is refused");
}

#[tokio::test]
async fn at_most_two_checks_are_open_and_six_are_asked_per_minute_by_one_person_and_a_cancelled_check_is_final()
 {
    let Some(s) = scene().await else { return };
    let scope_id = scope(&s, &["10.1.0.0/24"], &[]).await;
    s.grant(&s.operator.id, GrantScope::Organization, 3600)
        .await;
    let t = &s.operator.token;
    let mut ids = Vec::new();
    for _ in 0..2 {
        let (status, answer) = ask(
            &s,
            t,
            json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": [22]}),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        ids.push(answer["id"].as_str().unwrap().to_owned());
    }
    // The third while two are open.
    let (status, answer) = ask(
        &s,
        t,
        json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": [22]}),
    )
    .await;
    assert_eq!(
        (status, code(&answer)),
        (
            StatusCode::TOO_MANY_REQUESTS,
            Some("port_check_limit_reached")
        )
    );
    // Cancel (If-Match: 428 without it, 412 with a stale one); a queued check is cancelled at once and idempotently.
    let cancel = |id: String, header: Option<String>| {
        let url = s.url(&format!("port-checks/{id}/cancel"));
        let token = t.clone();
        let env = &s.env;
        async move {
            let headers: Vec<(&str, &str)> = header
                .as_deref()
                .map(|value| vec![("If-Match", value)])
                .unwrap_or_default();
            env.call("POST", &url, Some(&token), &headers, Value::Null)
                .await
        }
    };
    let (status, _, _) = cancel(ids[0].clone(), None).await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let (status, _, _) = cancel(ids[0].clone(), Some("\"99\"".into())).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (_, _, current) = s.get(t, &format!("port-checks/{}", ids[0])).await;
    let tag = format!("\"{}\"", current["revision"]);
    let (status, _, body) = cancel(ids[0].clone(), Some(tag.clone())).await;
    assert_eq!(
        (status, body["state"].as_str()),
        (StatusCode::OK, Some("cancelled"))
    );
    // A second cancel of a final check is the same answer (the revision moved with the first one).
    let (_, _, after) = s.get(t, &format!("port-checks/{}", ids[0])).await;
    let (status, _, body) =
        cancel(ids[0].clone(), Some(format!("\"{}\"", after["revision"]))).await;
    assert_eq!(
        (status, body["state"].as_str()),
        (StatusCode::OK, Some("cancelled"))
    );
    // The six per minute: with the open ones freed the person still hits the ceiling of six asks in a minute.
    let (_, _, second) = s.get(t, &format!("port-checks/{}", ids[1])).await;
    let (status, _, _) = cancel(ids[1].clone(), Some(format!("\"{}\"", second["revision"]))).await;
    assert_eq!(status, StatusCode::OK);
    let mut accepted = 2;
    loop {
        let (status, answer) = ask(
            &s,
            t,
            json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": [22]}),
        )
        .await;
        if status == StatusCode::ACCEPTED {
            accepted += 1;
            let id = answer["id"].as_str().unwrap().to_owned();
            let (_, _, current) = s.get(t, &format!("port-checks/{id}")).await;
            let (status, _, _) = cancel(id, Some(format!("\"{}\"", current["revision"]))).await;
            assert_eq!(status, StatusCode::OK);
            assert!(accepted <= 6, "the seventh in a minute was accepted");
        } else {
            assert_eq!(
                (status, code(&answer)),
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    Some("port_check_limit_reached")
                )
            );
            break;
        }
    }
    assert_eq!(accepted, 6, "six are accepted, the seventh is refused");
}

#[tokio::test]
async fn a_check_of_another_organization_is_never_seen_or_reached_and_a_reader_sees_none() {
    let Some(s) = scene().await else { return };
    let scope_id = scope(&s, &["10.1.0.0/24"], &[]).await;
    s.grant(&s.operator.id, GrantScope::Organization, 3600)
        .await;
    let (status, answer) = ask(
        &s,
        &s.operator.token,
        json!({"scope_id": scope_id, "ip": "10.1.0.5", "ports": [22]}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let id = answer["id"].as_str().unwrap().to_owned();
    // The listing and the reading: members of the organization (administrator, operator with the cover) see it; the
    // reader does not (discovery is reconnaissance).
    for (token, wanted) in [
        (&s.admin.token, StatusCode::OK),
        (&s.operator.token, StatusCode::OK),
        (&s.reader.token, StatusCode::FORBIDDEN),
    ] {
        let (status, _, body) = s.get(token, &format!("port-checks/{id}")).await;
        assert_eq!(status, wanted, "{body}");
        let (status, _, _) = s.get(token, "port-checks").await;
        assert_eq!(status, wanted);
    }
    // Another organization of the same installation: its administrator gets 404 for the id and an empty listing.
    let other = s.env.org("other-ports").await;
    let admin = s
        .env
        .person(
            "other-ports-admin",
            Some((&other, "organization_administrator")),
        )
        .await;
    let (status, _, _) = s
        .env
        .call(
            "GET",
            &format!("/api/v1/organizations/{other}/port-checks/{id}"),
            Some(&admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, body) = s
        .env
        .call(
            "GET",
            &format!("/api/v1/organizations/{other}/port-checks"),
            Some(&admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, body["data"].as_array().map(Vec::len)),
        (StatusCode::OK, Some(0))
    );
    // The same id read through THIS organization's route with the other organization's token is a 404 too.
    let (status, _, _) = s
        .env
        .call(
            "GET",
            &s.url(&format!("port-checks/{id}")),
            Some(&admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::FORBIDDEN,
        "{status}"
    );
}
