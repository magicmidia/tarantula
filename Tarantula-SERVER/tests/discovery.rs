//! 05-T2: network discovery on the SERVER, against the real database (run with TARANTULA_TEST_REQUIRE_DB=1).
//! This file: the scopes (immutable revisions; their rules in the API AND in the database; the credentials of the
//! purpose `discovery`). `discovery_runs.rs` is the run (scope, grant, ceilings, who sees what, the signed package),
//! `discovery_agent.rs` the AGENT side (dispatch, batches, closing) and `discovery_candidates.rs` the candidates.
//!
//! Each refusal sits next to its control (the same scene where the permitted case passes).

mod common;
mod discovery_support;
mod org_fixture;

use axum::http::StatusCode;
use discovery_support::{Scene, hex, scene};
use org_fixture::key;
use serde_json::{Value, json};

// ---------------------------------------------------------------------------------------------
// Scopes
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_scope_is_created_read_revised_and_removed_and_its_revisions_are_history() {
    let Some(s) = scene().await else { return };
    let (status, headers, scope) = s
        .post(
            &s.admin.token,
            "discovery-scopes",
            s.scope_body("Matriz", &["10.1.0.0/24"]),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{scope}");
    assert_eq!(headers["etag"], "\"1\"");
    let id = scope["id"].as_str().unwrap().to_owned();
    assert_eq!(scope["allow"], json!(["10.1.0.0/24"]));
    assert_eq!(scope["allow_snmp_v2c"], json!(false));
    assert_eq!(scope["agent_id"], json!(s.agent_hex));

    // Read: the administrator and the operator (administrators and operators read), not the reader.
    for (token, want) in [
        (&s.admin.token, StatusCode::OK),
        (&s.operator.token, StatusCode::OK),
        (&s.reader.token, StatusCode::FORBIDDEN),
    ] {
        let (status, _, body) = s.get(token, &format!("discovery-scopes/{id}")).await;
        // The operator holds no grant here: the site of the scope is not covered, so it does not see it (L4).
        let want = if token == &s.operator.token {
            StatusCode::NOT_FOUND
        } else {
            want
        };
        assert_eq!(status, want, "{body}");
    }

    // A revision is the next one, with If-Match; a stale one is 412.
    let mut revised = s.scope_body("Matriz", &["10.1.0.0/24", "10.2.0.0/24"]);
    revised["state"] = json!("enabled");
    let (status, headers, body) = s
        .send(
            "PUT",
            &format!("discovery-scopes/{id}"),
            &s.admin.token,
            &[("If-Match", "\"1\"")],
            revised.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["etag"], "\"2\"");
    assert_eq!(body["allow"], json!(["10.1.0.0/24", "10.2.0.0/24"]));
    let (status, _, _) = s
        .send(
            "PUT",
            &format!("discovery-scopes/{id}"),
            &s.admin.token,
            &[("If-Match", "\"1\"")],
            revised.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, _, _) = s
        .send(
            "PUT",
            &format!("discovery-scopes/{id}"),
            &s.admin.token,
            &[],
            revised.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);

    // Same name, another scope: 409 (names are compared ignoring case); the same name on the scope itself is fine.
    let (status, _, body) = s
        .post(
            &s.admin.token,
            "discovery-scopes",
            s.scope_body("MATRIZ", &["10.3.0.0/24"]),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "scope_name_taken");

    // The revisions are history: nothing rewrites or deletes one, the owner included; nothing truncates them.
    let mut tx = s.env.owner().await;
    for statement in [
        "UPDATE tarantula.discovery_scope_revisions SET name='x' WHERE scope_id=$1",
        "DELETE FROM tarantula.discovery_scope_revisions WHERE scope_id=$1",
        "UPDATE tarantula.discovery_scopes SET created_by=created_by WHERE id=$1",
        "DELETE FROM tarantula.discovery_scopes WHERE id=$1",
    ] {
        let error = sqlx::query(statement)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .expect_err(statement);
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{statement}"
        );
        tx = s.env.owner().await;
    }
    let error = sqlx::query("TRUNCATE tarantula.discovery_scope_revisions")
        .execute(&mut *tx)
        .await
        .expect_err("truncate");
    // A table that another references cannot be truncated at all (0A000); the guard of every trail says 42501.
    assert!(matches!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501" | "0A000")
    ));
    // The runtime cannot write them either (no UPDATE/DELETE privilege at all).
    let mut runtime = s.env.runtime_tx(&s.admin, false, &s.org).await;
    assert!(
        sqlx::query("UPDATE tarantula.discovery_scope_revisions SET name='x'")
            .execute(&mut *runtime)
            .await
            .is_err()
    );

    // Removing is a tombstone with the content of the last revision; the id is never reused and a removed scope is final.
    let (status, headers, body) = s
        .send(
            "DELETE",
            &format!("discovery-scopes/{id}"),
            &s.admin.token,
            &[("If-Match", "\"2\"")],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["state"].as_str(), headers["etag"].to_str().unwrap()),
        (Some("removed"), "\"3\"")
    );
    let (_, _, list) = s.get(&s.admin.token, "discovery-scopes").await;
    assert!(
        list["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["id"] != json!(id)),
        "a removed scope leaves the list"
    );
    let (status, _, body) = s
        .send(
            "PUT",
            &format!("discovery-scopes/{id}"),
            &s.admin.token,
            &[("If-Match", "\"3\"")],
            revised,
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("scope_removed"))
    );
    // The name of a removed scope is free again.
    let (status, _, body) = s
        .post(
            &s.admin.token,
            "discovery-scopes",
            s.scope_body("matriz", &["10.4.0.0/24"]),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Writing a scope is the administrator's: an operator and a reader are 403 (the control is the 201 above).
    for token in [&s.operator.token, &s.reader.token] {
        let (status, _, _) = s
            .post(
                token,
                "discovery-scopes",
                s.scope_body("other", &["10.5.0.0/24"]),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let audit = s.env.audit(&s.org).await;
    for action in [
        "discovery_scope.created",
        "discovery_scope.updated",
        "discovery_scope.removed",
    ] {
        assert!(audit.iter().any(|(name, _)| name == action), "{action}");
    }
}

#[tokio::test]
async fn every_rule_of_a_scope_has_a_stable_422_and_a_control_that_is_accepted() {
    let Some(s) = scene().await else { return };
    let with = |mutate: &dyn Fn(&mut Value)| {
        let mut body = s.scope_body(&format!("rule-{}", common::random_hex()), &["10.7.0.0/24"]);
        mutate(&mut body);
        body
    };
    let cases: Vec<(Value, &str)> = vec![
        (
            with(&|b| b["allow"] = json!(["10.7.0.1/24"])),
            "cidr_invalid",
        ),
        (with(&|b| b["allow"] = json!(["10.7.0.0"])), "cidr_invalid"),
        (
            with(&|b| b["allow"] = json!(["fe80::/10"])),
            "ipv6_unsupported",
        ),
        (
            with(&|b| b["allow"] = json!(["8.8.8.0/24"])),
            "range_not_private",
        ),
        (
            with(&|b| b["allow"] = json!(["172.32.0.0/16"])),
            "range_not_private",
        ),
        (
            with(&|b| b["allow"] = json!(["127.0.0.0/8"])),
            "range_denied",
        ),
        (
            with(&|b| b["allow"] = json!(["169.254.0.0/16"])),
            "range_denied",
        ),
        (
            with(&|b| b["allow"] = json!(["100.64.0.0/10"])),
            "range_denied",
        ),
        (
            with(&|b| b["allow"] = json!(["100.100.100.200/32"])),
            "range_denied",
        ),
        (
            with(&|b| b["allow"] = json!(["10.0.0.0/8", "0.0.0.0/0"])),
            "range_denied",
        ),
        (
            with(&|b| b["exclude"] = json!(["10.7.0.256/32"])),
            "cidr_invalid",
        ),
        (with(&|b| b["tcp_ports"] = json!([0])), "port_invalid"),
        (with(&|b| b["tcp_ports"] = json!([22, 22])), "port_invalid"),
        (
            with(&|b| b["protocols"] = json!(["arp"])),
            "protocol_invalid",
        ),
        (
            with(&|b| b["max_hosts"] = json!(4097)),
            "limit_over_ceiling",
        ),
        (
            with(&|b| b["rate_hosts_per_second"] = json!(51)),
            "limit_over_ceiling",
        ),
        (
            with(&|b| b["concurrency"] = json!(65)),
            "limit_over_ceiling",
        ),
        (
            with(&|b| {
                b["window"] =
                    json!({"days_mask": 31, "start_minute_utc": 600, "end_minute_utc": 600})
            }),
            "window_invalid",
        ),
        (
            with(&|b| b["site_id"] = json!("no-such-site")),
            "site_not_found",
        ),
        (
            with(&|b| b["agent_id"] = json!(hex(&org_fixture::random_bytes(16)))),
            "agent_not_bound",
        ),
        (
            with(&|b| b["snmp_credentials"] = json!(["not-a-profile"])),
            "credential_not_allowed",
        ),
    ];
    for (body, code) in cases {
        let (status, _, answer) = s
            .post(&s.admin.token, "discovery-scopes", body.clone())
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{code}: {answer}");
        assert_eq!(answer["code"], code, "{body}");
    }
    // Counts: 64 allowed entries and 256 exclusions and 16 ports are accepted; one more of each is refused.
    let many = |n: usize| -> Vec<String> {
        (0..n)
            .map(|i| format!("10.{}.{}.0/24", 100 + i / 256, i % 256))
            .collect()
    };
    let singles = |n: usize| -> Vec<String> {
        (0..n)
            .map(|i| format!("10.8.{}.{}/32", i / 256, i % 256))
            .collect()
    };
    let ok = with(&|b| {
        b["allow"] = json!(many(64));
        b["exclude"] = json!(singles(256));
        b["tcp_ports"] = json!((1..=16).collect::<Vec<i32>>());
        b["max_hosts"] = json!(4096);
        b["rate_hosts_per_second"] = json!(50);
        b["concurrency"] = json!(64);
    });
    let (status, _, answer) = s.post(&s.admin.token, "discovery-scopes", ok).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the ceilings themselves are accepted: {answer}"
    );
    for (field, value) in [
        ("allow", json!(many(65))),
        ("exclude", json!(singles(257))),
        ("tcp_ports", json!((1..=17).collect::<Vec<i32>>())),
    ] {
        let body = with(&|b| b[field] = value.clone());
        let (status, _, answer) = s.post(&s.admin.token, "discovery-scopes", body).await;
        assert_eq!(
            (status, answer["code"].as_str()),
            (StatusCode::UNPROCESSABLE_ENTITY, Some("too_many_entries")),
            "{field}"
        );
    }
    // The control of every case above: a plain scope with the private ranges passes.
    let plain =
        with(&|b| b["allow"] = json!(["192.168.0.0/16", "172.16.0.0/12", "100.100.100.0/25"]));
    let (status, _, answer) = s.post(&s.admin.token, "discovery-scopes", plain).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
}

/// A scope revision written straight into the database, as the schema owner acting as `user`.
async fn owner_insert_scope(s: &Scene, allow: &[&str], extra: &str) -> Result<(), sqlx::Error> {
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let id: String = sqlx::query_scalar("INSERT INTO tarantula.discovery_scopes(organization_id,created_by) VALUES ($1,$2) RETURNING id")
        .bind(&s.org)
        .bind(&s.admin.id)
        .fetch_one(&mut *tx)
        .await?;
    let allow: Vec<String> = allow.iter().map(|a| (*a).to_owned()).collect();
    let sql = format!(
        "INSERT INTO tarantula.discovery_scope_revisions(organization_id,scope_id,revision,state,name,agent_instance_id,allow,protocols,max_hosts,rate_hosts_per_second,concurrency,changed_by{extra}) VALUES ($1,$2,1,'enabled',$3,$4,$5::text[]::cidr[],ARRAY['icmp'],10,10,10,$6)"
    );
    let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&s.org)
        .bind(&id)
        .bind(format!("direct-{}", common::random_hex()))
        .bind(&s.agent)
        .bind(&allow)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

#[tokio::test]
async fn the_database_applies_the_rules_of_a_scope_to_the_owner_too() {
    let Some(s) = scene().await else { return };
    // The control: a plain range through the same path is accepted.
    owner_insert_scope(&s, &["10.9.0.0/24"], "")
        .await
        .expect("a private range is accepted by the owner");
    for bad in [
        ["8.8.8.0/24"],
        ["127.0.0.0/8"],
        ["100.64.0.0/10"],
        ["100.100.100.200/32"],
        ["fe80::/10"],
        ["0.0.0.0/0"],
    ] {
        let error = owner_insert_scope(&s, &bad, "")
            .await
            .expect_err("refused by the trigger");
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("23514"),
            "{bad:?}"
        );
    }
    let too_many: Vec<String> = (0..65).map(|i| format!("10.50.{i}.0/24")).collect();
    let refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
    assert!(
        owner_insert_scope(&s, &refs, "").await.is_err(),
        "65 entries break the CHECK"
    );
    // An AGENT that is not bound to the organization.
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let id: String = sqlx::query_scalar("INSERT INTO tarantula.discovery_scopes(organization_id,created_by) VALUES ($1,$2) RETURNING id")
        .bind(&s.org)
        .bind(&s.admin.id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let error = sqlx::query("INSERT INTO tarantula.discovery_scope_revisions(organization_id,scope_id,revision,state,name,agent_instance_id,allow,protocols,max_hosts,rate_hosts_per_second,concurrency,changed_by) VALUES ($1,$2,1,'enabled','x',$3,ARRAY['10.9.1.0/24']::cidr[],ARRAY['icmp'],10,10,10,$4)")
        .bind(&s.org)
        .bind(&id)
        .bind(org_fixture::random_bytes(16))
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .expect_err("not bound");
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("PTA44")
    );
    // A revision names the person who wrote it (somebody else's name is refused).
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let id: String = sqlx::query_scalar("INSERT INTO tarantula.discovery_scopes(organization_id,created_by) VALUES ($1,$2) RETURNING id")
        .bind(&s.org)
        .bind(&s.admin.id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let error = sqlx::query("INSERT INTO tarantula.discovery_scope_revisions(organization_id,scope_id,revision,state,name,agent_instance_id,allow,protocols,max_hosts,rate_hosts_per_second,concurrency,changed_by) VALUES ($1,$2,1,'enabled','y',$3,ARRAY['10.9.2.0/24']::cidr[],ARRAY['icmp'],10,10,10,$4)")
        .bind(&s.org)
        .bind(&id)
        .bind(&s.agent)
        .bind(&s.admin2.id)
        .execute(&mut *tx)
        .await
        .expect_err("another person's name");
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
}

#[tokio::test]
async fn the_credential_of_a_scope_has_a_purpose_of_its_own_and_is_never_a_collection_profile() {
    let Some(s) = scene().await else { return };
    let profile = |kind: &str, purpose: Option<&str>, secret: Value| {
        let mut body = json!({"name": format!("cred-{}", common::random_hex()), "type": kind, "secret": secret});
        if kind == "snmp_v3" {
            body["username"] = json!("monitor");
        }
        if let Some(purpose) = purpose {
            body["purpose"] = json!(purpose);
        }
        body
    };
    let make = |body: Value| async {
        let (status, _, answer) = s.post(&s.admin.token, "credentials", body).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        answer["id"].as_str().unwrap().to_owned()
    };
    let v3 = make(profile(
        "snmp_v3",
        Some("discovery"),
        json!({"auth_password": "authauth1", "priv_password": "privpriv1"}),
    ))
    .await;
    let v2c = make(profile(
        "snmp_v2c",
        Some("discovery"),
        json!({"community": "COMMUNITY-MARKER-1"}),
    ))
    .await;
    let collection = make(profile(
        "snmp_v2c",
        None,
        json!({"community": "COLLECTION-MARKER-1"}),
    ))
    .await;
    let git = make(profile(
        "https_token",
        Some("git_export"),
        json!({"token": "tokentoken1"}),
    ))
    .await;

    // The purpose `discovery` takes SNMP only.
    let (status, _, answer) = s
        .post(
            &s.admin.token,
            "credentials",
            profile(
                "ssh_password",
                Some("discovery"),
                json!({"password": "passpass1"}),
            ),
        )
        .await;
    assert_eq!(
        (status, answer["errors"]["type"].as_str()),
        (StatusCode::BAD_REQUEST, Some("not_allowed_for_purpose"))
    );

    // The control: the profile made for discovery is accepted; every other is refused (API).
    let ok = s
        .scope_with({
            let mut body = s.scope_body("with-v3", &["10.10.0.0/24"]);
            body["snmp_credentials"] = json!([v3]);
            body
        })
        .await;
    assert_eq!(ok["snmp_credentials"], json!([v3]));
    for (other, why) in [
        (&collection, "a collection (asset) profile"),
        (&git, "a Git profile"),
    ] {
        let mut body = s.scope_body(&format!("with-{}", common::random_hex()), &["10.10.1.0/24"]);
        body["snmp_credentials"] = json!([other]);
        let (status, _, answer) = s.post(&s.admin.token, "discovery-scopes", body).await;
        assert_eq!(
            (status, answer["code"].as_str()),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("credential_not_allowed")
            ),
            "{why}"
        );
    }
    // v2c travels in the clear: only with `allow_snmp_v2c` (off by default).
    let mut body = s.scope_body("with-v2c", &["10.10.2.0/24"]);
    body["snmp_credentials"] = json!([v2c]);
    let (status, _, answer) = s
        .post(&s.admin.token, "discovery-scopes", body.clone())
        .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("credential_not_allowed")
        )
    );
    body["allow_snmp_v2c"] = json!(true);
    let (status, _, answer) = s.post(&s.admin.token, "discovery-scopes", body).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");

    // The profile of another organization is not usable either.
    let other_org = s.env.org("discovery-other").await;
    let other_admin = s
        .env
        .person(
            "disc-other-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let (status, _, foreign) = s
        .env
        .call(
            "POST",
            &format!("/api/v1/organizations/{other_org}/credentials"),
            Some(&other_admin.token),
            &[("Idempotency-Key", &key())],
            profile(
                "snmp_v3",
                Some("discovery"),
                json!({"auth_password": "authauth1", "priv_password": "privpriv1"}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign}");
    let mut body = s.scope_body("with-foreign", &["10.10.3.0/24"]);
    body["snmp_credentials"] = json!([foreign["id"]]);
    let (status, _, answer) = s.post(&s.admin.token, "discovery-scopes", body).await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("credential_not_allowed")
        )
    );

    // Three profiles are accepted, four are not.
    let mut ids = vec![v3.clone()];
    for _ in 0..3 {
        ids.push(
            make(profile(
                "snmp_v3",
                Some("discovery"),
                json!({"auth_password": "authauth1", "priv_password": "privpriv1"}),
            ))
            .await,
        );
    }
    let mut body = s.scope_body("three", &["10.10.4.0/24"]);
    body["snmp_credentials"] = json!(&ids[..3]);
    let (status, _, answer) = s.post(&s.admin.token, "discovery-scopes", body).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let mut body = s.scope_body("four", &["10.10.5.0/24"]);
    body["snmp_credentials"] = json!(ids);
    let (status, _, answer) = s.post(&s.admin.token, "discovery-scopes", body).await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("too_many_entries"))
    );

    // The database says the same (the owner meets the rule): an asset profile in a scope is refused by the trigger.
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let id: String = sqlx::query_scalar("INSERT INTO tarantula.discovery_scopes(organization_id,created_by) VALUES ($1,$2) RETURNING id")
        .bind(&s.org)
        .bind(&s.admin.id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let error = sqlx::query("INSERT INTO tarantula.discovery_scope_revisions(organization_id,scope_id,revision,state,name,agent_instance_id,allow,protocols,credential_ids,max_hosts,rate_hosts_per_second,concurrency,changed_by) VALUES ($1,$2,1,'enabled','z',$3,ARRAY['10.10.6.0/24']::cidr[],ARRAY['icmp'],ARRAY[$4],10,10,10,$5)")
        .bind(&s.org)
        .bind(&id)
        .bind(&s.agent)
        .bind(&collection)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .expect_err("asset profile");
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("PTA45")
    );

    // A profile a scope uses cannot be deleted (409 credential_in_use); the purpose never changes.
    let (_, _, detail) = s.get(&s.admin.token, &format!("credentials/{v3}")).await;
    let revision = detail["revision"].as_i64().unwrap();
    let (status, _, answer) = s
        .send(
            "DELETE",
            &format!("credentials/{v3}"),
            &s.admin.token,
            &[("If-Match", &format!("\"{revision}\""))],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::CONFLICT, Some("credential_in_use"))
    );
}

// ---------------------------------------------------------------------------------------------
// REV2 (review of the Senior)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_agent_serves_sixteen_scopes_that_are_not_removed_and_the_seventeenth_is_refused_never_cut()
 {
    let Some(s) = scene().await else { return };
    let scope =
        |index: usize| s.scope_body(&format!("cap-{index}"), &[&format!("10.90.{index}.0/24")]);
    let mut first = String::new();
    for index in 0..16 {
        let created = s.scope_with(scope(index)).await;
        if index == 0 {
            first = created["id"].as_str().unwrap().to_owned();
        }
    }
    // The 17th: a stable code, nothing written.
    let (status, _, answer) = s.post(&s.admin.token, "discovery-scopes", scope(16)).await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("too_many_entries")),
        "{answer}"
    );
    // The database refuses it too, to its owner (the API is not the only door).
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let id: String = sqlx::query_scalar(
        "INSERT INTO tarantula.discovery_scopes(organization_id,created_by) VALUES ($1,$2) RETURNING id",
    )
    .bind(&s.org)
    .bind(&s.admin.id)
    .fetch_one(&mut *tx)
    .await
    .expect("scope row");
    let error = sqlx::query("INSERT INTO tarantula.discovery_scope_revisions(organization_id,scope_id,revision,state,name,agent_instance_id,allow,protocols,max_hosts,rate_hosts_per_second,concurrency,changed_by) VALUES ($1,$2,1,'enabled','cap-owner',$3,ARRAY['10.91.0.0/24']::cidr[],ARRAY['icmp'],256,10,16,$4)")
        .bind(&s.org)
        .bind(&id)
        .bind(&s.agent)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .expect_err("the 17th");
    assert_eq!(discovery_support::code_of(&error).as_deref(), Some("PTA46"));
    drop(tx);
    // The controls. Revising a scope at the cap is not a 17th (the scope does not count against itself)...
    let (_, _, current) = s
        .get(&s.admin.token, &format!("discovery-scopes/{first}"))
        .await;
    let (status, _, body) = s
        .send(
            "PUT",
            &format!("discovery-scopes/{first}"),
            &s.admin.token,
            &[("If-Match", "\"1\"")],
            scope(0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{current} {body}");
    // ...another AGENT has its own sixteen...
    let other = s.second_agent().await;
    let mut body = scope(17);
    body["agent_id"] = json!(hex(&other));
    s.scope_with(body).await;
    // ...and a removed scope is a tombstone that frees its place.
    let (status, _, body) = s
        .send(
            "DELETE",
            &format!("discovery-scopes/{first}"),
            &s.admin.token,
            &[("If-Match", "\"2\"")],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    s.scope_with(scope(16)).await;
    let (status, _, answer) = s.post(&s.admin.token, "discovery-scopes", scope(18)).await;
    assert_eq!(
        (status, answer["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("too_many_entries")),
        "full again: {answer}"
    );
}
