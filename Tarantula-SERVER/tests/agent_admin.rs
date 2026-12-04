//! 02-T16: the AGENTs of an organization, read side and label. Real PostgreSQL. The role x condition
//! matrix of the four routes is `authorization_matrix`; here the behaviour: isolation between
//! organizations (an AGENT of another organization is a plain 404, a shared AGENT carries one
//! label and one vinculo per organization), presence derived from the injected clock with its exact
//! boundaries, keyset paging, the label with If-Match and Idempotency-Key, audit, the
//! `password_change_required` gate and the privileges the runtime does not have.

mod common;
mod org_fixture;
mod trilha_a;

use axum::http::StatusCode;
use org_fixture::{Env, Person, TestClock, call_on, key};
use serde_json::{Value, json};

struct Scene {
    env: Env,
    org: String,
    other: String,
    admin: Person,
    operator: Person,
    reader: Person,
    other_admin: Person,
    global: Person,
}

async fn scene() -> Option<Scene> {
    let env = Env::new().await?;
    let org = env.org("agents").await;
    let other = env.org("agents-other").await;
    let admin = env
        .person("ag-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("ag-operator", Some((&org, "operator"))).await;
    let reader = env.person("ag-reader", Some((&org, "reader"))).await;
    let other_admin = env
        .person(
            "ag-other-admin",
            Some((&other, "organization_administrator")),
        )
        .await;
    let global = env.global_person("ag-global").await;
    Some(Scene {
        env,
        org,
        other,
        admin,
        operator,
        reader,
        other_admin,
        global,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn agents_url(org: &str) -> String {
    format!("/api/v1/organizations/{org}/agents")
}

fn agent_url(org: &str, agent: &[u8]) -> String {
    format!("{}/{}", agents_url(org), hex(agent))
}

impl Scene {
    async fn get(&self, uri: &str, who: &Person) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call("GET", uri, Some(&who.token), &[], Value::Null)
            .await
    }

    async fn patch(
        &self,
        uri: &str,
        who: &Person,
        revision: &str,
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        self.env
            .call(
                "PATCH",
                uri,
                Some(&who.token),
                &[("If-Match", revision), ("Idempotency-Key", &key())],
                body,
            )
            .await
    }

    async fn set_last_seen(&self, agent: &[u8], seconds: Option<i64>) {
        let mut tx = self.env.owner().await;
        sqlx::query("UPDATE tarantula.agent_identities SET last_seen_at=to_timestamp($2::double precision) WHERE agent_instance_id=$1")
            .bind(agent)
            .bind(seconds.map(|s| s as f64))
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn bind(&self, agent: &[u8], org: &str) {
        let mut tx = self.env.owner().await;
        sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
            .bind(agent)
            .bind(org)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

fn presence_of(body: &Value) -> &str {
    body["presence"]["state"].as_str().unwrap()
}

#[tokio::test]
async fn every_member_lists_and_reads_the_agents_of_the_organization() {
    let Some(s) = scene().await else { return };
    let first = s.env.agent(&s.org).await;
    let second = s.env.agent(&s.org).await;
    let foreign = s.env.agent(&s.other).await;
    let mut expected = vec![hex(&first), hex(&second)];
    expected.sort();

    for who in [&s.admin, &s.operator, &s.reader, &s.global] {
        let (status, _, page) = s.get(&agents_url(&s.org), who).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let ids: Vec<&str> = page["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|agent| agent["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids, expected,
            "ordered by identifier, this organization only"
        );
        assert_eq!(page["next_cursor"], Value::Null);
    }
    // The shape is closed: nothing about assets or other organizations leaks in; of the certificate, only its validity (A4).
    let (_, _, page) = s.get(&agents_url(&s.org), &s.reader).await;
    let agent = &page["data"][0];
    let mut keys: Vec<&String> = agent.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "binding_revoked_at_unix_seconds",
            "binding_status",
            "bound_at_unix_seconds",
            "certificate",
            "id",
            "identity_status",
            "label",
            "organization_id",
            "presence",
            "reported",
            "revision",
            "storage"
        ]
    );
    assert_eq!(agent["organization_id"], s.org);
    assert_eq!(agent["binding_status"], "active");
    assert_eq!(agent["identity_status"], "active");
    assert_eq!(agent["label"], Value::Null);
    assert_eq!(agent["revision"], 1);
    assert_eq!(
        agent["reported"],
        json!({"version": null, "platform": null, "reported_at_unix_seconds": null})
    );
    assert!(!page.to_string().contains(&hex(&foreign)));
    assert!(!page.to_string().contains(&s.other));
    // Detail, with the ETag of the vinculo revision.
    let (status, headers, detail) = s.get(&agent_url(&s.org, &first), &s.reader).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(headers["etag"], "\"1\"");
    assert_eq!(detail["id"], hex(&first));
}

#[tokio::test]
async fn presence_is_derived_from_the_last_contact_with_exact_boundaries() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let never = s.env.agent(&s.org).await;
    let revoked = s.env.agent(&s.org).await;
    let identity_revoked = s.env.agent(&s.org).await;
    let t = 1_900_000_000_i64;
    for id in [&agent, &revoked, &identity_revoked] {
        s.set_last_seen(id, Some(t)).await;
    }
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=to_timestamp($2::double precision) WHERE agent_instance_id=$1")
        .bind(&revoked)
        .bind((t - 100) as f64)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.agent_identities SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1")
        .bind(&identity_revoked)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let clock = TestClock::at(t);
    let app = s.env.app_with_clock(&clock);
    let read = |id: Vec<u8>| {
        let app = app.clone();
        let token = s.reader.token.clone();
        let uri = agent_url(&s.org, &id);
        async move {
            let (status, _, body) =
                call_on(&app, "GET", &uri, Some(&token), &[], Value::Null).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };
    for (offset, want) in [
        (0, "online"),
        (60, "online"),
        (61, "delayed"),
        (300, "delayed"),
        (301, "offline"),
        (30 * 86_400, "offline"),
        // The SERVER clock behind the last contact: heard just now, never an arithmetic accident.
        (-5, "online"),
        // Further ahead than the short tolerance it cannot be heard "just now": never `online`.
        (-6, "delayed"),
        (-3_600, "delayed"),
    ] {
        clock.set(t + offset);
        let body = read(agent.clone()).await;
        assert_eq!(presence_of(&body), want, "age {offset}");
        assert_eq!(body["presence"]["last_seen_at_unix_seconds"], t);
    }
    clock.set(t);
    // Never heard from: offline with no instant, not an invented one.
    let body = read(never.clone()).await;
    assert_eq!(presence_of(&body), "offline");
    assert_eq!(body["presence"]["last_seen_at_unix_seconds"], Value::Null);
    // A revoked vinculo or identity cannot hold a session: offline although heard a second ago.
    let body = read(identity_revoked.clone()).await;
    assert_eq!(presence_of(&body), "offline");
    assert_eq!(body["presence"]["last_seen_at_unix_seconds"], t);
    // A revoked vinculo shows nothing that happened after it ended (M3): LEAST(last contact, end).
    let body = read(revoked.clone()).await;
    assert_eq!(presence_of(&body), "offline");
    assert_eq!(body["presence"]["last_seen_at_unix_seconds"], t - 100);
    let body = read(revoked).await;
    assert_eq!(body["binding_status"], "revoked");
    assert!(body["binding_revoked_at_unix_seconds"].is_i64());
    // The listing agrees with the detail, agent by agent, and says nothing about assets.
    let (_, _, page) = call_on(
        &app,
        "GET",
        &agents_url(&s.org),
        Some(&s.reader.token),
        &[],
        Value::Null,
    )
    .await;
    let by_id = |id: &[u8]| {
        page["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == hex(id))
            .unwrap()
            .clone()
    };
    assert_eq!(presence_of(&by_id(&agent)), "online");
    assert_eq!(presence_of(&by_id(&never)), "offline");
    assert!(!page.to_string().contains("asset"));
}

/// TFIX 4: a SERVER started on a restored (held) database keeps the AGENT channel off, so the `last_seen_at` it holds
/// is the one of the BACKUP: it must never read as `online`/`delayed` (derived at request time, never stored). The
/// control is the same row on a live SERVER, which still says `online`.
#[tokio::test]
async fn a_held_server_never_shows_the_backup_last_contact_as_presence() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let t = 1_900_000_000_i64;
    s.set_last_seen(&agent, Some(t)).await;
    let clock = TestClock::at(t + 5);
    let build = |held: bool| {
        let clock = clock.clone();
        tarantula_server::http::router(
            tarantula_server::http::AppState::with_totp_key(
                s.env.db.runtime.clone(),
                common::TOTP_KEY,
            )
            .with_clock(move || clock.now())
            .with_agent_channel_held(held),
        )
    };
    for held in [false, true] {
        let app = build(held);
        let want = if held { "offline" } else { "online" };
        let (status, _, body) = call_on(
            &app,
            "GET",
            &agent_url(&s.org, &agent),
            Some(&s.reader.token),
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(presence_of(&body), want, "detail, held={held}");
        // The last contact is still reported as it is (it is the fact the SERVER holds), only the state is derived.
        assert_eq!(body["presence"]["last_seen_at_unix_seconds"], t);
        let (_, _, page) = call_on(
            &app,
            "GET",
            &agents_url(&s.org),
            Some(&s.reader.token),
            &[],
            Value::Null,
        )
        .await;
        let listed = page["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == hex(&agent))
            .unwrap();
        assert_eq!(presence_of(listed), want, "listing, held={held}");
    }
}

#[tokio::test]
async fn an_agent_of_another_organization_is_a_plain_404_and_a_shared_one_is_seen_per_organization()
{
    let Some(s) = scene().await else { return };
    let mine = s.env.agent(&s.org).await;
    let foreign = s.env.agent(&s.other).await;
    let shared = s.env.agent(&s.org).await;
    s.bind(&shared, &s.other).await;

    // The same 404, byte for byte, for: bound to the other organization, unknown, malformed.
    let unknown = [7_u8; 16];
    let mut bodies = Vec::new();
    for id in [hex(&foreign), hex(&unknown), "not-an-agent".to_owned()] {
        for suffix in ["", "/bindings"] {
            let uri = format!("{}/{id}{suffix}", agents_url(&s.org));
            let (status, _, body) = s.get(&uri, &s.admin).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
            bodies.push(body);
        }
        let uri = format!("{}/{id}", agents_url(&s.org));
        let (status, _, body) = s
            .patch(&uri, &s.admin, "\"1\"", json!({"label": "x"}))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "PATCH {uri}");
        bodies.push(body);
    }
    assert!(
        bodies.windows(2).all(|pair| pair[0] == pair[1]),
        "{bodies:?}"
    );
    // ...and the other administrator cannot reach mine either.
    let (status, ..) = s.get(&agent_url(&s.other, &mine), &s.other_admin).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A global administrator reaches an organization's AGENTs only through that organization.
    let (status, ..) = s.get(&agent_url(&s.org, &foreign), &s.global).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The shared AGENT: each organization sees its own vinculo, label and revision, and neither
    // ever learns the other's.
    let (status, _, label) = s
        .patch(
            &agent_url(&s.org, &shared),
            &s.admin,
            "\"1\"",
            json!({"label": "Matriz"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{label}");
    let (_, _, theirs) = s.get(&agent_url(&s.other, &shared), &s.other_admin).await;
    assert_eq!(theirs["label"], Value::Null);
    assert_eq!(theirs["revision"], 1, "the other vinculo did not move");
    let (status, _, theirs) = s
        .patch(
            &agent_url(&s.other, &shared),
            &s.other_admin,
            "\"1\"",
            json!({"label": "Filial"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{theirs}");
    let (_, _, mine_again) = s.get(&agent_url(&s.org, &shared), &s.admin).await;
    assert_eq!(mine_again["label"], "Matriz");
    for who in [&s.admin, &s.global] {
        let (status, _, bindings) = s
            .get(&format!("{}/bindings", agent_url(&s.org, &shared)), who)
            .await;
        assert_eq!(status, StatusCode::OK, "{bindings}");
        let rows = bindings["data"].as_array().unwrap();
        assert_eq!(
            rows.len(),
            1,
            "only the vinculo with THIS organization: {bindings}"
        );
        assert_eq!(rows[0]["organization_id"], s.org);
        assert_eq!(rows[0]["agent_id"], hex(&shared));
        assert_eq!(rows[0]["label"], "Matriz");
        assert_eq!(rows[0]["status"], "active");
        assert_eq!(bindings["next_cursor"], Value::Null);
        assert!(!bindings.to_string().contains(&s.other));
        assert!(!bindings.to_string().contains("Filial"));
    }
}

#[tokio::test]
async fn the_listing_pages_with_a_keyset_cursor_and_refuses_a_forged_one() {
    let Some(s) = scene().await else { return };
    let org = s.env.org("agents-paging").await;
    let admin = s
        .env
        .person("ag-page-admin", Some((&org, "organization_administrator")))
        .await;
    let mut all = Vec::new();
    for _ in 0..5 {
        all.push(hex(&s.env.agent(&org).await));
    }
    all.sort();
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    loop {
        let uri = match &cursor {
            Some(cursor) => format!("{}?limit=2&cursor={cursor}", agents_url(&org)),
            None => format!("{}?limit=2", agents_url(&org)),
        };
        let (status, _, page) = s.get(&uri, &admin).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        pages += 1;
        seen.extend(
            page["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|agent| agent["id"].as_str().unwrap().to_owned()),
        );
        match page["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(seen, all, "every agent once, in order");
    // A cursor from the middle of ANOTHER organization's list only filters this one: it can never
    // expose a row that is not this organization's.
    let foreign = s.env.agent(&s.other).await;
    let uri = format!("{}?cursor={}", agents_url(&org), hex(&foreign));
    let (status, _, page) = s.get(&uri, &admin).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.to_string().contains(&hex(&foreign)));
    for bad in ["zz", "00", &"ab".repeat(17), "%00"] {
        let (status, _, problem) = s
            .get(&format!("{}?cursor={bad}", agents_url(&org)), &admin)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {problem}");
        assert_eq!(problem["errors"]["cursor"], "invalid_format", "{bad}");
    }
}

#[tokio::test]
async fn only_administrators_label_and_the_label_follows_if_match_and_idempotency() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let uri = agent_url(&s.org, &agent);

    // Readers and operators see the AGENT and cannot touch it.
    for who in [&s.reader, &s.operator] {
        let (status, ..) = s.get(&uri, who).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, problem) = s.patch(&uri, who, "\"1\"", json!({"label": "x"})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    }
    let (_, _, unchanged) = s.get(&uri, &s.admin).await;
    assert_eq!(unchanged["label"], Value::Null);
    assert_eq!(unchanged["revision"], 1);

    // Set (trimmed, NFC), once per idempotency key.
    let idem = key();
    let call = |revision: &'static str, body: Value, idem: String| {
        let env = &s.env;
        let token = s.admin.token.clone();
        let uri = uri.clone();
        async move {
            env.call(
                "PATCH",
                &uri,
                Some(&token),
                &[("If-Match", revision), ("Idempotency-Key", &idem)],
                body,
            )
            .await
        }
    };
    let (status, headers, set) =
        call("\"1\"", json!({"label": "  Filial Sul  "}), idem.clone()).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    assert_eq!(set["label"], "Filial Sul");
    assert_eq!(set["revision"], 2);
    assert_eq!(headers["etag"], "\"2\"");
    // The same key and content: the same answer, applied once.
    let (status, headers, replay) =
        call("\"1\"", json!({"label": "  Filial Sul  "}), idem.clone()).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay, set);
    assert_eq!(headers["etag"], "\"2\"");
    let (_, _, now) = s.get(&uri, &s.reader).await;
    assert_eq!(now["revision"], 2, "a replay moves nothing");
    // The same key with other content conflicts.
    let (status, _, problem) = call("\"1\"", json!({"label": "Outra"}), idem).await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");

    // Stale and missing preconditions.
    let (status, _, problem) = call("\"1\"", json!({"label": "Velha"}), key()).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{problem}");
    let (status, _, problem) = s
        .env
        .call(
            "PATCH",
            &uri,
            Some(&s.admin.token),
            &[("Idempotency-Key", &key())],
            json!({"label": "Sem If-Match"}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{problem}");
    let (status, _, problem) = s
        .env
        .call(
            "PATCH",
            &uri,
            Some(&s.admin.token),
            &[("If-Match", "\"2\"")],
            json!({"label": "Sem chave"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");

    // Validation, per field.
    for (body, field, code) in [
        (json!({"label": ""}), "label", "required"),
        (json!({"label": "   "}), "label", "required"),
        (json!({"label": "a".repeat(81)}), "label", "too_long"),
        (json!({"label": "a\u{0}b"}), "label", "invalid_format"),
        (json!({"label": "a\u{202e}b"}), "label", "invalid_format"),
        (
            json!({"label": "x", "clear_fields": ["label"]}),
            "label",
            "conflicts_with_clear",
        ),
        (
            json!({"clear_fields": ["version"]}),
            "clear_fields",
            "invalid_value",
        ),
    ] {
        let (status, _, problem) = call("\"2\"", body.clone(), key()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {problem}");
        assert_eq!(problem["errors"][field], code, "{body}");
    }
    for body in [json!({}), json!({"name": "x"}), json!({"label": 7})] {
        let (status, _, problem) = call("\"2\"", body.clone(), key()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {problem}");
    }
    let (_, _, still) = s.get(&uri, &s.admin).await;
    assert_eq!(still["revision"], 2, "no failed request moved the vinculo");
    assert_eq!(still["label"], "Filial Sul");

    // Clear.
    let (status, headers, cleared) = call("\"2\"", json!({"clear_fields": ["label"]}), key()).await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["label"], Value::Null);
    assert_eq!(headers["etag"], "\"3\"");

    // A global administrator labels too (it administers every organization).
    let (status, _, by_global) = s
        .patch(&uri, &s.global, "\"3\"", json!({"label": "Global"}))
        .await;
    assert_eq!(status, StatusCode::OK, "{by_global}");

    // Audit: who and what, never the label text.
    let events = s.env.audit(&s.org).await;
    let changed: Vec<&Value> = events
        .iter()
        .filter(|(action, _)| action == "agent.label_changed")
        .map(|(_, details)| details)
        .collect();
    assert_eq!(changed.len(), 3, "{events:?}");
    assert_eq!(changed[0]["agent_id"], hex(&agent));
    assert_eq!(changed[0]["revision"], 2);
    assert!(!format!("{events:?}").contains("Filial Sul"));
    assert!(!format!("{events:?}").contains("Global"));
}

#[tokio::test]
async fn a_suspended_organization_closes_members_and_keeps_the_global_administrator() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    s.env.set_org_status(&s.org, "suspended").await;
    for who in [&s.admin, &s.operator, &s.reader] {
        let (status, ..) = s.get(&agent_url(&s.org, &agent), who).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, ..) = s.get(&agents_url(&s.org), who).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _, body) = s.get(&agents_url(&s.org), &s.global).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    // Not a member of anything else: another organization's administrator learns nothing.
    let (status, ..) = s.get(&agents_url(&s.org), &s.other_admin).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_global_administrator_without_a_vinculo_leaves_a_read_audit_and_a_member_does_not() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let before = s.env.audit(&s.org).await.len();
    // Members read without leaving an event (DEC-105).
    s.get(&agents_url(&s.org), &s.admin).await;
    s.get(&agent_url(&s.org, &agent), &s.reader).await;
    s.get(
        &format!("{}/bindings", agent_url(&s.org, &agent)),
        &s.operator,
    )
    .await;
    assert_eq!(s.env.audit(&s.org).await.len(), before);
    // A global administrator with no vinculo does.
    s.get(&agents_url(&s.org), &s.global).await;
    s.get(&agent_url(&s.org, &agent), &s.global).await;
    s.get(
        &format!("{}/bindings", agent_url(&s.org, &agent)),
        &s.global,
    )
    .await;
    let events = s.env.audit(&s.org).await;
    let actions: Vec<&str> = events[before..].iter().map(|(a, _)| a.as_str()).collect();
    assert_eq!(
        actions,
        ["agent.listed", "agent.read", "agent.bindings_listed"]
    );
    assert_eq!(events[before].1["count"], 1);
    assert_eq!(events[before + 1].1["agent_id"], hex(&agent));
    // A global administrator that IS an active member reads as a member: no event.
    let member_global = s.env.global_person("ag-global-member").await;
    s.env.link(&member_global.id, &s.org, "reader").await;
    s.get(&agents_url(&s.org), &member_global).await;
    assert_eq!(s.env.audit(&s.org).await.len(), before + 3);
    // And the audit trail shows the closed set of keys to administrators.
    let (status, _, trail) = s
        .get(
            &format!("/api/v1/organizations/{}/audit-events?action=agent.", s.org),
            &s.admin,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{trail}");
    assert!(
        trail["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["details"]["agent_id"] == hex(&agent)),
        "{trail}"
    );
}

#[tokio::test]
async fn authentication_comes_first_and_the_password_gate_closes_every_route() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let uri = agent_url(&s.org, &agent);
    // No session: 401 before any validation, even for a body that would be rejected.
    for (method, target, body) in [
        ("GET", agents_url(&s.org), Value::Null),
        ("GET", format!("{uri}/bindings"), Value::Null),
        ("GET", uri.clone(), Value::Null),
        ("PATCH", uri.clone(), json!({"nonsense": true})),
        (
            "GET",
            format!("{}?cursor=zz", agents_url(&s.org)),
            Value::Null,
        ),
    ] {
        let (status, _, problem) = s.env.call(method, &target, None, &[], body).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {target}: {problem}"
        );
    }
    let (status, _, _) = s
        .env
        .call("GET", &uri, Some(&"0".repeat(64)), &[], Value::Null)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let Some(c) = trilha_a::ctx().await else {
        return;
    };
    let gated = c.gated_token().await;
    for (method, target) in [
        ("GET", agents_url(&s.org)),
        ("GET", uri.clone()),
        ("GET", format!("{uri}/bindings")),
        ("PATCH", uri.clone()),
    ] {
        let reply = c
            .call(
                method,
                &target,
                Some(&gated),
                &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
                if method == "PATCH" {
                    json!({"label": "x"})
                } else {
                    Value::Null
                },
            )
            .await;
        trilha_a::assert_problem(&reply, StatusCode::FORBIDDEN, "password_change_required");
    }
}

#[tokio::test]
async fn the_runtime_reaches_the_agent_tables_only_through_the_checked_routines() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    // No direct privilege on the tables, whatever the context claims.
    let mut tx = s.env.runtime_tx(&s.global, true, &s.org).await;
    for statement in [
        "SELECT count(*) FROM tarantula.agent_organization_bindings",
        "SELECT count(*) FROM tarantula.agent_identities",
        "UPDATE tarantula.agent_organization_bindings SET label='x'",
    ] {
        let error = sqlx::query(statement).execute(&mut *tx).await.unwrap_err();
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{statement}"
        );
        // A failed statement aborts the transaction: start another one.
        tx = s.env.runtime_tx(&s.global, true, &s.org).await;
    }
    // The routines re-check the caller inside the database: a context that names the organization
    // but carries no live session of that user (forged GUCs) gets no row and no label change.
    let forged = s
        .env
        .person("ag-forged", Some((&s.other, "organization_administrator")))
        .await;
    let mut tx = s.env.runtime_tx(&forged, false, &s.org).await;
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.list_organization_agents($1,NULL,10)")
            .bind(&s.org)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(
        rows, 0,
        "no session hash in the context: nothing is returned"
    );
    let error = sqlx::query("SELECT tarantula.set_agent_binding_label($1,$2,1,'forged')")
        .bind(&s.org)
        .bind(&agent)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
    drop(tx);
    // The access helper is not callable by the runtime at all (only the routines call it).
    let mut tx = s.env.runtime_tx(&s.global, true, &s.org).await;
    let error = sqlx::query("SELECT tarantula.agent_admin_access($1,false)")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("42501")
    );
}

/// M3: the last contact is a property of the (single, shared) AGENT process. A vinculo that is no
/// longer active must not learn what the AGENT did for the others after it ended.
#[tokio::test]
async fn a_vinculo_that_ended_does_not_see_what_the_shared_agent_did_afterwards() {
    let Some(s) = scene().await else { return };
    let t = 1_900_000_000_i64;
    let shared = s.env.agent(&s.org).await;
    s.bind(&shared, &s.other).await;
    s.set_last_seen(&shared, Some(t + 500)).await;
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_identities SET reported_version='1.4.2',reported_platform='linux-x86_64',reported_at=to_timestamp($2::double precision) WHERE agent_instance_id=$1")
        .bind(&shared)
        .bind((t + 400) as f64)
        .execute(&mut *tx)
        .await
        .unwrap();
    // `s.org` ended its vinculo at `t`; `s.other` keeps it.
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=to_timestamp($3::double precision) WHERE agent_instance_id=$1 AND organization_id=$2")
        .bind(&shared)
        .bind(&s.org)
        .bind(t as f64)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let clock = TestClock::at(t + 510);
    let app = s.env.app_with_clock(&clock);
    let read = |org: String, who: String| {
        let app = app.clone();
        let uri = agent_url(&org, &shared);
        async move {
            let (status, _, body) = call_on(&app, "GET", &uri, Some(&who), &[], Value::Null).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };
    // The active vinculo sees the activity, the reported version and platform.
    let active = read(s.other.clone(), s.other_admin.token.clone()).await;
    assert_eq!(active["presence"]["last_seen_at_unix_seconds"], t + 500);
    assert_eq!(active["presence"]["state"], "online");
    assert_eq!(active["reported"]["version"], "1.4.2");
    assert_eq!(active["reported"]["platform"], "linux-x86_64");
    // The ended one sees nothing after `t`, and nothing the AGENT reported.
    let ended = read(s.org.clone(), s.admin.token.clone()).await;
    assert_eq!(ended["presence"]["last_seen_at_unix_seconds"], t);
    assert_eq!(ended["presence"]["state"], "offline");
    assert_eq!(
        ended["reported"],
        json!({"version": null, "platform": null, "reported_at_unix_seconds": null})
    );
    // The same in the listing.
    let (_, _, page) = call_on(
        &app,
        "GET",
        &agents_url(&s.org),
        Some(&s.admin.token),
        &[],
        Value::Null,
    )
    .await;
    let row = page["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == hex(&shared))
        .unwrap();
    assert_eq!(row["presence"]["last_seen_at_unix_seconds"], t);
    assert_eq!(row["reported"]["version"], Value::Null);
    // Contact BEFORE the end stays visible; a revoked vinculo with no recorded end shows none;
    // an agent never heard from stays unheard (LEAST ignores NULL, the routine must not).
    let before = s.env.agent(&s.org).await;
    let no_end = s.env.agent(&s.org).await;
    let never = s.env.agent(&s.org).await;
    s.set_last_seen(&before, Some(t - 50)).await;
    s.set_last_seen(&no_end, Some(t - 50)).await;
    let mut tx = s.env.owner().await;
    for (agent, ended_at) in [(&before, Some(t)), (&no_end, None), (&never, Some(t))] {
        sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=to_timestamp($2::double precision) WHERE agent_instance_id=$1")
            .bind(agent)
            .bind(ended_at.map(|v| v as f64))
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    for (agent, want) in [
        (&before, json!(t - 50)),
        (&no_end, Value::Null),
        (&never, Value::Null),
    ] {
        let (_, _, body) = call_on(
            &app,
            "GET",
            &agent_url(&s.org, agent),
            Some(&s.admin.token),
            &[],
            Value::Null,
        )
        .await;
        assert_eq!(
            body["presence"]["last_seen_at_unix_seconds"], want,
            "{body}"
        );
    }
}

/// B3: the label belongs to a vinculo that exists; a revoked one is history and is not edited.
#[tokio::test]
async fn a_revoked_vinculo_cannot_be_labelled() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1")
        .bind(&agent)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let uri = agent_url(&s.org, &agent);
    for who in [&s.admin, &s.global] {
        let (status, _, problem) = s.patch(&uri, who, "\"1\"", json!({"label": "x"})).await;
        assert_eq!(status, StatusCode::CONFLICT, "{problem}");
        assert_eq!(problem["code"], "agent_binding_not_active");
    }
    let (_, _, body) = s.get(&uri, &s.admin).await;
    assert_eq!(body["label"], Value::Null);
    assert_eq!(body["revision"], 1);
}

async fn listed(s: &Scene, who: &Person, global: bool, context_org: &str, target_org: &str) -> i64 {
    let mut tx = s
        .env
        .runtime_tx_with_session(who, global, context_org)
        .await;
    sqlx::query_scalar("SELECT count(*) FROM tarantula.list_organization_agents($1,NULL,10)")
        .bind(target_org)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
}

async fn labelled(
    s: &Scene,
    who: &Person,
    context_org: &str,
    target_org: &str,
    agent: &[u8],
) -> Result<String, Option<String>> {
    let mut tx = s.env.runtime_tx_with_session(who, false, context_org).await;
    sqlx::query_scalar("SELECT tarantula.set_agent_binding_label($1,$2,1,'probe')")
        .bind(target_org)
        .bind(agent)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            e.as_database_error()
                .and_then(|d| d.code().map(|c| c.to_string()))
        })
}

/// M2: the access routine is proved with a LIVE session (the fixture writes the real token's
/// hash into the context), so each refusal below is the routine's own rule, not the lack of a
/// session. A positive control opens the same door for an administrator.
#[tokio::test]
async fn the_access_routine_decides_by_session_membership_role_organization_and_context() {
    let Some(s) = scene().await else { return };
    let agent = s.env.agent(&s.org).await;
    let suspended_org = s.env.org("agents-suspended").await;
    let suspended_admin = s
        .env
        .person(
            "ag-susp-admin",
            Some((&suspended_org, "organization_administrator")),
        )
        .await;
    let suspended_agent = s.env.agent(&suspended_org).await;
    s.env.set_org_status(&suspended_org, "suspended").await;

    // Control: members and the global administrator, live session, right context.
    assert_eq!(listed(&s, &s.admin, false, &s.org, &s.org).await, 1);
    assert_eq!(listed(&s, &s.reader, false, &s.org, &s.org).await, 1);
    assert_eq!(listed(&s, &s.global, true, &s.org, &s.org).await, 1);
    // Readers and operators read, but the label is refused by the routine itself.
    for who in [&s.reader, &s.operator] {
        assert_eq!(
            labelled(&s, who, &s.org, &s.org, &agent).await,
            Err(Some("42501".to_owned()))
        );
    }
    // A non-member whose context POINTS at the target organization sees nothing, changes nothing.
    assert_eq!(listed(&s, &s.other_admin, false, &s.org, &s.org).await, 0);
    assert_eq!(
        labelled(&s, &s.other_admin, &s.org, &s.org, &agent).await,
        Err(Some("42501".to_owned()))
    );
    // A member whose context names ANOTHER organization than the target sees nothing there.
    assert_eq!(listed(&s, &s.admin, false, &s.other, &s.org).await, 0);
    assert_eq!(
        labelled(&s, &s.admin, &s.other, &s.org, &agent).await,
        Err(Some("42501".to_owned()))
    );
    // The administrator of a suspended organization is closed out.
    assert_eq!(
        listed(&s, &suspended_admin, false, &suspended_org, &suspended_org).await,
        0
    );
    assert_eq!(
        labelled(
            &s,
            &suspended_admin,
            &suspended_org,
            &suspended_org,
            &suspended_agent
        )
        .await,
        Err(Some("42501".to_owned()))
    );
    // ...while the global administrator keeps reading it (administrative access, DEC-060/067).
    assert_eq!(
        listed(&s, &s.global, true, &suspended_org, &suspended_org).await,
        1
    );
    // Positive control of the label: an administrator with a live session changes it.
    assert_eq!(
        labelled(&s, &s.admin, &s.org, &s.org, &agent).await,
        Ok("updated".to_owned())
    );
    // A revoked session opens nothing, whatever the membership.
    s.env.revoke_session(&s.admin.token).await;
    assert_eq!(listed(&s, &s.admin, false, &s.org, &s.org).await, 0);
}
