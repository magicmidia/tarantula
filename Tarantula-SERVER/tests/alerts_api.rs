//! 04-T8: the alerts API (CONTRATO-OND-04): the list with its cursor, filters and the counts of the whole
//! organization, the detail with its trail, acknowledge / silence / resolve with `If-Match` and
//! `Idempotency-Key` (the ceilings of the silence by role, a person resolving only what resolves by hand, a
//! repeated key answering the same), the settings document with its limits (a type that is never turned off
//! is `403 alert_type_required`), organization isolation (`404`) and the audit trail. The roles in every
//! cell are in `authorization_matrix.rs`; here each refusal has its accepted sibling.

mod alerts_support;
mod common;
mod org_fixture;

use alerts_support::{alert, announced, insert_alert, raise};
use axum::http::{HeaderMap, StatusCode};
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};

const DAY: i64 = 86_400;

struct World {
    env: Env,
    org: String,
    other_org: String,
    asset: String,
    admin: Person,
    operator: Person,
    reader: Person,
    global: Person,
    outsider: Person,
}

async fn world() -> Option<World> {
    let env = Env::new().await?;
    let org = env.org("a8api").await;
    let other_org = env.org("a8api-other").await;
    let asset = env.asset(&org, "active", &[]).await;
    let admin = env
        .person("a8api-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("a8api-op", Some((&org, "operator"))).await;
    let reader = env.person("a8api-rd", Some((&org, "reader"))).await;
    let global = env.global_person("a8api-global").await;
    let outsider = env
        .person(
            "a8api-out",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    Some(World {
        env,
        org,
        other_org,
        asset,
        admin,
        operator,
        reader,
        global,
        outsider,
    })
}

impl World {
    fn base(&self) -> String {
        format!("/api/v1/organizations/{}", self.org)
    }

    async fn get(&self, who: &Person, uri: &str) -> (StatusCode, HeaderMap, Value) {
        self.env
            .call("GET", uri, Some(&who.token), &[], Value::Null)
            .await
    }

    /// A mutation with a fresh key and the revision the caller read.
    async fn send(
        &self,
        method: &str,
        who: &Person,
        uri: &str,
        revision: i64,
        body: Value,
    ) -> (StatusCode, HeaderMap, Value) {
        let (idem, tag) = (key(), format!("\"{revision}\""));
        self.env
            .call(
                method,
                uri,
                Some(&who.token),
                &[
                    ("Idempotency-Key", idem.as_str()),
                    ("If-Match", tag.as_str()),
                ],
                body,
            )
            .await
    }

    async fn opened(&self, kind: &str) -> String {
        raise(
            &self.env,
            &self.org,
            kind,
            "asset",
            &self.asset,
            "",
            None,
            json!({}),
        )
        .await
        .0
        .expect("an alert")
    }

    fn until(seconds_ahead: i64) -> Value {
        json!({"until_unix_seconds": common::now() as i64 + seconds_ahead})
    }
}

fn ids(body: &Value) -> Vec<String> {
    body["data"]
        .as_array()
        .expect("data")
        .iter()
        .map(|item| item["id"].as_str().expect("id").to_owned())
        .collect()
}

/// The ids the reader gets from the list with the query.
async fn only(w: &World, query: &str) -> Vec<String> {
    let (status, _, body) = w
        .get(&w.reader, &format!("{}/alerts?{query}", w.base()))
        .await;
    assert_eq!(status, StatusCode::OK, "{query}: {body}");
    ids(&body)
}

#[tokio::test]
async fn the_list_pages_by_cursor_filters_and_counts_the_whole_organization() {
    let Some(w) = world().await else { return };
    let (collection, auth, host_key) = (
        w.opened("collection_failing").await,
        w.opened("auth_failure").await,
        w.opened("host_key_changed").await,
    );
    let agent = "ab".repeat(16);
    raise(
        &w.env,
        &w.org,
        "agent_offline",
        "agent",
        &agent,
        "",
        None,
        json!({}),
    )
    .await;
    let list = format!("{}/alerts", w.base());
    let (status, _, body) = w.get(&w.reader, &list).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(ids(&body).len(), 4);
    assert_eq!(body["counts"]["open"]["total"], 4);
    assert_eq!(body["counts"]["open"]["critical"], 3);
    assert_eq!(body["counts"]["open"]["medium"], 1);
    assert_eq!(body["counts"]["acknowledged"]["total"], 0);
    assert_eq!(body["counts"]["silenced"], 0);
    // The asset subject carries the hostname of the inventory, never anything from the alert's own detail.
    let one = body["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == collection)
        .expect("the alert");
    assert_eq!(one["subject"]["kind"], "asset");
    assert!(one["subject"]["hostname"].as_str().is_some());
    assert_eq!(one["resolution_mode"], "auto");

    // Pages: newest first, no repeat, the cursor is opaque and the counts do not depend on the page.
    let (_, _, first) = w.get(&w.reader, &format!("{list}?limit=3")).await;
    assert_eq!(ids(&first).len(), 3);
    let cursor = first["next_cursor"].as_str().expect("a next page");
    let (status, _, second) = w
        .get(&w.reader, &format!("{list}?limit=3&cursor={cursor}"))
        .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(ids(&second).len(), 1);
    assert_eq!(second["next_cursor"], Value::Null);
    assert_eq!(second["counts"], first["counts"]);
    let mut all = ids(&first);
    all.extend(ids(&second));
    let mut unique = all.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 4, "no alert twice across pages");
    assert_eq!(all[0], ids(&body)[0]);

    // Filters (each with the control that the others are still there).
    let mut critical = only(&w, "severity=critical").await;
    critical.sort();
    let mut expected = vec![auth.clone(), host_key.clone()];
    expected.push(
        body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["type"] == "agent_offline")
            .expect("agent alert")["id"]
            .as_str()
            .unwrap()
            .to_owned(),
    );
    expected.sort();
    assert_eq!(critical, expected);
    assert_eq!(
        only(&w, "type=collection_failing").await,
        std::slice::from_ref(&collection)
    );
    assert_eq!(only(&w, "state=resolved").await.len(), 0);
    assert_eq!(only(&w, "state=open").await.len(), 4);
    assert_eq!(only(&w, &format!("agent={agent}")).await.len(), 1);
    assert_eq!(
        only(&w, &format!("asset={}", w.asset)).await.len(),
        3,
        "the three alerts about the asset"
    );
    assert_eq!(only(&w, "silenced=true").await.len(), 0);
    let (status, _, _) = w
        .send(
            "POST",
            &w.operator,
            &format!("{list}/{collection}/silence"),
            1,
            World::until(3600),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        only(&w, "silenced=true").await,
        std::slice::from_ref(&collection)
    );
    assert_eq!(only(&w, "silenced=false").await.len(), 3);
    let (_, _, counted) = w.get(&w.reader, &list).await;
    assert_eq!(counted["counts"]["silenced"], 1);

    // What the API will not take.
    for query in [
        "state=bogus",
        "severity=high",
        "agent=not-hex",
        "cursor=zz",
        "type=a%20b",
        "silenced=maybe",
    ] {
        let (status, _, body) = w.get(&w.reader, &format!("{list}?{query}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
    }
}

#[tokio::test]
async fn the_detail_carries_the_trail_and_an_alert_of_another_organization_is_not_found() {
    let Some(w) = world().await else { return };
    let id = w.opened("auth_failure").await;
    let (status, headers, body) = w.get(&w.reader, &format!("{}/alerts/{id}", w.base())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["etag"], "\"1\"");
    assert_eq!(body["state"], "open");
    assert_eq!(body["revision"], 1);
    assert_eq!(body["events"].as_array().expect("trail").len(), 1);
    assert_eq!(body["events"][0]["event"], "opened");
    // The same alert through the other organization's path and token, and an id that does not exist: the same 404.
    let foreign = format!("/api/v1/organizations/{}/alerts/{id}", w.other_org);
    let (status, _, denied) = w.get(&w.outsider, &foreign).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{denied}");
    let absent = format!("/api/v1/organizations/{}/alerts/no-such-alert", w.other_org);
    let (status, _, nothing) = w.get(&w.outsider, &absent).await;
    assert_eq!(
        (status, &denied["code"]),
        (StatusCode::NOT_FOUND, &nothing["code"])
    );
    // Their own organization's list does not hold it either (the control that the list works for them).
    let (status, _, list) = w
        .get(
            &w.outsider,
            &format!("/api/v1/organizations/{}/alerts", w.other_org),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(ids(&list).is_empty());
    // Nor can they act on it from their own path.
    let (status, _, _) = w
        .send(
            "POST",
            &w.outsider,
            &format!(
                "/api/v1/organizations/{}/alerts/{id}/acknowledge",
                w.other_org
            ),
            1,
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(alert(&w.env, &id).await.state, "open");
}

#[tokio::test]
async fn acknowledging_needs_the_revision_the_key_and_is_once_and_audited() {
    let Some(w) = world().await else { return };
    let id = w.opened("collection_failing").await;
    let uri = format!("{}/alerts/{id}/acknowledge", w.base());
    // 401 before anything; then the headers.
    let (status, _, _) = w.env.call("POST", &uri, None, &[], Value::Null).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let idem = key();
    let (status, _, _) = w
        .env
        .call(
            "POST",
            &uri,
            Some(&w.operator.token),
            &[("Idempotency-Key", idem.as_str())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "no If-Match");
    let (status, _, _) = w
        .env
        .call(
            "POST",
            &uri,
            Some(&w.operator.token),
            &[("If-Match", "\"1\"")],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no Idempotency-Key");
    let (status, _, _) = w.send("POST", &w.operator, &uri, 7, Value::Null).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, _, _) = w.send("POST", &w.reader, &uri, 1, Value::Null).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        alert(&w.env, &id).await.state,
        "open",
        "nothing above changed it"
    );
    // The control: the operator, the right revision.
    let replay_key = key();
    let (status, headers, body) = w
        .env
        .call(
            "POST",
            &uri,
            Some(&w.operator.token),
            &[
                ("Idempotency-Key", replay_key.as_str()),
                ("If-Match", "\"1\""),
            ],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["state"].as_str(), body["revision"].as_i64()),
        (Some("acknowledged"), Some(2))
    );
    assert_eq!(body["acknowledged_by"], w.operator.id);
    assert_eq!(headers["etag"], "\"2\"");
    // The same request with the same key: the same answer, and no second acknowledgement.
    let (status, _, again) = w
        .env
        .call(
            "POST",
            &uri,
            Some(&w.operator.token),
            &[
                ("Idempotency-Key", replay_key.as_str()),
                ("If-Match", "\"1\""),
            ],
            Value::Null,
        )
        .await;
    assert_eq!((status, &again), (StatusCode::OK, &body));
    assert_eq!(announced(&w.env, &w.org, "alert.acknowledged").await, 1);
    // A new request on an acknowledged alert is a conflict, not a second acknowledgement.
    let (status, _, conflict) = w.send("POST", &w.admin, &uri, 2, Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["code"], "alert_invalid_transition");
    let audited: Vec<(String, Value)> = w
        .env
        .audit(&w.org)
        .await
        .into_iter()
        .filter(|(action, _)| action == "alert.acknowledged")
        .collect();
    assert_eq!(audited.len(), 1, "one act, one audit row");
    assert_eq!(audited[0].1["alert_id"], id);
    assert_eq!(audited[0].1["alert_type"], "collection_failing");
}

#[tokio::test]
async fn an_operator_silences_for_a_week_an_administrator_for_a_month_and_the_state_stays() {
    let Some(w) = world().await else { return };
    let id = w.opened("collection_failing").await;
    let uri = format!("{}/alerts/{id}/silence", w.base());
    let mut revision = 1;
    // (who, seconds ahead, accepted)
    let cases = [
        (&w.operator, -10, false),
        (&w.operator, 8 * DAY, false),
        (&w.admin, 31 * DAY, false),
        (&w.reader, 60, false),
        (&w.operator, 6 * DAY, true),
        (&w.admin, 8 * DAY, true),
        (&w.global, 29 * DAY, true),
    ];
    for (who, ahead, accepted) in cases {
        let (status, _, body) = w
            .send("POST", who, &uri, revision, World::until(ahead))
            .await;
        if accepted {
            assert_eq!(status, StatusCode::OK, "{ahead}: {body}");
            assert_eq!(body["state"], "open", "the silence is not a state");
            assert!(body["silenced_until_unix_seconds"].as_i64().is_some());
            revision = body["revision"].as_i64().expect("revision");
        } else if who.id == w.reader.id {
            assert_eq!(status, StatusCode::FORBIDDEN);
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{ahead}: {body}");
            assert_eq!(body["code"], "invalid_request");
            assert_eq!(body["errors"]["until_unix_seconds"], "out_of_range");
        }
    }
    // The body is strict, and a silence on a resolved alert is a conflict.
    for body in [
        json!({}),
        json!({"until_unix_seconds": 1, "x": 1}),
        json!({"until_unix_seconds": i64::MAX}),
    ] {
        let (status, _, _) = w.send("POST", &w.admin, &uri, revision, body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let (_, _, counted) = w.get(&w.reader, &format!("{}/alerts", w.base())).await;
    assert_eq!(counted["counts"]["silenced"], 1);
    let resolved = w.opened("change_failed").await;
    let (status, _, body) = w
        .send(
            "POST",
            &w.operator,
            &format!("{}/alerts/{resolved}/resolve", w.base()),
            1,
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = w
        .send(
            "POST",
            &w.admin,
            &format!("{}/alerts/{resolved}/silence", w.base()),
            2,
            World::until(3600),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn a_person_resolves_only_what_resolves_by_hand() {
    let Some(w) = world().await else { return };
    let auto = w.opened("auth_failure").await;
    let cycle = w.opened("remediation_cycle_exhausted").await;
    let manual = w.opened("change_failed").await;
    for who in [&w.operator, &w.admin, &w.global] {
        for id in [&auto, &cycle] {
            let revision = alert(&w.env, id).await.revision;
            let (status, _, body) = w
                .send(
                    "POST",
                    who,
                    &format!("{}/alerts/{id}/resolve", w.base()),
                    revision,
                    Value::Null,
                )
                .await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(body["code"], "resolution_automatic");
        }
    }
    // Acknowledging the blocked cycle does not release it either.
    let (status, _, _) = w
        .send(
            "POST",
            &w.admin,
            &format!("{}/alerts/{cycle}/acknowledge", w.base()),
            1,
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let revision = alert(&w.env, &cycle).await.revision;
    let (status, _, _) = w
        .send(
            "POST",
            &w.admin,
            &format!("{}/alerts/{cycle}/resolve", w.base()),
            revision,
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(alert(&w.env, &cycle).await.state, "acknowledged");
    assert_eq!(alert(&w.env, &auto).await.state, "open");
    // The control, and the reader that may not.
    let uri = format!("{}/alerts/{manual}/resolve", w.base());
    let (status, _, _) = w.send("POST", &w.reader, &uri, 1, Value::Null).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, body) = w.send("POST", &w.operator, &uri, 1, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (
            body["state"].as_str(),
            body["resolution"].as_str(),
            body["resolved_by"].as_str()
        ),
        (
            Some("resolved"),
            Some("manual"),
            Some(w.operator.id.as_str())
        )
    );
    assert_eq!(announced(&w.env, &w.org, "alert.resolved").await, 1);
    let audited = w
        .env
        .audit(&w.org)
        .await
        .into_iter()
        .filter(|(action, _)| action == "alert.resolved_manual")
        .count();
    assert_eq!(audited, 1);
}

#[tokio::test]
async fn the_settings_document_is_bounded_by_the_catalog_and_keeps_the_security_types_on() {
    let Some(w) = world().await else { return };
    let uri = format!("{}/alert-settings", w.base());
    let (status, headers, body) = w.get(&w.admin, &uri).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["revision"].as_i64(), headers["etag"].to_str().ok()),
        (Some(1), Some("\"1\""))
    );
    let settings = body["settings"].as_array().expect("settings");
    assert_eq!(settings.len(), 23);
    let find = |kind: &str| {
        settings
            .iter()
            .find(|s| s["type"] == kind)
            .expect(kind)
            .clone()
    };
    let offline = find("agent_offline");
    assert_eq!(
        (
            offline["threshold"].as_i64(),
            offline["default_threshold"].as_i64(),
            offline["min_threshold"].as_i64(),
            offline["max_threshold"].as_i64()
        ),
        (Some(15), Some(15), Some(5), Some(1440))
    );
    assert_eq!(offline["availability"], "available");
    // A type the SERVER has no source for says so; it is never shown as ok.
    let clock = find("time_untrusted");
    assert_eq!(
        (
            clock["availability"].as_str(),
            clock["unavailable_reason"].as_str()
        ),
        (
            Some("unavailable"),
            Some("agent_does_not_report_time_trust")
        )
    );
    assert_eq!(find("agent_disk_full")["availability"], "available");
    assert_eq!(find("host_key_changed")["never_disabled"], true);

    // The readers of the settings are the administrators.
    for who in [&w.operator, &w.reader] {
        let (status, _, _) = w.get(who, &uri).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = w
            .send(
                "PUT",
                who,
                &uri,
                1,
                json!({"settings": [{"type": "agent_offline", "threshold": 10}]}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    // What it refuses (the document stays at revision 1 through all of it), each against the control below.
    let refused = [
        (
            json!({"settings": [{"type": "agent_offline", "threshold": 4}]}),
            StatusCode::BAD_REQUEST,
            "threshold below the minimum",
        ),
        (
            json!({"settings": [{"type": "agent_offline", "threshold": 1441}]}),
            StatusCode::BAD_REQUEST,
            "threshold above the maximum",
        ),
        (
            json!({"settings": [{"type": "critical_violation", "threshold": 3}]}),
            StatusCode::BAD_REQUEST,
            "a type without a threshold",
        ),
        (
            json!({"settings": [{"type": "no_such_type", "enabled": true}]}),
            StatusCode::BAD_REQUEST,
            "unknown type",
        ),
        (
            json!({"settings": [{"type": "agent_offline"}, {"type": "agent_offline"}]}),
            StatusCode::BAD_REQUEST,
            "duplicate",
        ),
        (json!({"settings": []}), StatusCode::BAD_REQUEST, "empty"),
        (
            json!({"settings": [{"type": "agent_offline", "extra": 1}]}),
            StatusCode::BAD_REQUEST,
            "unknown field",
        ),
        (
            json!({"settings": [{"type": "host_key_changed", "enabled": false}]}),
            StatusCode::FORBIDDEN,
            "a security type never turned off",
        ),
        (
            json!({"settings": [{"type": "agent_offline", "threshold": 10}, {"type": "change_failed", "enabled": false}]}),
            StatusCode::FORBIDDEN,
            "one refusal refuses the whole change",
        ),
    ];
    for (body, expected, why) in refused {
        let (status, _, answer) = w.send("PUT", &w.admin, &uri, 1, body).await;
        assert_eq!(status, expected, "{why}: {answer}");
        if expected == StatusCode::FORBIDDEN {
            assert_eq!(answer["code"], "alert_type_required", "{why}");
        }
    }
    let (_, headers, _) = w.get(&w.admin, &uri).await;
    assert_eq!(
        headers["etag"], "\"1\"",
        "nothing above changed the document"
    );
    let (status, _, _) = w
        .send(
            "PUT",
            &w.admin,
            &uri,
            9,
            json!({"settings": [{"type": "agent_offline", "threshold": 10}]}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);

    // The control, replayed with the same key: one change, the same answer.
    let replay_key = key();
    let change = json!({"settings": [{"type": "agent_offline", "threshold": 10}, {"type": "collection_failing", "enabled": false}]});
    let call = |tag: &'static str| {
        let (w, uri, change, replay_key) = (&w, &uri, change.clone(), replay_key.clone());
        async move {
            w.env
                .call(
                    "PUT",
                    uri,
                    Some(&w.admin.token),
                    &[("Idempotency-Key", replay_key.as_str()), ("If-Match", tag)],
                    change,
                )
                .await
        }
    };
    let (status, headers, done) = call("\"1\"").await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(headers["etag"], "\"2\"");
    assert_eq!(done["revision"], 2);
    let (status, _, again) = call("\"1\"").await;
    assert_eq!((status, &again), (StatusCode::OK, &done));
    let (_, headers, current) = w.get(&w.admin, &uri).await;
    assert_eq!(headers["etag"], "\"2\"", "the replay did not advance it");
    let by = |kind: &str| {
        current["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["type"] == kind)
            .unwrap()
            .clone()
    };
    assert_eq!(by("agent_offline")["threshold"], 10);
    assert_eq!(by("collection_failing")["enabled"], false);
    // A null threshold goes back to the default.
    let (status, _, back) = w
        .send(
            "PUT",
            &w.admin,
            &uri,
            2,
            json!({"settings": [{"type": "agent_offline", "threshold": null}]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{back}");
    assert_eq!(
        back["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["type"] == "agent_offline")
            .unwrap()["threshold"],
        15
    );
    // The type turned off raises nothing new (the routine of the system says so), the others still do.
    let (id, action) = raise(
        &w.env,
        &w.org,
        "collection_failing",
        "asset",
        &w.asset,
        "",
        None,
        json!({}),
    )
    .await;
    assert_eq!((id, action.as_str()), (None, "disabled"));
    assert_eq!(
        raise(
            &w.env,
            &w.org,
            "auth_failure",
            "asset",
            &w.asset,
            "",
            None,
            json!({})
        )
        .await
        .1,
        "opened"
    );
    let audited: Vec<Value> = w
        .env
        .audit(&w.org)
        .await
        .into_iter()
        .filter(|(action, _)| action == "alert_settings.updated")
        .map(|(_, details)| details)
        .collect();
    assert_eq!(
        audited.len(),
        2,
        "the two accepted changes, not the refused ones"
    );
    assert_eq!(
        audited[0]["types"],
        json!(["agent_offline", "collection_failing"])
    );
}

#[tokio::test]
async fn a_global_administrator_without_a_membership_reads_alerts_and_leaves_a_trace() {
    let Some(w) = world().await else { return };
    let id = insert_alert(&w.env, &w.org, "collection_failing").await;
    let (status, _, body) = w.get(&w.global, &format!("{}/alerts", w.base())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(ids(&body).contains(&id));
    let (status, _, _) = w.get(&w.global, &format!("{}/alerts/{id}", w.base())).await;
    assert_eq!(status, StatusCode::OK);
    let actions: Vec<String> = w
        .env
        .audit(&w.org)
        .await
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert_eq!(actions.iter().filter(|a| *a == "alert.listed").count(), 1);
    assert_eq!(actions.iter().filter(|a| *a == "alert.read").count(), 1);
    // A member reads without leaving that trace (the control).
    let (status, _, _) = w.get(&w.reader, &format!("{}/alerts", w.base())).await;
    assert_eq!(status, StatusCode::OK);
    let after: Vec<String> = w
        .env
        .audit(&w.org)
        .await
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    assert_eq!(after.iter().filter(|a| *a == "alert.listed").count(), 1);
}
