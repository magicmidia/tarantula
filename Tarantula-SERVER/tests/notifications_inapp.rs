//! 04-T10: the in-app notifications, the bell (CONTRATO-OND-04). Each test says what it is about and has its accepted
//! sibling. The privacy between people is proved where it lives (the row level security of the database, as the
//! runtime role) and again through the API; the recipients, the cap, the retention and the guards are proved in the
//! database; the consumer is exercised with the real rows of the outbox (`outbox::apply`), not through the NATS.
//!
//! Banco: com `TARANTULA_TEST_REQUIRE_DB=1` uma suíte sem banco falha em vez de passar.

mod alerts_support;
mod common;
mod org_fixture;

use alerts_support::{event, outbox_events, raise, system_tx};
use axum::{Router, http::StatusCode};
use org_fixture::{Env, Person, call_on};
use serde_json::{Value, json};
use tarantula_server::{
    notifications_inapp::{CONSUMER, UserNotificationConsumer},
    outbox,
};

struct World {
    env: Env,
    app: Router,
    other_org: String,
    global: Person,
}

async fn world() -> Option<World> {
    let env = Env::new().await?;
    let app = common::app(env.db.runtime.clone());
    let other_org = env.org("ni-other").await;
    let global = env.global_person("ni-global").await;
    Some(World {
        env,
        app,
        other_org,
        global,
    })
}

/// An organization with the roles the bell cares about.
struct Team {
    org: String,
    admin: Person,
    operator: Person,
    reader: Person,
}

impl World {
    async fn team(&self, label: &str) -> Team {
        let org = self.env.org(label).await;
        let admin = self
            .env
            .person("ni-admin", Some((&org, "organization_administrator")))
            .await;
        let operator = self.env.person("ni-op", Some((&org, "operator"))).await;
        let reader = self.env.person("ni-rd", Some((&org, "reader"))).await;
        Team {
            org,
            admin,
            operator,
            reader,
        }
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        who: Option<&Person>,
        body: Value,
    ) -> (StatusCode, Value) {
        let headers: &[(&str, &str)] = &[];
        let (status, _, value) = call_on(
            &self.app,
            method,
            uri,
            who.map(|person| person.token.as_str()),
            headers,
            body,
        )
        .await;
        (status, value)
    }

    /// The consumer, on every event of the kinds the bell reads that the organization's outbox holds (idempotent:
    /// the inbox absorbs a repeat).
    async fn consume(&self, org: &str) {
        for kind in [
            "alert.opened",
            "alert.escalated",
            "alert.silence_expired",
            "alert.resolved",
            "notification.dead_letter",
        ] {
            for event in outbox_events(&self.env, org, kind).await {
                outbox::apply(
                    &self.env.db.runtime,
                    CONSUMER,
                    &event,
                    &UserNotificationConsumer,
                )
                .await
                .expect("consumer");
            }
        }
    }

    /// An alert of a type on a new asset, announced and consumed. Returns `(alert id, asset id)`.
    async fn alert(&self, org: &str, kind: &str, detail: Value) -> (String, String) {
        let asset = self.env.asset(org, "active", &[]).await;
        let (id, _) = raise(&self.env, org, kind, "asset", &asset, "", None, detail).await;
        self.consume(org).await;
        (id.expect("an alert was opened"), asset)
    }

    /// How many rows the person has in the organization, as the schema owner sees them (no row security in the way).
    async fn rows(&self, org: &str, user: &str) -> i64 {
        let mut tx = self.env.owner().await;
        sqlx::query_scalar(
            "SELECT count(*) FROM tarantula.user_notifications WHERE organization_id=$1 AND user_id=$2",
        )
        .bind(org)
        .bind(user)
        .fetch_one(&mut *tx)
        .await
        .unwrap()
    }

    /// The ids of the rows of the person (oldest first), as the owner sees them.
    async fn ids(&self, org: &str, user: &str) -> Vec<String> {
        let mut tx = self.env.owner().await;
        sqlx::query_scalar(
            "SELECT id FROM tarantula.user_notifications WHERE organization_id=$1 AND user_id=$2 ORDER BY created_at,id",
        )
        .bind(org)
        .bind(user)
        .fetch_all(&mut *tx)
        .await
        .unwrap()
    }

    /// `count` rows of the person, `offset + n` minutes old (n from 1), read or not: the fixture of the cap and the
    /// retention, made as the owner.
    async fn seed(
        &self,
        org: &str,
        user: &str,
        count: i32,
        offset_minutes: i32,
        read: bool,
        tag: &str,
    ) {
        let mut tx = self.env.owner().await;
        sqlx::query("INSERT INTO tarantula.user_notification_state(organization_id,user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING")
            .bind(org)
            .bind(user)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("INSERT INTO tarantula.user_notifications(organization_id,user_id,kind,code,severity,subject_kind,subject_id,dedupe_key,created_at,read_at) SELECT $1,$2,'alert.opened','seeded','low','organization',$1,$3||n,clock_timestamp()-make_interval(mins=>$4+n),CASE WHEN $5 THEN clock_timestamp() END FROM generate_series(1,$6) n")
            .bind(org)
            .bind(user)
            .bind(tag)
            .bind(offset_minutes)
            .bind(read)
            .bind(count)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn list(&self, org: &str, who: &Person, query: &str) -> Vec<Value> {
        let (status, body) = self
            .call(
                "GET",
                &format!("/api/v1/organizations/{org}/notifications{query}"),
                Some(who),
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["data"].as_array().cloned().unwrap_or_default()
    }

    async fn unread(&self, org: &str, who: &Person) -> Value {
        let (status, body) = self
            .call(
                "GET",
                &format!("/api/v1/organizations/{org}/notifications/unread-count"),
                Some(who),
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    /// The routine that makes the rows, as the consumer calls it (the runtime role, the organization context, no user).
    async fn create(&self, org: &str, kind: &str, reference: &str, revision: i64) -> i32 {
        let mut tx = system_tx(&self.env, org).await;
        let made = sqlx::query_scalar("SELECT tarantula.user_notification_create($1,$2,$3,$4)")
            .bind(org)
            .bind(kind)
            .bind(reference)
            .bind(revision)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        made
    }
}

fn code_of(error: &sqlx::Error) -> String {
    alerts_support::sqlstate(error)
}

// ---------------------------------------------------------------------------------------------
// Who receives, and what a row says
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_recipients_are_administrators_and_operators_never_a_reader_a_suspended_or_a_revoked_member()
 {
    let Some(w) = world().await else { return };
    let team = w.team("ni-rcpt").await;
    let suspended = w.env.person("ni-susp", Some((&team.org, "operator"))).await;
    w.env.set_user_status(&suspended.id, "suspended").await;
    let revoked = w.env.person("ni-rev", Some((&team.org, "operator"))).await;
    w.env
        .change_link(&revoked.id, &team.org, "operator", "revoked")
        .await;
    let (alert, asset) = w
        .alert(&team.org, "collection_failing", json!({"failures": 3}))
        .await;
    // The controls: the administrator and the operator each have one row; nobody else has any.
    assert_eq!(w.rows(&team.org, &team.admin.id).await, 1);
    assert_eq!(w.rows(&team.org, &team.operator.id).await, 1);
    for (who, why) in [
        (&team.reader, "a reader is never a recipient"),
        (&suspended, "a suspended person"),
        (&revoked, "a revoked membership"),
        (&w.global, "a global administrator with no membership"),
    ] {
        assert_eq!(w.rows(&team.org, &who.id).await, 0, "{why}");
    }
    // What the row says: a code, the severity, the subject with its label, the codes; nothing else.
    let rows = w.list(&team.org, &team.operator, "").await;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["kind"], "alert.opened");
    assert_eq!(row["code"], "collection_failing");
    assert_eq!(row["severity"], "medium");
    assert_eq!(row["alert_id"], alert);
    assert_eq!(row["subject"]["kind"], "asset");
    assert_eq!(row["subject"]["id"], asset);
    assert_eq!(row["codes"], json!({"failures": 3}));
    assert_eq!(row["read"], false);
    let hostname: String = {
        let mut tx = w.env.owner().await;
        sqlx::query_scalar("SELECT hostname FROM tarantula.assets WHERE id=$1")
            .bind(&asset)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
    };
    assert_eq!(row["subject"]["label"], hostname);
    // A reader has the capability and an empty list (not a refusal).
    assert!(w.list(&team.org, &team.reader, "").await.is_empty());

    // The same event again makes nothing (the inbox), and neither does the routine called twice with the same revision
    // (the unique key); another revision of the same alert is another row (the control that the key is what stops it).
    w.consume(&team.org).await;
    assert_eq!(w.rows(&team.org, &team.operator.id).await, 1);
    let announced = outbox_events(&w.env, &team.org, "alert.opened").await;
    let revision = serde_json::from_slice::<Value>(&announced[0].payload).unwrap()["revision"]
        .as_i64()
        .unwrap();
    assert_eq!(
        w.create(&team.org, "alert.opened", &alert, revision).await,
        0
    );
    assert_eq!(
        w.create(&team.org, "alert.escalated", &alert, revision + 1)
            .await,
        2
    );
    assert_eq!(w.rows(&team.org, &team.operator.id).await, 2);
}

#[tokio::test]
async fn the_content_is_codes_and_a_short_label_never_the_text_of_a_device_or_a_secret() {
    let Some(w) = world().await else { return };
    let team = w.team("ni-content").await;
    w.alert(
        &team.org,
        "collection_failing",
        json!({"failures": 3, "error_code": "timeout", "raw_output": "enable password hunter2-LEAK", "note": "Passw0rd!-LEAK"}),
    )
    .await;
    let row = w.list(&team.org, &team.admin, "").await.remove(0);
    assert_eq!(
        row["codes"],
        json!({"failures": 3, "error_code": "timeout"})
    );
    // The scan finds the planted text where it exists (the control: the alert keeps its detail) and nowhere in the bell.
    let mut tx = w.env.owner().await;
    let in_alerts: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.alerts WHERE organization_id=$1 AND detail::text LIKE '%LEAK%'")
        .bind(&team.org)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        in_alerts, 1,
        "the planted text is where the scan can find it"
    );
    let in_bell: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.user_notifications n WHERE n.organization_id=$1 AND (n::text LIKE '%LEAK%' OR n::text LIKE '%hunter2%' OR n::text LIKE '%raw_output%')")
        .bind(&team.org)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(in_bell, 0);
    let in_outbox: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.outbox WHERE organization_id=$1 AND event_type LIKE 'alert.%' AND payload::text LIKE '%LEAK%'")
        .bind(&team.org)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(in_outbox, 0);
}

#[tokio::test]
async fn the_end_of_an_alert_goes_only_to_who_got_its_beginning_and_a_silenced_or_resolved_one_makes_no_row()
 {
    let Some(w) = world().await else { return };
    let team = w.team("ni-end").await;
    let asset = w.env.asset(&team.org, "active", &[]).await;
    let (alert, _) = raise(
        &w.env,
        &team.org,
        "collection_failing",
        "asset",
        &asset,
        "",
        None,
        json!({}),
    )
    .await;
    let alert = alert.unwrap();
    w.consume(&team.org).await;
    // A new operator joins AFTER the beginning: it never got it, so it is not told of the end.
    let late = w.env.person("ni-late", Some((&team.org, "operator"))).await;
    assert!(
        alerts_support::clear(&w.env, &team.org, "collection_failing", "asset", &asset, "")
            .await
            .unwrap()
    );
    w.consume(&team.org).await;
    let kinds = |rows: &[Value]| -> Vec<String> {
        rows.iter()
            .map(|row| row["kind"].as_str().unwrap().to_owned())
            .collect()
    };
    for who in [&team.admin, &team.operator] {
        let rows = w.list(&team.org, who, "").await;
        assert_eq!(
            kinds(&rows),
            vec!["alert.resolved", "alert.opened"],
            "newest first"
        );
    }
    assert_eq!(w.rows(&team.org, &late.id).await, 0, "no beginning, no end");
    assert!(!alert.is_empty());

    // An alert that is silenced when its event is consumed makes no row (the silence suppresses the notification);
    // the control is the alert that is not silenced.
    let admin = &team.admin;
    let (silenced, _) = {
        let asset = w.env.asset(&team.org, "active", &[]).await;
        let (id, _) = raise(
            &w.env,
            &team.org,
            "auth_failure",
            "asset",
            &asset,
            "",
            None,
            json!({}),
        )
        .await;
        (id.unwrap(), asset)
    };
    alerts_support::silence_as(&w.env, admin, false, &team.org, &silenced, 1, 3_600)
        .await
        .unwrap();
    w.consume(&team.org).await;
    assert!(
        w.list(&team.org, &team.operator, "?kind=alert.opened")
            .await
            .iter()
            .all(|row| row["alert_id"] != json!(silenced)),
        "a silenced alert does not ring the bell"
    );
    let (_, _) = w.alert(&team.org, "auth_failure", json!({})).await;
    assert!(
        w.list(&team.org, &team.operator, "?kind=alert.opened")
            .await
            .iter()
            .any(|row| row["code"] == "auth_failure"),
        "an alert that is not silenced does"
    );
    // An alert resolved before its event was consumed tells nobody anything.
    let asset = w.env.asset(&team.org, "active", &[]).await;
    let (gone, _) = raise(
        &w.env,
        &team.org,
        "agent_offline",
        "asset",
        &asset,
        "",
        None,
        json!({}),
    )
    .await;
    let gone = gone.unwrap();
    assert!(
        alerts_support::clear(&w.env, &team.org, "agent_offline", "asset", &asset, "")
            .await
            .unwrap()
    );
    w.consume(&team.org).await;
    assert!(
        w.list(&team.org, &team.operator, "")
            .await
            .iter()
            .all(|row| row["alert_id"] != json!(gone))
    );
}

#[tokio::test]
async fn a_dead_letter_of_an_external_notification_rings_for_the_administrators_only() {
    let Some(w) = world().await else { return };
    let team = w.team("ni-dead").await;
    let mut tx = w.env.owner().await;
    let channel: String = sqlx::query_scalar("INSERT INTO tarantula.notification_channels(organization_id,name,kind,config) VALUES ($1,'Plantão','email','{\"to\":[\"noc@example.org\"]}') RETURNING id")
        .bind(&team.org)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let delivery: String = sqlx::query_scalar("INSERT INTO tarantula.notification_deliveries(organization_id,channel_id,event,dedupe_key,payload,state,attempts) VALUES ($1,$2,'opened','k','{\"event\":\"alert.opened\"}','sending',8) RETURNING id")
        .bind(&team.org)
        .bind(&channel)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SELECT tarantula.notification_die($1,'http_500')")
        .bind(&delivery)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    w.consume(&team.org).await;
    let rows = w.list(&team.org, &team.admin, "").await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["kind"], "notification.dead_letter");
    assert_eq!(rows[0]["code"], "delivery_dead");
    assert_eq!(rows[0]["subject"]["kind"], "notification_channel");
    assert_eq!(rows[0]["subject"]["id"], channel);
    assert_eq!(rows[0]["subject"]["label"], "Plantão");
    assert_eq!(
        rows[0]["codes"],
        json!({"attempts": 8, "reason": "http_500"})
    );
    // The operator is a recipient of alerts but cannot resend a delivery, so it is not told; neither is a reader.
    assert!(w.list(&team.org, &team.operator, "").await.is_empty());
    assert!(w.list(&team.org, &team.reader, "").await.is_empty());
    // A delivery of another organization named by the event creates nothing here (the organization is the subject's).
    assert_eq!(
        w.create(&w.other_org, "notification.dead_letter", &delivery, 0)
            .await,
        0
    );
}

// ---------------------------------------------------------------------------------------------
// Privacy between people (row level security, then the API)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn nobody_reads_or_marks_the_row_of_another_person_not_an_administrator_nor_the_global_one() {
    let Some(w) = world().await else { return };
    let team = w.team("ni-priv").await;
    w.alert(&team.org, "collection_failing", json!({})).await;
    w.alert(&team.org, "auth_failure", json!({})).await;
    let admin_rows = w.ids(&team.org, &team.admin.id).await;
    let operator_rows = w.ids(&team.org, &team.operator.id).await;
    assert_eq!((admin_rows.len(), operator_rows.len()), (2, 2));

    // The database, as the runtime role in the context of the person: the own rows only.
    for (person, own, foreign) in [
        (&team.operator, &operator_rows, &admin_rows),
        (&team.admin, &admin_rows, &operator_rows),
    ] {
        let mut tx = w.env.runtime_tx(person, false, &team.org).await;
        let seen: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM tarantula.user_notifications ORDER BY created_at,id",
        )
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        assert_eq!(&seen, own, "the control: the person sees its own rows");
        for id in foreign {
            let read: i64 =
                sqlx::query_scalar("SELECT count(*) FROM tarantula.user_notifications WHERE id=$1")
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
            assert_eq!(read, 0, "the row of another person is not visible");
            let marked = sqlx::query(
                "UPDATE tarantula.user_notifications SET read_at=clock_timestamp() WHERE id=$1",
            )
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
            assert_eq!(marked.rows_affected(), 0, "nor can it be marked");
        }
        let states: i64 =
            sqlx::query_scalar("SELECT count(*) FROM tarantula.user_notification_state")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(states, 1, "the counter of the cap is the person's too");
    }
    // The global administrator (with the global context) and a person in another organization's context see nothing.
    let mut tx = w.env.runtime_tx(&w.global, true, &team.org).await;
    let all: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.user_notifications")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(all, 0);
    drop(tx);
    let mut tx = w.env.runtime_tx(&team.operator, false, &w.other_org).await;
    let elsewhere: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.user_notifications")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        elsewhere, 0,
        "the organization of the context is the other condition"
    );
    drop(tx);
    // Nothing was marked by the attempts above.
    assert_eq!(w.unread(&team.org, &team.admin).await["unread"]["total"], 2);
    assert_eq!(
        w.unread(&team.org, &team.operator).await["unread"]["total"],
        2
    );

    // The API: another person's id is `404`, as one that does not exist; the own is `200` and marks it.
    let base = format!("/api/v1/organizations/{}/notifications", team.org);
    for (who, id) in [
        (&team.operator, &admin_rows[0]),
        (&w.global, &admin_rows[0]),
        (&team.admin, &operator_rows[0]),
    ] {
        let (status, body) = w
            .call("POST", &format!("{base}/{id}/read"), Some(who), Value::Null)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }
    let (status, _) = w
        .call(
            "POST",
            &format!("{base}/nao-existe/read"),
            Some(&team.admin),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = w
        .call(
            "POST",
            &format!("{base}/{}/read", admin_rows[0]),
            Some(&team.admin),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["read"], true);
    // The lists: the global administrator's is empty even in an organization it may enter; the others see their own.
    assert!(w.list(&team.org, &w.global, "").await.is_empty());
    let own: Vec<String> = w
        .list(&team.org, &team.operator, "")
        .await
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(own.len(), 2);
    assert!(own.iter().all(|id| operator_rows.contains(id)));
    // A person whose membership was revoked sees nothing of what it had (the row level security, not the API).
    w.env
        .change_link(&team.operator.id, &team.org, "operator", "revoked")
        .await;
    let mut tx = w.env.runtime_tx(&team.operator, false, &team.org).await;
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.user_notifications")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(after, 0, "a revoked membership sees no row");
}

// ---------------------------------------------------------------------------------------------
// Reading: the page, the counters, "read", "read all"
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_list_pages_and_filters_and_the_counters_are_by_severity() {
    let Some(w) = world().await else { return };
    let team = w.team("ni-list").await;
    // critical: agent_offline; medium: collection_failing; two of the medium.
    w.alert(&team.org, "agent_offline", json!({})).await;
    w.alert(&team.org, "collection_failing", json!({})).await;
    w.alert(&team.org, "collection_failing", json!({})).await;
    let all = w.list(&team.org, &team.admin, "").await;
    assert_eq!(all.len(), 3);
    let counts = w.unread(&team.org, &team.admin).await;
    assert_eq!(
        counts["unread"],
        json!({"critical": 1, "medium": 2, "low": 0, "total": 3})
    );
    assert_eq!(counts["overflow"], 0);
    assert_eq!(
        w.list(&team.org, &team.admin, "?severity=critical")
            .await
            .len(),
        1
    );
    assert_eq!(
        w.list(&team.org, &team.admin, "?kind=alert.resolved")
            .await
            .len(),
        0
    );
    // Pages by cursor, newest first, with no row twice.
    let base = format!("/api/v1/organizations/{}/notifications", team.org);
    let (status, first) = w
        .call(
            "GET",
            &format!("{base}?limit=2"),
            Some(&team.admin),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["data"].as_array().unwrap().len(), 2);
    let cursor = first["next_cursor"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let (_, second) = w
        .call(
            "GET",
            &format!("{base}?limit=2&cursor={cursor}"),
            Some(&team.admin),
            Value::Null,
        )
        .await;
    assert_eq!(second["data"].as_array().unwrap().len(), 1);
    assert!(second["next_cursor"].is_null());
    let ids: Vec<&str> = first["data"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["data"].as_array().unwrap())
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), 3);
    // Marking one: the unread filter and the counters follow.
    let (status, read) = w
        .call(
            "POST",
            &format!("{base}/{}/read", ids[0]),
            Some(&team.admin),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(
        w.list(&team.org, &team.admin, "?unread=true").await.len(),
        2
    );
    assert_eq!(
        w.list(&team.org, &team.admin, "?unread=false").await.len(),
        1
    );
    assert_eq!(w.unread(&team.org, &team.admin).await["unread"]["total"], 2);
    // Bad filters and ids: `400` (after the caller is known) and the order of the answers is the agreed one.
    for bad in ["?severity=high", "?kind=alert.exploded", "?cursor=@@@"] {
        let (status, body) = w
            .call(
                "GET",
                &format!("{base}{bad}"),
                Some(&team.admin),
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    let (status, _) = w
        .call("GET", &format!("{base}?severity=high"), None, Value::Null)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = w
        .call(
            "GET",
            "/api/v1/organizations/nao-existe/notifications",
            Some(&team.admin),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn marking_one_read_is_idempotent_and_read_all_marks_only_the_own_rows() {
    let Some(w) = world().await else { return };
    let team = w.team("ni-read").await;
    w.alert(&team.org, "collection_failing", json!({})).await;
    w.alert(&team.org, "auth_failure", json!({})).await;
    w.alert(&team.org, "agent_offline", json!({})).await;
    let base = format!("/api/v1/organizations/{}/notifications", team.org);
    let first = w.ids(&team.org, &team.admin.id).await.remove(0);
    let (status, once) = w
        .call(
            "POST",
            &format!("{base}/{first}/read"),
            Some(&team.admin),
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{once}");
    let (_, twice) = w
        .call(
            "POST",
            &format!("{base}/{first}/read"),
            Some(&team.admin),
            Value::Null,
        )
        .await;
    assert_eq!(
        once["read_at_unix_seconds"], twice["read_at_unix_seconds"],
        "the first reading stays"
    );
    // `read-all` with a limit marks only what was made up to it; without one, everything of the caller.
    let (status, none) = w
        .call(
            "POST",
            &format!("{base}/read-all"),
            Some(&team.admin),
            json!({"before_unix_seconds": 1}),
        )
        .await;
    assert_eq!(
        (status, none["marked"].clone()),
        (StatusCode::OK, json!(0)),
        "{none}"
    );
    assert_eq!(w.unread(&team.org, &team.admin).await["unread"]["total"], 2);
    let (status, all) = w
        .call(
            "POST",
            &format!("{base}/read-all"),
            Some(&team.admin),
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, all["marked"].clone()),
        (StatusCode::OK, json!(2)),
        "{all}"
    );
    assert_eq!(w.unread(&team.org, &team.admin).await["unread"]["total"], 0);
    // The operator's rows were not touched by the administrator's call (the control that they exist).
    assert_eq!(
        w.unread(&team.org, &team.operator).await["unread"]["total"],
        3
    );
    let (status, mine) = w
        .call(
            "POST",
            &format!("{base}/read-all"),
            Some(&team.operator),
            json!({}),
        )
        .await;
    assert_eq!((status, mine["marked"].clone()), (StatusCode::OK, json!(3)));
    // A body that is not what it says, and one too big, are `400` and `413` after the caller is known.
    for (body, want) in [
        (json!({"before_unix_seconds": -1}), StatusCode::BAD_REQUEST),
        (json!({"before": 1}), StatusCode::BAD_REQUEST),
        (
            json!({"pad": "x".repeat(4_000)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let (status, problem) = w
            .call(
                "POST",
                &format!("{base}/read-all"),
                Some(&team.admin),
                body.clone(),
            )
            .await;
        assert_eq!(status, want, "{problem}");
    }
    let (status, _) = w
        .call(
            "POST",
            &format!("{base}/read-all"),
            None,
            json!({"pad": "x".repeat(4_000)}),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------------------------
// What a row can become, and who can write it
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_row_is_read_once_at_the_database_instant_never_goes_back_and_its_content_never_changes()
{
    let Some(w) = world().await else { return };
    let team = w.team("ni-guard").await;
    w.alert(&team.org, "collection_failing", json!({})).await;
    let id = w.ids(&team.org, &team.operator.id).await.remove(0);
    // The person marks its own row, naming an instant in the past: the instant that is kept is the database's.
    let mut tx = w.env.runtime_tx(&team.operator, false, &team.org).await;
    sqlx::query(
        "UPDATE tarantula.user_notifications SET read_at=created_at-interval '1 day' WHERE id=$1",
    )
    .bind(&id)
    .execute(&mut *tx)
    .await
    .expect("the person may mark its own row");
    let age: f64 = sqlx::query_scalar("SELECT extract(epoch FROM clock_timestamp()-read_at)::float8 FROM tarantula.user_notifications WHERE id=$1")
        .bind(&id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(
        (0.0..60.0).contains(&age),
        "read just now, by the database clock: {age}"
    );
    tx.commit().await.unwrap();
    // Read is final, for the person and for the owner; nothing else of the row changes for either; the person
    // cannot insert or delete (it holds neither privilege).
    let mut refusals: Vec<(&str, String)> = Vec::new();
    for (label, sql) in [
        (
            "back to unread",
            "UPDATE tarantula.user_notifications SET read_at=NULL WHERE id=$1",
        ),
        (
            "another instant",
            "UPDATE tarantula.user_notifications SET read_at=read_at+interval '1 second' WHERE id=$1",
        ),
    ] {
        let mut tx = w.env.runtime_tx(&team.operator, false, &team.org).await;
        let error = sqlx::query(sql)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        refusals.push((label, code_of(&error)));
        let mut tx = w.env.owner().await;
        let error = sqlx::query(sql)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        refusals.push((label, code_of(&error)));
    }
    for (label, sql) in [
        (
            "severity",
            "UPDATE tarantula.user_notifications SET severity='critical' WHERE id=$1",
        ),
        (
            "code",
            "UPDATE tarantula.user_notifications SET code='x' WHERE id=$1",
        ),
        (
            "delete",
            "DELETE FROM tarantula.user_notifications WHERE id=$1",
        ),
    ] {
        let mut tx = w.env.runtime_tx(&team.operator, false, &team.org).await;
        let error = sqlx::query(sql)
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        refusals.push((label, code_of(&error)));
    }
    let mut tx = w.env.runtime_tx(&team.operator, false, &team.org).await;
    let error = sqlx::query("INSERT INTO tarantula.user_notifications(organization_id,user_id,kind,code,severity,subject_kind,subject_id,dedupe_key) VALUES ($1,$2,'alert.opened','x','low','organization',$1,'mine')")
        .bind(&team.org)
        .bind(&team.operator.id)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    refusals.push(("insert", code_of(&error)));
    let mut tx = w.env.owner().await;
    let error =
        sqlx::query("UPDATE tarantula.user_notifications SET severity='critical' WHERE id=$1")
            .bind(&id)
            .execute(&mut *tx)
            .await
            .unwrap_err();
    refusals.push(("content, as the owner", code_of(&error)));
    for (label, code) in &refusals {
        assert_eq!(code, "42501", "{label}");
    }
    assert_eq!(refusals.len(), 9);
}

#[tokio::test]
async fn the_routines_refuse_the_wrong_caller_and_the_wrong_organization() {
    let Some(w) = world().await else { return };
    let team = w.team("ni-routines").await;
    let (alert, _) = w.alert(&team.org, "collection_failing", json!({})).await;
    // A person never makes rows nor runs the retention; a context that is not the organization asked for is `PTA20`.
    let mut tx = w.env.runtime_tx(&team.admin, false, &team.org).await;
    let error = sqlx::query("SELECT tarantula.user_notification_create($1,'alert.opened',$2,9)")
        .bind(&team.org)
        .bind(&alert)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(code_of(&error), "42501");
    drop(tx);
    let mut tx = w.env.runtime_tx(&team.admin, false, &team.org).await;
    let error = sqlx::query("SELECT * FROM tarantula.user_notification_purge()")
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(code_of(&error), "42501");
    drop(tx);
    let mut tx = system_tx(&w.env, &w.other_org).await;
    let error = sqlx::query("SELECT tarantula.user_notification_create($1,'alert.opened',$2,9)")
        .bind(&team.org)
        .bind(&alert)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(code_of(&error), "PTA20");
    drop(tx);
    // "Mark all" needs a person, in the organization it names.
    let mut tx = system_tx(&w.env, &team.org).await;
    let error = sqlx::query("SELECT tarantula.user_notification_read_all($1)")
        .bind(&team.org)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(code_of(&error), "42501");
    drop(tx);
    let mut tx = w.env.runtime_tx(&team.admin, false, &w.other_org).await;
    let error = sqlx::query("SELECT tarantula.user_notification_read_all($1)")
        .bind(&team.org)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(code_of(&error), "PTA20");
    drop(tx);
    // The controls: the consumer's call and the person's own call pass; a malformed event is `22023`.
    assert_eq!(w.create(&team.org, "alert.escalated", &alert, 9).await, 2);
    let mut tx = w.env.runtime_tx(&team.admin, false, &team.org).await;
    let marked: i32 = sqlx::query_scalar("SELECT tarantula.user_notification_read_all($1)")
        .bind(&team.org)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(marked, 2);
    drop(tx);
    let mut tx = system_tx(&w.env, &team.org).await;
    let error = sqlx::query("SELECT tarantula.user_notification_create($1,'alert.exploded',$2,9)")
        .bind(&team.org)
        .bind(&alert)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(code_of(&error), "22023");
}

#[tokio::test]
async fn events_never_cross_organizations_and_a_suspended_one_makes_no_row() {
    let Some(w) = world().await else { return };
    let team = w.team("ni-iso").await;
    let (alert, _) = w.alert(&team.org, "collection_failing", json!({})).await;
    let neighbour = w.team("ni-iso-b").await;
    // An event that names the alert of another organization creates nothing: the organization is the broker's subject.
    let crafted = event(
        &neighbour.org,
        "alert.opened",
        "crafted",
        &json!({"alert_id": alert, "revision": 1}),
    );
    outbox::apply(
        &w.env.db.runtime,
        CONSUMER,
        &crafted,
        &UserNotificationConsumer,
    )
    .await
    .unwrap();
    assert_eq!(w.rows(&neighbour.org, &neighbour.admin.id).await, 0);
    assert_eq!(
        w.rows(&team.org, &team.admin.id).await,
        1,
        "the control: its own organization's rows"
    );
    // A malformed payload fails closed (the inbox repeats it and, in the end, poisons it).
    let bad = event(&team.org, "alert.opened", "bad", &json!({"alert_id": 7}));
    assert!(
        outbox::apply(&w.env.db.runtime, CONSUMER, &bad, &UserNotificationConsumer)
            .await
            .is_err()
    );
    // A suspended organization makes no row; the ones it had stay; reactivated, it makes them again.
    w.env.set_org_status(&team.org, "suspended").await;
    assert_eq!(w.create(&team.org, "alert.escalated", &alert, 5).await, 0);
    assert_eq!(w.rows(&team.org, &team.admin.id).await, 1);
    w.env.set_org_status(&team.org, "active").await;
    assert_eq!(w.create(&team.org, "alert.escalated", &alert, 5).await, 2);
}

// ---------------------------------------------------------------------------------------------
// The cap and the retention
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_cap_drops_the_oldest_read_row_first_and_counts_an_unread_one_it_has_to_drop() {
    let Some(w) = world().await else { return };
    // 495 unread (recent) and 5 read (older): the new row makes 501, and the oldest READ one goes; nothing is counted.
    let team = w.team("ni-cap").await;
    w.seed(&team.org, &team.admin.id, 495, 0, false, "u").await;
    w.seed(&team.org, &team.admin.id, 5, 2_000, true, "r").await;
    let oldest_read: String = {
        let mut tx = w.env.owner().await;
        sqlx::query_scalar("SELECT id FROM tarantula.user_notifications WHERE organization_id=$1 AND user_id=$2 AND read_at IS NOT NULL ORDER BY created_at,id LIMIT 1")
            .bind(&team.org)
            .bind(&team.admin.id)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
    };
    let (alert, _) = w.alert(&team.org, "collection_failing", json!({})).await;
    assert_eq!(w.rows(&team.org, &team.admin.id).await, 500);
    assert!(
        !w.ids(&team.org, &team.admin.id)
            .await
            .contains(&oldest_read)
    );
    assert_eq!(w.unread(&team.org, &team.admin).await["overflow"], 0);
    assert_eq!(
        w.unread(&team.org, &team.admin).await["unread"]["total"],
        496
    );

    // 500 unread: the new row makes 501 and the oldest UNREAD one is dropped, and COUNTED where the bell shows it.
    let full = w.team("ni-cap-full").await;
    w.seed(&full.org, &full.admin.id, 500, 0, false, "u").await;
    let oldest: String = {
        let mut tx = w.env.owner().await;
        sqlx::query_scalar("SELECT id FROM tarantula.user_notifications WHERE organization_id=$1 AND user_id=$2 ORDER BY created_at,id LIMIT 1")
            .bind(&full.org)
            .bind(&full.admin.id)
            .fetch_one(&mut *tx)
            .await
            .unwrap()
    };
    let (new_alert, _) = w.alert(&full.org, "collection_failing", json!({})).await;
    let ids = w.ids(&full.org, &full.admin.id).await;
    assert_eq!(ids.len(), 500);
    assert!(
        !ids.contains(&oldest),
        "the oldest unread row was the one dropped"
    );
    let counts = w.unread(&full.org, &full.admin).await;
    assert_eq!(
        counts["overflow"], 1,
        "an unread row was dropped and the bell says so"
    );
    assert_eq!(counts["unread"]["total"], 500);
    assert!(
        w.list(&full.org, &full.admin, "?limit=1").await[0]["alert_id"] == json!(new_alert),
        "the newest row is kept"
    );
    // The operator of the same organization had only its own row and no overflow: the counter is the person's.
    assert_eq!(w.unread(&full.org, &full.operator).await["overflow"], 0);
    // "Mark all read" without a limit clears the counter; with a limit it does not.
    let base = format!("/api/v1/organizations/{}/notifications", full.org);
    let (_, partial) = w
        .call(
            "POST",
            &format!("{base}/read-all"),
            Some(&full.admin),
            json!({"before_unix_seconds": 1}),
        )
        .await;
    assert_eq!(partial["marked"], 0);
    assert_eq!(w.unread(&full.org, &full.admin).await["overflow"], 1);
    let (_, everything) = w
        .call(
            "POST",
            &format!("{base}/read-all"),
            Some(&full.admin),
            Value::Null,
        )
        .await;
    assert_eq!(everything["marked"], 500);
    assert_eq!(w.unread(&full.org, &full.admin).await["overflow"], 0);
    assert!(!alert.is_empty());
}

#[tokio::test]
async fn the_retention_removes_old_rows_and_the_rows_of_whoever_is_no_longer_a_member_and_keeps_the_rest()
 {
    let Some(w) = world().await else { return };
    let team = w.team("ni-ret").await;
    // A bystander: a fresh row of an active member of another organization, which the retention must not touch (it
    // reads the memberships of every organization, so a purge that cannot see them would take every row).
    let bystander = w.team("ni-ret-b").await;
    w.alert(&bystander.org, "collection_failing", json!({}))
        .await;
    let gone = w.env.person("ni-gone", Some((&team.org, "operator"))).await;
    // Fixtures: 100 days old (read and unread), 10 days old, and a fresh row of a member that is revoked afterwards.
    w.seed(
        &team.org,
        &team.admin.id,
        2,
        100 * 24 * 60,
        false,
        "old-unread",
    )
    .await;
    w.seed(
        &team.org,
        &team.admin.id,
        1,
        100 * 24 * 60 + 10,
        true,
        "old-read",
    )
    .await;
    w.seed(&team.org, &team.admin.id, 1, 10 * 24 * 60, false, "ten")
        .await;
    w.seed(&team.org, &team.admin.id, 1, 0, false, "fresh")
        .await;
    w.seed(&team.org, &gone.id, 2, 0, false, "gone").await;
    w.env
        .change_link(&gone.id, &team.org, "operator", "revoked")
        .await;
    let (purged, failed): (i32, i32) =
        sqlx::query_as("SELECT r_purged,r_failed FROM tarantula.user_notification_purge()")
            .fetch_one(&w.env.db.runtime)
            .await
            .unwrap();
    assert!(purged >= 5 && failed == 0, "{purged} {failed}");
    // What is left of this organization: the 10 day old row and the fresh one of the member that stays.
    assert_eq!(w.rows(&team.org, &team.admin.id).await, 2);
    assert_eq!(
        w.rows(&team.org, &gone.id).await,
        0,
        "the rows of a revoked membership are purged too"
    );
    assert_eq!(w.rows(&bystander.org, &bystander.admin.id).await, 1);
    assert_eq!(w.rows(&bystander.org, &bystander.operator.id).await, 1);
    // The bell of the member that stays is intact and counts only what is left.
    assert_eq!(w.unread(&team.org, &team.admin).await["unread"]["total"], 2);
}
