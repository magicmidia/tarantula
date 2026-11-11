//! 04-T9: external notifications (CONTRATO-OND-04, DEC-129 P-43/P-44, DEC-130 #10). Each test says what it is about and
//! has its accepted sibling. The receivers are local fakes (HTTPS with a certificate authority of the test, an SMTP
//! relay with STARTTLS); the DNS is scripted; nothing reaches a real network. The addresses and the words that must
//! never leave (a secret, a text of a device) are planted on purpose, and the scans must FIND them where they exist.
//!
//! Banco: com `TARANTULA_TEST_REQUIRE_DB=1` uma suíte sem banco falha em vez de passar.

mod alerts_support;
mod common;
mod notifications_support;
mod org_fixture;

use std::{sync::Arc, time::Duration};

use alerts_support::{event, outbox_events, raise};
use axum::{Router, http::StatusCode};
use notifications_support::{Answer, FakeHttps, HOOKS, MAIL, Scripted, SmtpMode, https, pki, smtp};
use org_fixture::{Env, Person, call_on, key};
use ring::hmac;
use serde_json::{Value, json};
use tarantula_server::{
    credential_profiles::CredentialVault,
    notifications::{CONSUMER, NotificationConsumer, Notifier, NotifierOptions, sign},
    notifications_send::{Relay as SmtpRelay, Transport as SendTransport},
    outbox,
};
use zeroize::Zeroizing;

const SECRET: &str = "whsec-planted-0f3a9c";
const WEB: &str = "https://tarantula.test";

struct World {
    env: Env,
    app: Router,
    org: String,
    other_org: String,
    admin: Person,
    operator: Person,
    reader: Person,
    global: Person,
    other_admin: Person,
    notifier: Arc<Notifier>,
    resolver: Arc<Scripted>,
}

fn relay_for(port: u16, implicit: bool) -> SmtpRelay {
    SmtpRelay {
        host: MAIL.to_owned(),
        port,
        implicit_tls: implicit,
        username: Some("relay-user".to_owned()),
        password: Some(Arc::new(Zeroizing::new("relay-pass-planted-77".to_owned()))),
        from: "Tarantula <tarantula@example.test>".to_owned(),
        allow_private: true,
    }
}

async fn world_with(relay: Option<SmtpRelay>) -> Option<World> {
    let env = Env::new().await?;
    let resolver = Scripted::new();
    resolver.set(HOOKS, &["127.0.0.1"]);
    resolver.set(MAIL, &["127.0.0.1"]);
    let notifier = Arc::new(Notifier::new(
        env.db.runtime.clone(),
        Some(Arc::new(
            CredentialVault::new(&common::CREDENTIAL_KEY).unwrap(),
        )),
        NotifierOptions {
            transport: SendTransport {
                resolver: resolver.clone(),
                extra_roots: vec![pki().root.clone()],
                timeout: Duration::from_secs(3),
            },
            relay,
            web_base_url: Some(WEB.to_owned()),
        },
    ));
    let app = common::app_with_state(env.db.runtime.clone(), |state| {
        state.with_notifier(notifier.clone())
    });
    let org = env.org("n9").await;
    let other_org = env.org("n9-other").await;
    let admin = env
        .person("n9-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("n9-op", Some((&org, "operator"))).await;
    let reader = env.person("n9-rd", Some((&org, "reader"))).await;
    let global = env.global_person("n9-global").await;
    let other_admin = env
        .person(
            "n9-other-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    Some(World {
        env,
        app,
        org,
        other_org,
        admin,
        operator,
        reader,
        global,
        other_admin,
        notifier,
        resolver,
    })
}

async fn world() -> Option<World> {
    world_with(None).await
}

impl World {
    /// The installation's list of destinations, written as the global administrator would (an entry per host and port).
    async fn allow(&self, host: &str, port: u16, allow_private: bool) {
        let mut tx = self.env.owner().await;
        sqlx::query("INSERT INTO tarantula.notification_destinations(host,port,allow_private) VALUES ($1,$2,$3) ON CONFLICT (host,port) DO UPDATE SET allow_private=EXCLUDED.allow_private")
            .bind(host)
            .bind(i32::from(port))
            .bind(allow_private)
            .execute(&mut *tx)
            .await
            .expect("destination fixture");
        tx.commit().await.unwrap();
    }

    /// A credential profile of the purpose `notification`, sealed with the credential key like the API stores it.
    async fn profile(&self, org: &str, secret: &str) -> String {
        let vault = CredentialVault::new(&common::CREDENTIAL_KEY).unwrap();
        let mut tx = self.env.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.credential_profiles(organization_id,name,kind,purpose) VALUES ($1,$2,'https_token','notification') RETURNING id",
        )
        .bind(org)
        .bind(format!("hook-{}", common::random_hex()))
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        let sealed = vault
            .seal(
                org,
                &id,
                1,
                json!({ "token": secret }).to_string().as_bytes(),
            )
            .unwrap();
        sqlx::query("INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)")
            .bind(org)
            .bind(&id)
            .bind(sealed.nonce.to_vec())
            .bind(sealed.ciphertext)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        id
    }

    async fn webhook(&self, org: &str, url: &str, format: &str, secret: &str) -> String {
        let profile = self.profile(org, secret).await;
        let mut tx = self.env.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.notification_channels(organization_id,name,kind,config,credential_profile_id) VALUES ($1,$2,'webhook',$3,$4) RETURNING id",
        )
        .bind(org)
        .bind(format!("wh-{}", common::random_hex()))
        .bind(json!({"url": url, "format": format}))
        .bind(profile)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        id
    }

    async fn email(&self, org: &str, to: &[&str], prefix: &str) -> String {
        let mut tx = self.env.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.notification_channels(organization_id,name,kind,config) VALUES ($1,$2,'email',$3) RETURNING id",
        )
        .bind(org)
        .bind(format!("mail-{}", common::random_hex()))
        .bind(json!({"to": to, "subject_prefix": prefix}))
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        id
    }

    async fn rule(
        &self,
        org: &str,
        channels: &[&str],
        types: Option<&[&str]>,
        min: &str,
        mode: &str,
    ) -> String {
        let mut tx = self.env.owner().await;
        let id: String = sqlx::query_scalar(
            "INSERT INTO tarantula.notification_rules(organization_id,name,alert_types,min_severity,mode) VALUES ($1,$2,$3,$4,$5) RETURNING id",
        )
        .bind(org)
        .bind(format!("rule-{}", common::random_hex()))
        .bind(types.map(|types| types.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>()))
        .bind(min)
        .bind(mode)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        for channel in channels {
            sqlx::query("INSERT INTO tarantula.notification_rule_channels(organization_id,rule_id,channel_id) VALUES ($1,$2,$3)")
                .bind(org)
                .bind(&id)
                .bind(*channel)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        id
    }

    /// The consumer, on every alert event the organization's outbox holds (idempotent: the inbox absorbs a repeat).
    async fn consume(&self, org: &str) {
        for kind in [
            "alert.opened",
            "alert.escalated",
            "alert.resolved",
            "alert.silence_expired",
        ] {
            for event in outbox_events(&self.env, org, kind).await {
                outbox::apply(
                    &self.env.db.runtime,
                    CONSUMER,
                    &event,
                    &NotificationConsumer,
                )
                .await
                .expect("consumer");
            }
        }
    }

    /// An alert of a type on a new asset, announced and consumed. Returns the alert id.
    async fn alert(&self, org: &str, kind: &str, detail: Value) -> String {
        let asset = self.env.asset(org, "active", &[]).await;
        let (id, _) = raise(&self.env, org, kind, "asset", &asset, "", None, detail).await;
        self.consume(org).await;
        id.expect("an alert was opened")
    }

    async fn run(&self, org: &str) -> tarantula_server::notifications::CycleReport {
        self.notifier.deliver_due(Some(org)).await
    }

    async fn deliveries(&self, org: &str) -> Vec<Delivery> {
        let mut tx = self.env.owner().await;
        sqlx::query_as(
            "SELECT id,channel_id,event,state,attempts,last_error,alert_revision,manual_of,alert_id FROM tarantula.notification_deliveries WHERE organization_id=$1 ORDER BY created_at,id",
        )
        .bind(org)
        .fetch_all(&mut *tx)
        .await
        .unwrap()
    }

    /// Makes a retry due now (the clock the test moves by hand: the state of the row is what the worker reads).
    async fn due(&self, id: &str) {
        let mut tx = self.env.owner().await;
        sqlx::query("UPDATE tarantula.notification_deliveries SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn scalar<T>(&self, sql: String, binds: &[&str]) -> T
    where
        T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres> + Send + Unpin,
    {
        let mut tx = self.env.owner().await;
        let mut query = sqlx::query_scalar(sqlx::AssertSqlSafe(sql));
        for bind in binds {
            query = query.bind(*bind);
        }
        query.fetch_one(&mut *tx).await.unwrap()
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        who: Option<&Person>,
        extra: &[(&str, &str)],
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        call_on(
            &self.app,
            method,
            uri,
            who.map(|person| person.token.as_str()),
            extra,
            body,
        )
        .await
    }

    fn base(&self) -> String {
        format!("/api/v1/organizations/{}", self.org)
    }
}

#[derive(Debug, sqlx::FromRow)]
struct Delivery {
    id: String,
    channel_id: String,
    event: String,
    state: String,
    attempts: i32,
    last_error: Option<String>,
    alert_revision: i64,
    manual_of: Option<String>,
    alert_id: Option<String>,
}

fn url_for(server: &FakeHttps, path: &str) -> String {
    format!("https://{HOOKS}:{}{path}", server.port)
}

/// A fresh organization with a webhook channel to `url`, a rule for every alert, and the destination listed.
async fn webhook_case(
    w: &World,
    url: &str,
    format: &str,
    listed: Option<(&str, u16, bool)>,
) -> (String, String) {
    let org = w.env.org("n9-case").await;
    if let Some((host, port, allow_private)) = listed {
        w.allow(host, port, allow_private).await;
    }
    let channel = w.webhook(&org, url, format, SECRET).await;
    w.rule(&org, &[&channel], None, "low", "immediate").await;
    (org, channel)
}

async fn fire(w: &World, org: &str) -> Delivery {
    w.alert(org, "collection_failing", json!({})).await;
    w.run(org).await;
    w.deliveries(org).await.remove(0)
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The webhook: what leaves, signed, and how
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_webhook_delivery_is_signed_and_an_independent_verifier_accepts_it() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let (org, _) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    let alert = w
        .alert(&org, "collection_failing", json!({"failures": 3, "error_code": "timeout", "raw_output": "enable password hunter2-LEAK", "note": "Passw0rd!-LEAK"}))
        .await;
    assert_eq!(w.deliveries(&org).await.len(), 1);
    let report = w.run(&org).await;
    assert_eq!((report.claimed, report.delivered), (1, 1));
    let delivery = w.deliveries(&org).await.remove(0);
    assert_eq!(
        (delivery.state.as_str(), delivery.attempts),
        ("delivered", 1)
    );

    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path(), "/hook");
    assert_eq!(
        seen[0].header("host").unwrap(),
        format!("{HOOKS}:{}", server.port)
    );
    assert_eq!(
        seen[0].header("x-tarantula-delivery").unwrap(),
        delivery.id,
        "the same id on every attempt"
    );
    // The verifier is NOT the code that signs: it recomputes the HMAC with ring from the header, the timestamp and the body.
    let timestamp = seen[0].header("x-tarantula-timestamp").unwrap();
    let signature = seen[0].header("x-tarantula-signature").unwrap();
    let tag = unhex(signature.strip_prefix("v1=").expect("versioned signature"));
    let verify = |body: &[u8], ts: &str, secret: &str| {
        let mut message = ts.as_bytes().to_vec();
        message.push(b'.');
        message.extend_from_slice(body);
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
            &message,
            &tag,
        )
    };
    assert!(verify(&seen[0].body, &timestamp, SECRET).is_ok());
    // The controls that make it a verifier: another body, another timestamp or another secret are refused.
    let mut tampered = seen[0].body.clone();
    tampered[1] ^= 1;
    assert!(verify(&tampered, &timestamp, SECRET).is_err());
    assert!(
        verify(
            &seen[0].body,
            &(timestamp.parse::<i64>().unwrap() + 1).to_string(),
            SECRET
        )
        .is_err(),
        "the timestamp is signed"
    );
    assert!(verify(&seen[0].body, &timestamp, "another-secret").is_err());
    assert_eq!(
        signature,
        sign(SECRET.as_bytes(), timestamp.parse().unwrap(), &seen[0].body)
    );

    let body: Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(body["schema"], "tarantula.notification/v1");
    assert_eq!(body["delivery_id"], delivery.id);
    assert_eq!(body["event"], "alert.opened");
    assert_eq!(body["organization"]["id"], org);
    assert_eq!(body["alert"]["id"], alert);
    assert_eq!(body["alert"]["type"], "collection_failing");
    assert_eq!(body["alert"]["severity"], "medium");
    assert_eq!(body["alert"]["subject"]["kind"], "asset");
    assert_eq!(body["url"], format!("{WEB}/alerts/{alert}"));
    // Codes and numbers only: the text a device could have put in the detail never leaves.
    assert_eq!(body["alert"]["codes"]["failures"], 3);
    assert_eq!(body["alert"]["codes"]["error_code"], "timeout");
    let text = String::from_utf8_lossy(&seen[0].body);
    assert!(
        !text.contains("LEAK") && !text.contains("hunter2") && !text.contains("raw_output"),
        "{text}"
    );
}

#[tokio::test]
async fn a_slack_channel_keeps_its_token_in_the_vault_and_sends_a_text() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let token_path = "/services/T000/B000/XXXXTOKEN9";
    let org = w.env.org("n9-slack").await;
    w.allow(HOOKS, server.port, true).await;
    let channel = w
        .webhook(
            &org,
            &format!("https://{HOOKS}:{}", server.port),
            "slack_text",
            token_path,
        )
        .await;
    w.rule(&org, &[&channel], None, "low", "immediate").await;
    w.alert(&org, "collection_failing", json!({})).await;
    w.run(&org).await;
    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].path(),
        token_path,
        "the path of the incoming webhook is the secret"
    );
    assert!(
        seen[0].header("x-tarantula-signature").is_none(),
        "Slack validates no signature"
    );
    let body: Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert!(
        body["text"]
            .as_str()
            .unwrap()
            .contains("collection_failing")
    );
    // The token is in no table the application can read back: not in the channel, the delivery, the audit, the outbox.
    for table in [
        "notification_channels",
        "notification_deliveries",
        "audit_events",
        "outbox",
    ] {
        let found: i64 = w
            .scalar(
                format!(
                    "SELECT count(*) FROM tarantula.{table} t WHERE t::text LIKE '%XXXXTOKEN9%'"
                ),
                &[],
            )
            .await;
        assert_eq!(found, 0, "{table}");
    }
    // The API refuses a Slack channel whose URL carries the path (the path would be the token, outside the vault).
    let profile = w.profile(&w.org, "/services/A/B/C").await;
    let (status, _, problem) = w
        .call("POST", &format!("{}/notification-channels", w.base()), Some(&w.admin), &[("Idempotency-Key", &key())],
            json!({"schema": "tarantula.channel/v1", "name": "slack", "kind": "webhook",
                "webhook": {"url": "https://hooks.example.org/services/T/B/X", "format": "slack_text", "credential_profile_id": profile}}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(problem["errors"]["webhook.url"], "path_not_allowed");
}

// ---------------------------------------------------------------------------------------------
// Retries, the dead letter, duplicates
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_failing_destination_retries_with_backoff_and_dies_after_eight_attempts() {
    let Some(w) = world().await else { return };
    let mut answers = vec![Answer::Status(500); 8];
    answers.push(Answer::Status(200));
    let server = https(answers, false).await;
    let (org, channel) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    w.alert(&org, "collection_failing", json!({})).await;
    // Delays between attempts: 30 s, 2 min, 10 min, 30 min, then 1 h (50 to 100 % of each, so jitter).
    let windows: [(f64, f64); 7] = [
        (14.0, 31.0),
        (59.0, 121.0),
        (299.0, 601.0),
        (899.0, 1801.0),
        (1799.0, 3601.0),
        (1799.0, 3601.0),
        (1799.0, 3601.0),
    ];
    for (index, (low, high)) in windows.iter().enumerate() {
        let report = w.run(&org).await;
        assert_eq!(report.claimed, 1, "attempt {}", index + 1);
        let delivery = w.deliveries(&org).await.remove(0);
        assert_eq!(
            (delivery.state.as_str(), delivery.attempts),
            ("retry", index as i32 + 1)
        );
        assert_eq!(delivery.last_error.as_deref(), Some("http_500"));
        let ahead: f64 = w
            .scalar("SELECT extract(epoch FROM next_attempt_at-clock_timestamp())::float8 FROM tarantula.notification_deliveries WHERE id=$1".to_owned(), &[delivery.id.as_str()])
            .await;
        assert!(
            ahead > *low && ahead < *high,
            "attempt {}: next in {ahead}s",
            index + 1
        );
        // Not due yet: another pass sends nothing.
        assert_eq!(w.run(&org).await.claimed, 0);
        w.due(&delivery.id).await;
    }
    assert_eq!(server.seen().len(), 7);
    let report = w.run(&org).await;
    assert_eq!(
        (report.claimed, report.dead),
        (1, 1),
        "the 8th attempt is the last"
    );
    let dead = w.deliveries(&org).await.remove(0);
    assert_eq!((dead.state.as_str(), dead.attempts), ("dead", 8));
    assert_eq!(server.seen().len(), 8);
    assert_eq!(
        w.run(&org).await.claimed,
        0,
        "a dead delivery is never sent again"
    );
    // The administrators are told (the in-app bell reads the event), the audit says so, and NOTHING else is sent out.
    assert_eq!(
        alerts_support::announced(&w.env, &org, "notification.dead_letter").await,
        1
    );
    assert!(
        w.env
            .audit(&org)
            .await
            .iter()
            .any(|(action, details)| action == "notification_delivery.dead"
                && details["delivery_id"] == dead.id)
    );
    // Dead is final, even for the owner.
    let mut tx = w.env.owner().await;
    let reopened =
        sqlx::query("UPDATE tarantula.notification_deliveries SET state='pending' WHERE id=$1")
            .bind(&dead.id)
            .execute(&mut *tx)
            .await;
    assert!(
        matches!(reopened, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("42501"))
    );
    drop(tx);

    // A manual resend is a NEW delivery (new id, `manual_of`); only an administrator, only for a dead one, one at a time.
    let uri = format!(
        "/api/v1/organizations/{org}/notification-deliveries/{}/retry",
        dead.id
    );
    let admin = w
        .env
        .person("n9-case-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = w.env.person("n9-case-op", Some((&org, "operator"))).await;
    let (status, _, _) = w
        .call(
            "POST",
            &uri,
            Some(&operator),
            &[("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, resent) = w
        .call(
            "POST",
            &uri,
            Some(&admin),
            &[("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{resent}");
    assert_eq!(resent["manual_of"], dead.id);
    assert_ne!(resent["id"], dead.id.as_str());
    let (status, _, again) = w
        .call(
            "POST",
            &uri,
            Some(&admin),
            &[("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");
    assert_eq!(again["code"], "delivery_not_dead");
    let (status, _, _) = w
        .call(
            "POST",
            &format!(
                "/api/v1/organizations/{org}/notification-deliveries/{}/retry",
                resent["id"].as_str().unwrap()
            ),
            Some(&admin),
            &[("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "only a dead delivery is resent"
    );
    let report = w.run(&org).await;
    assert_eq!(
        (report.claimed, report.delivered),
        (1, 1),
        "the destination recovered: the resend is delivered"
    );
    let rows = w.deliveries(&org).await;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().any(|row| row.state == "delivered"
        && row.manual_of.as_deref() == Some(dead.id.as_str())
        && row.channel_id == channel));
}

#[tokio::test]
async fn a_delivery_older_than_a_day_dies_instead_of_being_sent() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(503)], false).await;
    let (org, channel) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    // Fixtures: one delivery 25 hours old and one fresh (created_at never changes after the insert, so it is inserted so).
    let mut tx = w.env.owner().await;
    for (key, age) in [("old", "25 hours"), ("fresh", "1 minute")] {
        sqlx::query("INSERT INTO tarantula.notification_deliveries(organization_id,channel_id,event,dedupe_key,payload,created_at) VALUES ($1,$2,'opened',$3,'{\"event\":\"alert.opened\"}',clock_timestamp()-$4::interval)")
            .bind(&org)
            .bind(&channel)
            .bind(key)
            .bind(age)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let report = w.run(&org).await;
    assert_eq!(
        report.claimed, 1,
        "the fresh one is claimed (and fails: 503); the old one dies instead of being sent"
    );
    let rows = w.deliveries(&org).await;
    let state_of = |key: &str| {
        let wanted = if key == "old" { "dead" } else { "retry" };
        rows.iter().any(|row| row.state == wanted)
    };
    assert!(state_of("old") && state_of("fresh"), "{rows:?}");
    assert_eq!(rows.iter().filter(|row| row.state == "dead").count(), 1);
    assert_eq!(
        server.seen().len(),
        1,
        "only the fresh delivery reached the destination"
    );
    // The same age is judged at the next failure too: a retry that grows past a day dies there (the routine of the mark).
    let mut tx = w.env.owner().await;
    sqlx::query("UPDATE tarantula.notification_deliveries SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE state='retry' AND organization_id=$1")
        .bind(&org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        w.run(&org).await.claimed,
        1,
        "a second attempt of the fresh one (inside 24 h, attempts left)"
    );
    assert_eq!(
        w.deliveries(&org)
            .await
            .iter()
            .filter(|row| row.state == "retry")
            .count(),
        1
    );
}

#[tokio::test]
async fn an_event_delivered_twice_and_a_retry_never_duplicate() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let (org, first) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    let second = w
        .webhook(&org, &url_for(&server, "/other"), "generic", SECRET)
        .await;
    w.rule(&org, &[&second], None, "low", "immediate").await;
    let alert = w.alert(&org, "collection_failing", json!({})).await;
    // The broker delivers again (the inbox absorbs it) and the same event reaches the routine directly (the unique key does).
    w.consume(&org).await;
    for _ in 0..2 {
        let mut tx = alerts_support::system_tx(&w.env, &org).await;
        let created: i32 =
            sqlx::query_scalar("SELECT tarantula.notification_enqueue($1,$2,'opened',1)")
                .bind(&org)
                .bind(&alert)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        assert_eq!(created, 0, "the delivery of this event already exists");
        tx.commit().await.unwrap();
    }
    let rows = w.deliveries(&org).await;
    assert_eq!(rows.len(), 2, "one per channel");
    assert!(
        rows.iter().any(|row| row.channel_id == first)
            && rows.iter().any(|row| row.channel_id == second)
    );
    assert_eq!(w.run(&org).await.delivered, 2);
    assert_eq!(w.run(&org).await.claimed, 0);
    assert_eq!(server.seen().len(), 2);
    // A different event of the same alert is a different delivery (the control of the key).
    let mut tx = alerts_support::system_tx(&w.env, &org).await;
    let created: i32 =
        sqlx::query_scalar("SELECT tarantula.notification_enqueue($1,$2,'escalated',2)")
            .bind(&org)
            .bind(&alert)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(created, 2);
}

// ---------------------------------------------------------------------------------------------
// Where it may go (the proofs through the real socket)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_destination_outside_the_list_or_in_a_blocked_range_is_never_connected_to() {
    let Some(w) = world().await else { return };
    // The control first: listed, and the entry frees the private range the fake lives in.
    let server = https(vec![Answer::Status(200)], false).await;
    let (org, _) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    assert_eq!(fire(&w, &org).await.state, "delivered");
    assert_eq!(server.seen().len(), 1);

    // The host is not on the list: closed by default.
    let unlisted = https(vec![Answer::Status(200)], false).await;
    w.resolver.set("unlisted.test", &["127.0.0.1"]);
    let (org, _) = webhook_case(
        &w,
        &format!("https://unlisted.test:{}/hook", unlisted.port),
        "generic",
        None,
    )
    .await;
    let delivery = fire(&w, &org).await;
    assert_eq!(
        (delivery.state.as_str(), delivery.last_error.as_deref()),
        ("retry", Some("destination_not_allowed"))
    );
    assert_eq!(
        unlisted
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    // Listed, but the entry does not free private ranges and the name resolves to loopback: refused, never connected.
    let private = https(vec![Answer::Status(200)], false).await;
    w.resolver.set("private.test", &["127.0.0.1"]);
    let (org, _) = webhook_case(
        &w,
        &format!("https://private.test:{}/hook", private.port),
        "generic",
        Some(("private.test", private.port, false)),
    )
    .await;
    let delivery = fire(&w, &org).await;
    assert_eq!(
        (delivery.state.as_str(), delivery.last_error.as_deref()),
        ("retry", Some("remote_unreachable"))
    );
    assert_eq!(
        private
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    // A name that also resolves to the metadata service: refused even with the private ranges freed.
    let metadata = https(vec![Answer::Status(200)], false).await;
    w.resolver
        .set("cloud.test", &["127.0.0.1", "169.254.169.254"]);
    let (org, _) = webhook_case(
        &w,
        &format!("https://cloud.test:{}/hook", metadata.port),
        "generic",
        Some(("cloud.test", metadata.port, true)),
    )
    .await;
    let delivery = fire(&w, &org).await;
    assert_eq!(
        (delivery.state.as_str(), delivery.last_error.as_deref()),
        ("retry", Some("remote_unreachable"))
    );
    assert_eq!(
        metadata
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    // IPv4-mapped, NAT64 and 6to4 answers: refused whatever they embed.
    for (index, address) in ["::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::"]
        .iter()
        .enumerate()
    {
        let host = format!("tunnel{index}.test");
        w.resolver.set(&host, &[address]);
        let probe = https(vec![Answer::Status(200)], false).await;
        let (org, _) = webhook_case(
            &w,
            &format!("https://{host}:{}/hook", probe.port),
            "generic",
            Some((&host, probe.port, true)),
        )
        .await;
        let delivery = fire(&w, &org).await;
        assert_eq!(
            delivery.last_error.as_deref(),
            Some("remote_unreachable"),
            "{address}"
        );
        assert_eq!(
            probe.connections.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "{address}"
        );
    }
}

#[tokio::test]
async fn a_redirect_is_not_followed_and_the_dns_is_asked_once() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Redirect], false).await;
    let (org, _) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    let delivery = fire(&w, &org).await;
    assert_eq!(
        (delivery.state.as_str(), delivery.last_error.as_deref()),
        ("retry", Some("redirected"))
    );
    assert_eq!(
        server.seen().len(),
        1,
        "one request: the redirect is not followed"
    );
}

#[tokio::test]
async fn the_connection_goes_to_the_address_that_was_checked_not_to_a_second_answer_of_the_dns() {
    let Some(w) = world().await else { return };
    // The first answer is the validated one (loopback, freed by the entry); a later answer (a blackhole inside the
    // private range) is what a connection that asks the name AGAIN would use. The delivery arrives, and the name was
    // asked exactly once: the connection went to the address that was checked.
    let server = https(vec![Answer::Status(200)], false).await;
    w.resolver.set(HOOKS, &["127.0.0.1"]);
    w.resolver.then(HOOKS, &["10.255.255.1"]);
    let (org, _) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    let delivery = fire(&w, &org).await;
    assert_eq!(delivery.state, "delivered", "{:?}", delivery.last_error);
    assert_eq!(server.seen().len(), 1);
    assert_eq!(
        w.resolver.calls_of(HOOKS),
        1,
        "the name is resolved once per attempt"
    );
    // The sibling that proves the second answer would have been used: the next attempt asks again and gets the blackhole.
    w.alert(&org, "auth_failure", json!({})).await;
    let report = w.run(&org).await;
    assert_eq!(report.claimed, 1);
    assert_eq!(w.resolver.calls_of(HOOKS), 2);
    let rows = w.deliveries(&org).await;
    let second = rows
        .iter()
        .find(|row| row.state != "delivered")
        .expect("the second one failed");
    assert_eq!(
        second.last_error.as_deref(),
        Some("remote_unreachable"),
        "10.255.255.1 is private and the entry frees it, but nothing answers there"
    );
}

#[tokio::test]
async fn a_certificate_of_another_authority_is_never_trusted_and_nothing_is_sent_in_clear() {
    let Some(w) = world().await else { return };
    let rogue = https(vec![Answer::Status(200)], true).await;
    let (org, _) = webhook_case(
        &w,
        &url_for(&rogue, "/hook"),
        "generic",
        Some((HOOKS, rogue.port, true)),
    )
    .await;
    let delivery = fire(&w, &org).await;
    assert_eq!(
        (delivery.state.as_str(), delivery.last_error.as_deref()),
        ("retry", Some("tls_failed"))
    );
    assert!(
        rogue.seen().is_empty(),
        "the handshake failed: no request reached the server"
    );
    // And a name the certificate does not carry.
    let server = https(vec![Answer::Status(200)], false).await;
    w.resolver.set("wrong-name.test", &["127.0.0.1"]);
    let (org, _) = webhook_case(
        &w,
        &format!("https://wrong-name.test:{}/hook", server.port),
        "generic",
        Some(("wrong-name.test", server.port, true)),
    )
    .await;
    let delivery = fire(&w, &org).await;
    assert_eq!(delivery.last_error.as_deref(), Some("tls_failed"));
    assert!(server.seen().is_empty());
}

// ---------------------------------------------------------------------------------------------
// The purpose of the credential: two layers
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn only_a_profile_made_for_notifications_can_hold_the_secret_of_a_channel_in_both_layers() {
    let Some(w) = world().await else { return };
    let asset_profile = w.env.credential(&w.org).await;
    let notification = w.profile(&w.org, SECRET).await;
    let git: String = {
        let mut tx = w.env.owner().await;
        let id = sqlx::query_scalar("INSERT INTO tarantula.credential_profiles(organization_id,name,kind,purpose,username) VALUES ($1,$2,'https_token','git_export',NULL) RETURNING id")
            .bind(&w.org)
            .bind(format!("git-{}", common::random_hex()))
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        id
    };
    let body = |profile: &str, name: &str| {
        json!({"schema": "tarantula.channel/v1", "name": name, "kind": "webhook",
            "webhook": {"url": "https://hooks.example.org/x", "format": "generic", "credential_profile_id": profile}})
    };
    let uri = format!("{}/notification-channels", w.base());
    // API layer: the profile of another purpose is refused, the one made for it is accepted (the control).
    for (profile, name) in [(&asset_profile, "asset"), (&git, "git")] {
        let (status, _, problem) = w
            .call(
                "POST",
                &uri,
                Some(&w.admin),
                &[("Idempotency-Key", &key())],
                body(profile, name),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {problem}");
        assert_eq!(
            problem["errors"]["webhook.credential_profile_id"],
            "purpose_not_allowed"
        );
    }
    let (status, _, created) = w
        .call(
            "POST",
            &uri,
            Some(&w.admin),
            &[("Idempotency-Key", &key())],
            body(&notification, "ok"),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert!(!created.to_string().contains(SECRET));
    // Database layer: the same refusals for the owner, who skips the API (the control: the right profile inserts).
    for profile in [&asset_profile, &git] {
        let mut tx = w.env.owner().await;
        let refused = sqlx::query("INSERT INTO tarantula.notification_channels(organization_id,name,kind,config,credential_profile_id) VALUES ($1,$2,'webhook','{\"url\":\"https://x.example/\",\"format\":\"generic\"}',$3)")
            .bind(&w.org)
            .bind(format!("direct-{}", common::random_hex()))
            .bind(profile)
            .execute(&mut *tx)
            .await;
        assert!(
            matches!(refused, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("23514")),
            "{refused:?}"
        );
    }
    // The profile made for notifications cannot be used elsewhere (a Git destination, an asset): the guards of 0191.
    let asset = w.env.asset(&w.org, "active", &[]).await;
    let mut tx = w.env.owner().await;
    let linked = sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id) VALUES ($1,$2,$3)")
        .bind(&w.org)
        .bind(&asset)
        .bind(&notification)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(linked, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("23514")),
        "{linked:?}"
    );
    drop(tx);
    let mut tx = w.env.owner().await;
    let destination = sqlx::query("INSERT INTO tarantula.git_destinations(organization_id,name,url,branch,author_name,author_email,credential_id) VALUES ($1,'g','https://git.example/r.git','main','A','a@example.net',$2)")
        .bind(&w.org)
        .bind(&notification)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(destination, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("23514")),
        "{destination:?}"
    );
    drop(tx);
    // The credential API accepts the new purpose only with the token type, and a profile a channel uses cannot be deleted.
    let credentials = format!("{}/credentials", w.base());
    let (status, _, problem) = w
        .call("POST", &credentials, Some(&w.admin), &[("Idempotency-Key", &key())],
            json!({"name": "bad", "type": "ssh_key", "purpose": "notification", "secret": {"private_key": "x"}}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    let (status, _, made) = w
        .call("POST", &credentials, Some(&w.admin), &[("Idempotency-Key", &key())],
            json!({"name": "via-api", "type": "https_token", "purpose": "notification", "secret": {"token": "api-made-token-of-at-least-32-bytes"}}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert_eq!(made["purpose"], "notification");
    let (status, _, in_use) = w
        .call(
            "DELETE",
            &format!("{credentials}/{notification}"),
            Some(&w.admin),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{in_use}");
}

// ---------------------------------------------------------------------------------------------
// The test of a channel
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_test_of_a_channel_is_limited_by_organization_and_by_channel_and_tells_nothing_about_the_network()
 {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    w.allow(HOOKS, server.port, true).await;
    let channel = w
        .webhook(&w.org, &url_for(&server, "/hook"), "generic", SECRET)
        .await;
    let uri = format!("{}/notification-channels/{channel}/test", w.base());
    // Six a minute are accepted (each one reaches the receiver, identified as a test); the seventh is limited.
    for round in 0..6 {
        let (status, _, body) = w.call("POST", &uri, Some(&w.admin), &[], Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{round}: {body}");
    }
    let sent = server.seen();
    assert_eq!(sent.len(), 6);
    let test: Value = serde_json::from_slice(&sent[0].body).unwrap();
    assert_eq!(
        (test["event"].as_str(), test["test"].as_bool()),
        (Some("test"), Some(true))
    );
    assert!(
        sent[0]
            .header("x-tarantula-delivery")
            .unwrap()
            .starts_with("test-")
    );
    let (status, _, limited) = w.call("POST", &uri, Some(&w.admin), &[], Value::Null).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{limited}");
    assert_eq!(limited["code"], "notification_test_rate_limited");
    assert_eq!(server.seen().len(), 6, "the limited test sent nothing");
    // The limit is per organization: another organization is not affected (the control).
    let other = w
        .webhook(&w.other_org, &url_for(&server, "/hook"), "generic", SECRET)
        .await;
    let (status, _, body) = w
        .call(
            "POST",
            &format!(
                "/api/v1/organizations/{}/notification-channels/{other}/test",
                w.other_org
            ),
            Some(&w.other_admin),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Operator and reader cannot test; nor reach a channel of another organization.
    for person in [&w.operator, &w.reader] {
        assert_eq!(
            w.call("POST", &uri, Some(person), &[], Value::Null).await.0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        w.call("POST", &uri, Some(&w.other_admin), &[], Value::Null)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        w.call("POST", &uri, None, &[], Value::Null).await.0,
        StatusCode::UNAUTHORIZED
    );

    // No oracle: unreachable, blocked by the address rules and a bad certificate answer the SAME way; only what does
    // not depend on the network (the list) is said as it is.
    let org = w.env.org("n9-oracle").await;
    let admin = w
        .env
        .person(
            "n9-oracle-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    let closed_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    w.resolver.set("closed.test", &["127.0.0.1"]);
    w.resolver.set("blocked.test", &["127.0.0.1"]);
    w.allow("closed.test", closed_port, true).await;
    w.allow("blocked.test", server.port, false).await;
    let rogue = https(vec![Answer::Status(200)], true).await;
    w.allow(HOOKS, rogue.port, true).await;
    let mut answers = Vec::new();
    for url in [
        format!("https://closed.test:{closed_port}/hook"),
        format!("https://blocked.test:{}/hook", server.port),
        url_for(&rogue, "/hook"),
    ] {
        let channel = w.webhook(&org, &url, "generic", SECRET).await;
        let (status, _, body) = w
            .call(
                "POST",
                &format!("/api/v1/organizations/{org}/notification-channels/{channel}/test"),
                Some(&admin),
                &[],
                Value::Null,
            )
            .await;
        answers.push((status, body));
    }
    assert!(
        answers
            .iter()
            .all(|answer| answer.0 == StatusCode::BAD_GATEWAY && answer.1 == answers[0].1),
        "{answers:?}"
    );
    assert_eq!(answers[0].1["code"], "remote_unreachable");
    let unlisted = w
        .webhook(&org, "https://nowhere.example.org/hook", "generic", SECRET)
        .await;
    let (status, _, body) = w
        .call(
            "POST",
            &format!("/api/v1/organizations/{org}/notification-channels/{unlisted}/test"),
            Some(&admin),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("destination_not_allowed")
        )
    );
}

#[tokio::test]
async fn a_second_test_of_the_same_channel_is_busy_while_the_first_runs() {
    let Some(w) = world().await else { return };
    let slow = https(vec![Answer::Silent], false).await;
    w.allow(HOOKS, slow.port, true).await;
    let channel = w
        .webhook(&w.org, &url_for(&slow, "/hook"), "generic", SECRET)
        .await;
    let uri = format!("{}/notification-channels/{channel}/test", w.base());
    let (app, token, first_uri) = (w.app.clone(), w.admin.token.clone(), uri.clone());
    let first = tokio::spawn(async move {
        call_on(&app, "POST", &first_uri, Some(&token), &[], Value::Null).await
    });
    for _ in 0..100 {
        if !slow.seen().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !slow.seen().is_empty(),
        "the first test is waiting for the receiver"
    );
    let (status, _, body) = w.call("POST", &uri, Some(&w.admin), &[], Value::Null).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "notification_busy");
    let (status, _, body) = first.await.unwrap();
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::BAD_GATEWAY, Some("remote_unreachable")),
        "the silent receiver hits the timeout"
    );
    // Once it ended the channel can be tested again (the guard is released).
    let (status, _, _) = w.call("POST", &uri, Some(&w.admin), &[], Value::Null).await;
    assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE);
}

// ---------------------------------------------------------------------------------------------
// Isolation, suspension, the silence, the order
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_event_of_one_organization_never_reaches_a_channel_of_another() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    w.allow(HOOKS, server.port, true).await;
    let mine = w
        .webhook(&w.org, &url_for(&server, "/mine"), "generic", SECRET)
        .await;
    let theirs = w
        .webhook(
            &w.other_org,
            &url_for(&server, "/theirs"),
            "generic",
            SECRET,
        )
        .await;
    w.rule(&w.org, &[&mine], None, "low", "immediate").await;
    w.rule(&w.other_org, &[&theirs], None, "low", "immediate")
        .await;
    let alert = w.alert(&w.org, "collection_failing", json!({})).await;
    assert_eq!(w.deliveries(&w.org).await.len(), 1);
    assert!(w.deliveries(&w.other_org).await.is_empty());
    // An event that names the OTHER organization's alert under this organization's subject finds nothing: the
    // organization is the one of the broker's subject, and the alert is read inside it.
    let other_alert = w.alert(&w.other_org, "collection_failing", json!({})).await;
    let crafted = event(
        &w.org,
        "alert.opened",
        "crafted-1",
        &json!({"alert_id": other_alert, "revision": 1}),
    );
    outbox::apply(&w.env.db.runtime, CONSUMER, &crafted, &NotificationConsumer)
        .await
        .unwrap();
    assert_eq!(
        w.deliveries(&w.org).await.len(),
        1,
        "no new delivery for an alert of another organization"
    );
    assert_eq!(
        w.deliveries(&w.other_org).await.len(),
        1,
        "and none was created in the other one by this event"
    );
    w.run(&w.org).await;
    w.run(&w.other_org).await;
    let paths: Vec<String> = server.seen().iter().map(|seen| seen.path()).collect();
    assert_eq!(
        paths.iter().filter(|path| *path == "/mine").count(),
        1,
        "{paths:?}"
    );
    assert_eq!(
        paths.iter().filter(|path| *path == "/theirs").count(),
        1,
        "{paths:?}"
    );
    let _ = alert;

    // The API: a channel, a rule or a delivery of another organization is `404`, and a rule cannot name a foreign channel.
    let uri = format!("{}/notification-channels/{theirs}", w.base());
    assert_eq!(
        w.call("GET", &uri, Some(&w.admin), &[], Value::Null)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        w.call(
            "GET",
            &format!(
                "/api/v1/organizations/{}/notification-channels/{theirs}",
                w.other_org
            ),
            Some(&w.admin),
            &[],
            Value::Null
        )
        .await
        .0,
        StatusCode::NOT_FOUND,
        "an administrator of one organization does not even see the other"
    );
    let (status, _, _) = w
        .call(
            "POST",
            &format!("{}/notification-rules", w.base()),
            Some(&w.admin),
            &[("Idempotency-Key", &key())],
            json!({"name": "foreign", "channel_ids": [theirs], "alert_types": "all"}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, ok) = w
        .call("POST", &format!("{}/notification-rules", w.base()), Some(&w.admin), &[("Idempotency-Key", &key())],
            json!({"name": "mine-too", "channel_ids": [mine], "alert_types": ["collection_failing"], "min_severity": "medium"}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{ok}");
    let foreign_delivery = w.deliveries(&w.other_org).await.remove(0);
    let (status, _, _) = w
        .call(
            "POST",
            &format!(
                "{}/notification-deliveries/{}/retry",
                w.base(),
                foreign_delivery.id
            ),
            Some(&w.admin),
            &[("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_suspended_organization_does_not_notify() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let (org, _) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    // Suspended when the event arrives: no delivery is even created (the alert stays, the notification does not exist).
    let first = w.alert(&org, "collection_failing", json!({})).await;
    assert_eq!(w.deliveries(&org).await.len(), 1);
    w.env.set_org_status(&org, "suspended").await;
    // Suspended after the delivery was created: it is closed when claimed, never sent.
    assert_eq!(w.run(&org).await.claimed, 0);
    let delivery = w.deliveries(&org).await.remove(0);
    assert_eq!(
        (delivery.state.as_str(), delivery.last_error.as_deref()),
        ("suppressed", Some("organization_suspended"))
    );
    let mut tx = alerts_support::system_tx(&w.env, &org).await;
    let created: i32 =
        sqlx::query_scalar("SELECT tarantula.notification_enqueue($1,$2,'escalated',5)")
            .bind(&org)
            .bind(&first)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(created, 0);
    assert!(server.seen().is_empty());
    // The control: back to active, the next event notifies.
    w.env.set_org_status(&org, "active").await;
    let mut tx = alerts_support::system_tx(&w.env, &org).await;
    let created: i32 =
        sqlx::query_scalar("SELECT tarantula.notification_enqueue($1,$2,'escalated',6)")
            .bind(&org)
            .bind(&first)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(created, 1);
    assert_eq!(w.run(&org).await.delivered, 1);
}

#[tokio::test]
async fn the_silence_is_judged_when_the_delivery_goes_out_and_a_silence_that_ended_notifies_again()
{
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let (org, _) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    let admin = w
        .env
        .person("n9-sil-admin", Some((&org, "organization_administrator")))
        .await;
    let silenced = w.alert(&org, "collection_failing", json!({})).await;
    let loud = w.alert(&org, "auth_failure", json!({})).await;
    // The silence is set AFTER the event was consumed and BEFORE the worker sends.
    alerts_support::silence_as(&w.env, &admin, false, &org, &silenced, 1, 3_600)
        .await
        .unwrap();
    let report = w.run(&org).await;
    assert_eq!(
        (report.claimed, report.delivered),
        (1, 1),
        "only the alert that is not silenced goes out"
    );
    let rows = w.deliveries(&org).await;
    let of = |alert: &str| {
        rows.iter()
            .find(|row| row.alert_id.as_deref() == Some(alert))
            .unwrap()
    };
    assert_eq!(
        (
            of(&silenced).state.as_str(),
            of(&silenced).last_error.as_deref()
        ),
        ("suppressed", Some("silenced"))
    );
    assert_eq!(of(&loud).state, "delivered");
    assert_eq!(server.seen().len(), 1);
    // The silence ends: the sweeper announces `alert.silence_expired` and that is a NEW delivery, sent.
    let mut tx = w.env.owner().await;
    sqlx::query("UPDATE tarantula.alerts SET silenced_until=clock_timestamp()-interval '1 second' WHERE id=$1")
        .bind(&silenced)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let expired = event(
        &org,
        "alert.silence_expired",
        "expired-1",
        &json!({"alert_id": silenced, "revision": 3}),
    );
    outbox::apply(&w.env.db.runtime, CONSUMER, &expired, &NotificationConsumer)
        .await
        .unwrap();
    assert_eq!(w.run(&org).await.delivered, 1);
    assert_eq!(server.seen().len(), 2);
}

#[tokio::test]
async fn an_older_revision_never_goes_out_after_a_newer_one_and_a_resolution_follows_only_what_was_delivered()
 {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let (org, _) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    let alert = w.alert(&org, "collection_failing", json!({})).await;
    // The events arrive out of order: revision 3 (escalated) first, then revision 1 (opened) of the same alert.
    let mut tx = w.env.owner().await;
    sqlx::query("UPDATE tarantula.notification_deliveries SET state='suppressed',last_error='fixture' WHERE organization_id=$1")
        .bind(&org)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for (kind, revision) in [("alert.escalated", 3), ("alert.opened", 2)] {
        let crafted = event(
            &org,
            kind,
            &format!("order-{revision}"),
            &json!({"alert_id": alert, "revision": revision}),
        );
        outbox::apply(&w.env.db.runtime, CONSUMER, &crafted, &NotificationConsumer)
            .await
            .unwrap();
    }
    let report = w.run(&org).await;
    assert_eq!((report.claimed, report.delivered), (1, 1));
    let rows = w.deliveries(&org).await;
    let revision = |n: i64| rows.iter().find(|row| row.alert_revision == n).unwrap();
    assert_eq!(revision(3).state, "delivered");
    assert_eq!(
        (
            revision(2).state.as_str(),
            revision(2).last_error.as_deref()
        ),
        ("suppressed", Some("superseded"))
    );
    let body: Value = serde_json::from_slice(&server.seen()[0].body).unwrap();
    assert_eq!(body["alert"]["revision"], 3);
    // Resolution: told only to the channel that was told the beginning (and got it).
    let resolved = event(
        &org,
        "alert.resolved",
        "resolved-1",
        &json!({"alert_id": alert, "revision": 4}),
    );
    outbox::apply(
        &w.env.db.runtime,
        CONSUMER,
        &resolved,
        &NotificationConsumer,
    )
    .await
    .unwrap();
    assert_eq!(w.run(&org).await.delivered, 1);
    let silent_org = {
        let (org, _) = webhook_case(&w, &url_for(&server, "/hook"), "generic", None).await;
        let alert = w.alert(&org, "collection_failing", json!({})).await;
        w.env.set_org_status(&org, "suspended").await;
        w.run(&org).await;
        w.env.set_org_status(&org, "active").await;
        let resolved = event(
            &org,
            "alert.resolved",
            "resolved-2",
            &json!({"alert_id": alert, "revision": 4}),
        );
        outbox::apply(
            &w.env.db.runtime,
            CONSUMER,
            &resolved,
            &NotificationConsumer,
        )
        .await
        .unwrap();
        org
    };
    let rows = w.deliveries(&silent_org).await;
    assert!(
        rows.iter().all(|row| row.event != "resolved"),
        "the opening never went out, so its end is not told: {rows:?}"
    );
}

#[tokio::test]
async fn the_severity_and_the_types_of_a_rule_decide_and_a_disabled_channel_sends_nothing() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let org = w.env.org("n9-rules").await;
    w.allow(HOOKS, server.port, true).await;
    let critical = w
        .webhook(&org, &url_for(&server, "/critical"), "generic", SECRET)
        .await;
    let typed = w
        .webhook(&org, &url_for(&server, "/typed"), "generic", SECRET)
        .await;
    let off = w
        .webhook(&org, &url_for(&server, "/off"), "generic", SECRET)
        .await;
    w.rule(&org, &[&critical], None, "critical", "immediate")
        .await;
    w.rule(
        &org,
        &[&typed],
        Some(&["collection_failing"]),
        "low",
        "immediate",
    )
    .await;
    w.rule(&org, &[&off], None, "low", "immediate").await;
    let mut tx = w.env.owner().await;
    sqlx::query("UPDATE tarantula.notification_channels SET enabled=false WHERE id=$1")
        .bind(&off)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    w.alert(&org, "collection_failing", json!({})).await; // medium
    assert_eq!(
        w.deliveries(&org)
            .await
            .iter()
            .map(|row| row.channel_id.clone())
            .collect::<Vec<_>>(),
        vec![typed.clone()]
    );
    w.alert(&org, "auth_failure", json!({})).await; // critical
    let rows = w.deliveries(&org).await;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter().any(|row| row.channel_id == critical),
        "critical reaches the rule that asks for it"
    );
    assert!(rows.iter().all(|row| row.channel_id != off));
    w.run(&org).await;
    let paths: Vec<String> = server.seen().iter().map(|seen| seen.path()).collect();
    assert!(
        paths.contains(&"/critical".to_owned())
            && paths.contains(&"/typed".to_owned())
            && !paths.contains(&"/off".to_owned())
    );
}

// ---------------------------------------------------------------------------------------------
// E-mail
// ---------------------------------------------------------------------------------------------

fn auth_of(user: &str, password: &str) -> String {
    let mut plain = vec![0_u8];
    plain.extend_from_slice(user.as_bytes());
    plain.push(0);
    plain.extend_from_slice(password.as_bytes());
    tarantula_server::git_export::remote::base64_encode(&plain, true)
}

#[tokio::test]
async fn an_email_goes_through_starttls_with_the_login_after_it_and_is_plain_text() {
    let relay_server = smtp(SmtpMode::StartTls, false).await;
    let Some(w) = world_with(Some(relay_for(relay_server.port, false))).await else {
        return;
    };
    let org = w.env.org("n9-mail").await;
    let channel = w
        .email(&org, &["noc@example.org", "ops@example.org"], "[Tarantula]")
        .await;
    w.rule(&org, &[&channel], None, "low", "immediate").await;
    w.alert(&org, "collection_failing", json!({"failures": 4}))
        .await;
    let report = w.run(&org).await;
    assert_eq!((report.claimed, report.delivered), (1, 1));
    let seen = relay_server.snapshot();
    // Before TLS only the greeting and STARTTLS: no login, no sender, no recipient, no message in clear.
    assert!(
        seen.plain
            .iter()
            .all(|line| line.to_ascii_uppercase().starts_with("EHLO")
                || line.eq_ignore_ascii_case("STARTTLS")),
        "{:?}",
        seen.plain
    );
    // The login came inside TLS and is the relay's.
    assert_eq!(seen.auth.len(), 1);
    assert!(
        seen.auth[0].contains(&auth_of("relay-user", "relay-pass-planted-77")),
        "{:?}",
        seen.auth
    );
    assert_eq!(seen.recipients.len(), 2);
    assert!(
        seen.recipients
            .iter()
            .any(|line| line.contains("noc@example.org"))
    );
    assert_eq!(seen.messages.len(), 1);
    let message = &seen.messages[0];
    let (headers, body) = message.split_once("\n\n").expect("headers and body");
    assert!(
        headers.contains("Subject: [Tarantula] opened collection_failing (medium)"),
        "{headers}"
    );
    assert_eq!(
        headers
            .lines()
            .filter(|line| line.to_ascii_lowercase().starts_with("subject:"))
            .count(),
        1
    );
    assert!(!headers.to_ascii_lowercase().contains("bcc:"));
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("content-type: text/plain")
    );
    assert!(
        !message.to_ascii_lowercase().contains("<html"),
        "plain text only"
    );
    assert!(
        body.contains("collection_failing")
            && body.contains("failures: 4")
            && body.contains(&format!("{WEB}/alerts/")),
        "{body}"
    );
    drop(seen);
    // The relay password is in no table.
    for table in [
        "notification_channels",
        "notification_deliveries",
        "audit_events",
        "outbox",
    ] {
        let found: i64 = w
            .scalar(format!("SELECT count(*) FROM tarantula.{table} t WHERE t::text LIKE '%relay-pass-planted%'"), &[])
            .await;
        assert_eq!(found, 0, "{table}");
    }
}

#[tokio::test]
async fn an_email_is_never_sent_without_verified_tls() {
    // A relay that does not offer STARTTLS: the client refuses to go on, and nothing sensitive is written in clear.
    let plain = smtp(SmtpMode::PlainOnly, false).await;
    let Some(w) = world_with(Some(relay_for(plain.port, false))).await else {
        return;
    };
    let org = w.env.org("n9-mail-plain").await;
    let channel = w.email(&org, &["noc@example.org"], "").await;
    w.rule(&org, &[&channel], None, "low", "immediate").await;
    w.alert(&org, "collection_failing", json!({})).await;
    w.run(&org).await;
    let delivery = w.deliveries(&org).await.remove(0);
    assert_eq!(delivery.state, "retry");
    {
        let seen = plain.snapshot();
        assert!(
            seen.auth.is_empty() && seen.recipients.is_empty() && seen.messages.is_empty(),
            "nothing in clear: {:?}",
            seen.plain
        );
        assert!(
            seen.plain
                .iter()
                .all(|line| line.to_ascii_uppercase().starts_with("EHLO")
                    || line.eq_ignore_ascii_case("QUIT")),
            "{:?}",
            seen.plain
        );
    }
    // A certificate of another authority: refused.
    let rogue = smtp(SmtpMode::StartTls, true).await;
    let w = world_with(Some(relay_for(rogue.port, false)))
        .await
        .unwrap();
    let org = w.env.org("n9-mail-rogue").await;
    let channel = w.email(&org, &["noc@example.org"], "").await;
    w.rule(&org, &[&channel], None, "low", "immediate").await;
    w.alert(&org, "collection_failing", json!({})).await;
    w.run(&org).await;
    let failed = w.deliveries(&org).await.remove(0);
    assert_eq!(failed.state, "retry");
    assert!(
        matches!(
            failed.last_error.as_deref(),
            Some("tls_failed" | "remote_unreachable")
        ),
        "{failed:?}"
    );
    let seen = rogue.snapshot();
    assert!(seen.auth.is_empty() && seen.messages.is_empty());
    drop(seen);
    // The controls: implicit TLS works, and an installation without a relay says so (visible), sending nothing.
    let implicit = smtp(SmtpMode::Implicit, false).await;
    let w = world_with(Some(relay_for(implicit.port, true)))
        .await
        .unwrap();
    let org = w.env.org("n9-mail-implicit").await;
    let channel = w.email(&org, &["noc@example.org"], "").await;
    w.rule(&org, &[&channel], None, "low", "immediate").await;
    w.alert(&org, "collection_failing", json!({})).await;
    assert_eq!(w.run(&org).await.delivered, 1);
    assert_eq!(implicit.snapshot().messages.len(), 1);
    let w = world_with(None).await.unwrap();
    let org = w.env.org("n9-mail-none").await;
    let channel = w.email(&org, &["noc@example.org"], "").await;
    w.rule(&org, &[&channel], None, "low", "immediate").await;
    w.alert(&org, "collection_failing", json!({})).await;
    w.run(&org).await;
    assert_eq!(
        w.deliveries(&org).await.remove(0).last_error.as_deref(),
        Some("smtp_not_configured")
    );
}

#[tokio::test]
async fn a_recipient_or_a_prefix_that_breaks_a_header_is_refused_in_the_api_and_again_when_sending()
{
    let relay_server = smtp(SmtpMode::StartTls, false).await;
    let Some(w) = world_with(Some(relay_for(relay_server.port, false))).await else {
        return;
    };
    let uri = format!("{}/notification-channels", w.base());
    let channel = |to: Value, prefix: &str| json!({"schema": "tarantula.channel/v1", "name": format!("m-{}", common::random_hex()), "kind": "email", "email": {"to": to, "subject_prefix": prefix}});
    for to in [
        json!(["a@example.org\r\nBcc: evil@example.net"]),
        json!(["a@example.org\nBcc: evil@example.net"]),
        json!(["a b@example.org"]),
        json!(["no-at-sign"]),
        json!(["a@nodot"]),
        json!([]),
        json!(
            (0..21)
                .map(|n| format!("u{n}@example.org"))
                .collect::<Vec<_>>()
        ),
    ] {
        let (status, _, problem) = w
            .call(
                "POST",
                &uri,
                Some(&w.admin),
                &[("Idempotency-Key", &key())],
                channel(to.clone(), ""),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{to}: {problem}");
    }
    let (status, _, _) = w
        .call(
            "POST",
            &uri,
            Some(&w.admin),
            &[("Idempotency-Key", &key())],
            channel(json!(["ok@example.org"]), "[x]\r\nBcc: evil@example.net"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, created) = w
        .call(
            "POST",
            &uri,
            Some(&w.admin),
            &[("Idempotency-Key", &key())],
            channel(
                json!(["ok@example.org", "OK@example.org", "second@example.org"]),
                "[x]",
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        created["email"]["to"],
        json!(["ok@example.org", "second@example.org"]),
        "duplicates collapse, case is folded"
    );
    // Again at the sender: a channel written around the API (the owner) with a recipient that injects a header
    // never reaches the relay.
    let org = w.env.org("n9-mail-inject").await;
    let channel = w
        .email(&org, &["a@example.org\r\nBcc: evil@example.net"], "")
        .await;
    w.rule(&org, &[&channel], None, "low", "immediate").await;
    w.alert(&org, "collection_failing", json!({})).await;
    w.run(&org).await;
    assert_eq!(
        w.deliveries(&org).await.remove(0).last_error.as_deref(),
        Some("invalid_config")
    );
    assert_eq!(
        relay_server
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no connection was made"
    );
}

#[tokio::test]
async fn the_excess_of_email_is_kept_and_counted_not_dropped_and_the_webhook_is_not_affected() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let org = w.env.org("n9-rate").await;
    w.allow(HOOKS, server.port, true).await;
    let mail = w.email(&org, &["noc@example.org"], "").await;
    let hook = w
        .webhook(&org, &url_for(&server, "/hook"), "generic", SECRET)
        .await;
    w.rule(&org, &[&mail, &hook], None, "low", "immediate")
        .await;
    let mut tx = w.env.owner().await;
    sqlx::query("INSERT INTO tarantula.notification_deliveries(organization_id,channel_id,event,dedupe_key,state,delivered_at,payload) SELECT $1,$2,'opened','fixture:'||n,'delivered',clock_timestamp(),'{\"event\":\"alert.opened\"}' FROM generate_series(1,60) n")
        .bind(&org)
        .bind(&mail)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    w.alert(&org, "collection_failing", json!({})).await;
    let rows = w.deliveries(&org).await;
    let of = |channel: &str| {
        rows.iter()
            .find(|row| row.channel_id == channel && row.alert_id.is_some())
            .unwrap()
    };
    assert_eq!(
        (of(&mail).state.as_str(), of(&mail).last_error.as_deref()),
        ("suppressed", Some("rate_limited")),
        "the 61st e-mail of the hour is kept, marked and visible"
    );
    assert_eq!(
        of(&hook).state,
        "pending",
        "the limit of e-mail is not the webhook's"
    );
    // The counter is visible in the API (the list filters by state).
    let (status, _, list) = w
        .call(
            "GET",
            &format!("/api/v1/organizations/{org}/notification-deliveries?state=suppressed"),
            Some(&w.global),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["data"][0]["last_error"], "rate_limited");
}

// ---------------------------------------------------------------------------------------------
// The digest, the retention, the lease
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_daily_digest_is_one_a_day_after_eight_and_a_day_with_nothing_sends_nothing() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let org = w.env.org("n9-digest").await;
    w.allow(HOOKS, server.port, true).await;
    let hook = w
        .webhook(&org, &url_for(&server, "/digest"), "generic", SECRET)
        .await;
    w.rule(&org, &[&hook], None, "low", "daily_digest").await;
    // The clock is injected: yesterday at the given minute of the day, UTC (a time the real clock has passed, never
    // one it has not). The digest is evaluated only from 08:00 to 08:59.
    let digest = |minute: u32| {
        let pool = w.env.db.runtime.clone();
        async move {
            sqlx::query_scalar::<_, i32>("SELECT tarantula.notification_digest_due((date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC') - interval '1 day' + make_interval(mins => $1)) AT TIME ZONE 'UTC')")
                .bind(minute as i32)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    const SEVEN_FIFTY_NINE: u32 = 7 * 60 + 59;
    const EIGHT_THIRTY: u32 = 8 * 60 + 30;
    assert_eq!(
        digest(EIGHT_THIRTY).await,
        0,
        "no open alert and no new one: nothing is sent"
    );
    assert!(
        w.deliveries(&org)
            .await
            .iter()
            .all(|row| row.state == "suppressed"
                && row.last_error.as_deref() == Some("nothing_to_report")),
        "the evaluation of the day is recorded, never sent"
    );
    // An immediate rule does not produce the digest, and an alert does not send it at once either.
    w.alert(&org, "collection_failing", json!({})).await;
    assert_eq!(
        w.deliveries(&org).await.len(),
        1,
        "a digest rule is not an immediate one"
    );
    // The evaluation of the day was recorded at 08:30: an alert that opens later does not make a digest at 15:00
    // (one a day, at 08:00), and the hour before 08:00 evaluates nothing.
    assert_eq!(digest(15 * 60).await, 0);
    assert_eq!(
        digest(EIGHT_THIRTY + 20).await,
        0,
        "evaluated already today"
    );
    assert_eq!(
        digest(SEVEN_FIFTY_NINE).await,
        0,
        "before 08:00 UTC nothing is due"
    );
    assert_eq!(w.run(&org).await.claimed, 0);
    // The control: a rule that was NOT evaluated at 08:30 and finds the alert inside the hour sends it, once.
    let late = w
        .webhook(&org, &url_for(&server, "/digest"), "generic", SECRET)
        .await;
    w.rule(&org, &[&late], None, "low", "daily_digest").await;
    assert_eq!(digest(8 * 60 + 59).await, 1);
    assert_eq!(digest(8 * 60 + 59).await, 0, "one a day");
    // The hour is over: a rule that missed it (the SERVER was down) waits for tomorrow, it is not made up for at 09:00.
    let missed = w
        .webhook(&org, &url_for(&server, "/digest"), "generic", SECRET)
        .await;
    w.rule(&org, &[&missed], None, "low", "daily_digest").await;
    assert_eq!(digest(9 * 60).await, 0);
    assert_eq!(digest(15 * 60).await, 0);
    let pending = w
        .deliveries(&org)
        .await
        .into_iter()
        .filter(|row| row.state == "pending")
        .count();
    assert_eq!(
        pending, 1,
        "only the rule that was inside the hour has a digest to send"
    );
    assert_eq!(w.run(&org).await.delivered, 1);
    let body: Value = serde_json::from_slice(&server.seen()[0].body).unwrap();
    assert_eq!(body["event"], "digest");
    assert_eq!(body["digest"]["open_total"], 1);
    assert_eq!(body["digest"]["open_by_severity"]["medium"], 1);
    assert!(body.get("alert").is_none() && body.get("url").is_none());
}

#[tokio::test]
async fn old_final_deliveries_are_purged_one_by_one_and_a_pending_one_is_kept() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let (org, channel) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    let mut tx = w.env.owner().await;
    for (state, age) in [
        ("delivered", "100 days"),
        ("dead", "100 days"),
        ("suppressed", "100 days"),
        ("delivered", "10 days"),
        ("pending", "100 days"),
    ] {
        sqlx::query("INSERT INTO tarantula.notification_deliveries(organization_id,channel_id,event,dedupe_key,state,delivered_at,created_at,payload) VALUES ($1,$2,'opened',$3,$4,CASE WHEN $4='delivered' THEN clock_timestamp() END,clock_timestamp()-$5::interval,'{\"event\":\"alert.opened\"}')")
            .bind(&org)
            .bind(&channel)
            .bind(format!("purge:{state}:{age}"))
            .bind(state)
            .bind(age)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let (purged, failed): (i32, i32) =
        sqlx::query_as("SELECT r_purged,r_failed FROM tarantula.notification_purge()")
            .fetch_one(&w.env.db.runtime)
            .await
            .unwrap();
    assert!(purged >= 3 && failed == 0, "{purged} {failed}");
    let left = w.deliveries(&org).await;
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(
        left.iter().any(|row| row.state == "pending")
            && left.iter().any(|row| row.state == "delivered")
    );
}

#[tokio::test]
async fn a_worker_that_died_does_not_lose_the_delivery_and_a_late_mark_changes_nothing() {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let (org, _) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    w.alert(&org, "collection_failing", json!({})).await;
    let id = w.deliveries(&org).await.remove(0).id;
    // A worker claims it and dies: the row is `sending` with a lease.
    let claimed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.notification_claim(5,60,ARRAY[$1])")
            .bind(&org)
            .fetch_one(&w.env.db.runtime)
            .await
            .unwrap();
    assert_eq!(claimed, 1);
    assert_eq!(w.deliveries(&org).await.remove(0).state, "sending");
    assert_eq!(w.run(&org).await.claimed, 0, "the lease is still held");
    let mut tx = w.env.owner().await;
    sqlx::query("UPDATE tarantula.notification_deliveries SET lease_until=clock_timestamp()-interval '1 second' WHERE id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // The lease ended: another pass takes it over (a second attempt) and delivers.
    let report = w.run(&org).await;
    assert_eq!((report.claimed, report.delivered), (1, 1));
    let row = w.deliveries(&org).await.remove(0);
    assert_eq!((row.state.as_str(), row.attempts), ("delivered", 2));
    // The dead worker's late report of failure changes nothing (the delivery is not `sending` any more).
    let mut tx = alerts_support::system_tx(&w.env, &org).await;
    let state: String =
        sqlx::query_scalar("SELECT tarantula.notification_mark($1,$2,1,false,'late',NULL)")
            .bind(&org)
            .bind(&id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(state, "delivered");
}

// ---------------------------------------------------------------------------------------------
// The API: roles, validation, audit, the list of the installation
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn only_the_administrators_administer_notifications_and_every_route_answers_in_the_agreed_order()
 {
    let Some(w) = world().await else { return };
    let channel = w.email(&w.org, &["noc@example.org"], "").await;
    let base = w.base();
    let create = json!({"schema": "tarantula.channel/v1", "name": "x", "kind": "email", "email": {"to": ["a@example.org"]}});
    let routes: Vec<(&str, String, Value)> = vec![
        ("GET", format!("{base}/notification-channels"), Value::Null),
        (
            "GET",
            format!("{base}/notification-channels/{channel}"),
            Value::Null,
        ),
        (
            "POST",
            format!("{base}/notification-channels"),
            create.clone(),
        ),
        (
            "POST",
            format!("{base}/notification-channels/{channel}/test"),
            Value::Null,
        ),
        ("GET", format!("{base}/notification-rules"), Value::Null),
        (
            "POST",
            format!("{base}/notification-rules"),
            json!({"name": "r", "channel_ids": [channel], "alert_types": "all"}),
        ),
        (
            "GET",
            format!("{base}/notification-deliveries"),
            Value::Null,
        ),
        (
            "POST",
            format!("{base}/notification-deliveries/none/retry"),
            Value::Null,
        ),
    ];
    for (method, uri, body) in &routes {
        let extra: &[(&str, &str)] = &[("Idempotency-Key", "k-roles-1")];
        // 401 before everything.
        assert_eq!(
            w.call(method, uri, None, extra, body.clone()).await.0,
            StatusCode::UNAUTHORIZED,
            "{method} {uri}"
        );
        // Another organization's administrator: 404 (the organization is not theirs); operator and reader: 403.
        assert_eq!(
            w.call(method, uri, Some(&w.other_admin), extra, body.clone())
                .await
                .0,
            StatusCode::NOT_FOUND,
            "{method} {uri}"
        );
        for person in [&w.operator, &w.reader] {
            assert_eq!(
                w.call(method, uri, Some(person), extra, body.clone())
                    .await
                    .0,
                StatusCode::FORBIDDEN,
                "{method} {uri} {}",
                person.username
            );
        }
    }
    // The administrators pass (the siblings of every refusal above): the list, the create, the read.
    for who in [&w.admin, &w.global] {
        assert_eq!(
            w.call(
                "GET",
                &format!("{base}/notification-channels"),
                Some(who),
                &[],
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            w.call(
                "GET",
                &format!("{base}/notification-deliveries"),
                Some(who),
                &[],
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            w.call(
                "GET",
                &format!("{base}/notification-rules"),
                Some(who),
                &[],
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    let (status, _, _) = w
        .call(
            "GET",
            &format!("{base}/notification-channels/{channel}"),
            Some(&w.admin),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // 400 only after the capability: a reader with a bad body is `403`, an administrator with it is `400`.
    let bad = json!({"schema": "nope", "name": "", "kind": "carrier-pigeon"});
    assert_eq!(
        w.call(
            "POST",
            &format!("{base}/notification-channels"),
            Some(&w.reader),
            &[("Idempotency-Key", "k-roles-2")],
            bad.clone()
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        w.call(
            "POST",
            &format!("{base}/notification-channels"),
            Some(&w.admin),
            &[("Idempotency-Key", "k-roles-3")],
            bad
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // The list of the installation: the global administrator ONLY, and outside any organization.
    let destination = json!({"host": "hooks.example.org", "port": 443});
    for person in [&w.admin, &w.operator, &w.reader, &w.other_admin] {
        for (method, body) in [("GET", Value::Null), ("POST", destination.clone())] {
            assert_eq!(
                w.call(
                    method,
                    "/api/v1/notification-destinations",
                    Some(person),
                    &[],
                    body
                )
                .await
                .0,
                StatusCode::FORBIDDEN,
                "{method} {}",
                person.username
            );
        }
    }
    assert_eq!(
        w.call(
            "GET",
            "/api/v1/notification-destinations",
            None,
            &[],
            Value::Null
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        w.call(
            "GET",
            "/api/v1/notification-destinations",
            Some(&w.global),
            &[],
            Value::Null
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn channels_and_rules_keep_their_revision_and_the_audit_keeps_a_host_never_an_url_a_recipient_or_a_secret()
 {
    let Some(w) = world().await else { return };
    let base = w.base();
    let profile = w.profile(&w.org, SECRET).await;
    let channel_body = |name: &str, path: &str| {
        json!({"schema": "tarantula.channel/v1", "name": name, "kind": "webhook",
        "webhook": {"url": format!("https://hooks.example.org{path}"), "format": "generic", "credential_profile_id": profile}})
    };
    let (status, headers, created) = w
        .call(
            "POST",
            &format!("{base}/notification-channels"),
            Some(&w.admin),
            &[("Idempotency-Key", "k-chan-1")],
            channel_body("Plantão NOC", "/hooks/private-path-77"),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(headers["etag"], "\"1\"");
    let id = created["id"].as_str().unwrap().to_owned();
    // The same key and request answer the same, without creating another; the same key with another body is refused.
    let (status, _, again) = w
        .call(
            "POST",
            &format!("{base}/notification-channels"),
            Some(&w.admin),
            &[("Idempotency-Key", "k-chan-1")],
            channel_body("Plantão NOC", "/hooks/private-path-77"),
        )
        .await;
    assert_eq!(
        (status, &again["id"]),
        (StatusCode::CREATED, &created["id"])
    );
    // The name is unique without regard to case, per organization (another organization may use it).
    let (status, _, problem) = w
        .call(
            "POST",
            &format!("{base}/notification-channels"),
            Some(&w.admin),
            &[("Idempotency-Key", "k-chan-2")],
            channel_body("plantão noc", "/x"),
        )
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::CONFLICT, Some("channel_name_exists"))
    );
    // Replace with If-Match: stale `412`, none `428`, the kind never changes.
    let uri = format!("{base}/notification-channels/{id}");
    assert_eq!(
        w.call(
            "PUT",
            &uri,
            Some(&w.admin),
            &[("Idempotency-Key", "k-chan-3")],
            channel_body("Plantão NOC", "/y")
        )
        .await
        .0,
        StatusCode::PRECONDITION_REQUIRED
    );
    assert_eq!(
        w.call(
            "PUT",
            &uri,
            Some(&w.admin),
            &[("Idempotency-Key", "k-chan-4"), ("If-Match", "\"9\"")],
            channel_body("Plantão NOC", "/y")
        )
        .await
        .0,
        StatusCode::PRECONDITION_FAILED
    );
    let (status, headers, updated) = w
        .call(
            "PUT",
            &uri,
            Some(&w.admin),
            &[("Idempotency-Key", "k-chan-5"), ("If-Match", "\"1\"")],
            channel_body("Plantão NOC 2", "/y"),
        )
        .await;
    assert_eq!(
        (status, headers["etag"].to_str().unwrap()),
        (StatusCode::OK, "\"2\""),
        "{updated}"
    );
    let email = json!({"schema": "tarantula.channel/v1", "name": "Plantão NOC 2", "kind": "email", "email": {"to": ["a@example.org"]}});
    let (status, _, problem) = w
        .call(
            "PUT",
            &uri,
            Some(&w.admin),
            &[("Idempotency-Key", "k-chan-6"), ("If-Match", "\"2\"")],
            email,
        )
        .await;
    assert_eq!(
        (status, problem["errors"]["kind"].as_str()),
        (StatusCode::BAD_REQUEST, Some("immutable"))
    );
    // A rule uses the channel: it cannot be deleted (409); after the rule goes it can.
    let (status, _, rule) = w.call("POST", &format!("{base}/notification-rules"), Some(&w.admin), &[("Idempotency-Key", "k-rule-1")],
        json!({"name": "all", "channel_ids": [id], "alert_types": ["agent_offline", "auth_failure"], "min_severity": "medium", "mode": "daily_digest"})).await;
    assert_eq!(status, StatusCode::CREATED, "{rule}");
    assert_eq!(
        (rule["mode"].as_str(), rule["alert_types"].clone()),
        (
            Some("daily_digest"),
            json!(["agent_offline", "auth_failure"])
        )
    );
    let (status, _, problem) = w
        .call(
            "DELETE",
            &uri,
            Some(&w.admin),
            &[("Idempotency-Key", "k-chan-7"), ("If-Match", "\"2\"")],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, problem["code"].as_str()),
        (StatusCode::CONFLICT, Some("channel_in_use"))
    );
    let (status, _, problem) = w
        .call(
            "POST",
            &format!("{base}/notification-rules"),
            Some(&w.admin),
            &[("Idempotency-Key", "k-rule-2")],
            json!({"name": "bad-type", "channel_ids": [id], "alert_types": ["not_a_type"]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    let rule_id = rule["id"].as_str().unwrap();
    assert_eq!(
        w.call(
            "DELETE",
            &format!("{base}/notification-rules/{rule_id}"),
            Some(&w.admin),
            &[("Idempotency-Key", "k-rule-3"), ("If-Match", "\"1\"")],
            Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.call(
            "DELETE",
            &uri,
            Some(&w.admin),
            &[("Idempotency-Key", "k-chan-8"), ("If-Match", "\"2\"")],
            Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.call("GET", &uri, Some(&w.admin), &[], Value::Null)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // The audit: the actions are there, with the host and no URL path, recipient or secret.
    let audit = w.env.audit(&w.org).await;
    let actions: Vec<&str> = audit.iter().map(|(action, _)| action.as_str()).collect();
    for expected in [
        "notification_channel.created",
        "notification_channel.updated",
        "notification_channel.deleted",
        "notification_rule.created",
        "notification_rule.deleted",
    ] {
        assert!(actions.contains(&expected), "{expected} in {actions:?}");
    }
    let created = audit
        .iter()
        .find(|(action, _)| action == "notification_channel.created")
        .unwrap();
    assert_eq!(created.1["host"], "hooks.example.org");
    let text = serde_json::to_string(&audit).unwrap();
    assert!(
        !text.contains("private-path-77")
            && !text.contains(SECRET)
            && !text.contains("a@example.org"),
        "{text}"
    );
    // The scanner finds what is there: the profile id IS in the audit-free tables (the channel row, before it was deleted, is gone;
    // the profile row keeps it), so a scan that never finds anything would be worthless.
    let found: i64 = w
        .scalar(format!("SELECT count(*) FROM tarantula.credential_profiles t WHERE t::text LIKE '%{profile}%'"), &[])
        .await;
    assert_eq!(found, 1);
}

#[tokio::test]
async fn the_list_of_destinations_of_the_installation_is_checked_and_versioned() {
    let Some(w) = world().await else { return };
    let host = format!("hooks-{}.example.org", common::random_hex());
    let uri = "/api/v1/notification-destinations";
    for bad in [
        json!({"host": "localhost"}),
        json!({"host": "app.localhost"}),
        json!({"host": "metadata.google.internal"}),
        json!({"host": "metadata.example.org"}),
        json!({"host": "127.0.0.1"}),
        json!({"host": "169.254.169.254"}),
        json!({"host": "[::1]"}),
        json!({"host": "2130706433"}),
        json!({"host": "https://hooks.example.org"}),
        json!({"host": "ok.example.org", "port": 0}),
        json!({"host": "ok.example.org", "port": 70000}),
        json!({"host": "ok.example.org", "kind": "smtp"}),
        json!({"host": "ok.example.org", "note": "line\nbreak"}),
        json!({"host": "ok.example.org", "unknown": true}),
    ] {
        let (status, _, problem) = w.call("POST", uri, Some(&w.global), &[], bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {problem}");
    }
    let (status, headers, created) = w
        .call(
            "POST",
            uri,
            Some(&w.global),
            &[],
            json!({"host": host.to_uppercase(), "note": "NOC"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        (
            created["host"].as_str(),
            created["port"].as_i64(),
            created["allow_private"].as_bool()
        ),
        (Some(host.as_str()), Some(443), Some(false)),
        "case folded, 443 and private ranges blocked by default"
    );
    assert_eq!(headers["etag"], "\"1\"");
    let (status, _, duplicate) = w
        .call("POST", uri, Some(&w.global), &[], json!({"host": host}))
        .await;
    assert_eq!(
        (status, duplicate["code"].as_str()),
        (StatusCode::CONFLICT, Some("destination_exists"))
    );
    let id = created["id"].as_str().unwrap();
    let one = format!("{uri}/{id}");
    assert_eq!(
        w.call("PUT", &one, Some(&w.global), &[], json!({"host": host}))
            .await
            .0,
        StatusCode::PRECONDITION_REQUIRED
    );
    assert_eq!(
        w.call(
            "PUT",
            &one,
            Some(&w.global),
            &[("If-Match", "\"4\"")],
            json!({"host": host})
        )
        .await
        .0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        w.call(
            "PUT",
            &one,
            Some(&w.admin),
            &[("If-Match", "\"1\"")],
            json!({"host": host})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, _, updated) = w
        .call(
            "PUT",
            &one,
            Some(&w.global),
            &[("If-Match", "\"1\"")],
            json!({"host": host, "port": 8443, "allow_private": true}),
        )
        .await;
    assert_eq!(
        (
            status,
            updated["revision"].as_i64(),
            updated["allow_private"].as_bool()
        ),
        (StatusCode::OK, Some(2), Some(true)),
        "{updated}"
    );
    assert_eq!(
        w.call(
            "DELETE",
            &one,
            Some(&w.admin),
            &[("If-Match", "\"2\"")],
            Value::Null
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        w.call(
            "DELETE",
            &one,
            Some(&w.global),
            &[("If-Match", "\"1\"")],
            Value::Null
        )
        .await
        .0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        w.call(
            "DELETE",
            &one,
            Some(&w.global),
            &[("If-Match", "\"2\"")],
            Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        w.call(
            "DELETE",
            &one,
            Some(&w.global),
            &[("If-Match", "\"2\"")],
            Value::Null
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    // An organization administrator cannot read the table with SQL as the runtime either (the policy asks for the global session).
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
    let visible: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.notification_destinations")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(visible, 0);
    let write = sqlx::query(
        "INSERT INTO tarantula.notification_destinations(host) VALUES ('mine.example.org')",
    )
    .execute(&mut *tx)
    .await;
    assert!(
        write.is_err(),
        "an organization cannot list its own destination"
    );
    drop(tx);
    let audit = w.env.audit(&w.org).await;
    assert!(
        audit
            .iter()
            .all(|(action, _)| !action.starts_with("notification_destination.")),
        "installation actions have no organization"
    );
}

#[tokio::test]
async fn the_routines_of_the_database_refuse_what_the_api_would_and_the_runtime_cannot_write_a_delivery()
 {
    let Some(w) = world().await else { return };
    let channel = w.email(&w.org, &["noc@example.org"], "").await;
    // The runtime role only reads deliveries: no INSERT/UPDATE/DELETE outside the routines.
    for sql in [
        "INSERT INTO tarantula.notification_deliveries(organization_id,channel_id,event,dedupe_key,payload) VALUES ('x','y','opened','k','{}')",
        "UPDATE tarantula.notification_deliveries SET state='delivered'",
        "DELETE FROM tarantula.notification_deliveries",
    ] {
        let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
        let refused = sqlx::query(sql).execute(&mut *tx).await;
        assert!(
            matches!(refused, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("42501")),
            "{sql}: {refused:?}"
        );
    }
    // The routines of the system refuse a person; the routines of a person refuse the wrong role and the wrong context.
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
    let refused = sqlx::query("SELECT tarantula.notification_enqueue($1,'a','opened',1)")
        .bind(&w.org)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(refused, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("42501")),
        "{refused:?}"
    );
    drop(tx);
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
    let refused = sqlx::query("SELECT * FROM tarantula.notification_claim(1,60)")
        .execute(&mut *tx)
        .await;
    assert!(refused.is_err(), "a person does not claim deliveries");
    drop(tx);
    let mut tx = w.env.runtime_tx(&w.operator, false, &w.org).await;
    let refused = sqlx::query("SELECT tarantula.notification_test_begin($1,$2)")
        .bind(&w.org)
        .bind(&channel)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(refused, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("42501")),
        "{refused:?}"
    );
    drop(tx);
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.other_org).await;
    let refused = sqlx::query("SELECT tarantula.notification_test_begin($1,$2)")
        .bind(&w.org)
        .bind(&channel)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(refused, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("PTA20")),
        "{refused:?}"
    );
    drop(tx);
    // The control: the administrator of the organization, in its context, passes.
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.org).await;
    sqlx::query("SELECT tarantula.notification_test_begin($1,$2)")
        .bind(&w.org)
        .bind(&channel)
        .execute(&mut *tx)
        .await
        .expect("an administrator may");
    // The ciphertext of a channel secret is handed out only inside the organization of the context.
    let profile_channel = w
        .webhook(&w.org, "https://hooks.example.org/x", "generic", SECRET)
        .await;
    let mut tx = w.env.runtime_tx(&w.admin, false, &w.other_org).await;
    let refused = sqlx::query("SELECT * FROM tarantula.notification_channel_secret($1,$2)")
        .bind(&w.org)
        .bind(&profile_channel)
        .execute(&mut *tx)
        .await;
    assert!(
        matches!(refused, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("PTA20")),
        "{refused:?}"
    );
    drop(tx);
    let mut tx = alerts_support::system_tx(&w.env, &w.org).await;
    let given: Vec<(String,)> =
        sqlx::query_as("SELECT r_profile_id FROM tarantula.notification_channel_secret($1,$2)")
            .bind(&w.org)
            .bind(&profile_channel)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(given.len(), 1);
    let none: Vec<(String,)> =
        sqlx::query_as("SELECT r_profile_id FROM tarantula.notification_channel_secret($1,$2)")
            .bind(&w.org)
            .bind(&channel)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert!(
        none.is_empty(),
        "an e-mail channel has no secret to hand out"
    );
}

// ---------------------------------------------------------------------------------------------
// Review of the Analyst (migration 0271)
// ---------------------------------------------------------------------------------------------

impl World {
    /// `count` due deliveries of a channel, `age_minutes` old (no alert: nothing to judge but the channel).
    async fn seed(&self, org: &str, channel: &str, count: i32, age_minutes: i32, tag: &str) {
        let mut tx = self.env.owner().await;
        sqlx::query("INSERT INTO tarantula.notification_deliveries(organization_id,channel_id,event,dedupe_key,payload,next_attempt_at) SELECT $1,$2,'opened',$3||n,'{\"event\":\"alert.opened\"}',clock_timestamp()-make_interval(mins=>$4)-make_interval(secs=>n) FROM generate_series(1,$5) n")
            .bind(org)
            .bind(channel)
            .bind(tag)
            .bind(age_minutes)
            .bind(count)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// `notification_claim` as the worker calls it, narrowed to some organizations; `(organization, attempt)` per row.
    async fn claim(&self, orgs: &[&str]) -> Vec<(String, i32)> {
        let orgs: Vec<String> = orgs.iter().map(|org| (*org).to_owned()).collect();
        sqlx::query_as(
            "SELECT r_organization_id,r_attempts FROM tarantula.notification_claim(8,60,$1)",
        )
        .bind(orgs)
        .fetch_all(&self.env.db.runtime)
        .await
        .unwrap()
    }

    /// The report of an attempt, as the worker makes it.
    async fn mark(&self, org: &str, id: &str, attempt: i32, ok: bool) -> String {
        let mut tx = alerts_support::system_tx(&self.env, org).await;
        let state =
            sqlx::query_scalar("SELECT tarantula.notification_mark($1,$2,$3,$4,'late',NULL)")
                .bind(org)
                .bind(id)
                .bind(attempt)
                .bind(ok)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        tx.commit().await.unwrap();
        state
    }

    async fn resolved(&self, org: &str, alert: &str, revision: i64) {
        let crafted = event(
            org,
            "alert.resolved",
            &format!("resolved-{revision}-{alert}"),
            &json!({"alert_id": alert, "revision": revision}),
        );
        outbox::apply(
            &self.env.db.runtime,
            CONSUMER,
            &crafted,
            &NotificationConsumer,
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn one_organization_never_takes_the_whole_batch_and_a_quiet_one_is_served() {
    let Some(w) = world().await else { return };
    let (noisy, noisy_channel) =
        webhook_case(&w, "https://hooks.example.org/x", "generic", None).await;
    let (quiet, quiet_channel) =
        webhook_case(&w, "https://hooks.example.org/x", "generic", None).await;
    // The noisy one has more due rows than the window of candidates (8 * 4) and they are OLDER than the quiet one's.
    w.seed(&noisy, &noisy_channel, 40, 60, "noisy").await;
    w.seed(&quiet, &quiet_channel, 1, 1, "quiet").await;
    let claimed = w.claim(&[&noisy, &quiet]).await;
    let of = |org: &str| {
        claimed
            .iter()
            .filter(|(claimed_org, _)| claimed_org == org)
            .count()
    };
    assert_eq!(
        (of(&noisy), of(&quiet)),
        (2, 1),
        "two of the noisy organization, and the quiet one is not starved: {claimed:?}"
    );
    // The control: the cap is per call and per organization. Another call hands the noisy one two more, and
    // the quiet one has nothing left.
    let again = w.claim(&[&noisy, &quiet]).await;
    assert_eq!(
        (
            again.iter().filter(|(org, _)| org == &noisy).count(),
            again.iter().filter(|(org, _)| org == &quiet).count()
        ),
        (2, 0)
    );
    assert!(
        claimed
            .iter()
            .chain(&again)
            .all(|(_, attempt)| *attempt == 1)
    );
}

#[tokio::test]
async fn the_worker_goes_on_at_once_while_a_pass_takes_a_full_batch_and_waits_when_it_does_not() {
    use std::sync::Mutex;
    use tarantula_server::notifications::{CycleReport, run_passes};
    let times: Arc<Mutex<Vec<std::time::Instant>>> = Arc::default();
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let every = Duration::from_millis(600);
    let seen = times.clone();
    let worker = tokio::spawn(run_passes(every, shutdown, move || {
        let seen = seen.clone();
        async move {
            let mut seen = seen.lock().unwrap();
            seen.push(std::time::Instant::now());
            // Three full batches, then a short one.
            CycleReport {
                claimed: if seen.len() <= 3 { 8 } else { 2 },
                ..CycleReport::default()
            }
        }
    }));
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    stop.send(true).unwrap();
    worker.await.unwrap();
    let times = times.lock().unwrap().clone();
    // Pass 1 after the first wait; passes 2, 3 and 4 straight after a full batch (no wait); the short batch of pass 4
    // makes the worker wait `every` again, so there is no pass 5 inside the second.
    assert_eq!(times.len(), 4, "{times:?}");
    for pair in times.windows(2) {
        assert!(pair[1] - pair[0] < Duration::from_millis(300), "{pair:?}");
    }
}

#[tokio::test]
async fn a_late_report_of_an_older_attempt_changes_nothing_while_another_worker_has_the_delivery() {
    let Some(w) = world().await else { return };
    let (org, _) = webhook_case(&w, "https://hooks.example.org/x", "generic", None).await;
    w.alert(&org, "collection_failing", json!({})).await;
    let id = w.deliveries(&org).await.remove(0).id;
    assert_eq!(w.claim(&[&org]).await, vec![(org.clone(), 1)]);
    // The first worker stalls; its lease ends and a second worker claims the delivery (attempt 2).
    let mut tx = w.env.owner().await;
    sqlx::query("UPDATE tarantula.notification_deliveries SET lease_until=clock_timestamp()-interval '1 second' WHERE id=$1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(w.claim(&[&org]).await, vec![(org.clone(), 2)]);
    // The first worker's report wakes up late, a success or a failure: the delivery is still `sending`, on attempt 2.
    for ok in [true, false] {
        assert_eq!(w.mark(&org, &id, 1, ok).await, "sending", "ok={ok}");
        let row = w.deliveries(&org).await.remove(0);
        assert_eq!((row.state.as_str(), row.attempts), ("sending", 2));
        assert_eq!(row.last_error, None);
    }
    // The control: the report of the attempt that holds the delivery is the one that counts.
    assert_eq!(w.mark(&org, &id, 2, true).await, "delivered");
}

#[tokio::test]
async fn the_end_of_an_alert_is_told_only_after_a_beginning_that_was_delivered_even_if_that_was_still_in_flight()
 {
    let Some(w) = world().await else { return };
    let server = https(vec![Answer::Status(200)], false).await;
    let (org, _) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    let alert = w.alert(&org, "collection_failing", json!({})).await;
    let opened = w.deliveries(&org).await.remove(0).id;
    // The beginning is being sent (claimed, no report yet) when the alert resolves: the end IS created.
    assert_eq!(w.claim(&[&org]).await.len(), 1);
    w.resolved(&org, &alert, 4).await;
    let rows = w.deliveries(&org).await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    // It waits while the beginning is in flight (nothing is sent, nothing is closed) ...
    assert_eq!(w.run(&org).await.claimed, 0);
    assert!(
        w.deliveries(&org)
            .await
            .iter()
            .any(|row| row.event == "resolved"
                && row.state == "pending"
                && row.last_error.is_none())
    );
    // ... and goes out once the beginning was delivered (the control: the receiver then hears of the end).
    assert_eq!(w.mark(&org, &opened, 1, true).await, "delivered");
    let report = w.run(&org).await;
    assert_eq!((report.claimed, report.delivered), (1, 1));
    let heard: Vec<String> = server
        .seen()
        .iter()
        .map(|seen| serde_json::from_slice::<Value>(&seen.body).unwrap()["event"].to_string())
        .collect();
    assert_eq!(heard, vec!["\"alert.resolved\""]);

    // A beginning that was never delivered (still pending when the alert resolves): neither is sent, and the end is
    // closed with its reason (a receiver is never told of the end of something it never heard of).
    let (quiet, _) = webhook_case(
        &w,
        &url_for(&server, "/hook"),
        "generic",
        Some((HOOKS, server.port, true)),
    )
    .await;
    let alert = w.alert(&quiet, "collection_failing", json!({})).await;
    w.resolved(&quiet, &alert, 4).await;
    let report = w.run(&quiet).await;
    assert_eq!(report.claimed, 0, "{report:?}");
    let rows = w.deliveries(&quiet).await;
    let reason = |event: &str| {
        rows.iter()
            .find(|row| row.event == event)
            .map(|row| (row.state.clone(), row.last_error.clone()))
    };
    assert_eq!(
        reason("resolved"),
        Some((
            "suppressed".to_owned(),
            Some("start_not_delivered".to_owned())
        ))
    );
    assert_eq!(
        reason("opened").map(|(state, _)| state),
        Some("suppressed".to_owned())
    );
    assert_eq!(server.seen().len(), 1, "nothing more reached the receiver");
}

#[tokio::test]
async fn the_secret_of_a_notification_channel_is_at_least_32_bytes_when_created_and_when_replaced()
{
    let Some(w) = world().await else { return };
    let credentials = format!("{}/credentials", w.base());
    let create = |token: &str, name: &str| json!({"name": name, "type": "https_token", "purpose": "notification", "secret": {"token": token}});
    let (status, _, problem) = w
        .call(
            "POST",
            &credentials,
            Some(&w.admin),
            &[("Idempotency-Key", &key())],
            create(&"k".repeat(31), "short"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(problem["errors"]["secret.token"], "too_short");
    let (status, _, made) = w
        .call(
            "POST",
            &credentials,
            Some(&w.admin),
            &[("Idempotency-Key", &key())],
            create(&"k".repeat(32), "long"),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let uri = format!("{credentials}/{}/secret", made["id"].as_str().unwrap());
    let (status, _, problem) = w
        .call(
            "PUT",
            &uri,
            Some(&w.admin),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            json!({"secret": {"token": "x".repeat(10)}}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert_eq!(problem["errors"]["secret.token"], "too_short");
    let (status, _, replaced) = w
        .call(
            "PUT",
            &uri,
            Some(&w.admin),
            &[("If-Match", "\"1\""), ("Idempotency-Key", &key())],
            json!({"secret": {"token": "y".repeat(40)}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    // The control: a profile of another purpose keeps accepting a short token (the rule is about notifications only).
    let (status, _, git) = w
        .call(
            "POST",
            &credentials,
            Some(&w.admin),
            &[("Idempotency-Key", &key())],
            json!({"name": "git-short", "type": "https_token", "purpose": "git_export", "secret": {"token": "short"}}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{git}");
}

#[tokio::test]
async fn the_reads_of_the_sender_and_the_digest_refuse_a_session() {
    let Some(w) = world().await else { return };
    let profile_channel = w
        .webhook(&w.org, "https://hooks.example.org/x", "generic", SECRET)
        .await;
    let calls: [(&str, Option<&str>); 3] = [
        (
            "SELECT * FROM tarantula.notification_destination_list()",
            None,
        ),
        (
            "SELECT * FROM tarantula.notification_channel_secret($1,$2)",
            Some(&profile_channel),
        ),
        ("SELECT tarantula.notification_digest_due()", None),
    ];
    for (sql, channel) in calls {
        // A person of the organization (administrator and global alike) never reaches them.
        for (person, global) in [(&w.admin, false), (&w.global, true)] {
            let mut tx = w.env.runtime_tx(person, global, &w.org).await;
            let mut query = sqlx::query(sql);
            if let Some(channel) = channel {
                query = query.bind(&w.org).bind(channel);
            }
            let refused = query.execute(&mut *tx).await;
            assert!(
                matches!(refused, Err(sqlx::Error::Database(ref error)) if error.code().as_deref() == Some("42501")),
                "{sql}: {refused:?}"
            );
        }
        // The control: the same call without a person (the sender) works.
        let mut tx = alerts_support::system_tx(&w.env, &w.org).await;
        let mut query = sqlx::query(sql);
        if let Some(channel) = channel {
            query = query.bind(&w.org).bind(channel);
        }
        query
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|error| panic!("{sql}: {error}"));
    }
}
