//! 04-T11: the problem report, a sanitized diagnostic package (DEC-105, P-46, CONTRATO-OND-04). What this
//! proves through the real routes and database: generating is idempotent by key (the same key and
//! content is the same report; another content is `409`); a description that looks like it holds a
//! secret is `400 secret_suspected` and stores nothing; the package holds the log of the chosen AGENT
//! (the newest 200 entries) and counts of the organization, and NOTHING from what it must never carry
//! (a password planted in a job, an asset or a user is swept for and not found, while the sweep is shown
//! to find it where it IS); the author reads their own report and an operator never another's (`404`, so
//! its existence is not told), an administrator reads all (`problem_report.read_all`), a reader nothing;
//! the download is audited with who read it; 24 hours by the central clock and 200 per organization;
//! a suspended organization generates nothing; a row is immutable and the application role only reads.
//! The role table of the routes (own reports) is in `authorization_matrix.rs`.

mod common;
mod org_fixture;

use axum::http::{HeaderMap, StatusCode};
use org_fixture::{Env, Person, key};
use serde_json::{Value, json};

type Reply = (StatusCode, HeaderMap, Value);

const SECRET: &str = "hunter2";

struct Ctx {
    env: Env,
    org: String,
    agent: Vec<u8>,
    admin: Person,
    operator: Person,
    other_operator: Person,
    reader: Person,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sqlstate(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(database) => {
            database.code().map(|c| c.into_owned()).unwrap_or_default()
        }
        other => format!("not a database error: {other}"),
    }
}

async fn ctx() -> Option<Ctx> {
    let env = Env::new().await?;
    let org = env.org("rep-a").await;
    let agent = env.agent(&org).await;
    let admin = env
        .person("rep-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("rep-op", Some((&org, "operator"))).await;
    let other_operator = env.person("rep-op2", Some((&org, "operator"))).await;
    let reader = env.person("rep-rd", Some((&org, "reader"))).await;
    Some(Ctx {
        env,
        org,
        agent,
        admin,
        operator,
        other_operator,
        reader,
    })
}

impl Ctx {
    fn url(&self, tail: &str) -> String {
        format!("/api/v1/organizations/{}/problem-reports{tail}", self.org)
    }

    async fn get(&self, tail: &str, who: &Person) -> Reply {
        self.env
            .call("GET", &self.url(tail), Some(&who.token), &[], Value::Null)
            .await
    }

    async fn create_with(&self, who: &Person, idem: &str, body: Value) -> Reply {
        self.env
            .call(
                "POST",
                &self.url(""),
                Some(&who.token),
                &[("Idempotency-Key", idem)],
                body,
            )
            .await
    }

    async fn create(&self, who: &Person, description: &str) -> Reply {
        self.create_with(
            who,
            &key(),
            json!({"screen": "agents/logs", "description": description}),
        )
        .await
    }

    async fn id_of(&self, who: &Person) -> String {
        let reply = self.create(who, "a report").await;
        assert_eq!(reply.0, StatusCode::ACCEPTED, "{}", reply.2);
        reply.2["id"].as_str().expect("id").to_owned()
    }

    async fn count(&self) -> i64 {
        let mut tx = self.env.owner().await;
        sqlx::query_scalar(
            "SELECT count(*) FROM tarantula.problem_reports WHERE organization_id=$1",
        )
        .bind(&self.org)
        .fetch_one(&mut *tx)
        .await
        .expect("count")
    }

    async fn download(&self, id: &str, who: &Person) -> (StatusCode, HeaderMap, String) {
        let request = common::request(
            "GET",
            &self.url(&format!("/{id}/download")),
            Some(&who.token),
            &[],
            Value::Null,
        );
        let response = tower::ServiceExt::oneshot(self.env.app.clone(), request)
            .await
            .expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (
            status,
            headers,
            String::from_utf8(bytes.to_vec()).expect("utf8"),
        )
    }
}

#[tokio::test]
async fn generating_is_idempotent_by_key_and_a_changed_content_under_the_same_key_is_a_conflict() {
    let Some(c) = ctx().await else { return };
    let body = json!({"screen": "agents/logs", "description": "the collector stops"});
    let first = c.create_with(&c.operator, "same-key", body.clone()).await;
    assert_eq!(first.0, StatusCode::ACCEPTED, "{}", first.2);
    assert_eq!(first.2["state"], "ready");
    let again = c.create_with(&c.operator, "same-key", body).await;
    assert_eq!(again.0, StatusCode::ACCEPTED);
    assert_eq!(
        again.2["id"], first.2["id"],
        "the same key is the same report"
    );
    assert_eq!(c.count().await, 1);
    let changed = c
        .create_with(
            &c.operator,
            "same-key",
            json!({"screen": "agents/logs", "description": "another text"}),
        )
        .await;
    assert_eq!(changed.0, StatusCode::CONFLICT);
    assert_eq!(c.count().await, 1);
    // No key at all is a malformed request.
    let missing = c
        .env
        .call(
            "POST",
            &c.url(""),
            Some(&c.operator.token),
            &[],
            json!({"screen": "agents", "description": "x"}),
        )
        .await;
    assert_eq!(missing.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn text_that_looks_like_a_secret_is_refused_and_stores_nothing() {
    let Some(c) = ctx().await else { return };
    for leaked in [
        "my enable secret is Sup3rS3cret",
        "username admin password hunter2",
        "snmp-server community public RO",
        "-----BEGIN RSA PRIVATE KEY-----",
    ] {
        let reply = c.create(&c.operator, leaked).await;
        assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{leaked}");
        assert_eq!(reply.2["errors"]["description"], "secret_suspected");
        // The answer is a code: it never echoes the text that matched.
        assert!(!reply.2.to_string().contains("hunter2"));
    }
    assert_eq!(c.count().await, 0, "a refused report stores nothing");
    // Controle positivo, and the other limits of the text.
    assert_eq!(
        c.create(
            &c.operator,
            "The log of the collector shows many errors at night."
        )
        .await
        .0,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        c.create(&c.operator, &"x".repeat(2_000)).await.0,
        StatusCode::ACCEPTED
    );
    let too_long = c.create(&c.operator, &"x".repeat(2_001)).await;
    assert_eq!(too_long.0, StatusCode::BAD_REQUEST);
    assert_eq!(too_long.2["errors"]["description"], "too_long");
    let bad_screen = c
        .create_with(
            &c.operator,
            &key(),
            json!({"screen": "has spaces", "description": "x"}),
        )
        .await;
    assert_eq!(bad_screen.0, StatusCode::BAD_REQUEST);
    // An unknown field refuses the request (no silent extras).
    let extra = c
        .create_with(
            &c.operator,
            &key(),
            json!({"screen": "agents", "description": "x", "webhook": "https://example.net/h"}),
        )
        .await;
    assert_eq!(extra.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_package_has_the_log_of_the_chosen_agent_and_nothing_it_must_never_carry() {
    let Some(c) = ctx().await else { return };
    // A job, an asset and another user that carry the password and an e-mail: the builder never reads them.
    let other_user = c
        .env
        .person("rep-secret-user", Some((&c.org, "reader")))
        .await;
    let asset = c.env.asset_with_ip(&c.org).await;
    {
        let mut tx = c.env.owner_as(&c.admin.id).await;
        sqlx::query("INSERT INTO tarantula.jobs(organization_id,kind,payload,requested_by) VALUES ($1,'config.collect',$2,$3)")
            .bind(&c.org)
            .bind(json!({"note": format!("enable secret {SECRET}"), "asset": asset}))
            .bind(&c.admin.id)
            .execute(&mut *tx)
            .await
            .expect("job fixture");
        sqlx::query("UPDATE tarantula.agent_identities SET reported_version=$2, reported_platform=$3, reported_at=clock_timestamp() WHERE agent_instance_id=$1")
            .bind(&c.agent)
            .bind("1.4.0")
            .bind("ubuntu 24.04 password hunter2")
            .execute(&mut *tx)
            .await
            .expect("reported");
        // 250 entries: the package carries the NEWEST 200.
        let batch = org_fixture::random_bytes(16);
        sqlx::query("INSERT INTO tarantula.agent_log_batches(organization_id,agent_instance_id,batch_id,entry_count) VALUES ($1,$2,$3,1)")
            .bind(&c.org).bind(&c.agent).bind(&batch).execute(&mut *tx).await.expect("batch");
        sqlx::query("INSERT INTO tarantula.agent_log_entries(organization_id,agent_instance_id,level,component,code,fields,batch_id) SELECT $1,$2,'info','session','agent_started',jsonb_build_object('revision', g::text),$3 FROM generate_series(1,250) g")
            .bind(&c.org).bind(&c.agent).bind(&batch).execute(&mut *tx).await.expect("entries");
        tx.commit().await.expect("commit fixture");
    }
    // The sweep is not blind: it finds the password and the login where they ARE kept.
    {
        let mut tx = c.env.owner().await;
        let found: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.jobs WHERE organization_id=$1 AND payload::text ILIKE '%hunter2%'")
            .bind(&c.org).fetch_one(&mut *tx).await.expect("sweep");
        assert_eq!(found, 1);
    }
    let created = c
        .create_with(
            &c.operator,
            &key(),
            json!({"screen": "agents/logs", "description": "see the log", "agent_id": hex(&c.agent)}),
        )
        .await;
    assert_eq!(created.0, StatusCode::ACCEPTED, "{}", created.2);
    let id = created.2["id"].as_str().expect("id").to_owned();
    let (status, headers, text) = c.download(&id, &c.operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("content-type").unwrap(), "application/json");
    assert!(text.len() <= 1_048_576);
    let package: Value = serde_json::from_str(&text).expect("a JSON package");
    assert_eq!(package["schema"], "tarantula.problem-report/v1");
    assert_eq!(package["agent"]["id"], hex(&c.agent));
    let log = package["agent"]["log"].as_array().expect("log");
    assert_eq!(log.len(), 200, "the newest 200 entries");
    assert_eq!(log[199]["fields"]["revision"], "250");
    assert_eq!(log[0]["fields"]["revision"], "51");
    assert_eq!(package["report"]["description"], "see the log");
    assert_eq!(package["jobs_by_state"]["accepted"], 1);
    // What was not available is said, never silently absent.
    assert!(
        package["omitted"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["item"] == "open_alert_codes")
    );
    // The readiness was never measured here: it is said as missing, not as a constant "ok".
    assert!(package.get("readiness").is_none());
    assert!(
        package["omitted"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["item"] == "readiness")
    );
    // The AGENT's own text about itself passes only as a plain name: the version does, the platform
    // with a password in it does not.
    assert_eq!(package["versions"]["reported"]["agent_version"], "1.4.0");
    assert!(package["versions"]["reported"]["agent_platform"].is_null());
    // The sweep: no password, no login or e-mail of another user, no address of an asset, no hash of a
    // configuration, no key of equipment.
    for forbidden in [
        SECRET,
        other_user.username.as_str(),
        "management_ip",
        "sha256",
        "enable secret",
    ] {
        assert!(
            !text.contains(forbidden),
            "the package carries {forbidden:?}"
        );
    }
}

#[tokio::test]
async fn an_agent_of_another_organization_cannot_be_chosen() {
    let Some(c) = ctx().await else { return };
    let other_org = c.env.org("rep-b").await;
    let foreign = c.env.agent(&other_org).await;
    let reply = c
        .create_with(
            &c.operator,
            &key(),
            json!({"screen": "agents", "description": "x", "agent_id": hex(&foreign)}),
        )
        .await;
    assert_eq!(reply.0, StatusCode::NOT_FOUND);
    assert_eq!(c.count().await, 0);
    let malformed = c
        .create_with(
            &c.operator,
            &key(),
            json!({"screen": "agents", "description": "x", "agent_id": "zz"}),
        )
        .await;
    assert_eq!(malformed.0, StatusCode::BAD_REQUEST);
    // Controle positivo: the AGENT bound to this organization.
    let ok = c
        .create_with(
            &c.operator,
            &key(),
            json!({"screen": "agents", "description": "x", "agent_id": hex(&c.agent)}),
        )
        .await;
    assert_eq!(ok.0, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn an_operator_reads_only_their_own_and_an_administrator_reads_all_and_a_reader_none() {
    let Some(c) = ctx().await else { return };
    let mine = c.id_of(&c.operator).await;
    let theirs = c.id_of(&c.other_operator).await;
    let admins = c.id_of(&c.admin).await;
    // The author: the state and the download.
    assert_eq!(
        c.get(&format!("/{mine}"), &c.operator).await.0,
        StatusCode::OK
    );
    assert_eq!(c.download(&mine, &c.operator).await.0, StatusCode::OK);
    // Another operator's report (holding only `problem_report.create`) does not exist for this one:
    // 404 on the state and on the download, never 403.
    assert_eq!(
        c.get(&format!("/{theirs}"), &c.operator).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        c.download(&theirs, &c.operator).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        c.get(&format!("/{admins}"), &c.operator).await.0,
        StatusCode::NOT_FOUND
    );
    // The list is the own ones; the administrator's is everybody's (`problem_report.read_all`).
    let own_list = c.get("", &c.operator).await;
    let ids = |reply: &Reply| -> Vec<String> {
        reply.2["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(ids(&own_list), std::slice::from_ref(&mine));
    assert_eq!(own_list.2["data"][0]["mine"], true);
    let all = c.get("", &c.admin).await;
    let mut seen = ids(&all);
    seen.sort();
    let mut expected = vec![mine.clone(), theirs.clone(), admins.clone()];
    expected.sort();
    assert_eq!(seen, expected);
    assert_eq!(
        c.get(&format!("/{theirs}"), &c.admin).await.0,
        StatusCode::OK
    );
    assert_eq!(c.download(&theirs, &c.admin).await.0, StatusCode::OK);
    // A reader has no part in it.
    assert_eq!(c.get("", &c.reader).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        c.get(&format!("/{mine}"), &c.reader).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(c.download(&mine, &c.reader).await.0, StatusCode::FORBIDDEN);
    assert_eq!(c.create(&c.reader, "x").await.0, StatusCode::FORBIDDEN);
    // Another organization's administrator cannot see that the report exists.
    let other_org = c.env.org("rep-b").await;
    let outsider = c
        .env
        .person("rep-out", Some((&other_org, "organization_administrator")))
        .await;
    assert_eq!(
        c.get(&format!("/{mine}"), &outsider).await.0,
        StatusCode::NOT_FOUND
    );
    // The download is audited with who read it: the author, or whoever holds `read_all`.
    let audit = c.env.audit(&c.org).await;
    let via: Vec<&str> = audit
        .iter()
        .filter(|(action, _)| action == "problem_report.downloaded")
        .map(|(_, details)| details["via"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(via, ["author", "read_all"]);
    assert_eq!(
        audit
            .iter()
            .filter(|(action, _)| action == "problem_report.created")
            .count(),
        3
    );
    // The page cursor walks the list (2 + 1) without repeating or skipping.
    let first = c.get("?limit=2", &c.admin).await;
    assert_eq!(ids(&first).len(), 2);
    let cursor = first.2["next_cursor"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let second = c.get(&format!("?limit=2&cursor={cursor}"), &c.admin).await;
    assert_eq!(ids(&second).len(), 1);
    assert!(second.2["next_cursor"].is_null());
    let mut walked = ids(&first);
    walked.extend(ids(&second));
    walked.sort();
    assert_eq!(walked, expected);
}

#[tokio::test]
async fn a_report_lives_24_hours_and_an_organization_keeps_200() {
    let Some(c) = ctx().await else { return };
    let other_org = c.env.org("rep-b").await;
    let other_admin = c
        .env
        .person(
            "rep-b-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    // An expired one (26 hours old) and a fresh one, as the owner (the central clock decides).
    let (expired, fresh) = {
        let mut tx = c.env.owner().await;
        let expired: String = sqlx::query_scalar("INSERT INTO tarantula.problem_reports(organization_id,author_id,created_at,expires_at,size_bytes,content) VALUES ($1,$2,clock_timestamp()-interval '26 hours',clock_timestamp()-interval '3 hours',2,'{}') RETURNING id")
            .bind(&c.org).bind(&c.operator.id).fetch_one(&mut *tx).await.expect("expired");
        let fresh: String = sqlx::query_scalar("INSERT INTO tarantula.problem_reports(organization_id,author_id,created_at,expires_at,size_bytes,content) VALUES ($1,$2,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '22 hours',2,'{}') RETURNING id")
            .bind(&c.org).bind(&c.operator.id).fetch_one(&mut *tx).await.expect("fresh");
        sqlx::query("INSERT INTO tarantula.problem_reports(organization_id,author_id,expires_at,size_bytes,content) VALUES ($1,$2,clock_timestamp()+interval '1 hour',2,'{}')")
            .bind(&other_org).bind(&other_admin.id).execute(&mut *tx).await.expect("other org");
        tx.commit().await.expect("commit");
        (expired, fresh)
    };
    assert_eq!(
        c.get(&format!("/{expired}"), &c.operator).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        c.download(&expired, &c.admin).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        c.get(&format!("/{fresh}"), &c.operator).await.0,
        StatusCode::OK
    );
    // The scheduler's purge removes the expired one only.
    assert_eq!(
        tarantula_server::problem_reports::purge_expired(&c.env.db.runtime)
            .await
            .expect("purge"),
        1
    );
    assert_eq!(c.count().await, 1);
    // The ceiling: with 200 stored, a new one makes the OLDEST fall; the other organization is untouched.
    {
        let mut tx = c.env.owner().await;
        sqlx::query("INSERT INTO tarantula.problem_reports(organization_id,author_id,created_at,expires_at,size_bytes,content) SELECT $1,$2,clock_timestamp()-make_interval(mins=>g),clock_timestamp()+interval '1 hour',2,'{}' FROM generate_series(2,199) g")
            .bind(&c.org).bind(&c.operator.id).execute(&mut *tx).await.expect("fill");
        tx.commit().await.expect("commit fill");
    }
    assert_eq!(c.count().await, 199, "1 fresh + 198 filled");
    let oldest: String = {
        let mut tx = c.env.owner().await;
        sqlx::query_scalar("SELECT id FROM tarantula.problem_reports WHERE organization_id=$1 ORDER BY created_at,id LIMIT 1")
            .bind(&c.org).fetch_one(&mut *tx).await.expect("oldest")
    };
    assert_eq!(
        c.create(&c.operator, "one more").await.0,
        StatusCode::ACCEPTED
    );
    assert_eq!(c.count().await, 200);
    assert_eq!(
        c.create(&c.operator, "and another").await.0,
        StatusCode::ACCEPTED
    );
    assert_eq!(c.count().await, 200, "the ceiling holds");
    let mut tx = c.env.owner().await;
    let still: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.problem_reports WHERE id=$1")
            .bind(&oldest)
            .fetch_one(&mut *tx)
            .await
            .expect("oldest gone");
    assert_eq!(still, 0, "the oldest is the one that fell");
    let other: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.problem_reports WHERE organization_id=$1",
    )
    .bind(&other_org)
    .fetch_one(&mut *tx)
    .await
    .expect("other organization");
    assert_eq!(other, 1);
}

#[tokio::test]
async fn a_suspended_organization_generates_nothing_and_its_members_read_nothing() {
    let Some(c) = ctx().await else { return };
    let existing = c.id_of(&c.operator).await;
    let global = c.env.global_person("rep-global").await;
    c.env.set_org_status(&c.org, "suspended").await;
    assert_eq!(c.create(&c.operator, "x").await.0, StatusCode::FORBIDDEN);
    assert_eq!(c.create(&c.admin, "x").await.0, StatusCode::FORBIDDEN);
    assert_eq!(c.create(&global, "x").await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        c.get(&format!("/{existing}"), &c.operator).await.0,
        StatusCode::FORBIDDEN
    );
    // The global administrator still reads what exists (DEC-067).
    assert_eq!(
        c.get(&format!("/{existing}"), &global).await.0,
        StatusCode::OK
    );
    c.env.set_org_status(&c.org, "active").await;
    assert_eq!(c.create(&c.operator, "x").await.0, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn a_report_is_immutable_the_application_role_only_reads_and_the_row_policy_repeats_the_api()
{
    let Some(c) = ctx().await else { return };
    let mine = c.id_of(&c.operator).await;
    let theirs = c.id_of(&c.other_operator).await;
    // The owner: UPDATE and a loose DELETE are refused by the trigger.
    for sql in [
        "UPDATE tarantula.problem_reports SET size_bytes=2",
        "DELETE FROM tarantula.problem_reports",
    ] {
        let mut tx = c.env.owner().await;
        let error = sqlx::query(sql).execute(&mut *tx).await.expect_err(sql);
        assert_eq!(sqlstate(&error), "42501", "{sql}");
    }
    // The application role: it reads (by the row policy) and cannot write.
    for sql in [
        "INSERT INTO tarantula.problem_reports(organization_id,author_id,expires_at,size_bytes,content) VALUES ('x','x',clock_timestamp(),2,'{}')",
        "UPDATE tarantula.problem_reports SET size_bytes=2",
        "DELETE FROM tarantula.problem_reports",
    ] {
        let mut tx = c.env.runtime_tx(&c.admin, false, &c.org).await;
        let error = sqlx::query(sql).execute(&mut *tx).await.expect_err(sql);
        assert_eq!(sqlstate(&error), "42501", "{sql}");
    }
    let visible = |who: &Person| {
        let env = &c.env;
        let who = who.clone();
        let org = c.org.clone();
        async move {
            let mut tx = env.runtime_tx(&who, false, &org).await;
            sqlx::query_scalar::<_, Vec<String>>(
                "SELECT coalesce(array_agg(id ORDER BY id), '{}') FROM tarantula.problem_reports WHERE organization_id=$1",
            )
            .bind(&org)
            .fetch_one(&mut *tx)
            .await
            .expect("visible")
        }
    };
    // The operator sees the own row through the database too; the administrator both; the reader none.
    assert_eq!(visible(&c.operator).await, std::slice::from_ref(&mine));
    let mut both = vec![mine, theirs];
    both.sort();
    assert_eq!(visible(&c.admin).await, both);
    assert!(visible(&c.reader).await.is_empty());
}
