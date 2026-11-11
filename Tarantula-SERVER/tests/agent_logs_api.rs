//! 04-T11: reading the log of an AGENT (DEC-105, P-46). What this proves through the real routes: the
//! administrators and the operators of the organization read the log and a reader does not; another
//! organization's member does not even see it; an AGENT bound to another organization is a missing one;
//! the order of the answers (401, 404, 403, then 400/429/413); the filters, the cursor and the live
//! polling (an answer that caught up is followed by a `429` with `Retry-After` for the same session, and
//! a new entry shows up in the next poll); hostile `after`/`since`/`until` fail closed; the download is
//! NDJSON, bounded to 7 days and 10 MiB (`413 range_too_large`), and audited without the content; the
//! global administrator reads any organization and is audited when it does without a vinculo. The role
//! table of the routes is also in `authorization_matrix.rs`.

mod common;
mod org_fixture;

use axum::http::{HeaderMap, StatusCode};
use org_fixture::{Env, Person};
use serde_json::Value;

type Reply = (StatusCode, HeaderMap, Value);

struct Ctx {
    env: Env,
    org: String,
    agent: Vec<u8>,
    admin: Person,
    operator: Person,
    reader: Person,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn ctx() -> Option<Ctx> {
    let env = Env::new().await?;
    let org = env.org("logapi-a").await;
    let agent = env.agent(&org).await;
    let admin = env
        .person("logapi-admin", Some((&org, "organization_administrator")))
        .await;
    let operator = env.person("logapi-op", Some((&org, "operator"))).await;
    let reader = env.person("logapi-rd", Some((&org, "reader"))).await;
    Some(Ctx {
        env,
        org,
        agent,
        admin,
        operator,
        reader,
    })
}

impl Ctx {
    fn url(&self, tail: &str) -> String {
        format!(
            "/api/v1/organizations/{}/agents/{}/logs{tail}",
            self.org,
            hex(&self.agent)
        )
    }

    async fn get(&self, tail: &str, who: &Person) -> Reply {
        self.env
            .call("GET", &self.url(tail), Some(&who.token), &[], Value::Null)
            .await
    }

    /// A session of its own: the polling limiter is per (session, AGENT), so a test that asks twice
    /// in a second uses two.
    async fn another_admin(&self, label: &str) -> Person {
        self.env
            .person(label, Some((&self.org, "organization_administrator")))
            .await
    }

    /// One batch with `rows` entries `(level, component, code, received seconds ago)`, inserted as the
    /// owner (what the ingestion would have written).
    async fn seed(&self, agent: &[u8], rows: &[(&str, &str, &str, i64)]) {
        let batch = org_fixture::random_bytes(16);
        let mut tx = self.env.owner().await;
        sqlx::query("INSERT INTO tarantula.agent_log_batches(organization_id,agent_instance_id,batch_id,entry_count) VALUES ($1,$2,$3,$4)")
            .bind(&self.org)
            .bind(agent)
            .bind(&batch)
            .bind(i32::try_from(rows.len()).unwrap())
            .execute(&mut *tx)
            .await
            .expect("batch");
        for (level, component, code, ago) in rows {
            sqlx::query("INSERT INTO tarantula.agent_log_entries(organization_id,agent_instance_id,received_at,level,component,code,fields,batch_id) VALUES ($1,$2,clock_timestamp()-make_interval(secs=>$3),$4,$5,$6,'{\"outcome\":\"completed\"}',$7)")
                .bind(&self.org)
                .bind(agent)
                .bind(*ago as f64)
                .bind(level)
                .bind(component)
                .bind(code)
                .bind(&batch)
                .execute(&mut *tx)
                .await
                .expect("entry");
        }
        tx.commit().await.expect("commit seed");
    }
}

fn codes(reply: &Reply) -> Vec<String> {
    reply.2["data"]
        .as_array()
        .expect("data")
        .iter()
        .map(|entry| entry["code"].as_str().unwrap_or_default().to_owned())
        .collect()
}

fn problem(reply: &Reply) -> &str {
    reply.2["code"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn administrators_and_operators_read_and_the_others_do_not() {
    let Some(c) = ctx().await else { return };
    c.seed(
        &c.agent,
        &[
            ("error", "collector", "job_failed_before_start", 30),
            ("info", "session", "agent_started", 20),
        ],
    )
    .await;
    let other_org = c.env.org("logapi-b").await;
    let outsider = c
        .env
        .person(
            "logapi-out",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let global = c.env.global_person("logapi-global").await;
    for who in [&c.admin, &c.operator] {
        let reply = c.get("", who).await;
        assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
        assert_eq!(codes(&reply), ["job_failed_before_start", "agent_started"]);
        // The counters the screen shows travel with the page.
        assert_eq!(reply.2["counters"]["stored"], 0);
    }
    assert_eq!(c.get("", &c.reader).await.0, StatusCode::FORBIDDEN);
    // Another organization's administrator does not even see that the organization is there.
    assert_eq!(c.get("", &outsider).await.0, StatusCode::NOT_FOUND);
    let anonymous = c.env.call("GET", &c.url(""), None, &[], Value::Null).await;
    assert_eq!(anonymous.0, StatusCode::UNAUTHORIZED);
    // The global administrator reads, and without a vinculo that is audited (DEC-105); a member's own
    // reading is not.
    assert_eq!(c.get("", &global).await.0, StatusCode::OK);
    let audit = c.env.audit(&c.org).await;
    let listed: Vec<_> = audit
        .iter()
        .filter(|(action, _)| action == "agent_log.listed")
        .collect();
    assert_eq!(listed.len(), 1, "{audit:?}");
    assert_eq!(listed[0].1["agent_id"], hex(&c.agent));
}

#[tokio::test]
async fn the_unbound_global_administrators_reading_is_audited_once_per_session_and_agent_in_a_window()
 {
    let Some(c) = ctx().await else { return };
    let second_agent = c.env.agent(&c.org).await;
    let global = c.env.global_person("logapi-gl1").await;
    let listed = |audit: &[(String, Value)]| -> Vec<String> {
        audit
            .iter()
            .filter(|(action, _)| action == "agent_log.listed")
            .map(|(_, details)| details["agent_id"].as_str().unwrap_or_default().to_owned())
            .collect()
    };
    // The first reading of the window is audited; the polling limiter needs a second between two readings.
    assert_eq!(c.get("", &global).await.0, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    assert_eq!(c.get("", &global).await.0, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    assert_eq!(c.get("?level=error", &global).await.0, StatusCode::OK);
    assert_eq!(
        listed(&c.env.audit(&c.org).await),
        [hex(&c.agent)],
        "the same session and AGENT inside the window audits once"
    );
    // Control: another session, another AGENT, each audits again.
    let other_session = c.env.global_person("logapi-gl2").await;
    assert_eq!(c.get("", &other_session).await.0, StatusCode::OK);
    let through_second = format!(
        "/api/v1/organizations/{}/agents/{}/logs",
        c.org,
        hex(&second_agent)
    );
    let reply = c
        .env
        .call(
            "GET",
            &through_second,
            Some(&global.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
    let audit = listed(&c.env.audit(&c.org).await);
    assert_eq!(audit.len(), 3, "{audit:?}");
    assert_eq!(audit.iter().filter(|a| **a == hex(&c.agent)).count(), 2);
    assert_eq!(
        audit.iter().filter(|a| **a == hex(&second_agent)).count(),
        1
    );
    // The download is always audited, however many times.
    let download = format!("{}/download", c.url(""));
    for _ in 0..2 {
        let reply = c
            .env
            .call("GET", &download, Some(&global.token), &[], Value::Null)
            .await;
        assert_eq!(reply.0, StatusCode::OK);
    }
    let downloads = c
        .env
        .audit(&c.org)
        .await
        .iter()
        .filter(|(action, _)| action == "agent_logs.downloaded")
        .count();
    assert_eq!(downloads, 2);
}

#[tokio::test]
async fn an_agent_of_another_organization_is_a_missing_one_and_the_order_of_answers_holds() {
    let Some(c) = ctx().await else { return };
    let other_org = c.env.org("logapi-b").await;
    let foreign = c.env.agent(&other_org).await;
    // The AGENT is bound to B only: asking through A is a missing AGENT (404), exactly as an unknown one.
    let through_a = format!(
        "/api/v1/organizations/{}/agents/{}/logs",
        c.org,
        hex(&foreign)
    );
    let reply = c
        .env
        .call("GET", &through_a, Some(&c.admin.token), &[], Value::Null)
        .await;
    assert_eq!(reply.0, StatusCode::NOT_FOUND);
    let unknown = format!(
        "/api/v1/organizations/{}/agents/{}/logs",
        c.org,
        hex(&org_fixture::random_bytes(16))
    );
    assert_eq!(
        c.env
            .call("GET", &unknown, Some(&c.admin.token), &[], Value::Null)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    // The capability comes BEFORE the shape of the request: a reader with a hostile query gets 403, an
    // administrator with the same query gets 400 (control).
    assert_eq!(
        c.get("?after=zz&level=debug", &c.reader).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        c.get("?after=zz", &c.admin).await.0,
        StatusCode::BAD_REQUEST
    );
    // A malformed AGENT id is 400 for who may read and 403 for who may not.
    let bad = format!("/api/v1/organizations/{}/agents/not-hex/logs", c.org);
    assert_eq!(
        c.env
            .call("GET", &bad, Some(&c.admin.token), &[], Value::Null)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        c.env
            .call("GET", &bad, Some(&c.reader.token), &[], Value::Null)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn the_log_of_one_organization_never_shows_the_other_in_a_shared_agent() {
    let Some(c) = ctx().await else { return };
    // One AGENT bound to A and to B (DEC-030): each organization has its own rows.
    let other_org = c.env.org("logapi-b").await;
    {
        let mut tx = c.env.owner().await;
        sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
            .bind(&c.agent)
            .bind(&other_org)
            .execute(&mut *tx)
            .await
            .expect("second binding");
        tx.commit().await.expect("commit binding");
    }
    c.seed(&c.agent, &[("info", "session", "agent_started", 5)])
        .await;
    {
        let batch = org_fixture::random_bytes(16);
        let mut tx = c.env.owner().await;
        sqlx::query("INSERT INTO tarantula.agent_log_batches(organization_id,agent_instance_id,batch_id,entry_count) VALUES ($1,$2,$3,1)")
            .bind(&other_org).bind(&c.agent).bind(&batch).execute(&mut *tx).await.expect("batch");
        sqlx::query("INSERT INTO tarantula.agent_log_entries(organization_id,agent_instance_id,level,component,code,fields,batch_id) VALUES ($1,$2,'warn','collector','job_not_started','{\"job\":\"bbbbbbbb-0000\"}',$3)")
            .bind(&other_org).bind(&c.agent).bind(&batch).execute(&mut *tx).await.expect("entry");
        tx.commit().await.expect("commit entry");
    }
    let b_admin = c
        .env
        .person(
            "logapi-b-admin",
            Some((&other_org, "organization_administrator")),
        )
        .await;
    let for_a = c.get("", &c.admin).await;
    assert_eq!(codes(&for_a), ["agent_started"]);
    assert!(!for_a.2.to_string().contains("bbbbbbbb"));
    let for_b = c
        .env
        .call(
            "GET",
            &format!(
                "/api/v1/organizations/{other_org}/agents/{}/logs",
                hex(&c.agent)
            ),
            Some(&b_admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(codes(&for_b), ["job_not_started"]);
}

#[tokio::test]
async fn filters_cursor_and_live_polling() {
    let Some(c) = ctx().await else { return };
    c.seed(
        &c.agent,
        &[
            ("info", "session", "agent_started", 500),
            ("warn", "collector", "job_not_started", 400),
            ("error", "collector", "job_failed_before_start", 300),
            ("info", "storage", "storage_purged", 200),
            ("warn", "time", "time_sample_rejected", 100),
        ],
    )
    .await;
    // Filters.
    let admin = c.another_admin("logapi-f1").await;
    assert_eq!(
        codes(&c.get("?level=error", &admin).await),
        ["job_failed_before_start"]
    );
    let admin = c.another_admin("logapi-f2").await;
    assert_eq!(
        codes(&c.get("?component=collector", &admin).await),
        ["job_not_started", "job_failed_before_start"]
    );
    let admin = c.another_admin("logapi-f3").await;
    assert_eq!(
        codes(&c.get("?code=storage_purged", &admin).await),
        ["storage_purged"]
    );
    // A window by the central instant: between 350 and 150 seconds ago.
    let admin = c.another_admin("logapi-f4").await;
    let now = common::now() as i64;
    let window = format!("?since={}&until={}", now - 350, now - 150);
    assert_eq!(
        codes(&c.get(&window, &admin).await),
        ["job_failed_before_start", "storage_purged"]
    );
    // Pages: 2 + 2 + 1, walking by the cursor; full pages are never limited.
    let walker = c.another_admin("logapi-walk").await;
    let first = c.get("?limit=2", &walker).await;
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(codes(&first), ["agent_started", "job_not_started"]);
    let cursor = first.2["next_cursor"]
        .as_str()
        .expect("more pages")
        .to_owned();
    let second = c.get(&format!("?limit=2&after={cursor}"), &walker).await;
    assert_eq!(
        codes(&second),
        ["job_failed_before_start", "storage_purged"]
    );
    let cursor = second.2["next_cursor"]
        .as_str()
        .expect("more pages")
        .to_owned();
    let third = c.get(&format!("?limit=2&after={cursor}"), &walker).await;
    assert_eq!(codes(&third), ["time_sample_rejected"]);
    assert!(third.2["next_cursor"].is_null());
    // Live polling: from the position of the last entry. This answer caught up, so another poll of the
    // same session within a second is `429` with `Retry-After`; another session is not limited.
    let live = third.2["cursor"]
        .as_str()
        .expect("the live cursor")
        .to_owned();
    let limited = c.get(&format!("?after={live}"), &walker).await;
    assert_eq!(limited.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        limited.1.get("retry-after").map(|v| v.to_str().unwrap()),
        Some("1")
    );
    assert_eq!(problem(&limited), "rate_limited");
    let fresh = c.another_admin("logapi-poll").await;
    let empty = c.get(&format!("?after={live}"), &fresh).await;
    assert_eq!(empty.0, StatusCode::OK);
    assert!(codes(&empty).is_empty());
    assert_eq!(
        empty.2["cursor"], live,
        "the position is kept when nothing is new"
    );
    // A new entry shows up in the next poll (controle positivo: after the second).
    c.seed(
        &c.agent,
        &[("error", "scheduler", "schedule_tick_failed", 0)],
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    let next = c.get(&format!("?after={live}"), &walker).await;
    assert_eq!(next.0, StatusCode::OK, "{}", next.2);
    assert_eq!(codes(&next), ["schedule_tick_failed"]);
}

#[tokio::test]
async fn a_poll_without_a_cursor_is_limited_like_one_with_it() {
    let Some(c) = ctx().await else { return };
    c.seed(&c.agent, &[("info", "session", "agent_started", 5)])
        .await;
    // The first page, asked again and again, is a poll too: a loop that never carries `after` does not
    // escape the limit of one per second per session and AGENT.
    let poller = c.another_admin("logapi-nocursor").await;
    let first = c.get("", &poller).await;
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(codes(&first), ["agent_started"]);
    let again = c.get("", &poller).await;
    assert_eq!(again.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        again.1.get("retry-after").map(|v| v.to_str().unwrap()),
        Some("1")
    );
    // Controle positivo: another session is not limited, and the same one is served after a second.
    let other = c.another_admin("logapi-nocursor2").await;
    assert_eq!(c.get("", &other).await.0, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    assert_eq!(c.get("", &poller).await.0, StatusCode::OK);
}

#[tokio::test]
async fn hostile_cursors_and_ranges_fail_closed() {
    let Some(c) = ctx().await else { return };
    c.seed(&c.agent, &[("info", "session", "agent_started", 5)])
        .await;
    for query in [
        "?after=zz",
        "?after=00",
        "?after=ffffffffffffffff",
        "?after=0000000000000000ff",
        "?level=debug",
        "?component=terminal",
        "?code=",
        "?since=-1",
        "?until=99999999999",
        "?since=200&until=100",
        "?since=100&until=100",
        "?limit=abc",
    ] {
        let admin = c.another_admin("logapi-h").await;
        let reply = c.get(query, &admin).await;
        assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{query}: {}", reply.2);
    }
    // Controle positivo: an `after` beyond the newest is an empty page, and `limit=0` is clamped.
    let admin = c.another_admin("logapi-h2").await;
    let beyond = c.get("?after=7fffffffffffffff", &admin).await;
    assert_eq!(beyond.0, StatusCode::OK);
    assert!(codes(&beyond).is_empty());
    let admin = c.another_admin("logapi-h3").await;
    let clamped = c.get("?limit=0", &admin).await;
    assert_eq!(codes(&clamped), ["agent_started"]);
}

#[tokio::test]
async fn the_download_is_ndjson_bounded_in_range_and_size_and_audited_without_content() {
    let Some(c) = ctx().await else { return };
    c.seed(
        &c.agent,
        &[
            ("error", "collector", "job_failed_before_start", 300),
            ("info", "session", "agent_started", 200),
        ],
    )
    .await;
    // An operator downloads too (the shared helper parses JSON; NDJSON is raw, so read the body as is).
    assert_eq!(
        raw_get(&c, "/download", &c.operator).await.0,
        StatusCode::OK
    );
    let raw = raw_get(&c, "/download", &c.admin).await;
    assert_eq!(raw.0, StatusCode::OK);
    assert_eq!(raw.1.get("content-type").unwrap(), "application/x-ndjson");
    assert!(
        raw.1
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"agent-")
    );
    let lines: Vec<Value> = raw
        .2
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["code"], "job_failed_before_start");
    // Audited, with the range and the size, never the content.
    let audit = c.env.audit(&c.org).await;
    let downloads: Vec<_> = audit
        .iter()
        .filter(|(action, _)| action == "agent_logs.downloaded")
        .collect();
    assert_eq!(downloads.len(), 2, "{audit:?}");
    assert_eq!(downloads[1].1["bytes"], raw.2.len());
    assert!(
        !downloads[1]
            .1
            .to_string()
            .contains("job_failed_before_start")
    );
    // The range: 7 days is the ceiling; a second more is `413 range_too_large`.
    let now = common::now() as i64;
    let admin = c.another_admin("logapi-d1").await;
    let seven = c
        .get(
            &format!("/download?since={}&until={now}", now - 7 * 86_400),
            &admin,
        )
        .await;
    assert_eq!(seven.0, StatusCode::OK, "7 days exactly is allowed");
    let eight = c
        .get(
            &format!("/download?since={}&until={now}", now - 7 * 86_400 - 1),
            &admin,
        )
        .await;
    assert_eq!(eight.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(problem(&eight), "range_too_large");
    // A reader does not download; the same for a hostile range as for any (the capability first).
    assert_eq!(c.get("/download", &c.reader).await.0, StatusCode::FORBIDDEN);
    // The size: more than 10 MiB in the range is `413` too (and nothing is cut in silence).
    let big_agent = c.env.agent(&c.org).await;
    {
        let batch = org_fixture::random_bytes(16);
        let mut tx = c.env.owner().await;
        sqlx::query("INSERT INTO tarantula.agent_log_batches(organization_id,agent_instance_id,batch_id,entry_count) VALUES ($1,$2,$3,1)")
            .bind(&c.org).bind(&big_agent).bind(&batch).execute(&mut *tx).await.expect("batch");
        sqlx::query("INSERT INTO tarantula.agent_log_entries(organization_id,agent_instance_id,level,component,code,fields,batch_id) SELECT $1,$2,'info','session','agent_started',jsonb_build_object('reason',repeat('a',400)),$3 FROM generate_series(1,20000)")
            .bind(&c.org).bind(&big_agent).bind(&batch).execute(&mut *tx).await.expect("bulk");
        tx.commit().await.expect("commit bulk");
    }
    let too_big = c
        .env
        .call(
            "GET",
            &format!(
                "/api/v1/organizations/{}/agents/{}/logs/download",
                c.org,
                hex(&big_agent)
            ),
            Some(&c.admin.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(too_big.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(problem(&too_big), "range_too_large");
}

#[tokio::test]
async fn a_suspended_organization_is_closed_to_its_members_and_open_to_the_global_administrator() {
    let Some(c) = ctx().await else { return };
    c.seed(&c.agent, &[("info", "session", "agent_started", 5)])
        .await;
    let global = c.env.global_person("logapi-global-s").await;
    c.env.set_org_status(&c.org, "suspended").await;
    assert_eq!(c.get("", &c.admin).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        c.get("/download", &c.operator).await.0,
        StatusCode::FORBIDDEN
    );
    let read = c.get("", &global).await;
    assert_eq!(read.0, StatusCode::OK);
    assert_eq!(codes(&read), ["agent_started"]);
}

/// The raw body of a GET (the shared helper parses JSON; NDJSON is not).
async fn raw_get(c: &Ctx, tail: &str, who: &Person) -> (StatusCode, HeaderMap, String) {
    let request = common::request("GET", &c.url(tail), Some(&who.token), &[], Value::Null);
    let response = tower::ServiceExt::oneshot(c.env.app.clone(), request)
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
