//! 04-T11: the log of the AGENT received in batches (DEC-025/030, P-46, CONTRATO-OND-04). What this proves
//! against the real database: a batch is stored as the VOCABULARY only (the SERVER sanitizes again: an
//! unknown code becomes `unknown` without fields, a value outside its class is dropped, and a password
//! planted in every position never reaches a row, while the sweep is shown to find it where it is put);
//! a replayed batch changes nothing; an entry of an organization the frame is not for refuses the whole
//! batch and is counted; an AGENT writes only for the organizations it is bound to, with its CURRENT
//! session; a suspended organization writes nothing; the rate (one batch per 10 s, 600 entries per
//! minute) and the ceiling (200 000 rows per organization and AGENT, the oldest falls and is counted)
//! hold; retention is 30 days by the CENTRAL instant (never the AGENT's) and goes item by item; a row is
//! immutable and leaves only through the routines, for the owner too; the application role only reads;
//! and the row policy lets in only the administrators and operators of the active organization.
//! The routes are in `agent_logs_api.rs`; the role table of the routes is in `authorization_matrix.rs`.

mod common;
mod org_fixture;

use org_fixture::Env;
use tarantula_contracts::agent_log::{Batch, Entry, MAX_BATCH_BYTES, MAX_ENTRIES};
use tarantula_server::{
    agent_logs::{self, Ingest},
    dispatch::AgentSession,
};

const SECRET: &str = "hunter2";

fn entry(organization: Option<&str>, code: &str, fields: &[(&str, &str)]) -> Entry {
    Entry {
        ts_unix: 1_800_000_000,
        level: "warn".into(),
        component: "collector".into(),
        code: code.into(),
        organization_id: organization.map(str::to_owned),
        fields: fields
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect(),
    }
}

fn payload(id: u128, dropped: u64, entries: Vec<Entry>) -> Vec<u8> {
    Batch {
        v: 1,
        batch_id: format!("{id:032x}"),
        dropped,
        entries,
    }
    .encode()
    .expect("a batch that fits")
}

async fn send(env: &Env, agent: &[u8], organization: &str, payload: &[u8]) -> Ingest {
    agent_logs::ingest(
        &env.db.runtime,
        &AgentSession {
            agent_id: agent,
            epoch: 1,
        },
        organization,
        payload,
    )
    .await
}

/// The batch rate allows one every 10 s: the tests that send several move the window back.
async fn rewind(env: &Env, organization: &str, agent: &[u8]) {
    let mut tx = env.owner().await;
    sqlx::query("UPDATE tarantula.agent_log_state SET last_batch_at = last_batch_at - interval '1 hour', window_started_at = window_started_at - interval '1 hour' WHERE organization_id=$1 AND agent_instance_id=$2")
        .bind(organization)
        .bind(agent)
        .execute(&mut *tx)
        .await
        .expect("rewind");
    tx.commit().await.expect("commit rewind");
}

async fn counters(env: &Env, organization: &str, agent: &[u8]) -> (i64, i64, i64, i64) {
    let mut tx = env.owner().await;
    let row = sqlx::query_as::<_, (i64, i64, i64, i64)>(
        "SELECT stored, dropped, rejected_batches, evicted FROM tarantula.agent_log_state WHERE organization_id=$1 AND agent_instance_id=$2",
    )
    .bind(organization)
    .bind(agent)
    .fetch_optional(&mut *tx)
    .await
    .expect("state")
    .unwrap_or((0, 0, 0, 0));
    tx.commit().await.expect("commit state");
    row
}

async fn rows(env: &Env, organization: &str) -> Vec<(String, String)> {
    let mut tx = env.owner().await;
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT code, fields::text FROM tarantula.agent_log_entries WHERE organization_id=$1 ORDER BY id",
    )
    .bind(organization)
    .fetch_all(&mut *tx)
    .await
    .expect("rows");
    tx.commit().await.expect("commit rows");
    rows
}

fn sqlstate(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(database) => {
            database.code().map(|c| c.into_owned()).unwrap_or_default()
        }
        other => format!("not a database error: {other}"),
    }
}

struct Ctx {
    env: Env,
    org: String,
    agent: Vec<u8>,
}

async fn ctx() -> Option<Ctx> {
    let env = Env::new().await?;
    let org = env.org("log-a").await;
    let agent = env.agent(&org).await;
    Some(Ctx { env, org, agent })
}

#[tokio::test]
async fn a_batch_is_stored_as_the_vocabulary_with_the_central_instant_and_counted() {
    let Some(c) = ctx().await else { return };
    let mut old = entry(
        Some(&c.org),
        "job_collected",
        &[
            ("job", "0123abcd-0123-0123-0123-0123456789ab"),
            ("outcome", "completed"),
        ],
    );
    // The AGENT's own clock is evidence: an old instant is kept as `observed_at`, never as the receipt.
    old.ts_unix = 1_600_000_000;
    let batch = payload(
        1,
        7,
        vec![old, entry(None, "storage_paused", &[("bytes", "3")])],
    );
    assert_eq!(send(&c.env, &c.agent, &c.org, &batch).await, Ingest::Stored);
    assert_eq!(
        rows(&c.env, &c.org).await,
        vec![
            (
                "job_collected".to_owned(),
                r#"{"job": "0123abcd-0123-0123-0123-0123456789ab", "outcome": "completed"}"#
                    .to_owned()
            ),
            ("storage_paused".to_owned(), r#"{"bytes": "3"}"#.to_owned()),
        ]
    );
    assert_eq!(counters(&c.env, &c.org, &c.agent).await, (2, 7, 0, 0));
    let mut tx = c.env.owner().await;
    let (received_recent, observed_old): (bool, bool) = sqlx::query_as(
        "SELECT received_at > clock_timestamp() - interval '1 minute', observed_at = to_timestamp(1600000000) FROM tarantula.agent_log_entries WHERE organization_id=$1 AND code='job_collected'",
    )
    .bind(&c.org)
    .fetch_one(&mut *tx)
    .await
    .expect("instants");
    assert!(received_recent && observed_old);
}

#[tokio::test]
async fn a_replayed_batch_changes_nothing_and_a_new_one_is_stored() {
    let Some(c) = ctx().await else { return };
    let batch = payload(2, 3, vec![entry(None, "shutdown_started", &[])]);
    assert_eq!(send(&c.env, &c.agent, &c.org, &batch).await, Ingest::Stored);
    let before = counters(&c.env, &c.org, &c.agent).await;
    // The same batch id again: nothing is written, nothing is counted (not even as a rate refusal).
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &batch).await,
        Ingest::Duplicate
    );
    assert_eq!(rows(&c.env, &c.org).await.len(), 1);
    assert_eq!(counters(&c.env, &c.org, &c.agent).await, before);
    // Controle positivo: another batch id, after the window, is stored.
    rewind(&c.env, &c.org, &c.agent).await;
    let next = payload(3, 0, vec![entry(None, "shutdown_complete", &[])]);
    assert_eq!(send(&c.env, &c.agent, &c.org, &next).await, Ingest::Stored);
    assert_eq!(rows(&c.env, &c.org).await.len(), 2);
}

#[tokio::test]
async fn the_server_sanitizes_again_and_a_planted_password_never_reaches_a_row() {
    let Some(c) = ctx().await else { return };
    // An AGENT that does not sanitize (or an attacker with its certificate): the password in every
    // position: an unknown code, a code with the password in its name, free text, a key out of the
    // vocabulary, a value of the wrong class, a word of secret in a clean-looking value.
    let dirty = vec![
        entry(Some(&c.org), "brand_new_thing", &[("outcome", "completed")]),
        entry(
            Some(&c.org),
            "password_hunter2_leaked",
            &[("reason", SECRET)],
        ),
        entry(
            Some(&c.org),
            "job_not_started",
            &[
                ("reason", "device said: enable secret hunter2"),
                ("detail", SECRET),
                ("community", "public"),
                ("outcome", "Hunter2"),
                ("cause", "secret_hunter2"),
                ("job", "not-an-identifier"),
                ("code", "ok"),
            ],
        ),
    ];
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &payload(4, 0, dirty)).await,
        Ingest::Stored
    );
    assert_eq!(
        rows(&c.env, &c.org).await,
        vec![
            ("unknown".to_owned(), "{}".to_owned()),
            ("unknown".to_owned(), "{}".to_owned()),
            ("job_not_started".to_owned(), r#"{"code": "ok"}"#.to_owned()),
        ]
    );
    // The sweep over every text column: no password. And it is not blind: a row put there on purpose,
    // bypassing the SERVER's sanitization, is found by the very same sweep.
    let sweep = "SELECT count(*) FROM tarantula.agent_log_entries WHERE organization_id=$1 AND concat_ws(' ', code, level, component, fields::text) ILIKE '%hunter2%'";
    let mut tx = c.env.owner().await;
    let found: i64 = sqlx::query_scalar(sweep)
        .bind(&c.org)
        .fetch_one(&mut *tx)
        .await
        .expect("sweep");
    assert_eq!(found, 0, "the password reached a row");
    sqlx::query("INSERT INTO tarantula.agent_log_batches(organization_id,agent_instance_id,batch_id,entry_count) VALUES ($1,$2,$3,1)")
        .bind(&c.org).bind(&c.agent).bind(vec![9_u8; 16]).execute(&mut *tx).await.expect("batch");
    sqlx::query("INSERT INTO tarantula.agent_log_entries(organization_id,agent_instance_id,level,component,code,fields,batch_id) VALUES ($1,$2,'info','session','unknown','{\"reason\":\"hunter2\"}',$3)")
        .bind(&c.org).bind(&c.agent).bind(vec![9_u8; 16]).execute(&mut *tx).await.expect("planted");
    let found: i64 = sqlx::query_scalar(sweep)
        .bind(&c.org)
        .fetch_one(&mut *tx)
        .await
        .expect("sweep");
    assert_eq!(found, 1, "the sweep must find a planted password");
}

#[tokio::test]
async fn an_entry_of_another_organization_refuses_the_whole_batch_and_is_counted() {
    let Some(c) = ctx().await else { return };
    let other = c.env.org("log-b").await;
    // One good entry and one that names ANOTHER organization: the batch is refused as a whole.
    let mixed = payload(
        5,
        0,
        vec![
            entry(Some(&c.org), "job_collected", &[]),
            entry(Some(&other), "job_collected", &[]),
        ],
    );
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &mixed).await,
        Ingest::Rejected("foreign_organization")
    );
    assert!(rows(&c.env, &c.org).await.is_empty());
    assert!(rows(&c.env, &other).await.is_empty());
    assert_eq!(counters(&c.env, &c.org, &c.agent).await, (0, 0, 1, 0));
    // Controle positivo: the same entries without the foreign one are stored.
    let clean = payload(6, 0, vec![entry(Some(&c.org), "job_collected", &[])]);
    assert_eq!(send(&c.env, &c.agent, &c.org, &clean).await, Ingest::Stored);
}

#[tokio::test]
async fn a_code_of_an_organization_without_one_refuses_the_batch_and_is_counted() {
    let Some(c) = ctx().await else { return };
    // The AGENT would tell it to every organization it serves: the SERVER does not take it either.
    let without = payload(
        11,
        0,
        vec![entry(
            None,
            "telnet_cleartext_session",
            &[("risk", "credentials_and_data_in_clear")],
        )],
    );
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &without).await,
        Ingest::Rejected("missing_organization")
    );
    assert!(rows(&c.env, &c.org).await.is_empty());
    assert_eq!(counters(&c.env, &c.org, &c.agent).await, (0, 0, 1, 0));
    // Controle positivo: the same event with its organization is stored.
    let with = payload(
        12,
        0,
        vec![entry(
            Some(&c.org),
            "telnet_cleartext_session",
            &[("risk", "credentials_and_data_in_clear")],
        )],
    );
    assert_eq!(send(&c.env, &c.agent, &c.org, &with).await, Ingest::Stored);
    assert_eq!(rows(&c.env, &c.org).await.len(), 1);
}

#[tokio::test]
async fn an_agent_writes_only_for_the_organizations_it_is_bound_to_with_its_current_session() {
    let Some(c) = ctx().await else { return };
    let other = c.env.org("log-b").await;
    let batch = payload(7, 0, vec![entry(None, "shutdown_started", &[])]);
    // Bound to A only: a frame that names B writes nothing in B.
    assert_eq!(
        send(&c.env, &c.agent, &other, &batch).await,
        Ingest::Unavailable
    );
    assert!(rows(&c.env, &other).await.is_empty());
    // A session that is not the current one writes nothing either.
    let stale = agent_logs::ingest(
        &c.env.db.runtime,
        &AgentSession {
            agent_id: &c.agent,
            epoch: 9,
        },
        &c.org,
        &batch,
    )
    .await;
    assert_eq!(stale, Ingest::Unavailable);
    // A revoked binding too.
    {
        let mut tx = c.env.owner().await;
        sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp(),revision=revision+1 WHERE agent_instance_id=$1 AND organization_id=$2")
            .bind(&c.agent).bind(&c.org).execute(&mut *tx).await.expect("revoke");
        tx.commit().await.expect("commit revoke");
    }
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &batch).await,
        Ingest::Unavailable
    );
    assert!(rows(&c.env, &c.org).await.is_empty());
    // Controle positivo: an AGENT bound to B, current session, writes in B.
    let bound = c.env.agent(&other).await;
    assert_eq!(send(&c.env, &bound, &other, &batch).await, Ingest::Stored);
    assert_eq!(rows(&c.env, &other).await.len(), 1);
}

#[tokio::test]
async fn a_malformed_batch_is_refused_and_counted_and_nothing_is_kept() {
    let Some(c) = ctx().await else { return };
    let too_many = payload(
        8,
        0,
        (0..=MAX_ENTRIES)
            .map(|_| entry(None, "shutdown_started", &[]))
            .collect(),
    );
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &too_many).await,
        Ingest::Rejected("too_many_entries")
    );
    assert_eq!(
        send(&c.env, &c.agent, &c.org, b"not a batch").await,
        Ingest::Rejected("bad_magic")
    );
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &vec![b'x'; MAX_BATCH_BYTES + 1]).await,
        Ingest::Rejected("too_large")
    );
    let mut wrong_version = Batch {
        v: 2,
        batch_id: format!("{:032x}", 9_u128),
        dropped: 0,
        entries: vec![],
    }
    .encode()
    .expect("encodes");
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &wrong_version).await,
        Ingest::Rejected("bad_version")
    );
    wrong_version.clear();
    assert!(rows(&c.env, &c.org).await.is_empty());
    assert_eq!(counters(&c.env, &c.org, &c.agent).await, (0, 0, 4, 0));
}

#[tokio::test]
async fn a_suspended_organization_writes_nothing_until_it_is_active_again() {
    let Some(c) = ctx().await else { return };
    let batch = payload(10, 0, vec![entry(None, "shutdown_started", &[])]);
    c.env.set_org_status(&c.org, "suspended").await;
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &batch).await,
        Ingest::Suspended
    );
    assert!(rows(&c.env, &c.org).await.is_empty());
    c.env.set_org_status(&c.org, "active").await;
    assert_eq!(send(&c.env, &c.agent, &c.org, &batch).await, Ingest::Stored);
}

#[tokio::test]
async fn the_rate_is_one_batch_per_ten_seconds_and_600_entries_per_minute() {
    let Some(c) = ctx().await else { return };
    let small = |id: u128| payload(id, 0, vec![entry(None, "shutdown_started", &[])]);
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &small(20)).await,
        Ingest::Stored
    );
    // Right after: refused and counted, not stored.
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &small(21)).await,
        Ingest::RateLimited
    );
    assert_eq!(rows(&c.env, &c.org).await.len(), 1);
    assert_eq!(counters(&c.env, &c.org, &c.agent).await.2, 1);
    // Controle positivo: ten seconds later (the window moved back) it is stored.
    rewind(&c.env, &c.org, &c.agent).await;
    assert_eq!(
        send(&c.env, &c.agent, &c.org, &small(21)).await,
        Ingest::Stored
    );
    // 600 entries per minute: with 2 stored, three batches of 200 would pass 600; the one that does
    // not fit is refused, whole, and counted.
    let full = |id: u128| {
        payload(
            id,
            0,
            (0..MAX_ENTRIES)
                .map(|_| entry(None, "shutdown_started", &[]))
                .collect(),
        )
    };
    let mut stored = 2_i32;
    for id in 30..33 {
        rewind(&c.env, &c.org, &c.agent).await;
        // `rewind` also moves the window start: bring it back inside the minute with a fresh window.
        let mut tx = c.env.owner().await;
        sqlx::query("UPDATE tarantula.agent_log_state SET window_started_at = clock_timestamp(), window_entries = $3 WHERE organization_id=$1 AND agent_instance_id=$2")
            .bind(&c.org).bind(&c.agent).bind(stored).execute(&mut *tx).await.expect("window");
        tx.commit().await.expect("commit window");
        let outcome = send(&c.env, &c.agent, &c.org, &full(id)).await;
        if stored + 200 <= 600 {
            assert_eq!(outcome, Ingest::Stored, "batch {id}");
            stored += 200;
        } else {
            assert_eq!(outcome, Ingest::RateLimited, "batch {id}: {stored} stored");
        }
    }
    assert_eq!(stored, 402);
}

#[tokio::test]
async fn the_ceiling_drops_the_oldest_and_counts_it() {
    let Some(c) = ctx().await else { return };
    // 199 990 rows already there (one batch, bulk-inserted by the owner), and the state that says so.
    {
        let mut tx = c.env.owner().await;
        sqlx::query("INSERT INTO tarantula.agent_log_batches(organization_id,agent_instance_id,batch_id,entry_count) VALUES ($1,$2,$3,1)")
            .bind(&c.org).bind(&c.agent).bind(vec![1_u8; 16]).execute(&mut *tx).await.expect("batch");
        sqlx::query("INSERT INTO tarantula.agent_log_entries(organization_id,agent_instance_id,level,component,code,fields,batch_id) SELECT $1,$2,'info','session','shutdown_started','{}',$3 FROM generate_series(1,199990)")
            .bind(&c.org).bind(&c.agent).bind(vec![1_u8; 16]).execute(&mut *tx).await.expect("bulk");
        sqlx::query("INSERT INTO tarantula.agent_log_state(organization_id,agent_instance_id,stored) VALUES ($1,$2,199990)")
            .bind(&c.org).bind(&c.agent).execute(&mut *tx).await.expect("state");
        tx.commit().await.expect("commit bulk");
    }
    // The 11th oldest (ids of a bulk insert are not contiguous when other tests insert meanwhile).
    let eleventh: i64 = {
        let mut tx = c.env.owner().await;
        sqlx::query_scalar(
            "SELECT id FROM tarantula.agent_log_entries WHERE organization_id=$1 ORDER BY id OFFSET 10 LIMIT 1",
        )
        .bind(&c.org)
        .fetch_one(&mut *tx)
        .await
        .expect("oldest")
    };
    // 20 more: 10 over the ceiling.
    let batch = payload(
        40,
        0,
        (0..20)
            .map(|_| entry(None, "shutdown_complete", &[]))
            .collect(),
    );
    assert_eq!(send(&c.env, &c.agent, &c.org, &batch).await, Ingest::Stored);
    assert_eq!(
        counters(&c.env, &c.org, &c.agent).await,
        (200_000, 0, 0, 10)
    );
    let mut tx = c.env.owner().await;
    let (count, new_oldest): (i64, i64) = sqlx::query_as(
        "SELECT count(*), min(id) FROM tarantula.agent_log_entries WHERE organization_id=$1",
    )
    .bind(&c.org)
    .fetch_one(&mut *tx)
    .await
    .expect("count");
    assert_eq!(count, 200_000);
    assert_eq!(new_oldest, eleventh, "the oldest 10 are the ones that fell");
}

#[tokio::test]
async fn retention_is_thirty_days_by_the_central_instant_and_goes_item_by_item() {
    let Some(c) = ctx().await else { return };
    let failing = c.env.org("log-fail").await;
    let failing_agent = c.env.agent(&failing).await;
    let suspended = c.env.org("log-susp").await;
    let suspended_agent = c.env.agent(&suspended).await;
    // Rows by (received days ago, observed days ago): the AGENT's clock must not decide.
    for (org, agent) in [
        (&c.org, &c.agent),
        (&failing, &failing_agent),
        (&suspended, &suspended_agent),
    ] {
        let mut tx = c.env.owner().await;
        // An old batch (31 days) with one entry, and a recent batch with the other two.
        for (batch, age) in [(2_u8, "31 days"), (3_u8, "1 minute")] {
            sqlx::query(sqlx::AssertSqlSafe(format!("INSERT INTO tarantula.agent_log_batches(organization_id,agent_instance_id,batch_id,received_at,entry_count) VALUES ($1,$2,$3,clock_timestamp()-interval '{age}',1)")))
                .bind(org).bind(agent).bind(vec![batch; 16]).execute(&mut *tx).await.expect("batch");
        }
        for (code, received, observed, batch) in [
            ("job_collected", "31 days", "1 minute", 2_u8), // old by the central instant, new by the AGENT's
            ("job_reported", "29 days", "100 days", 3_u8), // new by the central instant, old by the AGENT's
            ("job_stopped", "1 minute", "1 minute", 3_u8),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!("INSERT INTO tarantula.agent_log_entries(organization_id,agent_instance_id,received_at,observed_at,level,component,code,batch_id) VALUES ($1,$2,clock_timestamp()-interval '{received}',clock_timestamp()-interval '{observed}','info','collector',$3,$4)")))
                .bind(org).bind(agent).bind(code).bind(vec![batch; 16]).execute(&mut *tx).await.expect("row");
        }
        sqlx::query("INSERT INTO tarantula.agent_log_state(organization_id,agent_instance_id,stored) VALUES ($1,$2,3)")
            .bind(org).bind(agent).execute(&mut *tx).await.expect("state");
        tx.commit().await.expect("commit rows");
    }
    // More orphan batches (no entry) than one call of the routine removes (1 000): the loop must go on
    // for them too, not only while ENTRIES hit the limit.
    {
        let mut tx = c.env.owner().await;
        sqlx::query("INSERT INTO tarantula.agent_log_batches(organization_id,agent_instance_id,batch_id,received_at,entry_count) SELECT $1,$2,decode(lpad(to_hex(g), 32, '0'), 'hex'),clock_timestamp()-interval '31 days',0 FROM generate_series(1000,3499) g")
            .bind(&c.org).bind(&c.agent).execute(&mut *tx).await.expect("orphan batches");
        tx.commit().await.expect("commit orphan batches");
    }
    c.env.set_org_status(&suspended, "suspended").await;
    // One organization whose purge FAILS (an item that cannot be removed): the others go on.
    {
        let mut tx = c.env.owner().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE FUNCTION tarantula.test_fail_log_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.organization_id = '{failing}' THEN RAISE EXCEPTION 'injected'; END IF; RETURN OLD; END $$")))
            .execute(&mut *tx).await.expect("function");
        sqlx::query("CREATE TRIGGER a_test_fail BEFORE DELETE ON tarantula.agent_log_entries FOR EACH ROW EXECUTE FUNCTION tarantula.test_fail_log_delete()")
            .execute(&mut *tx).await.expect("trigger");
        tx.commit().await.expect("commit trigger");
    }
    let report = agent_logs::purge_expired(&c.env.db.runtime).await;
    {
        let mut tx = c.env.owner().await;
        sqlx::query("DROP TRIGGER a_test_fail ON tarantula.agent_log_entries")
            .execute(&mut *tx)
            .await
            .expect("drop trigger");
        sqlx::query("DROP FUNCTION tarantula.test_fail_log_delete()")
            .execute(&mut *tx)
            .await
            .expect("drop function");
        tx.commit().await.expect("commit drop");
    }
    assert!(
        report.failures >= 1,
        "the injected failure is counted: {report:?}"
    );
    // The healthy organization: only the one OLD BY THE CENTRAL INSTANT fell, whatever the AGENT said.
    let codes: Vec<String> = rows(&c.env, &c.org)
        .await
        .into_iter()
        .map(|(code, _)| code)
        .collect();
    assert_eq!(codes, ["job_reported", "job_stopped"]);
    assert_eq!(counters(&c.env, &c.org, &c.agent).await.0, 2);
    assert!(
        report.batches_removed >= 2_500,
        "every orphan batch went, not only the first thousand: {report:?}"
    );
    // The batch whose entries are all gone and that is old is gone too (the memory of a replay ends).
    {
        let mut tx = c.env.owner().await;
        let left: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM tarantula.agent_log_batches WHERE organization_id=$1",
        )
        .bind(&c.org)
        .fetch_one(&mut *tx)
        .await
        .expect("batches");
        // Only the recent batch is left: the old ones have no entry and are older than 30 days.
        assert_eq!(left, 1);
    }
    // The failing one kept everything (the failure is its own); the suspended one is left alone (DEC-067).
    assert_eq!(rows(&c.env, &failing).await.len(), 3);
    assert_eq!(rows(&c.env, &suspended).await.len(), 3);
    // Controle positivo: with the failure gone the next purge removes the failing organization's old row.
    let again = agent_logs::purge_expired(&c.env.db.runtime).await;
    assert_eq!(again.failures, 0, "{again:?}");
    assert_eq!(rows(&c.env, &failing).await.len(), 2);
}

#[tokio::test]
async fn a_row_is_immutable_leaves_only_through_the_routines_and_the_application_role_only_reads() {
    let Some(c) = ctx().await else { return };
    let batch = payload(50, 0, vec![entry(None, "shutdown_started", &[])]);
    assert_eq!(send(&c.env, &c.agent, &c.org, &batch).await, Ingest::Stored);
    // The owner: UPDATE and a loose DELETE are refused by the trigger (42501); a DELETE under the
    // maintenance flag (what the routines raise) is the only way out.
    let mut tx = c.env.owner().await;
    let update = sqlx::query(
        "UPDATE tarantula.agent_log_entries SET code='unknown' WHERE organization_id=$1",
    )
    .bind(&c.org)
    .execute(&mut *tx)
    .await
    .expect_err("update refused");
    assert_eq!(sqlstate(&update), "42501");
    drop(tx);
    let mut tx = c.env.owner().await;
    let delete = sqlx::query("DELETE FROM tarantula.agent_log_entries WHERE organization_id=$1")
        .bind(&c.org)
        .execute(&mut *tx)
        .await
        .expect_err("delete refused");
    assert_eq!(sqlstate(&delete), "42501");
    drop(tx);
    let mut tx = c.env.owner().await;
    let batch_delete =
        sqlx::query("DELETE FROM tarantula.agent_log_batches WHERE organization_id=$1")
            .bind(&c.org)
            .execute(&mut *tx)
            .await
            .expect_err("batch delete refused");
    assert_eq!(sqlstate(&batch_delete), "42501");
    drop(tx);
    // TRUNCATE fires no row trigger: it has its own guard, on the three tables, for the owner too. The
    // batches are referenced by the entries, so they go in the same statement (alone, the foreign key
    // refuses first). The tests of this file share the database: a lock cycle with one of them (40P01)
    // is not the answer being asked about, so it is tried again.
    for statement in [
        "TRUNCATE tarantula.agent_log_entries",
        "TRUNCATE tarantula.agent_log_batches, tarantula.agent_log_entries",
        "TRUNCATE tarantula.agent_log_state",
    ] {
        let mut state = String::new();
        for _ in 0..20 {
            let mut tx = c.env.owner().await;
            let truncate = sqlx::query(statement)
                .execute(&mut *tx)
                .await
                .expect_err(statement);
            state = sqlstate(&truncate);
            drop(tx);
            if state != "40P01" {
                break;
            }
        }
        assert_eq!(state, "42501", "{statement}");
    }
    // The retention finds who to purge by the BATCHES (indexed by age), never by walking the entries.
    let mut tx = c.env.owner().await;
    let source: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc WHERE proname = 'agent_log_purge_targets' AND pronamespace = 'tarantula'::regnamespace",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("source");
    assert!(source.contains("agent_log_batches") && !source.contains("agent_log_entries"));
    drop(tx);
    let mut tx = c.env.owner().await;
    sqlx::query("SELECT set_config('tarantula.agent_log_maintenance','on',true)")
        .execute(&mut *tx)
        .await
        .expect("flag");
    let removed = sqlx::query("DELETE FROM tarantula.agent_log_entries WHERE organization_id=$1")
        .bind(&c.org)
        .execute(&mut *tx)
        .await
        .expect("the maintenance flag allows it")
        .rows_affected();
    assert_eq!(removed, 1);
    drop(tx);
    // The application role: it reads, and it can neither write nor delete.
    let admin = c
        .env
        .person("log-rt-admin", Some((&c.org, "organization_administrator")))
        .await;
    for sql in [
        "INSERT INTO tarantula.agent_log_entries(organization_id,agent_instance_id,level,component,code,batch_id) VALUES ('x','x','info','session','x','x')",
        "UPDATE tarantula.agent_log_entries SET code='unknown'",
        "DELETE FROM tarantula.agent_log_entries",
        "DELETE FROM tarantula.agent_log_batches",
        "UPDATE tarantula.agent_log_state SET stored=0",
        "SELECT * FROM tarantula.agent_log_batches",
    ] {
        let mut tx = c.env.runtime_tx(&admin, false, &c.org).await;
        let error = sqlx::query(sql).execute(&mut *tx).await.expect_err(sql);
        assert_eq!(sqlstate(&error), "42501", "{sql}");
    }
}

#[tokio::test]
async fn row_security_lets_in_only_administrators_and_operators_of_the_active_organization() {
    let Some(c) = ctx().await else { return };
    let other = c.env.org("log-b").await;
    let admin = c
        .env
        .person(
            "log-rls-admin",
            Some((&c.org, "organization_administrator")),
        )
        .await;
    let operator = c.env.person("log-rls-op", Some((&c.org, "operator"))).await;
    let reader = c.env.person("log-rls-rd", Some((&c.org, "reader"))).await;
    let outsider = c
        .env
        .person("log-rls-out", Some((&other, "organization_administrator")))
        .await;
    let global = c.env.global_person("log-rls-global").await;
    let batch = payload(
        60,
        0,
        vec![
            entry(None, "shutdown_started", &[]),
            entry(None, "shutdown_complete", &[]),
        ],
    );
    assert_eq!(send(&c.env, &c.agent, &c.org, &batch).await, Ingest::Stored);
    let visible = |who: &org_fixture::Person, global_context: bool, org: &str| {
        let env = &c.env;
        let who = who.clone();
        let org = org.to_owned();
        let target = c.org.clone();
        async move {
            let mut tx = env.runtime_tx(&who, global_context, &org).await;
            // Always A's rows: what the context lets in is the question, not the rest of the database.
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM tarantula.agent_log_entries WHERE organization_id=$1",
            )
            .bind(&target)
            .fetch_one(&mut *tx)
            .await
            .expect("count")
        }
    };
    assert_eq!(visible(&admin, false, &c.org).await, 2);
    assert_eq!(visible(&operator, false, &c.org).await, 2);
    assert_eq!(visible(&global, true, &c.org).await, 2);
    // A reader sees none of it, a member of another organization sees none of it (even when it asks
    // with A's context: it is not a member there), and A's administrator cannot see through B.
    assert_eq!(visible(&reader, false, &c.org).await, 0);
    assert_eq!(visible(&outsider, false, &c.org).await, 0);
    assert_eq!(visible(&outsider, false, &other).await, 0);
    assert_eq!(visible(&admin, false, &other).await, 0);
    // A suspended organization is not read by its members (the global administrator still does).
    c.env.set_org_status(&c.org, "suspended").await;
    assert_eq!(visible(&admin, false, &c.org).await, 0);
    assert_eq!(visible(&global, true, &c.org).await, 2);
}
