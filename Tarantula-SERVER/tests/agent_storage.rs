//! FIM-B (REQ-019, DEC-025, DEC-138): the state of the AGENT's volume, told by the AGENT in `LogBatch.storage`, kept
//! by the SERVER and shown by the AGENT API. Real PostgreSQL. What this proves: the last state replaces the earlier
//! one; it is kept per (organization, AGENT) so a shared AGENT's state reaches each organization only through its own
//! vinculo and an organization that never heard it reads `null`; every member reads it (readers included); a
//! vinculo that ended shows nothing; and the remote is not trusted (vocabulary, bound, current session, binding,
//! suspended organization), at the Rust edge AND in the table.

mod common;
mod org_fixture;

use axum::http::StatusCode;
use org_fixture::{Env, Person};
use serde_json::{Value, json};
use tarantula_contracts::{agent_log::MAX_STORAGE_FREE_MIB, agent_session::StorageStatus};
use tarantula_server::{
    agent_logs::{self, Ingest},
    dispatch::AgentSession,
};

fn status(level: &str, free_mib: u64, paused: bool) -> StorageStatus {
    StorageStatus {
        level: level.to_owned(),
        free_mib,
        collection_paused: paused,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn tell(
    env: &Env,
    agent: &[u8],
    epoch: i64,
    organization: &str,
    storage: &StorageStatus,
) -> Ingest {
    agent_logs::record_storage(
        &env.db.runtime,
        &AgentSession {
            agent_id: agent,
            epoch,
        },
        organization,
        storage,
    )
    .await
}

async fn rows(env: &Env, organization: &str) -> i64 {
    let mut tx = env.owner().await;
    let count = sqlx::query_scalar(
        "SELECT count(*) FROM tarantula.agent_storage_state WHERE organization_id=$1",
    )
    .bind(organization)
    .fetch_one(&mut *tx)
    .await
    .expect("rows");
    tx.commit().await.expect("commit rows");
    count
}

async fn read(env: &Env, org: &str, agent: &[u8], who: &Person) -> Value {
    let (code, _, body) = env
        .call(
            "GET",
            &format!("/api/v1/organizations/{org}/agents/{}", hex(agent)),
            Some(&who.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    body
}

#[tokio::test]
async fn the_last_state_replaces_the_earlier_one_and_each_organization_reads_only_its_own() {
    let Some(env) = Env::new().await else { return };
    let (org_a, org_b) = (env.org("storage-a").await, env.org("storage-b").await);
    let reader_a = env.person("storage-rd-a", Some((&org_a, "reader"))).await;
    let admin_b = env
        .person("storage-ad-b", Some((&org_b, "organization_administrator")))
        .await;
    // One shared AGENT, bound to both organizations.
    let agent = env.agent(&org_a).await;
    let mut tx = env.owner().await;
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(&agent)
        .bind(&org_b)
        .execute(&mut *tx)
        .await
        .expect("bind to the second organization");
    tx.commit().await.expect("commit bind");

    // Never reported: `null`, not a guess.
    assert_eq!(
        read(&env, &org_a, &agent, &reader_a).await["storage"],
        Value::Null
    );

    assert_eq!(
        tell(&env, &agent, 1, &org_a, &status("full", 9, true)).await,
        Ingest::Stored
    );
    let seen = read(&env, &org_a, &agent, &reader_a).await["storage"].clone();
    assert_eq!(
        (
            &seen["level"],
            &seen["free_mib"],
            &seen["collection_paused"]
        ),
        (&json!("full"), &json!(9), &json!(true))
    );
    // The instant is the SERVER's (an integer recent enough), never something the AGENT said.
    assert!(seen["reported_at_unix_seconds"].as_i64().unwrap() > 1_700_000_000);

    // Isolation by organization: the same AGENT, but the other organization never heard it.
    assert_eq!(
        read(&env, &org_b, &agent, &admin_b).await["storage"],
        Value::Null
    );
    assert_eq!(
        tell(&env, &agent, 1, &org_b, &status("ok", 80, false)).await,
        Ingest::Stored
    );
    assert_eq!(
        read(&env, &org_b, &agent, &admin_b).await["storage"]["level"],
        "ok"
    );
    assert_eq!(
        read(&env, &org_a, &agent, &reader_a).await["storage"]["level"],
        "full"
    );

    // The last state replaces the earlier one: one row per (organization, AGENT), never a history.
    assert_eq!(
        tell(&env, &agent, 1, &org_a, &status("low", 12, false)).await,
        Ingest::Stored
    );
    let replaced = read(&env, &org_a, &agent, &reader_a).await["storage"].clone();
    assert_eq!(
        (
            &replaced["level"],
            &replaced["free_mib"],
            &replaced["collection_paused"]
        ),
        (&json!("low"), &json!(12), &json!(false))
    );
    assert_eq!(rows(&env, &org_a).await, 1);

    // The list carries it too.
    let (_, _, page) = env
        .call(
            "GET",
            &format!("/api/v1/organizations/{org_a}/agents"),
            Some(&reader_a.token),
            &[],
            Value::Null,
        )
        .await;
    assert_eq!(page["data"][0]["storage"]["level"], "low");

    // A vinculo that ended shows nothing, although the row is still there.
    let mut tx = env.owner().await;
    sqlx::query("UPDATE tarantula.agent_organization_bindings SET status='revoked',revoked_at=clock_timestamp() WHERE agent_instance_id=$1 AND organization_id=$2")
        .bind(&agent)
        .bind(&org_a)
        .execute(&mut *tx)
        .await
        .expect("revoke");
    tx.commit().await.expect("commit revoke");
    assert_eq!(rows(&env, &org_a).await, 1);
    assert_eq!(
        read(&env, &org_a, &agent, &reader_a).await["storage"],
        Value::Null
    );
}

#[tokio::test]
async fn a_report_outside_the_vocabulary_or_from_the_wrong_session_or_for_a_suspended_organization_writes_nothing()
 {
    let Some(env) = Env::new().await else { return };
    let org = env.org("storage-hostile").await;
    let other = env.org("storage-hostile-other").await;
    let agent = env.agent(&org).await;

    // Controle positivo: the same AGENT, session and organization, with a valid state, is stored.
    assert_eq!(
        tell(&env, &agent, 1, &org, &status("ok", 50, false)).await,
        Ingest::Stored
    );
    assert_eq!(rows(&env, &org).await, 1);

    // The vocabulary is closed and the free space has a ceiling: refused at the Rust edge, nothing changes.
    for bad in [
        status("critical", 1, false),
        status("OK", 1, false),
        status("", 1, false),
        status("full", MAX_STORAGE_FREE_MIB + 1, true),
        status("full", u64::MAX, true),
    ] {
        assert!(
            matches!(tell(&env, &agent, 1, &org, &bad).await, Ingest::Rejected(_)),
            "{bad:?}"
        );
    }
    // Each refused state is counted like a refused log batch (the valid one was not): the loss shows on the log screen.
    let mut tx = env.owner().await;
    let refused: i64 = sqlx::query_scalar(
        "SELECT rejected_batches FROM tarantula.agent_log_state WHERE organization_id=$1 AND agent_instance_id=$2",
    )
    .bind(&org)
    .bind(&agent)
    .fetch_one(&mut *tx)
    .await
    .expect("counter");
    tx.commit().await.expect("commit counter");
    assert_eq!(refused, 5);
    // The table repeats the rule for anything that reaches it another way (the owner included).
    let mut tx = env.owner().await;
    let error = sqlx::query("INSERT INTO tarantula.agent_storage_state(organization_id,agent_instance_id,level,free_mib,collection_paused) VALUES ($1,$2,'critical',1,false) ON CONFLICT (organization_id,agent_instance_id) DO UPDATE SET level='critical'")
        .bind(&org)
        .bind(&agent)
        .execute(&mut *tx)
        .await
        .expect_err("level outside the vocabulary");
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23514")
    );
    drop(tx);
    let mut tx = env.owner().await;
    let error = sqlx::query(
        "UPDATE tarantula.agent_storage_state SET free_mib=1073741825 WHERE organization_id=$1",
    )
    .bind(&org)
    .execute(&mut *tx)
    .await
    .expect_err("free space above the ceiling");
    assert_eq!(
        error.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23514")
    );
    drop(tx);

    // A session that is not the current one, and an AGENT that is not bound to the organization, write nothing.
    assert_eq!(
        tell(&env, &agent, 2, &org, &status("full", 1, true)).await,
        Ingest::Unavailable
    );
    assert_eq!(
        tell(&env, &agent, 1, &other, &status("full", 1, true)).await,
        Ingest::Unavailable
    );
    assert_eq!(rows(&env, &other).await, 0);

    // The state is still the one told by the valid report.
    let mut tx = env.owner().await;
    let (level, free): (String, i64) = sqlx::query_as(
        "SELECT level,free_mib FROM tarantula.agent_storage_state WHERE organization_id=$1",
    )
    .bind(&org)
    .fetch_one(&mut *tx)
    .await
    .expect("state");
    tx.commit().await.expect("commit state");
    assert_eq!((level.as_str(), free), ("ok", 50));

    // A suspended organization writes nothing (DEC-067).
    env.set_org_status(&org, "suspended").await;
    assert_eq!(
        tell(&env, &agent, 1, &org, &status("full", 1, true)).await,
        Ingest::Suspended
    );
    let mut tx = env.owner().await;
    let level: String = sqlx::query_scalar(
        "SELECT level FROM tarantula.agent_storage_state WHERE organization_id=$1",
    )
    .bind(&org)
    .fetch_one(&mut *tx)
    .await
    .expect("state");
    assert_eq!(level, "ok");
}

#[tokio::test]
async fn the_application_role_reaches_the_state_only_through_the_routines() {
    let Some(env) = Env::new().await else { return };
    let org = env.org("storage-rt").await;
    let admin = env
        .person(
            "storage-rt-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    let agent = env.agent(&org).await;
    assert_eq!(
        tell(&env, &agent, 1, &org, &status("full", 3, true)).await,
        Ingest::Stored
    );
    for sql in [
        "SELECT * FROM tarantula.agent_storage_state",
        "UPDATE tarantula.agent_storage_state SET level='ok'",
        "DELETE FROM tarantula.agent_storage_state",
        "INSERT INTO tarantula.agent_storage_state(organization_id,agent_instance_id,level,free_mib,collection_paused) VALUES ('x','x','ok',1,false)",
    ] {
        let mut tx = env.runtime_tx(&admin, false, &org).await;
        let error = sqlx::query(sql).execute(&mut *tx).await.expect_err(sql);
        assert_eq!(
            error.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    // The read routine repeats the access check: a context with no live session of that user reads nothing.
    let forged = env.person("storage-forged", None).await;
    let mut tx = env.runtime_tx(&forged, false, &org).await;
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.agent_storage_states($1,$2)")
            .bind(&org)
            .bind(vec![agent.clone()])
            .fetch_one(&mut *tx)
            .await
            .expect("routine");
    assert_eq!(leaked, 0);
}

/// The write routine does not rest on the Rust edge: called directly it still needs the organization context of the
/// frame (PTA20) and the CURRENT session of an AGENT bound to it (PTA01), and the table's own bound (22023).
#[tokio::test]
async fn the_write_routine_checks_the_context_the_session_and_the_values_by_itself() {
    let Some(env) = Env::new().await else { return };
    let (org, other) = (
        env.org("storage-gate").await,
        env.org("storage-gate-other").await,
    );
    let person = env
        .person(
            "storage-gate-admin",
            Some((&org, "organization_administrator")),
        )
        .await;
    let agent = env.agent(&org).await;
    let call =
        |epoch: i64, organization: String, context: String, level: &'static str, free: i64| {
            let (env, person, agent) = (&env, &person, agent.clone());
            async move {
                let mut tx = env.runtime_tx(person, false, &context).await;
                let answer = sqlx::query_scalar::<_, String>(
                    "SELECT tarantula.agent_storage_report($1,$2,$3,$4,$5,false)",
                )
                .bind(agent)
                .bind(epoch)
                .bind(organization)
                .bind(level)
                .bind(free)
                .fetch_one(&mut *tx)
                .await;
                answer.map_err(|e| {
                    e.as_database_error()
                        .and_then(|d| d.code())
                        .map(|c| c.into_owned())
                        .unwrap_or_default()
                })
            }
        };
    // Controle positivo: right context, current session, valid values.
    assert_eq!(
        call(1, org.clone(), org.clone(), "ok", 5).await,
        Ok("ok".to_owned())
    );
    assert_eq!(
        call(1, org.clone(), other.clone(), "ok", 5).await,
        Err("PTA20".to_owned()),
        "context of another organization"
    );
    assert_eq!(
        call(2, org.clone(), org.clone(), "ok", 5).await,
        Err("PTA01".to_owned()),
        "a session that is not the current one"
    );
    assert_eq!(
        call(1, other.clone(), other.clone(), "ok", 5).await,
        Err("PTA01".to_owned()),
        "an AGENT not bound to the organization"
    );
    assert_eq!(
        call(1, org.clone(), org.clone(), "critical", 5).await,
        Err("22023".to_owned())
    );
    assert_eq!(
        call(1, org.clone(), org.clone(), "ok", 1_073_741_825).await,
        Err("22023".to_owned())
    );
}
