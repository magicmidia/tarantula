//! F4b/F4c: the AGENT-path routines (enrollment, schedule delivery, status ingestion) run on a
//! certificate identity and no user session. They must work with a NON-superuser database owner
//! (forced RLS applies to it), restore the caller's context, and keep their `_impl` bodies and the
//! owner-role policies out of the runtime role's reach.

mod common;

use common::*;
use sqlx::{Acquire, PgPool, Postgres, Transaction};

fn sqlstate<T: std::fmt::Debug>(result: Result<T, sqlx::Error>) -> String {
    match result {
        Err(sqlx::Error::Database(error)) => error
            .code()
            .map(|code| code.to_string())
            .unwrap_or_default(),
        other => panic!("expected a database error, got {other:?}"),
    }
}

async fn global(pool: &PgPool) -> Transaction<'_, Postgres> {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

struct Fixture {
    organization_id: String,
    asset_id: String,
    agent_id: Vec<u8>,
    event_id: Vec<u8>,
}

/// Organization, active asset with a management address, agent identity and binding, one active
/// schedule and one durable receipt, all inserted by the owner in global context.
async fn fixture(db: &Db) -> Fixture {
    let label = random_hex();
    let creator = insert_user(&db.migration, &format!("agentpath-{label}"), true).await;
    let raw = hex_bytes(&label);
    let agent_id: Vec<u8> = raw[..12]
        .iter()
        .chain(&[0xA1, 0xA2, 0xA3, 0xA4])
        .copied()
        .collect();
    let event_id: Vec<u8> = raw[..12]
        .iter()
        .chain(&[0xE1, 0xE2, 0xE3, 0xE4])
        .copied()
        .collect();
    let mut transaction = global(&db.migration).await;
    let organization_id: String =
        sqlx::query_scalar("INSERT INTO tarantula.organizations(name) VALUES ($1) RETURNING id")
            .bind(format!("agentpath-{label}"))
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    let asset_id: String = sqlx::query_scalar("INSERT INTO tarantula.assets(organization_id,hostname,display_name,management_ip,status) VALUES ($1,$2,$2,'127.0.0.1','active') RETURNING id")
        .bind(&organization_id)
        .bind(format!("agentpath-{label}"))
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    let mut certificate = vec![0xCC_u8; 32];
    certificate[..12].copy_from_slice(&raw[..12]);
    sqlx::query("INSERT INTO tarantula.agent_identities(agent_instance_id,certificate_sha256) VALUES ($1,$2)")
        .bind(&agent_id)
        .bind(&certificate)
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_organization_bindings(agent_instance_id,organization_id) VALUES ($1,$2)")
        .bind(&agent_id)
        .bind(&organization_id)
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.agent_status_schedules(schedule_id,organization_id,agent_instance_id,asset_id,port,interval_seconds,next_due_at,expires_at,timeout_millis,created_by) VALUES ($1,$2,$3,$4,22,60,clock_timestamp(),clock_timestamp()+interval '1 hour',2000,$5)")
        .bind(format!("sched-{label}"))
        .bind(&organization_id)
        .bind(&agent_id)
        .bind(&asset_id)
        .bind(&creator)
        .execute(&mut *transaction)
        .await
        .unwrap();
    let payload = vec![0x5A_u8; 32];
    sqlx::query("INSERT INTO tarantula.agent_event_receipts(organization_id,agent_instance_id,event_id,payload_sha256,origin_boot_id,observed_at_unix_seconds,binding_revision,artifact_key,central_commit_id) VALUES ($1,$2,$3,$4,$5,1,1,encode(sha256(convert_to($1,'UTF8')),'hex')||encode($3,'hex')||encode($4,'hex'),$6)")
        .bind(&organization_id)
        .bind(&agent_id)
        .bind(&event_id)
        .bind(&payload)
        .bind(vec![0x0B_u8; 16])
        .bind(raw[..16.min(raw.len())].iter().cycle().take(16).copied().collect::<Vec<u8>>())
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    Fixture {
        organization_id,
        asset_id,
        agent_id,
        event_id,
    }
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

async fn setting(transaction: &mut Transaction<'_, Postgres>) -> Option<String> {
    sqlx::query_scalar("SELECT current_setting('tarantula.global_administrator', true)")
        .fetch_one(&mut **transaction)
        .await
        .unwrap()
}

async fn visible_organizations(transaction: &mut Transaction<'_, Postgres>) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM tarantula.organizations")
        .fetch_one(&mut **transaction)
        .await
        .unwrap()
}

#[tokio::test]
async fn agent_path_routines_work_without_a_user_context_and_restore_the_caller_context() {
    let Some(db) = database().await else { return };
    let fx = fixture(&db).await;
    // A pre-issued enrollment grant for a different, not yet enrolled agent.
    let token_hash = hex_bytes(&format!("{}{}", random_hex(), random_hex()))
        .into_iter()
        .chain(std::iter::repeat(0x77))
        .take(32)
        .collect::<Vec<u8>>();
    let new_agent = vec![0xD4_u8; 16];
    let new_certificate = vec![0xD5_u8; 32];
    {
        let mut transaction = global(&db.migration).await;
        let issuer: String = sqlx::query_scalar("SELECT id FROM tarantula.users LIMIT 1")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes')")
            .bind(random_hex() + "00000000")
            .bind(&fx.organization_id)
            .bind(&token_hash)
            .bind(issuer)
            .execute(&mut *transaction)
            .await
            .unwrap();
        transaction.commit().await.unwrap();
    }

    let mut transaction = db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','false',true), set_config('tarantula.user_id','',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(
        visible_organizations(&mut transaction).await,
        0,
        "baseline: restricted"
    );

    // Schedule delivery: found without any user context, then the context is back to normal.
    let schedules: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT schedule_id, host, status FROM tarantula.assigned_agent_status_schedules($1,1,ARRAY[$2]::text[])",
    )
    .bind(&fx.agent_id)
    .bind(&fx.organization_id)
    .fetch_all(&mut *transaction)
    .await
    .unwrap();
    assert_eq!(schedules.len(), 1, "{schedules:?}");
    assert_eq!(
        (schedules[0].1.as_str(), schedules[0].2.as_str()),
        ("127.0.0.1", "active")
    );
    assert_eq!(setting(&mut transaction).await.as_deref(), Some("false"));
    assert_eq!(
        visible_organizations(&mut transaction).await,
        0,
        "still restricted"
    );

    // Status ingestion updates the asset and records the event.
    sqlx::query("SELECT tarantula.apply_agent_asset_status($1,$2,$3,$4,'degraded')")
        .bind(&fx.agent_id)
        .bind(&fx.organization_id)
        .bind(&fx.event_id)
        .bind(&fx.asset_id)
        .execute(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(setting(&mut transaction).await.as_deref(), Some("false"));
    assert_eq!(
        visible_organizations(&mut transaction).await,
        0,
        "still restricted"
    );

    // Enrollment consumption.
    let enrolled: (Vec<u8>, i64, String) = sqlx::query_as("SELECT agent_instance_id,session_epoch,organization_id FROM tarantula.consume_agent_enrollment_grant($1,$2,$3,$4)")
        .bind(&token_hash)
        .bind(&new_agent)
        .bind(&new_certificate)
        .bind(&fx.organization_id)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(enrolled.0, new_agent);
    assert_eq!(setting(&mut transaction).await.as_deref(), Some("false"));
    assert_eq!(
        visible_organizations(&mut transaction).await,
        0,
        "still restricted"
    );

    // The same wrappers called with no prior setting at all leave it empty, never 'true'.
    transaction.commit().await.unwrap();
    let mut fresh = db.runtime.begin().await.unwrap();
    sqlx::query("SELECT * FROM tarantula.assigned_agent_status_schedules($1,1,ARRAY[$2]::text[])")
        .bind(&fx.agent_id)
        .bind(&fx.organization_id)
        .fetch_all(&mut *fresh)
        .await
        .unwrap();
    assert_ne!(setting(&mut fresh).await.as_deref(), Some("true"));
    fresh.rollback().await.unwrap();

    // The asset observation was committed with the right status.
    let mut check = global(&db.migration).await;
    let observed: String =
        sqlx::query_scalar("SELECT observed_status FROM tarantula.assets WHERE id=$1")
            .bind(&fx.asset_id)
            .fetch_one(&mut *check)
            .await
            .unwrap();
    assert_eq!(observed, "degraded");
    check.rollback().await.unwrap();

    // Authorization inside the routines is unchanged: another agent's receipt is refused.
    let other_agent = vec![0xEE_u8; 16];
    let denied = sqlx::query("SELECT tarantula.apply_agent_asset_status($1,$2,$3,$4,'reachable')")
        .bind(&other_agent)
        .bind(&fx.organization_id)
        .bind(&fx.event_id)
        .bind(&fx.asset_id)
        .execute(&db.runtime)
        .await;
    assert_eq!(sqlstate(denied), "PTA04");
}

#[tokio::test]
async fn implementation_routines_are_closed_to_the_runtime_role_and_to_public() {
    let Some(db) = database().await else { return };
    let rows: Vec<(String, bool, bool, bool)> = sqlx::query_as(
        "SELECT p.proname::text, \
                has_function_privilege('tarantula_runtime', p.oid, 'EXECUTE'), \
                EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE a.grantee = 0), \
                has_function_privilege('tarantula_runtime', (regexp_replace(p.oid::regprocedure::text, '_impl\\(', '(', 'g'))::regprocedure, 'EXECUTE') \
         FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'tarantula' AND p.proname LIKE '%\\_impl' ORDER BY 1",
    )
    .fetch_all(&db.migration)
    .await
    .unwrap();
    let names: Vec<&str> = rows.iter().map(|row| row.0.as_str()).collect();
    assert_eq!(
        names,
        [
            "apply_agent_asset_status_impl",
            "assigned_agent_status_schedules_impl",
            "consume_agent_enrollment_grant_impl"
        ],
        "every wrapped routine must be listed here (and closed)"
    );
    for (name, runtime_can, public_can, wrapper_callable) in &rows {
        assert!(
            !runtime_can,
            "{name}: tarantula_runtime must not execute it"
        );
        assert!(!public_can, "{name}: PUBLIC must not execute it");
        assert!(
            wrapper_callable,
            "{name}: the public wrapper stays callable"
        );
    }

    // And the database says so with a permission error, not just some failure.
    let token = vec![0x11_u8; 32];
    let attempts = [
        sqlx::query("SELECT * FROM tarantula.consume_agent_enrollment_grant_impl($1,$2,$3,'x')")
            .bind(&token)
            .bind(vec![0x22_u8; 16])
            .bind(&token)
            .execute(&db.runtime)
            .await,
        sqlx::query(
            "SELECT * FROM tarantula.assigned_agent_status_schedules_impl($1,1,ARRAY['x']::text[])",
        )
        .bind(vec![0x22_u8; 16])
        .execute(&db.runtime)
        .await,
        sqlx::query("SELECT tarantula.apply_agent_asset_status_impl($1,'x',$2,'y','reachable')")
            .bind(vec![0x22_u8; 16])
            .bind(vec![0x33_u8; 16])
            .execute(&db.runtime)
            .await,
    ];
    for attempt in attempts {
        assert_eq!(sqlstate(attempt), "42501");
    }
}

#[tokio::test]
async fn owner_role_policies_admit_only_the_table_owner() {
    let Some(db) = database().await else { return };
    let policies: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT tablename::text, policyname::text, qual, with_check FROM pg_policies \
         WHERE schemaname = 'tarantula' AND policyname IN ('agent_enrollment_grants_owner_role','agent_asset_status_events_owner_role') ORDER BY 1",
    )
    .fetch_all(&db.migration)
    .await
    .unwrap();
    assert_eq!(policies.len(), 2, "{policies:?}");
    for (table, name, qual, with_check) in &policies {
        for expression in [qual, with_check] {
            let text = expression
                .clone()
                .unwrap_or_else(|| panic!("{name} lacks an expression"));
            assert!(
                text.contains("CURRENT_USER") && text.contains("relowner") && text.contains(table),
                "{name}: expected an owner-of-{table} test, got {text}"
            );
            assert!(
                !text.contains("tarantula_runtime") && !text.to_lowercase().contains("true"),
                "{name}: must not mention the runtime role or be unconditional: {text}"
            );
        }
        assert_eq!(
            qual, with_check,
            "{name}: read and write scopes are the same"
        );
    }

    // Behavior. Rows exist in both tables: a grant (owner fixture) and a status event (through the
    // wrapper, as the AGENT path does).
    let fx = fixture(&db).await;
    {
        let mut transaction = global(&db.migration).await;
        let issuer: String = sqlx::query_scalar("SELECT id FROM tarantula.users LIMIT 1")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        sqlx::query("INSERT INTO tarantula.agent_enrollment_grants(grant_id,organization_id,token_sha256,issued_by,expires_at) VALUES ($1,$2,$3,$4,clock_timestamp()+interval '10 minutes')")
            .bind(random_hex() + "11111111")
            .bind(&fx.organization_id)
            .bind(hex_bytes(&random_hex()).into_iter().chain(std::iter::repeat(0x66)).take(32).collect::<Vec<u8>>())
            .bind(issuer)
            .execute(&mut *transaction)
            .await
            .unwrap();
        transaction.commit().await.unwrap();
    }
    sqlx::query("SELECT tarantula.apply_agent_asset_status($1,$2,$3,$4,'reachable')")
        .bind(&fx.agent_id)
        .bind(&fx.organization_id)
        .bind(&fx.event_id)
        .bind(&fx.asset_id)
        .execute(&db.runtime)
        .await
        .unwrap();

    // The owner reaches both with no context at all (the owner-role branch is what admits it).
    for table in ["agent_enrollment_grants", "agent_asset_status_events"] {
        let rows: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM tarantula.{table} WHERE organization_id = '{}'",
            fx.organization_id
        )))
        .fetch_one(&db.migration)
        .await
        .unwrap();
        assert_eq!(rows, 1, "{table}: the owner must see its row");
    }

    // A third role (not the owner; it borrows the runtime role's function privileges so the
    // policies can be evaluated) with an explicit SELECT on the tables is NOT admitted, whatever
    // context it forges: it is the policy, not a missing privilege, that hides the rows.
    let Ok(url) = std::env::var("TARANTULA_TEST_SUPERUSER_DATABASE_URL") else {
        skip("TARANTULA_TEST_SUPERUSER_DATABASE_URL is not configured");
        return;
    };
    let admin = PgPool::connect(&url).await.expect("superuser connection");
    let probe = format!("probe_reader_{}", random_hex());
    for statement in [
        format!("CREATE ROLE \"{probe}\" NOLOGIN IN ROLE tarantula_runtime"),
        format!("GRANT USAGE ON SCHEMA tarantula TO \"{probe}\""),
        format!(
            "GRANT SELECT ON tarantula.agent_enrollment_grants, tarantula.agent_asset_status_events TO \"{probe}\""
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&admin)
            .await
            .unwrap();
    }
    let mut counts = Vec::new();
    for table in ["agent_enrollment_grants", "agent_asset_status_events"] {
        let mut forged = admin.begin().await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE \"{probe}\"")))
            .execute(&mut *forged)
            .await
            .unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true), set_config('tarantula.organization_id',$1,true)")
            .bind(&fx.organization_id)
            .execute(&mut *forged)
            .await
            .unwrap();
        let rows: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM tarantula.{table}"
        )))
        .fetch_one(&mut *forged)
        .await
        .unwrap();
        counts.push((table, rows));
        forged.rollback().await.unwrap();
    }
    for statement in [
        format!(
            "REVOKE ALL ON tarantula.agent_enrollment_grants, tarantula.agent_asset_status_events FROM \"{probe}\""
        ),
        format!("REVOKE USAGE ON SCHEMA tarantula FROM \"{probe}\""),
        format!("DROP ROLE \"{probe}\""),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&admin)
            .await
            .unwrap();
    }
    admin.close().await;
    for (table, rows) in counts {
        assert_eq!(rows, 0, "{table}: a non-owner role must see nothing");
    }

    // And the runtime role has no privilege on them at all.
    let mut forged = db.runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *forged)
        .await
        .unwrap();
    for table in ["agent_enrollment_grants", "agent_asset_status_events"] {
        let mut attempt = forged.begin().await.unwrap();
        let denied = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT * FROM tarantula.{table}"
        )))
        .fetch_all(&mut *attempt)
        .await;
        assert_eq!(sqlstate(denied), "42501", "{table}");
    }
}

/// 0029: the recovery-denial audit policy admits only the table owner (the definer routine), is
/// limited to that one event shape, and the routine is callable by the runtime role but not PUBLIC.
#[tokio::test]
async fn recovery_denial_audit_policy_and_routine_are_narrow() {
    let Some(db) = database().await else { return };
    let (command, qual, with_check): (String, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT cmd::text, qual, with_check FROM pg_policies WHERE schemaname = 'tarantula' AND tablename = 'audit_events' AND policyname = 'audit_events_recovery_denied'",
    )
    .fetch_one(&db.migration)
    .await
    .expect("policy audit_events_recovery_denied");
    assert_eq!(command, "INSERT");
    assert_eq!(qual, None, "INSERT policies have no USING expression");
    let text = with_check.expect("WITH CHECK");
    for needle in [
        "CURRENT_USER",
        "relowner",
        "audit_events",
        "account.recovery_denied",
        "denied",
        "organization_id IS NULL",
    ] {
        assert!(text.contains(needle), "{needle} missing from {text}");
    }
    assert!(
        !text.contains("tarantula_runtime") && !text.to_lowercase().contains("true"),
        "must not mention the runtime role or be unconditional: {text}"
    );
    let (public, runtime): (bool, bool) = sqlx::query_as(
        "SELECT has_function_privilege('public', 'tarantula.record_recovery_denial(text,text,text,text)', 'EXECUTE'), has_function_privilege('tarantula_runtime', 'tarantula.record_recovery_denial(text,text,text,text)', 'EXECUTE')",
    )
    .fetch_one(&db.migration)
    .await
    .unwrap();
    assert!(!public, "PUBLIC must not execute record_recovery_denial");
    assert!(runtime, "the runtime role calls it from the console");
}
