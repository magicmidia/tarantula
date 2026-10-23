mod common;

use std::{
    env,
    time::{SystemTime, UNIX_EPOCH},
};

use ring::digest::{SHA256, digest};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_server::{
    credentials::{encrypt_totp_secret, hash_password},
    recovery::{RecoveryRequest, recover_account},
};
use totp_rs::{Algorithm, Builder};

#[tokio::test]
async fn recovery_reactivates_suspended_user_and_revokes_sessions_atomically() {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        common::skip("disposable PostgreSQL credentials are not configured");
        return;
    };
    let migration = PgPool::connect(&migration_url)
        .await
        .expect("migration connection");
    common::assert_owner_enforces_rls(&migration).await;
    let runtime = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .expect("runtime connection");
    common::assert_runtime_login_accepted(&runtime).await;

    let key = [0x42; 32];
    let old_secret = [0x24; 20];
    let new_secret = [0x31; 20];
    let suffix = format!(
        "{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let admin_name = format!("recovery-admin-{suffix}");
    let target_name = format!("recovery-target-{suffix}");
    let session_hash = digest(&SHA256, suffix.as_bytes());
    let password = "correct horse battery staple";
    let mut setup = migration.begin().await.expect("fixture transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true),set_config('tarantula.user_id','',true)")
        .execute(&mut *setup).await.expect("fixture context");
    let admin_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,'Recovery admin',$2,$3,true) RETURNING id")
        .bind(&admin_name).bind(hash_password(password).unwrap()).bind(encrypt_totp_secret(&key,&old_secret).unwrap())
        .fetch_one(&mut *setup).await.expect("admin fixture");
    let target_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,status) VALUES ($1,'Recovery target',$2,$3,'suspended') RETURNING id")
        .bind(&target_name).bind(hash_password(password).unwrap()).bind(encrypt_totp_secret(&key,&old_secret).unwrap())
        .fetch_one(&mut *setup).await.expect("target fixture");
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(session_hash.as_ref()).bind(&target_id).execute(&mut *setup).await.expect("session fixture");
    setup.commit().await.expect("commit fixtures");

    let make_totp = |secret: &[u8], username: &str| {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret.to_vec())
            .with_issuer(Some("Tarantula".to_owned()))
            .with_account_name(username.to_owned())
            .build()
            .unwrap()
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let admin_code = make_totp(&old_secret, &admin_name)
        .generate(now)
        .to_string();
    let new_totp = make_totp(&new_secret, &target_name);
    let target_code = new_totp.generate(now).to_string();
    let invalid_target_code = (0..1_000_000)
        .map(|value| format!("{value:06}"))
        .find(|code| new_totp.check(code, now).is_none())
        .expect("an invalid code exists");
    let invalid_attempt = recover_account(
        &runtime,
        &key,
        RecoveryRequest {
            admin_username: &admin_name,
            admin_password: password,
            admin_code: &admin_code,
            target_username: &target_name,
            new_secret: &new_secret,
            target_code: &invalid_target_code,
        },
    )
    .await;
    assert!(invalid_attempt.is_err());
    let mut unchanged = migration.begin().await.expect("rollback verification");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *unchanged)
        .await
        .expect("verification context");
    let unchanged_status: String =
        sqlx::query_scalar("SELECT status FROM tarantula.users WHERE id=$1")
            .bind(&target_id)
            .fetch_one(&mut *unchanged)
            .await
            .expect("target status");
    let session_revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM tarantula.sessions WHERE user_id=$1",
    )
    .bind(&target_id)
    .fetch_one(&mut *unchanged)
    .await
    .expect("target session status");
    assert_eq!(unchanged_status, "suspended");
    assert!(!session_revoked);
    unchanged.rollback().await.expect("rollback check");
    // DEC-095: the console may hand over names as typed; recovery normalizes before every lookup.
    let typed_admin = format!("  {}  ", admin_name.to_uppercase());
    let typed_target = target_name.to_uppercase();
    recover_account(
        &runtime,
        &key,
        RecoveryRequest {
            admin_username: &typed_admin,
            admin_password: password,
            admin_code: &admin_code,
            target_username: &typed_target,
            new_secret: &new_secret,
            target_code: &target_code,
        },
    )
    .await
    .expect("account recovery");

    let mut check = migration.begin().await.expect("verification transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true),set_config('tarantula.user_id',$1,true)")
        .bind(&admin_id).execute(&mut *check).await.expect("verification context");
    let (status, last_step): (String, i64) =
        sqlx::query_as("SELECT status,last_totp_step FROM tarantula.users WHERE id=$1")
            .bind(&target_id)
            .fetch_one(&mut *check)
            .await
            .expect("recovered user");
    assert_eq!(status, "active");
    assert!(last_step >= 0);
    let is_revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM tarantula.sessions WHERE user_id=$1",
    )
    .bind(&target_id)
    .fetch_one(&mut *check)
    .await
    .expect("revoked session");
    assert!(is_revoked);
    let audited: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM tarantula.audit_events WHERE actor_user_id=$1 AND action='user.recovered' AND details->>'user_id'=$2)")
        .bind(&admin_id).bind(&target_id).fetch_one(&mut *check).await.expect("recovery audit");
    assert!(audited);
    check.rollback().await.expect("rollback verification");
    runtime.close().await;
    migration.close().await;
}

/// The console-recovery revocation routine must not become a way to log out active users.
#[tokio::test]
async fn session_revocation_routine_refuses_active_accounts_and_revokes_suspended_ones() {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        common::skip("disposable PostgreSQL credentials are not configured");
        return;
    };
    let migration = PgPool::connect(&migration_url).await.expect("migration");
    common::assert_owner_enforces_rls(&migration).await;
    let runtime = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .expect("runtime");
    common::assert_runtime_login_accepted(&runtime).await;
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let key = [0x42; 32];
    let mut setup = migration.begin().await.expect("fixture transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *setup)
        .await
        .expect("fixture context");
    let mut ids = Vec::new();
    for (label, status) in [("active", "active"), ("suspended", "suspended")] {
        let id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,status) VALUES ($1,'Routine user',$2,$3,$4) RETURNING id")
            .bind(format!("routine-{label}-{suffix}"))
            .bind(hash_password("correct horse battery staple").unwrap())
            .bind(encrypt_totp_secret(&key, &[0x24; 20]).unwrap())
            .bind(status)
            .fetch_one(&mut *setup).await.expect("user fixture");
        sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
            .bind(digest(&SHA256, format!("{label}-{suffix}").as_bytes()).as_ref())
            .bind(&id)
            .execute(&mut *setup).await.expect("session fixture");
        ids.push(id);
    }
    setup.commit().await.expect("commit fixtures");

    // Even with a forged administrator context the runtime role cannot revoke an active user's session.
    let mut forged = runtime.begin().await.expect("runtime transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *forged)
        .await
        .unwrap();
    let on_active: i32 =
        sqlx::query_scalar("SELECT tarantula.revoke_sessions_of_suspended_user($1)")
            .bind(&ids[0])
            .fetch_one(&mut *forged)
            .await
            .expect("routine call on active user");
    let on_suspended: i32 =
        sqlx::query_scalar("SELECT tarantula.revoke_sessions_of_suspended_user($1)")
            .bind(&ids[1])
            .fetch_one(&mut *forged)
            .await
            .expect("routine call on suspended user");
    forged.commit().await.expect("commit routine calls");
    assert_eq!(on_active, 0);
    assert_eq!(on_suspended, 1);

    let mut check = migration.begin().await.expect("verification");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *check)
        .await
        .unwrap();
    let revoked: Vec<bool> = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM tarantula.sessions WHERE user_id = ANY($1) ORDER BY user_id = $2",
    )
    .bind(&ids)
    .bind(&ids[1])
    .fetch_all(&mut *check)
    .await
    .expect("session states");
    assert_eq!(revoked, vec![false, true]);
    check.rollback().await.unwrap();
    runtime.close().await;
    migration.close().await;
}

/// DEC-062 atomicity: a failure AFTER the session revocation (here the audit insert) must undo the
/// revocation, the reactivation and the consumed administrator code.
#[tokio::test]
async fn failure_after_session_revocation_rolls_everything_back() {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        common::skip("disposable PostgreSQL credentials are not configured");
        return;
    };
    let migration = PgPool::connect(&migration_url).await.expect("migration");
    common::assert_owner_enforces_rls(&migration).await;
    let runtime = PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .expect("runtime");
    common::assert_runtime_login_accepted(&runtime).await;
    let key = [0x42; 32];
    let (old_secret, new_secret) = ([0x24; 20], [0x31; 20]);
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let (admin_name, target_name) = (
        format!("atomic-admin-{suffix}"),
        format!("atomic-target-{suffix}"),
    );
    let password = "correct horse battery staple";
    let mut setup = migration.begin().await.expect("fixture transaction");
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *setup)
        .await
        .unwrap();
    let admin_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator) VALUES ($1,'Atomic admin',$2,$3,true) RETURNING id")
        .bind(&admin_name).bind(hash_password(password).unwrap()).bind(encrypt_totp_secret(&key,&old_secret).unwrap())
        .fetch_one(&mut *setup).await.unwrap();
    let target_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,status,last_totp_step) VALUES ($1,'Atomic target',$2,$3,'suspended',5) RETURNING id")
        .bind(&target_name).bind(hash_password(password).unwrap()).bind(encrypt_totp_secret(&key,&old_secret).unwrap())
        .fetch_one(&mut *setup).await.unwrap();
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(digest(&SHA256, suffix.to_string().as_bytes()).as_ref())
        .bind(&target_id)
        .execute(&mut *setup).await.unwrap();
    // Fails the recovery audit row of this target only, i.e. after the revocation statement.
    sqlx::query("CREATE FUNCTION tarantula.zz_fail_recovery_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced audit failure'; END $$")
        .execute(&mut *setup).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER zz_fail_recovery_audit BEFORE INSERT ON tarantula.audit_events FOR EACH ROW WHEN (NEW.action = 'user.recovered' AND NEW.details->>'user_id' = '{target_id}') EXECUTE FUNCTION tarantula.zz_fail_recovery_audit()"
    )))
    .execute(&mut *setup).await.unwrap();
    setup.commit().await.unwrap();

    let totp = |secret: &[u8], name: &str| {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret.to_vec())
            .with_issuer(Some("Tarantula".to_owned()))
            .with_account_name(name.to_owned())
            .build()
            .unwrap()
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let admin_code = totp(&old_secret, &admin_name).generate(now).to_string();
    let target_code = totp(&new_secret, &target_name).generate(now).to_string();
    let attempt = || {
        recover_account(
            &runtime,
            &key,
            RecoveryRequest {
                admin_username: &admin_name,
                admin_password: password,
                admin_code: &admin_code,
                target_username: &target_name,
                new_secret: &new_secret,
                target_code: &target_code,
            },
        )
    };
    let state = || async {
        let mut check = migration.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *check)
            .await
            .unwrap();
        let target: (String, i64) =
            sqlx::query_as("SELECT status,last_totp_step FROM tarantula.users WHERE id=$1")
                .bind(&target_id)
                .fetch_one(&mut *check)
                .await
                .unwrap();
        let revoked: bool = sqlx::query_scalar(
            "SELECT revoked_at IS NOT NULL FROM tarantula.sessions WHERE user_id=$1",
        )
        .bind(&target_id)
        .fetch_one(&mut *check)
        .await
        .unwrap();
        let admin_step: i64 =
            sqlx::query_scalar("SELECT last_totp_step FROM tarantula.users WHERE id=$1")
                .bind(&admin_id)
                .fetch_one(&mut *check)
                .await
                .unwrap();
        check.rollback().await.unwrap();
        (target, revoked, admin_step)
    };
    let (_, _, admin_step_initial) = state().await;
    let failed = attempt().await;
    assert!(
        failed.is_err(),
        "the forced audit failure must fail the recovery"
    );

    let (target, revoked, admin_step) = state().await;
    assert_eq!(target, ("suspended".to_owned(), 5), "account untouched");
    assert!(
        !revoked,
        "the session revocation must roll back with the rest"
    );
    assert_eq!(
        admin_step, admin_step_initial,
        "the administrator code was not consumed"
    );

    // Without the fault the very same request succeeds, which also proves the administrator's
    // code was not consumed by the failed attempt.
    sqlx::query("DROP TRIGGER zz_fail_recovery_audit ON tarantula.audit_events")
        .execute(&migration)
        .await
        .unwrap();
    sqlx::query("DROP FUNCTION tarantula.zz_fail_recovery_audit()")
        .execute(&migration)
        .await
        .unwrap();
    attempt()
        .await
        .expect("the same request succeeds once the fault is gone");
    let (target, revoked, admin_step) = state().await;
    assert_eq!(target.0, "active");
    assert!(revoked);
    assert!(admin_step > admin_step_initial);
    runtime.close().await;
    migration.close().await;
}

#[derive(Clone, Copy, PartialEq)]
enum AdminCode {
    Valid,
    Wrong,
    Replayed,
}

struct Denied {
    name: &'static str,
    admin_global: bool,
    admin_status: &'static str,
    sent_password: &'static str,
    admin_code: AdminCode,
    target_status: &'static str,
    target_code_valid: bool,
    succeeds: bool,
}

const PASSWORD: &str = "correct horse battery staple";

fn denied(name: &'static str) -> Denied {
    Denied {
        name,
        admin_global: true,
        admin_status: "active",
        sent_password: PASSWORD,
        admin_code: AdminCode::Valid,
        target_status: "suspended",
        target_code_valid: true,
        succeeds: false,
    }
}

/// Every refusal of `recover_account` must be an error AND leave the target suspended with its
/// session alive, the administrator's anti-replay counter untouched and no recovery audit row.
/// The last row is the control: the same fixture with nothing wrong succeeds.
#[tokio::test]
async fn denied_recoveries_fail_and_change_nothing() {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        common::skip("disposable PostgreSQL credentials are not configured");
        return;
    };
    let migration = PgPool::connect(&migration_url).await.expect("migration");
    common::assert_owner_enforces_rls(&migration).await;
    let runtime = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .expect("runtime");
    common::assert_runtime_login_accepted(&runtime).await;

    let key = [0x42; 32];
    let (old_secret, new_secret) = ([0x24; 20], [0x31; 20]);
    let make_totp = |secret: &[u8], name: &str| {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret.to_vec())
            .with_issuer(Some("Tarantula".to_owned()))
            .with_account_name(name.to_owned())
            .build()
            .unwrap()
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cases = [
        Denied {
            sent_password: "not the password at all",
            ..denied("wrong administrator password")
        },
        Denied {
            admin_global: false,
            ..denied("administrator is not global")
        },
        Denied {
            admin_status: "suspended",
            ..denied("administrator is suspended")
        },
        Denied {
            admin_code: AdminCode::Wrong,
            ..denied("wrong administrator TOTP")
        },
        Denied {
            admin_code: AdminCode::Replayed,
            ..denied("replayed administrator TOTP")
        },
        Denied {
            target_status: "active",
            ..denied("target account is active")
        },
        Denied {
            target_code_valid: false,
            ..denied("invalid new TOTP for the target")
        },
        Denied {
            succeeds: true,
            ..denied("control: nothing wrong")
        },
    ];

    for (index, case) in cases.iter().enumerate() {
        let suffix = format!("{}-{index}", common::random_hex());
        let (admin_name, target_name) = (
            format!("deny-admin-{suffix}"),
            format!("deny-target-{suffix}"),
        );
        let admin_step = if case.admin_code == AdminCode::Replayed {
            (now / 30) as i64 + 1
        } else {
            -1
        };
        let mut setup = migration.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *setup)
            .await
            .unwrap();
        let admin_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,is_global_administrator,status,last_totp_step) VALUES ($1,'Deny admin',$2,$3,$4,$5,$6) RETURNING id")
            .bind(&admin_name).bind(hash_password(PASSWORD).unwrap()).bind(encrypt_totp_secret(&key,&old_secret).unwrap())
            .bind(case.admin_global).bind(case.admin_status).bind(admin_step)
            .fetch_one(&mut *setup).await.unwrap();
        let target_id: String = sqlx::query_scalar("INSERT INTO tarantula.users(username,display_name,password_hash,encrypted_totp_secret,status,last_totp_step) VALUES ($1,'Deny target',$2,$3,$4,5) RETURNING id")
            .bind(&target_name).bind(hash_password(PASSWORD).unwrap()).bind(encrypt_totp_secret(&key,&old_secret).unwrap()).bind(case.target_status)
            .fetch_one(&mut *setup).await.unwrap();
        sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
            .bind(digest(&SHA256, suffix.as_bytes()).as_ref())
            .bind(&target_id)
            .execute(&mut *setup).await.unwrap();
        setup.commit().await.unwrap();

        let admin_totp = make_totp(&old_secret, &admin_name);
        let admin_code = match case.admin_code {
            AdminCode::Wrong => (0..1_000_000)
                .map(|value| format!("{value:06}"))
                .find(|code| admin_totp.check(code, now).is_none())
                .unwrap(),
            _ => admin_totp.generate(now).to_string(),
        };
        let new_totp = make_totp(&new_secret, &target_name);
        let target_code = if case.target_code_valid {
            new_totp.generate(now).to_string()
        } else {
            (0..1_000_000)
                .map(|value| format!("{value:06}"))
                .find(|code| new_totp.check(code, now).is_none())
                .unwrap()
        };
        let outcome = recover_account(
            &runtime,
            &key,
            RecoveryRequest {
                admin_username: &admin_name,
                admin_password: case.sent_password,
                admin_code: &admin_code,
                target_username: &target_name,
                new_secret: &new_secret,
                target_code: &target_code,
            },
        )
        .await;

        let mut check = migration.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *check)
            .await
            .unwrap();
        let target: (String, i64) =
            sqlx::query_as("SELECT status,last_totp_step FROM tarantula.users WHERE id=$1")
                .bind(&target_id)
                .fetch_one(&mut *check)
                .await
                .unwrap();
        let revoked: bool = sqlx::query_scalar(
            "SELECT revoked_at IS NOT NULL FROM tarantula.sessions WHERE user_id=$1",
        )
        .bind(&target_id)
        .fetch_one(&mut *check)
        .await
        .unwrap();
        let admin_after: i64 =
            sqlx::query_scalar("SELECT last_totp_step FROM tarantula.users WHERE id=$1")
                .bind(&admin_id)
                .fetch_one(&mut *check)
                .await
                .unwrap();
        let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.audit_events WHERE action='user.recovered' AND details->>'user_id'=$1")
            .bind(&target_id)
            .fetch_one(&mut *check)
            .await
            .unwrap();
        check.rollback().await.unwrap();

        if case.succeeds {
            outcome
                .as_ref()
                .unwrap_or_else(|error| panic!("{}: {error}", case.name));
            assert_eq!(target.0, "active", "{}", case.name);
            assert!(revoked, "{}", case.name);
            assert!(admin_after > admin_step, "{}", case.name);
            assert_eq!(audited, 1, "{}", case.name);
        } else {
            assert!(
                outcome.is_err(),
                "{}: the recovery must be refused",
                case.name
            );
            assert_eq!(
                target.0, case.target_status,
                "{}: target status changed",
                case.name
            );
            assert_eq!(target.1, 5, "{}: target TOTP step changed", case.name);
            assert!(!revoked, "{}: the target session was revoked", case.name);
            assert_eq!(
                admin_after, admin_step,
                "{}: administrator counter changed",
                case.name
            );
            assert_eq!(audited, 0, "{}: a recovery was audited", case.name);
        }
    }
    runtime.close().await;
    migration.close().await;
}

/// The revocation routine restores the caller's context (a raised global flag must not leak into
/// the rest of the transaction).
#[tokio::test]
async fn session_revocation_routine_restores_the_callers_context() {
    let (Ok(migration_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_MIGRATION_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        common::skip("disposable PostgreSQL credentials are not configured");
        return;
    };
    let migration = PgPool::connect(&migration_url).await.expect("migration");
    common::assert_owner_enforces_rls(&migration).await;
    let runtime = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&runtime_url)
        .await
        .expect("runtime");
    common::assert_runtime_login_accepted(&runtime).await;
    let suffix = common::random_hex();
    let user_id = common::insert_user(&migration, &format!("restore-{suffix}"), false).await;
    let mut setup = migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *setup)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.users SET status='suspended' WHERE id=$1")
        .bind(&user_id)
        .execute(&mut *setup)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(digest(&SHA256, suffix.as_bytes()).as_ref())
        .bind(&user_id)
        .execute(&mut *setup)
        .await
        .unwrap();
    setup.commit().await.unwrap();

    let mut transaction = runtime.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','false',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let revoked: i32 = sqlx::query_scalar("SELECT tarantula.revoke_sessions_of_suspended_user($1)")
        .bind(&user_id)
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(revoked, 1);
    let flag: Option<String> =
        sqlx::query_scalar("SELECT current_setting('tarantula.global_administrator', true)")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(flag.as_deref(), Some("false"), "caller context restored");
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM tarantula.users")
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    assert_eq!(visible, 0, "the caller still cannot read accounts");
    transaction.rollback().await.unwrap();
    runtime.close().await;
    migration.close().await;
}

fn code_for(secret: &[u8], account: &str, at: u64) -> String {
    Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.to_vec())
        .with_issuer(Some("Tarantula".to_owned()))
        .with_account_name(account.to_owned())
        .build()
        .unwrap()
        .generate(at)
        .to_string()
}

/// A six-digit code that is not valid for the current step nor its neighbours (skew 1).
fn invalid_code(secret: &[u8], account: &str, now: u64) -> String {
    let valid: Vec<String> = [now.saturating_sub(30), now, now + 30]
        .iter()
        .map(|at| code_for(secret, account, *at))
        .collect();
    (0..1_000_000)
        .map(|value| format!("{value:06}"))
        .find(|code| !valid.contains(code))
        .unwrap()
}

/// Denied-event rows for one target login (normalized), oldest first.
async fn denials(
    migration: &PgPool,
    target_login: &str,
) -> Vec<(Option<String>, serde_json::Value)> {
    let mut transaction = migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query_as("SELECT actor_user_id,details FROM tarantula.audit_events WHERE action='account.recovery_denied' AND outcome='denied' AND details->>'target_login'=$1 ORDER BY occurred_at")
        .bind(target_login)
        .fetch_all(&mut *transaction)
        .await
        .unwrap()
}

/// Denied-event rows whose AUTHENTICATED actor is `actor_id`, oldest first.
async fn denials_by_actor(
    migration: &PgPool,
    actor_id: &str,
) -> Vec<(Option<String>, serde_json::Value)> {
    let mut transaction = migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query_as("SELECT actor_user_id,details FROM tarantula.audit_events WHERE action='account.recovery_denied' AND outcome='denied' AND actor_user_id=$1 ORDER BY occurred_at")
        .bind(actor_id)
        .fetch_all(&mut *transaction)
        .await
        .unwrap()
}

/// Denied-event rows whose `claimed_operator` is `claimed`.
async fn denials_by_claimed(
    migration: &PgPool,
    claimed: &str,
) -> Vec<(Option<String>, serde_json::Value)> {
    let mut transaction = migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query_as("SELECT actor_user_id,details FROM tarantula.audit_events WHERE action='account.recovery_denied' AND details->>'claimed_operator'=$1 ORDER BY occurred_at")
        .bind(claimed)
        .fetch_all(&mut *transaction)
        .await
        .unwrap()
}

async fn case_events(
    migration: &PgPool,
    stored_target: Option<&str>,
    actor_id: &str,
) -> Vec<(Option<String>, serde_json::Value)> {
    match stored_target {
        Some(target) => denials(migration, target).await,
        None => denials_by_actor(migration, actor_id).await,
    }
}

const OPERATOR_REFUSED: &str =
    "Credenciais de administrador global inválidas ou conta indisponível.";

/// DEC-105: every refused console recovery leaves an `account.recovery_denied` event (static
/// reason code, no secrets) in a separate transaction, changes nothing else, and keeps the
/// operator-facing message.
#[tokio::test]
async fn denied_recovery_attempts_are_audited_and_change_nothing() {
    let Some(db) = common::database().await else {
        return;
    };
    let suffix = common::random_hex();
    let (admin, plain, target, active_target) = (
        format!("den-admin-{suffix}"),
        format!("den-plain-{suffix}"),
        format!("den-target-{suffix}"),
        format!("den-active-{suffix}"),
    );
    let admin_id = common::insert_user(&db.migration, &admin, true).await;
    common::insert_user(&db.migration, &plain, false).await;
    let target_id = common::insert_user(&db.migration, &target, false).await;
    common::insert_user(&db.migration, &active_target, false).await;
    let mut setup = db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *setup)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.users SET status='suspended' WHERE id=$1")
        .bind(&target_id)
        .execute(&mut *setup)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tarantula.sessions(token_hash,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(digest(&SHA256, suffix.as_bytes()).as_ref())
        .bind(&target_id)
        .execute(&mut *setup)
        .await
        .unwrap();
    setup.commit().await.unwrap();

    let snapshot = |label: &'static str| {
        let (migration, target_id) = (db.migration.clone(), target_id.clone());
        async move {
            let mut check = migration.begin().await.unwrap();
            sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
                .execute(&mut *check)
                .await
                .unwrap();
            let row: (String, i64, Vec<u8>, i64, bool) = sqlx::query_as("SELECT u.status,u.last_totp_step,u.encrypted_totp_secret,u.revision,(SELECT revoked_at IS NOT NULL FROM tarantula.sessions WHERE user_id=u.id) FROM tarantula.users u WHERE u.id=$1")
                .bind(&target_id)
                .fetch_one(&mut *check)
                .await
                .unwrap_or_else(|error| panic!("{label}: {error}"));
            row
        }
    };
    let target_before = snapshot("before").await;
    assert_eq!(
        (target_before.0.as_str(), target_before.4),
        ("suspended", false)
    );
    let admin_step_before = {
        let mut check = db.migration.begin().await.unwrap();
        sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
            .execute(&mut *check)
            .await
            .unwrap();
        sqlx::query_scalar::<_, i64>("SELECT last_totp_step FROM tarantula.users WHERE id=$1")
            .bind(&admin_id)
            .fetch_one(&mut *check)
            .await
            .unwrap()
    };

    let now = common::now();
    let new_secret = [0x31_u8; 20];
    let good_admin_code = common::totp_code(&admin, now);
    let good_target_code = code_for(&new_secret, &target, now);
    let bad_target_code = invalid_code(&new_secret, &target, now);
    let bad_admin_code = invalid_code(&common::SECRET, &admin, now);
    let (unknown, unknown_target) = (
        format!("den-nobody-{suffix}"),
        format!("den-missing-{suffix}"),
    );

    // `actor` is the AUTHENTICATED operator (None before the password is verified);
    // `claimed` is the typed operator login kept for the unauthenticated reasons only;
    // `stored_target` is None when the typed target is not a well-formed login.
    struct Case<'a> {
        name: &'a str,
        operator: &'a str,
        password: &'a str,
        admin_code: &'a str,
        target_typed: String,
        stored_target: Option<&'a str>,
        target_code: &'a str,
        reason: &'a str,
        actor: Option<&'a str>,
        claimed: Option<&'a str>,
        message: &'a str,
    }
    let upper = |login: &str| format!("  {}  ", login.to_uppercase());
    let wrong_password = "not the password at all";
    #[allow(clippy::too_many_arguments)]
    fn case<'a>(
        name: &'a str,
        operator: &'a str,
        password: &'a str,
        admin_code: &'a str,
        target_typed: String,
        stored_target: Option<&'a str>,
        target_code: &'a str,
        reason: &'a str,
        actor: Option<&'a str>,
        claimed: Option<&'a str>,
        message: &'a str,
    ) -> Case<'a> {
        Case {
            name,
            operator,
            password,
            admin_code,
            target_typed,
            stored_target,
            target_code,
            reason,
            actor,
            claimed,
            message,
        }
    }
    let admin_code_message = "Código TOTP do administrador inválido ou já utilizado.";
    let cases = vec![
        case(
            "wrong password",
            &admin[..],
            wrong_password,
            &good_admin_code[..],
            upper(&target),
            Some(&target[..]),
            &good_target_code[..],
            "invalid_credentials",
            None,
            Some(&admin[..]),
            OPERATOR_REFUSED,
        ),
        case(
            "unknown operator",
            &unknown[..],
            common::PASSWORD,
            &good_admin_code[..],
            upper(&target),
            Some(&target[..]),
            &good_target_code[..],
            "invalid_credentials",
            None,
            Some(&unknown[..]),
            OPERATOR_REFUSED,
        ),
        case(
            "not a global administrator",
            &plain[..],
            common::PASSWORD,
            &good_admin_code[..],
            upper(&target),
            Some(&target[..]),
            &good_target_code[..],
            "not_global_admin",
            None,
            Some(&plain[..]),
            OPERATOR_REFUSED,
        ),
        case(
            "wrong operator code",
            &admin[..],
            common::PASSWORD,
            &bad_admin_code[..],
            upper(&target),
            Some(&target[..]),
            &good_target_code[..],
            "invalid_totp",
            Some(&admin_id[..]),
            None,
            admin_code_message,
        ),
        case(
            "unknown target",
            &admin[..],
            common::PASSWORD,
            &good_admin_code[..],
            upper(&unknown_target),
            Some(&unknown_target[..]),
            &good_target_code[..],
            "target_not_found",
            Some(&admin_id[..]),
            None,
            "Conta-alvo inexistente.",
        ),
        case(
            "target not suspended",
            &admin[..],
            common::PASSWORD,
            &good_admin_code[..],
            upper(&active_target),
            Some(&active_target[..]),
            &good_target_code[..],
            "target_not_suspended",
            Some(&admin_id[..]),
            None,
            "A conta-alvo precisa estar suspensa antes da recuperação.",
        ),
        case(
            "wrong target code",
            &admin[..],
            common::PASSWORD,
            &good_admin_code[..],
            upper(&target),
            Some(&target[..]),
            &bad_target_code[..],
            "invalid_target_totp",
            Some(&admin_id[..]),
            None,
            "Código TOTP inicial inválido.",
        ),
        // Enumeration guard: the operator's own credentials are judged before the target is
        // looked up, so an unknown target never changes the answer to a wrong password or code.
        case(
            "wrong password and unknown target",
            &admin[..],
            wrong_password,
            &good_admin_code[..],
            upper(&unknown_target),
            Some(&unknown_target[..]),
            &good_target_code[..],
            "invalid_credentials",
            None,
            Some(&admin[..]),
            OPERATOR_REFUSED,
        ),
        case(
            "wrong operator code and unknown target",
            &admin[..],
            common::PASSWORD,
            &bad_admin_code[..],
            upper(&unknown_target),
            Some(&unknown_target[..]),
            &good_target_code[..],
            "invalid_totp",
            Some(&admin_id[..]),
            None,
            admin_code_message,
        ),
        // The console hands over raw typed text: malformed logins are refused as unknown accounts
        // and recorded WITHOUT the text (it must not break, nor pollute, the audit trail).
        case(
            "target with NUL",
            &admin[..],
            common::PASSWORD,
            &good_admin_code[..],
            "evil\0target".to_owned(),
            None,
            &good_target_code[..],
            "target_not_found",
            Some(&admin_id[..]),
            None,
            "Conta-alvo inexistente.",
        ),
        case(
            "target with escape sequence",
            &admin[..],
            common::PASSWORD,
            &good_admin_code[..],
            "\x1b[31mred".to_owned(),
            None,
            &good_target_code[..],
            "target_not_found",
            Some(&admin_id[..]),
            None,
            "Conta-alvo inexistente.",
        ),
        case(
            "target with bidi override",
            &admin[..],
            common::PASSWORD,
            &good_admin_code[..],
            "gp\u{202e}txt.name".to_owned(),
            None,
            &good_target_code[..],
            "target_not_found",
            Some(&admin_id[..]),
            None,
            "Conta-alvo inexistente.",
        ),
        case(
            "operator with NUL",
            "ad\0min",
            common::PASSWORD,
            &good_admin_code[..],
            upper(&target),
            Some(&target[..]),
            &good_target_code[..],
            "invalid_credentials",
            None,
            None,
            OPERATOR_REFUSED,
        ),
        case(
            "operator with escape sequence",
            "\x1b[2Jadmin",
            common::PASSWORD,
            &good_admin_code[..],
            upper(&target),
            Some(&target[..]),
            &good_target_code[..],
            "invalid_credentials",
            None,
            None,
            OPERATOR_REFUSED,
        ),
    ];
    for c in cases {
        let before = case_events(&db.migration, c.stored_target, &admin_id)
            .await
            .len();
        let error = recover_account(
            &db.runtime,
            &common::TOTP_KEY,
            RecoveryRequest {
                admin_username: c.operator,
                admin_password: c.password,
                admin_code: c.admin_code,
                target_username: &c.target_typed,
                new_secret: &new_secret,
                target_code: c.target_code,
            },
        )
        .await
        .expect_err(c.name);
        assert_eq!(error.to_string(), c.message, "{}", c.name);
        let rows = case_events(&db.migration, c.stored_target, &admin_id).await;
        assert_eq!(rows.len(), before + 1, "{}: one event per denial", c.name);
        let (event_actor, details) = rows.last().unwrap();
        assert_eq!(event_actor.as_deref(), c.actor, "{}: actor", c.name);
        assert_eq!(details["reason"], c.reason, "{}", c.name);
        assert_eq!(
            details.get("target_login").and_then(|v| v.as_str()),
            c.stored_target,
            "{}",
            c.name
        );
        assert_eq!(
            details.get("claimed_operator").and_then(|v| v.as_str()),
            c.claimed,
            "{}",
            c.name
        );
        // Closed set of keys, and nothing typed leaks beyond the allowed logins.
        let allowed = ["reason", "target_login", "claimed_operator"];
        assert!(
            details
                .as_object()
                .unwrap()
                .keys()
                .all(|key| allowed.contains(&key.as_str())),
            "{}: {details}",
            c.name
        );
        let text = details.to_string();
        for secret in [
            common::PASSWORD,
            c.password,
            "\\u0000",
            "\\u001b",
            "\\u202e",
        ] {
            assert!(!text.contains(secret), "{}: event leaks {secret:?}", c.name);
        }
    }

    // Nothing changed: the target keeps status, TOTP secret, step, revision and its live
    // session, and no refused attempt consumed the operator's TOTP step.
    assert_eq!(snapshot("after").await, target_before);
    let mut check = db.migration.begin().await.unwrap();
    sqlx::query("SELECT set_config('tarantula.global_administrator','true',true)")
        .execute(&mut *check)
        .await
        .unwrap();
    let admin_step: i64 =
        sqlx::query_scalar("SELECT last_totp_step FROM tarantula.users WHERE id=$1")
            .bind(&admin_id)
            .fetch_one(&mut *check)
            .await
            .unwrap();
    assert_eq!(
        admin_step, admin_step_before,
        "refused attempts must not consume the operator's code"
    );
    check.rollback().await.unwrap();

    // A refusal whose audit cannot be written is still a refusal, and says both things. The
    // connection is read-only and the unknown operator is refused before any lock, so only the audit INSERT fails.
    let read_only = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE tarantula_runtime")
                    .execute(&mut *connection)
                    .await?;
                sqlx::query("SET default_transaction_read_only = on")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&env::var("TARANTULA_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    let before = denials(&db.migration, &target).await.len();
    let error = recover_account(
        &read_only,
        &common::TOTP_KEY,
        RecoveryRequest {
            admin_username: &unknown,
            admin_password: "not the password at all",
            admin_code: &good_admin_code,
            target_username: &target,
            new_secret: &new_secret,
            target_code: &good_target_code,
        },
    )
    .await
    .expect_err("denied");
    let text = error.to_string();
    assert!(
        text.starts_with(OPERATOR_REFUSED.trim_end_matches('.')),
        "{text}"
    );
    assert!(text.contains("não pôde ser registrada"), "{text}");
    assert_eq!(denials(&db.migration, &target).await.len(), before);
    read_only.close().await;

    // What this proves: an INSERT without any session context is refused, and the routine only
    // takes a closed list of reasons. It does NOT prove the runtime role cannot forge the event:
    // like every audit row, it can be written with forged GUCs (user id + global administrator),
    // a limit of the single-process trust model documented in CONTRATO-OND-01.
    assert!(
        sqlx::query("INSERT INTO tarantula.audit_events(action,outcome,correlation_id) VALUES ('account.recovery_denied','denied','x')")
            .execute(&db.runtime)
            .await
            .is_err()
    );
    assert!(
        sqlx::query(
            "SELECT tarantula.record_recovery_denial(NULL,'x','free text from a request',NULL)"
        )
        .execute(&db.runtime)
        .await
        .is_err()
    );
    // The routine itself enforces the shape of the event, whatever the caller passes: free text
    // that is not a well-formed login is dropped, the actor is NULL for the unauthenticated
    // reasons, and the claimed operator is kept only for them.
    let (target_a, target_b, claimed) = (
        format!("den-direct-a-{suffix}"),
        format!("den-direct-b-{suffix}"),
        format!("den-claimed-{suffix}"),
    );
    for (reason, target_arg, claimed_arg) in [
        (
            "not_global_admin",
            format!("{target_a}\u{1b}[31m"),
            claimed.clone(),
        ),
        ("invalid_totp", target_a.clone(), claimed.clone()),
        (
            "invalid_credentials",
            target_b.clone(),
            format!("{claimed}\n"),
        ),
    ] {
        sqlx::query("SELECT tarantula.record_recovery_denial($1,$2,$3,$4)")
            .bind(&admin_id)
            .bind(&target_arg)
            .bind(reason)
            .bind(&claimed_arg)
            .execute(&db.runtime)
            .await
            .unwrap();
    }
    // not_global_admin: actor dropped although passed, malformed target dropped, claimed kept.
    let rows = denials_by_claimed(&db.migration, &claimed).await;
    let row = rows
        .iter()
        .find(|row| row.1["reason"] == "not_global_admin")
        .expect("not_global_admin event");
    assert_eq!(row.0, None);
    assert_eq!(row.1.get("target_login"), None);
    assert_eq!(row.1["claimed_operator"], claimed.as_str());
    // invalid_totp (authenticated): actor kept, claimed operator dropped.
    let rows = denials(&db.migration, &target_a).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0.as_deref(), Some(admin_id.as_str()));
    assert_eq!(rows[0].1.get("claimed_operator"), None);
    // invalid_credentials: actor dropped although passed, claimed login with a newline dropped.
    let rows = denials(&db.migration, &target_b).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, None);
    assert_eq!(rows[0].1.get("claimed_operator"), None);
}
