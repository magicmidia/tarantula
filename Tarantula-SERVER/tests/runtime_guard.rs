//! Startup invariant of every command that connects with `TARANTULA_DATABASE_URL`: refuse a login
//! that could bypass row-level security, own the data or read the server's files.
//!
//! Environment (all pointing at the same disposable, loopback, freshly migrated database whose
//! name starts with `tarantula_` and contains `test`):
//! - `TARANTULA_TEST_SUPERUSER_DATABASE_URL`: a SUPERUSER login. Used only to create short-lived
//!   probe roles and to impersonate them with `SET SESSION AUTHORIZATION` (no passwords involved),
//!   and to temporarily change the owner of `tarantula.users` for the warning case.
//! - `TARANTULA_TEST_DATABASE_URL`: the legitimate runtime login (used by `connect_runtime`).
//!
//! Without them the tests are skipped, or FAIL when `TARANTULA_TEST_REQUIRE_DB=1`.

mod common;

use std::env;

use sqlx::{PgPool, postgres::PgPoolOptions};
use tarantula_server::runtime_guard::{connect_runtime, verify_runtime_role};

/// A pool whose single connection behaves as if `login` had connected, then takes the runtime role
/// the way `connect_runtime` does. `assume_runtime` false keeps the login's own role (owner case).
async fn pool_as(url: &str, login: &str, assume_runtime: bool) -> PgPool {
    let login = login.to_owned();
    PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |connection, _| {
            let login = login.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SET SESSION AUTHORIZATION \"{login}\""
                )))
                .execute(&mut *connection)
                .await?;
                if assume_runtime {
                    sqlx::query("SET ROLE tarantula_runtime")
                        .execute(&mut *connection)
                        .await?;
                }
                Ok(())
            })
        })
        .connect(url)
        .await
        .expect("probe pool")
}

async fn verdict(url: &str, login: &str, assume_runtime: bool) -> Result<Option<String>, String> {
    let pool = pool_as(url, login, assume_runtime).await;
    let result = verify_runtime_role(&pool).await;
    pool.close().await;
    result
}

async fn exec(pool: &PgPool, statement: String) {
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .execute(pool)
        .await
        .expect("administrative statement");
}

fn refused_with(result: &Result<Option<String>, String>, expected: &[&str]) {
    let message = result
        .as_ref()
        .expect_err(&format!("expected a refusal containing {expected:?}"));
    for part in expected {
        assert!(message.contains(part), "{part:?} not in {message:?}");
    }
}

#[tokio::test]
async fn the_guard_refuses_each_dangerous_login_with_its_own_message_and_warns_about_a_privileged_owner()
 {
    let Ok(url) = env::var("TARANTULA_TEST_SUPERUSER_DATABASE_URL") else {
        common::skip("TARANTULA_TEST_SUPERUSER_DATABASE_URL is not configured");
        return;
    };
    let _probes = PROBES.lock().await;
    let admin = PgPool::connect(&url).await.expect("superuser connection");
    let (database, superuser, owner): (String, String, String) = sqlx::query_as(
        "SELECT current_database(), session_user::text, (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid='tarantula.users'::regclass)::text",
    )
    .fetch_one(&admin)
    .await
    .expect("identify roles");
    common::assert_disposable(&url, &database);
    let is_super: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = session_user")
            .fetch_one(&admin)
            .await
            .unwrap();
    assert!(is_super, "the helper URL must be a superuser login");

    sweep_probes(&admin).await;
    let suffix = common::random_hex();
    let name = |kind: &str| format!("probe_{kind}_{suffix}");
    let (legit, bypass_group, bypass, member, owner_probe) = (
        name("legit"),
        name("bypassgrp"),
        name("bypass"),
        name("member"),
        name("ownersu"),
    );
    let file_roles = [
        ("pg_read_server_files", name("read")),
        ("pg_write_server_files", name("write")),
        ("pg_execute_server_program", name("program")),
    ];
    exec(
        &admin,
        format!("CREATE ROLE \"{legit}\" LOGIN IN ROLE tarantula_runtime"),
    )
    .await;
    exec(
        &admin,
        format!("CREATE ROLE \"{bypass_group}\" NOLOGIN BYPASSRLS"),
    )
    .await;
    exec(
        &admin,
        format!("CREATE ROLE \"{bypass}\" LOGIN IN ROLE tarantula_runtime, \"{bypass_group}\""),
    )
    .await;
    exec(
        &admin,
        format!("CREATE ROLE \"{member}\" LOGIN IN ROLE tarantula_runtime, \"{owner}\""),
    )
    .await;
    for (group, login) in &file_roles {
        exec(
            &admin,
            format!("CREATE ROLE \"{login}\" LOGIN IN ROLE tarantula_runtime, {group}"),
        )
        .await;
    }

    let accepted = verdict(&url, &legit, true).await;
    let bypass_login = verdict(&url, &bypass, true).await;
    let member_login = verdict(&url, &member, true).await;
    let owner_login = verdict(&url, &owner, false).await;
    let superuser_login = verdict(&url, &superuser, true).await;
    let mut file_logins = Vec::new();
    for (group, login) in &file_roles {
        file_logins.push((*group, login.clone(), verdict(&url, login, true).await));
    }

    // A privileged schema owner is only warned about, never refused. The owner of the data is
    // swapped for a probe role for the duration of the check and always restored.
    let mut warned = Vec::new();
    for (attribute, label) in [
        ("SUPERUSER", "superuser"),
        ("NOSUPERUSER BYPASSRLS", "bypassrls"),
    ] {
        let probe = format!("{owner_probe}_{label}");
        exec(&admin, format!("CREATE ROLE \"{probe}\" {attribute}")).await;
        exec(
            &admin,
            format!("ALTER TABLE tarantula.users OWNER TO \"{probe}\""),
        )
        .await;
        warned.push((probe.clone(), verdict(&url, &legit, true).await));
        exec(
            &admin,
            format!("ALTER TABLE tarantula.users OWNER TO \"{owner}\""),
        )
        .await;
        exec(&admin, format!("DROP ROLE \"{probe}\"")).await;
    }

    for login in [&legit, &bypass, &member] {
        exec(&admin, format!("DROP ROLE \"{login}\"")).await;
    }
    exec(&admin, format!("DROP ROLE \"{bypass_group}\"")).await;
    for (_, login) in &file_roles {
        exec(&admin, format!("DROP ROLE \"{login}\"")).await;
    }
    admin.close().await;

    assert_eq!(
        accepted,
        Ok(None),
        "a login that only assumes tarantula_runtime starts"
    );
    refused_with(&superuser_login, &["superusuário"]);
    assert!(
        !superuser_login.as_ref().unwrap_err().contains("BYPASSRLS"),
        "{superuser_login:?}"
    );
    refused_with(&bypass_login, &["BYPASSRLS", &bypass_group]);
    refused_with(&member_login, &["dono do schema", &owner]);
    refused_with(&owner_login, &["dono do schema", &owner]);
    for (group, login, result) in &file_logins {
        refused_with(result, &["arquivos/programas", group]);
        assert!(
            !result.as_ref().unwrap_err().contains("BYPASSRLS"),
            "{login}"
        );
    }
    for (probe, result) in &warned {
        let warning = result
            .as_ref()
            .expect("a privileged owner does not stop the server")
            .as_deref()
            .expect("a privileged owner is warned about");
        assert!(
            warning.contains(probe.as_str()) && warning.contains("SECURITY DEFINER"),
            "{warning}"
        );
    }
}

/// The single place that opens the runtime pool must enforce the guard: removing the call from
/// `connect_runtime` would let `serve`, `bootstrap` and `recover-account` start with a superuser.
#[tokio::test]
async fn connect_runtime_applies_the_guard() {
    let (Ok(superuser_url), Ok(runtime_url)) = (
        env::var("TARANTULA_TEST_SUPERUSER_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
    ) else {
        common::skip(
            "TARANTULA_TEST_SUPERUSER_DATABASE_URL / TARANTULA_TEST_DATABASE_URL are not configured",
        );
        return;
    };
    let legitimate = connect_runtime(&runtime_url, 1)
        .await
        .expect("the configured runtime login must be accepted");
    legitimate.close().await;
    let refused = connect_runtime(&superuser_url, 1)
        .await
        .expect_err("a superuser login must be refused at connection time");
    assert!(refused.to_string().contains("superusuário"), "{refused}");
}

/// 07-T8b: the pool size and the wait for a free connection are the ones the caller sets (`serve` reads them from
/// `TARANTULA_DB_POOL_MAX` and `TARANTULA_DB_ACQUIRE_TIMEOUT_SECONDS`), not the old literals (32 and 3 s).
#[tokio::test]
async fn connect_runtime_pool_applies_its_size_and_its_wait_for_a_connection() {
    let Ok(runtime_url) = env::var("TARANTULA_TEST_DATABASE_URL") else {
        common::skip("TARANTULA_TEST_DATABASE_URL is not configured");
        return;
    };
    let wait = std::time::Duration::from_secs(1);
    // Control: with room for two connections, two are held at once.
    let roomy = tarantula_server::runtime_guard::connect_runtime_pool(&runtime_url, 2, wait)
        .await
        .expect("runtime pool");
    let (first, second) = (roomy.acquire().await, roomy.acquire().await);
    assert!(
        first.is_ok() && second.is_ok(),
        "two connections fit in a pool of two"
    );
    drop((first, second));
    roomy.close().await;
    // One connection: the second request waits for the configured time, no longer, and fails visibly.
    let tight = tarantula_server::runtime_guard::connect_runtime_pool(&runtime_url, 1, wait)
        .await
        .expect("runtime pool");
    let held = tight.acquire().await.expect("the only connection");
    let started = std::time::Instant::now();
    let refused = tight.acquire().await;
    let waited = started.elapsed();
    assert!(
        matches!(refused, Err(sqlx::Error::PoolTimedOut)),
        "the second connection must time out"
    );
    assert!(
        waited >= std::time::Duration::from_millis(900)
            && waited < std::time::Duration::from_millis(2500),
        "waited {waited:?} for a configured 1 s (the old fixed wait was 3 s)"
    );
    drop(held);
    tight.close().await;
}

// --- DEC-097 phase 2: two application roles that must stay apart ----------------------------------

use tarantula_server::runtime_guard::{connect_recovery, verify_recovery_role};

/// A pool whose connection behaves as if `login` had connected and then took `role`.
async fn pool_with_role(url: &str, login: &str, role: &str) -> PgPool {
    let (login, role) = (login.to_owned(), role.to_owned());
    PgPoolOptions::new()
        .max_connections(1)
        .after_connect(move |connection, _| {
            let (login, role) = (login.clone(), role.clone());
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SET SESSION AUTHORIZATION \"{login}\""
                )))
                .execute(&mut *connection)
                .await?;
                sqlx::query(sqlx::AssertSqlSafe(format!("SET ROLE {role}")))
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect(url)
        .await
        .expect("probe pool")
}

async fn runtime_verdict(url: &str, login: &str) -> Result<Option<String>, String> {
    let pool = pool_with_role(url, login, "tarantula_runtime").await;
    let result = verify_runtime_role(&pool).await;
    pool.close().await;
    result
}

async fn recovery_verdict(url: &str, login: &str) -> Result<Option<String>, String> {
    let pool = pool_with_role(url, login, "tarantula_recovery").await;
    let result = verify_recovery_role(&pool).await;
    pool.close().await;
    result
}

/// The recovery guard applied to a login that sits in the runtime role (and the reverse).
async fn recovery_guard_on(
    url: &str,
    login: &str,
    assumed_role: &str,
) -> Result<Option<String>, String> {
    let pool = pool_with_role(url, login, assumed_role).await;
    let result = verify_recovery_role(&pool).await;
    pool.close().await;
    result
}

async fn runtime_guard_on(
    url: &str,
    login: &str,
    assumed_role: &str,
) -> Result<Option<String>, String> {
    let pool = pool_with_role(url, login, assumed_role).await;
    let result = verify_runtime_role(&pool).await;
    pool.close().await;
    result
}

/// Tests that create probe roles take this lock: `sweep_probes` of one test would otherwise drop
/// the roles another test is still using (roles are cluster-wide).
static PROBES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Probe roles left behind by a run that died before its teardown (roles are cluster-wide).
async fn sweep_probes(admin: &PgPool) {
    let leftovers: Vec<(String,)> = sqlx::query_as(
        "SELECT rolname::text FROM pg_roles WHERE rolname ~ '^probe_[a-z]+_[0-9a-f]{24}(_[a-z]+)?$'",
    )
    .fetch_all(admin)
    .await
    .unwrap();
    for (role,) in leftovers {
        exec(admin, format!("DROP ROLE IF EXISTS \"{role}\"")).await;
    }
}

#[tokio::test]
async fn the_guard_keeps_the_runtime_and_the_recovery_logins_apart_and_refuses_role_management() {
    let Ok(url) = env::var("TARANTULA_TEST_SUPERUSER_DATABASE_URL") else {
        common::skip("TARANTULA_TEST_SUPERUSER_DATABASE_URL is not configured");
        return;
    };
    let _probes = PROBES.lock().await;
    let admin = PgPool::connect(&url).await.expect("superuser connection");
    let (database, owner): (String, String) = sqlx::query_as(
        "SELECT current_database(), (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid='tarantula.users'::regclass)::text",
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    common::assert_disposable(&url, &database);
    sweep_probes(&admin).await;

    let suffix = common::random_hex();
    let name = |kind: &str| format!("probe_{kind}_{suffix}");
    // logins and groups: (name, creation statement)
    let groups = [
        (name("crgrp"), "NOLOGIN CREATEROLE".to_owned()),
        (name("replgrp"), "NOLOGIN REPLICATION".to_owned()),
        (name("supgrp"), "NOLOGIN SUPERUSER".to_owned()),
    ];
    let (create_group, replication_group, super_group) = (
        groups[0].0.clone(),
        groups[1].0.clone(),
        groups[2].0.clone(),
    );
    let logins: Vec<(String, String)> = vec![
        (name("rt"), "LOGIN IN ROLE tarantula_runtime".into()),
        (name("rc"), "LOGIN IN ROLE tarantula_recovery".into()),
        (
            name("both"),
            "LOGIN IN ROLE tarantula_runtime, tarantula_recovery".into(),
        ),
        (
            name("rtcr"),
            format!("LOGIN IN ROLE tarantula_runtime, \"{create_group}\""),
        ),
        (
            name("rtrepl"),
            format!("LOGIN IN ROLE tarantula_runtime, \"{replication_group}\""),
        ),
        (
            name("rtsup"),
            format!("LOGIN IN ROLE tarantula_runtime, \"{super_group}\""),
        ),
        (
            name("rccr"),
            format!("LOGIN IN ROLE tarantula_recovery, \"{create_group}\""),
        ),
        (
            name("rcrepl"),
            format!("LOGIN IN ROLE tarantula_recovery, \"{replication_group}\""),
        ),
        (
            name("rcsup"),
            format!("LOGIN IN ROLE tarantula_recovery, \"{super_group}\""),
        ),
        (
            name("rcowner"),
            format!("LOGIN IN ROLE tarantula_recovery, \"{owner}\""),
        ),
        (
            name("rcfiles"),
            "LOGIN IN ROLE tarantula_recovery, pg_read_server_files".into(),
        ),
    ];
    let login = |kind: &str| name(kind);
    let all_roles: Vec<String> = groups
        .iter()
        .map(|g| g.0.clone())
        .chain(logins.iter().map(|l| l.0.clone()))
        .collect();

    // Everything that may panic runs in a task, so the roles are always dropped afterwards.
    let created = async {
        for (role, attributes) in groups.iter().chain(logins.iter()) {
            exec(&admin, format!("CREATE ROLE \"{role}\" {attributes}")).await;
        }
    };
    created.await;
    let probe_url = url.clone();
    let (rt, rc, both) = (login("rt"), login("rc"), login("both"));
    let (rtcr, rtrepl, rtsup) = (login("rtcr"), login("rtrepl"), login("rtsup"));
    let (rccr, rcrepl, rcsup) = (login("rccr"), login("rcrepl"), login("rcsup"));
    let (rcowner, rcfiles) = (login("rcowner"), login("rcfiles"));
    let verdicts = tokio::spawn(async move {
        let u = probe_url.as_str();
        (
            runtime_verdict(u, &rt).await,
            recovery_verdict(u, &rc).await,
            // a runtime login that is also a member of the recovery role: the API could RESET ROLE
            runtime_verdict(u, &both).await,
            recovery_verdict(u, &both).await,
            // each login judged under the other profile
            runtime_guard_on(u, &rc, "tarantula_recovery").await,
            recovery_guard_on(u, &rt, "tarantula_runtime").await,
            runtime_verdict(u, &rtcr).await,
            runtime_verdict(u, &rtrepl).await,
            runtime_verdict(u, &rtsup).await,
            recovery_verdict(u, &rccr).await,
            recovery_verdict(u, &rcrepl).await,
            recovery_verdict(u, &rcsup).await,
            recovery_verdict(u, &rcowner).await,
            recovery_verdict(u, &rcfiles).await,
        )
    })
    .await;
    for role in &all_roles {
        exec(&admin, format!("DROP ROLE IF EXISTS \"{role}\"")).await;
    }
    admin.close().await;
    let (
        runtime_accepted,
        recovery_accepted,
        runtime_with_recovery,
        recovery_with_runtime,
        recovery_under_runtime,
        runtime_under_recovery,
        runtime_create,
        runtime_replication,
        runtime_super_group,
        recovery_create,
        recovery_replication,
        recovery_super_group,
        recovery_owner,
        recovery_files,
    ) = verdicts.expect("the probe task panicked (the probe roles were dropped)");

    assert_eq!(runtime_accepted, Ok(None));
    assert_eq!(recovery_accepted, Ok(None));
    refused_with(
        &runtime_with_recovery,
        &[
            "TARANTULA_DATABASE_URL",
            "membro de tarantula_recovery",
            "RESET ROLE",
        ],
    );
    refused_with(
        &recovery_with_runtime,
        &[
            "TARANTULA_RECOVERY_DATABASE_URL",
            "membro de tarantula_runtime",
        ],
    );
    refused_with(&recovery_under_runtime, &["membro de tarantula_recovery"]);
    refused_with(&runtime_under_recovery, &["membro de tarantula_runtime"]);
    refused_with(&runtime_create, &["CREATEROLE", &create_group]);
    refused_with(&runtime_replication, &["REPLICATION", &replication_group]);
    // a SUPERUSER group the login belongs to, in both profiles, named, and not the message of a
    // superuser login
    refused_with(
        &runtime_super_group,
        &[
            "TARANTULA_DATABASE_URL",
            "pertence a papel(is) superusuário",
            &super_group,
        ],
    );
    refused_with(
        &recovery_super_group,
        &[
            "TARANTULA_RECOVERY_DATABASE_URL",
            "pertence a papel(is) superusuário",
            &super_group,
        ],
    );
    refused_with(
        &recovery_create,
        &[
            "TARANTULA_RECOVERY_DATABASE_URL",
            "CREATEROLE",
            &create_group,
        ],
    );
    refused_with(&recovery_replication, &["REPLICATION", &replication_group]);
    refused_with(
        &recovery_owner,
        &["dono do schema", &owner, "tarantula_recovery"],
    );
    refused_with(
        &recovery_files,
        &["arquivos/programas", "pg_read_server_files"],
    );
}

/// The pool openers must enforce the guard and keep the two logins apart: neither can assume the
/// role of the other, a superuser is refused, and the messages never carry the URL.
#[tokio::test]
async fn connect_recovery_applies_the_guard_and_the_two_pools_do_not_mix() {
    let (Ok(superuser_url), Ok(runtime_url), Ok(recovery_url)) = (
        env::var("TARANTULA_TEST_SUPERUSER_DATABASE_URL"),
        env::var("TARANTULA_TEST_DATABASE_URL"),
        env::var("TARANTULA_TEST_RECOVERY_DATABASE_URL"),
    ) else {
        common::skip("the superuser, runtime and recovery URLs are not all configured");
        return;
    };
    let legitimate = connect_recovery(&recovery_url, 1)
        .await
        .expect("the configured console login must be accepted");
    let (role,): (String,) = sqlx::query_as("SELECT current_user::text")
        .fetch_one(&legitimate)
        .await
        .unwrap();
    assert_eq!(role, "tarantula_recovery");
    legitimate.close().await;

    let refused = connect_recovery(&superuser_url, 1)
        .await
        .expect_err("superuser");
    assert!(refused.to_string().contains("superusuário"), "{refused}");
    assert!(
        refused
            .to_string()
            .contains("TARANTULA_RECOVERY_DATABASE_URL")
    );
    // the runtime login cannot become the recovery role and vice versa
    let runtime_as_recovery = connect_recovery(&runtime_url, 1)
        .await
        .expect_err("runtime login");
    assert!(
        runtime_as_recovery
            .to_string()
            .contains("tarantula_recovery"),
        "{runtime_as_recovery}"
    );
    let recovery_as_runtime = connect_runtime(&recovery_url, 1)
        .await
        .expect_err("console login");
    assert!(
        recovery_as_runtime
            .to_string()
            .contains("tarantula_runtime"),
        "{recovery_as_runtime}"
    );
    for message in [
        runtime_as_recovery.to_string(),
        recovery_as_runtime.to_string(),
        refused.to_string(),
    ] {
        assert!(
            !message.contains("postgres://") && !message.contains("@127.0.0.1"),
            "{message}"
        );
    }
}

/// Membership the first two guard tests do not reach, in BOTH profiles: a SUPERUSER role that is
/// only an indirect member (login -> intermediate NOLOGIN group -> SUPERUSER group), a SUPERUSER
/// role granted `WITH INHERIT FALSE` (the login holds it but does not use its privileges until
/// `SET ROLE`), and the all-data roles. `pg_has_role(..., 'USAGE')` would miss the second case.
#[tokio::test]
async fn the_guard_refuses_indirect_and_no_inherit_superuser_membership_and_the_all_data_roles() {
    let Ok(url) = env::var("TARANTULA_TEST_SUPERUSER_DATABASE_URL") else {
        common::skip("TARANTULA_TEST_SUPERUSER_DATABASE_URL is not configured");
        return;
    };
    let _probes = PROBES.lock().await;
    let admin = PgPool::connect(&url).await.expect("superuser connection");
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&admin)
        .await
        .unwrap();
    common::assert_disposable(&url, &database);
    sweep_probes(&admin).await;

    let suffix = common::random_hex();
    let name = |kind: &str| format!("probe_{kind}_{suffix}");
    let (super_group, middle_group) = (name("indsup"), name("indmid"));
    // (kind, recovery profile?, creation attributes, statement run after creation, role named)
    let mut cases: Vec<(String, bool, String, Option<String>, String)> = Vec::new();
    for (recovery, tag, base) in [
        (false, "rt", "tarantula_runtime"),
        (true, "rc", "tarantula_recovery"),
    ] {
        let indirect = name(&format!("{tag}ind"));
        let no_inherit = name(&format!("{tag}noinh"));
        cases.push((
            indirect,
            recovery,
            format!("LOGIN IN ROLE {base}, \"{middle_group}\""),
            None,
            super_group.clone(),
        ));
        cases.push((
            no_inherit.clone(),
            recovery,
            format!("LOGIN IN ROLE {base}"),
            Some(format!(
                "GRANT \"{super_group}\" TO \"{no_inherit}\" WITH INHERIT FALSE"
            )),
            super_group.clone(),
        ));
        for (kind, data_role) in [("rd", "pg_read_all_data"), ("wr", "pg_write_all_data")] {
            cases.push((
                name(&format!("{tag}{kind}")),
                recovery,
                format!("LOGIN IN ROLE {base}, {data_role}"),
                None,
                data_role.to_owned(),
            ));
        }
    }

    let mut all_roles = vec![middle_group.clone(), super_group.clone()];
    all_roles.extend(cases.iter().map(|case| case.0.clone()));
    // Creation and verdicts run in a task so the roles are dropped even if something panics.
    let probe = tokio::spawn({
        let (url, cases) = (url.clone(), cases.clone());
        let (admin, super_group, middle_group) =
            (admin.clone(), super_group.clone(), middle_group.clone());
        async move {
            exec(
                &admin,
                format!("CREATE ROLE \"{super_group}\" NOLOGIN SUPERUSER"),
            )
            .await;
            exec(
                &admin,
                format!("CREATE ROLE \"{middle_group}\" NOLOGIN IN ROLE \"{super_group}\""),
            )
            .await;
            for (login, _, attributes, grant, _) in &cases {
                exec(&admin, format!("CREATE ROLE \"{login}\" {attributes}")).await;
                if let Some(grant) = grant {
                    exec(&admin, grant.clone()).await;
                }
            }
            let mut verdicts = Vec::new();
            let mut membership: Vec<(bool, bool)> = Vec::new();
            for (login, recovery, _, _, group) in &cases {
                verdicts.push(if *recovery {
                    recovery_verdict(&url, login).await
                } else {
                    runtime_verdict(&url, login).await
                });
                // sanity of the fixture itself: what PostgreSQL says about the superuser group
                if group.starts_with("probe_") {
                    membership.push(
                        sqlx::query_as(
                            "SELECT pg_has_role($1, $2, 'MEMBER'), pg_has_role($1, $2, 'USAGE')",
                        )
                        .bind(login)
                        .bind(group)
                        .fetch_one(&admin)
                        .await
                        .unwrap(),
                    );
                }
            }
            (verdicts, membership)
        }
    });
    let outcome = probe.await;
    for role in all_roles.iter().rev() {
        exec(&admin, format!("DROP ROLE IF EXISTS \"{role}\"")).await;
    }
    admin.close().await;
    let (verdicts, membership) = outcome.expect("the probe task panicked (roles were dropped)");

    // indirect: member and inherits; no-inherit: member but does NOT inherit (the case a USAGE
    // check would miss)
    assert_eq!(
        membership,
        [(true, true), (true, false), (true, true), (true, false)]
    );
    for ((login, recovery, _, _, role), verdict) in cases.iter().zip(&verdicts) {
        let variable = if *recovery {
            "TARANTULA_RECOVERY_DATABASE_URL"
        } else {
            "TARANTULA_DATABASE_URL"
        };
        if role.starts_with("probe_") {
            refused_with(
                verdict,
                &[variable, "pertence a papel(is) superusuário", role],
            );
        } else {
            refused_with(
                verdict,
                &[variable, "arquivos/programas", "todos os dados", role],
            );
        }
        assert!(
            !verdict.as_ref().unwrap_err().contains("BYPASSRLS"),
            "{login}"
        );
    }
}
