//! 05-FIA: a fiacao do terminal v1 (somente leitura) no SERVER de producao. Prova, contra o BINARIO real (`serve`) e o
//! PostgreSQL descartavel: as sessoes que perderam o rele com o processo anterior fecham ANTES de o listener abrir
//! (`server_restart`); uma `TARANTULA_RECORDING_KEY` que esta definida e inutilizavel impede a subida (falha fechada,
//! sem tocar no banco e sem ecoar o valor), e ausente a deixa subir com a gravacao desligada; e o ciclo de retencao
//! (o agendador de producao) expurga o historico do terminal item a item. O que NAO esta ligado (assinador de escrita,
//! `connect_info`, WebSocket) e dito em `docs/arquitetura/ond05/05-FIA-fiacao-terminal.md`. AGENT simulado: nada
//! alcanca equipamento ou rede.

mod collection_support;
mod common;
mod org_fixture;
mod terminal_support;

use std::{
    env,
    io::{BufRead, BufReader, Read},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use tarantula_server::terminal_api::run_purge;
use terminal_support::{Scene, Scope, exclusive, fast, terminal_state};

const BIN: &str = env!("CARGO_BIN_EXE_tarantula-server");
/// A recording key that is valid (64 hex, not zero) and unlike the other keys of the process.
const GOOD_RECORDING_KEY: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

/// What `serve` did within the wait: it listens (the child is still alive) or it stopped with a code and its stderr.
enum Started {
    Listening(Serving),
    Stopped {
        code: i32,
        stdout: String,
        stderr: String,
    },
}

/// Starts the real binary against the disposable database with the minimum `serve` demands (the runtime database, the
/// TOTP key, the signed list of passwords) and the extra variables of the test. Nothing `TARANTULA_*` of the caller leaks.
/// Nothing is listening on an agent port and no artifact store is opened: this is the HTTP listener alone.
fn start(directory: &Path, database_url: &str, extra: &[(&str, &str)]) -> Started {
    let mut command = Command::new(BIN);
    command
        .arg("serve")
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, _) in env::vars() {
        if name.starts_with("TARANTULA_") {
            command.env_remove(name);
        }
    }
    command
        .env("TARANTULA_DATABASE_URL", database_url)
        .env("TARANTULA_TOTP_KEY", "42".repeat(32)) // the key of the fixture accounts (common::TOTP_KEY): serve checks it against them
        .env(
            "TARANTULA_PASSWORD_BLOCKLIST_PATH",
            directory.join("blocklist.txt"),
        )
        .env("TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY", "66".repeat(32))
        .env("TARANTULA_SERVER_BIND", "127.0.0.1:0");
    for (name, value) in extra {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("spawn tarantula-server");
    let stdout = child.stdout.take().expect("stdout");
    let (lines, heard) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if lines.send(line.unwrap_or_default()).is_err() {
                return;
            }
        }
    });
    let mut seen = String::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        match heard.recv_timeout(Duration::from_millis(100)) {
            Ok(line) => {
                if line.contains("listening on") {
                    return Started::Listening(Serving(child));
                }
                seen.push_str(&line);
                seen.push('\n');
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    panic!("serve neither listened nor stopped in 60 s; stdout so far: {seen}");
                }
            }
            // The pipe closed: the process ended.
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let status = child.wait().expect("wait");
    let mut stderr = String::new();
    let _ = child
        .stderr
        .take()
        .map(|mut pipe| pipe.read_to_string(&mut stderr));
    Started::Stopped {
        code: status.code().unwrap_or(-1),
        stdout: seen,
        stderr,
    }
}

fn database_url() -> Option<String> {
    let url = env::var("TARANTULA_TEST_DATABASE_URL").ok();
    if url.is_none() {
        common::skip("the runtime database is not configured");
    }
    url
}

/// The server process of a test: killed when it is dropped, so a test that fails with the server up leaves nothing behind
/// (on Windows a leftover child also holds the pipes of the runner open and the run never ends).
struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn stop(child: Serving) {
    drop(child);
}

/// Three sessions as the previous process could have left: one `active`, one `connecting` (each had a relay in memory,
/// which died with it) and one `pending` (a ticket not yet redeemed: not a relay).
async fn left_by_the_previous_process(s: &Scene) -> [[u8; 16]; 3] {
    let user = s.env.person("boot-op", Some((&s.org, "operator"))).await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    let (a, b, c) = (
        s.ready_asset().await,
        s.ready_asset().await,
        s.ready_asset().await,
    );
    [
        s.fixture_session(&user, &a, &grant, "active").await,
        s.fixture_session(&user, &b, &grant, "connecting").await,
        s.fixture_session(&user, &c, &grant, "pending").await,
    ]
}

#[tokio::test]
async fn the_server_closes_the_sessions_of_the_previous_run_before_it_listens_and_leaves_the_pending_one()
 {
    let _alone = exclusive().await;
    let Some(url) = database_url() else { return };
    let Some(s) = Scene::locked(terminal_state(fast(), false), false).await else {
        return;
    };
    let [active, connecting, pending] = left_by_the_previous_process(&s).await;
    assert_eq!(
        s.state_of(&active).await.0,
        "active",
        "control: before the start"
    );
    let directory = tempfile::tempdir().unwrap();

    // No recording key at all: the SERVER starts with the recording off (the other way to a start).
    let Started::Listening(child) = start(directory.path(), &url, &[]) else {
        panic!("serve did not start with the minimum configuration");
    };
    // The line "listening on" was already printed: by then every orphan is closed (the close comes first).
    for session in [active, connecting] {
        assert_eq!(
            s.state_of(&session).await,
            ("closed".into(), Some("server_restart".into())),
            "an orphan is closed before the listener opens"
        );
    }
    assert_eq!(
        s.state_of(&pending).await.0,
        "pending",
        "control: a pending session is not a relay, its ticket still lives"
    );
    assert!(
        s.audit_actions()
            .await
            .iter()
            .filter(|action| *action == "terminal.session_closed")
            .count()
            >= 2,
        "the closing is audited"
    );
    stop(child);
}

#[tokio::test]
async fn a_recording_key_that_is_set_and_unusable_stops_the_start_before_the_database_is_touched() {
    let _alone = exclusive().await;
    let Some(url) = database_url() else { return };
    let Some(s) = Scene::locked(terminal_state(fast(), false), false).await else {
        return;
    };
    let [active, ..] = left_by_the_previous_process(&s).await;
    let directory = tempfile::tempdir().unwrap();
    let zeros = "00".repeat(32);
    // The canary is a well-formed hex string of the wrong length: if the message echoed the value it would show here.
    let canary = "c0ffee-CANARY";
    for bad in [canary, "zz", zeros.as_str(), &GOOD_RECORDING_KEY[..62]] {
        match start(directory.path(), &url, &[("TARANTULA_RECORDING_KEY", bad)]) {
            Started::Listening(child) => {
                stop(child);
                panic!("serve started with the recording key {bad:?}");
            }
            Started::Stopped {
                code,
                stdout,
                stderr,
            } => {
                assert_eq!(code, 1, "{stderr}");
                assert!(stderr.contains("TARANTULA_RECORDING_KEY"), "{stderr}");
                assert!(!stdout.contains("listening"), "{stdout}");
                assert!(
                    !stderr.contains(canary) && !stderr.contains("zz"),
                    "the value is never echoed: {stderr}"
                );
            }
        }
    }
    assert_eq!(
        s.state_of(&active).await.0,
        "active",
        "the refusal came first: the orphans were not touched"
    );
    // The control: the same environment with a usable key starts, and then the orphan is closed.
    let Started::Listening(child) = start(
        directory.path(),
        &url,
        &[("TARANTULA_RECORDING_KEY", GOOD_RECORDING_KEY)],
    ) else {
        panic!("serve did not start with a usable recording key");
    };
    assert_eq!(s.state_of(&active).await.0, "closed");
    stop(child);
}

#[tokio::test]
async fn the_scheduled_purge_removes_the_terminal_history_item_by_item_and_stops_with_the_server() {
    // `serve` runs `run_purge` (tickets 24 h, sessions 365 d, recordings 30 d): a session that cannot go does not stop
    // the next one, and the task ends when the stop is announced.
    let _alone = exclusive().await;
    let Some(s) = Scene::locked(terminal_state(fast(), false), false).await else {
        return;
    };
    let user = s.env.person("boot-purge", Some((&s.org, "operator"))).await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    let mut sessions = Vec::new();
    for _ in 0..3 {
        let asset = s.ready_asset().await;
        sessions.push(s.fixture_session(&user, &asset, &grant, "active").await);
    }
    let (held, old, recent) = (sessions[0], sessions[1], sessions[2]);
    for (session, days) in [(held, 401), (old, 400), (recent, 10)] {
        let mut tx = s.env.owner().await;
        sqlx::query("UPDATE tarantula.terminal_sessions SET state='closed',close_reason='user_closed',ended_at=clock_timestamp() WHERE id=$1")
            .bind(session.as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "ALTER TABLE tarantula.terminal_sessions DISABLE TRIGGER terminal_sessions_guard",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query("UPDATE tarantula.terminal_sessions SET ended_at=clock_timestamp()-make_interval(days=>$2) WHERE id=$1")
            .bind(session.as_slice())
            .bind(days)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "ALTER TABLE tarantula.terminal_sessions ENABLE TRIGGER terminal_sessions_guard",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    // The oldest holds a recording chunk (FK without cascade): it cannot go in the first pass, and must not stop the one after it.
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.terminal_recording_chunks(organization_id,session_id,idx,final,ciphertext) VALUES ($1,$2,0,true,$3)")
        .bind(&s.org)
        .bind(held.as_slice())
        .bind(org_fixture::random_bytes(32))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let exists = |id: [u8; 16]| {
        let s = &s;
        async move {
            let mut tx = s.env.owner().await;
            let n: i64 =
                sqlx::query_scalar("SELECT count(*) FROM tarantula.terminal_sessions WHERE id=$1")
                    .bind(id.as_slice())
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
            tx.commit().await.unwrap();
            n == 1
        }
    };
    assert!(
        exists(old).await && exists(held).await && exists(recent).await,
        "control: before the purge"
    );

    // First pass at 100 ms, the next ones every 3 s: between the first and the second the state can be read.
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let scheduled = tokio::spawn(run_purge(
        s.env.db.runtime.clone(),
        Duration::from_millis(100),
        Duration::from_secs(3),
        stopped,
    ));
    let wait = |gone: [u8; 16], what: &'static str| {
        let exists = &exists;
        async move {
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while exists(gone).await {
                assert!(std::time::Instant::now() < deadline, "{what}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };
    wait(
        old,
        "the scheduled purge never removed a session ended more than 365 days ago",
    )
    .await;
    assert!(
        exists(held).await,
        "the first pass took the one that could go and left the one a recording chunk still holds (item by item)"
    );
    assert!(exists(recent).await, "control: a recent session stays");
    // The second pass finds the chunk gone (the recording purge of the first pass took it, 30 days) and takes the held one.
    wait(held, "the schedule does not go on after the first pass").await;
    assert!(
        exists(recent).await,
        "control: a recent session still stays"
    );
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), scheduled)
        .await
        .expect("the purge task ends when the stop is announced")
        .unwrap();
}

/// A start that is refused AFTER the old place of the closing (a package signing key that is set and unusable) closes nothing.
#[tokio::test]
async fn a_start_refused_by_a_late_check_does_not_close_the_sessions_of_another_process() {
    let _alone = exclusive().await;
    let Some(url) = database_url() else { return };
    let Some(s) = Scene::locked(terminal_state(fast(), false), false).await else {
        return;
    };
    let [active, ..] = left_by_the_previous_process(&s).await;
    let directory = tempfile::tempdir().unwrap();
    match start(
        directory.path(),
        &url,
        &[("TARANTULA_PACKAGE_SIGNING_KEY", "zz")],
    ) {
        Started::Listening(child) => {
            stop(child);
            panic!("serve started with an unusable package signing key");
        }
        Started::Stopped { code, stderr, .. } => {
            assert_eq!(code, 1, "{stderr}");
            assert!(stderr.contains("TARANTULA_PACKAGE_SIGNING_KEY"), "{stderr}");
        }
    }
    assert_eq!(
        s.state_of(&active).await.0,
        "active",
        "the refusal came before the closing: the live session of another process is untouched"
    );
}

/// 05-FIA2 M1: one process per relay. The second SERVER on the same database is refused with a clear message and closes
/// NOTHING; once the first is gone its lock goes with it and the next one starts (and closes what it left).
#[tokio::test]
async fn a_second_server_on_the_same_database_is_refused_and_does_not_close_the_sessions_of_the_first()
 {
    let _alone = exclusive().await;
    let Some(url) = database_url() else { return };
    let Some(s) = Scene::locked(terminal_state(fast(), false), false).await else {
        return;
    };
    let directory = tempfile::tempdir().unwrap();
    let Started::Listening(first) = start(directory.path(), &url, &[]) else {
        panic!("the first serve did not start");
    };
    // Sessions that the first process "owns" now (it started before they existed, so it did not close them).
    let [active, connecting, pending] = left_by_the_previous_process(&s).await;
    match start(directory.path(), &url, &[]) {
        Started::Listening(second) => {
            stop(second);
            panic!("a second SERVER on the same database started");
        }
        Started::Stopped {
            code,
            stdout,
            stderr,
        } => {
            assert_eq!(code, 1, "{stderr}");
            assert!(
                stderr.contains("already owns the terminal relay"),
                "the refusal says why: {stderr}"
            );
            assert!(!stdout.contains("listening"), "{stdout}");
        }
    }
    for (session, state) in [
        (active, "active"),
        (connecting, "connecting"),
        (pending, "pending"),
    ] {
        assert_eq!(
            s.state_of(&session).await.0,
            state,
            "the refused process closed nothing of the first"
        );
    }
    // The lock is the connection of the first process: it ends with it. (The database notices the closed socket at once;
    // a few tries only absorb the scheduling of the test machine.)
    stop(first);
    let mut third = None;
    for _ in 0..20 {
        match start(directory.path(), &url, &[]) {
            Started::Listening(child) => {
                third = Some(child);
                break;
            }
            Started::Stopped { stderr, .. } => {
                assert!(stderr.contains("already owns"), "{stderr}");
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }
    let third = third.expect("the lock goes away with the process that held it");
    assert_eq!(
        s.state_of(&active).await,
        ("closed".into(), Some("server_restart".into())),
        "control: the next owner closes what the previous one left"
    );
    stop(third);
}

/// 05-FIA2 B2: the stop does not wait for a purge pass that is blocked in the database.
#[tokio::test]
async fn the_scheduled_purge_stops_with_the_server_even_in_the_middle_of_a_pass() {
    let _alone = exclusive().await;
    let Some(s) = Scene::locked(terminal_state(fast(), false), false).await else {
        return;
    };
    // The owner holds the table of the tickets: the pass blocks in its DELETE until the lock is released.
    let mut blocker = s.env.owner().await;
    sqlx::query("LOCK TABLE tarantula.terminal_tickets IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let scheduled = tokio::spawn(run_purge(
        s.env.db.runtime.clone(),
        Duration::ZERO,
        Duration::from_secs(3600),
        stopped,
    ));
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(
        !scheduled.is_finished(),
        "control: the pass is running and blocked"
    );
    stop.send(true).unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(5), scheduled).await;
    blocker.rollback().await.unwrap();
    ended
        .expect("the purge task ends when the stop is announced, even blocked in a pass")
        .unwrap();
}

/// Ends the backend that holds the advisory lock of the relay, the way a NAT, a load balancer or `idle_session_timeout`
/// would: from outside, without the process knowing. It acts as the LOGIN role of the backend (`RESET ROLE`), the only
/// one allowed to end it. True when there was one.
async fn kill_the_relay_lock_backend(s: &Scene) -> bool {
    let mut connection = s.env.db.runtime.acquire().await.expect("connection");
    sqlx::query("RESET ROLE")
        .execute(&mut *connection)
        .await
        .expect("login role");
    let ended: Option<bool> = sqlx::query_scalar("SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype='advisory' AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND pid<>pg_backend_pid() LIMIT 1")
        .fetch_optional(&mut *connection)
        .await
        .expect("pg_locks");
    // The connection goes back to the pool as the runtime role, as every connection of it is.
    sqlx::query("SET ROLE tarantula_runtime")
        .execute(&mut *connection)
        .await
        .expect("runtime role");
    ended == Some(true)
}

/// 05-FIA3 B-a: the lock of the relay lives on an idle connection. Lost without the process noticing, a second SERVER could
/// start; the beat notices and ends with an error (the SERVER then stops). A stop announced is not an error.
#[tokio::test]
async fn fi3_the_relay_lock_beats_and_a_lost_connection_ends_the_beat_with_an_error() {
    let _alone = exclusive().await;
    let Some(s) = Scene::locked(terminal_state(fast(), false), false).await else {
        return;
    };
    let lock = tarantula_server::terminal_api::RelayLock::acquire(&s.env.db.runtime)
        .await
        .expect("the lock is free");
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let beating = tokio::spawn({
        let lock = lock.clone();
        async move { lock.keep_alive(Duration::from_millis(200), stopped).await }
    });
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(
        !beating.is_finished(),
        "control: it beats and the connection answers"
    );
    assert!(
        kill_the_relay_lock_backend(&s).await,
        "the backend of the lock exists and was ended"
    );
    let ended = tokio::time::timeout(Duration::from_secs(5), beating)
        .await
        .expect("the beat notices the lost connection")
        .unwrap();
    assert!(ended.is_err(), "a lost lock is an error, not a quiet end");
    drop(stop);

    // Control: a stop announced ends the beat quietly (the lock was released with the dead connection: free again).
    let lock = tarantula_server::terminal_api::RelayLock::acquire(&s.env.db.runtime)
        .await
        .expect("the lock went away with its connection");
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let beating =
        tokio::spawn(async move { lock.keep_alive(Duration::from_millis(200), stopped).await });
    stop.send(true).unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(5), beating)
        .await
        .expect("the stop ends the beat")
        .unwrap();
    assert_eq!(ended, Ok(()));
}

/// 05-FIA3 B-a, against the real binary: the SERVER whose lock connection is lost stops in order (exit 1, says why) instead
/// of going on without the lock. The beat of production is 30 s, so this waits for the first one.
#[tokio::test]
async fn fi3_the_server_stops_when_the_connection_that_holds_the_relay_lock_is_lost() {
    let _alone = exclusive().await;
    let Some(url) = database_url() else { return };
    let Some(s) = Scene::locked(terminal_state(fast(), false), false).await else {
        return;
    };
    let directory = tempfile::tempdir().unwrap();
    let Started::Listening(mut server) = start(directory.path(), &url, &[]) else {
        panic!("serve did not start");
    };
    assert!(
        kill_the_relay_lock_backend(&s).await,
        "the SERVER holds a lock backend: it was ended"
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = server.0.try_wait().expect("try_wait") {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the SERVER went on without its relay lock"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    let mut stderr = String::new();
    let _ = server
        .0
        .stderr
        .take()
        .map(|mut pipe| pipe.read_to_string(&mut stderr));
    assert_eq!(status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("relay lock was lost"),
        "it says why: {stderr}"
    );
}

#[test]
fn main_wires_the_terminal_in_the_order_that_matters_and_leaves_the_pending_decisions_unwired() {
    // A guard over the SOURCE of the binary for what no process test can reach on Windows (the orderly stop needs a
    // signal) and for what must NOT be wired until the user decides (05-FIA). Comments are dropped first: they name what
    // is not wired. `at` panics when a marker is gone, so a rename cannot make the guard pass by emptiness.
    let source = include_str!("../src/main.rs");
    let code: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join(
            "
",
        );
    let at = |needle: &str| {
        code.find(needle)
            .unwrap_or_else(|| panic!("main.rs no longer has `{needle}`"))
    };
    assert!(
        at("TerminalState::from_env()") < at("close_orphans("),
        "the settings can stop the start before the database is touched"
    );
    // 05-FIA2 M1: the orphans close only after every check that can still refuse the start and after the bind, behind the
    // lock of the relay, and before the process announces that it listens (nothing accepts a connection before it).
    for late_check in [
        "TcpListener::bind(",
        "load_credential_key()",
        "PackageSigner::seed_from_env()",
        ".with_write_authority(",
        "startup_check(",
        "enroll_bind.parse()",
    ] {
        assert!(
            at(late_check) < at("RelayLock::acquire("),
            "`{late_check}` can still refuse the start: it comes BEFORE the lock and the closing of the orphans"
        );
    }
    assert!(
        at("RelayLock::acquire(") < at("close_orphans(")
            && at("close_orphans(") < at("listening on")
            && at("close_orphans(") < at("axum::serve("),
        "the lock comes first, then the orphans close, and all of it before the listener serves"
    );
    // 05-FIA3 B-a: the lock of the relay is beaten by a task of the set (a lost connection stops the SERVER).
    assert!(
        at("RelayLock::acquire(") < at(".keep_alive(")
            && at(".keep_alive(") < at("while let Some(result) = tasks.join_next().await"),
        "the connection that holds the lock of the relay is kept alive by a task of the SERVER"
    );
    let _ = at(".with_terminal(");
    let _ = at("terminal_api::run_purge(");
    assert!(
        at("shutdown_tx.send(true)") < at(".close_all(")
            && at(".close_all(") < at("while let Some(result) = tasks.join_next().await"),
        "the sessions are told to end when the stop starts, before the servers wait for their connections"
    );
    // DEC-135 opened the write authority (the signer and `writable_by_model` come together from the package-signing key, after
    // the key is checked and only if it exists). What is still pending (05-FIA, the WebSocket trilha) stays unwired.
    assert!(
        !code.contains("connect_info"),
        "`connect_info` is wired in main.rs: it waits for the decision of the user"
    );
    assert!(
        at("PackageSigner::seed_from_env()") < at(".with_write_authority("),
        "the signer is built from the key that was just checked"
    );
    for forgotten in ["with_write_signer(", "with_change_writable("] {
        assert!(
            !code.contains(forgotten),
            "`{forgotten}` is wired by hand in main.rs: the signer and the rule come only together, by `with_write_authority`"
        );
    }
}
