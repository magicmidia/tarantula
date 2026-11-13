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
        .env("TARANTULA_TOTP_KEY", "11".repeat(32))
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
    assert!(
        at("close_orphans(") < at("TcpListener::bind("),
        "the orphans close BEFORE the listener opens"
    );
    let _ = at(".with_terminal(");
    let _ = at("terminal_api::run_purge(");
    assert!(
        at("shutdown_tx.send(true)") < at(".close_all(")
            && at(".close_all(") < at("while let Some(result) = tasks.join_next().await"),
        "the sessions are told to end when the stop starts, before the servers wait for their connections"
    );
    // Pending decision of the user (DEC-131; 05-T7 "Ligacoes que ficam para o Gerente"): none of these is wired.
    for not_wired in [
        "with_write_signer",
        "connect_info",
        "writable_by_model",
        "changes::Writable",
    ] {
        assert!(
            !code.contains(not_wired),
            "`{not_wired}` is wired in main.rs: it waits for the decision of the user"
        );
    }
}
