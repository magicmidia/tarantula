//! 05-T7: a gravacao opcional da SAIDA do terminal (M12; S7-12) contra PostgreSQL descartavel: desligada por padrao;
//! decidida quando a sessao e pedida; cifrada por pedacos com subchave por (organizacao, sessao); lida so por administrador,
//! auditada e entregue em fluxo e decifrada pedaco a pedaco; qualquer adulteracao (byte trocado, pedaco removido ou
//! trocado de lugar, chave de outra instalacao) e detectada e NUNCA termina num rodape "completo"; o banco nao deixa
//! reescrever nem pular indice nem passar de 64 MiB.

mod collection_support;
mod common;
mod org_fixture;
mod terminal_support;

use std::{sync::Arc, time::Duration};

use axum::{body::to_bytes, http::StatusCode};
use org_fixture::Person;
use serde_json::{Value, json};
use tarantula_server::terminal_recording::RecordingKey;
use terminal_support::{FakeAgent, REASON, Scene, terminal_state};
use tower::ServiceExt;

const TYPED: &str = "TypedSecret-Zq91";

async fn totp_for(scene: &Scene, who: &Person) -> String {
    let mut tx = scene.env.owner().await;
    sqlx::query("UPDATE tarantula.users SET last_totp_step=0 WHERE id=$1")
        .bind(&who.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    common::totp_code(&who.username, common::now())
}

/// Turns the recording of the organization ON, as an administrator does (a TOTP code).
async fn recording_on(s: &Scene) {
    let code = totp_for(s, &s.admin).await;
    let (status, _, body) = s
        .call(
            &s.admin,
            "PUT",
            "/terminal-settings",
            &[
                ("Idempotency-Key", &org_fixture::key()),
                ("If-Match", "\"1\""),
            ],
            json!({"recording_enabled": true, "totp_code": code}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A recorded session end to end: the AGENT prints `output`, the person types `TYPED`, the person closes. Returns the id.
async fn recorded(s: &Scene, agent: &mut FakeAgent, output: &[u8]) -> ([u8; 16], String) {
    let (mut conn, session, _) = s.open_session(&s.operator, &s.asset, agent).await;
    for part in output.chunks(16 * 1024) {
        agent.output(&session, &s.org, part);
    }
    conn.bytes(format!("enable\r{TYPED}\r").as_bytes()).await;
    let mut seen = Vec::new();
    conn.until("never", Duration::from_millis(250), &mut seen)
        .await;
    assert_eq!(seen, output, "the browser got every byte");
    conn.ack(output.len() as u64).await;
    conn.text(r#"{"t":"close"}"#).await;
    assert_eq!(
        conn.end_code(Duration::from_secs(3)).await.as_deref(),
        Some("user_closed")
    );
    s.wait_state(&session, "closed", Duration::from_secs(3))
        .await;
    let id: String = session.iter().map(|b| format!("{b:02x}")).collect();
    (session, id)
}

struct Download {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    /// `Err` when the body was cut by an error of the stream (a chunk that does not authenticate).
    body: Result<Vec<u8>, String>,
}

async fn download(s: &Scene, who: &Person, session_id: &str) -> Download {
    download_on(&s.app, &s.org, who, session_id).await
}

async fn download_on(app: &axum::Router, org: &str, who: &Person, session_id: &str) -> Download {
    let request = common::request(
        "GET",
        &format!("/api/v1/organizations/{org}/terminal-sessions/{session_id}/recording"),
        Some(&who.token),
        &[],
        Value::Null,
    );
    let response = app.clone().oneshot(request).await.expect("response");
    let (status, headers) = (response.status(), response.headers().clone());
    let body = to_bytes(response.into_body(), 64 << 20)
        .await
        .map(|bytes| bytes.to_vec())
        .map_err(|error| error.to_string());
    Download {
        status,
        headers,
        body,
    }
}

fn lines(body: &[u8]) -> Vec<Value> {
    std::str::from_utf8(body)
        .expect("NDJSON")
        .lines()
        .map(|line| serde_json::from_str(line).expect("one JSON per line"))
        .collect()
}

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

/// The owner edits the sealed chunks (the immutability trigger is switched off inside ONE transaction, which is what an
/// attacker with the schema owner could do): what the download must then detect.
async fn tamper(s: &Scene, sql: &'static str, session: &[u8; 16]) {
    let mut tx = s.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.terminal_recording_chunks DISABLE TRIGGER terminal_recording_chunks_immutable")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(sql)
        .bind(session.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE tarantula.terminal_recording_chunks ENABLE TRIGGER terminal_recording_chunks_immutable")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn the_recording_is_off_by_default_and_the_session_says_so() {
    let Some(s) = Scene::recording().await else {
        return;
    };
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let created = s.create_ok(&s.operator, &s.asset).await;
    assert_eq!(
        created["recording"], false,
        "the key exists but the organization did not turn it on"
    );
    let (session, id) = recorded(&s, &mut agent, b"nothing is kept").await;
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.terminal_recording_chunks WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        0
    );
    assert_eq!(
        download(&s, &s.admin, &id).await.status,
        StatusCode::NOT_FOUND,
        "a session that was not recorded has nothing to read"
    );
    let _ = session;
}

#[tokio::test]
async fn a_recorded_session_is_read_by_an_administrator_decrypted_in_order_and_without_the_input() {
    let Some(s) = Scene::recording().await else {
        return;
    };
    recording_on(&s).await;
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let output: Vec<u8> = (0..100_000_u32).map(|n| (n % 253) as u8).collect();
    let (session, id) = recorded(&s, &mut agent, &output).await;
    // The row says it was recorded; the chunks are sealed (the output is nowhere in them) and the last one is marked.
    let mut tx = s.env.owner().await;
    let rows: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as("SELECT idx,final,ciphertext FROM tarantula.terminal_recording_chunks WHERE session_id=$1 ORDER BY idx")
        .bind(session.as_slice())
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    drop(tx);
    assert_eq!(rows.len(), 4, "3 chunks of 32 KiB and the final one");
    assert!(rows.last().unwrap().1 && rows.iter().filter(|r| r.1).count() == 1);
    assert!(
        rows.iter()
            .all(|r| !r.2.windows(16).any(|w| w == &output[100..116])),
        "sealed at rest"
    );
    // An administrator downloads it: attachment, no sniffing, no cache; every chunk in order and a trailer that says complete.
    let got = download(&s, &s.admin, &id).await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(
        got.headers.get("content-type").unwrap(),
        "application/x-ndjson"
    );
    assert!(
        got.headers
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    assert_eq!(
        got.headers.get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(got.headers.get("cache-control").unwrap(), "no-store");
    let body = got.body.expect("a whole body");
    let all = lines(&body);
    assert_eq!(all[0]["session_id"], id.as_str());
    let mut plain = Vec::new();
    for line in &all[1..all.len() - 1] {
        plain.extend(decode_hex(line["output_hex"].as_str().unwrap()));
    }
    assert_eq!(plain, output, "the output, all of it, in order");
    assert!(
        !String::from_utf8_lossy(&body).contains(TYPED)
            && !plain.windows(TYPED.len()).any(|w| w == TYPED.as_bytes()),
        "the keys are never recorded"
    );
    assert_eq!(
        all.last().unwrap(),
        &json!({"end": true, "chunks": 4, "complete": true})
    );
    // The reading is audited (with the session and the actor), and the closing of the session said it was recorded.
    let audit = s.env.audit(&s.org).await;
    let read = audit
        .iter()
        .find(|(action, _)| action == "terminal.recording_read")
        .expect("audited");
    assert_eq!(read.1["terminal_session_id"], id.as_str());
    let opened = audit
        .iter()
        .find(|(action, _)| action == "terminal.session_opened")
        .expect("opened");
    assert_eq!(opened.1["recording"], true);
    // Who may not: an operator (even the owner of the session), a reader, another organization; and a session of another
    // organization by id is `404`.
    assert_eq!(
        download(&s, &s.operator, &id).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        download(&s, &s.reader, &id).await.status,
        StatusCode::FORBIDDEN
    );
    let org_b = s.env.org("term-rec-b").await;
    let outsider = s
        .env
        .person("term-rec-out", Some((&org_b, "organization_administrator")))
        .await;
    assert_eq!(
        download_on(&s.app, &org_b, &outsider, &id).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        download_on(&s.app, &s.org, &outsider, &id).await.status,
        StatusCode::NOT_FOUND
    );
    let missing = download(&s, &s.admin, &"00".repeat(16)).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_tampered_recording_is_never_presented_as_complete() {
    let Some(s) = Scene::recording().await else {
        return;
    };
    recording_on(&s).await;
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let output: Vec<u8> = (0..100_000_u32).map(|n| (n % 241) as u8).collect();
    let cases: [(&str, &'static str); 4] = [
        (
            "a changed byte",
            "UPDATE tarantula.terminal_recording_chunks SET ciphertext=set_byte(ciphertext,5,get_byte(ciphertext,5)#1) WHERE session_id=$1 AND idx=1",
        ),
        (
            "a chunk removed from the middle",
            "DELETE FROM tarantula.terminal_recording_chunks WHERE session_id=$1 AND idx=1",
        ),
        (
            "two chunks swapped",
            "UPDATE tarantula.terminal_recording_chunks SET idx=CASE idx WHEN 0 THEN 1 WHEN 1 THEN 0 ELSE idx END WHERE session_id=$1 AND idx IN (0,1) AND (SELECT true)",
        ),
        (
            "the final chunk removed",
            "DELETE FROM tarantula.terminal_recording_chunks WHERE session_id=$1 AND final",
        ),
    ];
    // Control first: the same recording, untouched, is complete.
    let (session, id) = recorded(&s, &mut agent, &output).await;
    let ok = download(&s, &s.admin, &id).await.body.expect("untouched");
    assert_eq!(lines(&ok).last().unwrap()["complete"], true);
    let _ = session;
    for (what, sql) in cases {
        let (session, id) = recorded(&s, &mut agent, &output).await;
        if what == "two chunks swapped" {
            // The primary key does not let two rows trade places in one statement: park one of them.
            tamper(&s, "UPDATE tarantula.terminal_recording_chunks SET idx=1000 WHERE session_id=$1 AND idx=0", &session).await;
            tamper(&s, "UPDATE tarantula.terminal_recording_chunks SET idx=0 WHERE session_id=$1 AND idx=1", &session).await;
            tamper(&s, "UPDATE tarantula.terminal_recording_chunks SET idx=1 WHERE session_id=$1 AND idx=1000", &session).await;
        } else {
            tamper(&s, sql, &session).await;
        }
        let got = download(&s, &s.admin, &id).await;
        assert_eq!(
            got.status,
            StatusCode::OK,
            "{what}: the headers went before the body"
        );
        match got.body {
            Err(_) => {}
            Ok(body) => {
                let all = lines(&body);
                let trailer = all.last().unwrap();
                assert_eq!(
                    trailer["complete"], false,
                    "{what}: a recording without its final chunk is reported incomplete: {trailer}"
                );
            }
        }
        // The reading is on record even when the download ended in error (the audit comes BEFORE the first byte).
        let reads = s
            .env
            .audit(&s.org)
            .await
            .iter()
            .filter(|(a, d)| {
                a == "terminal.recording_read" && d["terminal_session_id"] == id.as_str()
            })
            .count();
        assert_eq!(reads, 1, "{what}");
    }
    // Another installation's key (the same bytes in the chunks): nothing opens.
    let (_, id) = recorded(&s, &mut agent, &output).await;
    let other = terminal_support::app_with(&s.env, Some(Arc::clone(&s.signer)), {
        let mut state = terminal_state(terminal_support::fast(), false);
        state.recording_key = Some(Arc::new(RecordingKey::from_bytes([0x77; 32])));
        state
    });
    let got = download_on(&other, &s.org, &s.admin, &id).await;
    match got.body {
        Err(_) => {}
        Ok(body) => assert_ne!(
            lines(&body).last().unwrap()["complete"],
            true,
            "a key that is not the installation's opens nothing"
        ),
    }
}

#[tokio::test]
async fn the_recording_is_decided_when_the_session_is_requested_and_needs_the_key() {
    let Some(s) = Scene::recording().await else {
        return;
    };
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    // A session requested BEFORE the policy changes stays as it was requested, whatever the policy becomes.
    let before = s.create_ok(&s.operator, &s.asset).await;
    assert_eq!(before["recording"], false);
    recording_on(&s).await;
    let (_, detail) = s
        .get(
            &s.admin,
            &format!("/terminal-sessions/{}", before["id"].as_str().unwrap()),
        )
        .await;
    assert_eq!(
        detail["recording"], false,
        "the change of the policy does not touch a session in progress"
    );
    let other = s.env.person("term-rec2", Some((&s.org, "operator"))).await;
    s.grant(&other.id, terminal_support::Scope::Organization, 3600)
        .await;
    let after = s.create_ok(&other, &s.asset).await;
    assert_eq!(after["recording"], true);
    let _ = &mut agent;
    // An installation without the key cannot turn it on (503), and cannot request a session while it is on.
    let bare = Scene::new().await.expect("scene");
    let code = totp_for(&bare, &bare.admin).await;
    let (status, _, body) = bare
        .call(
            &bare.admin,
            "PUT",
            "/terminal-settings",
            &[
                ("Idempotency-Key", &org_fixture::key()),
                ("If-Match", "\"1\""),
            ],
            json!({"recording_enabled": true, "totp_code": code}),
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("recording_unavailable")
        ),
        "{body}"
    );
    // The row was turned on (with the key) in this organization; the same organization served by an application WITHOUT
    // the key refuses a request and a download (an organization that records has no session without a recording).
    let keyless = terminal_support::app_with(
        &s.env,
        Some(Arc::clone(&s.signer)),
        terminal_state(terminal_support::fast(), false),
    );
    let (status, _, body) = org_fixture::call_on(
        &keyless,
        "POST",
        &s.uri(&format!("/assets/{}/terminal-sessions", s.asset)),
        Some(&s.operator.token),
        &[("Idempotency-Key", &org_fixture::key())],
        json!({"reason": REASON}),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("recording_unavailable")
        ),
        "{body}"
    );
    assert_eq!(
        download_on(&keyless, &s.org, &s.admin, before["id"].as_str().unwrap())
            .await
            .status,
        StatusCode::NOT_FOUND,
        "not recorded: nothing to read"
    );
}

#[tokio::test]
async fn the_database_keeps_the_chunks_immutable_in_order_and_under_the_ceiling() {
    let Some(s) = Scene::recording().await else {
        return;
    };
    recording_on(&s).await;
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let (conn, session, _) = s.open_session(&s.operator, &s.asset, &mut agent).await;
    let append = |index: i64, last: bool, bytes: usize| {
        let (s, session) = (&s, session);
        async move {
            let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
            let result = sqlx::query("SELECT tarantula.terminal_recording_append($1,$2,$3,$4,$5)")
                .bind(&s.org)
                .bind(session.as_slice())
                .bind(index)
                .bind(last)
                .bind(vec![7_u8; bytes])
                .execute(&mut *tx)
                .await;
            match result {
                Ok(_) => {
                    tx.commit().await.unwrap();
                    Ok(())
                }
                Err(error) => Err(error.to_string()),
            }
        }
    };
    // The index is the next one: a gap and a repeat are refused; the next one (control) is accepted.
    assert!(
        append(5, false, 100)
            .await
            .unwrap_err()
            .contains("recording_index"),
        "a gap"
    );
    append(0, false, 100).await.expect("the first");
    assert!(
        append(0, false, 100)
            .await
            .unwrap_err()
            .contains("recording_index"),
        "a repeat (the nonce is the index)"
    );
    append(1, true, 100).await.expect("the final one");
    assert!(
        append(2, false, 100)
            .await
            .unwrap_err()
            .contains("recording_index"),
        "nothing after the final chunk"
    );
    // Sealed history: not even the owner rewrites it (outside the purge).
    let mut tx = s.env.owner().await;
    let error = sqlx::query(
        "UPDATE tarantula.terminal_recording_chunks SET ciphertext=ciphertext WHERE session_id=$1",
    )
    .bind(session.as_slice())
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(error.to_string().contains("never rewritten"), "{error}");
    drop(tx);
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let error = sqlx::query("DELETE FROM tarantula.terminal_recording_chunks WHERE session_id=$1")
        .bind(session.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("permission denied"), "{error}");
    drop(tx);
    // Another organization's session cannot be written (the context is the other organization's).
    let org_b = s.env.org("term-rec-c").await;
    let intruder = s
        .env
        .person("term-rec-in", Some((&org_b, "operator")))
        .await;
    let mut tx = s.env.runtime_tx(&intruder, false, &org_b).await;
    let error = sqlx::query("SELECT tarantula.terminal_recording_append($1,$2,9,false,$3)")
        .bind(&s.org)
        .bind(session.as_slice())
        .bind(vec![1_u8; 32])
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("organization context"),
        "{error}"
    );
    drop(tx);
    drop(conn);
}

#[tokio::test]
async fn a_recording_stops_at_64_mib_in_the_database_too() {
    let Some(s) = Scene::recording().await else {
        return;
    };
    recording_on(&s).await;
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let (conn, session, _) = s.open_session(&s.operator, &s.asset, &mut agent).await;
    // 2047 chunks of the largest size, as the owner (a fixture; the routine is what counts): 16 bytes under the ceiling.
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.terminal_recording_chunks(organization_id,session_id,idx,final,ciphertext) SELECT $1,$2,g,false,decode(repeat('00',32784),'hex') FROM generate_series(0,2046) g")
        .bind(&s.org)
        .bind(session.as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    let error = sqlx::query("SELECT tarantula.terminal_recording_append($1,$2,2047,false,$3)")
        .bind(&s.org)
        .bind(session.as_slice())
        .bind(vec![1_u8; 17])
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("recording_limit"), "{error}");
    drop(tx);
    // Control: exactly the 16 bytes that are left fit (a final chunk is at least the 16 of the seal).
    let mut tx = s.env.runtime_tx(&s.operator, false, &s.org).await;
    sqlx::query("SELECT tarantula.terminal_recording_append($1,$2,2047,true,$3)")
        .bind(&s.org)
        .bind(session.as_slice())
        .bind(vec![1_u8; 16])
        .execute(&mut *tx)
        .await
        .expect("16 bytes still fit");
    drop(tx);
    drop(conn);
}

/// The first line of a download (the header), read from the stream without waiting for the rest.
async fn header_line(app: &axum::Router, org: &str, who: &Person, session_id: &str) -> Value {
    use http_body_util::BodyExt;
    let request = common::request(
        "GET",
        &format!("/api/v1/organizations/{org}/terminal-sessions/{session_id}/recording"),
        Some(&who.token),
        &[],
        Value::Null,
    );
    let response = app.clone().oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let frame = body.frame().await.expect("a frame").expect("no error yet");
    let data = frame.into_data().expect("data");
    serde_json::from_slice(&data).expect("the header is one JSON line")
}

#[tokio::test]
async fn a_recorded_session_keeps_the_id_of_its_key_and_a_download_after_a_rotation_says_so() {
    let Some(s) = Scene::recording().await else {
        return;
    };
    recording_on(&s).await;
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let (session, id) = recorded(&s, &mut agent, b"some output").await;
    let expected = terminal_support::recording_key().key_id();
    // Stored with the session: the id, never the key.
    let stored = |session: [u8; 16]| {
        let s = &s;
        async move {
            let mut tx = s.env.owner().await;
            let id: Option<String> = sqlx::query_scalar(
                "SELECT recording_key_id FROM tarantula.terminal_sessions WHERE id=$1",
            )
            .bind(session.as_slice())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            id
        }
    };
    assert_eq!(stored(session).await.as_deref(), Some(expected.as_str()));
    // Control: a session that was not recorded has none.
    let plain = s
        .fixture_session(&s.operator, &s.asset, &s.operator_grant, "active")
        .await;
    assert_eq!(stored(plain).await, None);
    // The id is part of the scope of the session: it never changes (the second layer of the state machine; the first is
    // that nothing writes it after the birth).
    let mut tx = s.env.owner().await;
    let moved = sqlx::query(
        "UPDATE tarantula.terminal_sessions SET recording_key_id='0000000000000000' WHERE id=$1",
    )
    .bind(plain.as_slice())
    .execute(&mut *tx)
    .await;
    assert!(moved.is_err(), "the id of the key never changes");
    drop(tx);
    // The download names it, and says nothing is rotated while the key is the same one.
    let header = header_line(&s.app, &s.org, &s.admin, &id).await;
    assert_eq!(header["key_id"], expected.as_str());
    assert_eq!(header["key_rotated"], false);
    // The installation changes its key: the same recording now says it was made with another one (and, as every chunk
    // authenticates, the rest of the stream ends with an error instead of a false "complete").
    let rotated = terminal_support::app_with(
        &s.env,
        Some(Arc::clone(&s.signer)),
        tarantula_server::terminal_api::TerminalState {
            recording_key: Some(Arc::new(RecordingKey::from_bytes([9; 32]))),
            ..terminal_state(terminal_support::fast(), true)
        },
    );
    let header = header_line(&rotated, &s.org, &s.admin, &id).await;
    assert_eq!(
        header["key_id"],
        expected.as_str(),
        "the key of the session"
    );
    assert_eq!(header["key_rotated"], true);
    assert!(
        download_on(&rotated, &s.org, &s.admin, &id)
            .await
            .body
            .is_err(),
        "no chunk opens with the other key"
    );
}
