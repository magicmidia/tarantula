//! 05-T7: o terminal remoto (v1, SOMENTE LEITURA) no SERVER contra PostgreSQL descartavel. Prova: o pedido recalcula
//! tudo e recusa cada coisa que falta (cada recusa com o seu controle positivo no mesmo cenario); o ticket e de uso unico
//! e vence; a credencial de leitura e declarada com TOTP e e DISJUNTA da de coleta (nas duas tabelas); os limites contam
//! sob trava; a rotina de revalidacao encerra por cada motivo; a maquina de estados recusa o que nao e transicao (por SQL
//! direto e pelo dono); o rele de ponta a ponta (ticket no primeiro quadro, AGENT falso, `ready`, bytes nos dois
//! sentidos, `ack`, encerramento, auditoria SEM teclas); a revogacao durante a sessao; o AGENT que cai; o SERVER que
//! reinicia. AGENT simulado: nada alcanca equipamento ou rede.

mod collection_support;
mod common;
mod org_fixture;
mod terminal_support;

use std::time::Duration;

use axum::http::StatusCode;
use org_fixture::key;
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};
use tarantula_contracts::agent_session::server_frame;
use tarantula_server::terminal::{SessionStore, TicketOutcome, links};
use terminal_support::{
    FakeAgent, PACKAGE_LABEL, REASON, SEED, Scene, Scope, TERMINAL_LABEL, verifies,
};

fn code_of(body: &Value) -> &str {
    body["code"].as_str().unwrap_or("")
}

async fn totp_for(scene: &Scene, who: &org_fixture::Person) -> String {
    let mut tx = scene.env.owner().await;
    sqlx::query("UPDATE tarantula.users SET last_totp_step=0 WHERE id=$1")
        .bind(&who.id)
        .execute(&mut *tx)
        .await
        .expect("rewind the totp step");
    tx.commit().await.expect("commit");
    common::totp_code(&who.username, common::now())
}

fn ticket_hash(ticket: &str) -> [u8; 32] {
    let raw: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&ticket[i * 2..i * 2 + 2], 16).expect("hex ticket"))
        .collect();
    digest(&SHA256, &raw).as_ref().try_into().expect("32 bytes")
}

// ---------------------------------------------------------------------------------------------
// O pedido: tudo recalculado, cada recusa com o controle positivo
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_request_needs_a_grant_that_covers_the_asset_for_every_role() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let call = |token: Option<&str>, org: &str| {
        let key = key();
        let app = s.app.clone();
        let uri = format!(
            "/api/v1/organizations/{org}/assets/{}/terminal-sessions",
            s.asset
        );
        let token = token.map(str::to_owned);
        async move {
            org_fixture::call_on(
                &app,
                "POST",
                &uri,
                token.as_deref(),
                &[("Idempotency-Key", &key)],
                json!({"reason": REASON}),
            )
            .await
        }
    };
    // 401 before anything.
    assert_eq!(call(None, &s.org).await.0, StatusCode::UNAUTHORIZED);
    // A reader never opens one; neither does an administrator WITHOUT a grant (DEC-126 #4)...
    assert_eq!(
        call(Some(&s.reader.token), &s.org).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(Some(&s.admin.token), &s.org).await.0,
        StatusCode::FORBIDDEN
    );
    // ... nor does an operator whose grant covers ANOTHER asset, or whose grant ended.
    let other = s.env.asset_with_ip(&s.org).await;
    let stranger = s.env.person("term-op2", Some((&s.org, "operator"))).await;
    s.grant(&stranger.id, Scope::Asset(other.clone()), 3600)
        .await;
    assert_eq!(
        call(Some(&stranger.token), &s.org).await.0,
        StatusCode::FORBIDDEN,
        "a grant of another asset"
    );
    let expired = s.env.person("term-op3", Some((&s.org, "operator"))).await;
    s.grant_with(&expired.id, Scope::Organization, 7200, -3600)
        .await;
    assert_eq!(
        call(Some(&expired.token), &s.org).await.0,
        StatusCode::FORBIDDEN,
        "an expired grant"
    );
    // Another organization's person: the organization does not exist for them.
    let org_b = s.env.org("term-b").await;
    let outsider = s
        .env
        .person("term-out", Some((&org_b, "organization_administrator")))
        .await;
    assert_eq!(
        call(Some(&outsider.token), &s.org).await.0,
        StatusCode::NOT_FOUND
    );
    // Controls: the operator with the grant opens; an administrator WITH a grant (issued by another) opens too.
    let (status, _, body) = call(Some(&s.operator.token), &s.org).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    s.grant(&s.admin.id, Scope::Organization, 3600).await;
    assert_eq!(
        call(Some(&s.admin.token), &s.org).await.0,
        StatusCode::CREATED
    );
    // A suspended organization recuses, the administrator's grant included.
    s.env.set_org_status(&s.org, "suspended").await;
    assert_eq!(
        call(Some(&s.admin.token), &s.org).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn the_request_validates_the_body_and_the_mode_is_only_read() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let (status, body) = s
        .create(
            &s.operator,
            &s.asset,
            json!({"reason": REASON, "mode": "write"}),
        )
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "terminal_mode_unsupported"
        )
    );
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.terminal_sessions WHERE organization_id=$1",
            &[&s.org]
        )
        .await,
        0,
        "nothing was created"
    );
    for bad in [
        json!({"reason": REASON, "mode": "root"}),
        json!({"reason": "curto"}),
        json!({"reason": format!("{REASON} -----BEGIN PRIVATE KEY----- abc")}),
        json!({"reason": REASON, "transport": "rsh"}),
        json!({"reason": REASON, "cols": 5}),
        json!({"reason": REASON, "extra": true}),
        json!({"reason": "com\ncontrole no motivo"}),
    ] {
        let (status, body) = s.create(&s.operator, &s.asset, bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    // The key is mandatory.
    let (status, _, _) = s
        .call(
            &s.operator,
            "POST",
            &format!("/assets/{}/terminal-sessions", s.asset),
            &[],
            json!({"reason": REASON}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Control: mode `read` and the plain request both open.
    let (status, body) = s
        .create(
            &s.operator,
            &s.asset,
            json!({"reason": REASON, "mode": "read"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn the_ticket_is_shown_once_only_its_hash_is_kept_and_it_never_outlives_the_grant() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let short = s.env.person("term-short", Some((&s.org, "operator"))).await;
    s.grant(&short.id, Scope::Organization, 300).await;
    let key = key();
    let path = format!("/assets/{}/terminal-sessions", s.asset);
    let (status, _, created) = s
        .call(
            &short,
            "POST",
            &path,
            &[("Idempotency-Key", &key)],
            json!({"reason": REASON}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let ticket = created["ticket"]
        .as_str()
        .expect("the ticket is in the 201");
    assert_eq!(ticket.len(), 64);
    assert_eq!(created["ws_path"], "/api/v1/terminal/ws");
    assert_eq!(created["subprotocol"], "tarantula.terminal.v1");
    assert!(
        created["max_seconds"].as_i64().unwrap() <= 300,
        "the duration never passes the grant: {created}"
    );
    assert_eq!(created["idle_seconds"], 600);
    // Only the SHA-256 is on record: the hash finds the row, the ticket itself is nowhere in the schema.
    let hash = ticket_hash(ticket);
    let mut tx = s.env.owner().await;
    let found: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tarantula.terminal_tickets WHERE token_sha256=$1")
            .bind(hash.as_slice())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(found, 1);
    // The same key returns the session WITHOUT the ticket (the secret is not kept).
    let (status, _, again) = s
        .call(
            &short,
            "POST",
            &path,
            &[("Idempotency-Key", &key)],
            json!({"reason": REASON}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(again["id"], created["id"]);
    assert!(again["ticket"].is_null(), "{again}");
}

#[tokio::test]
async fn a_terminal_never_opens_without_a_live_agent_that_speaks_it() {
    let Some(s) = Scene::new().await else { return };
    let sessions = || {
        s.count(
            "SELECT count(*) FROM tarantula.terminal_sessions WHERE organization_id=$1",
            &[&s.org],
        )
    };
    let tickets = || {
        s.count(
            "SELECT count(*) FROM tarantula.terminal_tickets WHERE organization_id=$1",
            &[&s.org],
        )
    };
    // No flow: offline, and nothing is created (a terminal is never queued).
    let (status, body) = s
        .create(&s.operator, &s.asset, json!({"reason": REASON}))
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "terminal_agent_offline")
    );
    let (_, availability) = s
        .get(
            &s.operator,
            &format!("/assets/{}/terminal-availability", s.asset),
        )
        .await;
    assert_eq!(availability["read"]["reason"], "agent_offline");
    assert_eq!(availability["agent_online"], false);
    // A flow that did not negotiate the terminal (minor 4): refused at once, no row, no ticket (H2).
    let old = FakeAgent::connect(&s.agent, 1, 4);
    let (status, body) = s
        .create(&s.operator, &s.asset, json!({"reason": REASON}))
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "terminal_agent_outdated")
    );
    assert_eq!((sessions().await, tickets().await), (0, 0));
    let (_, availability) = s
        .get(
            &s.operator,
            &format!("/assets/{}/terminal-availability", s.asset),
        )
        .await;
    assert_eq!(availability["read"]["reason"], "agent_outdated");
    drop(old);
    // Control: the AGENT with the minor opens (the same request).
    let _new = FakeAgent::connect(&s.agent, 2, 5);
    let (status, body) = s
        .create(&s.operator, &s.asset, json!({"reason": REASON}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (_, availability) = s
        .get(
            &s.operator,
            &format!("/assets/{}/terminal-availability", s.asset),
        )
        .await;
    assert_eq!(availability["read"]["available"], true);
    // The availability is for whoever asks: a reader has no permission (and no effect either way).
    let (_, availability) = s
        .get(
            &s.reader,
            &format!("/assets/{}/terminal-availability", s.asset),
        )
        .await;
    assert_eq!(availability["read"]["reason"], "no_permission");
}

#[tokio::test]
async fn the_asset_the_credential_and_the_transport_must_all_be_there() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let post = |asset: String, body: Value| {
        let s = &s;
        async move { s.create(&s.operator, &asset, body).await }
    };
    // No read-only credential: unavailable (and in v1 that is the end: there is no write to fall back to).
    let bare = s.env.asset_with_ip(&s.org).await;
    collection_support::serve_asset(&s.env, &s.org, &s.agent, &bare, &s.grantor.id).await;
    let key_id = s.env.host_key(&s.org, &bare).await;
    s.approve_host_key(&key_id).await;
    let (status, body) = post(bare.clone(), json!({"reason": REASON})).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "terminal_no_read_credential"),
        "{body}"
    );
    // An asset without an approved SSH host key.
    let keyless = s.env.asset_with_ip(&s.org).await;
    collection_support::serve_asset(&s.env, &s.org, &s.agent, &keyless, &s.grantor.id).await;
    let credential = terminal_support::ssh_credential(&s.env, &s.org).await;
    s.declare(&keyless, &credential).await;
    let (status, body) = post(keyless.clone(), json!({"reason": REASON})).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "terminal_host_key_unapproved"),
        "{body}"
    );
    // An asset no AGENT serves, a decommissioned one, and one with no address.
    let unserved = s.env.asset_with_ip(&s.org).await;
    let (status, body) = post(unserved, json!({"reason": REASON})).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "asset_not_served"),
        "{body}"
    );
    let (status, body) = post("no-such-asset".into(), json!({"reason": REASON})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    // Control: the ready asset opens.
    let (status, body) = post(s.asset.clone(), json!({"reason": REASON})).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn telnet_needs_the_three_switches_each_one_alone_refuses() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    // A telnet credential and no approved SSH key needed.
    let asset = s.env.asset_with_ip(&s.org).await;
    collection_support::serve_asset(&s.env, &s.org, &s.agent, &asset, &s.grantor.id).await;
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let credential: String = sqlx::query_scalar("INSERT INTO tarantula.credential_profiles(organization_id,name,kind,username) VALUES ($1,$2,'telnet_password','ops') RETURNING id")
        .bind(&s.org).bind(format!("tn-{}", common::random_hex())).fetch_one(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)")
        .bind(&s.org).bind(&credential).bind(org_fixture::random_bytes(12)).bind(org_fixture::random_bytes(32)).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    s.declare(&asset, &credential).await;
    let telnet = json!({"reason": REASON, "transport": "telnet"});
    let switches = |org: bool, asset_on: bool, terminal: bool| {
        let (s, asset) = (&s, asset.clone());
        async move {
            let mut tx = s.env.owner().await;
            for (table, value, key_col) in [
                ("organization_transport_policy", org, "organization_id"),
                ("terminal_settings", terminal, "organization_id"),
            ] {
                let sql = if table == "terminal_settings" {
                    "INSERT INTO tarantula.terminal_settings(organization_id,telnet_enabled) VALUES ($1,$2) ON CONFLICT (organization_id) DO UPDATE SET telnet_enabled=$2,revision=terminal_settings.revision+1".to_owned()
                } else {
                    "INSERT INTO tarantula.organization_transport_policy(organization_id,telnet_enabled) VALUES ($1,$2) ON CONFLICT (organization_id) DO UPDATE SET telnet_enabled=$2,revision=organization_transport_policy.revision+1".to_owned()
                };
                let _ = key_col;
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(&s.org)
                    .bind(value)
                    .execute(&mut *tx)
                    .await
                    .expect("switch");
            }
            sqlx::query("INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,$3) ON CONFLICT (organization_id,asset_id) DO UPDATE SET telnet_enabled=$3,revision=asset_transport_policy.revision+1")
                .bind(&s.org).bind(&asset).bind(asset_on).execute(&mut *tx).await.expect("asset switch");
            tx.commit().await.expect("commit");
        }
    };
    for (org, asset_on, terminal) in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
    ] {
        switches(org, asset_on, terminal).await;
        let (status, body) = s.create(&s.operator, &asset, telnet.clone()).await;
        assert_eq!(
            (status, code_of(&body)),
            (StatusCode::CONFLICT, "terminal_telnet_not_allowed"),
            "{org} {asset_on} {terminal}: {body}"
        );
    }
    // Control: the three on, it opens. And no fallback: SSH was never asked for, and an SSH request on an asset with
    // no SSH credential is refused (it never becomes Telnet).
    switches(true, true, true).await;
    let (status, body) = s.create(&s.operator, &asset, telnet.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["transport"], "telnet");
    let (status, body) = s
        .create(&s.operator, &asset, json!({"reason": REASON}))
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "terminal_no_read_credential"),
        "ssh does not fall back to telnet: {body}"
    );
}

#[tokio::test]
async fn changing_the_management_address_turns_telnet_off_for_the_asset() {
    let Some(s) = Scene::new().await else { return };
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,true)")
        .bind(&s.org).bind(&s.asset).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let telnet_on = || {
        s.count("SELECT count(*) FROM tarantula.asset_transport_policy WHERE organization_id=$1 AND asset_id=$2 AND telnet_enabled", &[&s.org, &s.asset])
    };
    assert_eq!(telnet_on().await, 1);
    // Control: a change that is not the address leaves it on.
    let mut tx = s.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.assets SET display_name='renamed' WHERE organization_id=$1 AND id=$2",
    )
    .bind(&s.org)
    .bind(&s.asset)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(telnet_on().await, 1);
    let mut tx = s.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.assets SET management_ip='192.0.2.99' WHERE organization_id=$1 AND id=$2",
    )
    .bind(&s.org)
    .bind(&s.asset)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        telnet_on().await,
        0,
        "the credential would go to a new address: an administrator turns it on again"
    );
    // The switch is not turned off in silence: the trail says which asset and why (and the control above left none).
    let telnet_audits = |org: &str| {
        let (s, org) = (&s, org.to_owned());
        async move {
            s.env
                .audit(&org)
                .await
                .into_iter()
                .filter(|(action, _)| action == "transport_policy.asset_telnet_disabled")
                .collect::<Vec<_>>()
        }
    };
    let audits = telnet_audits(&s.org).await;
    assert_eq!(audits.len(), 1, "{audits:?}");
    assert_eq!(audits[0].1["asset_id"], s.asset.as_str());
    assert_eq!(audits[0].1["reason"], "management_address_changed");
}

#[tokio::test]
async fn changing_the_management_port_turns_telnet_off_for_the_asset_and_another_field_does_not() {
    let Some(s) = Scene::new().await else { return };
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,true)")
        .bind(&s.org).bind(&s.asset).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let telnet_on = || {
        s.count("SELECT count(*) FROM tarantula.asset_transport_policy WHERE organization_id=$1 AND asset_id=$2 AND telnet_enabled", &[&s.org, &s.asset])
    };
    for (statement, expected) in [
        // Controls: another field, and the same port written again, leave it on.
        (
            "UPDATE tarantula.assets SET display_name='renamed' WHERE organization_id=$1 AND id=$2",
            1,
        ),
        (
            "UPDATE tarantula.assets SET management_port=NULL WHERE organization_id=$1 AND id=$2",
            1,
        ),
        // A new port sends the credential to another service.
        (
            "UPDATE tarantula.assets SET management_port=2222 WHERE organization_id=$1 AND id=$2",
            0,
        ),
    ] {
        let mut tx = s.env.owner().await;
        sqlx::query(statement)
            .bind(&s.org)
            .bind(&s.asset)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(telnet_on().await, expected, "{statement}");
    }
}

// ---------------------------------------------------------------------------------------------
// O ticket
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_ticket_is_redeemed_once_and_stays_redeemed() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let created = s.create_ok(&s.operator, &s.asset).await;
    let hash = ticket_hash(created["ticket"].as_str().unwrap());
    let store = s.store();
    // Two connections at once: exactly one wins.
    let (a, b) = tokio::join!(store.consume_ticket(hash), store.consume_ticket(hash));
    let outcomes = [a.unwrap(), b.unwrap()];
    let won = outcomes
        .iter()
        .filter(|o| matches!(o, TicketOutcome::Redeemed(_)))
        .count();
    assert_eq!(won, 1, "{outcomes:?}");
    assert!(
        outcomes
            .iter()
            .any(|o| matches!(o, TicketOutcome::Rejected("used"))),
        "{outcomes:?}"
    );
    // And later too (the redemption is for good); an unknown ticket is `unknown`.
    assert!(matches!(
        store.consume_ticket(hash).await.unwrap(),
        TicketOutcome::Rejected("used")
    ));
    assert!(matches!(
        store.consume_ticket([7; 32]).await.unwrap(),
        TicketOutcome::Rejected("unknown")
    ));
    // The session went `connecting` once, and the replay left ONE audit row for the minute, never the ticket.
    let session = Scene::session_bytes(&created);
    assert_eq!(s.state_of(&session).await.0, "connecting");
    assert_eq!(s.count("SELECT count(*) FROM tarantula.audit_events WHERE organization_id=$1 AND action='terminal.ticket_rejected'", &[&s.org]).await, 1);
}

#[tokio::test]
async fn a_ticket_expires_in_sixty_seconds() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let fresh = s.create_ok(&s.operator, &s.asset).await;
    let old = s.create_ok(&s.operator, &s.asset).await;
    // Age the second one past its 60 s (the owner switches the guard off for the statement, in a transaction).
    let mut tx = s.env.owner().await;
    sqlx::query("ALTER TABLE tarantula.terminal_tickets DISABLE TRIGGER terminal_tickets_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.terminal_tickets SET created_at=clock_timestamp()-interval '120 seconds',expires_at=clock_timestamp()-interval '61 seconds' WHERE session_id=$1")
        .bind(Scene::session_bytes(&old).as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("ALTER TABLE tarantula.terminal_tickets ENABLE TRIGGER terminal_tickets_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let store = s.store();
    assert!(matches!(
        store
            .consume_ticket(ticket_hash(old["ticket"].as_str().unwrap()))
            .await
            .unwrap(),
        TicketOutcome::Rejected("expired")
    ));
    assert!(
        matches!(
            store
                .consume_ticket(ticket_hash(fresh["ticket"].as_str().unwrap()))
                .await
                .unwrap(),
            TicketOutcome::Redeemed(_)
        ),
        "control: the fresh one redeems"
    );
}

#[tokio::test]
async fn a_ticket_of_a_web_session_that_was_revoked_opens_nothing() {
    let Some(s) = Scene::new().await else { return };
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let person = s.env.person("term-web", Some((&s.org, "operator"))).await;
    s.grant(&person.id, Scope::Organization, 3600).await;
    let created = s.create_ok(&person, &s.asset).await;
    let session = Scene::session_bytes(&created);
    s.env.revoke_session(&person.token).await;
    let mut conn = s.connect();
    conn.hello(created["ticket"].as_str().unwrap()).await;
    assert_eq!(
        conn.end_code(Duration::from_secs(3)).await.as_deref(),
        Some("session_revoked")
    );
    assert!(
        agent.next_open(Duration::from_millis(300)).await.is_none(),
        "the AGENT was never asked to open"
    );
    assert_eq!(
        s.wait_state(&session, "refused", Duration::from_secs(2))
            .await,
        ("refused".into(), Some("session_revoked".into()))
    );
}

// ---------------------------------------------------------------------------------------------
// A credencial de leitura (H1)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_read_credential_is_declared_with_a_totp_code_and_the_declaration_is_on_record() {
    let Some(s) = Scene::new().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    let credential = terminal_support::ssh_credential(&s.env, &s.org).await;
    let path = format!("/assets/{asset}/terminal-credentials");
    let (status, current) = s.get(&s.admin, &path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(current["revision"], 1);
    let put = |who: &org_fixture::Person, revision: &str, body: Value| {
        let (s, path, who, revision) = (&s, path.clone(), who.clone(), revision.to_owned());
        async move {
            s.call(
                &who,
                "PUT",
                &path,
                &[("Idempotency-Key", &key()), ("If-Match", &revision)],
                body,
            )
            .await
        }
    };
    let body = |code: Option<String>, declaration: bool| {
        let mut body = json!({"credential_ids": [credential.clone()], "declaration": declaration});
        if let Some(code) = code {
            body["totp_code"] = json!(code);
        }
        body
    };
    // An operator and a reader cannot; the declaration is mandatory; no code, a wrong code: 403, nothing on record.
    assert_eq!(
        put(&s.operator, "\"1\"", body(None, true)).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        put(&s.reader, "\"1\"", body(None, true)).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        put(
            &s.admin,
            "\"1\"",
            body(Some(totp_for(&s, &s.admin).await), false)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST,
        "no declaration"
    );
    let (status, _, refused) = put(&s.admin, "\"1\"", body(None, true)).await;
    assert_eq!(
        (status, code_of(&refused)),
        (StatusCode::FORBIDDEN, "reauthentication_failed")
    );
    let count = || {
        s.count("SELECT count(*) FROM tarantula.terminal_read_credentials WHERE organization_id=$1 AND asset_id=$2", &[&s.org, &asset])
    };
    assert_eq!(count().await, 0);
    // The right code declares it, with the author, and audits it with the use of the code.
    let (status, headers, listed) = put(
        &s.admin,
        "\"1\"",
        body(Some(totp_for(&s, &s.admin).await), true),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["credentials"][0]["declared_by"], s.admin.id.as_str());
    assert_eq!(
        listed["credentials"][0]["label"],
        "leitura declarada pelo administrador"
    );
    assert!(headers.get("ETag").is_some());
    assert_eq!(count().await, 1);
    let actions = s.env.audit(&s.org).await;
    let updated = actions
        .iter()
        .find(|(action, _)| action == "terminal_read_credentials.updated")
        .expect("audited");
    assert_eq!(updated.1["totp_used"], true);
    // A reused code, and the stale revision.
    let revision = listed["revision"].as_i64().unwrap().to_string();
    let reused = common::totp_code(&s.admin.username, common::now());
    assert_eq!(
        put(
            &s.admin,
            &format!("\"{revision}\""),
            body(Some(reused), true)
        )
        .await
        .0,
        StatusCode::FORBIDDEN,
        "the code was consumed"
    );
    assert_eq!(
        put(
            &s.admin,
            "\"1\"",
            body(Some(totp_for(&s, &s.admin).await), true)
        )
        .await
        .0,
        StatusCode::PRECONDITION_FAILED,
        "a stale If-Match"
    );
    // Five wrong codes lock the person (429); after the lock ends the right code is accepted again (control).
    for _ in 0..5 {
        put(
            &s.admin,
            &format!("\"{revision}\""),
            body(Some("000000".into()), true),
        )
        .await;
    }
    let (status, _, locked) = put(
        &s.admin,
        &format!("\"{revision}\""),
        body(Some(totp_for(&s, &s.admin).await), true),
    )
    .await;
    assert_eq!(
        (status, code_of(&locked)),
        (StatusCode::TOO_MANY_REQUESTS, "reauthentication_locked"),
        "{locked}"
    );
    // The time passes (the table is the person's: its policy asks for the person and the organization of the context).
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query("SELECT set_config('tarantula.organization_id',$1,true)")
        .bind(&s.org)
        .execute(&mut *tx)
        .await
        .unwrap();
    let cleared = sqlx::query("UPDATE tarantula.reauth_throttles SET locked_until=NULL,failures=0 WHERE organization_id=$1 AND user_id=$2")
        .bind(&s.org)
        .bind(&s.admin.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(cleared.rows_affected(), 1, "the lock of the person");
    tx.commit().await.unwrap();
    let (status, _, _) = put(
        &s.admin,
        &format!("\"{revision}\""),
        body(Some(totp_for(&s, &s.admin).await), true),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_two_lists_of_credentials_never_share_a_profile_in_any_layer() {
    let Some(s) = Scene::new().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    let (terminal_one, collection_one) = (
        terminal_support::ssh_credential(&s.env, &s.org).await,
        terminal_support::ssh_credential(&s.env, &s.org).await,
    );
    // API, both directions: the terminal list first, then the collection link of the SAME profile; and the reverse.
    let code = totp_for(&s, &s.admin).await;
    let (status, _, body) = s
        .call(&s.admin, "PUT", &format!("/assets/{asset}/terminal-credentials"), &[("Idempotency-Key", &key()), ("If-Match", "\"1\"")],
            json!({"credential_ids": [terminal_one.clone()], "declaration": true, "totp_code": code}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let link = |credential: &str| {
        let (s, asset, credential) = (&s, asset.clone(), credential.to_owned());
        async move {
            s.call(
                &s.admin,
                "POST",
                &format!("/assets/{asset}/credentials"),
                &[("Idempotency-Key", &key())],
                json!({"credential_id": credential, "priority": 1}),
            )
            .await
        }
    };
    let (status, _, body) = link(&terminal_one).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "credential_not_disjoint"),
        "{body}"
    );
    assert_eq!(
        link(&collection_one).await.0,
        StatusCode::CREATED,
        "control: a different profile links"
    );
    let code = totp_for(&s, &s.admin).await;
    let (_, current) = s
        .get(&s.admin, &format!("/assets/{asset}/terminal-credentials"))
        .await;
    let revision = format!("\"{}\"", current["revision"]);
    let (status, _, body) = s
        .call(&s.admin, "PUT", &format!("/assets/{asset}/terminal-credentials"), &[("Idempotency-Key", &key()), ("If-Match", &revision)],
            json!({"credential_ids": [collection_one.clone()], "declaration": true, "totp_code": code}))
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "credential_not_disjoint"),
        "{body}"
    );
    // SQL, both tables, as the runtime (with the context of an administrator) and as the owner.
    for as_owner in [false, true] {
        let tx_for = || async {
            if as_owner {
                s.env.owner_as(&s.admin.id).await
            } else {
                s.env.runtime_tx(&s.admin, false, &s.org).await
            }
        };
        let mut tx = tx_for().await;
        let error = sqlx::query("INSERT INTO tarantula.terminal_read_credentials(organization_id,asset_id,credential_id,priority,declared_by) VALUES ($1,$2,$3,2,$4)")
            .bind(&s.org).bind(&asset).bind(&collection_one).bind(&s.admin.id).execute(&mut *tx).await.expect_err("a collection profile is not a terminal one");
        assert!(
            error.to_string().contains("credential_not_disjoint"),
            "owner={as_owner}: {error}"
        );
        drop(tx);
        let mut tx = tx_for().await;
        let error = sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,5)")
            .bind(&s.org).bind(&asset).bind(&terminal_one).execute(&mut *tx).await.expect_err("a terminal profile is not a collection one");
        assert!(
            error.to_string().contains("credential_not_disjoint"),
            "owner={as_owner}: {error}"
        );
        drop(tx);
    }
    // A profile of another purpose or kind is no terminal credential at all.
    let snmp = s.env.credential(&s.org).await;
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let error = sqlx::query("INSERT INTO tarantula.terminal_read_credentials(organization_id,asset_id,credential_id,priority,declared_by) VALUES ($1,$2,$3,2,$4)")
        .bind(&s.org).bind(&asset).bind(&snmp).bind(&s.admin.id).execute(&mut *tx).await.expect_err("an SNMP profile");
    assert!(
        error.to_string().contains("not_a_terminal_credential"),
        "{error}"
    );
}

// ---------------------------------------------------------------------------------------------
// Limites contados sob trava
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_nth_session_opens_and_the_next_does_not_for_a_person_an_asset_and_the_pending_ones() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    // Per person: 3 live ones. Two on two assets, the third opens (control), the fourth is refused with its scope.
    let (a, b, c) = (
        s.ready_asset().await,
        s.ready_asset().await,
        s.ready_asset().await,
    );
    let user = s.env.person("term-lim", Some((&s.org, "operator"))).await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    for asset in [&a, &b] {
        s.fixture_session(&user, asset, &grant, "active").await;
    }
    let (status, body) = s.create(&user, &c, json!({"reason": REASON})).await;
    assert_eq!(status, StatusCode::CREATED, "the third opens: {body}");
    let third = Scene::session_bytes(&body);
    s.fixture_session(&user, &c, &grant, "active").await;
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.terminal_sessions WHERE organization_id=$1 AND user_id=$2 AND state='active'",
            &[&s.org, &user.id]
        )
        .await,
        3,
        "three live ones"
    );
    let (status, body) = s.create(&user, &s.asset, json!({"reason": REASON})).await;
    assert_eq!(
        (status, body["scope"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("user")),
        "{body}"
    );
    assert_eq!(body["code"], "terminal_limit_reached");
    // `pending` ones count against their own ceiling (5) and not against the live ones: another person, same asset.
    let user2 = s.env.person("term-lim2", Some((&s.org, "operator"))).await;
    let grant2 = s.grant(&user2.id, Scope::Organization, 3600).await;
    for _ in 0..5 {
        s.fixture_session(&user2, &s.asset, &grant2, "pending")
            .await;
    }
    let (status, body) = s.create(&user2, &s.asset, json!({"reason": REASON})).await;
    assert_eq!(
        (status, body["scope"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("pending")),
        "{body}"
    );
    let _ = third;
    // Per asset: 2 live ones. The first person had two on `a` and `b`, so put two on `s.asset` with other people.
    let (p1, p2, p3) = (
        s.env.person("term-a1", Some((&s.org, "operator"))).await,
        s.env.person("term-a2", Some((&s.org, "operator"))).await,
        s.env.person("term-a3", Some((&s.org, "operator"))).await,
    );
    let mut grants = Vec::new();
    for p in [&p1, &p2, &p3] {
        grants.push(s.grant(&p.id, Scope::Organization, 3600).await);
    }
    s.fixture_session(&p1, &s.asset, &grants[0], "active").await;
    let (status, body) = s.create(&p2, &s.asset, json!({"reason": REASON})).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the second on the asset opens: {body}"
    );
    s.fixture_session(&p2, &s.asset, &grants[1], "connecting")
        .await;
    let (status, body) = s.create(&p3, &s.asset, json!({"reason": REASON})).await;
    assert_eq!(
        (status, body["scope"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("asset")),
        "{body}"
    );
}

#[tokio::test]
async fn the_ceiling_per_organization_per_agent_and_the_pace_of_requests_are_counted_too() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    // 20 live ones in the organization (10 assets, 2 each, 7 people). The 20th is the last that opens.
    let mut people = Vec::new();
    for n in 0..7 {
        let person = s
            .env
            .person(&format!("term-org{n}"), Some((&s.org, "operator")))
            .await;
        let grant = s.grant(&person.id, Scope::Organization, 3600).await;
        people.push((person, grant));
    }
    let mut assets = Vec::new();
    for _ in 0..10 {
        assets.push(s.ready_asset().await);
    }
    let mut made = 0;
    'fill: for (index, asset) in assets.iter().enumerate() {
        for slot in 0..2 {
            if made == 19 {
                break 'fill;
            }
            let (person, grant) = &people[(index * 2 + slot) % 7];
            s.fixture_session(person, asset, grant, "active").await;
            made += 1;
        }
    }
    let last = s.env.person("term-last", Some((&s.org, "operator"))).await;
    s.grant(&last.id, Scope::Organization, 3600).await;
    let (status, body) = s.create(&last, &assets[9], json!({"reason": REASON})).await;
    assert_eq!(status, StatusCode::CREATED, "the 20th opens: {body}");
    s.fixture_session(
        &last,
        &assets[9],
        &s.grant(&last.id, Scope::Organization, 3600).await,
        "connecting",
    )
    .await;
    let fresh = s.ready_asset().await;
    let (status, body) = s.create(&last, &fresh, json!({"reason": REASON})).await;
    assert_eq!(
        (status, body["scope"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("organization")),
        "{body}"
    );
    // The pace: a person asks 10 times a minute and the 11th is `tickets` (the asset ceilings aside: pending ones and a
    // fresh person per asset keep the other ceilings away).
    let fast_one = s.env.person("term-pace", Some((&s.org, "operator"))).await;
    let grant = s.grant(&fast_one.id, Scope::Organization, 3600).await;
    // The organization is full of live sessions: close them (as the owner) so only the pace counts.
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.terminal_sessions SET state='closed',close_reason='user_closed',ended_at=clock_timestamp() WHERE organization_id=$1 AND state IN ('connecting','active')").bind(&s.org).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    for n in 0..10 {
        let id = s
            .fixture_session(&fast_one, &s.asset, &grant, "pending")
            .await;
        let mut tx = s.env.owner().await;
        sqlx::query("UPDATE tarantula.terminal_sessions SET state='expired',ended_at=clock_timestamp() WHERE id=$1").bind(id.as_slice()).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        let _ = n;
    }
    let (status, body) = s
        .create(&fast_one, &s.asset, json!({"reason": REASON}))
        .await;
    assert_eq!(
        (status, body["scope"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("tickets")),
        "{body}"
    );
}

#[tokio::test]
async fn the_requests_are_counted_under_the_lock_of_the_organization_not_on_luck() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let user = s.env.person("term-race", Some((&s.org, "operator"))).await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    // Four `pending` ones: one place left of the five.
    for _ in 0..4 {
        s.fixture_session(&user, &s.asset, &grant, "pending").await;
    }
    // The lock of the organization held by an open transaction: neither request can finish while it is held (they WAIT
    // for it: the count is theirs to make only when they hold it) ...
    let mut holder = s.env.owner().await;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('tarantula:terminal:' || $1, 0))")
        .bind(&s.org)
        .execute(&mut *holder)
        .await
        .unwrap();
    let request = || {
        let (app, token) = (s.app.clone(), user.token.clone());
        let uri = s.uri(&format!("/assets/{}/terminal-sessions", s.asset));
        tokio::spawn(async move {
            org_fixture::call_on(
                &app,
                "POST",
                &uri,
                Some(&token),
                &[("Idempotency-Key", &key())],
                json!({"reason": REASON}),
            )
            .await
        })
    };
    let (first, second) = (request(), request());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !first.is_finished() && !second.is_finished(),
        "both requests wait for the lock of the organization"
    );
    holder.commit().await.unwrap();
    // ... and then, one after the other, exactly one of them gets the last place.
    let (r1, r2) = (first.await.unwrap(), second.await.unwrap());
    let mut statuses = [r1.0, r2.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::CREATED, StatusCode::TOO_MANY_REQUESTS],
        "{:?} {:?}",
        r1.2,
        r2.2
    );
}

#[tokio::test]
async fn the_limit_of_live_sessions_is_counted_again_when_a_ticket_is_redeemed() {
    let Some(s) = Scene::new().await else { return };
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let user = s
        .env
        .person("term-redeem", Some((&s.org, "operator")))
        .await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    let (a, b, c) = (
        s.ready_asset().await,
        s.ready_asset().await,
        s.ready_asset().await,
    );
    // Two live ones, and two tickets requested while the person was still under the ceiling of three.
    s.fixture_session(&user, &a, &grant, "active").await;
    s.fixture_session(&user, &b, &grant, "active").await;
    let first = s.create_ok(&user, &c).await;
    let second = s.create_ok(&user, &s.asset).await;
    // The first redemption is the third live one (control: it opens) ...
    let conn = s.connect();
    conn.hello(first["ticket"].as_str().unwrap()).await;
    let open = agent
        .next_open(Duration::from_secs(3))
        .await
        .expect("the third opens");
    assert_eq!(open.session_id, Scene::session_bytes(&first).to_vec());
    // ... the second would be the fourth: refused when it is redeemed, audited, and the AGENT is never asked.
    let mut busy = s.connect();
    busy.hello(second["ticket"].as_str().unwrap()).await;
    assert_eq!(
        busy.end_code(Duration::from_secs(3)).await.as_deref(),
        Some("agent_busy")
    );
    assert!(agent.next_open(Duration::from_millis(300)).await.is_none());
    let session = Scene::session_bytes(&second);
    assert_eq!(
        s.state_of(&session).await,
        ("refused".into(), Some("agent_busy".into()))
    );
    assert!(
        s.audit_actions()
            .await
            .contains(&"terminal.session_refused".to_owned())
    );
}

// ---------------------------------------------------------------------------------------------
// A rotina unica de revalidacao: um motivo por vez, cada um com o controle positivo
// ---------------------------------------------------------------------------------------------

struct Live {
    s: Scene,
    user: org_fixture::Person,
    asset: String,
    grant: String,
    session: [u8; 16],
    _agent: FakeAgent,
}

async fn live() -> Option<Live> {
    let s = Scene::new().await?;
    let agent = FakeAgent::connect(&s.agent, 1, 5);
    let user = s.env.person("term-rev", Some((&s.org, "operator"))).await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    let asset = s.ready_asset().await;
    let session = s.fixture_session(&user, &asset, &grant, "active").await;
    Some(Live {
        s,
        user,
        asset,
        grant,
        session,
        _agent: agent,
    })
}

impl Live {
    async fn owner_sql(&self, sql: &'static str, binds: &[&str]) {
        let mut tx = self.s.env.owner_as(&self.s.admin.id).await;
        let mut query = sqlx::query(sql);
        for bind in binds {
            query = query.bind(*bind);
        }
        query.execute(&mut *tx).await.expect(sql);
        tx.commit().await.expect("commit");
    }
}

#[tokio::test]
async fn the_check_lets_a_healthy_session_go_on_and_ends_it_by_each_loss_of_authority() {
    let Some(l) = live().await else { return };
    assert_eq!(
        l.s.check(&l.session).await,
        None,
        "control: nothing is wrong, the session goes on"
    );
    // The grant: revoked, and by the validity (the window ended).
    l.owner_sql("UPDATE tarantula.operator_grants SET valid_from=clock_timestamp()-interval '2 hours',valid_until=clock_timestamp()-interval '1 hour' WHERE id=$1", &[&l.grant]).await;
    assert_eq!(
        l.s.check(&l.session).await.as_deref(),
        Some("grant_revoked"),
        "a grant whose window ended covers nothing"
    );
    l.owner_sql("UPDATE tarantula.operator_grants SET valid_from=clock_timestamp()-interval '1 minute',valid_until=clock_timestamp()+interval '1 hour' WHERE id=$1", &[&l.grant]).await;
    assert_eq!(
        l.s.check(&l.session).await,
        None,
        "control: the window is back"
    );
    l.owner_sql("UPDATE tarantula.operator_grants SET status='revoked',revoked_at=clock_timestamp(),revoked_by=granted_by,revoked_cause='administrator' WHERE id=$1", &[&l.grant]).await;
    assert_eq!(
        l.s.check(&l.session).await.as_deref(),
        Some("grant_revoked")
    );
}

#[tokio::test]
async fn the_check_ends_the_session_when_the_person_the_organization_or_the_web_session_goes() {
    for reason in [
        "user_suspended",
        "membership_revoked",
        "organization_suspended",
        "session_revoked",
    ] {
        let Some(l) = live().await else { return };
        assert_eq!(l.s.check(&l.session).await, None, "{reason}: control");
        match reason {
            "user_suspended" => l.s.env.set_user_status(&l.user.id, "suspended").await,
            "membership_revoked" => {
                l.s.env
                    .change_link(&l.user.id, &l.s.org, "operator", "revoked")
                    .await
            }
            "organization_suspended" => l.s.env.set_org_status(&l.s.org, "suspended").await,
            _ => l.s.env.revoke_session(&l.user.token).await,
        }
        assert_eq!(
            l.s.check(&l.session).await.as_deref(),
            Some(reason),
            "{reason}"
        );
    }
}

#[tokio::test]
async fn the_check_ends_the_session_when_the_asset_the_agent_the_credential_or_the_key_go() {
    for reason in [
        "asset_deleted",
        "asset_status",
        "agent_not_serving",
        "credential_unlinked",
        "host_key_revoked",
    ] {
        let Some(l) = live().await else { return };
        assert_eq!(l.s.check(&l.session).await, None, "{reason}: control");
        let (expected, ()) = match reason {
            "asset_deleted" => {
                l.owner_sql("UPDATE tarantula.assets SET deleted_at=clock_timestamp(),deleted_by=$2,status='decommissioned' WHERE organization_id=$3 AND id=$1", &[&l.asset, &l.s.admin.id, &l.s.org]).await;
                ("asset_unavailable", ())
            }
            "asset_status" => {
                l.owner_sql("UPDATE tarantula.assets SET status='planned' WHERE organization_id=$2 AND id=$1", &[&l.asset, &l.s.org]).await;
                ("asset_unavailable", ())
            }
            "agent_not_serving" => {
                l.owner_sql("UPDATE tarantula.agent_status_schedules SET status='revoked' WHERE organization_id=$2 AND asset_id=$1", &[&l.asset, &l.s.org]).await;
                ("asset_unavailable", ())
            }
            "credential_unlinked" => {
                l.owner_sql("DELETE FROM tarantula.terminal_read_credentials WHERE organization_id=$2 AND asset_id=$1", &[&l.asset, &l.s.org]).await;
                ("credential_unavailable", ())
            }
            _ => {
                l.s.revoke_host_keys(&l.asset).await;
                ("host_key_unapproved", ())
            }
        };
        assert_eq!(
            l.s.check(&l.session).await.as_deref(),
            Some(expected),
            "{reason}"
        );
    }
}

#[tokio::test]
async fn the_check_ends_an_idle_session_and_one_that_ran_out_of_time() {
    for (reason, set) in [
        (
            "idle_timeout",
            "last_input_at=clock_timestamp()-interval '11 minutes'",
        ),
        (
            "max_duration",
            "opened_at=clock_timestamp()-interval '60 minutes',last_input_at=clock_timestamp()",
        ),
    ] {
        let Some(l) = live().await else { return };
        assert_eq!(l.s.check(&l.session).await, None, "{reason}: control");
        let mut tx = l.s.env.owner().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE tarantula.terminal_sessions SET {set} WHERE id=$1"
        )))
        .bind(l.session.as_slice())
        .execute(&mut *tx)
        .await
        .expect("age the session");
        tx.commit().await.unwrap();
        assert_eq!(
            l.s.check(&l.session).await.as_deref(),
            Some(reason),
            "{reason}"
        );
    }
}

#[tokio::test]
async fn telnet_sessions_end_when_a_switch_goes_off() {
    let Some(s) = Scene::new().await else { return };
    let user = s.env.person("term-tn", Some((&s.org, "operator"))).await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    let asset = s.env.asset_with_ip(&s.org).await;
    collection_support::serve_asset(&s.env, &s.org, &s.agent, &asset, &s.grantor.id).await;
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let credential: String = sqlx::query_scalar("INSERT INTO tarantula.credential_profiles(organization_id,name,kind,username) VALUES ($1,$2,'telnet_password','ops') RETURNING id")
        .bind(&s.org).bind(format!("tn-{}", common::random_hex())).fetch_one(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.credential_secrets(organization_id,credential_id,nonce,ciphertext) VALUES ($1,$2,$3,$4)")
        .bind(&s.org).bind(&credential).bind(org_fixture::random_bytes(12)).bind(org_fixture::random_bytes(32)).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.terminal_read_credentials(organization_id,asset_id,credential_id,priority,declared_by) VALUES ($1,$2,$3,1,$4)").bind(&s.org).bind(&asset).bind(&credential).bind(&s.admin.id).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.organization_transport_policy(organization_id,telnet_enabled) VALUES ($1,true) ON CONFLICT (organization_id) DO UPDATE SET telnet_enabled=true,revision=organization_transport_policy.revision+1").bind(&s.org).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.asset_transport_policy(organization_id,asset_id,telnet_enabled) VALUES ($1,$2,true)").bind(&s.org).bind(&asset).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.terminal_settings(organization_id,telnet_enabled) VALUES ($1,true) ON CONFLICT (organization_id) DO UPDATE SET telnet_enabled=true,revision=terminal_settings.revision+1").bind(&s.org).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let session = s
        .fixture_session_with(&user, &asset, &grant, "active", "telnet")
        .await;
    assert_eq!(
        s.check(&session).await,
        None,
        "control: the three switches are on"
    );
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.terminal_settings SET telnet_enabled=false,revision=revision+1 WHERE organization_id=$1").bind(&s.org).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(s.check(&session).await.as_deref(), Some("refused_scope"));
}

// ---------------------------------------------------------------------------------------------
// A maquina de estados e o que e imutavel (duas camadas: por SQL direto e pelo dono)
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_state_machine_refuses_what_is_not_a_transition_even_to_the_owner() {
    let Some(s) = Scene::new().await else { return };
    let user = s.env.person("term-st", Some((&s.org, "operator"))).await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    let owner_update = |session: [u8; 16], set: &'static str| {
        let s = &s;
        async move {
            let mut tx = s.env.owner().await;
            let result = sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE tarantula.terminal_sessions SET {set} WHERE id=$1"
            )))
            .bind(session.as_slice())
            .execute(&mut *tx)
            .await;
            match result {
                Ok(_) => tx.commit().await.map_err(|e| e.to_string()),
                Err(error) => Err(error.to_string()),
            }
        }
    };
    // pending -> active is not allowed; pending -> connecting is (control).
    let pending = s.fixture_session(&user, &s.asset, &grant, "pending").await;
    let error = owner_update(pending, "state='active',opened_at=clock_timestamp()")
        .await
        .expect_err("pending cannot become active");
    assert!(error.contains("transition is not allowed"), "{error}");
    owner_update(pending, "state='connecting',connected_at=clock_timestamp()")
        .await
        .expect("pending -> connecting is allowed");
    // A final session never changes: not the state, not the counts.
    let active = s.fixture_session(&user, &s.asset, &grant, "active").await;
    owner_update(
        active,
        "state='closed',close_reason='user_closed',ended_at=clock_timestamp()",
    )
    .await
    .expect("active -> closed");
    for set in [
        "state='active'",
        "bytes_in=bytes_in+1",
        "close_reason='agent_lost'",
        "ended_at=clock_timestamp()",
        "state='pending'",
    ] {
        let error = owner_update(active, set).await.expect_err(set);
        assert!(
            error.contains("final terminal session never changes"),
            "{set}: {error}"
        );
    }
    // The scope of a session never changes, nor do the counts recede, nor is a session deleted.
    let live = s.fixture_session(&user, &s.asset, &grant, "active").await;
    for set in [
        "mode='read',reason='another reason here'",
        "agent_instance_id=agent_instance_id,user_id=$2",
        "max_seconds=max_seconds+1",
    ] {
        if set.contains("$2") {
            continue;
        }
        let error = owner_update(live, set).await.expect_err(set);
        assert!(
            error.contains("scope of a terminal session never changes"),
            "{set}: {error}"
        );
    }
    owner_update(live, "bytes_in=10")
        .await
        .expect("the counts grow");
    assert!(
        owner_update(live, "bytes_in=5")
            .await
            .expect_err("never recedes")
            .contains("never recede")
    );
    let mut tx = s.env.owner().await;
    let error = sqlx::query("DELETE FROM tarantula.terminal_sessions WHERE id=$1")
        .bind(live.as_slice())
        .execute(&mut *tx)
        .await
        .expect_err("no delete");
    assert!(error.to_string().contains("never deleted"), "{error}");
    drop(tx);
    let mut tx = s.env.owner().await;
    let error = sqlx::query("TRUNCATE tarantula.terminal_session_events")
        .execute(&mut *tx)
        .await
        .expect_err("no truncate");
    assert!(error.to_string().contains("never rewritten"), "{error}");
    drop(tx);
    // The runtime role has no way to write a session at all.
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let error = sqlx::query("UPDATE tarantula.terminal_sessions SET bytes_in=1 WHERE id=$1")
        .bind(live.as_slice())
        .execute(&mut *tx)
        .await
        .expect_err("no UPDATE for the runtime");
    assert!(error.to_string().contains("permission denied"), "{error}");
    drop(tx);
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let error = sqlx::query("INSERT INTO tarantula.terminal_sessions(id,organization_id,asset_id,user_id,web_session_hash,agent_instance_id,grant_id,mode,transport,reason,credential_id,idle_seconds,max_seconds,cols,rows) VALUES ($1,$2,$3,$4,$5,$6,$7,'write','ssh',$8,'x',600,60,80,24)")
        .bind(org_fixture::random_bytes(16)).bind(&s.org).bind(&s.asset).bind(&user.id).bind(org_fixture::random_bytes(32)).bind(&s.agent).bind(&grant).bind(REASON)
        .execute(&mut *tx).await.expect_err("the runtime cannot insert");
    assert!(error.to_string().contains("permission denied"), "{error}");
    drop(tx);
    // And no write mode in the database: the CHECK refuses it to the owner as well.
    let mut tx = s.env.owner().await;
    let error = sqlx::query("INSERT INTO tarantula.terminal_sessions(id,organization_id,asset_id,user_id,web_session_hash,agent_instance_id,grant_id,mode,transport,reason,credential_id,idle_seconds,max_seconds,cols,rows) VALUES ($1,$2,$3,$4,$5,$6,$7,'write','ssh',$8,'x',600,60,80,24)")
        .bind(org_fixture::random_bytes(16)).bind(&s.org).bind(&s.asset).bind(&user.id).bind(org_fixture::random_bytes(32)).bind(&s.agent).bind(&grant).bind(REASON)
        .execute(&mut *tx).await.expect_err("mode write");
    assert!(
        error.to_string().contains("terminal_sessions_mode_check"),
        "{error}"
    );
}

// ---------------------------------------------------------------------------------------------
// Listar, ler, encerrar
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_operator_sees_its_own_sessions_an_administrator_all_and_a_reader_none() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let mine = s.create_ok(&s.operator, &s.asset).await;
    let other = s.env.person("term-other", Some((&s.org, "operator"))).await;
    s.grant(&other.id, Scope::Organization, 3600).await;
    let theirs = s.create_ok(&other, &s.asset).await;
    let ids = |body: &Value| -> Vec<String> {
        body["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let (status, list) = s.get(&s.operator, "/terminal-sessions").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&list), [mine["id"].as_str().unwrap().to_owned()]);
    let (_, list) = s.get(&s.admin, "/terminal-sessions").await;
    let all = ids(&list);
    assert!(
        all.contains(&mine["id"].as_str().unwrap().to_owned())
            && all.contains(&theirs["id"].as_str().unwrap().to_owned())
    );
    // The detail: its own, or an administrator's; not somebody else's (403) and not a reader (403); another organization 404.
    let path = format!("/terminal-sessions/{}", theirs["id"].as_str().unwrap());
    assert_eq!(s.get(&s.operator, &path).await.0, StatusCode::FORBIDDEN);
    assert_eq!(s.get(&s.admin, &path).await.0, StatusCode::OK);
    assert_eq!(
        s.get(&s.reader, "/terminal-sessions").await.0,
        StatusCode::FORBIDDEN
    );
    let (_, detail) = s.get(&s.admin, &path).await;
    for forbidden_member in ["ticket", "credential_id", "password", "secret"] {
        assert!(detail.get(forbidden_member).is_none(), "{forbidden_member}");
    }
    assert_eq!(detail["mode"], "read");
    // Asking for another person's sessions as an operator is a refusal; the filters work for the administrator.
    assert_eq!(
        s.get(
            &s.operator,
            &format!("/terminal-sessions?user={}", other.id)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (_, filtered) = s
        .get(
            &s.admin,
            &format!("/terminal-sessions?user={}&state=pending", other.id),
        )
        .await;
    assert_eq!(ids(&filtered), [theirs["id"].as_str().unwrap().to_owned()]);
    let (_, none) = s.get(&s.admin, "/terminal-sessions?state=closed").await;
    assert!(ids(&none).is_empty());
    // Another organization cannot see it by id.
    let org_b = s.env.org("term-b2").await;
    let outsider = s
        .env
        .person("term-out2", Some((&org_b, "organization_administrator")))
        .await;
    let (status, _, _) = org_fixture::call_on(
        &s.app,
        "GET",
        &format!(
            "/api/v1/organizations/{}/terminal-sessions/{}",
            org_b,
            mine["id"].as_str().unwrap()
        ),
        Some(&outsider.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = org_fixture::call_on(
        &s.app,
        "GET",
        &format!(
            "/api/v1/organizations/{}/terminal-sessions/{}",
            s.org,
            mine["id"].as_str().unwrap()
        ),
        Some(&outsider.token),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an organization that is not yours does not exist"
    );
    // Pagination by cursor.
    let (_, first) = s.get(&s.admin, "/terminal-sessions?limit=1").await;
    assert_eq!(ids(&first).len(), 1);
    let cursor = first["next_cursor"].as_str().expect("a cursor").to_owned();
    let (_, second) = s
        .get(
            &s.admin,
            &format!("/terminal-sessions?limit=1&cursor={cursor}"),
        )
        .await;
    assert_eq!(ids(&second).len(), 1);
    assert_ne!(ids(&first), ids(&second));
}

#[tokio::test]
async fn the_owner_closes_its_own_session_and_an_administrator_ends_somebody_elses_with_an_audit() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let created = s.create_ok(&s.operator, &s.asset).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let session = Scene::session_bytes(&created);
    let other = s.env.person("term-cl", Some((&s.org, "operator"))).await;
    s.grant(&other.id, Scope::Organization, 3600).await;
    let close = |who: &org_fixture::Person| {
        let (s, who, id) = (&s, who.clone(), id.clone());
        async move {
            s.call(
                &who,
                "POST",
                &format!("/terminal-sessions/{id}/close"),
                &[("Idempotency-Key", &key())],
                Value::Null,
            )
            .await
        }
    };
    // Somebody else's (an operator) is refused; the control closes it. A session that never opened is `expired`.
    assert_eq!(close(&other).await.0, StatusCode::FORBIDDEN);
    assert_eq!(close(&s.reader).await.0, StatusCode::FORBIDDEN);
    let (status, _, body) = close(&s.operator).await;
    assert_eq!(
        (status, body["state"].as_str()),
        (StatusCode::OK, Some("expired")),
        "{body}"
    );
    assert_eq!(s.state_of(&session).await.0, "expired");
    // Idempotent: closed again is 200.
    assert_eq!(close(&s.operator).await.0, StatusCode::OK);
    // An administrator ends somebody else's live one: audited with the actor and the target, close reason `admin_terminated`.
    let live = s
        .fixture_session(
            &other,
            &s.asset,
            &s.grant(&other.id, Scope::Organization, 3600).await,
            "active",
        )
        .await;
    let live_id = hex(&live);
    let (status, _, body) = s
        .call(
            &s.admin,
            "POST",
            &format!("/terminal-sessions/{live_id}/close"),
            &[("Idempotency-Key", &key())],
            Value::Null,
        )
        .await;
    assert_eq!(
        (status, body["state"].as_str()),
        (StatusCode::OK, Some("closed")),
        "{body}"
    );
    assert_eq!(
        s.state_of(&live).await,
        ("closed".into(), Some("admin_terminated".into()))
    );
    let audit = s.env.audit(&s.org).await;
    let terminated = audit
        .iter()
        .find(|(action, _)| action == "terminal.session_terminated")
        .expect("audited");
    assert_eq!(terminated.1["terminal_session_id"], live_id.as_str());
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------
// A politica, o supervisor
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_settings_default_to_off_widen_nothing_and_turning_on_needs_a_totp_code() {
    let Some(s) = Scene::new().await else { return };
    let (status, current) = s.get(&s.admin, "/terminal-settings").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (
            current["telnet_enabled"].clone(),
            current["recording_enabled"].clone(),
            current["revision"].clone()
        ),
        (json!(false), json!(false), json!(1))
    );
    assert_eq!(
        s.get(&s.operator, "/terminal-settings").await.0,
        StatusCode::FORBIDDEN
    );
    let put = |who: &org_fixture::Person, revision: &str, body: Value| {
        let (s, who, revision) = (&s, who.clone(), revision.to_owned());
        async move {
            s.call(
                &who,
                "PUT",
                "/terminal-settings",
                &[("Idempotency-Key", &key()), ("If-Match", &revision)],
                body,
            )
            .await
        }
    };
    // Widening is not allowed (the ceiling is the code's); turning telnet ON without a code is 403.
    assert_eq!(
        put(&s.admin, "\"1\"", json!({"idle_seconds": 900})).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put(&s.admin, "\"1\"", json!({"max_seconds": 20000}))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put(&s.admin, "\"1\"", json!({})).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, _, body) = put(&s.admin, "\"1\"", json!({"telnet_enabled": true})).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::FORBIDDEN, "reauthentication_failed")
    );
    // Reducing needs no code; turning telnet on with a code does.
    let (status, _, body) = put(&s.admin, "\"1\"", json!({"idle_seconds": 300})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let code = totp_for(&s, &s.admin).await;
    let (status, _, body) = put(
        &s.admin,
        "\"2\"",
        json!({"telnet_enabled": true, "totp_code": code}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (
            body["telnet_enabled"].clone(),
            body["idle_seconds"].clone(),
            body["revision"].clone()
        ),
        (json!(true), json!(300), json!(3))
    );
    // The recording cannot be turned on in an installation without the key (the app of this scene has none).
    let code = totp_for(&s, &s.admin).await;
    let (status, _, body) = put(
        &s.admin,
        "\"3\"",
        json!({"recording_enabled": true, "totp_code": code}),
    )
    .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::SERVICE_UNAVAILABLE, "recording_unavailable"),
        "{body}"
    );
    // And the session that opens next carries the shorter idleness; a stale If-Match is 412.
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let created = s.create_ok(&s.operator, &s.asset).await;
    assert_eq!(created["idle_seconds"], 300);
    assert_eq!(
        put(&s.admin, "\"1\"", json!({"idle_seconds": 200})).await.0,
        StatusCode::PRECONDITION_FAILED
    );
}

#[tokio::test]
async fn at_boot_every_session_that_lost_its_relay_closes_and_the_pending_one_is_left() {
    let _alone = terminal_support::exclusive().await;
    let Some(s) = Scene::locked(
        terminal_support::terminal_state(terminal_support::fast(), false),
        false,
    )
    .await
    else {
        return;
    };
    let user = s.env.person("term-orph", Some((&s.org, "operator"))).await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    let (a, b, c) = (
        s.ready_asset().await,
        s.ready_asset().await,
        s.ready_asset().await,
    );
    let active = s.fixture_session(&user, &a, &grant, "active").await;
    let connecting = s.fixture_session(&user, &b, &grant, "connecting").await;
    let pending = s.fixture_session(&user, &c, &grant, "pending").await;
    let closed = tarantula_server::terminal_api::close_orphans(&s.env.db.runtime)
        .await
        .expect("close orphans");
    assert!(closed >= 2, "{closed}");
    for session in [active, connecting] {
        assert_eq!(
            s.state_of(&session).await,
            ("closed".into(), Some("server_restart".into()))
        );
    }
    assert_eq!(
        s.state_of(&pending).await.0,
        "pending",
        "a pending session is not a relay: its ticket still lives"
    );
    assert!(
        s.audit_actions()
            .await
            .iter()
            .filter(|a| *a == "terminal.session_closed")
            .count()
            >= 2,
        "the closing is audited"
    );
    // Running it again closes nothing more of these.
    let again = tarantula_server::terminal_api::close_orphans(&s.env.db.runtime)
        .await
        .expect("again");
    assert!(again <= closed);
    assert_eq!(s.state_of(&active).await.0, "closed");
}

// ---------------------------------------------------------------------------------------------
// O rele de ponta a ponta, com a rotina de revalidacao de verdade
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_session_runs_end_to_end_and_the_signed_authorization_is_what_the_agent_can_verify() {
    let Some(s) = Scene::new().await else { return };
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let created = s.create_ok(&s.operator, &s.asset).await;
    let session = Scene::session_bytes(&created);
    let mut conn = s.connect();
    conn.hello(created["ticket"].as_str().unwrap()).await;
    // The AGENT receives the open with the signed authorization; the browser is told `opening` right away.
    let open = agent
        .next_open(Duration::from_secs(3))
        .await
        .expect("TerminalOpen");
    let mut seen = Vec::new();
    assert!(
        conn.until("opening", Duration::from_secs(3), &mut seen)
            .await
            .is_some()
    );
    let envelope = open.authorization.clone().expect("the envelope");
    let public = s.signer.public_key();
    assert!(
        verifies(&envelope, &public, TERMINAL_LABEL),
        "an independent verifier accepts it"
    );
    assert!(
        !verifies(&envelope, &public, PACKAGE_LABEL),
        "the label of the packages does not verify it"
    );
    let mut tampered = envelope.clone();
    tampered.body[3] ^= 1;
    assert!(
        !verifies(&tampered, &public, TERMINAL_LABEL),
        "one byte changed"
    );
    // The same body signed under the label of the PACKAGES (an intact body, the wrong label) does not hold either.
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&SEED).unwrap();
    let mut wrong_label = PACKAGE_LABEL.to_vec();
    wrong_label.extend_from_slice(&(envelope.body.len() as u32).to_be_bytes());
    wrong_label.extend_from_slice(&envelope.body);
    let forged = tarantula_contracts::agent_session::TerminalAuthorization {
        signature: pair.sign(&wrong_label).as_ref().to_vec(),
        ..envelope.clone()
    };
    assert!(!verifies(&forged, &public, TERMINAL_LABEL));
    // The body says what the database decided: this session, organization, AGENT, asset and the READ mode, the host and
    // the port of the asset (never the user's), the 120 s window and a duration under the grant.
    let body = tarantula_contracts::terminal::decode_body(&envelope.body).expect("body");
    assert_eq!(body.session_id, session.to_vec());
    assert_eq!(body.organization_id, s.org.as_bytes());
    assert_eq!(body.agent_instance_id, s.agent);
    assert_eq!(body.asset_id, s.asset);
    assert_eq!(body.user_id, s.operator.id);
    assert_eq!((body.mode, body.transport), (1, 1), "READ over SSH");
    assert_eq!((body.host.as_str(), body.port), ("192.0.2.7", 22));
    assert_eq!(body.credential_id, s.credential);
    assert!(body.valid_until_unix_seconds - body.issued_at_unix_seconds <= 120);
    assert!(body.max_seconds > 0 && body.max_seconds <= 3600);
    assert_eq!(open.cols, 80);
    // The row the SERVER signed is on record, immutable, and the same.
    let mut tx = s.env.owner().await;
    let (id, host): (Vec<u8>, String) =
        sqlx::query_as("SELECT id,host FROM tarantula.terminal_authorizations WHERE session_id=$1")
            .bind(session.as_slice())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!((id, host.as_str()), (body.id.clone(), "192.0.2.7"));
    let error = sqlx::query(
        "UPDATE tarantula.terminal_authorizations SET host='203.0.113.1' WHERE session_id=$1",
    )
    .bind(session.as_slice())
    .execute(&mut *tx)
    .await
    .expect_err("immutable");
    assert!(error.to_string().contains("never rewritten"), "{error}");
    drop(tx);
    // The AGENT opens: `ready`, and only then the state is `active`, audited BEFORE any byte flows.
    agent.open_result(&session, &s.org, true, "ok");
    let ready = conn
        .until("ready", Duration::from_secs(3), &mut seen)
        .await
        .expect("ready");
    assert_eq!(
        (
            ready["transport"].clone(),
            ready["recording"].clone(),
            ready["window_bytes"].clone()
        ),
        (json!("ssh"), json!(false), json!(262_144))
    );
    assert_eq!(s.state_of(&session).await.0, "active");
    assert!(
        s.audit_actions()
            .await
            .contains(&"terminal.session_opened".to_owned())
    );
    // Bytes both ways, with credit confirmed by `ack`.
    conn.bytes(b"show version\r").await;
    let frames = loop {
        match agent
            .next(Duration::from_secs(2))
            .await
            .expect("input reaches the AGENT")
            .body
        {
            Some(server_frame::Body::TerminalData(data)) => break data,
            Some(_) => {}
            None => panic!("empty frame"),
        }
    };
    assert_eq!(frames.data, b"show version\r");
    agent.output(&session, &s.org, b"Cisco IOS Software\r\n");
    let mut out = Vec::new();
    conn.until("never", Duration::from_millis(300), &mut out)
        .await;
    assert_eq!(out, b"Cisco IOS Software\r\n");
    conn.ack(out.len() as u64).await;
    let credit = loop {
        match agent
            .next(Duration::from_secs(2))
            .await
            .expect("credit returns")
            .body
        {
            Some(server_frame::Body::TerminalWindow(window)) if window.credit_bytes > 0 => {
                break window.credit_bytes;
            }
            Some(_) => {}
            None => panic!("empty"),
        }
    };
    assert_eq!(
        credit as usize,
        out.len(),
        "only the ack gives the credit back"
    );
    // The browser closes: the AGENT is told, the browser gets `end`, the state is closed with the counts.
    conn.text(r#"{"t":"close"}"#).await;
    assert_eq!(
        conn.end_code(Duration::from_secs(3)).await.as_deref(),
        Some("user_closed")
    );
    let (state, reason) = s
        .wait_state(&session, "closed", Duration::from_secs(3))
        .await;
    assert_eq!(
        (state.as_str(), reason.as_deref()),
        ("closed", Some("user_closed"))
    );
    let closes = agent.drain();
    assert!(
        closes.iter().any(
            |b| matches!(b, server_frame::Body::TerminalClose(c) if c.reason == "user_closed")
        ),
        "{closes:?}"
    );
    let mut tx = s.env.owner().await;
    let (bytes_in, bytes_out): (i64, i64) =
        sqlx::query_as("SELECT bytes_in,bytes_out FROM tarantula.terminal_sessions WHERE id=$1")
            .bind(session.as_slice())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!((bytes_in, bytes_out), (13, 20));
    // The audit trail: created, then opened, then closed; nothing typed or printed.
    assert_eq!(
        s.audit_actions().await,
        [
            "terminal.session_created",
            "terminal.session_opened",
            "terminal.session_closed"
        ]
    );
}

#[tokio::test]
async fn the_signed_ssh_authorization_carries_the_management_port_of_the_asset_and_22_without_one()
{
    let Some(s) = Scene::new().await else { return };
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let signed_port = |open: tarantula_contracts::agent_session::TerminalOpen| {
        let envelope = open.authorization.expect("the envelope");
        tarantula_contracts::terminal::decode_body(&envelope.body)
            .expect("body")
            .port
    };
    // Control: no port in the inventory is the port of the transport, as before.
    let created = s.create_ok(&s.operator, &s.asset).await;
    let conn = s.connect();
    conn.hello(created["ticket"].as_str().unwrap()).await;
    let open = agent
        .next_open(Duration::from_secs(3))
        .await
        .expect("TerminalOpen");
    assert_eq!(signed_port(open), 22);
    // The port the administrator set in the inventory (never the user's) is the one signed. The first session is
    // closed so the second one is not refused for the limit of one per asset/user.
    let mut tx = s.env.owner().await;
    sqlx::query(
        "UPDATE tarantula.assets SET management_port=2222 WHERE organization_id=$1 AND id=$2",
    )
    .bind(&s.org)
    .bind(&s.asset)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE tarantula.terminal_sessions SET state='closed',close_reason='user_closed',ended_at=now() WHERE organization_id=$1 AND asset_id=$2 AND state NOT IN ('closed','refused','expired')")
        .bind(&s.org)
        .bind(&s.asset)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let created = s.create_ok(&s.operator, &s.asset).await;
    let conn = s.connect();
    conn.hello(created["ticket"].as_str().unwrap()).await;
    let open = agent
        .next_open(Duration::from_secs(3))
        .await
        .expect("TerminalOpen");
    assert_eq!(signed_port(open), 2222);
}

#[tokio::test]
async fn the_agent_that_refuses_ends_the_session_with_a_code_from_the_closed_list() {
    let Some(s) = Scene::new().await else { return };
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    for (agent_code, expected) in [
        ("authentication_failed", "authentication_failed"),
        ("refused_credential", "refused_scope"),
        ("free text from the AGENT", "protocol_error"),
    ] {
        let user = s.env.person("term-rf", Some((&s.org, "operator"))).await;
        s.grant(&user.id, Scope::Organization, 3600).await;
        let created = s.create_ok(&user, &s.asset).await;
        let session = Scene::session_bytes(&created);
        let mut conn = s.connect();
        conn.hello(created["ticket"].as_str().unwrap()).await;
        agent.next_open(Duration::from_secs(3)).await.expect("open");
        agent.open_result(&session, &s.org, false, agent_code);
        assert_eq!(
            conn.end_code(Duration::from_secs(3)).await.as_deref(),
            Some(expected),
            "{agent_code}"
        );
        assert_eq!(
            s.wait_state(&session, "refused", Duration::from_secs(3))
                .await,
            ("refused".into(), Some(expected.into()))
        );
    }
}

#[tokio::test]
async fn each_loss_of_authority_ends_a_live_session_within_the_check_and_without_it_the_session_goes_on()
 {
    for reason in [
        "grant_revoked",
        "membership_revoked",
        "user_suspended",
        "organization_suspended",
        "session_revoked",
        "asset_unavailable",
        "agent_stops_serving",
        "second_factor_required",
    ] {
        let Some(s) = Scene::new().await else { return };
        let mut agent = FakeAgent::connect(&s.agent, 1, 5);
        let user = s.env.person("term-live", Some((&s.org, "operator"))).await;
        let grant = s.grant(&user.id, Scope::Organization, 3600).await;
        let (mut conn, session, _open) = s.open_session(&user, &s.asset, &mut agent).await;
        // Control: left alone it stays open for several checks.
        tokio::time::sleep(Duration::from_millis(450)).await;
        assert_eq!(
            s.state_of(&session).await,
            ("active".to_owned(), None),
            "{reason}: no revocation, the session goes on"
        );
        let started = std::time::Instant::now();
        let expected = match reason {
            "grant_revoked" => {
                let mut tx = s.env.owner().await;
                sqlx::query("UPDATE tarantula.operator_grants SET status='revoked',revoked_at=clock_timestamp(),revoked_by=granted_by,revoked_cause='administrator' WHERE id=$1").bind(&grant).execute(&mut *tx).await.unwrap();
                tx.commit().await.unwrap();
                "grant_revoked"
            }
            "membership_revoked" => {
                s.env
                    .change_link(&user.id, &s.org, "operator", "revoked")
                    .await;
                "membership_revoked"
            }
            // 07-T21: the organization starts to require the second factor and the member's is off.
            "second_factor_required" => {
                let mut tx = s.env.owner().await;
                sqlx::query("INSERT INTO tarantula.organization_second_factor_policy(organization_id,required) VALUES ($1,true)").bind(&s.org).execute(&mut *tx).await.unwrap();
                sqlx::query("UPDATE tarantula.users SET mfa_enabled=false WHERE id=$1")
                    .bind(&user.id)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
                "membership_revoked"
            }
            "user_suspended" => {
                s.env.set_user_status(&user.id, "suspended").await;
                "user_suspended"
            }
            "organization_suspended" => {
                s.env.set_org_status(&s.org, "suspended").await;
                "organization_suspended"
            }
            "session_revoked" => {
                s.env.revoke_session(&user.token).await;
                "session_revoked"
            }
            "asset_unavailable" => {
                let mut tx = s.env.owner_as(&s.admin.id).await;
                sqlx::query("UPDATE tarantula.assets SET deleted_at=clock_timestamp(),deleted_by=$3,status='decommissioned' WHERE organization_id=$1 AND id=$2").bind(&s.org).bind(&s.asset).bind(&s.admin.id).execute(&mut *tx).await.unwrap();
                tx.commit().await.unwrap();
                "asset_unavailable"
            }
            _ => {
                let mut tx = s.env.owner().await;
                sqlx::query("UPDATE tarantula.agent_status_schedules SET status='revoked' WHERE organization_id=$1 AND asset_id=$2").bind(&s.org).bind(&s.asset).execute(&mut *tx).await.unwrap();
                tx.commit().await.unwrap();
                "asset_unavailable"
            }
        };
        assert_eq!(
            conn.end_code(Duration::from_secs(3)).await.as_deref(),
            Some(expected),
            "{reason}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{reason}: within the checks (100 ms here, 10 s by design)"
        );
        assert_eq!(
            s.wait_state(&session, "closed", Duration::from_secs(3))
                .await,
            ("closed".into(), Some(expected.into())),
            "{reason}"
        );
        assert!(
            agent
                .drain()
                .iter()
                .any(|b| matches!(b, server_frame::Body::TerminalClose(c) if c.reason == expected)),
            "{reason}: the AGENT was told"
        );
    }
}

#[tokio::test]
async fn a_revocation_in_progress_wins_over_the_opening_a_deterministic_race() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let user = s.env.person("term-race2", Some((&s.org, "operator"))).await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    let created = s.create_ok(&user, &s.asset).await;
    let session = Scene::session_bytes(&created);
    // The grant is being revoked in an OPEN transaction (it holds the row); the opening must wait for it and then see it.
    let mut revoking = s.env.owner_as(&s.grantor.id).await;
    sqlx::query("UPDATE tarantula.operator_grants SET status='revoked',revoked_at=clock_timestamp(),revoked_by=$2,revoked_cause='administrator' WHERE id=$1").bind(&grant).bind(&s.grantor.id).execute(&mut *revoking).await.unwrap();
    let mut conn = s.connect();
    conn.hello(created["ticket"].as_str().unwrap()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    revoking.commit().await.unwrap();
    assert_eq!(
        conn.end_code(Duration::from_secs(3)).await.as_deref(),
        Some("grant_revoked"),
        "the revocation that was in progress wins"
    );
    assert_eq!(
        s.wait_state(&session, "refused", Duration::from_secs(2))
            .await
            .1
            .as_deref(),
        Some("grant_revoked")
    );
}

#[tokio::test]
async fn when_the_flow_of_the_agent_ends_the_session_ends_and_nothing_crosses_between_two_agents() {
    let Some(s) = Scene::new().await else { return };
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let (mut conn, session, _) = s.open_session(&s.operator, &s.asset, &mut agent).await;
    // Another AGENT (another identity) says something about THIS session: nothing reaches it; the right one does (control).
    let other_id = org_fixture::random_bytes(16);
    let impostor = FakeAgent::connect(&other_id, 1, 5);
    impostor.output(&session, &s.org, b"INJECTED");
    agent.output(&session, &s.org, b"real");
    let mut out = Vec::new();
    conn.until("never", Duration::from_millis(300), &mut out)
        .await;
    assert_eq!(
        out, b"real",
        "only the AGENT that holds the session delivers to it"
    );
    let link = links().current(&other_id).expect("link");
    assert_eq!(
        link.ignored_frames(),
        1,
        "the impostor's frame was counted, not delivered"
    );
    // The right AGENT, but another organization or another epoch, is ignored too.
    agent.output(&session, "another-organization", b"WRONG-ORG");
    let stale = links().handle_agent_frame(
        &agent.id,
        99,
        5,
        tarantula_contracts::agent_session::agent_frame::Body::TerminalData(
            tarantula_contracts::agent_session::TerminalData {
                session_id: session.to_vec(),
                organization_id: s.org.as_bytes().to_vec(),
                data: b"WRONG-EPOCH".to_vec(),
            },
        ),
    );
    assert_eq!(stale, tarantula_server::terminal::Verdict::Handled);
    let mut out = Vec::new();
    conn.until("never", Duration::from_millis(300), &mut out)
        .await;
    assert!(out.is_empty(), "{out:?}");
    // The flow ends: the session ends with `agent_lost`, the browser is told, the database too.
    agent.hang_up();
    assert_eq!(
        conn.end_code(Duration::from_secs(3)).await.as_deref(),
        Some("agent_lost")
    );
    assert_eq!(
        s.wait_state(&session, "closed", Duration::from_secs(3))
            .await,
        ("closed".into(), Some("agent_lost".into()))
    );
}

#[tokio::test]
async fn keystrokes_and_output_are_nowhere_in_the_schema_and_the_sweep_finds_what_is_planted() {
    let Some(s) = Scene::new().await else { return };
    let mut agent = FakeAgent::connect(&s.agent, 1, 5);
    let typed = "KeystrokeMarker-Qz81x";
    let printed = "OutputMarker-Lm44w";
    let (mut conn, session, _) = s.open_session(&s.operator, &s.asset, &mut agent).await;
    conn.bytes(format!("enable\r{typed}\r").as_bytes()).await;
    agent.output(&session, &s.org, printed.as_bytes());
    let mut out = Vec::new();
    conn.until("never", Duration::from_millis(300), &mut out)
        .await;
    assert_eq!(out, printed.as_bytes(), "the browser got the output");
    conn.text(r#"{"t":"close"}"#).await;
    conn.end_code(Duration::from_secs(3)).await;
    s.wait_state(&session, "closed", Duration::from_secs(3))
        .await;
    // Every table of the schema, every row as text: the keystrokes and the output are in none of them (the owner reads
    // with the global context: the FORCEd policies would hide rows otherwise).
    let mut tx = s.env.owner().await;
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT tablename::text FROM pg_tables WHERE schemaname='tarantula'")
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    let mut hits = Vec::new();
    let mut reason_hits = 0;
    for table in &tables {
        for marker in [typed, printed] {
            let found: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT count(*) FROM tarantula.\"{table}\" t WHERE t::text LIKE '%{marker}%'"
            )))
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(0);
            if found > 0 {
                hits.push(format!("{table}: {marker}"));
            }
        }
        // The control: the sweep sees what IS stored (the reason of the session).
        let found: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM tarantula.\"{table}\" t WHERE t::text LIKE '%Investigar queda de enlace%'"))).fetch_one(&mut *tx).await.unwrap_or(0);
        reason_hits += found;
    }
    assert!(
        hits.is_empty(),
        "keystrokes or output were persisted: {hits:?}"
    );
    assert!(
        reason_hits >= 2,
        "the sweep must find a value planted where it is allowed ({reason_hits})"
    );
}

// ---------------------------------------------------------------------------------------------
// Revisao do Senior (migracao 0451)
// ---------------------------------------------------------------------------------------------

async fn owner_exec(s: &Scene, sql: &'static str, binds: &[&str]) {
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let mut query = sqlx::query(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    query.execute(&mut *tx).await.expect(sql);
    tx.commit().await.expect("commit");
}

/// The administrator declares `credentials` for `asset` through the API, with the TOTP code (the way back after a change).
async fn declare_with_totp(s: &Scene, asset: &str, credentials: &[&str]) -> (StatusCode, Value) {
    let path = format!("/assets/{asset}/terminal-credentials");
    let (_, current) = s.get(&s.admin, &path).await;
    let revision = format!("\"{}\"", current["revision"]);
    let code = totp_for(s, &s.admin).await;
    let (status, _, body) = s
        .call(
            &s.admin,
            "PUT",
            &path,
            &[("Idempotency-Key", &key()), ("If-Match", &revision)],
            json!({"credential_ids": credentials, "declaration": true, "totp_code": code}),
        )
        .await;
    (status, body)
}

#[tokio::test]
async fn the_declaration_is_pinned_to_the_profile_so_a_changed_user_or_secret_needs_a_new_declaration_with_a_code()
 {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let session = s
        .fixture_session(&s.operator, &s.asset, &s.operator_grant, "active")
        .await;
    for what in ["the user of the profile", "the secret of the profile"] {
        // Control: as declared, the request opens and the live session goes on.
        let (status, body) = s
            .create(&s.operator, &s.asset, json!({"reason": REASON}))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{what}: control {body}");
        assert_eq!(s.check(&session).await, None, "{what}: control");
        // Somebody with `credential.manage` changes the profile: no TOTP code is asked for that ...
        if what.contains("user") {
            owner_exec(&s, "UPDATE tarantula.credential_profiles SET username='root',revision=revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2", &[&s.org, &s.credential]).await;
        } else {
            owner_exec(&s, "UPDATE tarantula.credential_profiles SET revision=revision+1,secret_revision=secret_revision+1,updated_at=clock_timestamp() WHERE organization_id=$1 AND id=$2", &[&s.org, &s.credential]).await;
        }
        // ... but the administrator declared ANOTHER state of the profile: no request opens (the selection) and the live
        // session ends (the revalidation).
        let (status, body) = s
            .create(&s.operator, &s.asset, json!({"reason": REASON}))
            .await;
        assert_eq!(
            (status, code_of(&body)),
            (StatusCode::CONFLICT, "terminal_no_read_credential"),
            "{what}: {body}"
        );
        assert_eq!(
            s.check(&session).await.as_deref(),
            Some("credential_unavailable"),
            "{what}"
        );
        // The way back is a new declaration, with the code of the administrator.
        let (status, body) = declare_with_totp(&s, &s.asset, &[&s.credential]).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        assert_eq!(s.check(&session).await, None, "{what}: declared again");
    }
    // The pin is what the database wrote from the profile, whatever the caller says: a row inserted as the owner with
    // absurd values is pinned to the real ones.
    let mut tx = s.env.owner_as(&s.admin.id).await;
    let other = terminal_support::ssh_credential(&s.env, &s.org).await;
    let (declared, actual): (i64, i64) = sqlx::query_as("INSERT INTO tarantula.terminal_read_credentials(organization_id,asset_id,credential_id,priority,declared_by,declared_revision,declared_secret_revision) VALUES ($1,$2,$3,2,$4,999,999) RETURNING declared_revision,(SELECT revision FROM tarantula.credential_profiles WHERE id=$3)")
        .bind(&s.org).bind(&s.asset).bind(&other).bind(&s.admin.id).fetch_one(&mut *tx).await.expect("insert");
    assert_eq!(declared, actual, "the trigger pins the real revision");
}

#[tokio::test]
async fn the_disjunction_is_by_organization_in_both_directions_and_in_every_layer() {
    let Some(s) = Scene::new().await else { return };
    let other_asset = s.env.asset_with_ip(&s.org).await;
    let link = |asset: &str, credential: &str| {
        let (s, asset, credential) = (&s, asset.to_owned(), credential.to_owned());
        async move {
            s.call(
                &s.admin,
                "POST",
                &format!("/assets/{asset}/credentials"),
                &[("Idempotency-Key", &key())],
                json!({"credential_id": credential, "priority": 1}),
            )
            .await
        }
    };
    // The profile declared for `s.asset` is used for collection on ANOTHER asset of the organization: refused (a shared
    // account, e.g. a TACACS one, would reach the terminal through it). The control: a fresh profile links there.
    let (status, _, body) = link(&other_asset, &s.credential).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "credential_not_disjoint"),
        "{body}"
    );
    let fresh = terminal_support::ssh_credential(&s.env, &s.org).await;
    assert_eq!(link(&other_asset, &fresh).await.0, StatusCode::CREATED);
    // The reverse: a profile of collection on another asset cannot be declared for the terminal here; a fresh one can.
    let (status, body) = declare_with_totp(&s, &s.asset, &[&fresh]).await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "credential_not_disjoint"),
        "{body}"
    );
    let clean = terminal_support::ssh_credential(&s.env, &s.org).await;
    assert_eq!(
        declare_with_totp(&s, &s.asset, &[&clean]).await.0,
        StatusCode::OK
    );
    // SQL, both tables, as the runtime and as the owner, on ANOTHER asset.
    for as_owner in [false, true] {
        let tx_for = || async {
            if as_owner {
                s.env.owner_as(&s.admin.id).await
            } else {
                s.env.runtime_tx(&s.admin, false, &s.org).await
            }
        };
        let mut tx = tx_for().await;
        let error = sqlx::query("INSERT INTO tarantula.terminal_read_credentials(organization_id,asset_id,credential_id,priority,declared_by) VALUES ($1,$2,$3,2,$4)")
            .bind(&s.org).bind(&s.asset).bind(&fresh).bind(&s.admin.id).execute(&mut *tx).await.expect_err("a collection profile of another asset");
        assert!(
            error.to_string().contains("credential_not_disjoint"),
            "owner={as_owner}: {error}"
        );
        drop(tx);
        let mut tx = tx_for().await;
        let error = sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,5)")
            .bind(&s.org).bind(&other_asset).bind(&clean).execute(&mut *tx).await.expect_err("a terminal profile on another asset");
        assert!(
            error.to_string().contains("credential_not_disjoint"),
            "owner={as_owner}: {error}"
        );
        drop(tx);
    }
    // Another organization is another world: the same kind of profile there is nobody's business (control).
    let org_b = s.env.org("term-disjoint-b").await;
    let asset_b = s.env.asset_with_ip(&org_b).await;
    let profile_b = terminal_support::ssh_credential(&s.env, &org_b).await;
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,1)")
        .bind(&org_b).bind(&asset_b).bind(&profile_b).execute(&mut *tx).await.expect("control: another organization");
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn a_profile_that_ended_up_in_both_lists_serves_no_terminal_and_ends_the_live_session() {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let session = s
        .fixture_session(&s.operator, &s.asset, &s.operator_grant, "active")
        .await;
    let other_asset = s.env.asset_with_ip(&s.org).await;
    assert_eq!(s.check(&session).await, None, "control");
    // Rows that the triggers would refuse (old data, or a trigger switched off for a moment as the owner could):
    // the selection and the revalidation do not trust that the triggers always ran.
    let mut tx = s.env.owner_as(&s.admin.id).await;
    sqlx::query("ALTER TABLE tarantula.asset_credentials DISABLE TRIGGER asset_credentials_terminal_disjoint")
        .execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,1)")
        .bind(&s.org).bind(&other_asset).bind(&s.credential).execute(&mut *tx).await.unwrap();
    sqlx::query("ALTER TABLE tarantula.asset_credentials ENABLE TRIGGER asset_credentials_terminal_disjoint")
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let (status, body) = s
        .create(&s.operator, &s.asset, json!({"reason": REASON}))
        .await;
    assert_eq!(
        (status, code_of(&body)),
        (StatusCode::CONFLICT, "terminal_no_read_credential"),
        "{body}"
    );
    assert_eq!(
        s.check(&session).await.as_deref(),
        Some("credential_unavailable")
    );
    // Control: with the stray link gone the same request opens and the session goes on.
    owner_exec(
        &s,
        "DELETE FROM tarantula.asset_credentials WHERE organization_id=$1 AND credential_id=$2",
        &[&s.org, &s.credential],
    )
    .await;
    assert_eq!(
        s.create(&s.operator, &s.asset, json!({"reason": REASON}))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(s.check(&session).await, None);
}

#[tokio::test]
async fn the_two_disjunction_triggers_serialize_on_the_profile_so_a_race_cannot_put_it_in_both_lists()
 {
    let Some(s) = Scene::new().await else { return };
    let other_asset = s.env.asset_with_ip(&s.org).await;
    let terminal_insert = "INSERT INTO tarantula.terminal_read_credentials(organization_id,asset_id,credential_id,priority,declared_by) VALUES ($1,$2,$3,2,$4)";
    let collection_insert = "INSERT INTO tarantula.asset_credentials(organization_id,asset_id,credential_id,priority) VALUES ($1,$2,$3,7)";
    for terminal_first in [true, false] {
        let profile = terminal_support::ssh_credential(&s.env, &s.org).await;
        // The first transaction inserts into ONE list and stays open (its lock on the profile is held until it ends) ...
        let mut first = s.env.owner_as(&s.admin.id).await;
        let mut second = s.env.owner_as(&s.admin.id).await;
        let (org, admin, asset) = (s.org.clone(), s.admin.id.clone(), s.asset.clone());
        if terminal_first {
            sqlx::query(terminal_insert)
                .bind(&org)
                .bind(&asset)
                .bind(&profile)
                .bind(&admin)
                .execute(&mut *first)
                .await
                .unwrap();
        } else {
            sqlx::query(collection_insert)
                .bind(&org)
                .bind(&other_asset)
                .bind(&profile)
                .execute(&mut *first)
                .await
                .unwrap();
        }
        // ... and the second inserts the SAME profile into the OTHER list: it must WAIT (it cannot see an uncommitted row,
        // so without the lock it would pass the check and both would commit).
        let racer = {
            let (org, admin, asset, other_asset, profile) = (
                org.clone(),
                admin.clone(),
                asset.clone(),
                other_asset.clone(),
                profile.clone(),
            );
            tokio::spawn(async move {
                let result = if terminal_first {
                    sqlx::query(collection_insert)
                        .bind(&org)
                        .bind(&other_asset)
                        .bind(&profile)
                        .execute(&mut *second)
                        .await
                } else {
                    sqlx::query(terminal_insert)
                        .bind(&org)
                        .bind(&asset)
                        .bind(&profile)
                        .bind(&admin)
                        .execute(&mut *second)
                        .await
                };
                (result.map(|_| ()), second)
            })
        };
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !racer.is_finished(),
            "terminal_first={terminal_first}: the second list waits for the first transaction"
        );
        first.commit().await.unwrap();
        let (result, second) = racer.await.unwrap();
        let error = result.expect_err("the profile is in the first list now");
        assert!(
            error.to_string().contains("credential_not_disjoint"),
            "terminal_first={terminal_first}: {error}"
        );
        drop(second);
        // Control: a profile that nobody holds goes into the other list at once.
        let free = terminal_support::ssh_credential(&s.env, &s.org).await;
        let mut tx = s.env.owner_as(&s.admin.id).await;
        sqlx::query(collection_insert)
            .bind(&s.org)
            .bind(&other_asset)
            .bind(&free)
            .execute(&mut *tx)
            .await
            .expect("control");
        tx.commit().await.unwrap();
        // The next round reuses the assets: free the slot of the terminal list.
        owner_exec(&s, "DELETE FROM tarantula.terminal_read_credentials WHERE organization_id=$1 AND asset_id=$2 AND credential_id=$3", &[&s.org, &s.asset, &profile]).await;
    }
}

#[tokio::test]
async fn the_declaration_is_audited_with_the_profiles_and_the_instant() {
    let Some(s) = Scene::new().await else { return };
    let asset = s.env.asset_with_ip(&s.org).await;
    let credential = terminal_support::ssh_credential(&s.env, &s.org).await;
    let before = common::now() as i64;
    let (status, body) = declare_with_totp(&s, &asset, &[&credential]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let audited = s.env.audit(&s.org).await;
    let (_, details) = audited
        .iter()
        .rev()
        .find(|(action, details)| {
            action == "terminal_read_credentials.updated" && details["asset_id"] == asset.as_str()
        })
        .expect("audited");
    assert_eq!(details["credential_ids"], json!([credential]));
    let declared_at = details["declared_at"].as_i64().expect("the instant");
    assert!(
        (before - 5..=before + 60).contains(&declared_at),
        "{declared_at} vs {before}"
    );
    // The keys are on the list that may leave the SERVER: an administrator reads them from the trail.
    let (status, trail) = s
        .get(
            &s.admin,
            "/audit-events?action=terminal_read_credentials.&limit=50",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{trail}");
    let shown = trail["data"]
        .as_array()
        .expect("events")
        .iter()
        .find(|event| event["details"]["asset_id"] == asset.as_str())
        .expect("the event of this asset");
    assert_eq!(shown["details"]["credential_ids"], json!([credential]));
    assert!(shown["details"]["declared_at"].is_number(), "{shown}");
    // Clearing the list is a declaration too (an empty one, with the instant).
    let (status, body) = declare_with_totp(&s, &asset, &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let audited = s.env.audit(&s.org).await;
    let (_, cleared) = audited
        .iter()
        .rev()
        .find(|(action, details)| {
            action == "terminal_read_credentials.updated" && details["asset_id"] == asset.as_str()
        })
        .unwrap();
    assert_eq!(cleared["credential_ids"], json!([]));
    assert!(cleared["declared_at"].is_number());
}

#[tokio::test]
async fn the_limit_per_agent_is_counted_under_a_lock_of_the_agent_at_the_request_and_at_the_redemption()
 {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let lock =
        "SELECT pg_advisory_xact_lock(hashtextextended('tarantula:terminal-agent:' || $1, 0))";
    let hold = |agent_hex: String| {
        let s = &s;
        async move {
            let mut tx = s.env.owner().await;
            sqlx::query(lock)
                .bind(agent_hex)
                .execute(&mut *tx)
                .await
                .unwrap();
            tx
        }
    };
    let request = || {
        let (app, token) = (s.app.clone(), s.operator.token.clone());
        let uri = s.uri(&format!("/assets/{}/terminal-sessions", s.asset));
        tokio::spawn(async move {
            org_fixture::call_on(
                &app,
                "POST",
                &uri,
                Some(&token),
                &[("Idempotency-Key", &key())],
                json!({"reason": REASON}),
            )
            .await
        })
    };
    // Control: the lock of ANOTHER agent held does not delay the request.
    let other_holder = hold(hex(&org_fixture::random_bytes(16))).await;
    let free = request();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), free)
            .await
            .expect("not delayed")
            .unwrap()
            .0,
        StatusCode::CREATED
    );
    drop(other_holder);
    // The lock of THIS agent held (a count that crosses organizations is being made): the request waits for it ...
    let holder = hold(hex(&s.agent)).await;
    let waiting = request();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !waiting.is_finished(),
        "the count of the agent is made under the lock of the agent"
    );
    holder.commit().await.unwrap();
    let (status, _, body) = waiting.await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{body}");
    // ... and so does the redemption of a ticket (it counts again).
    let created = s.create_ok(&s.operator, &s.asset).await;
    let holder = hold(hex(&s.agent)).await;
    let store = s.store();
    let hash = ticket_hash(created["ticket"].as_str().unwrap());
    let redeeming = tokio::spawn(async move { store.consume_ticket(hash).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !redeeming.is_finished(),
        "the redemption counts under the lock of the agent too"
    );
    holder.commit().await.unwrap();
    assert!(matches!(
        redeeming.await.unwrap(),
        Ok(TicketOutcome::Redeemed(_))
    ));
}

#[tokio::test]
async fn a_global_administrator_opens_nothing_in_an_organization_it_has_no_link_to_even_with_a_grant()
 {
    let Some(s) = Scene::new().await else { return };
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let global = s.env.global_person("term-global").await;
    // No grant: refused like every other role (DEC-126 #4) ...
    let (status, body) = s.create(&global, &s.asset, json!({"reason": REASON})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // ... and a grant cannot even exist for somebody without a link to the organization (DEC-074: every role needs the
    // vinculo); the database refuses the grant, so there is nothing for the request to find.
    let mut tx = s.env.owner_as(&s.grantor.id).await;
    let refused = sqlx::query("INSERT INTO tarantula.operator_grants(organization_id,user_id,capability,scope_kind,valid_from,valid_until,reason,granted_by) VALUES ($1,$2,'terminal.open','organization',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','terminal suite',$3)")
        .bind(&s.org).bind(&global.id).bind(&s.grantor.id).execute(&mut *tx).await.expect_err("a grant without a vinculo");
    assert!(refused.to_string().contains("vinculo"), "{refused}");
    drop(tx);
    let (status, body) = s.create(&global, &s.asset, json!({"reason": REASON})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        s.count(
            "SELECT count(*) FROM tarantula.terminal_sessions WHERE organization_id=$1 AND user_id IN (SELECT id FROM tarantula.users WHERE is_global_administrator)",
            &[&s.org]
        )
        .await,
        0,
        "nothing was created"
    );
    // Control: the same grant for a person that IS linked (an operator) opens.
    let linked = s
        .env
        .person("term-linked", Some((&s.org, "operator")))
        .await;
    s.grant(&linked.id, Scope::Organization, 3600).await;
    assert_eq!(
        s.create(&linked, &s.asset, json!({"reason": REASON}))
            .await
            .0,
        StatusCode::CREATED
    );
}

/// The purges are global (every organization): the tests that run them take turns, or one would purge what another is
/// about to look at.
static PURGE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Closes a fixture session (the allowed transition) and ages it: `ended_at` is moved with the guard of the state machine
/// off inside one transaction, what the owner could do and the purge is about.
async fn close_and_age(s: &Scene, session: &[u8; 16], days: i32) {
    let mut tx = s.env.owner().await;
    sqlx::query("UPDATE tarantula.terminal_sessions SET state='closed',close_reason='user_closed',ended_at=clock_timestamp() WHERE id=$1 AND state IN ('connecting','active')")
        .bind(session.as_slice()).execute(&mut *tx).await.unwrap();
    sqlx::query("ALTER TABLE tarantula.terminal_sessions DISABLE TRIGGER terminal_sessions_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE tarantula.terminal_sessions SET ended_at=clock_timestamp()-make_interval(days=>$2) WHERE id=$1")
        .bind(session.as_slice()).bind(days).execute(&mut *tx).await.unwrap();
    sqlx::query("ALTER TABLE tarantula.terminal_sessions ENABLE TRIGGER terminal_sessions_guard")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn plant_chunk(s: &Scene, session: &[u8; 16]) {
    let mut tx = s.env.owner().await;
    sqlx::query("INSERT INTO tarantula.terminal_recording_chunks(organization_id,session_id,idx,final,ciphertext) VALUES ($1,$2,0,true,$3)")
        .bind(&s.org).bind(session.as_slice()).bind(org_fixture::random_bytes(32)).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

async fn count_by_session(s: &Scene, sql: &'static str, id: &[u8; 16]) -> i64 {
    let mut tx = s.env.owner().await;
    let n: i64 = sqlx::query_scalar(sql)
        .bind(id.as_slice())
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    n
}

#[tokio::test]
async fn the_purge_removes_the_old_sessions_item_by_item_and_keeps_the_rest() {
    let Some(s) = Scene::new().await else { return };
    let _serial = PURGE.lock().await;
    let user = s.env.person("term-purge", Some((&s.org, "operator"))).await;
    s.grant(&user.id, Scope::Organization, 3600).await;
    let _agent = FakeAgent::connect(&s.agent, 1, 5);
    let rows = |id: [u8; 16]| {
        let s = &s;
        async move {
            (
                count_by_session(
                    s,
                    "SELECT count(*) FROM tarantula.terminal_sessions WHERE id=$1",
                    &id,
                )
                .await,
                count_by_session(
                    s,
                    "SELECT count(*) FROM tarantula.terminal_tickets WHERE session_id=$1",
                    &id,
                )
                .await,
                count_by_session(
                    s,
                    "SELECT count(*) FROM tarantula.terminal_session_events WHERE session_id=$1",
                    &id,
                )
                .await,
            )
        }
    };
    // Sessions made by the API (so they have their ticket and events).
    let mut made = Vec::new();
    for _ in 0..4 {
        let asset = s.ready_asset().await;
        let created = s.create_ok(&user, &asset).await;
        made.push(Scene::session_bytes(&created));
    }
    let (old_bad, old_good, recent, live) = (made[0], made[1], made[2], made[3]);
    // Three of them end (`pending -> expired` is allowed); the fourth stays `pending`.
    for session in [old_bad, old_good, recent] {
        let mut tx = s.env.owner().await;
        sqlx::query("UPDATE tarantula.terminal_sessions SET state='expired',ended_at=clock_timestamp() WHERE id=$1")
            .bind(session.as_slice())
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    // Age them as the owner could (guards off for one transaction): the end of the sessions and the creation of the tickets.
    for (session, days) in [(old_bad, 401), (old_good, 400), (recent, 1), (live, 0)] {
        let mut tx = s.env.owner().await;
        for guard in [
            "ALTER TABLE tarantula.terminal_sessions DISABLE TRIGGER terminal_sessions_guard",
            "ALTER TABLE tarantula.terminal_tickets DISABLE TRIGGER terminal_tickets_guard",
        ] {
            sqlx::query(guard).execute(&mut *tx).await.unwrap();
        }
        sqlx::query("UPDATE tarantula.terminal_sessions SET ended_at=clock_timestamp()-make_interval(days=>$2) WHERE id=$1 AND ended_at IS NOT NULL")
            .bind(session.as_slice()).bind(days).execute(&mut *tx).await.unwrap();
        sqlx::query("UPDATE tarantula.terminal_tickets SET created_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '2 days'+interval '30 seconds' WHERE session_id=$1")
            .bind(session.as_slice()).execute(&mut *tx).await.unwrap();
        for guard in [
            "ALTER TABLE tarantula.terminal_sessions ENABLE TRIGGER terminal_sessions_guard",
            "ALTER TABLE tarantula.terminal_tickets ENABLE TRIGGER terminal_tickets_guard",
        ] {
            sqlx::query(guard).execute(&mut *tx).await.unwrap();
        }
        tx.commit().await.unwrap();
    }
    // The oldest cannot be removed yet: a recording chunk of it still stands (FK). That one bad item must not stop the batch.
    plant_chunk(&s, &old_bad).await;
    assert_eq!(rows(old_bad).await.0, 1);

    let (sessions, recordings) = tarantula_server::terminal_api::purge(&s.env.db.runtime)
        .await
        .expect("purge");
    assert!(sessions >= 1, "the good one was purged: {sessions}");
    assert!(
        recordings >= 1,
        "the recording of the old session went by its own 30 days: {recordings}"
    );
    assert_eq!(
        rows(old_good).await,
        (0, 0, 0),
        "session, ticket and events of the old one are gone"
    );
    assert_eq!(
        rows(old_bad).await.0,
        1,
        "the item that could not go stays, and did not stop the one after it"
    );
    assert_eq!(rows(recent).await.0, 1, "control: a recent session stays");
    assert_eq!(
        rows(recent).await.1,
        0,
        "the ticket of a final session is kept only 24 h"
    );
    assert_eq!(
        rows(live).await,
        (1, 1, 1),
        "control: a session that is still `pending` keeps its ticket, aged or not"
    );
    // The next run takes the one that was held (its chunks went with the recording purge).
    tarantula_server::terminal_api::purge(&s.env.db.runtime)
        .await
        .expect("purge again");
    assert_eq!(rows(old_bad).await, (0, 0, 0));
    assert_eq!(rows(recent).await.0, 1);
}

#[tokio::test]
async fn the_recordings_are_purged_after_thirty_days_and_only_those() {
    let Some(s) = Scene::new().await else { return };
    let _serial = PURGE.lock().await;
    let user = s
        .env
        .person("term-recpurge", Some((&s.org, "operator")))
        .await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    let mut sessions = Vec::new();
    for _ in 0..3 {
        let asset = s.ready_asset().await;
        sessions.push(s.fixture_session(&user, &asset, &grant, "active").await);
    }
    let (old, recent, live) = (sessions[0], sessions[1], sessions[2]);
    close_and_age(&s, &old, 40).await;
    close_and_age(&s, &recent, 10).await;
    for session in [old, recent, live] {
        plant_chunk(&s, &session).await;
    }
    let chunks = |id: [u8; 16]| {
        let s = &s;
        async move {
            count_by_session(
                s,
                "SELECT count(*) FROM tarantula.terminal_recording_chunks WHERE session_id=$1",
                &id,
            )
            .await
        }
    };
    let (_, purged) = tarantula_server::terminal_api::purge(&s.env.db.runtime)
        .await
        .expect("purge");
    assert!(purged >= 1, "{purged}");
    assert_eq!(chunks(old).await, 0, "past 30 days");
    assert_eq!(chunks(recent).await, 1, "control: inside the 30 days");
    assert_eq!(
        chunks(live).await,
        1,
        "control: a session that has not ended is never purged"
    );
    // The chunks are immutable for everybody else (the purge is the only way out): the runtime cannot delete them.
    let mut tx = s.env.runtime_tx(&s.admin, false, &s.org).await;
    let outcome =
        sqlx::query("DELETE FROM tarantula.terminal_recording_chunks WHERE session_id=$1")
            .bind(recent.as_slice())
            .execute(&mut *tx)
            .await;
    assert!(outcome.is_err(), "the runtime role has no DELETE");
}

#[tokio::test]
async fn a_deleted_asset_with_terminal_history_does_not_stop_the_purge_of_the_others_and_every_blocker_is_named()
 {
    let Some(s) = Scene::new().await else { return };
    let _serial = PURGE.lock().await;
    let user = s
        .env
        .person("term-assetpurge", Some((&s.org, "operator")))
        .await;
    let grant = s.grant(&user.id, Scope::Organization, 3600).await;
    // Two assets deleted long ago: one with a session of the terminal (ended), one with nothing.
    let with_session = s.ready_asset().await;
    let session = s
        .fixture_session(&user, &with_session, &grant, "active")
        .await;
    close_and_age(&s, &session, 0).await;
    let bare = s.env.asset_with_ip(&s.org).await;
    for asset in [&with_session, &bare] {
        owner_exec(&s, "UPDATE tarantula.assets SET status='decommissioned',deleted_at=clock_timestamp()-interval '200 days',deleted_by=$3 WHERE organization_id=$1 AND id=$2", &[&s.org, asset, &s.admin.id]).await;
    }
    // The purge runs inside a transaction that is rolled back: it is global (every organization), and the suites that share
    // this database must not see an asset of theirs go (or be locked) because of this test. What the routine would delete
    // is read in the same transaction.
    let purge_then_exists = |assets: Vec<String>| {
        let s = &s;
        async move {
            let mut tx = s.env.owner().await;
            sqlx::query("SELECT tarantula.purge_deleted_assets()")
                .execute(&mut *tx)
                .await
                .expect("the purge does not abort the batch");
            let mut found = Vec::new();
            for asset in assets {
                let n: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM tarantula.assets WHERE id=$1")
                        .bind(asset)
                        .fetch_one(&mut *tx)
                        .await
                        .unwrap();
                found.push(n);
            }
            found
        }
    };
    // Before: the purge of the whole batch failed on the foreign key of the session. Now it goes through: the bare asset
    // is purged, the one with history stays.
    assert_eq!(
        purge_then_exists(vec![bare.clone(), with_session.clone()]).await,
        vec![0, 1],
        "the asset without history was purged, the one with a session stays"
    );
    // Control: once its session is gone (retention of the terminal) the asset goes too.
    close_and_age(&s, &session, 400).await;
    tarantula_server::terminal_api::purge(&s.env.db.runtime)
        .await
        .expect("terminal purge");
    assert_eq!(
        purge_then_exists(vec![with_session]).await,
        vec![0],
        "the session was the only thing that held it"
    );

    // Every table that references `assets` without a cascade must be named by the purge routine, so a table of a later
    // wave that is forgotten fails HERE instead of aborting the batch in production.
    let mut tx = s.env.owner().await;
    let referencing: Vec<String> = sqlx::query_scalar("SELECT DISTINCT cls.relname::text FROM pg_constraint con JOIN pg_class cls ON cls.oid=con.conrelid WHERE con.contype='f' AND con.confrelid='tarantula.assets'::regclass AND con.confdeltype<>'c' ORDER BY 1")
        .fetch_all(&mut *tx).await.unwrap();
    let definition: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('tarantula.purge_deleted_assets(integer)'::regprocedure)",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(referencing.len() >= 10, "{referencing:?}");
    let unnamed: Vec<&String> = referencing
        .iter()
        .filter(|table| !definition.contains(&format!("tarantula.{table} ")))
        .collect();
    assert!(
        unnamed.is_empty(),
        "tables with a foreign key to assets that the purge does not look at: {unnamed:?}"
    );
}
