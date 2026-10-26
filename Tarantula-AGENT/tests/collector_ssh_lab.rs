//! Transporte SSH real (03-T5) contra as personas SSH do laboratorio de simuladores: chave de
//! host, algoritmos, autenticacao com limite local de tentativas, perfil legado e o motor de
//! coleta sobre a sessao. Dados sinteticos; nada de rede real. Exigem o laboratorio no ar e
//! `TARANTULA_LAB_SIM_RUNTIME` (ver `tests/ssh_support/mod.rs`); sem ele pulam.

mod collector_support;
mod ssh_support;

use std::time::Duration;

use serde_json::json;
use ssh_support::*;
use tarantula_agent::collector::{
    Collector, Credentials, EngineConfig, Status, Transport, TransportError,
    host_keys::{HostKeyPolicy, HostKeyReject, KeyState, install, known_keys, pending_reports},
    normalize_text,
    ssh::{AlgorithmProfile, SshAuth, SshError},
};
use tarantula_device_model::Published;
use zeroize::Zeroizing;

const WRONG_PASSWORD: &str = "wrong-pw-Zx9-never-valid";

fn credentials(lab: &Lab, persona: &str) -> Credentials {
    Credentials {
        username: Some(lab.secret(persona, "TSIM_USER")),
        password: Some(lab.secret(persona, "TSIM_PASSWORD")),
        enable_secret: Some(lab.secret(persona, "TSIM_ENABLE_PASSWORD")),
    }
}

/// `session_init`: espera o prompt do usuario, `enable` com a senha secreta, `terminal length 0`.
fn cisco_model() -> Published {
    use collector_support::{UNTIL, base_model, limits, publish, with};
    publish(&with(
        base_model(),
        json!({
            "session_init": [
                {"op": "expect", "pattern": "[A-Za-z0-9_-]+> ?$", "timeout_ms": 8000},
                {"op": "send", "text": "enable"},
                {"op": "expect", "pattern": "Password: ?$", "timeout_ms": 8000},
                {"op": "send", "text": "{{enable_secret}}", "secret": true},
                {"op": "expect", "pattern": UNTIL, "timeout_ms": 8000},
                {"op": "send", "text": "terminal length 0"},
                {"op": "expect", "pattern": UNTIL, "timeout_ms": 8000}
            ],
            "flows": {"dump": {"transport": "ssh", "capability": "config.collect", "steps": [
                {"op": "send", "text": "show running-config"},
                {"op": "capture", "name": "config", "until": UNTIL}
            ]}},
            "facts": {},
            "normalization": {"volatile_lines": []},
            "sanitization": {},
            "limits": limits(json!({"max_bytes": 4194304, "max_lines": 100000,
                "max_duration_ms": 60000, "step_timeout_ms": 20000})),
        }),
    ))
}

fn engine_config() -> EngineConfig {
    EngineConfig {
        settle: Duration::from_millis(200),
        chunk_bytes: 4096,
    }
}

fn reject_of(result: Result<impl Sized, SshError>) -> HostKeyReject {
    match result {
        Err(SshError::HostKey(reject)) => reject,
        Err(other) => panic!("esperava recusa de chave de host, veio {other:?}"),
        Ok(_) => panic!("esperava recusa de chave de host, mas conectou"),
    }
}

#[tokio::test]
async fn an_unknown_host_key_is_refused_before_any_credential_and_reported() {
    let Some(lab) = lab(&[PORT_CISCO_IOS]) else {
        return;
    };
    let _serial = serial().await;
    let dir = tempfile::tempdir().expect("dir");
    let store = open_store(dir.path()).await;
    let config = config(PORT_CISCO_IOS);
    let auth = lab.password("ssh-cisco-ios");

    let result = connect(&store, ASSET, HostKeyPolicy::Deny, &config, &auth, 3, NOW).await;
    assert_eq!(reject_of(result), HostKeyReject::Unapproved);

    // A senha nao saiu: nenhuma tentativa foi contada e a chave vista esta como candidata.
    assert_eq!(attempts(&store, ASSET, 3, NOW).failures().await.unwrap(), 0);
    let known = known_keys(&store, ASSET).await.unwrap();
    assert_eq!(known.len(), 1);
    assert_eq!(known[0].state, KeyState::Candidate);
    assert_eq!(known[0].algorithm, "ssh-ed25519");
    let (candidates, alerts) = pending_reports(&store, 10).await.unwrap();
    assert_eq!(candidates.len(), 1);
    assert!(alerts.is_empty(), "primeira vista nao e mudanca");

    // Enquanto o administrador nao aprova, continua recusando (sem alerta novo).
    let again = connect(&store, ASSET, HostKeyPolicy::Deny, &config, &auth, 3, NOW).await;
    assert_eq!(reject_of(again), HostKeyReject::PendingApproval);
    assert_eq!(attempts(&store, ASSET, 3, NOW).failures().await.unwrap(), 0);
}

#[tokio::test]
async fn an_approved_key_collects_the_running_config_equal_to_the_fixture() {
    let Some(lab) = lab(&[PORT_CISCO_IOS]) else {
        return;
    };
    let _serial = serial().await;
    let dir = tempfile::tempdir().expect("dir");
    let store = open_store(dir.path()).await;
    let mut config = config(PORT_CISCO_IOS);
    learn_and_approve(&store, ASSET, &config).await;
    // Com a chave aprovada, a negociacao oferece primeiro o tipo que o AGENT conhece.
    config.known_host_key_algorithms = binding(&store, ASSET, HostKeyPolicy::Deny)
        .approved_algorithms()
        .await
        .unwrap();
    assert_eq!(config.known_host_key_algorithms, ["ssh-ed25519"]);

    let credentials = credentials(&lab, "ssh-cisco-ios");
    let auth = SshAuth::password_from(&credentials).expect("credenciais");
    let transport = connect(&store, ASSET, HostKeyPolicy::Deny, &config, &auth, 3, NOW)
        .await
        .expect("conexao com chave aprovada");
    // Lista moderna escolhida; nada legado.
    let negotiated = transport.negotiated().expect("negociacao").clone();
    assert!(negotiated.kex.starts_with("curve25519") || negotiated.kex.starts_with("ecdh"));
    assert_eq!(negotiated.host_key, "ssh-ed25519");
    assert!(!negotiated.cipher.contains("cbc"), "{negotiated:?}");
    assert!(!negotiated.mac.contains("sha1"), "{negotiated:?}");

    let published = cisco_model();
    let mut collector =
        Collector::new(&published, transport, credentials, engine_config()).expect("collector");
    let outcome = collector.run_flow("dump").await.expect("coleta");
    collector.close().await;
    assert_eq!(outcome.status, Status::Complete);
    let fixture = collector_support::fixture("cisco-ios/running-config.txt");
    assert_eq!(
        outcome.captures[0].normalized,
        normalize_text(fixture.as_bytes(), &[])
    );
    // Contador zerado pelo sucesso e nenhuma senha em lugar nenhum do resultado.
    assert_eq!(attempts(&store, ASSET, 3, NOW).failures().await.unwrap(), 0);
    let shown = format!("{outcome:?}{:?}", outcome.steps_log);
    for secret in [
        lab.secret("ssh-cisco-ios", "TSIM_PASSWORD"),
        lab.secret("ssh-cisco-ios", "TSIM_ENABLE_PASSWORD"),
    ] {
        assert!(!shown.contains(secret.as_str()));
        assert!(!outcome.captures[0].normalized.contains(secret.as_str()));
    }
}

#[tokio::test]
async fn wrong_passwords_are_counted_and_stop_at_the_limit_without_locking_the_device() {
    let Some(lab) = lab(&[PORT_CISCO_IOS]) else {
        return;
    };
    let _serial = serial().await;
    let dir = tempfile::tempdir().expect("dir");
    let store = open_store(dir.path()).await;
    let config = config(PORT_CISCO_IOS);
    learn_and_approve(&store, ASSET, &config).await;
    let wrong = SshAuth::Password {
        username: lab.secret("ssh-cisco-ios", "TSIM_USER"),
        password: Zeroizing::new(WRONG_PASSWORD.to_owned()),
    };
    let right = lab.password("ssh-cisco-ios");

    for expected in 1..=2_u32 {
        let result = connect(&store, ASSET, HostKeyPolicy::Deny, &config, &wrong, 2, NOW).await;
        let Err(error) = result else {
            panic!("senha errada nao pode autenticar")
        };
        assert_eq!(error, SshError::AuthRejected);
        // Nem o erro nem o seu texto carregam a senha.
        assert!(!format!("{error:?} {error}").contains(WRONG_PASSWORD));
        assert_eq!(
            attempts(&store, ASSET, 2, NOW).failures().await.unwrap(),
            expected
        );
    }
    // No limite: nem a senha CERTA e enviada (o equipamento nao ve a terceira tentativa).
    let blocked = connect(
        &store,
        ASSET,
        HostKeyPolicy::Deny,
        &config,
        &right,
        2,
        NOW + 10,
    )
    .await;
    assert_eq!(blocked.err(), Some(SshError::AuthBlocked));
    assert_eq!(
        attempts(&store, ASSET, 2, NOW + 10)
            .failures()
            .await
            .unwrap(),
        2
    );
    // Bloqueado antes de qualquer rede: mesmo com a porta fechada a resposta e o bloqueio.
    let mut closed = config.clone();
    closed.address = addr(1);
    let blocked = connect(
        &store,
        ASSET,
        HostKeyPolicy::Deny,
        &closed,
        &right,
        2,
        NOW + 10,
    )
    .await;
    assert_eq!(blocked.err(), Some(SshError::AuthBlocked));

    // Passado o resfriamento a senha certa entra e a contagem zera.
    let transport = connect(
        &store,
        ASSET,
        HostKeyPolicy::Deny,
        &config,
        &right,
        2,
        NOW + 601,
    )
    .await
    .expect("apos o resfriamento");
    drop(transport);
    assert_eq!(
        attempts(&store, ASSET, 2, NOW + 601)
            .failures()
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn a_changed_host_key_is_refused_alerted_and_never_authenticates() {
    let Some(lab) = lab(&[PORT_CISCO_IOS, PORT_FORTIOS]) else {
        return;
    };
    let _serial = serial().await;
    let dir = tempfile::tempdir().expect("dir");
    let store = open_store(dir.path()).await;
    // A chave aprovada do ativo e a da persona IOS; "o equipamento" passa a apresentar a da FortiOS
    // (outra persona no lugar: a mudanca de chave sem troca de endereco logico).
    let approved = learn_and_approve(&store, ASSET, &config(PORT_CISCO_IOS)).await;
    let auth = lab.password("ssh-fortios");

    let result = connect(
        &store,
        ASSET,
        HostKeyPolicy::Deny,
        &config(PORT_FORTIOS),
        &auth,
        3,
        NOW,
    )
    .await;
    assert_eq!(
        reject_of(result),
        HostKeyReject::Changed {
            expected: approved.clone()
        }
    );
    // Sem tentativa de login, com alerta pendente e a chave nova como candidata (nunca aprovada).
    assert_eq!(attempts(&store, ASSET, 3, NOW).failures().await.unwrap(), 0);
    let (candidates, alerts) = pending_reports(&store, 10).await.unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].kind, "changed");
    assert_eq!(alerts[0].expected.as_ref(), Some(&approved));
    assert_eq!(candidates.len(), 1);
    assert_ne!(candidates[0].fingerprint, approved);
    // Repetir nao multiplica o alerta e a chave original segue valendo.
    let _ = connect(
        &store,
        ASSET,
        HostKeyPolicy::Deny,
        &config(PORT_FORTIOS),
        &auth,
        3,
        NOW,
    )
    .await;
    assert_eq!(pending_reports(&store, 10).await.unwrap().1.len(), 1);
    let ios = lab.password("ssh-cisco-ios");
    connect(
        &store,
        ASSET,
        HostKeyPolicy::Deny,
        &config(PORT_CISCO_IOS),
        &ios,
        3,
        NOW,
    )
    .await
    .expect("a chave aprovada original continua valendo");
}

#[tokio::test]
async fn accept_first_report_pins_a_candidate_but_never_collects() {
    let Some(lab) = lab(&[PORT_CISCO_IOS, PORT_FORTIOS]) else {
        return;
    };
    let _serial = serial().await;
    let dir = tempfile::tempdir().expect("dir");
    let store = open_store(dir.path()).await;
    let policy = HostKeyPolicy::AcceptFirstReport;
    let auth = lab.password("ssh-cisco-ios");

    let first = connect(
        &store,
        ASSET,
        policy,
        &config(PORT_CISCO_IOS),
        &auth,
        3,
        NOW,
    )
    .await;
    assert_eq!(reject_of(first), HostKeyReject::Unapproved);
    // A mesma chave: ainda nao aprovada, ainda nao coleta.
    let second = connect(
        &store,
        ASSET,
        policy,
        &config(PORT_CISCO_IOS),
        &auth,
        3,
        NOW,
    )
    .await;
    assert_eq!(reject_of(second), HostKeyReject::PendingApproval);
    // Outra chave enquanto a candidata esta fixada: mudanca.
    let other = connect(&store, ASSET, policy, &config(PORT_FORTIOS), &auth, 3, NOW).await;
    assert!(matches!(reject_of(other), HostKeyReject::Changed { .. }));
    assert_eq!(attempts(&store, ASSET, 3, NOW).failures().await.unwrap(), 0);
    let (_, alerts) = pending_reports(&store, 10).await.unwrap();
    assert_eq!(alerts.len(), 1);
}

#[tokio::test]
async fn a_revoked_key_is_refused_even_though_it_was_once_approved() {
    let Some(lab) = lab(&[PORT_CISCO_IOS]) else {
        return;
    };
    let _serial = serial().await;
    let dir = tempfile::tempdir().expect("dir");
    let store = open_store(dir.path()).await;
    let config = config(PORT_CISCO_IOS);
    let fingerprint = learn_and_approve(&store, ASSET, &config).await;
    install(
        &store,
        ASSET,
        "ssh-ed25519",
        &fingerprint,
        KeyState::Revoked,
        NOW,
    )
    .await
    .expect("revogar");
    let result = connect(
        &store,
        ASSET,
        HostKeyPolicy::Deny,
        &config,
        &lab.password("ssh-cisco-ios"),
        3,
        NOW,
    )
    .await;
    assert_eq!(reject_of(result), HostKeyReject::Revoked);
    let (_, alerts) = pending_reports(&store, 10).await.unwrap();
    assert_eq!(alerts[0].kind, "revoked_seen");
}

#[tokio::test]
async fn algorithms_outside_the_list_are_refused_and_legacy_needs_the_opt_in() {
    let Some(lab) = lab(&[PORT_CISCO_IOS, PORT_CISCO_LEGACY]) else {
        return;
    };
    let _serial = serial().await;
    let dir = tempfile::tempdir().expect("dir");
    let store = open_store(dir.path()).await;

    // Um cliente so com algoritmos antigos nao fala com a persona moderna: sem algoritmo comum.
    let mut legacy_only = config(PORT_CISCO_IOS);
    legacy_only.profile = AlgorithmProfile::LegacyOnly;
    let result = connect(
        &store,
        ASSET,
        HostKeyPolicy::Deny,
        &legacy_only,
        &lab.password("ssh-cisco-ios"),
        3,
        NOW,
    )
    .await;
    assert_eq!(result.err(), Some(SshError::NoCommonAlgorithm));
    assert!(known_keys(&store, ASSET).await.unwrap().is_empty());

    // O perfil padrao, contra a persona "legada" (aditiva), negocia o MODERNO: o legado nao e usado
    // por acaso.
    let legacy_asset = "asset-legacy";
    let modern_config = config(PORT_CISCO_LEGACY);
    learn_and_approve(&store, legacy_asset, &modern_config).await;
    let transport = connect(
        &store,
        legacy_asset,
        HostKeyPolicy::Deny,
        &modern_config,
        &lab.password("ssh-cisco-legacy"),
        3,
        NOW,
    )
    .await
    .expect("moderno contra a persona legada");
    let negotiated = transport.negotiated().expect("negociacao").clone();
    assert!(!negotiated.kex.contains("sha1"), "{negotiated:?}");
    assert!(!negotiated.cipher.contains("cbc"), "{negotiated:?}");
    drop(transport);

    // Com o opt-in e SO o conjunto antigo, a sessao fecha: a prova de que o cliente negocia o legado.
    let mut legacy = config(PORT_CISCO_LEGACY);
    legacy.profile = AlgorithmProfile::LegacyOnly;
    let legacy_asset = "asset-legacy-only";
    learn_and_approve(&store, legacy_asset, &legacy).await;
    let transport = connect(
        &store,
        legacy_asset,
        HostKeyPolicy::Deny,
        &legacy,
        &lab.password("ssh-cisco-legacy"),
        3,
        NOW,
    )
    .await
    .expect("perfil legado so com algoritmos antigos");
    let negotiated = transport.negotiated().expect("negociacao").clone();
    assert!(
        ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"]
            .contains(&negotiated.kex.as_str()),
        "{negotiated:?}"
    );
    assert!(negotiated.cipher.ends_with("-cbc"), "{negotiated:?}");
    assert!(negotiated.mac.starts_with("hmac-sha1"), "{negotiated:?}");
    assert_eq!(negotiated.host_key, "ssh-rsa");
    eprintln!("legado negociado: {negotiated:?}");
}

#[tokio::test]
async fn public_key_authentication_works_and_the_password_is_refused_by_the_key_only_persona() {
    let Some(lab) = lab(&[PORT_JUNOS]) else {
        return;
    };
    let _serial = serial().await;
    let dir = tempfile::tempdir().expect("dir");
    let store = open_store(dir.path()).await;
    let config = config(PORT_JUNOS);
    learn_and_approve(&store, ASSET, &config).await;

    let by_key = SshAuth::PublicKey {
        username: lab.secret("ssh-junos", "TSIM_USER"),
        private_key: lab.client_private_key(),
        passphrase: None,
    };
    let mut transport = connect(&store, ASSET, HostKeyPolicy::Deny, &config, &by_key, 3, NOW)
        .await
        .expect("autenticacao por chave publica");
    let first = transport
        .read_chunk(4096, Duration::from_secs(5))
        .await
        .expect("prompt da persona");
    assert!(!first.is_empty());
    transport.close().await;

    let by_password = lab.password("ssh-junos");
    let result = connect(
        &store,
        ASSET,
        HostKeyPolicy::Deny,
        &config,
        &by_password,
        3,
        NOW,
    )
    .await;
    assert_eq!(result.err(), Some(SshError::AuthRejected));
    assert_eq!(attempts(&store, ASSET, 3, NOW).failures().await.unwrap(), 1);

    // Chave ilegivel nao e falha de login: nao toca a rede nem o contador.
    let broken = SshAuth::PublicKey {
        username: lab.secret("ssh-junos", "TSIM_USER"),
        private_key: Zeroizing::new("-----BEGIN OPENSSH PRIVATE KEY-----\nlixo\n".to_owned()),
        passphrase: None,
    };
    let result = connect(&store, ASSET, HostKeyPolicy::Deny, &config, &broken, 3, NOW).await;
    assert_eq!(result.err(), Some(SshError::InvalidKey("key_unreadable")));
    assert_eq!(attempts(&store, ASSET, 3, NOW).failures().await.unwrap(), 1);
}

#[tokio::test]
async fn reads_are_cancel_safe_bounded_and_end_with_closed() {
    let Some(lab) = lab(&[PORT_CISCO_IOS]) else {
        return;
    };
    let _serial = serial().await;
    let dir = tempfile::tempdir().expect("dir");
    let store = open_store(dir.path()).await;
    let config = config(PORT_CISCO_IOS);
    learn_and_approve(&store, ASSET, &config).await;
    let mut transport = connect(
        &store,
        ASSET,
        HostKeyPolicy::Deny,
        &config,
        &lab.password("ssh-cisco-ios"),
        3,
        NOW,
    )
    .await
    .expect("conexao");

    // O prompt de boas-vindas, em leituras de no maximo 5 bytes.
    let mut seen = Vec::new();
    while !seen.ends_with(b"> ") {
        let chunk = transport
            .read_chunk(5, Duration::from_secs(5))
            .await
            .expect("prompt");
        assert!(!chunk.is_empty() && chunk.len() <= 5);
        seen.extend(chunk);
    }
    // Silencio: o prazo pedido expira como `Timeout`, sem perder a sessao.
    assert_eq!(
        transport.read_chunk(16, Duration::from_millis(200)).await,
        Err(TransportError::Timeout)
    );

    // Um envio com quebra de linha embutida e recusado sem enviar nada.
    assert_eq!(
        transport.send_line("show version\nenable").await,
        Err(TransportError::Io("invalid_line"))
    );
    transport.send_line("show version").await.expect("envio");
    // Cada leitura e cancelada por um prazo externo de 1 ms: nenhum byte pode se perder.
    let mut output = Vec::new();
    for _ in 0..50_000 {
        if output.ends_with(b"> ") && output.len() > 5 {
            break;
        }
        if let Ok(Ok(chunk)) = tokio::time::timeout(
            Duration::from_millis(1),
            transport.read_chunk(7, Duration::from_secs(5)),
        )
        .await
        {
            output.extend(chunk);
        }
    }
    let expected = collector_support::fixture("cisco-ios/show-version.txt").replace("\r\n", "\n");
    let text = String::from_utf8(output).expect("utf8");
    assert!(
        text.starts_with(&expected) && text.ends_with("> "),
        "saida diferente da fixture (bytes perdidos ou duplicados): {} contra {}",
        text.len(),
        expected.len()
    );

    // `exit` encerra a sessao do equipamento: `Closed`, e continua `Closed`.
    transport.send_line("exit").await.expect("exit");
    let mut closed = None;
    for _ in 0..50 {
        match transport.read_chunk(64, Duration::from_millis(200)).await {
            Ok(_) | Err(TransportError::Timeout) => {}
            Err(error) => {
                closed = Some(error);
                break;
            }
        }
    }
    assert_eq!(closed, Some(TransportError::Closed));
    assert_eq!(
        transport.read_chunk(64, Duration::from_millis(50)).await,
        Err(TransportError::Closed)
    );
    assert_eq!(
        transport.send_line("show version").await,
        Err(TransportError::Closed)
    );
}
