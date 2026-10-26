//! 03-T10: cofre externo (Vault/OpenBao KV v2) contra um servidor HTTPS falso, e os modos por
//! organizacao (so local, so externo SEM fallback, combinacao). O servidor falso e TLS de verdade
//! (CA descartavel do `openssl` do host, como os demais testes de transporte).

mod common;
mod vault_support;

use std::{
    fs,
    time::{Duration, Instant},
};

use tarantula_agent::{
    credential_bundle::{BundleVerifier, PendingRequest, accept_into_vault},
    vault::{
        CredentialOrigin, CredentialSource, CredentialUnavailable, ExpirationScope, LocalVault,
        OrganizationVaultPolicy, PolicyError, VaultMode,
    },
    vault_external::{ExternalError, ExternalVault},
};
use tokio::net::TcpListener;
use vault_support::{
    AGENT_ID, NOW, SENTINEL, Spec, TestServer, at,
    fake_vault::{Behavior, FakeVault, SSH, TOKEN, Token, config, external, http, kv_body, org},
    no_time, organization_key, trusted, trusted_now,
};

// ---- o cliente KV v2 ---------------------------------------------------------------------------

#[tokio::test]
async fn it_reads_a_kv_v2_secret_over_validated_tls_with_the_token_and_a_fixed_path() {
    let fake = FakeVault::start(Behavior::Secret(SSH.to_vec())).await;
    let token = Token::new(TOKEN);
    let vault = external(&fake, &token, "org-a");
    let material = vault.fetch("cred-1").await.unwrap();
    assert_eq!(
        (material.kind(), material.username()),
        ("ssh_password", Some("external-admin"))
    );
    assert_eq!(material.field("password"), Some(SENTINEL));
    let seen = fake.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].line,
        "GET /v1/secret/data/tarantula/org-a/cred-1 HTTP/1.1"
    );
    assert_eq!(seen[0].token.as_deref(), Some(TOKEN));

    // O token e relido a cada pedido (rotacao), sem reiniciar.
    token.write("hvs.rotated");
    vault.fetch("cred-1").await.unwrap();
    assert_eq!(fake.requests()[1].token.as_deref(), Some("hvs.rotated"));
    // Outra organizacao tem outro caminho e nunca o de A.
    let other = external(&fake, &token, "org-b");
    other.fetch("cred-1").await.unwrap();
    assert_eq!(
        fake.requests()[2].line,
        "GET /v1/secret/data/tarantula/org-b/cred-1 HTTP/1.1"
    );
    // Texto sem segredo nas mensagens e no Debug.
    assert!(!format!("{vault:?}").contains(TOKEN) && !format!("{material:?}").contains(SENTINEL));
}

#[tokio::test]
async fn a_credential_id_cannot_change_the_path_or_reach_the_network() {
    let fake = FakeVault::start(Behavior::Secret(SSH.to_vec())).await;
    let token = Token::new(TOKEN);
    let vault = external(&fake, &token, "org-a");
    for bad in [
        "../org-b/cred-1",
        "a/b",
        "a?x=1",
        "a#f",
        "a b",
        "a\r\nX-Evil: 1",
        "",
        "a.b",
        "%2e%2e",
    ] {
        assert_eq!(
            vault.fetch(bad).await.err(),
            Some(ExternalError::Config("credential_id")),
            "{bad:?}"
        );
    }
    assert!(fake.requests().is_empty(), "nothing reached the server");
}

#[tokio::test]
async fn the_certificate_must_chain_to_the_configured_ca_and_match_the_host() {
    let fake = FakeVault::start(Behavior::Secret(SSH.to_vec())).await;
    let token = Token::new(TOKEN);
    // Another CA as the only anchor: the server's certificate is not trusted.
    let stranger = common::TestCa::new();
    let mut wrong_ca = config(&fake, &token, None);
    wrong_ca.ca_pem = stranger.ca_pem();
    let vault = ExternalVault::new(wrong_ca, &org("org-a")).unwrap();
    assert_eq!(
        vault.fetch("cred-1").await.err(),
        Some(ExternalError::Unreachable("tls_failed"))
    );
    // The right CA but a host the certificate does not cover.
    let mut wrong_host = config(&fake, &token, None);
    wrong_host.host = "127.0.0.1".into();
    let vault = ExternalVault::new(wrong_host, &org("org-a")).unwrap();
    assert_eq!(
        vault.fetch("cred-1").await.err(),
        Some(ExternalError::Unreachable("tls_failed"))
    );
    assert!(
        fake.requests().is_empty(),
        "no request, and no token, crossed an untrusted channel"
    );
}

#[tokio::test]
async fn statuses_redirects_and_bad_bodies_are_typed_and_nothing_is_followed() {
    let fake = FakeVault::start(Behavior::Raw(Vec::new())).await;
    let token = Token::new(TOKEN);
    let vault = external(&fake, &token, "org-a");
    let json = "application/json";
    let cases: Vec<(&str, Vec<u8>, ExternalError)> = vec![
        ("404", http("404 Not Found", json, b"{\"errors\":[]}"), ExternalError::NotFound),
        ("403", http("403 Forbidden", json, b"{\"errors\":[\"permission denied\"]}"), ExternalError::Denied),
        ("401", http("401 Unauthorized", json, b"{}"), ExternalError::Denied),
        ("500", http("500 Internal Server Error", json, b"{}"), ExternalError::Unreachable("server_error")),
        ("503 sealed", http("503 Service Unavailable", json, b"{\"errors\":[\"Vault is sealed\"]}"), ExternalError::Unreachable("server_error")),
        ("429", http("429 Too Many Requests", json, b"{}"), ExternalError::Unreachable("server_error")),
        (
            "redirect",
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://127.0.0.1:1/v1/secret/data/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            ExternalError::Invalid("redirect"),
        ),
        ("html", http("200 OK", "text/html", b"<html></html>"), ExternalError::Invalid("content_type")),
        ("not json", http("200 OK", json, b"not json"), ExternalError::Invalid("body_malformed")),
        ("no data", http("200 OK", json, b"{\"data\":{}}"), ExternalError::Invalid("no_data")),
        ("numeric value", http("200 OK", json, br#"{"data":{"data":{"type":"https_token","token":123}}}"#), ExternalError::Invalid("body_malformed")),
        ("unknown field", http("200 OK", json, br#"{"data":{"data":{"type":"https_token","token":"t","surprise":"x"}}}"#), ExternalError::Invalid("secret_fields")),
        ("missing field", http("200 OK", json, br#"{"data":{"data":{"type":"ssh_password","username":"u"}}}"#), ExternalError::Invalid("secret_fields")),
        ("giant length", b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 99999999\r\n\r\n".to_vec(), ExternalError::Invalid("response_too_large")),
        ("trailing bytes", {
            let mut raw = http("200 OK", json, b"{}");
            raw.extend_from_slice(b"EXTRA");
            raw
        }, ExternalError::Invalid("response_trailing_bytes")),
        ("compressed", b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: gzip\r\n\r\n".to_vec(), ExternalError::Invalid("transfer_encoding")),
        ("garbage", b"\x00\x01garbage\r\n\r\n".to_vec(), ExternalError::Invalid("response_malformed")),
        ("truncated", b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{\"data\"".to_vec(), ExternalError::Unreachable("response_truncated")),
    ];
    for (label, raw, expected) in cases {
        fake.set(Behavior::Raw(raw));
        assert_eq!(vault.fetch("cred-1").await.err(), Some(expected), "{label}");
    }
    // Um corpo `chunked` valido (como o Vault pode responder) e lido; o redirecionamento nao foi seguido.
    let body = kv_body(&SSH);
    let (first, second) = body.split_at(10);
    let mut chunked = b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for part in [first, second] {
        chunked.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        chunked.extend_from_slice(part);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    fake.set(Behavior::Raw(chunked));
    assert_eq!(
        vault.fetch("cred-1").await.unwrap().field("password"),
        Some(SENTINEL)
    );
    assert!(
        fake.requests()
            .iter()
            .all(|request| request.line.contains("/org-a/cred-1")),
        "no request left this path"
    );
}

#[tokio::test]
async fn a_silent_server_costs_one_bounded_wait_and_a_closed_port_is_unreachable() {
    let fake = FakeVault::start(Behavior::Hang).await;
    let token = Token::new(TOKEN);
    let vault = ExternalVault::new(
        config(&fake, &token, Some(Duration::from_secs(1))),
        &org("org-a"),
    )
    .unwrap();
    let started = Instant::now();
    assert_eq!(
        vault.fetch("cred-1").await.err(),
        Some(ExternalError::Unreachable("timeout"))
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    let mut closed = config(&fake, &token, None);
    closed.port = {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap().port()
    };
    let vault = ExternalVault::new(closed, &org("org-a")).unwrap();
    assert!(matches!(
        vault.fetch("cred-1").await.err(),
        Some(ExternalError::Unreachable(_))
    ));
}

#[tokio::test]
async fn a_missing_or_unsafe_token_file_fails_before_any_connection() {
    let fake = FakeVault::start(Behavior::Secret(SSH.to_vec())).await;
    let token = Token::new(TOKEN);
    let vault = external(&fake, &token, "org-a");
    fs::write(&token.path, "").unwrap();
    assert_eq!(
        vault.fetch("cred-1").await.err(),
        Some(ExternalError::Config("token_file"))
    );
    fs::remove_file(&token.path).unwrap();
    assert_eq!(
        vault.fetch("cred-1").await.err(),
        Some(ExternalError::Config("token_file"))
    );
    assert!(fake.requests().is_empty());
}

// ---- modos por organizacao ---------------------------------------------------------------------

async fn local_with(
    root: &std::path::Path,
    server: &TestServer,
    credential: &str,
    valid_until: i64,
) -> LocalVault {
    let vault = LocalVault::open(root, org("org-a"), &organization_key(7))
        .await
        .unwrap();
    let mut spec = Spec::password("org-a", credential, 1);
    spec.valid_until = valid_until;
    spec.secret_json = r#"{"password":"local-copy"}"#.into();
    spec.username = Some("local-admin".into());
    let pending = PendingRequest::new(vault.organization(), credential).unwrap();
    let bundle = server.bundle(&spec, &pending.message());
    let verifier = BundleVerifier::new(server.public_key(), AGENT_ID);
    assert!(
        accept_into_vault(&verifier, pending, &bundle, &at(trusted_now()), &vault)
            .await
            .stored
    );
    vault
}

fn policy(mode: VaultMode, expiration: ExpirationScope) -> OrganizationVaultPolicy {
    OrganizationVaultPolicy { mode, expiration }
}

#[tokio::test]
async fn external_only_has_no_local_fallback_and_a_dead_vault_blocks_the_operation() {
    let fake = FakeVault::start(Behavior::Secret(SSH.to_vec())).await;
    let token = Token::new(TOKEN);
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    let local = local_with(root.path(), &server, "cred-1", NOW + 86_400).await;

    // A local copy cannot even be attached to an external-only organization.
    let attach = CredentialSource::new(
        policy(VaultMode::ExternalOnly, ExpirationScope::AffectedOperations),
        Some(local),
        Some(external(&fake, &token, "org-a")),
    );
    assert_eq!(attach.err(), Some(PolicyError::ForbiddenVault));
    // ... nor an external vault to a local-only one.
    let other_root = tempfile::tempdir().unwrap();
    let local = local_with(other_root.path(), &server, "cred-1", NOW + 86_400).await;
    assert_eq!(
        CredentialSource::new(
            policy(VaultMode::LocalOnly, ExpirationScope::AffectedOperations),
            Some(local),
            Some(external(&fake, &token, "org-a")),
        )
        .err(),
        Some(PolicyError::ForbiddenVault)
    );

    // External-only: up, it works; down (also sealed, denied, missing), the operation is blocked.
    let source = CredentialSource::new(
        policy(VaultMode::ExternalOnly, ExpirationScope::AffectedOperations),
        None,
        Some(external(&fake, &token, "org-a")),
    )
    .unwrap();
    let ok = source.resolve("cred-1", &at(trusted_now())).await.unwrap();
    assert_eq!(
        (ok.origin, ok.material.field("password")),
        (CredentialOrigin::External, Some(SENTINEL))
    );
    for (raw, expected) in [
        (
            http("503 Service Unavailable", "application/json", b"{}"),
            CredentialUnavailable::ExternalUnreachable,
        ),
        (
            http("403 Forbidden", "application/json", b"{}"),
            CredentialUnavailable::ExternalDenied,
        ),
        (
            http("404 Not Found", "application/json", b"{}"),
            CredentialUnavailable::NotFound,
        ),
        (
            http("200 OK", "text/plain", b"x"),
            CredentialUnavailable::ExternalInvalid,
        ),
    ] {
        fake.set(Behavior::Raw(raw));
        assert_eq!(
            source.resolve("cred-1", &at(trusted_now())).await.err(),
            Some(expected)
        );
    }
    drop(fake);
    assert_eq!(
        source.resolve("cred-1", &at(trusted_now())).await.err(),
        Some(CredentialUnavailable::ExternalUnreachable),
        "the server is gone: blocked, never served from a copy"
    );
}

#[tokio::test]
async fn combined_falls_back_to_the_authorized_local_copy_only_when_the_vault_is_unreachable() {
    let fake = FakeVault::start(Behavior::Secret(SSH.to_vec())).await;
    let token = Token::new(TOKEN);
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    let local = local_with(root.path(), &server, "cred-1", NOW + 100).await;
    let source = CredentialSource::new(
        policy(VaultMode::Combined, ExpirationScope::AffectedOperations),
        Some(local),
        Some(external(&fake, &token, "org-a")),
    )
    .unwrap();
    let time = &at(trusted_now());

    // The external vault answers: it wins, even though a local copy exists.
    let resolved = source.resolve("cred-1", time).await.unwrap();
    assert_eq!(
        (resolved.origin, resolved.material.field("password")),
        (CredentialOrigin::External, Some(SENTINEL))
    );
    // Unreachable (5xx): the local copy is used.
    fake.set(Behavior::Raw(http(
        "503 Service Unavailable",
        "application/json",
        b"{}",
    )));
    let resolved = source.resolve("cred-1", time).await.unwrap();
    assert_eq!(
        (resolved.origin, resolved.material.field("password")),
        (CredentialOrigin::Local, Some("local-copy"))
    );
    // An answer from the vault is authoritative: revoked/denied/missing/broken never falls back.
    for (raw, expected) in [
        (
            http("403 Forbidden", "application/json", b"{}"),
            CredentialUnavailable::ExternalDenied,
        ),
        (
            http("404 Not Found", "application/json", b"{}"),
            CredentialUnavailable::NotFound,
        ),
        (
            http("200 OK", "application/json", b"{\"data\":{}}"),
            CredentialUnavailable::ExternalInvalid,
        ),
    ] {
        fake.set(Behavior::Raw(raw));
        assert_eq!(source.resolve("cred-1", time).await.err(), Some(expected));
    }
    // The fallback copy obeys the same expiry and time rules: expired or unproven is refused.
    fake.set(Behavior::Raw(http(
        "503 Service Unavailable",
        "application/json",
        b"{}",
    )));
    assert_eq!(
        source
            .resolve("cred-1", &at(trusted(NOW + 500, NOW + 500)))
            .await
            .err(),
        Some(CredentialUnavailable::Expired)
    );
    assert_eq!(
        source.resolve("cred-1", &no_time()).await.err(),
        Some(CredentialUnavailable::TimeUnproven)
    );
}

#[tokio::test]
async fn an_external_secret_with_its_own_expiry_is_never_used_after_it() {
    let mut fields = SSH.to_vec();
    fields.push(("expires_at", "1800000100"));
    let fake = FakeVault::start(Behavior::Secret(fields)).await;
    let token = Token::new(TOKEN);
    let source = CredentialSource::new(
        policy(VaultMode::ExternalOnly, ExpirationScope::AffectedOperations),
        None,
        Some(external(&fake, &token, "org-a")),
    )
    .unwrap();
    assert!(
        source
            .resolve("cred-1", &at(trusted(NOW + 50, NOW + 50)))
            .await
            .is_ok()
    );
    assert_eq!(
        source
            .resolve("cred-1", &at(trusted(NOW + 100, NOW + 100)))
            .await
            .err(),
        Some(CredentialUnavailable::Expired)
    );
    assert_eq!(
        source.resolve("cred-1", &no_time()).await.err(),
        Some(CredentialUnavailable::TimeUnproven)
    );
}

#[tokio::test]
async fn organizations_a_and_b_never_see_each_others_credentials() {
    let fake = FakeVault::start(Behavior::Secret(SSH.to_vec())).await;
    let token = Token::new(TOKEN);
    let root = tempfile::tempdir().unwrap();
    let server = TestServer::new(1);
    // A is local-only with its own copy; B is external-only. Same profile id in both.
    let local_a = local_with(root.path(), &server, "cred-1", NOW + 86_400).await;
    let a = CredentialSource::new(
        policy(VaultMode::LocalOnly, ExpirationScope::AffectedOperations),
        Some(local_a),
        None,
    )
    .unwrap();
    let b = CredentialSource::new(
        policy(VaultMode::ExternalOnly, ExpirationScope::AffectedOperations),
        None,
        Some(external(&fake, &token, "org-b")),
    )
    .unwrap();
    let time = &at(trusted_now());
    assert_eq!(
        a.resolve("cred-1", time)
            .await
            .unwrap()
            .material
            .field("password"),
        Some("local-copy")
    );
    assert_eq!(
        b.resolve("cred-1", time)
            .await
            .unwrap()
            .material
            .field("password"),
        Some(SENTINEL)
    );
    assert!(
        fake.requests()
            .iter()
            .all(|request| request.line.contains("/org-b/"))
    );
    // B has no local copy at all, and A asked nothing of the external vault.
    assert_eq!(b.local().map(|_| ()), None);
}
