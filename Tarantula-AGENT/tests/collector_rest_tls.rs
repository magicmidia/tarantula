//! 03-T7: fixacao de confianca TLS do cliente REST (CA e/ou impressao digital), contra um servidor
//! HTTPS de teste em loopback com certificados descartaveis. O que importa: certificado errado
//! NUNCA chega a receber o pedido (e, portanto, a credencial).

mod collector_rest_support;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use collector_rest_support::*;
use tarantula_agent::{
    collector::rest::{RestAuth, RestClient, RestError, TlsTrust},
    log::Logger,
    trusted_time::TrustedTime,
};
use tokio::net::TcpListener;

const OK: &str = r#"{"version":"v7"}"#;

async fn ok_server(identity: &Identity) -> Server {
    Server::start(identity, |_| json(OK)).await
}

async fn fetch(client: &RestClient) -> Result<Vec<u8>, RestError> {
    client.get(STATUS_PATH, MIB, TOTAL).await
}

#[tokio::test]
async fn the_pinned_ca_accepts_its_leaf_for_the_right_name_only() {
    let pki = pki();
    let server = ok_server(&pki.signed).await;
    let trust = || TlsTrust::ca_pem(&pki.ca_pem).unwrap();

    assert_eq!(
        fetch(&client(config(server.addr, trust()), &credentials())).await,
        Ok(OK.as_bytes().to_vec())
    );

    let mut by_dns = config(server.addr, trust());
    by_dns.tls_name = "device.test".to_owned();
    assert!(fetch(&client(by_dns, &credentials())).await.is_ok());

    let mut wrong_name = config(server.addr, trust());
    wrong_name.tls_name = "other.test".to_owned();
    assert_eq!(
        fetch(&client(wrong_name, &credentials())).await,
        Err(RestError::UntrustedCertificate("name_mismatch"))
    );
}

#[tokio::test]
async fn ca_mode_validates_the_certificate_against_the_trusted_time_and_fails_closed_without_it() {
    let pki = pki();
    let ca = || TlsTrust::ca_pem(&pki.ca_pem).unwrap();
    for tls12_only in [false, true] {
        let server = Server::start_with(&pki.signed, tls12_only, |_| json(OK)).await;
        let with_clock = |clock| {
            let mut config = config(server.addr, ca());
            config.auth = RestAuth::Bearer;
            config.time = clock;
            client(config, &token_credentials())
        };

        // tempo confiavel: funciona
        assert_eq!(
            fetch(&with_clock(Some(trusted_clock(0)))).await,
            Ok(OK.as_bytes().to_vec()),
            "tls12={tls12_only}"
        );
        let served = server.requests().len();

        // sem tempo confiavel (DEC-036): recusa ANTES de qualquer byte do pedido
        let error = fetch(&with_clock(Some(untrusted_clock()))).await;
        assert_eq!(error, Err(RestError::TimeUntrusted), "tls12={tls12_only}");
        assert_eq!(error.unwrap_err().to_string(), "rest_time_untrusted");
        assert_eq!(
            server.requests().len(),
            served,
            "o token foi enviado sem tempo confiavel"
        );

        // o instante da validacao e o confiavel, nao o do sistema: 10 dias a frente o certificado
        // (2 dias) esta vencido e 10 dias atras ainda nao vale
        for offset in [10 * 86_400, -10 * 86_400] {
            assert_eq!(
                fetch(&with_clock(Some(trusted_clock(offset)))).await,
                Err(RestError::UntrustedCertificate("expired_or_not_yet_valid")),
                "offset={offset} tls12={tls12_only}"
            );
        }
        assert_eq!(server.requests().len(), served);
    }
}

#[tokio::test]
async fn the_trusted_time_is_asked_again_at_every_request() {
    let pki = pki();
    let server = ok_server(&pki.signed).await;
    let trusted = Arc::new(AtomicBool::new(true));
    let (switch, inner) = (Arc::clone(&trusted), trusted_clock(0));
    let mut config = config(server.addr, TlsTrust::ca_pem(&pki.ca_pem).unwrap());
    config.time = Some(Arc::new(move || -> Option<TrustedTime> {
        switch.load(Ordering::SeqCst).then(|| inner.now()).flatten()
    }));
    let client = client(config, &credentials());
    assert!(fetch(&client).await.is_ok());
    // o relogio deixa de ser confiavel entre dois pedidos do MESMO cliente
    trusted.store(false, Ordering::SeqCst);
    assert_eq!(fetch(&client).await, Err(RestError::TimeUntrusted));
    trusted.store(true, Ordering::SeqCst);
    assert!(fetch(&client).await.is_ok());
}

#[tokio::test]
async fn fingerprint_mode_has_no_temporal_semantics_so_untrusted_time_does_not_matter() {
    let pki = pki();
    let server = ok_server(&pki.self_signed).await;
    for clock in [
        None,
        Some(untrusted_clock()),
        Some(trusted_clock(10 * 86_400)),
    ] {
        let mut config = config_for(&server, &pki.self_signed);
        config.time = clock;
        assert_eq!(
            fetch(&client(config, &credentials())).await,
            Ok(OK.as_bytes().to_vec())
        );
    }
}

#[test]
fn a_ca_without_a_time_source_builds_no_client_and_a_pin_alone_does_not_need_one() {
    let pki = pki();
    let prefixes = [PREFIX.to_owned()];
    let addr = "127.0.0.1:1".parse().unwrap();
    for trust in [
        TlsTrust::ca_pem(&pki.ca_pem).unwrap(),
        TlsTrust::ca_pem(&pki.ca_pem)
            .unwrap()
            .and_fingerprint(pki.signed.fingerprint()),
    ] {
        let mut config = config(addr, trust);
        config.time = None;
        assert_eq!(
            RestClient::new(config, &prefixes, &credentials(), &Logger::stderr()).err(),
            Some(RestError::InvalidConfig("time_source_required"))
        );
    }
    let mut config = config(addr, pin(&pki.self_signed));
    config.time = None;
    assert!(RestClient::new(config, &prefixes, &credentials(), &Logger::stderr()).is_ok());
}

#[tokio::test]
async fn a_certificate_from_another_ca_is_refused_before_any_request_is_sent() {
    let pki = pki();
    let server = ok_server(&pki.other_signed).await;
    let mut config = config(server.addr, TlsTrust::ca_pem(&pki.ca_pem).unwrap());
    config.auth = RestAuth::Bearer;
    let error = fetch(&client(config, &token_credentials())).await;
    assert_eq!(
        error,
        Err(RestError::UntrustedCertificate("unknown_issuer"))
    );
    assert_eq!(
        error.unwrap_err().to_string(),
        "rest_untrusted_certificate:unknown_issuer"
    );
    assert!(
        server.requests().is_empty(),
        "credencial enviada a um servidor nao confiavel"
    );
}

#[tokio::test]
async fn a_self_signed_certificate_is_accepted_only_by_its_exact_fingerprint() {
    let pki = pki();
    let server = ok_server(&pki.self_signed).await;
    assert_eq!(
        fetch(&bearer_client(&server, &pki.self_signed)).await,
        Ok(OK.as_bytes().to_vec())
    );

    // impressao digital errada (um bit)
    let mut wrong = pki.self_signed.fingerprint();
    wrong[0] ^= 1;
    let mut config = config(server.addr, TlsTrust::fingerprint(wrong));
    config.auth = RestAuth::Bearer;
    let error = fetch(&client(config, &token_credentials())).await;
    assert_eq!(error, Err(RestError::PinMismatch));
    assert_eq!(error.unwrap_err().to_string(), "rest_pin_mismatch");

    // o mesmo endereco com OUTRO certificado autoassinado (o atacante): a fixacao recusa e o
    // atacante nunca ve o pedido nem o token
    let attacker = ok_server(&pki.impostor).await;
    let mut config = config_for(&attacker, &pki.self_signed);
    config.auth = RestAuth::Bearer;
    assert_eq!(
        fetch(&client(config, &token_credentials())).await,
        Err(RestError::PinMismatch)
    );
    assert_eq!(attacker.connections(), 1);
    assert!(attacker.requests().is_empty(), "o token chegou ao impostor");
}

#[tokio::test]
async fn replaying_the_pinned_public_certificate_without_its_private_key_is_refused() {
    let pki = pki();
    for tls12_only in [false, true] {
        // o atacante tem o certificado (publico) do equipamento, nao a chave: assina com a dele
        let forged =
            Server::start_forged(&pki.self_signed, &pki.impostor, tls12_only, |_| json(OK)).await;
        let mut pinned = config_for(&forged, &pki.self_signed);
        pinned.auth = RestAuth::Bearer;
        let error = fetch(&client(pinned, &token_credentials()))
            .await
            .unwrap_err();
        assert_eq!(
            error,
            RestError::UntrustedCertificate("bad_signature"),
            "tls12={tls12_only}"
        );
        assert!(
            forged.requests().is_empty(),
            "o token chegou a quem nao tem a chave"
        );

        // o mesmo vale com a CA fixada (certificado da CA repetido, chave de outro)
        let forged =
            Server::start_forged(&pki.signed, &pki.other_signed, tls12_only, |_| json(OK)).await;
        let trust = TlsTrust::ca_pem(&pki.ca_pem).unwrap();
        assert_eq!(
            fetch(&client(config(forged.addr, trust), &credentials())).await,
            Err(RestError::UntrustedCertificate("bad_signature")),
            "tls12={tls12_only}"
        );
        assert!(forged.requests().is_empty());
    }
}

fn config_for(server: &Server, pinned: &Identity) -> tarantula_agent::collector::rest::RestConfig {
    config(server.addr, pin(pinned))
}

#[tokio::test]
async fn with_ca_and_fingerprint_both_must_hold() {
    let pki = pki();
    let server = ok_server(&pki.signed).await;
    let both = TlsTrust::ca_pem(&pki.ca_pem)
        .unwrap()
        .and_fingerprint(pki.signed.fingerprint());
    assert!(
        fetch(&client(config(server.addr, both), &credentials()))
            .await
            .is_ok()
    );
    let served = server.requests().len();

    // CA certa, impressao digital de outro certificado
    let wrong_pin = TlsTrust::ca_pem(&pki.ca_pem)
        .unwrap()
        .and_fingerprint(pki.self_signed.fingerprint());
    assert_eq!(
        fetch(&client(config(server.addr, wrong_pin), &credentials())).await,
        Err(RestError::PinMismatch)
    );

    // impressao digital certa, CA errada
    let wrong_ca = TlsTrust::ca_pem(&pki.other_ca_pem)
        .unwrap()
        .and_fingerprint(pki.signed.fingerprint());
    assert_eq!(
        fetch(&client(config(server.addr, wrong_ca), &credentials())).await,
        Err(RestError::UntrustedCertificate("unknown_issuer"))
    );
    assert_eq!(
        server.requests().len(),
        served,
        "pedido enviado apos falha de fixacao"
    );
}

#[tokio::test]
async fn a_tls12_only_server_works() {
    let pki = pki();
    let server = Server::start_with(&pki.signed, true, |_| json(OK)).await;
    let trust = TlsTrust::ca_pem(&pki.ca_pem).unwrap();
    assert!(
        fetch(&client(config(server.addr, trust), &credentials()))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_plaintext_server_is_a_tls_failure_and_a_closed_port_a_connect_failure() {
    let pki = pki();
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = plain.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            if let Ok((mut tcp, _)) = plain.accept().await {
                use tokio::io::AsyncWriteExt;
                let _ = tcp
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .await;
            }
        }
    });
    assert_eq!(
        fetch(&client(config(addr, pin(&pki.self_signed)), &credentials())).await,
        Err(RestError::Tls)
    );

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = closed.local_addr().unwrap();
    drop(closed);
    assert_eq!(
        fetch(&client(config(addr, pin(&pki.self_signed)), &credentials())).await,
        Err(RestError::Connect)
    );
}

#[tokio::test]
async fn a_server_that_never_finishes_the_handshake_hits_the_connect_timeout() {
    let pki = pki();
    let stall = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = stall.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = stall.accept().await {
            held.push(tcp); // aceita e cala
        }
    });
    let mut config = config(addr, pin(&pki.self_signed));
    config.connect_timeout = Duration::from_millis(300);
    let started = std::time::Instant::now();
    assert_eq!(
        fetch(&client(config, &credentials())).await,
        Err(RestError::ConnectTimeout)
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn nothing_is_built_without_a_trust_anchor_a_prefix_or_valid_inputs() {
    let pki = pki();
    assert!(TlsTrust::ca_pem(b"").is_err());
    assert!(TlsTrust::ca_pem(b"not a pem").is_err());
    assert!(TlsTrust::fingerprint_hex("zz").is_err());
    assert!(TlsTrust::fingerprint_hex(&"0".repeat(63)).is_err());
    assert!(TlsTrust::fingerprint_hex(&"a".repeat(64)).is_ok());

    let addr = "127.0.0.1:1".parse().unwrap();
    let make = |prefixes: &[&str], tls_name: &str| {
        let prefixes: Vec<String> = prefixes.iter().map(|p| (*p).to_owned()).collect();
        let mut cfg = config(addr, pin(&pki.self_signed));
        cfg.tls_name = tls_name.to_owned();
        RestClient::new(cfg, &prefixes, &credentials(), &Logger::stderr())
    };
    assert!(make(&[PREFIX], "127.0.0.1").is_ok());
    assert!(
        make(&[], "127.0.0.1").is_err(),
        "sem prefixo permitido nada e liberado"
    );
    for bad in ["api", "/a/../b", "/a//b", "/a?b", "/a\\b", "/a%2e", "/a b"] {
        assert!(make(&[bad], "127.0.0.1").is_err(), "{bad}");
    }
    assert!(make(&[PREFIX], "not a name!").is_err());
}
