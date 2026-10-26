//! Transporte SSH contra servidores TCP que falham de proposito (03-T5): porta fechada, silencio,
//! queda no meio da negociacao e lixo no lugar do protocolo. Sem laboratorio; so loopback.

mod ssh_support;

use std::{
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};

use ssh_support::{ASSET, NOW, attempts, open_store};
use tarantula_agent::collector::{
    host_keys::{HostKeyCheck, HostKeyReject, SeenKey},
    ssh::{SshAuth, SshConfig, SshError, SshTransport},
};
use tokio::{io::AsyncWriteExt, net::TcpListener};
use zeroize::Zeroizing;

/// Se a negociacao chegasse a pedir a chave de host o teste falharia: nenhum destes servidores fala SSH.
struct MustNotBeAsked;

impl HostKeyCheck for MustNotBeAsked {
    fn check<'a>(
        &'a self,
        _seen: SeenKey,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostKeyReject>> + Send + 'a>> {
        Box::pin(async { panic!("a chave de host nao deveria ser consultada") })
    }
}

fn auth() -> SshAuth {
    SshAuth::Password {
        username: Zeroizing::new("tsim".to_owned()),
        password: Zeroizing::new("senha-de-teste-xyz".to_owned()),
    }
}

async fn run(config: SshConfig) -> Result<SshTransport, SshError> {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(dir.path()).await;
    let result = SshTransport::connect(
        &config,
        &auth(),
        Box::new(MustNotBeAsked),
        &attempts(&store, ASSET, 3, NOW),
    )
    .await;
    // Nada disto chegou a enviar credencial: o contador segue em zero.
    assert_eq!(attempts(&store, ASSET, 3, NOW).failures().await.unwrap(), 0);
    result
}

fn short(address: std::net::SocketAddr) -> SshConfig {
    let mut config = SshConfig::new(address);
    config.connect_timeout = Duration::from_millis(400);
    config.auth_timeout = Duration::from_millis(400);
    config
}

#[tokio::test]
async fn a_closed_port_is_refused_with_a_stable_code() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    // O Windows leva ate ~2 s para recusar uma porta de loopback fechada: prazo folgado aqui.
    let mut config = short(address);
    config.connect_timeout = Duration::from_secs(8);
    assert_eq!(
        run(config).await.err(),
        Some(SshError::Connect("connect_refused"))
    );
}

#[tokio::test]
async fn a_silent_server_times_out_inside_the_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let hold = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(socket);
    });
    let started = Instant::now();
    let result = run(short(address)).await;
    assert_eq!(result.err(), Some(SshError::Handshake("handshake_timeout")));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "prazo nao respeitado"
    );
    hold.abort();
}

#[tokio::test]
async fn a_server_that_drops_after_the_banner_fails_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.write_all(b"SSH-2.0-fake\r\n").await.unwrap();
        // fecha no meio da negociacao
    });
    let error = run(short(address)).await.err().expect("deve falhar");
    assert!(
        matches!(error, SshError::Handshake(_)),
        "{error:?} deveria ser falha de negociacao"
    );
}

#[tokio::test]
async fn garbage_instead_of_the_protocol_is_a_handshake_failure_without_echoing_it() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = socket
            .write_all(b"SEGREDO-DO-EQUIPAMENTO nao e SSH\r\n\x00\xff\x80lixo\r\n")
            .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let error = run(short(address)).await.err().expect("deve falhar");
    let shown = format!("{error:?} {error}");
    assert!(matches!(error, SshError::Handshake(_)), "{shown}");
    assert!(
        !shown.contains("SEGREDO") && !shown.contains("lixo"),
        "{shown}"
    );
}
