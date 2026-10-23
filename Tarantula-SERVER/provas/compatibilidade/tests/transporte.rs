use std::{env, path::PathBuf, time::Duration};

use tarantula_t4_compatibility_probe::{ProbeConfig, ProbeError, start_probe};
use tokio::net::{TcpListener, TcpStream};
use tokio_stream::StreamExt;
use tonic::{
    Code, Status,
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity},
};

use tarantula_t4_compatibility_probe::proto::{ProbeAck, ProbeEnvelope, probe_client::ProbeClient};

#[derive(Debug)]
enum ExchangeError {
    Tls(tonic::transport::Error),
    Rpc(Status),
    MissingAck,
}

fn assert_tls_alert(result: Result<ProbeAck, ExchangeError>, expected_alert: &str) {
    match result {
        Err(ExchangeError::Rpc(status)) => {
            assert_eq!(
                status.code(),
                Code::Unknown,
                "TLS failure must surface as transport status"
            );
            assert!(
                format!("{status:?}").contains(expected_alert),
                "expected TLS alert {expected_alert}, got {status:?}"
            );
        }
        other => panic!("expected TLS alert {expected_alert}, got {other:?}"),
    }
}

fn cert_dir() -> PathBuf {
    PathBuf::from(
        env::var_os("TARANTULA_T4_CERT_DIR")
            .expect("TARANTULA_T4_CERT_DIR must point into ignored runtime"),
    )
}

fn config() -> ProbeConfig {
    let dir = cert_dir();
    ProbeConfig {
        http_addr: "127.0.0.1:0".parse().unwrap(),
        grpc_addr: "127.0.0.1:0".parse().unwrap(),
        ca_path: dir.join("ca.pem"),
        cert_path: dir.join("server.pem"),
        key_path: dir.join("server-key.pem"),
        allowed_organization: "org-alpha".into(),
        max_payload_bytes: 1024,
    }
}

async fn client(
    port: u16,
    leaf: &str,
    key: &str,
    ca: &str,
) -> Result<ProbeClient<Channel>, tonic::transport::Error> {
    let dir = cert_dir();
    let ca = std::fs::read(dir.join(ca)).unwrap();
    let identity = Identity::from_pem(
        std::fs::read(dir.join(leaf)).unwrap(),
        std::fs::read(dir.join(key)).unwrap(),
    );
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .identity(identity)
        .domain_name("localhost");
    Endpoint::from_shared(format!("https://127.0.0.1:{port}"))?
        .tls_config(tls)?
        .connect_timeout(Duration::from_secs(3))
        .connect()
        .await
        .map(ProbeClient::new)
}

async fn exchange(
    port: u16,
    leaf: &str,
    key: &str,
    ca: &str,
    organization: &str,
    request_id: &str,
    payload: Vec<u8>,
) -> Result<ProbeAck, ExchangeError> {
    let mut client = client(port, leaf, key, ca)
        .await
        .map_err(ExchangeError::Tls)?;
    let request = ProbeEnvelope {
        organization_id: organization.into(),
        request_id: request_id.into(),
        payload,
    };
    let mut response = client
        .exchange(tokio_stream::iter([request]))
        .await
        .map_err(ExchangeError::Rpc)?
        .into_inner();
    response
        .next()
        .await
        .ok_or(ExchangeError::MissingAck)?
        .map_err(ExchangeError::Rpc)
}

async fn post_echo(
    port: u16,
    organization: &str,
    request_id: &str,
    payload: &[u8],
) -> (u16, String) {
    let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let body = serde_json::json!({"organization_id": organization, "request_id": request_id, "payload": payload}).to_string();
    let request = format!(
        "POST /probe/echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    socket.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8(response).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body.to_string())
}

#[tokio::test]
async fn valid_mtls_roundtrip() {
    let server = start_probe(config()).await.unwrap();
    let grpc_port = server.grpc_addr().port();
    let http_port = server.http_addr().port();
    let ack = exchange(
        grpc_port,
        "client.pem",
        "client-key.pem",
        "ca.pem",
        "org-alpha",
        "req-valid",
        b"hello".to_vec(),
    )
    .await
    .unwrap();
    assert_eq!(ack.request_id, "req-valid");
    assert_eq!(
        ack.payload_hash,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    let (status, body) = post_echo(http_port, "org-alpha", "req-http", b"hello").await;
    assert_eq!(status, 200);
    let http_ack: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(http_ack["request_id"], "req-http");
    assert_eq!(http_ack["payload_hash"], ack.payload_hash);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn untrusted_client_is_rejected() {
    let server = start_probe(config()).await.unwrap();
    let result = exchange(
        server.grpc_addr().port(),
        "untrusted-client.pem",
        "untrusted-client-key.pem",
        "ca.pem",
        "org-alpha",
        "req-untrusted",
        b"x".to_vec(),
    )
    .await;
    assert_tls_alert(result, "UnknownCA");
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn wrong_ca_is_rejected() {
    let server = start_probe(config()).await.unwrap();
    let result = exchange(
        server.grpc_addr().port(),
        "client.pem",
        "client-key.pem",
        "untrusted-ca.pem",
        "org-alpha",
        "req-ca",
        b"x".to_vec(),
    )
    .await;
    match result {
        Err(ExchangeError::Tls(error)) => {
            let detail = format!("{error:?}");
            assert!(
                detail.contains("UnknownIssuer"),
                "expected unknown server CA, got {detail}"
            );
        }
        other => panic!("expected client-side TLS rejection, got {other:?}"),
    }
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn expired_certificate_is_rejected() {
    let server = start_probe(config()).await.unwrap();
    let result = exchange(
        server.grpc_addr().port(),
        "expired-client.pem",
        "expired-client-key.pem",
        "ca.pem",
        "org-alpha",
        "req-expired",
        b"x".to_vec(),
    )
    .await;
    assert_tls_alert(result, "CertificateExpired");
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn wrong_organization_is_rejected() {
    let server = start_probe(config()).await.unwrap();
    let result = exchange(
        server.grpc_addr().port(),
        "client.pem",
        "client-key.pem",
        "ca.pem",
        "org-beta",
        "req-org",
        b"x".to_vec(),
    )
    .await;
    assert!(
        matches!(result, Err(ExchangeError::Rpc(ref status)) if status.code() == Code::PermissionDenied),
        "wrong organization must be PermissionDenied: {result:?}"
    );
    let (status, _) = post_echo(server.http_addr().port(), "org-beta", "req-org-http", b"x").await;
    assert_eq!(status, 403);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn stream_reconnect_keeps_request_id() {
    let server = start_probe(config()).await.unwrap();
    let port = server.grpc_addr().port();
    let first = exchange(
        port,
        "client.pem",
        "client-key.pem",
        "ca.pem",
        "org-alpha",
        "req-reconnect",
        b"first".to_vec(),
    )
    .await
    .unwrap();
    let second = exchange(
        port,
        "client.pem",
        "client-key.pem",
        "ca.pem",
        "org-alpha",
        "req-reconnect",
        b"retry".to_vec(),
    )
    .await
    .unwrap();
    assert_eq!(first.request_id, "req-reconnect");
    assert_eq!(second.request_id, first.request_id);
    assert_ne!(first.payload_hash, second.payload_hash);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn oversized_payload_is_rejected() {
    let server = start_probe(config()).await.unwrap();
    let result = exchange(
        server.grpc_addr().port(),
        "client.pem",
        "client-key.pem",
        "ca.pem",
        "org-alpha",
        "req-large",
        vec![b'x'; 1025],
    )
    .await;
    assert!(
        matches!(result, Err(ExchangeError::Rpc(ref status)) if status.code() == Code::ResourceExhausted),
        "oversize must be ResourceExhausted: {result:?}"
    );
    let (status, _) = post_echo(
        server.http_addr().port(),
        "org-alpha",
        "req-large-http",
        &vec![b'x'; 1025],
    )
    .await;
    assert_eq!(status, 413);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn shutdown_releases_both_ports() {
    let server = start_probe(config()).await.unwrap();
    let http_addr = server.http_addr();
    let grpc_addr = server.grpc_addr();
    server.shutdown().await.unwrap();
    let http_rebind = TcpListener::bind(http_addr).await.unwrap();
    let grpc_rebind = TcpListener::bind(grpc_addr).await.unwrap();
    drop((http_rebind, grpc_rebind));
}

#[tokio::test]
async fn non_loopback_listeners_are_rejected() {
    let mut http_config = config();
    http_config.http_addr = "0.0.0.0:0".parse().unwrap();
    assert!(matches!(
        start_probe(http_config).await,
        Err(ProbeError::Configuration(
            "listeners must use loopback addresses"
        ))
    ));

    let mut grpc_config = config();
    grpc_config.grpc_addr = "0.0.0.0:0".parse().unwrap();
    assert!(matches!(
        start_probe(grpc_config).await,
        Err(ProbeError::Configuration(
            "listeners must use loopback addresses"
        ))
    ));
}
