//! Cofre externo falso (Vault/OpenBao KV v2) sobre TLS de verdade, para os testes do cliente e do E2E.
#![allow(dead_code)]

use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tarantula_agent::{
    spool::OrganizationId,
    vault_external::{ExternalVault, ExternalVaultConfig},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

use super::SENTINEL;
use crate::common;

pub const TOKEN: &str = "hvs.TOKEN-SENTINEL-9x";

#[derive(Clone)]
pub enum Behavior {
    /// 200 com estes campos em `data.data`.
    Secret(Vec<(&'static str, &'static str)>),
    /// Bytes enviados como estao (cabecalho e corpo).
    Raw(Vec<u8>),
    /// Aceita a conexao TLS e nao responde.
    Hang,
}

#[derive(Debug, Clone)]
pub struct Recorded {
    pub line: String,
    pub token: Option<String>,
}

pub struct FakeVault {
    pub port: u16,
    behavior: Arc<Mutex<Behavior>>,
    requests: Arc<Mutex<Vec<Recorded>>>,
    pub ca_pem: Vec<u8>,
    task: tokio::task::JoinHandle<()>,
    _ca: common::TestCa,
}

impl Drop for FakeVault {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn http(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

pub fn kv_body(fields: &[(&str, &str)]) -> Vec<u8> {
    let data: serde_json::Map<String, serde_json::Value> = fields
        .iter()
        .map(|(key, value)| {
            (
                (*key).to_owned(),
                serde_json::Value::String((*value).to_owned()),
            )
        })
        .collect();
    serde_json::json!({
        "request_id": "11111111-2222-3333-4444-555555555555",
        "data": { "data": data, "metadata": { "version": 3, "destroyed": false } }
    })
    .to_string()
    .into_bytes()
}

impl FakeVault {
    pub async fn start(behavior: Behavior) -> Self {
        let ca = common::TestCa::new();
        let (certificate, key) = ca.server_identity();
        let certificates: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&certificate)
                .collect::<Result<_, _>>()
                .unwrap();
        let key = PrivateKeyDer::from_pem_slice(&key).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let behavior = Arc::new(Mutex::new(behavior));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (shared_behavior, shared_requests) = (behavior.clone(), requests.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let (behavior, requests) = (shared_behavior.clone(), shared_requests.clone());
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buffer = Vec::new();
                    let mut chunk = [0_u8; 2048];
                    while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                        }
                    }
                    let text = String::from_utf8_lossy(&buffer).into_owned();
                    let mut lines = text.split("\r\n");
                    let line = lines.next().unwrap_or_default().to_owned();
                    let token = lines
                        .filter_map(|header| header.split_once(": "))
                        .find(|(name, _)| name.eq_ignore_ascii_case("x-vault-token"))
                        .map(|(_, value)| value.to_owned());
                    requests.lock().unwrap().push(Recorded { line, token });
                    let behavior = behavior.lock().unwrap().clone();
                    match behavior {
                        Behavior::Secret(fields) => {
                            let _ = stream
                                .write_all(&http("200 OK", "application/json", &kv_body(&fields)))
                                .await;
                        }
                        Behavior::Raw(bytes) => {
                            let _ = stream.write_all(&bytes).await;
                        }
                        Behavior::Hang => {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            port,
            behavior,
            requests,
            ca_pem: ca.ca_pem(),
            task,
            _ca: ca,
        }
    }

    pub fn set(&self, behavior: Behavior) {
        *self.behavior.lock().unwrap() = behavior;
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().unwrap().clone()
    }
}

pub struct Token {
    _dir: tempfile::TempDir,
    pub path: PathBuf,
}

impl Token {
    pub fn new(value: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("agent.token");
        let token = Self { _dir: dir, path };
        token.write(value);
        token
    }

    pub fn write(&self, value: &str) {
        fs::write(&self.path, format!("{value}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
}

pub fn org(id: &str) -> OrganizationId {
    OrganizationId::new(id).unwrap()
}

pub fn config(fake: &FakeVault, token: &Token, timeout: Option<Duration>) -> ExternalVaultConfig {
    ExternalVaultConfig {
        host: "localhost".into(),
        port: fake.port,
        mount: "secret".into(),
        path_prefix: "tarantula".into(),
        token_file: token.path.clone(),
        ca_pem: fake.ca_pem.clone(),
        total_timeout: timeout,
    }
}

pub fn external(fake: &FakeVault, token: &Token, organization: &str) -> ExternalVault {
    ExternalVault::new(config(fake, token, None), &org(organization)).unwrap()
}

pub const SSH: [(&str, &str); 3] = [
    ("type", "ssh_password"),
    ("username", "external-admin"),
    ("password", SENTINEL),
];
