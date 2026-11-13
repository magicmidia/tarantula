//! Apoio dos testes de identidade e de processo do AGENT: PKI descartavel via
//! `openssl` do host (como os demais testes mTLS) e um SERVER gRPC sintetico.
#![allow(dead_code)]

use std::{
    fs,
    path::Path,
    pin::Pin,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
};

use tarantula_agent::protocol::{
    AgentFrame, DurableReceipt, ServerFrame, SessionAccepted, agent_frame,
    agent_session_server::{AgentSession, AgentSessionServer},
    server_frame,
};
use tokio::net::TcpListener;
use tokio_stream::{Stream, wrappers::TcpListenerStream};
use tonic::{
    Request, Response, Status,
    transport::{Certificate, Identity, Server, ServerTlsConfig},
};

/// Capacidade da plataforma ausente no host de teste (ex.: console para Ctrl+Break).
/// Com `TARANTULA_TEST_REQUIRE_PLATFORM=1` a ausencia FALHA o teste em vez de pular.
pub fn platform_unavailable(what: &str) {
    assert!(
        std::env::var("TARANTULA_TEST_REQUIRE_PLATFORM").as_deref() != Ok("1"),
        "TARANTULA_TEST_REQUIRE_PLATFORM=1 but the platform capability is missing: {what}"
    );
    eprintln!("skipped: {what}");
}

pub fn openssl(directory: &Path, arguments: &[&str]) -> bool {
    Command::new("openssl")
        .current_dir(directory)
        .args(arguments)
        .output()
        .expect("OpenSSL must be installed for the disposable AGENT tests")
        .status
        .success()
}

/// CA descartavel que assina CSRs como o SERVER faria (definindo EKU/SAN).
pub struct TestCa {
    pub dir: tempfile::TempDir,
}

impl TestCa {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        assert!(openssl(
            dir.path(),
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
                "-subj",
                "/CN=Identity-Test-CA",
                "-days",
                "1",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign",
            ],
        ));
        Self { dir }
    }

    pub fn ca_pem(&self) -> Vec<u8> {
        fs::read(self.dir.path().join("ca.pem")).unwrap()
    }

    /// Emite a cadeia (folha + CA) para o CSR; `is_ca` cria um certificado de CA indevido.
    pub fn issue(&self, csr_pem: &str, name: &str, is_ca: bool) -> Vec<u8> {
        let dir = self.dir.path();
        fs::write(dir.join(format!("{name}.csr")), csr_pem).unwrap();
        fs::write(
            dir.join(format!("{name}.ext")),
            if is_ca {
                "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n"
            } else {
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
            },
        )
        .unwrap();
        self.sign(name);
        let mut chain = fs::read(dir.join(format!("{name}.pem"))).unwrap();
        chain.extend_from_slice(&self.ca_pem());
        chain
    }

    fn sign(&self, name: &str) {
        assert!(openssl(
            self.dir.path(),
            &[
                "x509",
                "-req",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                &format!("{name}.pem"),
                "-days",
                "1",
                "-extfile",
                &format!("{name}.ext"),
            ],
        ));
    }

    /// Certificado e chave de servidor (SAN `localhost`) assinados por esta CA.
    pub fn server_identity(&self) -> (Vec<u8>, Vec<u8>) {
        let dir = self.dir.path();
        assert!(openssl(
            dir,
            &[
                "req",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                "server.key",
                "-out",
                "server.csr",
                "-subj",
                "/CN=localhost",
            ],
        ));
        fs::write(
            dir.join("server.ext"),
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n",
        )
        .unwrap();
        self.sign("server");
        (
            fs::read(dir.join("server.pem")).unwrap(),
            fs::read(dir.join("server.key")).unwrap(),
        )
    }

    /// `openssl req -verify` recalcula a assinatura do CSR (prova de posse).
    pub fn csr_proves_possession(&self, csr_pem: &str) -> bool {
        fs::write(self.dir.path().join("verify.csr"), csr_pem).unwrap();
        openssl(
            self.dir.path(),
            &["req", "-verify", "-noout", "-in", "verify.csr"],
        )
    }
}

pub const MODE_ACK: u8 = 0;
pub const MODE_HOLD: u8 = 1;

/// Estado observavel do SERVER sintetico.
pub struct ServerState {
    pub mode: AtomicU8,
    pub sessions: AtomicUsize,
    /// `(organizacao, event_id)` de cada evento recebido.
    pub events: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
    pub receipts: AtomicUsize,
    /// A versao menor que cada `Hello` recebido anunciou.
    pub hello_minors: Mutex<Vec<u32>>,
}

impl ServerState {
    pub fn new(mode: u8) -> Arc<Self> {
        Arc::new(Self {
            mode: AtomicU8::new(mode),
            sessions: AtomicUsize::new(0),
            events: Mutex::new(Vec::new()),
            receipts: AtomicUsize::new(0),
            hello_minors: Mutex::new(Vec::new()),
        })
    }
}

type FrameStream = Pin<Box<dyn Stream<Item = Result<ServerFrame, Status>> + Send>>;

struct SyntheticServer(Arc<ServerState>);

#[tonic::async_trait]
impl AgentSession for SyntheticServer {
    type StreamSessionStream = FrameStream;

    async fn stream_session(
        &self,
        request: Request<tonic::Streaming<AgentFrame>>,
    ) -> Result<Response<Self::StreamSessionStream>, Status> {
        let mut inbound = request.into_inner();
        let hello = inbound
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("hello"))?;
        let Some(agent_frame::Body::Hello(hello)) = hello.body else {
            return Err(Status::invalid_argument("hello first"));
        };
        let state = Arc::clone(&self.0);
        state
            .hello_minors
            .lock()
            .unwrap()
            .push(hello.protocol_minor);
        state.sessions.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tx.send(Ok(ServerFrame {
            body: Some(server_frame::Body::Accepted(SessionAccepted {
                protocol_major: 1,
                protocol_minor: 0,
                session_epoch: vec![1; 8],
                server_time_unix_seconds: 1_700_000_000,
                status_schedules: vec![],
                package_frames: 0,
            })),
        }))
        .await
        .map_err(|_| Status::unavailable("closed"))?;
        tokio::spawn(async move {
            while let Ok(Some(frame)) = inbound.message().await {
                let Some(agent_frame::Body::Event(event)) = frame.body else {
                    break;
                };
                state
                    .events
                    .lock()
                    .unwrap()
                    .push((event.organization_id.clone(), event.event_id.clone()));
                if state.mode.load(Ordering::SeqCst) == MODE_ACK {
                    let receipt = ServerFrame {
                        body: Some(server_frame::Body::Receipt(DurableReceipt {
                            organization_id: event.organization_id,
                            event_id: event.event_id,
                            payload_sha256: event.payload_sha256,
                            central_commit_id: vec![9; 16],
                            committed_at_unix_seconds: 1_700_000_001,
                        })),
                    };
                    if tx.send(Ok(receipt)).await.is_err() {
                        return;
                    }
                    state.receipts.fetch_add(1, Ordering::SeqCst);
                }
            }
            // Em MODE_HOLD o `tx` vive ate o cliente encerrar: sem recibo, sem erro.
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }
}

/// Sobe o SERVER sintetico com mTLS obrigatorio; devolve (porta, parada).
pub async fn start_server(
    ca: &TestCa,
    state: Arc<ServerState>,
) -> (u16, tokio::sync::oneshot::Sender<()>) {
    let (certificate, key) = ca.server_identity();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(certificate, key))
        .client_ca_root(Certificate::from_pem(ca.ca_pem()));
    tokio::spawn(async move {
        let _ = Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(AgentSessionServer::new(SyntheticServer(state)))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                let _ = stop_rx.await;
            })
            .await;
    });
    (port, stop_tx)
}
