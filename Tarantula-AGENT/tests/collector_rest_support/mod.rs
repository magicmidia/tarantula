//! Apoio dos testes do transporte REST (03-T7): PKI descartavel via `openssl` (como os testes do
//! `enroll`) e um servidor HTTPS de teste em loopback com respostas roteirizadas. Nada de rede
//! externa; os certificados valem 2 dias e as chaves ficam num diretorio temporario.
#![allow(dead_code)]

use std::{
    net::SocketAddr,
    path::Path,
    process::Command,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tarantula_agent::{
    collector::{
        Credentials,
        rest::{RestAuth, RestClient, RestConfig, TlsTrust},
    },
    log::Logger,
    trusted_time::{TimeEvidence, TrustedTime, TrustedTimeGuard},
    vault::{GuardedTime, TimeSource},
};
use tarantula_device_model::{Published, compile, sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use zeroize::Zeroizing;

pub const TOKEN: &str = "tok-S3cr3t-Alpha-REST-9f2c";
pub const PASSWORD: &str = "pw-S3cr3t-Beta-REST-77aa";
pub const USER: &str = "restadmin";
pub const PREFIX: &str = "/api/v2/monitor";
pub const STATUS_PATH: &str = "/api/v2/monitor/system/status";

fn openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("OpenSSL must be installed for the disposable PKI");
    assert!(
        out.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

const EC: [&str; 4] = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"];

/// Certificado do servidor (cadeia, chave) e o DER da folha.
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key_pem: Vec<u8>,
    pub der: Vec<u8>,
}

impl Identity {
    pub fn fingerprint(&self) -> [u8; 32] {
        sha256(&self.der)
    }

    fn load(dir: &Path, stem: &str) -> Self {
        let pem = std::fs::read(dir.join(format!("{stem}.crt"))).unwrap();
        let chain = CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        Self {
            der: chain[0].as_ref().to_vec(),
            chain,
            key_pem: std::fs::read(dir.join(format!("{stem}.key"))).unwrap(),
        }
    }
}

pub struct Pki {
    _dir: tempfile::TempDir,
    /// CA que assinou `signed` (SAN: IP 127.0.0.1 e DNS device.test).
    pub ca_pem: Vec<u8>,
    pub signed: Identity,
    /// CA sem relacao e uma folha dela (mesmos SAN).
    pub other_ca_pem: Vec<u8>,
    pub other_signed: Identity,
    /// Dois certificados autoassinados distintos (o segundo faz o papel do atacante).
    pub self_signed: Identity,
    pub impostor: Identity,
}

fn self_signed(dir: &Path, stem: &str) {
    let key = format!("{stem}.key");
    let crt = format!("{stem}.crt");
    let mut args = vec!["req", "-x509"];
    args.extend(EC);
    args.extend([
        "-nodes",
        "-keyout",
        &key,
        "-out",
        &crt,
        "-subj",
        "/CN=device",
        "-days",
        "2",
        "-addext",
        "subjectAltName=IP:127.0.0.1",
        "-addext",
        "basicConstraints=CA:FALSE",
    ]);
    openssl(dir, &args);
}

fn ca(dir: &Path, stem: &str) {
    let key = format!("{stem}.key");
    let crt = format!("{stem}.crt");
    let subject = format!("/CN={stem}");
    let mut args = vec!["req", "-x509"];
    args.extend(EC);
    args.extend([
        "-nodes",
        "-keyout",
        &key,
        "-out",
        &crt,
        "-subj",
        &subject,
        "-days",
        "2",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign",
    ]);
    openssl(dir, &args);
}

fn leaf(dir: &Path, ca_stem: &str, stem: &str) {
    let key = format!("{stem}.key");
    let csr = format!("{stem}.csr");
    let crt = format!("{stem}.crt");
    let mut args = vec!["req"];
    args.extend(EC);
    args.extend([
        "-nodes",
        "-keyout",
        &key,
        "-out",
        &csr,
        "-subj",
        "/CN=device",
    ]);
    openssl(dir, &args);
    std::fs::write(
        dir.join(format!("{stem}.ext")),
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:device.test\n",
    )
    .unwrap();
    openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            &format!("{ca_stem}.crt"),
            "-CAkey",
            &format!("{ca_stem}.key"),
            "-CAcreateserial",
            "-out",
            &crt,
            "-days",
            "2",
            "-extfile",
            &format!("{stem}.ext"),
        ],
    );
}

/// PKI descartavel, gerada uma vez por binario de teste.
pub fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        ca(dir, "ca");
        leaf(dir, "ca", "signed");
        ca(dir, "other-ca");
        leaf(dir, "other-ca", "other-signed");
        self_signed(dir, "self");
        self_signed(dir, "impostor");
        Pki {
            ca_pem: std::fs::read(dir.join("ca.crt")).unwrap(),
            signed: Identity::load(dir, "signed"),
            other_ca_pem: std::fs::read(dir.join("other-ca.crt")).unwrap(),
            other_signed: Identity::load(dir, "other-signed"),
            self_signed: Identity::load(dir, "self"),
            impostor: Identity::load(dir, "impostor"),
            _dir: tmp,
        }
    })
}

// ---- Servidor HTTPS de teste ------------------------------------------------------------------

/// O que o servidor faz depois de ler o pedido.
pub enum Piece {
    Bytes(Vec<u8>),
    Sleep(Duration),
    /// O mesmo bloco `n` vezes (para respostas enormes).
    Repeat(Vec<u8>, usize),
    /// Fecha a conexao SEM `close_notify`.
    Abort,
}

#[derive(Debug, Clone)]
pub struct Req {
    pub line: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub head: String,
}

impl Req {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub struct Server {
    pub addr: SocketAddr,
    /// Conexoes TCP aceitas (inclusive as que falham no handshake).
    pub connections: Arc<AtomicUsize>,
    /// Pedidos HTTP que chegaram a ser lidos (handshake concluido).
    pub requests: Arc<Mutex<Vec<Req>>>,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Server {
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> Vec<Req> {
        self.requests.lock().unwrap().clone()
    }

    pub async fn start(
        identity: &Identity,
        handler: impl Fn(&Req) -> Vec<Piece> + Send + Sync + 'static,
    ) -> Self {
        Self::start_with(identity, false, handler).await
    }

    pub async fn start_with(
        identity: &Identity,
        tls12_only: bool,
        handler: impl Fn(&Req) -> Vec<Piece> + Send + Sync + 'static,
    ) -> Self {
        let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
            &[&rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        };
        let key = PrivateKeyDer::from_pem_slice(&identity.key_pem).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(identity.chain.clone(), key)
        .unwrap();
        Self::start_config(config, handler).await
    }

    /// Atacante que REPETE o certificado publico de `cert_of` mas assina o handshake com a chave
    /// de `key_of` (nao tem a chave privada do equipamento).
    pub async fn start_forged(
        cert_of: &Identity,
        key_of: &Identity,
        tls12_only: bool,
        handler: impl Fn(&Req) -> Vec<Piece> + Send + Sync + 'static,
    ) -> Self {
        let key = PrivateKeyDer::from_pem_slice(&key_of.key_pem).unwrap();
        let signing = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
        let certified = Arc::new(rustls::sign::CertifiedKey::new(
            cert_of.chain.clone(),
            signing,
        ));
        let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
            &[&rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        };
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Forged(certified)));
        Self::start_config(config, handler).await
    }

    async fn start_config(
        mut config: rustls::ServerConfig,
        handler: impl Fn(&Req) -> Vec<Piece> + Send + Sync + 'static,
    ) -> Self {
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);
        let (counter, log) = (Arc::clone(&connections), Arc::clone(&requests));
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let (acceptor, handler, log) =
                    (acceptor.clone(), Arc::clone(&handler), Arc::clone(&log));
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut tmp = [0_u8; 4096];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                        if buf.len() > 65536 {
                            return;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let mut lines = head.split("\r\n");
                    let line = lines.next().unwrap_or("").to_owned();
                    let path = line.split(' ').nth(1).unwrap_or("").to_owned();
                    let headers = lines
                        .filter_map(|l| l.split_once(':'))
                        .map(|(n, v)| (n.to_owned(), v.trim().to_owned()))
                        .collect();
                    let request = Req {
                        line,
                        path,
                        headers,
                        head,
                    };
                    log.lock().unwrap().push(request.clone());
                    for piece in handler(&request) {
                        match piece {
                            Piece::Bytes(bytes) => {
                                if tls.write_all(&bytes).await.is_err() {
                                    return;
                                }
                            }
                            Piece::Sleep(wait) => tokio::time::sleep(wait).await,
                            Piece::Repeat(block, times) => {
                                for _ in 0..times {
                                    if tls.write_all(&block).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            Piece::Abort => return,
                        }
                    }
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        Self {
            addr,
            connections,
            requests,
            task,
        }
    }
}

#[derive(Debug)]
struct Forged(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for Forged {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Resposta com `Content-Length` automatico.
pub fn http(status_line: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status_line}\r\n").into_bytes();
    for (name, value) in headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    out.extend_from_slice(body);
    out
}

pub fn json(body: &str) -> Vec<Piece> {
    vec![Piece::Bytes(http(
        "200 OK",
        &[("Content-Type", "application/json")],
        body.as_bytes(),
    ))]
}

pub fn raw(bytes: &[u8]) -> Vec<Piece> {
    vec![Piece::Bytes(bytes.to_vec())]
}

// ---- Clientes e modelos -----------------------------------------------------------------------

pub fn credentials() -> Credentials {
    Credentials {
        username: Some(Zeroizing::new(USER.to_owned())),
        password: Some(Zeroizing::new(PASSWORD.to_owned())),
        enable_secret: None,
    }
}

pub fn token_credentials() -> Credentials {
    Credentials {
        username: None,
        password: Some(Zeroizing::new(TOKEN.to_owned())),
        enable_secret: None,
    }
}

/// Tempo confiavel de teste (o do sistema deslocado de `offset_secs`), pelo mesmo `TrustedTimeGuard`
/// do AGENT: a amostra e autenticada, do mesmo boot e recem-colhida a cada `now()`.
pub fn trusted_clock(offset_secs: i64) -> Arc<dyn TimeSource + Send> {
    let guard = TrustedTimeGuard::new("rest-test-boot").unwrap();
    Arc::new(GuardedTime::new(guard, move || {
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
            + offset_secs * 1000;
        TimeEvidence::authenticated_sample(now, now, "rest-test-boot", Instant::now())
    }))
}

/// Sem tempo confiavel (relogio nao comprovado, DEC-036).
pub fn untrusted_clock() -> Arc<dyn TimeSource + Send> {
    Arc::new(|| -> Option<TrustedTime> { None })
}

/// Configuracao de teste: alvo `addr`, nome `127.0.0.1`, prazos curtos, tempo confiavel (so o modo
/// CA o usa).
pub fn config(addr: SocketAddr, trust: TlsTrust) -> RestConfig {
    let mut config = RestConfig::new(addr, "127.0.0.1", trust);
    config.time = Some(trusted_clock(0));
    config.connect_timeout = Duration::from_secs(5);
    config.read_timeout = Duration::from_secs(5);
    config
}

pub fn pin(identity: &Identity) -> TlsTrust {
    TlsTrust::fingerprint(identity.fingerprint())
}

pub fn client(config: RestConfig, credentials: &Credentials) -> RestClient {
    RestClient::new(config, &[PREFIX.to_owned()], credentials, &Logger::stderr())
        .expect("cliente REST de teste")
}

/// Cliente com Bearer fixando a impressao digital de `identity`, contra `server`.
pub fn bearer_client(server: &Server, identity: &Identity) -> RestClient {
    let mut config = config(server.addr, pin(identity));
    config.auth = RestAuth::Bearer;
    client(config, &token_credentials())
}

pub const TOTAL: Duration = Duration::from_secs(10);
pub const MIB: usize = 1024 * 1024;

pub fn publish(model: &serde_json::Value) -> Published {
    let bytes = serde_json::to_vec(model).expect("json");
    compile(&bytes, &|_| None).unwrap_or_else(|error| panic!("modelo de teste invalido: {error}"))
}
