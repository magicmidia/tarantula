//! Apoio dos testes `enroll_*` (02-T10): PKI descartavel via `openssl`, servidor HTTPS
//! falso (hostil ou assinador), casa do AGENT (estado, segredo mestre, configuracao) e
//! execucao do binario real. Nada de rede externa: tudo em loopback.
#![allow(dead_code)]

use std::{
    fs,
    future::Future,
    io::Write,
    path::{Path, PathBuf},
    pin::Pin,
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tarantula_agent::{identity::IdentityStore, key_provider::MasterKeyProvider};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

pub const INSTANCE_HEX: &str = "00112233445566778899aabbccddeeff";
#[cfg(unix)]
const MASTER_BYTE: u8 = 0x5a;

pub fn instance() -> [u8; 16] {
    let mut id = [0_u8; 16];
    for (index, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&INSTANCE_HEX[index * 2..index * 2 + 2], 16).unwrap();
    }
    id
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn random_id() -> [u8; 16] {
    let mut id = [0_u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id).unwrap();
    if id == [0; 16] {
        id[0] = 1;
    }
    id
}

pub fn random_token() -> String {
    let mut entropy = [0_u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut entropy).unwrap();
    format!("TARENR_{}", hex(&entropy))
}

pub fn openssl(dir: &Path, args: &[&str]) {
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

pub fn pem_der(pem: &[u8]) -> Vec<u8> {
    x509_parser::pem::parse_x509_pem(pem).unwrap().1.contents
}

/// SPKI (ponto P-256) de um CSR em PEM.
pub fn csr_spki(csr_pem: &str) -> Vec<u8> {
    use x509_parser::{asn1_rs::FromDer, certification_request::X509CertificationRequest};
    let der = pem_der(csr_pem.as_bytes());
    let (_, request) = X509CertificationRequest::from_der(&der).unwrap();
    request
        .certification_request_info
        .subject_pki
        .subject_public_key
        .data
        .to_vec()
}

/// SPKI (ponto P-256) e `not_after` da PRIMEIRA folha de uma cadeia PEM.
pub fn leaf_spki_and_not_after(chain_pem: &[u8]) -> (Vec<u8>, i64) {
    let der = pem_der(chain_pem);
    let (_, certificate) = x509_parser::parse_x509_certificate(&der).unwrap();
    (
        certificate.public_key().subject_public_key.data.to_vec(),
        certificate.validity().not_after.timestamp(),
    )
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

// ---- PKI --------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub enum LeafKind {
    /// Folha de AGENT correta.
    Client,
    NoEku,
    ServerOnly,
    /// Folha com `CA:TRUE`.
    Ca,
    /// `keyUsage` sem `digitalSignature`.
    NoDigitalSignature,
}

/// Raiz -> intermediaria (CA, pathlen 0, clientAuth), como a hierarquia gerenciada.
pub struct Hierarchy {
    pub dir: tempfile::TempDir,
}

fn sign(dir: &Path, signer: &str, stem: &str, extensions: &str) {
    sign_with(dir, signer, stem, extensions, &[]);
}

/// `extra`: argumentos adicionais do `openssl x509` (ex.: `-subj`).
fn sign_with(dir: &Path, signer: &str, stem: &str, extensions: &str, extra: &[&str]) {
    fs::write(dir.join(format!("{stem}.ext")), extensions).unwrap();
    let mut arguments = vec![
        "x509".to_owned(),
        "-req".to_owned(),
        "-sha256".to_owned(),
        "-in".to_owned(),
        format!("{stem}.csr"),
        "-CA".to_owned(),
        format!("{signer}.pem"),
        "-CAkey".to_owned(),
        format!("{signer}.key"),
        "-CAcreateserial".to_owned(),
        "-out".to_owned(),
        format!("{stem}.pem"),
        "-days".to_owned(),
        "2".to_owned(),
        "-extfile".to_owned(),
        format!("{stem}.ext"),
    ];
    arguments.extend(extra.iter().map(|argument| (*argument).to_owned()));
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    openssl(dir, &arguments);
}

/// UUID textual (8-4-4-4-12), como no assunto/SAN que o SERVER emite.
pub fn agent_uuid(id: &[u8; 16]) -> String {
    let hex = hex(id);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn key_and_csr(dir: &Path, stem: &str, subject: &str) {
    openssl(
        dir,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &format!("{stem}.key"),
            "-out",
            &format!("{stem}.csr"),
            "-subj",
            subject,
        ],
    );
}

const CA_EXT: &str = "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\nextendedKeyUsage=clientAuth\n";

impl Hierarchy {
    pub fn new(name: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        openssl(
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
                "root.key",
                "-out",
                "root.pem",
                "-subj",
                &format!("/CN={name}-root"),
                "-days",
                "2",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign",
            ],
        );
        key_and_csr(dir.path(), "inter", &format!("/CN={name}-inter"));
        sign(dir.path(), "root", "inter", CA_EXT);
        Self { dir }
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.dir.path().join(name)).unwrap()
    }

    pub fn root_pem(&self) -> Vec<u8> {
        self.read("root.pem")
    }

    pub fn root_der(&self) -> Vec<u8> {
        pem_der(&self.root_pem())
    }

    pub fn inter_pem(&self) -> Vec<u8> {
        self.read("inter.pem")
    }

    /// Chave privada da intermediaria (PKCS#8 DER), para os testes que montam certificados a mao.
    pub fn inter_pkcs8(&self) -> Vec<u8> {
        pem_der(&self.read("inter.key"))
    }

    /// Intermediaria extra assinada pela intermediaria (viola `pathlen:0` desta).
    pub fn add_sub_intermediate(&self) -> Vec<u8> {
        key_and_csr(self.dir.path(), "sub", "/CN=sub");
        sign(
            self.dir.path(),
            "inter",
            "sub",
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nextendedKeyUsage=clientAuth\n",
        );
        self.read("sub.pem")
    }

    /// Assina com a chave da intermediaria mas sob OUTRO nome de emissor (`alias`): a assinatura
    /// confere contra a intermediaria real; so o encadeamento por nome denuncia.
    pub fn issue_under_alias(&self, csr_pem: &str, stem: &str) -> Vec<u8> {
        openssl(
            self.dir.path(),
            &[
                "req",
                "-x509",
                "-new",
                "-key",
                "inter.key",
                "-out",
                "alias.pem",
                "-subj",
                "/CN=alias-issuer",
                "-days",
                "2",
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext",
                "keyUsage=critical,keyCertSign",
            ],
        );
        fs::copy(
            self.dir.path().join("inter.key"),
            self.dir.path().join("alias.key"),
        )
        .unwrap();
        self.issue_with("alias", csr_pem, stem, LeafKind::Client)
    }

    /// Certificado com chave guardada (`{stem}.key`) para assinar outros, emitido pela intermediaria.
    pub fn add_signer(&self, stem: &str, kind: LeafKind) -> Vec<u8> {
        key_and_csr(self.dir.path(), stem, &format!("/CN={stem}"));
        sign(self.dir.path(), "inter", stem, Self::leaf_extensions(kind));
        self.read(&format!("{stem}.pem"))
    }

    fn leaf_extensions(kind: LeafKind) -> &'static str {
        match kind {
            LeafKind::Client => {
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n"
            }
            LeafKind::NoEku => {
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            }
            LeafKind::ServerOnly => {
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
            }
            LeafKind::Ca => {
                "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nextendedKeyUsage=clientAuth\n"
            }
            LeafKind::NoDigitalSignature => {
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyEncipherment\nextendedKeyUsage=clientAuth\n"
            }
        }
    }

    /// Folha com assunto e SAN definidos (`subject` no formato `/CN=...`, `san` como `URI:...`),
    /// como o SERVER emite; `None` mantem o assunto do CSR e nao poe SAN.
    pub fn issue_named(
        &self,
        csr_pem: &str,
        stem: &str,
        kind: LeafKind,
        subject: Option<&str>,
        san: Option<&str>,
    ) -> Vec<u8> {
        fs::write(self.dir.path().join(format!("{stem}.csr")), csr_pem).unwrap();
        let mut extensions = Self::leaf_extensions(kind).to_owned();
        if let Some(san) = san {
            extensions.push_str(&format!("subjectAltName={san}\n"));
        }
        let extra: Vec<&str> = subject.map(|name| vec!["-subj", name]).unwrap_or_default();
        sign_with(self.dir.path(), "inter", stem, &extensions, &extra);
        self.read(&format!("{stem}.pem"))
    }

    /// Folha correta de AGENT: `CN=agent:<uuid>` e `URI:urn:tarantula:agent:<uuid>`.
    pub fn issue_for_agent(
        &self,
        csr_pem: &str,
        stem: &str,
        kind: LeafKind,
        id: &[u8; 16],
    ) -> Vec<u8> {
        let uuid = agent_uuid(id);
        self.issue_named(
            csr_pem,
            stem,
            kind,
            Some(&format!("/CN=agent:{uuid}")),
            Some(&format!("URI:urn:tarantula:agent:{uuid}")),
        )
    }

    /// Folha (PEM) para o CSR, assinada pela intermediaria (ou por `signer`).
    pub fn issue_with(&self, signer: &str, csr_pem: &str, stem: &str, kind: LeafKind) -> Vec<u8> {
        fs::write(self.dir.path().join(format!("{stem}.csr")), csr_pem).unwrap();
        sign(self.dir.path(), signer, stem, Self::leaf_extensions(kind));
        self.read(&format!("{stem}.pem"))
    }

    pub fn issue(&self, csr_pem: &str, stem: &str, kind: LeafKind) -> Vec<u8> {
        self.issue_with("inter", csr_pem, stem, kind)
    }

    /// folha + intermediaria, como a resposta do SERVER.
    pub fn chain(&self, leaf: &[u8]) -> Vec<u8> {
        [leaf, &self.inter_pem()].concat()
    }
}

/// CA do operador + certificado de servidor `localhost` (SAN DNS e IP).
pub struct ServerPki {
    pub dir: tempfile::TempDir,
}

impl ServerPki {
    pub fn new(name: &str) -> Self {
        Self::with_san(name, "DNS:localhost,IP:127.0.0.1")
    }

    /// Certificado de servidor valido sob a CA, mas com o SAN dado (ex.: so `IP:127.0.0.1`).
    pub fn with_san(name: &str, san: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        openssl(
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
                &format!("/CN={name}"),
                "-days",
                "2",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign",
            ],
        );
        key_and_csr(dir.path(), "server", "/CN=localhost");
        sign(
            dir.path(),
            "ca",
            "server",
            &format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName={san}\n"
            ),
        );
        Self { dir }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn ca_pem(&self) -> Vec<u8> {
        fs::read(self.path("ca.pem")).unwrap()
    }
}

// ---- casa do AGENT -----------------------------------------------------------------------------

pub struct Home {
    pub instance: [u8; 16],
    pub root: tempfile::TempDir,
    pub state: PathBuf,
    pub config: PathBuf,
    pub ca_file: PathBuf,
    #[cfg(unix)]
    credentials: PathBuf,
}

fn private_dir(path: &Path) {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path).unwrap();
}

impl Home {
    /// `anchor_pem`: conteudo de `server.root_certificate`.
    pub fn new(anchor_pem: &[u8]) -> Self {
        Self::with_instance(anchor_pem, instance())
    }

    pub fn with_instance(anchor_pem: &[u8], instance: [u8; 16]) -> Self {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        private_dir(&state);
        #[cfg(unix)]
        let credentials = {
            let directory = root.path().join("credentials");
            private_dir(&directory);
            let key = directory.join("tarantula-agent-master-key");
            fs::write(&key, [MASTER_BYTE; 32]).unwrap();
            fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o400)).unwrap();
            directory
        };
        #[cfg(windows)]
        tarantula_agent::identity::init_master_key(&state).unwrap();
        let ca_file = root.path().join("server-ca.pem");
        fs::write(&ca_file, anchor_pem).unwrap();
        Self {
            instance,
            config: root.path().join("agent.toml"),
            root,
            state,
            ca_file,
            #[cfg(unix)]
            credentials,
        }
    }

    /// Reescreve a configuracao; `enroll_port` ausente = sem `enroll_url`.
    pub fn write_config(&self, enroll_port: Option<u16>) {
        let enroll = enroll_port
            .map(|port| format!("enroll_url = \"https://127.0.0.1:{port}\"\n"))
            .unwrap_or_default();
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        fs::write(
            &self.config,
            format!(
                r#"
[agent]
instance_id = "{id}"
state_dir = '{state}'

[server]
uri = "https://127.0.0.1:{closed}"
name = "localhost"
root_certificate = '{ca}'
{enroll}
[sync]
interval_seconds = 1

[scheduler]
interval_seconds = 1

[time]
nts_ke_server = "127.0.0.1"
nts_ke_port = {closed}
source_uncertainty_ms = 50

[[organizations]]
id = "org-a"
binding_revision = 1
"#,
                id = hex(&self.instance),
                state = self.state.display(),
                ca = self.ca_file.display(),
            ),
        )
        .unwrap();
    }

    pub fn master(&self) -> MasterKeyProvider {
        #[cfg(unix)]
        {
            MasterKeyProvider::from_master_key(zeroize::Zeroizing::new([MASTER_BYTE; 32]))
        }
        #[cfg(windows)]
        {
            tarantula_agent::identity::load_master_key(&self.state).unwrap()
        }
    }

    pub fn identity_dir(&self) -> PathBuf {
        self.state.join("identity")
    }

    pub fn store(&self) -> IdentityStore {
        IdentityStore::open(&self.identity_dir(), self.instance, &self.master()).unwrap()
    }

    pub fn pending_exists(&self) -> bool {
        self.identity_dir().join("identity.pending").exists()
    }

    pub fn installed_exists(&self) -> bool {
        self.identity_dir().join("identity.installed").exists()
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tarantula-agent"));
        command.args(args);
        #[cfg(unix)]
        command.env("CREDENTIALS_DIRECTORY", &self.credentials);
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0000_0200);
        command
    }

    /// `enroll --config <cfg> <extra...>` com `stdin` opcional; espera o fim.
    pub fn enroll(&self, extra: &[&str], stdin: Option<&[u8]>) -> Output {
        self.enroll_with_env(extra, stdin, &[])
    }

    pub fn enroll_with_env(
        &self,
        extra: &[&str],
        stdin: Option<&[u8]>,
        env: &[(&str, &str)],
    ) -> Output {
        let mut command = self.command(&["enroll", "--config", self.config.to_str().unwrap()]);
        command.args(extra).envs(env.iter().copied());
        run_with_stdin(command, stdin)
    }

    /// Todo o texto que o processo escreveu mais todos os arquivos do estado, para varredura.
    pub fn state_files(&self) -> Vec<Vec<u8>> {
        let mut found = Vec::new();
        let mut pending = vec![self.state.clone()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path);
                } else if let Ok(bytes) = fs::read(&path) {
                    found.push(bytes);
                }
            }
        }
        found
    }
}

pub fn run_with_stdin(mut command: Command, stdin: Option<&[u8]>) -> Output {
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = command.spawn().expect("spawn tarantula-agent");
    if let Some(bytes) = stdin {
        let mut pipe = child.stdin.take().unwrap();
        // O processo pode sair antes de ler tudo (uso incorreto): ignora o pipe quebrado.
        let _ = pipe.write_all(bytes);
    }
    child.wait_with_output().expect("wait for tarantula-agent")
}

pub fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Nada de segredo em stdout/stderr: token, chave, PEM ou o segredo mestre.
pub fn assert_no_secrets(output: &Output, token: &str) {
    let all = text(output);
    assert!(!all.contains(token), "token leaked:\n{all}");
    assert!(!all.contains("TARENR_"), "token-like text leaked:\n{all}");
    assert!(!all.contains("PRIVATE KEY"), "{all}");
    assert!(!all.contains("BEGIN"), "{all}");
    for line in all.lines() {
        assert!(line.starts_with('{'), "every log line is JSON: {line}");
    }
}

/// O token nunca em claro em disco (estado) nem nos arquivos sob `dir`.
pub fn assert_not_on_disk(home: &Home, token: &str) {
    for file in home.state_files() {
        assert!(
            !file
                .windows(token.len())
                .any(|part| part == token.as_bytes()),
            "token found in the state directory"
        );
        assert!(
            !file
                .windows(b"PRIVATE KEY".len())
                .any(|part| part == b"PRIVATE KEY"),
            "clear private key found in the state directory"
        );
    }
}

/// Ultima linha JSON do evento `name` no texto (stderr do processo).
pub fn event(output: &Output, name: &str) -> Option<serde_json::Value> {
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .rfind(|record| record["event"] == name)
}

// ---- servidor HTTPS falso -------------------------------------------------------------------------

pub struct Captured {
    pub head: String,
    pub body: Vec<u8>,
}

impl Captured {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    pub fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    }
}

pub enum Reply {
    Bytes(Vec<u8>),
    /// Le o pedido e nunca responde.
    Hang,
    /// Le o pedido e fecha a conexao sem responder (resposta perdida).
    Drop,
    /// Envia `first`, espera e envia `rest` (bytes depois do corpo declarado).
    Delayed(Vec<u8>, Vec<u8>, Duration),
}

pub fn http_bytes(status: u16, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} X\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

pub fn http(status: u16, content_type: &str, body: &[u8]) -> Reply {
    Reply::Bytes(http_bytes(status, content_type, body))
}

pub fn json_reply(status: u16, value: &serde_json::Value) -> Reply {
    http(status, "application/json", value.to_string().as_bytes())
}

pub fn problem(status: u16, code: &str) -> Reply {
    http(
        status,
        "application/problem+json",
        serde_json::json!({"type":"about:blank","title":"t","status":status,"detail":"d","code":code})
            .to_string()
            .as_bytes(),
    )
}

pub type Handler =
    Arc<dyn Fn(Captured) -> Pin<Box<dyn Future<Output = Reply> + Send>> + Send + Sync>;

pub fn sync_handler(handler: impl Fn(&Captured) -> Reply + Send + Sync + 'static) -> Handler {
    Arc::new(move |captured| {
        let reply = handler(&captured);
        Box::pin(async move { reply })
    })
}

pub struct FakeServer {
    pub port: u16,
    pub connections: Arc<AtomicUsize>,
    pub requests: Arc<Mutex<Vec<Captured>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeServer {
    pub fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    pub fn last_request(&self) -> Captured {
        let requests = self.requests.lock().unwrap();
        let last = requests.last().expect("the server saw no request");
        Captured {
            head: last.head.clone(),
            body: last.body.clone(),
        }
    }

    /// Servidor HTTPS em loopback com o certificado de `pki`, sem certificado de cliente.
    pub async fn start(pki: &ServerPki, handler: Handler) -> Self {
        let chain = CertificateDer::pem_file_iter(pki.path("server.pem"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(pki.path("server.key")).unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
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
                    let Ok(mut stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Some(captured) = read_request(&mut stream).await else {
                        return;
                    };
                    log.lock().unwrap().push(Captured {
                        head: captured.head.clone(),
                        body: captured.body.clone(),
                    });
                    match handler(captured).await {
                        Reply::Bytes(bytes) => {
                            let _ = stream.write_all(&bytes).await;
                            let _ = stream.shutdown().await;
                        }
                        Reply::Delayed(first, rest, wait) => {
                            let _ = stream.write_all(&first).await;
                            let _ = stream.flush().await;
                            tokio::time::sleep(wait).await;
                            let _ = stream.write_all(&rest).await;
                            let _ = stream.shutdown().await;
                        }
                        Reply::Hang => tokio::time::sleep(Duration::from_secs(120)).await,
                        Reply::Drop => {}
                    }
                });
            }
        });
        Self {
            port,
            connections,
            requests,
            task,
        }
    }
}

async fn read_request<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Option<Captured> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(position) = buffer.windows(4).position(|part| part == b"\r\n\r\n") {
            break position + 4;
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buffer.len() < head_end + length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    Some(Captured {
        head,
        body: buffer[head_end..head_end + length].to_vec(),
    })
}

/// Identificador do AGENT no corpo do pedido (`agent_instance_id`, 32 hex).
pub fn agent_id(body: &serde_json::Value) -> [u8; 16] {
    let text = body["agent_instance_id"].as_str().unwrap();
    let mut id = [0_u8; 16];
    for (index, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap();
    }
    id
}

/// Resposta 200 do SERVER para o pedido `captured`: `kind` define a folha assinada pela
/// `hierarchy`. Devolve (JSON, folha PEM) para os testes adulterarem.
pub fn signed_response(
    hierarchy: &Hierarchy,
    captured: &Captured,
    kind: LeafKind,
    stem: &str,
) -> (serde_json::Value, Vec<u8>) {
    let body = captured.json();
    let leaf = hierarchy.issue_for_agent(
        body["csr_pem"].as_str().unwrap(),
        stem,
        kind,
        &agent_id(&body),
    );
    let chain = hierarchy.chain(&leaf);
    let (_, not_after) = leaf_spki_and_not_after(&chain);
    (
        serde_json::json!({
            "agent_instance_id": body["agent_instance_id"],
            "certificate_chain_pem": String::from_utf8(chain).unwrap(),
            "not_after_unix_seconds": not_after,
        }),
        leaf,
    )
}
