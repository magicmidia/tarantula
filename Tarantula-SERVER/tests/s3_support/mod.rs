//! Servidor S3 FALSO para os testes do backend S3 (03-T18): HTTPS em loopback, numa porta que o sistema
//! escolhe, com certificados descartaveis feitos pelo `openssl` (um dia de vida) e um resolvedor roteirizado.
//! Nada aqui toca rede real. O servidor confere a assinatura SigV4 de CADA requisicao (com a funcao do
//! produto, mas sobre os bytes que chegaram: pega assinar uma coisa e enviar outra) e o SHA-256 do corpo
//! (`BadDigest`), e aceita falhas injetadas por metodo: status, corte no meio do corpo, resposta
//! truncada, silencio, redirecionamento e "200 mentiroso".
#![allow(dead_code)]

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    pin::Pin,
    process::Command,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime},
};

use ring::digest::{SHA256, digest};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tarantula_server::{
    artifact_s3::{SigningInput, amz_date, authorization},
    egress::Resolver,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    runtime::Runtime,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

pub const HOST: &str = "s3.test";
pub const BUCKET: &str = "tarantula-artifacts";
pub const VHOST: &str = "tarantula-artifacts.s3.test";
pub const ACCESS: &str = "AKIATESTACCESS00001";
pub const SECRET: &str = "s3cr3t/Plant3d+Secret=ForLeakChecks0123456789";
pub const REGION: &str = "sa-east-1";

// ---------------------------------------------------------------------------------------------
// Autoridade certificadora do teste
// ---------------------------------------------------------------------------------------------

pub struct Pki {
    _dir: tempfile::TempDir,
    pub root: Vec<u8>,
    trusted: (CertificateDer<'static>, Vec<u8>),
    rogue: (CertificateDer<'static>, Vec<u8>),
}

fn openssl(directory: &Path, arguments: &[&str]) {
    let result = Command::new("openssl")
        .current_dir(directory)
        .args(arguments)
        .output()
        .expect("OpenSSL must be installed to generate the disposable test certificates");
    assert!(
        result.status.success(),
        "disposable certificate generation failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn issue(directory: &Path, name: &str) -> (Vec<u8>, CertificateDer<'static>, Vec<u8>) {
    let (ca_key, ca_pem) = (format!("{name}-ca.key"), format!("{name}-ca.pem"));
    let (key, csr, pem, ext) = (
        format!("{name}.key"),
        format!("{name}.csr"),
        format!("{name}.pem"),
        format!("{name}.ext"),
    );
    let curve = [
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
    ];
    let mut ca = vec!["req", "-x509"];
    ca.extend(curve);
    ca.extend([
        "-keyout",
        &ca_key,
        "-out",
        &ca_pem,
        "-subj",
        "/CN=Tarantula-Disposable-S3-Test-CA",
        "-days",
        "1",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    openssl(directory, &ca);
    let mut request = vec!["req"];
    request.extend(curve);
    let subject = format!("/CN={HOST}");
    request.extend(["-keyout", &key, "-out", &csr, "-subj", &subject]);
    openssl(directory, &request);
    std::fs::write(
        directory.join(&ext),
        format!(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{HOST},DNS:{VHOST}\n"
        ),
    )
    .unwrap();
    openssl(
        directory,
        &[
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            &ca_pem,
            "-CAkey",
            &ca_key,
            "-CAcreateserial",
            "-out",
            &pem,
            "-days",
            "1",
            "-extfile",
            &ext,
        ],
    );
    let read = |file: &str| std::fs::read(directory.join(file)).unwrap();
    let root = CertificateDer::from_pem_slice(&read(&ca_pem)).unwrap();
    (
        root.as_ref().to_vec(),
        CertificateDer::from_pem_slice(&read(&pem)).unwrap(),
        read(&key),
    )
}

impl Pki {
    /// O PEM da CA que assinou o certificado do S3 falso (para `TARANTULA_ARTIFACT_S3_CA_FILE`).
    pub fn trusted_root_pem(&self) -> std::path::PathBuf {
        self._dir.path().join("trusted-ca.pem")
    }

    /// O PEM de OUTRA CA, que nao assinou nada do S3 falso confiavel.
    pub fn rogue_root_pem(&self) -> std::path::PathBuf {
        self._dir.path().join("rogue-ca.pem")
    }
}

pub fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let (root, leaf, key) = issue(dir.path(), "trusted");
        let (_, rogue_leaf, rogue_key) = issue(dir.path(), "rogue");
        Pki {
            _dir: dir,
            root,
            trusted: (leaf, key),
            rogue: (rogue_leaf, rogue_key),
        }
    })
}

fn acceptor(rogue: bool) -> TlsAcceptor {
    let pki = pki();
    let (leaf, key) = if rogue { &pki.rogue } else { &pki.trusted };
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.clone()],
                PrivateKeyDer::from_pem_slice(key).unwrap(),
            )
            .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

// ---------------------------------------------------------------------------------------------
// Resolvedor roteirizado
// ---------------------------------------------------------------------------------------------

pub struct Names {
    map: Mutex<HashMap<String, Vec<IpAddr>>>,
    pub calls: Mutex<Vec<String>>,
}

impl Names {
    /// Os dois nomes do S3 falso apontam para o loopback.
    pub fn loopback() -> Arc<Self> {
        let names = Arc::new(Self {
            map: Mutex::default(),
            calls: Mutex::default(),
        });
        for name in [HOST, VHOST] {
            names.set(name, &["127.0.0.1"]);
        }
        names
    }

    pub fn set(&self, name: &str, ips: &[&str]) {
        self.map.lock().unwrap().insert(
            name.to_owned(),
            ips.iter().map(|ip| ip.parse().unwrap()).collect(),
        );
    }

    pub fn resolutions(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl Resolver for Names {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(host.to_owned());
            self.map
                .lock()
                .unwrap()
                .get(host)
                .cloned()
                .ok_or_else(|| io::Error::other("unknown name"))
        })
    }
}

// ---------------------------------------------------------------------------------------------
// O servidor
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub enum Fault {
    /// Responde este status sem processar (corpo `<Error>` curto).
    Status(u16),
    /// PUT: le metade do corpo e derruba a conexao (nada e guardado).
    CutPut,
    /// GET: declara o tamanho inteiro e envia so a metade.
    TruncateGet,
    /// Le a requisicao e nunca responde.
    Silent,
    /// GET com `Range`: ignora o cabecalho e devolve o objeto inteiro com 200.
    IgnoreRange,
    /// 307 para outro host.
    Redirect,
    /// PUT: responde 200 mas guarda so a metade.
    LiePut,
}

struct Rule {
    method: &'static str,
    fault: Fault,
    remaining: usize,
}

#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    /// Caminho e query exatamente como chegaram.
    pub target: String,
    pub host: String,
    /// Cabecalhos como chegaram (nomes em minusculas).
    pub head: String,
    pub body_len: usize,
    /// O objeto (`bucket/chave`) quando a requisicao enderecava um.
    pub object: Option<String>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    }
}

struct State {
    /// `bucket/chave` -> (bytes, quando)
    objects: HashMap<String, (Vec<u8>, SystemTime)>,
    seen: Vec<Seen>,
    rules: Vec<Rule>,
    list_page: usize,
    connections: usize,
    secret: String,
    /// Roda UMA vez, no proximo PUT ja autenticado e antes de guardar o objeto (simula algo que acontece
    /// no meio do envio, como a retencao removendo o artefato).
    on_put: Option<Arc<dyn Fn() + Send + Sync>>,
}

pub struct FakeS3 {
    pub port: u16,
    state: Arc<Mutex<State>>,
    runtime: Runtime,
    task: Option<JoinHandle<()>>,
}

impl Drop for FakeS3 {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl FakeS3 {
    pub fn start(rogue: bool) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let acceptor = acceptor(rogue);
        let listener = runtime
            .block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(State {
            objects: HashMap::new(),
            seen: Vec::new(),
            rules: Vec::new(),
            list_page: 1000,
            connections: 0,
            secret: SECRET.to_owned(),
            on_put: None,
        }));
        let task = runtime.spawn({
            let state = Arc::clone(&state);
            async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    state.lock().unwrap().connections += 1;
                    let (acceptor, state) = (acceptor.clone(), Arc::clone(&state));
                    tokio::spawn(async move {
                        if let Ok(tls) = acceptor.accept(tcp).await {
                            let _ = serve(tls, state).await;
                        }
                    });
                }
            }
        });
        Self {
            port,
            state,
            runtime,
            task: Some(task),
        }
    }

    pub fn endpoint(&self) -> String {
        format!("https://{HOST}:{}", self.port)
    }

    /// Derruba o servidor: a porta passa a recusar conexoes.
    pub fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        // Deixa a tarefa de aceite morrer e soltar o soquete.
        self.runtime
            .block_on(async { tokio::time::sleep(Duration::from_millis(50)).await });
    }

    /// As proximas `times` requisicoes do `method` sofrem a falha.
    pub fn inject(&self, method: &'static str, fault: Fault, times: usize) {
        self.state.lock().unwrap().rules.push(Rule {
            method,
            fault,
            remaining: times,
        });
    }

    /// O proximo PUT autenticado executa `hook` antes de ser guardado (uma vez so).
    pub fn on_put(&self, hook: impl Fn() + Send + Sync + 'static) {
        self.state.lock().unwrap().on_put = Some(Arc::new(hook));
    }

    pub fn clear_faults(&self) {
        self.state.lock().unwrap().rules.clear();
    }

    pub fn set_list_page(&self, page: usize) {
        self.state.lock().unwrap().list_page = page;
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.state.lock().unwrap().seen.clone()
    }

    pub fn seen_of(&self, method: &str) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|s| s.method == method)
            .collect()
    }

    pub fn connections(&self) -> usize {
        self.state.lock().unwrap().connections
    }

    pub fn object(&self, bucket: &str, key: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .unwrap()
            .objects
            .get(&format!("{bucket}/{key}"))
            .map(|(bytes, _)| bytes.clone())
    }

    pub fn keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.state.lock().unwrap().objects.keys().cloned().collect();
        keys.sort();
        keys
    }

    pub fn put_object(&self, bucket: &str, key: &str, bytes: Vec<u8>, at: SystemTime) {
        self.state
            .lock()
            .unwrap()
            .objects
            .insert(format!("{bucket}/{key}"), (bytes, at));
    }

    pub fn corrupt(&self, bucket: &str, key: &str, offset: usize) {
        let mut state = self.state.lock().unwrap();
        let (bytes, _) = state.objects.get_mut(&format!("{bucket}/{key}")).unwrap();
        bytes[offset] ^= 0x01;
    }

    pub fn remove_object(&self, bucket: &str, key: &str) {
        self.state
            .lock()
            .unwrap()
            .objects
            .remove(&format!("{bucket}/{key}"));
    }

    /// O segredo que o servidor espera (para provar que uma credencial errada recebe 403).
    pub fn set_secret(&self, secret: &str) {
        self.state.lock().unwrap().secret = secret.to_owned();
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        206 => "Partial Content",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn error_xml(code: &str) -> Vec<u8> {
    format!("<?xml version=\"1.0\"?><Error><Code>{code}</Code><Message>fake</Message></Error>")
        .into_bytes()
}

type Tls = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

async fn reply(
    tls: &mut Tls,
    status: u16,
    headers: &[(&str, String)],
    body: &[u8],
    send_body: bool,
    declared: Option<usize>,
) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        declared.unwrap_or(body.len())
    ));
    tls.write_all(head.as_bytes()).await?;
    if send_body {
        tls.write_all(body).await?;
    }
    tls.flush().await?;
    let _ = tls.shutdown().await;
    Ok(())
}

fn iso(at: SystemTime) -> String {
    let d = amz_date(at);
    format!(
        "{}-{}-{}T{}:{}:{}.000Z",
        &d[..4],
        &d[4..6],
        &d[6..8],
        &d[9..11],
        &d[11..13],
        &d[13..15]
    )
}

fn take_fault(state: &Mutex<State>, method: &str) -> Option<Fault> {
    let mut state = state.lock().unwrap();
    let rule = state
        .rules
        .iter_mut()
        .find(|rule| rule.method == method && rule.remaining > 0)?;
    rule.remaining -= 1;
    Some(rule.fault)
}

async fn serve(mut tls: Tls, state: Arc<Mutex<State>>) -> io::Result<()> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 8192];
    let end = loop {
        if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        if buffer.len() > 65_536 {
            return Ok(());
        }
        let n = tls.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
    let mut body = buffer[end + 4..].to_vec();
    let mut lines = head.lines();
    let mut request_line = lines.next().unwrap_or_default().split_whitespace();
    let (method, target) = (
        request_line.next().unwrap_or_default().to_owned(),
        request_line.next().unwrap_or_default().to_owned(),
    );
    let headers: HashMap<String, String> = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let host = headers.get("host").cloned().unwrap_or_default();
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    // Enderecamento: virtual-host (`bucket.s3.test`) ou path-style (`s3.test/bucket/...`).
    let host_name = host.split(':').next().unwrap_or_default();
    let (bucket, key) = if host_name == HOST {
        let rest = path.trim_start_matches('/');
        let (bucket, key) = rest.split_once('/').unwrap_or((rest, ""));
        (bucket.to_owned(), key.to_owned())
    } else {
        (
            host_name
                .strip_suffix(&format!(".{HOST}"))
                .unwrap_or_default()
                .to_owned(),
            path.trim_start_matches('/').to_owned(),
        )
    };
    let object = (!key.is_empty()).then(|| format!("{bucket}/{key}"));
    let fault = take_fault(&state, &method);

    if let (Some(Fault::CutPut), "PUT") = (fault, method.as_str()) {
        while body.len() < content_length / 2 {
            let n = tls.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        state.lock().unwrap().seen.push(Seen {
            method,
            target,
            host,
            head,
            body_len: body.len(),
            object,
        });
        return Ok(()); // a conexao cai no meio do corpo
    }
    while body.len() < content_length {
        let n = tls.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    state.lock().unwrap().seen.push(Seen {
        method: method.clone(),
        target: target.clone(),
        host: host.clone(),
        head: head.clone(),
        body_len: body.len(),
        object: object.clone(),
    });

    match fault {
        Some(Fault::Status(code)) => {
            return reply(&mut tls, code, &[], &error_xml("Injected"), true, None).await;
        }
        Some(Fault::Redirect) => {
            return reply(
                &mut tls,
                307,
                &[("Location", "https://evil.test/redirected".to_owned())],
                b"",
                true,
                None,
            )
            .await;
        }
        Some(Fault::Silent) => {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            return Ok(());
        }
        _ => {}
    }

    // Autenticacao: a assinatura e recalculada sobre o que CHEGOU.
    let secret = state.lock().unwrap().secret.clone();
    let Some(authorization_header) = headers.get("authorization") else {
        return reply(&mut tls, 403, &[], &error_xml("AccessDenied"), true, None).await;
    };
    let field = |name: &str| -> Option<&str> {
        authorization_header
            .split([',', ' '])
            .find_map(|part| part.strip_prefix(name))
    };
    let (credential, signed, signature) = (
        field("Credential=").unwrap_or_default(),
        field("SignedHeaders=").unwrap_or_default(),
        field("Signature=").unwrap_or_default(),
    );
    let mut scope = credential.split('/');
    let (access, _day, region) = (
        scope.next().unwrap_or_default(),
        scope.next().unwrap_or_default(),
        scope.next().unwrap_or_default(),
    );
    let payload = headers
        .get("x-amz-content-sha256")
        .cloned()
        .unwrap_or_default();
    let date = headers.get("x-amz-date").cloned().unwrap_or_default();
    let signed_headers: Vec<(String, String)> = signed
        .split(';')
        .map(|name| {
            (
                name.to_owned(),
                headers.get(name).cloned().unwrap_or_default(),
            )
        })
        .collect();
    let expected = authorization(&SigningInput {
        method: &method,
        path,
        query,
        headers: &signed_headers,
        payload_sha256: &payload,
        amz_date: &date,
        region,
        access_key_id: access,
        secret_access_key: &secret,
    });
    let parts_ok = access == ACCESS
        && region == REGION
        && ["host", "x-amz-content-sha256", "x-amz-date"]
            .iter()
            .all(|required| signed.split(';').any(|name| name == *required));
    if !parts_ok || !expected.ends_with(&format!("Signature={signature}")) {
        return reply(
            &mut tls,
            403,
            &[],
            &error_xml("SignatureDoesNotMatch"),
            true,
            None,
        )
        .await;
    }
    let actual = digest(&SHA256, &body)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if actual != payload {
        return reply(&mut tls, 400, &[], &error_xml("BadDigest"), true, None).await;
    }

    match (method.as_str(), object.as_deref()) {
        ("PUT", Some(object)) => {
            let hook = state.lock().unwrap().on_put.take();
            if let Some(hook) = hook {
                tokio::task::block_in_place(|| hook());
            }
            let stored = if let Some(Fault::LiePut) = fault {
                body[..body.len() / 2].to_vec()
            } else {
                body
            };
            state
                .lock()
                .unwrap()
                .objects
                .insert(object.to_owned(), (stored, SystemTime::now()));
            reply(
                &mut tls,
                200,
                &[("ETag", "\"fake\"".to_owned())],
                b"",
                true,
                None,
            )
            .await
        }
        ("HEAD", Some(object)) => {
            let found = state
                .lock()
                .unwrap()
                .objects
                .get(object)
                .map(|(b, _)| b.len());
            match found {
                Some(len) => reply(&mut tls, 200, &[], b"", false, Some(len)).await,
                None => reply(&mut tls, 404, &[], b"", false, Some(0)).await,
            }
        }
        ("DELETE", Some(object)) => {
            state.lock().unwrap().objects.remove(object);
            reply(&mut tls, 204, &[], b"", true, None).await
        }
        ("GET", Some(object)) => {
            let found = state
                .lock()
                .unwrap()
                .objects
                .get(object)
                .map(|(b, _)| b.clone());
            let Some(bytes) = found else {
                return reply(&mut tls, 404, &[], &error_xml("NoSuchKey"), true, None).await;
            };
            let range = headers
                .get("range")
                .filter(|_| !matches!(fault, Some(Fault::IgnoreRange)))
                .and_then(|r| r.strip_prefix("bytes="))
                .and_then(|r| r.split_once('-'))
                .and_then(|(a, b)| Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?)));
            let (status, headers_out, slice) = match range {
                Some((from, to)) if from < bytes.len() => {
                    let to = to.min(bytes.len() - 1);
                    (
                        206,
                        vec![(
                            "Content-Range",
                            format!("bytes {from}-{to}/{}", bytes.len()),
                        )],
                        bytes[from..=to].to_vec(),
                    )
                }
                Some(_) => {
                    return reply(&mut tls, 416, &[], &error_xml("InvalidRange"), true, None).await;
                }
                None => (200, Vec::new(), bytes),
            };
            if let Some(Fault::TruncateGet) = fault {
                let declared = slice.len();
                return reply(
                    &mut tls,
                    status,
                    &headers_out,
                    &slice[..declared / 2],
                    true,
                    Some(declared),
                )
                .await;
            }
            reply(&mut tls, status, &headers_out, &slice, true, None).await
        }
        ("GET", None) if query.contains("list-type=2") => {
            let param = |name: &str| -> Option<String> {
                query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
                    .map(|v| v.replace("%2F", "/").replace("%2f", "/"))
            };
            let prefix = param("prefix").unwrap_or_default();
            let from: usize = param("continuation-token")
                .and_then(|t| t.strip_prefix("tok-").and_then(|n| n.parse().ok()))
                .unwrap_or(0);
            let (listed, page) = {
                let state = state.lock().unwrap();
                let mut keys: Vec<(String, SystemTime)> = state
                    .objects
                    .iter()
                    .filter_map(|(k, (_, at))| {
                        k.strip_prefix(&format!("{bucket}/"))
                            .map(|key| (key.to_owned(), *at))
                    })
                    .filter(|(k, _)| k.starts_with(&prefix))
                    .collect();
                keys.sort();
                (keys, state.list_page)
            };
            let slice: Vec<_> = listed.iter().skip(from).take(page).collect();
            let truncated = from + slice.len() < listed.len();
            let mut xml = String::from("<?xml version=\"1.0\"?><ListBucketResult>");
            xml.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
            if truncated {
                xml.push_str(&format!(
                    "<NextContinuationToken>tok-{}</NextContinuationToken>",
                    from + slice.len()
                ));
            }
            for (key, at) in slice {
                xml.push_str(&format!(
                    "<Contents><Key>{key}</Key><LastModified>{}</LastModified><Size>1</Size></Contents>",
                    iso(*at)
                ));
            }
            xml.push_str("</ListBucketResult>");
            reply(
                &mut tls,
                200,
                &[("Content-Type", "application/xml".to_owned())],
                xml.as_bytes(),
                true,
                None,
            )
            .await
        }
        _ => reply(&mut tls, 400, &[], &error_xml("InvalidRequest"), true, None).await,
    }
}
