//! Fakes of the notification suites (04-T9): a certificate authority of the test, an HTTPS receiver, an SMTP relay
//! (STARTTLS, plain-only), a scripted resolver. Everything listens on loopback only, on a port the system picks;
//! nothing here reaches a real network. The certificates are made with the `openssl` command, in a temporary
//! directory, with a one-day life.
#![allow(dead_code)]

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    pin::Pin,
    process::Command,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tarantula_server::egress::Resolver;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinHandle,
    time,
};
use tokio_rustls::TlsAcceptor;

pub const HOOKS: &str = "hooks.test";
pub const MAIL: &str = "mail.test";

// ---------------------------------------------------------------------------------------------
// The certificate authority of the test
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

/// A CA of its own and a server certificate for `hooks.test` and `mail.test`.
fn issue(directory: &Path, name: &str) -> (Vec<u8>, CertificateDer<'static>, Vec<u8>) {
    let (ca_key, ca_pem) = (format!("{name}-ca.key"), format!("{name}-ca.pem"));
    let (key, csr, pem, ext) = (
        format!("{name}.key"),
        format!("{name}.csr"),
        format!("{name}.pem"),
        format!("{name}.ext"),
    );
    openssl(
        directory,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &ca_key,
            "-out",
            &ca_pem,
            "-subj",
            "/CN=Tarantula-Disposable-Test-CA",
            "-days",
            "1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    openssl(
        directory,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &key,
            "-out",
            &csr,
            "-subj",
            &format!("/CN={HOOKS}"),
        ],
    );
    std::fs::write(
        directory.join(&ext),
        format!(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{HOOKS},DNS:{MAIL}\n"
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
// The resolver
// ---------------------------------------------------------------------------------------------

/// Answers per name. `then` is what a LATER resolution of the same name answers (the DNS that changes between the
/// validation and the connection); `calls` counts every resolution, `calls_of` those of one name.
#[derive(Default)]
pub struct Scripted {
    first: Mutex<HashMap<String, Vec<IpAddr>>>,
    then: Mutex<HashMap<String, Vec<IpAddr>>>,
    per_name: Mutex<HashMap<String, usize>>,
    pub calls: AtomicUsize,
}

impl Scripted {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set(&self, name: &str, ips: &[&str]) {
        self.first.lock().unwrap().insert(
            name.to_owned(),
            ips.iter().map(|ip| ip.parse().unwrap()).collect(),
        );
    }

    pub fn then(&self, name: &str, ips: &[&str]) {
        self.then.lock().unwrap().insert(
            name.to_owned(),
            ips.iter().map(|ip| ip.parse().unwrap()).collect(),
        );
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    pub fn calls_of(&self, name: &str) -> usize {
        self.per_name
            .lock()
            .unwrap()
            .get(name)
            .copied()
            .unwrap_or(0)
    }
}

impl Resolver for Scripted {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let call = {
                let mut counts = self.per_name.lock().unwrap();
                let count = counts.entry(host.to_owned()).or_default();
                *count += 1;
                *count - 1
            };
            let first = self.first.lock().unwrap().get(host).cloned();
            let later = self.then.lock().unwrap().get(host).cloned();
            let answer = if call == 0 { first } else { later.or(first) };
            answer.ok_or_else(|| io::Error::other("unknown name"))
        })
    }
}

// ---------------------------------------------------------------------------------------------
// HTTPS receiver
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Seen {
    pub head: String,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    }

    pub fn path(&self) -> String {
        self.head
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_owned()
    }
}

/// What the receiver answers to the n-th request (the last answer repeats).
#[derive(Clone, Copy, Debug)]
pub enum Answer {
    Status(u16),
    /// `302` to another host.
    Redirect,
    /// Takes the request and never answers.
    Silent,
}

pub struct FakeHttps {
    pub port: u16,
    pub requests: Arc<Mutex<Vec<Seen>>>,
    pub connections: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for FakeHttps {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeHttps {
    pub fn seen(&self) -> Vec<Seen> {
        self.requests.lock().unwrap().clone()
    }
}

pub async fn https(answers: Vec<Answer>, rogue: bool) -> FakeHttps {
    let acceptor = acceptor(rogue);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let answers = Arc::new(answers);
    let task = tokio::spawn({
        let (requests, connections) = (requests.clone(), connections.clone());
        async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                connections.fetch_add(1, Ordering::SeqCst);
                let (acceptor, requests, answers) =
                    (acceptor.clone(), requests.clone(), answers.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut chunk = [0_u8; 2048];
                    let end = loop {
                        if let Some(at) = head.windows(4).position(|window| window == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => head.extend_from_slice(&chunk[..read]),
                        }
                    };
                    let text = String::from_utf8_lossy(&head[..end]).into_owned();
                    let length = text
                        .lines()
                        .find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    let mut body = head[end..].to_vec();
                    while body.len() < length {
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => body.extend_from_slice(&chunk[..read]),
                        }
                    }
                    let index = {
                        let mut seen = requests.lock().unwrap();
                        seen.push(Seen { head: text, body });
                        seen.len() - 1
                    };
                    let answer = answers[index.min(answers.len() - 1)];
                    let reply = match answer {
                        Answer::Status(code) => format!(
                            "HTTP/1.1 {code} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        ),
                        Answer::Redirect => "HTTP/1.1 302 Found\r\nLocation: https://elsewhere.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
                        Answer::Silent => {
                            time::sleep(Duration::from_secs(30)).await;
                            return;
                        }
                    };
                    let _ = tls.write_all(reply.as_bytes()).await;
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                });
            }
        }
    });
    FakeHttps {
        port,
        requests,
        connections,
        task,
    }
}

// ---------------------------------------------------------------------------------------------
// SMTP relay
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SmtpMode {
    /// Offers STARTTLS and refuses everything else until it is done.
    StartTls,
    /// Implicit TLS from the first byte.
    Implicit,
    /// Does not offer STARTTLS and accepts whatever comes (to see whether the client leaks).
    PlainOnly,
}

#[derive(Clone, Default)]
pub struct SmtpSeen {
    /// Every command read before TLS (what a passive observer would have seen).
    pub plain: Vec<String>,
    /// The `AUTH` lines read inside TLS.
    pub auth: Vec<String>,
    pub recipients: Vec<String>,
    pub messages: Vec<String>,
}

pub struct FakeSmtp {
    pub port: u16,
    pub seen: Arc<Mutex<SmtpSeen>>,
    pub connections: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl FakeSmtp {
    /// What the relay has seen so far (a copy: no lock is held while the test awaits).
    pub fn snapshot(&self) -> SmtpSeen {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for FakeSmtp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn session<S>(stream: S, tls: bool, mode: SmtpMode, seen: Arc<Mutex<SmtpSeen>>) -> Option<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(stream);
    if !tls {
        reader
            .get_mut()
            .write_all(b"220 mail.test ESMTP\r\n")
            .await
            .ok()?;
    }
    let mut line = String::new();
    let mut in_data = false;
    let mut data = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let text = line.trim_end().to_owned();
        if in_data {
            if text == "." {
                in_data = false;
                seen.lock()
                    .unwrap()
                    .messages
                    .push(std::mem::take(&mut data));
                reader.get_mut().write_all(b"250 queued\r\n").await.ok()?;
            } else {
                data.push_str(&text);
                data.push('\n');
            }
            continue;
        }
        if !tls {
            seen.lock().unwrap().plain.push(text.clone());
        }
        let upper = text.to_ascii_uppercase();
        let answer: &[u8] = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            match (tls, mode) {
                (false, SmtpMode::StartTls) => b"250-mail.test\r\n250 STARTTLS\r\n",
                (true, _) => b"250-mail.test\r\n250 AUTH PLAIN\r\n",
                (false, _) => b"250-mail.test\r\n250 AUTH PLAIN\r\n",
            }
        } else if upper.starts_with("STARTTLS") && mode == SmtpMode::StartTls && !tls {
            reader.get_mut().write_all(b"220 go ahead\r\n").await.ok()?;
            return Some(reader.into_inner());
        } else if !tls && mode == SmtpMode::StartTls {
            b"530 5.7.0 Must issue a STARTTLS command first\r\n"
        } else if upper.starts_with("AUTH") {
            seen.lock().unwrap().auth.push(text.clone());
            b"235 ok\r\n"
        } else if upper.starts_with("MAIL FROM") {
            b"250 ok\r\n"
        } else if upper.starts_with("RCPT TO") {
            seen.lock().unwrap().recipients.push(text.clone());
            b"250 ok\r\n"
        } else if upper == "DATA" {
            in_data = true;
            b"354 go\r\n"
        } else if upper == "QUIT" {
            reader.get_mut().write_all(b"221 bye\r\n").await.ok()?;
            return None;
        } else {
            b"250 ok\r\n"
        };
        reader.get_mut().write_all(answer).await.ok()?;
    }
}

pub async fn smtp(mode: SmtpMode, rogue: bool) -> FakeSmtp {
    let acceptor = acceptor(rogue);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(SmtpSeen::default()));
    let connections = Arc::new(AtomicUsize::new(0));
    let task = tokio::spawn({
        let (seen, connections) = (seen.clone(), connections.clone());
        async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                connections.fetch_add(1, Ordering::SeqCst);
                let (acceptor, seen) = (acceptor.clone(), seen.clone());
                tokio::spawn(async move {
                    match mode {
                        SmtpMode::Implicit => {
                            let Ok(mut tls) = acceptor.accept(tcp).await else {
                                return;
                            };
                            if tls.write_all(b"220 mail.test ESMTP\r\n").await.is_err() {
                                return;
                            }
                            let _ = session(tls, true, mode, seen).await;
                        }
                        SmtpMode::PlainOnly => {
                            let _ = session(tcp, false, mode, seen).await;
                        }
                        SmtpMode::StartTls => {
                            let Some(tcp) = session(tcp, false, mode, seen.clone()).await else {
                                return;
                            };
                            let Ok(tls) = acceptor.accept(tcp).await else {
                                return;
                            };
                            let _ = session(tls, true, mode, seen).await;
                        }
                    }
                });
            }
        }
    });
    FakeSmtp {
        port,
        seen,
        connections,
        task,
    }
}

pub fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}
