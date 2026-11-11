//! A fake HTTP server in loopback for the wire tests of the client: it records exactly what arrived
//! (so a test can prove what was sent, to whom, how many times) and answers, per connection, with a plan:
//! an answer, a closed connection before or after the request was read, silence, or raw bytes. Nothing here
//! touches a real network. It is not the SERVER (those tests are in `live.rs`): it exists for the faults the
//! real SERVER cannot be asked to commit.
#![allow(dead_code)]

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tarantula_api_client::{Client, Config, Retry, Secret, Timeouts};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

/// The credential the tests plant: a service-token shaped secret that must never appear anywhere but the
/// `Authorization` header of a request.
pub const TOKEN: &str = "tsa_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub target: String,
    /// Lowercase names, in the order received.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Head and body exactly as they arrived.
    pub raw: Vec<u8>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn query(&self, name: &str) -> Option<String> {
        let query = self.target.split_once('?')?.1;
        query.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == name).then(|| value.to_owned())
        })
    }
}

#[derive(Clone)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn json(status: u16, body: &str) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
        }
    }

    pub fn problem(status: u16, code: &str, title: &str) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "application/problem+json".into())],
            body: format!(
                r#"{{"type":"about:blank","title":"{title}","status":{status},"detail":"detail of {code}","code":"{code}"}}"#
            )
            .into_bytes(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {} X\r\n", self.status).into_bytes();
        for (name, value) in &self.headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "content-length: {}\r\nconnection: close\r\n\r\n",
                self.body.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&self.body);
        out
    }
}

pub enum Plan {
    /// Accept and close at once, without reading.
    Drop,
    /// Read the whole request and close without answering: the request may have run.
    DropAfterRequest,
    /// Read the whole request and never answer.
    Hang,
    Answer(Answer),
    /// An answer that depends on the request.
    Dynamic(Box<dyn Fn(&Seen) -> Answer + Send + Sync>),
    /// These bytes as they are (a truncated body, a chunked download), then close.
    Raw(Vec<u8>),
}

pub struct Fake {
    pub addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    pub connections: Arc<AtomicUsize>,
    tls: bool,
    task: JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fake {
    /// `plan(n)` is what to do with the n-th connection (from 0).
    pub async fn start(plan: impl Fn(usize) -> Plan + Send + Sync + 'static) -> Self {
        Self::start_with(None, plan).await
    }

    pub async fn start_tls(
        acceptor: TlsAcceptor,
        plan: impl Fn(usize) -> Plan + Send + Sync + 'static,
    ) -> Self {
        Self::start_with(Some(acceptor), plan).await
    }

    async fn start_with(
        acceptor: Option<TlsAcceptor>,
        plan: impl Fn(usize) -> Plan + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let plan = Arc::new(plan);
        let tls = acceptor.is_some();
        let task = {
            let (seen, connections) = (seen.clone(), connections.clone());
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    let index = connections.fetch_add(1, Ordering::SeqCst);
                    let (seen, plan, acceptor) = (seen.clone(), plan.clone(), acceptor.clone());
                    tokio::spawn(async move {
                        match acceptor {
                            Some(acceptor) => {
                                if let Ok(stream) = acceptor.accept(stream).await {
                                    serve(stream, plan(index), seen).await;
                                }
                            }
                            None => serve(stream, plan(index), seen).await,
                        }
                    });
                }
            })
        };
        Self {
            addr,
            seen,
            connections,
            tls,
            task,
        }
    }

    pub fn url(&self) -> String {
        format!(
            "{}://{}",
            if self.tls { "https" } else { "http" },
            self.addr
        )
    }

    pub fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

async fn serve<S>(mut stream: S, plan: Plan, seen: Arc<Mutex<Vec<Seen>>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if matches!(plan, Plan::Drop) {
        return;
    }
    let Some(request) = read_request(&mut stream).await else {
        return;
    };
    seen.lock().unwrap().push(request.clone());
    let bytes = match plan {
        Plan::Drop | Plan::DropAfterRequest => return,
        Plan::Hang => {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            return;
        }
        Plan::Answer(answer) => answer.bytes(),
        Plan::Dynamic(function) => function(&request).bytes(),
        Plan::Raw(bytes) => bytes,
    };
    let _ = stream.write_all(&bytes).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Seen> {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break at + 4;
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect();
    let length: usize = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(0);
    while raw.len() < head_end + length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..read]);
    }
    Some(Seen {
        method,
        target,
        headers,
        body: raw[head_end..head_end + length].to_vec(),
        raw,
    })
}

/// A proxy in front of a REAL server: it forwards every request and, when asked, swallows the answer of the
/// first connection (the server RAN the request; the client sees a connection closed after sending, and has
/// to repeat it). It records what the client sent, to prove the repetition carried the same key.
pub struct Proxy {
    pub addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    task: JoinHandle<()>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Proxy {
    pub async fn start(upstream: SocketAddr, swallow_first_answer: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let counter = Arc::new(AtomicUsize::new(0));
        let task = {
            let seen = seen.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((mut client, _)) = listener.accept().await else {
                        return;
                    };
                    let index = counter.fetch_add(1, Ordering::SeqCst);
                    let seen = seen.clone();
                    tokio::spawn(async move {
                        let Some(request) = read_request(&mut client).await else {
                            return;
                        };
                        seen.lock().unwrap().push(request.clone());
                        let Ok(mut server) = tokio::net::TcpStream::connect(upstream).await else {
                            return;
                        };
                        if server.write_all(&request.raw).await.is_err() {
                            return;
                        }
                        let mut answer = Vec::new();
                        let _ = server.read_to_end(&mut answer).await;
                        if swallow_first_answer && index == 0 {
                            return; // the effect happened; the client is told nothing
                        }
                        let _ = client.write_all(&answer).await;
                        let _ = client.shutdown().await;
                    });
                }
            })
        };
        Self { addr, seen, task }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

/// A client for `base`, with fast repetitions and short waits so a test of a fault takes milliseconds.
pub fn client(base: &str, credential: Option<&str>) -> Client {
    client_with(base, credential, |config| config)
}

pub fn client_with(
    base: &str,
    credential: Option<&str>,
    adjust: impl FnOnce(Config) -> Config,
) -> Client {
    let mut config = Config::new(base)
        .expect("base url")
        .retry(Retry {
            backoff: [Duration::from_millis(2), Duration::from_millis(2)],
            max_retry_after: Duration::from_secs(30),
        })
        .timeouts(Timeouts {
            connect: Duration::from_secs(2),
            response: Duration::from_millis(400),
            download: Duration::from_secs(5),
            download_idle: Duration::from_millis(400),
        });
    if let Some(token) = credential {
        config = config
            .credential(Secret::new(token), None)
            .expect("credential");
    }
    Client::new(adjust(config)).expect("client")
}

pub const SITE: &str = r#"{"id":"s-1","organization_id":"org","name":"Matriz","description":null,"cidrs":[],"revision":3}"#;
