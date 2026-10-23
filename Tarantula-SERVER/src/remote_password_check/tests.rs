//! Offline tests: no database, no real network. The HTTPS server is a fake on loopback with a
//! certificate generated on the spot by the `openssl` CLI (same pattern as the AGENT mTLS test);
//! DNS goes through a scripted `Resolver`.

use std::{
    net::Ipv4Addr,
    path::Path,
    process::Command,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU16, AtomicUsize, Ordering},
    },
    time::Instant,
};

use rustls::{
    ServerConfig,
    pki_types::{PrivateKeyDer, pem::PemObject},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

use super::*;

const HOST: &str = "pwned.test";
const PASSWORD: &str = "password";
const PASSWORD_SHA1: &str = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";
const PASSWORD_SUFFIX: &str = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
const OTHER_SUFFIX: &str = "00000000000000000000000000000000001";

// ---------------------------------------------------------------- parser and hashing

fn suffix() -> Probe {
    Probe::new(PASSWORD)
}

fn parse(body: &str) -> Result<Verdict, CheckError> {
    parse_range(body.as_bytes(), suffix().suffix())
}

#[test]
fn probe_matches_the_known_sha1_vector_and_splits_five_plus_thirty_five() {
    let probe = suffix();
    assert_eq!(probe.prefix(), "5BAA6");
    assert_eq!(probe.suffix(), PASSWORD_SUFFIX.as_bytes());
    assert_eq!(format!("5BAA6{PASSWORD_SUFFIX}"), PASSWORD_SHA1);
}

#[test]
fn probe_debug_never_prints_the_hash() {
    let printed = format!("{:?}", suffix());
    assert!(!printed.contains("5BAA6") && !printed.contains(PASSWORD_SUFFIX));
}

#[test]
fn counts_of_one_or_more_for_our_suffix_are_compromised_in_either_case() {
    for body in [
        format!("{OTHER_SUFFIX}:3\r\n{PASSWORD_SUFFIX}:1\r\n"),
        format!("{PASSWORD_SUFFIX}:99999\n"),
        format!("{}:7", PASSWORD_SUFFIX.to_ascii_lowercase()),
    ] {
        assert_eq!(parse(&body), Ok(Verdict::Compromised), "{body}");
    }
    assert_eq!(parse(&format!("{OTHER_SUFFIX}:3\r\n")), Ok(Verdict::Clean));
}

#[test]
fn padding_entries_with_zero_count_are_ignored_even_for_our_suffix() {
    assert_eq!(
        parse(&format!("{PASSWORD_SUFFIX}:0\r\n{OTHER_SUFFIX}:0\r\n")),
        Ok(Verdict::Clean)
    );
    assert_eq!(
        parse(&format!("{PASSWORD_SUFFIX}:0\r\n{PASSWORD_SUFFIX}:2\r\n")),
        Ok(Verdict::Compromised)
    );
}

#[test]
fn the_suffix_must_match_completely_not_by_prefix_or_suffix() {
    let mut last_char = PASSWORD_SUFFIX.to_owned();
    last_char.replace_range(34.., "9");
    let mut first_char = PASSWORD_SUFFIX.to_owned();
    first_char.replace_range(..1, "F");
    assert_eq!(parse(&format!("{last_char}:5")), Ok(Verdict::Clean));
    assert_eq!(parse(&format!("{first_char}:5")), Ok(Verdict::Clean));
}

#[test]
fn malformed_bodies_are_rejected_strictly() {
    let good = format!("{OTHER_SUFFIX}:1");
    let cases: Vec<String> = vec![
        String::new(),
        "\n".into(),
        "no colon at all".into(),
        ":".into(),
        format!("{}:1", &OTHER_SUFFIX[..34]),
        format!("{OTHER_SUFFIX}0:1"),
        format!("{}G:1", &OTHER_SUFFIX[..34]),
        format!("{OTHER_SUFFIX}:"),
        format!("{OTHER_SUFFIX}:abc"),
        format!("{OTHER_SUFFIX}:-1"),
        format!("{OTHER_SUFFIX}:+1"),
        format!("{OTHER_SUFFIX}: 1"),
        format!("{OTHER_SUFFIX}:1:2"),
        format!("{OTHER_SUFFIX}:1.5"),
        format!("{OTHER_SUFFIX}:99999999999999999999999999"),
        format!("{good}\n\n{good}"),
        format!("{good}\n\n"),
        format!("{good}\n{}", &OTHER_SUFFIX[..10]),
        format!(" {good}"),
    ];
    for body in cases {
        assert_eq!(parse(&body), Err(CheckError::Malformed), "{body:?}");
    }
    assert_eq!(
        parse_range(b"\xff\xfe", suffix().suffix()),
        Err(CheckError::Malformed)
    );
}

#[test]
fn every_line_is_validated_even_after_a_match() {
    assert_eq!(
        parse(&format!("{PASSWORD_SUFFIX}:5\r\nbroken\r\n")),
        Err(CheckError::Malformed)
    );
}

#[test]
fn the_line_limit_is_one_hundred_thousand() {
    let line = format!("{OTHER_SUFFIX}:0\n");
    let at_limit = line.repeat(MAX_LINES);
    assert_eq!(parse(&at_limit), Ok(Verdict::Clean));
    assert_eq!(
        parse(&line.repeat(MAX_LINES + 1)),
        Err(CheckError::Malformed)
    );
}

// ---------------------------------------------------------------- endpoint and addresses

#[test]
fn the_default_service_and_valid_mirrors_parse() {
    let default = Endpoint::default_service();
    assert_eq!(default.host, "api.pwnedpasswords.com");
    assert_eq!(default.base_path, "/range");
    let mirror = Endpoint::parse("https://Mirror.Example.COM:443/hibp/range/").unwrap();
    assert_eq!(mirror.host, "mirror.example.com");
    assert_eq!(mirror.base_path, "/hibp/range");
    assert_eq!(
        mirror.normalized(),
        "https://mirror.example.com/hibp/range",
        "the explicit default port is dropped"
    );
    for raw in [
        DEFAULT_ENDPOINT,
        "https://Example.com:443/a/b/",
        "https://example.com",
    ] {
        let endpoint = Endpoint::parse(raw).unwrap();
        assert_eq!(Endpoint::parse(&endpoint.normalized()), Ok(endpoint));
    }
    assert_eq!(
        Endpoint::parse("https://example.com").unwrap().base_path,
        ""
    );
}

#[test]
fn the_public_parser_refuses_unsafe_endpoints() {
    let long = format!("https://example.com/{}", "a".repeat(MAX_ENDPOINT_BYTES));
    let refused = [
        "http://example.com/range",
        "HTTPS://example.com/range",
        "ftp://example.com/range",
        "example.com/range",
        "",
        "https://",
        "https:///range",
        "https://user@example.com/range",
        "https://user:secret@example.com/range",
        "https://example.com/range?x=1",
        "https://example.com/range#frag",
        // DEC-110: https on 443 only; any other port, even a valid one, is refused.
        "https://example.com:8443/range",
        "https://example.com:80/range",
        "https://example.com:4430/range",
        "https://example.com:1/range",
        "https://example.com:65535/range",
        "https://example.com:0443/range",
        "https://example.com:0/range",
        "https://example.com:65536/range",
        "https://example.com:/range",
        "https://example.com:44a/range",
        "https://example.com:-1/range",
        "https://exa\tmple.com/range",
        "https://exa\0mple.com/range",
        "https://example.com/ra nge",
        "https://example.com/ra\nnge",
        "https://exámple.com/range",
        "https://example.com/rângé",
        "https://example.com/../range",
        "https://example.com/./range",
        "https://example.com//range",
        "https://example.com/a%2e%2e/range",
        "https://example.com\\range",
        "https://example.com./range",
        "https://-example.com/range",
        "https://exam_ple.com/range",
        "https://[::1",
        "https://[::1]x/range",
        "https://[1.2.3.4]/range",
        "https://[not-an-ip]/range",
        // IP literals of any kind (public or not), loopback and special-use names
        "https://1.1.1.1/range",
        "https://8.8.8.8:8443/range",
        "https://[2606:4700:4700::1111]/range",
        "https://[2606:4700:4700::1111]:443/range",
        "https://localhost/range",
        "https://api.localhost/range",
        "https://127.0.0.1/range",
        "https://127.1/range",
        "https://2130706433/range",
        "https://0x7f.1/range",
        "https://[::1]/range",
        "https://[::ffff:127.0.0.1]/range",
        "https://[::ffff:10.0.0.1]/range",
        "https://10.0.0.1/range",
        "https://172.16.0.1/range",
        "https://192.168.0.1/range",
        "https://169.254.169.254/latest",
        "https://100.64.0.1/range",
        "https://0.0.0.0/range",
        "https://255.255.255.255/range",
        "https://[fe80::1]/range",
        "https://[fc00::1]/range",
        "https://[::]/range",
        long.as_str(),
    ];
    for raw in refused {
        assert_eq!(
            Endpoint::parse(raw),
            Err(CheckError::EndpointRejected),
            "{raw:?}"
        );
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn only_public_addresses_are_allowed_to_connect() {
    let blocked = [
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.1",
        "10.255.255.255",
        "100.64.0.1",
        "100.127.255.255",
        "127.0.0.1",
        "127.255.255.254",
        "169.254.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "::ffff:169.254.169.254",
        "::ffff:0.0.0.0",
        "::10.0.0.1",
        "::127.0.0.1",
        "::2",
        "64:ff9b::a00:1",
        "64:ff9b::7f00:1",
        "64:ff9b:1::1",
        "2002:a00:1::1",
        "2002:7f00:1::1",
        "2001:db8::1",
        "2001::1",
        "2001:2::1",
        "3fff::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "febf::1",
        "fec0::1",
        "ff02::1",
        "100::1",
    ];
    for text in blocked {
        assert!(!ip_allowed(ip(text), false), "{text} must be blocked");
    }
    let allowed = [
        "1.1.1.1",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.1",
        "100.63.255.255",
        "100.128.0.1",
        "126.255.255.255",
        "128.0.0.1",
        "169.253.255.255",
        "172.15.255.255",
        "172.32.0.1",
        "192.0.1.1",
        "192.169.0.1",
        "198.17.255.255",
        "198.20.0.1",
        "203.0.114.1",
        "223.255.255.255",
        "::ffff:8.8.8.8",
        "64:ff9b::808:808",
        "2002:808:808::1",
        "2606:4700:4700::1111",
        "2a00:1450:4001::200e",
        "2001:4860:4860::8888",
    ];
    for text in allowed {
        assert!(ip_allowed(ip(text), false), "{text} must be allowed");
    }
}

#[test]
fn the_loopback_exemption_only_opens_loopback() {
    for text in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        assert!(ip_allowed(ip(text), true), "{text}");
    }
    for text in [
        "10.0.0.1",
        "169.254.169.254",
        "::ffff:10.0.0.1",
        "fe80::1",
        "0.0.0.0",
        "::",
    ] {
        assert!(!ip_allowed(ip(text), true), "{text}");
    }
}

#[test]
fn production_construction_has_no_test_exemption_and_clamps_the_deadline() {
    let production = RemotePasswordCheck::new();
    assert!(!production.policy.allow_loopback && production.policy.extra_roots.is_empty());
    assert_eq!(production.timeout, DEFAULT_TIMEOUT);
    assert_eq!(
        RemotePasswordCheck::new()
            .with_timeout(Duration::ZERO)
            .timeout,
        Duration::from_millis(1)
    );
    assert_eq!(
        RemotePasswordCheck::new()
            .with_timeout(Duration::from_secs(3600))
            .timeout,
        MAX_TIMEOUT
    );
}

// ---------------------------------------------------------------- fake HTTPS server

struct Pki {
    _dir: tempfile::TempDir,
    root: CertificateDer<'static>,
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

/// Self-made CA plus a server certificate for `pwned.test`, all in the temporary directory.
fn issue(
    directory: &Path,
    name: &str,
) -> (CertificateDer<'static>, CertificateDer<'static>, Vec<u8>) {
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
            &format!("/CN={HOST}"),
        ],
    );
    std::fs::write(
        directory.join(&ext),
        format!(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{HOST}\n"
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
    (
        CertificateDer::from_pem_slice(&read(&ca_pem)).unwrap(),
        CertificateDer::from_pem_slice(&read(&pem)).unwrap(),
        read(&key),
    )
}

fn pki() -> &'static Pki {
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

enum Reply {
    /// Written as is, then the connection is dropped without close_notify.
    Raw(Vec<u8>),
    /// Valid headers, then one body byte at a time forever.
    Drip(Vec<u8>, Duration),
    /// Accept the TLS session, read the request, never answer.
    Silent,
}

struct FakeServer {
    port: u16,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    connections: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeServer {
    fn endpoint(&self) -> Endpoint {
        Endpoint::parse(&format!("https://{HOST}/range")).unwrap()
    }

    fn requests(&self) -> Vec<String> {
        let captured = self.requests.lock().unwrap();
        captured
            .iter()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .collect()
    }
}

async fn serve(reply: Reply, rogue: bool) -> FakeServer {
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
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let reply = Arc::new(reply);
    let task = tokio::spawn({
        let (requests, connections) = (requests.clone(), connections.clone());
        async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                connections.fetch_add(1, Ordering::SeqCst);
                let (acceptor, requests, reply) =
                    (acceptor.clone(), requests.clone(), reply.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !head.windows(4).any(|window| window == b"\r\n\r\n")
                        && head.len() < 16_384
                    {
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => head.extend_from_slice(&chunk[..read]),
                        }
                    }
                    requests.lock().unwrap().push(head);
                    match &*reply {
                        Reply::Raw(bytes) => {
                            let _ = tls.write_all(bytes).await;
                            let _ = tls.flush().await;
                        }
                        Reply::Drip(head, every) => {
                            if tls.write_all(head).await.is_err() {
                                return;
                            }
                            while tls.write_all(b"0").await.is_ok() && tls.flush().await.is_ok() {
                                time::sleep(*every).await;
                            }
                        }
                        Reply::Silent => time::sleep(Duration::from_secs(60)).await,
                    }
                });
            }
        }
    });
    FakeServer {
        port,
        requests,
        connections,
        task,
    }
}

fn http(status: &str, extra_headers: &str, body: &[u8]) -> Reply {
    let mut bytes = format!(
        "HTTP/1.1 {status}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    Reply::Raw(bytes)
}

fn ok(body: &str) -> Reply {
    http("200 OK", "Content-Type: text/plain\r\n", body.as_bytes())
}

fn padded_lines(count: usize) -> String {
    (0..count)
        .map(|index| format!("{index:035X}:0\r\n"))
        .collect()
}

fn chunked(body: &[u8]) -> Reply {
    let mut bytes =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for piece in body.chunks(16_384) {
        bytes.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        bytes.extend_from_slice(piece);
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"0\r\n\r\n");
    Reply::Raw(bytes)
}

/// The transport only ever asks for port 443; the fake server listens elsewhere, so the scripted
/// answers carry the fake's port (`port`, set by `run`) instead of the requested one.
struct ScriptedResolver {
    answers: Vec<Vec<IpAddr>>,
    calls: AtomicUsize,
    port: AtomicU16,
}

impl ScriptedResolver {
    fn new(answers: &[&[&str]]) -> Self {
        Self {
            answers: answers
                .iter()
                .map(|answer| answer.iter().map(|text| ip(text)).collect())
                .collect(),
            calls: AtomicUsize::new(0),
            port: AtomicU16::new(0),
        }
    }

    fn loopback() -> Self {
        Self::new(&[&["127.0.0.1"]])
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Resolver for ScriptedResolver {
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        assert_eq!(host, HOST, "only the configured host is ever resolved");
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        let answer = &self.answers[call.min(self.answers.len() - 1)];
        assert_eq!(port, 443, "the transport asks for the https port only");
        let port = self.port.load(Ordering::SeqCst);
        Ok(answer.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
    }
}

fn test_checker(timeout: Duration) -> RemotePasswordCheck {
    RemotePasswordCheck {
        timeout,
        policy: TransportPolicy::for_tests(true, vec![pki().root.clone()]),
    }
}

async fn run(
    server: &FakeServer,
    resolver: &ScriptedResolver,
    password: &str,
    timeout: Duration,
) -> Result<Verdict, CheckError> {
    let endpoint = server.endpoint();
    resolver.port.store(server.port, Ordering::SeqCst);
    time::timeout(
        Duration::from_secs(20),
        test_checker(timeout).check_using(resolver, password, &endpoint),
    )
    .await
    .expect("the check must honour its own deadline")
}

async fn answer(reply: Reply) -> Result<Verdict, CheckError> {
    let server = serve(reply, false).await;
    run(
        &server,
        &ScriptedResolver::loopback(),
        PASSWORD,
        Duration::from_secs(5),
    )
    .await
}

// ---------------------------------------------------------------- transport scenarios

#[tokio::test]
async fn clean_and_compromised_answers_over_tls() {
    assert_eq!(
        answer(ok(&format!("{OTHER_SUFFIX}:12\r\n"))).await,
        Ok(Verdict::Clean)
    );
    assert_eq!(
        answer(ok(&format!(
            "{OTHER_SUFFIX}:12\r\n{PASSWORD_SUFFIX}:9545824\r\n"
        )))
        .await,
        Ok(Verdict::Compromised)
    );
}

#[tokio::test]
async fn padding_with_our_suffix_and_zero_count_stays_clean_end_to_end() {
    let body = format!("{PASSWORD_SUFFIX}:0\r\n{}", padded_lines(50));
    assert_eq!(answer(ok(&body)).await, Ok(Verdict::Clean));
}

#[tokio::test]
async fn only_five_hex_characters_leave_the_process() {
    let server = serve(ok(&format!("{OTHER_SUFFIX}:1\r\n")), false).await;
    let resolver = ScriptedResolver::loopback();
    run(&server, &resolver, PASSWORD, Duration::from_secs(5))
        .await
        .unwrap();
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert!(
        request.starts_with("GET /range/5BAA6 HTTP/1.1\r\n"),
        "{request}"
    );
    let lower = request.to_ascii_lowercase();
    for header in [
        &format!("host: {HOST}\r\n"),
        "add-padding: true\r\n",
        "user-agent: tarantula-server\r\n", // no version (B7)
        "accept: text/plain\r\n",
        "accept-encoding: identity\r\n",
    ] {
        assert!(lower.contains(header), "missing {header:?} in {request}");
    }
    assert!(!lower.contains("cookie") && !lower.contains("authorization"));
    // Neither the password nor any part of the hash beyond the five-character prefix.
    for secret in [
        PASSWORD,
        PASSWORD_SHA1,
        PASSWORD_SUFFIX,
        &PASSWORD_SHA1[..6],
        &PASSWORD_SUFFIX[..8],
    ] {
        assert!(
            !lower.contains(&secret.to_ascii_lowercase()),
            "{secret} leaked in {request}"
        );
    }
    assert_eq!(resolver.calls(), 1);
}

#[tokio::test]
async fn a_body_over_the_limit_is_too_large_declared_or_chunked() {
    let big = padded_lines(8_000);
    assert!(big.len() > MAX_BODY_BYTES);
    assert_eq!(answer(ok(&big)).await, Err(CheckError::TooLarge));
    assert_eq!(
        answer(chunked(big.as_bytes())).await,
        Err(CheckError::TooLarge)
    );
    let almost = padded_lines(MAX_BODY_BYTES / 39 - 1);
    assert!(almost.len() <= MAX_BODY_BYTES);
    assert_eq!(answer(chunked(almost.as_bytes())).await, Ok(Verdict::Clean));
}

#[tokio::test]
async fn a_server_that_never_answers_hits_the_deadline() {
    let server = serve(Reply::Silent, false).await;
    let started = Instant::now();
    let result = run(
        &server,
        &ScriptedResolver::loopback(),
        PASSWORD,
        Duration::from_millis(400),
    )
    .await;
    assert_eq!(result, Err(CheckError::Unavailable));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn a_body_that_drips_bytes_is_cut_by_the_total_deadline() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\nConnection: close\r\n\r\n".to_vec();
    let server = serve(Reply::Drip(head, Duration::from_millis(20)), false).await;
    let started = Instant::now();
    let result = run(
        &server,
        &ScriptedResolver::loopback(),
        PASSWORD,
        Duration::from_millis(500),
    )
    .await;
    assert_eq!(result, Err(CheckError::Unavailable));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn only_status_200_is_an_answer() {
    let valid = format!("{PASSWORD_SUFFIX}:5\r\n");
    for (status, headers) in [
        (
            "301 Moved Permanently",
            "Location: https://pwned.test/range/5BAA6\r\n",
        ),
        ("302 Found", "Location: https://pwned.test/range/5BAA6\r\n"),
        (
            "307 Temporary Redirect",
            "Location: https://pwned.test/range/5BAA6\r\n",
        ),
        ("201 Created", ""),
        ("204 No Content", ""),
        ("206 Partial Content", ""),
        ("404 Not Found", ""),
        ("429 Too Many Requests", "Retry-After: 1\r\n"),
        ("500 Internal Server Error", ""),
        ("503 Service Unavailable", ""),
    ] {
        assert_eq!(
            answer(http(status, headers, valid.as_bytes())).await,
            Err(CheckError::Unavailable),
            "{status}"
        );
    }
}

#[tokio::test]
async fn a_malformed_answer_is_malformed() {
    assert_eq!(
        answer(ok("<html>captive portal</html>")).await,
        Err(CheckError::Malformed)
    );
    assert_eq!(answer(ok("")).await, Err(CheckError::Malformed));
    let gzip = http(
        "200 OK",
        "Content-Encoding: gzip\r\n",
        &[0x1f, 0x8b, 0x08, 0, 0, 0],
    );
    assert_eq!(answer(gzip).await, Err(CheckError::Malformed));
}

#[tokio::test]
async fn an_untrusted_certificate_is_unavailable_and_nothing_is_sent() {
    let server = serve(ok(&format!("{PASSWORD_SUFFIX}:5\r\n")), true).await;
    let result = run(
        &server,
        &ScriptedResolver::loopback(),
        PASSWORD,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(result, Err(CheckError::Unavailable));
    assert!(server.requests().iter().all(|request| request.is_empty()));
}

#[tokio::test]
async fn a_certificate_for_another_host_is_unavailable() {
    let server = serve(ok(&format!("{PASSWORD_SUFFIX}:5\r\n")), false).await;
    let endpoint = Endpoint::parse("https://other.test/range").unwrap();
    struct AnyHost(u16);
    impl Resolver for AnyHost {
        async fn resolve(&self, _: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            Ok(vec![SocketAddr::new(ip("127.0.0.1"), self.0)])
        }
    }
    let result = test_checker(Duration::from_secs(5))
        .check_using(&AnyHost(server.port), PASSWORD, &endpoint)
        .await;
    assert_eq!(result, Err(CheckError::Unavailable));
}

#[tokio::test]
async fn a_plaintext_server_is_not_spoken_to_in_the_clear() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let task = tokio::spawn({
        let seen = seen.clone();
        async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                let mut buffer = [0u8; 2048];
                let read = tcp.read(&mut buffer).await.unwrap_or(0);
                seen.lock().unwrap().extend_from_slice(&buffer[..read]);
                let _ = tcp
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        }
    });
    let endpoint = Endpoint::parse(&format!("https://{HOST}/range")).unwrap();
    let resolver = ScriptedResolver::loopback();
    resolver.port.store(port, Ordering::SeqCst);
    let result = test_checker(Duration::from_secs(2))
        .check_using(&resolver, PASSWORD, &endpoint)
        .await;
    task.abort();
    assert_eq!(result, Err(CheckError::Unavailable));
    assert!(!String::from_utf8_lossy(&seen.lock().unwrap()).contains("GET "));
}

#[tokio::test]
async fn a_host_that_resolves_to_a_non_public_address_is_rejected_before_connecting() {
    let server = serve(ok(&format!("{OTHER_SUFFIX}:1\r\n")), false).await;
    for answers in [
        &["10.0.0.5"][..],
        &["169.254.169.254"],
        &["::ffff:192.168.1.1"],
        &["fe80::1"],
        &["0.0.0.0"],
        // One bad record among good ones still rejects: the loopback (allowed in tests, so
        // reachable) comes first and must never be connected to.
        &["127.0.0.1", "10.0.0.5"],
        &["127.0.0.1", "fc00::1"],
    ] {
        let resolver = ScriptedResolver::new(&[answers]);
        let result = run(&server, &resolver, PASSWORD, Duration::from_secs(2)).await;
        assert_eq!(result, Err(CheckError::EndpointRejected), "{answers:?}");
    }
    assert_eq!(server.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn production_policy_rejects_a_loopback_answer() {
    let server = serve(ok(&format!("{OTHER_SUFFIX}:1\r\n")), false).await;
    let endpoint = server.endpoint();
    let strict = RemotePasswordCheck {
        timeout: Duration::from_secs(2),
        policy: TransportPolicy {
            allow_loopback: false,
            ..TransportPolicy::for_tests(false, vec![pki().root.clone()])
        },
    };
    let result = strict
        .check_using(&ScriptedResolver::loopback(), PASSWORD, &endpoint)
        .await;
    assert_eq!(result, Err(CheckError::EndpointRejected));
    assert_eq!(server.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dns_rebinding_cannot_redirect_the_connection() {
    let server = serve(ok(&format!("{OTHER_SUFFIX}:1\r\n")), false).await;
    // The first answer is the fake server; any later lookup would point at a private address.
    let resolver = ScriptedResolver::new(&[&["127.0.0.1"], &["10.0.0.9"]]);
    let result = run(&server, &resolver, PASSWORD, Duration::from_secs(5)).await;
    assert_eq!(result, Ok(Verdict::Clean));
    assert_eq!(
        resolver.calls(),
        1,
        "the host is resolved exactly once per check"
    );
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn resolution_failure_and_empty_answers_are_unavailable() {
    struct Failing;
    impl Resolver for Failing {
        async fn resolve(&self, _: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            Err(io::Error::other("nxdomain"))
        }
    }
    let endpoint = Endpoint::parse("https://pwned.test/range").unwrap();
    let checker = test_checker(Duration::from_secs(2));
    assert_eq!(
        checker.check_using(&Failing, PASSWORD, &endpoint).await,
        Err(CheckError::Unavailable)
    );
    struct Empty;
    impl Resolver for Empty {
        async fn resolve(&self, _: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            Ok(Vec::new())
        }
    }
    assert_eq!(
        checker.check_using(&Empty, PASSWORD, &endpoint).await,
        Err(CheckError::Unavailable)
    );
}

#[tokio::test]
async fn proxy_environment_variables_are_ignored() {
    let server = serve(ok(&format!("{OTHER_SUFFIX}:1\r\n")), false).await;
    let variables = [
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ];
    // SAFETY: only this test touches these variables and nothing else in the suite reads them.
    for name in variables {
        unsafe { std::env::set_var(name, "http://127.0.0.1:1") };
    }
    let result = run(
        &server,
        &ScriptedResolver::loopback(),
        PASSWORD,
        Duration::from_secs(5),
    )
    .await;
    for name in variables {
        unsafe { std::env::remove_var(name) };
    }
    assert_eq!(result, Ok(Verdict::Clean));
}

#[tokio::test]
async fn the_future_of_a_check_is_send_for_use_inside_request_handlers() {
    fn assert_send<T: Send>(_: &T) {}
    let endpoint = Endpoint::default_service();
    let checker = RemotePasswordCheck::new();
    assert_send(&checker.check(PASSWORD, &endpoint));
}
