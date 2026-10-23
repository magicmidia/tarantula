//! NTS-KE no sistema operacional que executa o teste (Windows e Linux): a
//! verificacao do certificado TLS nunca e desligada e nenhuma falha vira hora.
//! Servidor TLS de laboratorio = `openssl s_server` em loopback (ALPN `ntske/1`)
//! com certificado autoassinado; nenhuma rede real.

use std::{
    net::TcpListener,
    process::{Child, Command, Stdio},
    time::Duration,
};

use tarantula_agent::nts_time::{NtsTimeSource, NtsTimeSourceConfig, NtsTimeSourceError};

mod common;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn source(port: u16) -> NtsTimeSource {
    let mut config = NtsTimeSourceConfig::new("127.0.0.1", Duration::from_millis(50)).unwrap();
    config.nts_ke_port = port;
    config.timeout = Duration::from_secs(3);
    NtsTimeSource::new(config).unwrap()
}

fn error_text(error: &NtsTimeSourceError) -> String {
    match error {
        NtsTimeSourceError::Nts(inner) => inner.to_string().to_lowercase(),
        other => other.to_string().to_lowercase(),
    }
}

#[tokio::test]
async fn an_untrusted_nts_ke_certificate_is_refused_and_yields_no_time() {
    let dir = tempfile::tempdir().unwrap();
    assert!(common::openssl(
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
            "key.pem",
            "-out",
            "cert.pem",
            "-subj",
            "/CN=127.0.0.1",
            "-days",
            "1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
    ));
    let port = free_port();
    let server = Server(
        Command::new("openssl")
            .current_dir(dir.path())
            .args([
                "s_server",
                "-accept",
                &format!("127.0.0.1:{port}"),
                "-cert",
                "cert.pem",
                "-key",
                "key.pem",
                "-tls1_3",
                "-alpn",
                "ntske/1",
                "-quiet",
            ])
            // No Windows o s_server so atende sockets com stdin nulo (nao com pipe).
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("OpenSSL must be installed for the disposable tests"),
    );
    // Uma sondagem TCP interferiria no unico aceite sequencial do s_server.
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let error = tokio::time::timeout(Duration::from_secs(20), source(port).sample("boot"))
        .await
        .expect("the key exchange must end (timeout), not hang")
        .expect_err("a certificate from an unknown issuer must never produce time");
    let text = error_text(&error);
    assert!(
        text.contains("certificate"),
        "the failure must be the certificate verification, got: {text}"
    );
    drop(server);
}

#[tokio::test]
async fn a_closed_port_or_a_plain_text_listener_yields_no_time() {
    let closed = free_port();
    assert!(source(closed).sample("boot").await.is_err());

    // Servidor que fala texto puro em vez de TLS/NTS-KE.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        use std::io::Write;
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nnot nts");
        }
    });
    assert!(source(port).sample("boot").await.is_err());
    let _ = handle.join();
}
