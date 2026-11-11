//! TLS of the client, in loopback, with throwaway certificates made by `openssl` (one day of life, as in the
//! S3 and notification suites of the SERVER). The pairs: an authority the client does not know is refused
//! and the same authority given as `ca_pem` is accepted; a certificate for another name is refused; and in
//! every refusal NOTHING of the request reached the server (the handshake failed first), nothing was
//! repeated, and the credential was not sent.

mod support;

use std::{path::Path, process::Command, sync::Arc};

use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use support::{Answer, Fake, Plan, SITE, TOKEN, client_with};
use tarantula_api_client::{Client, Config, ConfigError, Error, Secret, TlsFailure, TransportKind};
use tokio_rustls::TlsAcceptor;

fn openssl(directory: &Path, arguments: &[&str]) {
    let result = Command::new("openssl")
        .current_dir(directory)
        .args(arguments)
        .output()
        .expect("OpenSSL must be installed to generate the disposable test certificates");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

struct Authority {
    dir: tempfile::TempDir,
    name: String,
}

impl Authority {
    fn new(name: &str) -> Self {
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
                &format!("{name}.key"),
                "-out",
                &format!("{name}.pem"),
                "-subj",
                &format!("/CN=Tarantula-Api-Client-Test-{name}"),
                "-days",
                "1",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
        Self {
            dir,
            name: name.to_owned(),
        }
    }

    fn pem(&self) -> Vec<u8> {
        std::fs::read(self.dir.path().join(format!("{}.pem", self.name))).unwrap()
    }

    /// A server certificate for `names` (`IP:127.0.0.1`, `DNS:...`), signed by this authority.
    fn issue(&self, label: &str, names: &str) -> (CertificateDer<'static>, Vec<u8>) {
        let directory = self.dir.path();
        let (key, csr, pem, ext) = (
            format!("{label}.key"),
            format!("{label}.csr"),
            format!("{label}.pem"),
            format!("{label}.ext"),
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
                "/CN=server",
            ],
        );
        std::fs::write(
            directory.join(&ext),
            format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName={names}\n"),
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
                &format!("{}.pem", self.name),
                "-CAkey",
                &format!("{}.key", self.name),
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
            CertificateDer::from_pem_slice(&read(&pem)).unwrap(),
            read(&key),
        )
    }
}

fn acceptor(certificate: (CertificateDer<'static>, Vec<u8>)) -> TlsAcceptor {
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.0],
                PrivateKeyDer::from_pem_slice(&certificate.1).unwrap(),
            )
            .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

async fn tls_server(authority: &Authority, names: &str) -> Fake {
    let accepted = acceptor(authority.issue("server", names));
    Fake::start_tls(accepted, |_| {
        Plan::Answer(Answer::json(200, SITE).header("etag", "\"3\""))
    })
    .await
}

fn tls_failure(error: &Error) -> Option<TlsFailure> {
    match error {
        Error::Transport(failure) => match failure.kind {
            TransportKind::Tls(kind) => {
                assert!(
                    !failure.request_may_have_been_sent,
                    "a TLS failure happens before the request"
                );
                Some(kind)
            }
            _ => None,
        },
        _ => None,
    }
}

#[tokio::test]
async fn an_authority_the_client_does_not_know_is_refused_and_given_as_ca_it_is_accepted() {
    let authority = Authority::new("trusted");
    let server = tls_server(&authority, "IP:127.0.0.1,DNS:localhost").await;

    // Unknown root: refused, once (a certificate problem is not repeated), before anything is sent.
    let unknown = client_with(&server.url(), Some(TOKEN), |config| config);
    let error = unknown
        .get_site("org", "s-1")
        .await
        .expect_err("unknown root");
    assert_eq!(
        tls_failure(&error),
        Some(TlsFailure::UnknownIssuer),
        "{error:?}"
    );
    let error = unknown
        .create_site(
            "org",
            &tarantula_api_client::models::SiteInput {
                name: "x".into(),
                description: None,
                cidrs: None,
            },
        )
        .await
        .expect_err("unknown root");
    assert_eq!(
        tls_failure(&error),
        Some(TlsFailure::UnknownIssuer),
        "{error:?}"
    );
    assert_eq!(
        server.requests().len(),
        0,
        "no request, so no credential, reached a server that was not trusted"
    );
    assert_eq!(
        server.connections.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "one handshake per call: not repeated"
    );

    // Another authority than the one that signed: still refused.
    let rogue = Authority::new("rogue");
    let wrong = client_with(&server.url(), Some(TOKEN), |config| {
        config.ca_pem(rogue.pem())
    });
    let error = wrong.get_site("org", "s-1").await.expect_err("wrong root");
    assert_eq!(
        tls_failure(&error),
        Some(TlsFailure::UnknownIssuer),
        "{error:?}"
    );

    // Control: the right authority as `ca_pem`; and the credential then travels, over TLS.
    let right = client_with(&server.url(), Some(TOKEN), |config| {
        config.ca_pem(authority.pem())
    });
    right
        .get_site("org", "s-1")
        .await
        .expect("trusted authority");
    let seen = server.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    // By name as well as by address (the certificate carries both).
    let by_name = format!("https://localhost:{}", server.addr.port());
    client_with(&by_name, Some(TOKEN), |config| {
        config.ca_pem(authority.pem())
    })
    .get_site("org", "s-1")
    .await
    .expect("localhost");
}

#[tokio::test]
async fn a_certificate_for_another_name_is_refused_even_from_a_trusted_authority() {
    let authority = Authority::new("trusted");
    let server = tls_server(&authority, "DNS:other.example").await;
    let client = client_with(&server.url(), Some(TOKEN), |config| {
        config.ca_pem(authority.pem())
    });
    let error = client
        .get_site("org", "s-1")
        .await
        .expect_err("name mismatch");
    assert_eq!(
        tls_failure(&error),
        Some(TlsFailure::NameMismatch),
        "{error:?}"
    );
    assert_eq!(server.requests().len(), 0);
    // Control: the same authority with a certificate for the name used is accepted.
    let good = tls_server(&authority, "IP:127.0.0.1").await;
    client_with(&good.url(), Some(TOKEN), |config| {
        config.ca_pem(authority.pem())
    })
    .get_site("org", "s-1")
    .await
    .expect("name matches");
}

#[test]
fn a_ca_file_that_holds_no_certificate_is_a_configuration_error_not_silence() {
    let build = |pem: &[u8]| {
        Client::new(
            Config::new("https://server.example")
                .unwrap()
                .credential(Secret::new(TOKEN), None)
                .unwrap()
                .ca_pem(pem.to_vec()),
        )
    };
    for bad in [
        &b""[..],
        b"not a pem",
        b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
    ] {
        assert!(
            matches!(build(bad), Err(Error::Config(ConfigError::InvalidCaFile))),
            "{bad:?}"
        );
    }
    // Control: a real certificate is accepted.
    let authority = Authority::new("trusted");
    assert!(build(&authority.pem()).is_ok());
}
