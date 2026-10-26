//! 03-T7: transporte REST contra a persona REST/FortiOS do laboratorio de simuladores
//! (`docs/desenvolvimento/lab-sim`, TLS com a PKI de teste). Dados sinteticos; nada de rede real.
//! Exigem o laboratorio no ar e `TARANTULA_LAB_SIM_RUNTIME` (o `.local/lab-sim` que o subiu); sem
//! ele pulam, e com `TARANTULA_TEST_REQUIRE_LAB=1` falham. Nenhum segredo e impresso.

mod collector_rest_support;

use std::{
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    time::Duration,
};

use collector_rest_support::{MIB, TOTAL, publish, trusted_clock};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde_json::json;
use tarantula_agent::{
    collector::{
        Credentials, Status,
        rest::{RestAuth, RestClient, RestCollector, RestConfig, RestError, TlsTrust},
    },
    log::Logger,
};
use tarantula_device_model::sha256;
use zeroize::Zeroizing;

const PORT: u16 = 16443;

/// As personas atendem uma conexao por vez; os testes do laboratorio rodam em fila.
static LAB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Lab {
    runtime: PathBuf,
}

fn lab() -> Option<Lab> {
    let required = std::env::var("TARANTULA_TEST_REQUIRE_LAB").is_ok_and(|v| v == "1");
    let skip = |why: &str| {
        assert!(!required, "laboratorio exigido: {why}");
        eprintln!("PULADO: {why}");
        None
    };
    let Ok(runtime) = std::env::var("TARANTULA_LAB_SIM_RUNTIME") else {
        return skip("TARANTULA_LAB_SIM_RUNTIME ausente");
    };
    if TcpStream::connect_timeout(&addr(), Duration::from_millis(500)).is_err() {
        return skip("persona REST do laboratorio parada");
    }
    Some(Lab {
        runtime: PathBuf::from(runtime),
    })
}

fn addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], PORT))
}

impl Lab {
    fn pem(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.runtime.join("pki").join(name)).expect("PKI de teste do laboratorio")
    }

    fn token(&self) -> Credentials {
        let text = Zeroizing::new(
            std::fs::read_to_string(self.runtime.join("sim/rest-fortios/secret.env"))
                .expect("secret.env"),
        );
        let token = text
            .lines()
            .find_map(|line| line.strip_prefix("TSIM_API_TOKEN="))
            .expect("TSIM_API_TOKEN");
        Credentials {
            password: Some(Zeroizing::new(token.trim().to_owned())),
            ..Credentials::default()
        }
    }

    fn client(&self, trust: TlsTrust, prefixes: &[&str], credentials: &Credentials) -> RestClient {
        let mut config = RestConfig::new(addr(), "tarantula-sim.test", trust);
        config.auth = RestAuth::Bearer;
        config.time = Some(trusted_clock(0));
        config.connect_timeout = Duration::from_secs(10);
        config.read_timeout = Duration::from_secs(10);
        let prefixes: Vec<String> = prefixes.iter().map(|p| (*p).to_owned()).collect();
        RestClient::new(config, &prefixes, credentials, &Logger::stderr()).expect("cliente")
    }

    fn ca(&self) -> TlsTrust {
        TlsTrust::ca_pem(&self.pem("root-ca.crt")).expect("CA de teste")
    }
}

const MONITOR: &str = "/api/v2/monitor";
const STATUS: &str = "/api/v2/monitor/system/status";

#[tokio::test]
async fn the_fortios_persona_answers_through_a_pinned_ca_and_through_the_leaf_fingerprint() {
    let Some(lab) = lab() else { return };
    let _serial = LAB_LOCK.lock().await;
    let token = lab.token();
    let fixture: serde_json::Value = serde_json::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../docs/desenvolvimento/lab-sim/fixtures/fortios/rest/monitor-system-status.json"
        ))
        .expect("fixture"),
    )
    .expect("json da fixture");

    let by_ca = lab.client(lab.ca(), &[MONITOR], &token);
    let body = by_ca.get(STATUS, MIB, TOTAL).await.expect("via CA");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        fixture
    );

    let leaf = CertificateDer::pem_slice_iter(&lab.pem("server.crt"))
        .next()
        .expect("folha")
        .expect("pem");
    let by_pin = lab.client(
        TlsTrust::fingerprint(sha256(leaf.as_ref())),
        &[MONITOR],
        &token,
    );
    assert_eq!(
        by_pin
            .get(STATUS, MIB, TOTAL)
            .await
            .expect("via impressao digital"),
        body
    );
    eprintln!(
        "executado: persona REST FortiOS, {} bytes via CA e via impressao digital",
        body.len()
    );
}

#[tokio::test]
async fn wrong_trust_wrong_token_and_wrong_path_are_refused() {
    let Some(lab) = lab() else { return };
    let _serial = LAB_LOCK.lock().await;
    let token = lab.token();

    // CA de teste NAO relacionada: a persona e recusada e o token nao e enviado
    let rogue = TlsTrust::ca_pem(&lab.pem("rogue-ca.crt")).unwrap();
    assert_eq!(
        lab.client(rogue, &[MONITOR], &token)
            .get(STATUS, MIB, TOTAL)
            .await,
        Err(RestError::UntrustedCertificate("unknown_issuer"))
    );
    // impressao digital de outro certificado
    let mut other = [0_u8; 32];
    other[0] = 1;
    assert_eq!(
        lab.client(TlsTrust::fingerprint(other), &[MONITOR], &token)
            .get(STATUS, MIB, TOTAL)
            .await,
        Err(RestError::PinMismatch)
    );
    // token errado: 401 da persona
    let wrong = Credentials {
        password: Some(Zeroizing::new("wrong-token-Zx9-never-valid".to_owned())),
        ..Credentials::default()
    };
    assert_eq!(
        lab.client(lab.ca(), &[MONITOR], &wrong)
            .get(STATUS, MIB, TOTAL)
            .await,
        Err(RestError::Status(401))
    );
    // rota inexistente: 404; rota fora do prefixo permitido nem sai do AGENT
    let client = lab.client(lab.ca(), &[MONITOR], &token);
    assert_eq!(
        client.get("/api/v2/monitor/nao-existe", MIB, TOTAL).await,
        Err(RestError::Status(404))
    );
    assert_eq!(
        client.get("/api/v2/cmdb/system/global", MIB, TOTAL).await,
        Err(RestError::PathRejected("outside_allowed_prefixes"))
    );
}

#[tokio::test]
async fn the_hostile_routes_redirect_huge_and_deep_are_contained() {
    let Some(lab) = lab() else { return };
    let _serial = LAB_LOCK.lock().await;
    let token = lab.token();
    let client = lab.client(lab.ca(), &[MONITOR], &token);

    assert_eq!(
        client.get("/api/v2/monitor/redirect", MIB, TOTAL).await,
        Err(RestError::Redirect(302)),
        "302 para outro host nao e seguido"
    );
    // 8 MiB: recusado no teto de 1 MiB; transmitido inteiro (e JSON valido) com teto de 16 MiB
    assert_eq!(
        client.get("/api/v2/monitor/huge", MIB, TOTAL).await,
        Err(RestError::ResponseTooLarge)
    );
    let whole = client
        .get("/api/v2/monitor/huge", 16 * MIB, Duration::from_secs(60))
        .await
        .expect("8 MiB dentro do teto de 16 MiB");
    assert!(whole.len() > 8 * MIB);
    // 2000 niveis de JSON
    assert_eq!(
        client.get("/api/v2/monitor/deep", MIB, TOTAL).await,
        Err(RestError::JsonRejected("too_deep"))
    );
}

#[tokio::test]
async fn a_model_flow_collects_the_persona_status_with_facts() {
    let Some(lab) = lab() else { return };
    let _serial = LAB_LOCK.lock().await;
    let published = publish(&json!({
        "schema": "tarantula.model/v1",
        "id": "lab.fortios.rest",
        "identity": {"vendor": "Fortinet", "platform": "FortiOS", "family": "fortigate"},
        "transports": [{"kind": "rest", "port": 443, "allowed_path_prefixes": ["/api/v2/monitor", "/api/v2/cmdb"]}],
        "flows": {"status": {"transport": "rest", "capability": "facts.collect", "steps": [
            {"op": "request", "path": "/api/v2/monitor/system/status", "capture": "status"},
            {"op": "request", "path": "/api/v2/cmdb/system/global", "capture": "global"}
        ]}},
        "facts": {
            "version": {"from": "status.status", "extract": {"by": "json_pointer", "pointer": "/results/version"}},
            "serial": {"from": "status.status", "extract": {"by": "json_pointer", "pointer": "/results/serial"}},
            "alias": {"from": "status.global", "extract": {"by": "json_pointer", "pointer": "/results/alias"}}
        },
        "capabilities": ["facts.collect"],
        "limits": {"max_bytes": 1048576, "max_lines": 10000, "max_duration_ms": 30000, "step_timeout_ms": 10000}
    }));
    let mut config = RestConfig::new(addr(), "tarantula-sim.test", lab.ca());
    config.auth = RestAuth::Bearer;
    config.time = Some(trusted_clock(0));
    let mut collector =
        RestCollector::new(&published, config, lab.token(), &Logger::stderr()).expect("coletor");
    let outcome = collector.run_flow("status").await.expect("fluxo");
    assert_eq!(outcome.status, Status::Complete);
    assert_eq!(
        outcome.facts.get("version").map(String::as_str),
        Some("v7.4.0")
    );
    assert_eq!(
        outcome.facts.get("serial").map(String::as_str),
        Some("FGSIM0000000001")
    );
    assert_eq!(
        outcome.facts.get("alias").map(String::as_str),
        Some("SIM-FGT-01")
    );
    assert!(outcome.missing_facts.is_empty());
    eprintln!(
        "executado: fluxo REST do modelo contra a persona, fatos {:?}",
        outcome.facts
    );
}
