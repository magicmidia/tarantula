//! Catalogo inicial de modelos (03-T19) executado pelo MOTOR DO AGENT contra as personas do
//! laboratorio de simuladores (SSH, Telnet e REST). Fonte dos modelos: `Tarantula-SERVER/models/catalog`;
//! saidas esperadas: `Tarantula-SERVER/models/expectations.json`; fixtures: `docs/desenvolvimento/lab-sim`.
//!
//! * Sem `TARANTULA_LAB_SIM_RUNTIME` o teste pula; com `TARANTULA_TEST_REQUIRE_LAB=1` exige o laboratorio
//!   (personas Telnet so com `TARANTULA_TEST_LAB_TELNET=1`).
//! * Se `TARANTULA_CATALOG_EVIDENCE_OUT` aponta para um arquivo, cada alvo/fluxo acrescenta uma linha JSON
//!   (modelo, hash, persona, hashes das saidas, resultado) que o runner de evidencia
//!   (`docs/desenvolvimento/lab-sim/run_model_evidence.py`) transforma no relatorio E3. Nenhum segredo,
//!   nenhum texto coletado e gravado: so hashes, contagens e codigos.
//! * O SNMP nao passa por aqui: o motor ainda nao executa `snmp_get`/`snmp_walk` (o transporte SNMP existe
//!   mas nao esta ligado ao motor); o runner o sonda com o cliente Net-SNMP do laboratorio e o rotula assim.
//!
//! Simulador nao certifica suporte fisico (DEC-113): passar aqui e "validado em simulador", nunca "suportado".

mod collector_rest_support;
mod ssh_support;

use std::{
    collections::BTreeMap,
    io::Write,
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::{Value, json};
use tarantula_agent::{
    collector::{
        Capture, CollectionOutcome, Collector, Credentials, EngineConfig, Status, Transport,
        TransportError,
        host_keys::HostKeyPolicy,
        normalize_text,
        rest::{RestAuth, RestCollector, RestConfig, TlsTrust},
        ssh::{AlgorithmProfile, SshAuth},
        telnet::{TelnetConfig, TelnetTransport, TransportPolicy},
    },
    log::Logger,
};
use tarantula_device_model::{
    Model, Published, compile, hex, model::TransportKind, parse_source, pattern,
};
use zeroize::Zeroizing;

const SYNTHETIC_PUBLIC_KEY_MARK: &str = "REDACTED-SIM-CHAVE-PUBLICA";
const BOTH: TransportPolicy = TransportPolicy {
    telnet_organization_enabled: true,
    telnet_asset_enabled: true,
};

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

fn runtime() -> Option<PathBuf> {
    std::env::var("TARANTULA_LAB_SIM_RUNTIME")
        .ok()
        .map(PathBuf::from)
}

fn required() -> bool {
    std::env::var("TARANTULA_TEST_REQUIRE_LAB").is_ok_and(|v| v == "1")
}

fn telnet_enabled() -> bool {
    std::env::var("TARANTULA_TEST_LAB_TELNET").is_ok_and(|v| v == "1")
}

fn reachable(port: u16) -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(800),
    )
    .is_ok()
}

fn catalog() -> BTreeMap<String, Published> {
    let dir = repo("Tarantula-SERVER/models/catalog");
    let mut sources = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).expect("catalogo") {
        let path = entry.expect("entrada").path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let bytes = std::fs::read(&path).expect("modelo");
            sources.insert(parse_source(&bytes).expect("fonte").id, bytes);
        }
    }
    let library: BTreeMap<String, Model> = sources
        .iter()
        .map(|(id, bytes)| (id.clone(), parse_source(bytes).expect("fonte")))
        .collect();
    sources
        .iter()
        .map(|(id, bytes)| {
            let published = compile(bytes, &|parent| library.get(parent).cloned())
                .unwrap_or_else(|e| panic!("{id}: {e}"));
            (id.clone(), published)
        })
        .collect()
}

fn expectations() -> Value {
    serde_json::from_slice(
        &std::fs::read(repo("Tarantula-SERVER/models/expectations.json")).expect("expectations"),
    )
    .expect("json")
}

fn fixture_bytes(expectations: &Value, id: &str) -> Vec<u8> {
    let relative = expectations["fixtures"][id]
        .as_str()
        .unwrap_or_else(|| panic!("fixture {id}"));
    std::fs::read(repo("docs/desenvolvimento/lab-sim/fixtures").join(relative)).expect("fixture")
}

fn secrets_of(runtime: &Path, persona: &str) -> BTreeMap<String, String> {
    let text = Zeroizing::new(
        std::fs::read_to_string(runtime.join("sim").join(persona).join("secret.env"))
            .expect("secret.env"),
    );
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

fn credentials_for(secrets: &BTreeMap<String, String>) -> Credentials {
    let pick = |key: &str| secrets.get(key).map(|v| Zeroizing::new(v.clone()));
    Credentials {
        username: pick("TSIM_USER"),
        password: pick("TSIM_PASSWORD"),
        enable_secret: pick("TSIM_ENABLE_PASSWORD"),
    }
}

/// Valores que nunca podem aparecer em nada que o motor devolve.
fn secret_values(secrets: &BTreeMap<String, String>) -> Vec<String> {
    secrets
        .iter()
        .filter(|(k, v)| {
            (k.contains("PASSWORD") || k.contains("TOKEN") || k.contains("COMMUNITY"))
                && v.len() >= 6
        })
        .map(|(_, v)| v.clone())
        .collect()
}

/// Marcadores de pagina que as personas escrevem (um por familia).
const PERSONA_PAGER_MARKS: [&str; 4] = ["--More--", "-- MORE --", "---- More ----", "---(more)---"];

/// ADAPTACAO DE TESTE, declarada no relatorio: as personas paginam como um filtro de linhas (escrevem
/// o marcador SEGUIDO DE NOVA LINHA e esperam uma LINHA do cliente), enquanto um pager de terminal deixa
/// o marcador como linha em andamento e avanca com uma tecla. Esta casca faz o que o terminal faria:
/// engole a quebra de linha depois de um marcador conhecido, entrega a tecla do modelo ao persona como
/// Enter e apaga o marcador (CR, espacos, CR) antes do proximo dado. Nao toca em mais nada; o
/// transporte e o motor sao os do produto. Sem ela, nenhum `config.collect` com pagina e exercitavel
/// nestas personas.
struct PagerShim<T> {
    inner: T,
    line: Vec<u8>,
    out: std::collections::VecDeque<u8>,
    armed: Option<usize>,
    erase: Option<usize>,
}

impl<T> PagerShim<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            line: Vec::new(),
            out: std::collections::VecDeque::new(),
            armed: None,
            erase: None,
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        if let Some(width) = self.erase.take() {
            self.out.push_back(b'\r');
            self.out.extend(std::iter::repeat_n(b' ', width));
            self.out.push_back(b'\r');
        }
        for &byte in bytes {
            let is_mark = PERSONA_PAGER_MARKS
                .iter()
                .any(|m| m.as_bytes() == self.line.as_slice());
            match byte {
                b'\r' | b'\n' if is_mark => {
                    if byte == b'\n' {
                        self.armed = Some(self.line.len());
                        self.line.clear();
                    }
                }
                b'\n' => {
                    self.line.clear();
                    self.out.push_back(byte);
                }
                _ => {
                    self.line.push(byte);
                    self.out.push_back(byte);
                }
            }
        }
    }
}

impl<T: Transport> Transport for PagerShim<T> {
    async fn send_line(&mut self, line: &str) -> Result<(), TransportError> {
        self.inner.send_line(line).await
    }

    async fn send_key(&mut self, _key: &str) -> Result<(), TransportError> {
        self.erase = self.armed.take();
        self.inner.send_line("").await
    }

    async fn read_chunk(
        &mut self,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        loop {
            if !self.out.is_empty() {
                let count = self.out.len().min(max_bytes.max(1));
                return Ok(self.out.drain(..count).collect());
            }
            let chunk = self.inner.read_chunk(max_bytes, timeout).await?;
            self.feed(&chunk);
        }
    }

    async fn close(&mut self) {
        self.inner.close().await;
    }
}

struct Target {
    model_id: String,
    transport: TransportKind,
    persona: String,
    port: u16,
    auth: String,
    legacy: bool,
}

fn targets(expectations: &Value) -> Vec<Target> {
    let mut out = Vec::new();
    for (model_id, personas) in expectations["personas"].as_object().expect("personas") {
        for (kind, spec) in personas.as_object().expect("persona") {
            let transport = match kind.as_str() {
                "ssh" => TransportKind::Ssh,
                "telnet" => TransportKind::Telnet,
                "rest" => TransportKind::Rest,
                _ => continue, // SNMP: ver o cabecalho
            };
            out.push(Target {
                model_id: model_id.clone(),
                transport,
                persona: spec["persona"].as_str().expect("persona").to_owned(),
                port: u16::try_from(spec["port"].as_u64().expect("porta")).expect("porta"),
                auth: spec["auth"].as_str().unwrap_or("password").to_owned(),
                legacy: spec["profile"].as_str() == Some("legacy"),
            });
        }
    }
    out
}

fn engine() -> EngineConfig {
    EngineConfig {
        settle: Duration::from_millis(250),
        chunk_bytes: 4096,
    }
}

/// Confere uma coleta contra a fixture e os fatos esperados. `Err` = motivo curto, sem texto coletado.
fn judge(
    published: &Published,
    flow: &str,
    expected: &Value,
    expectations: &Value,
    outcome: &CollectionOutcome,
    secrets: &[String],
    json_body: bool,
) -> Result<Value, String> {
    if outcome.status != Status::Complete {
        return Err("coleta nao completa".into());
    }
    if outcome.model_sha256 != published.sha256 {
        return Err("hash do modelo da coleta difere do publicado".into());
    }
    let capture: &Capture = match outcome.captures.as_slice() {
        [only] => only,
        // fluxos de leitura do catalogo tem uma captura; mais de uma exigiria uma fixture por captura
        other => return Err(format!("{} capturas (esperada 1)", other.len())),
    };
    if !capture.complete {
        return Err("captura incompleta".into());
    }
    let fixture = fixture_bytes(expectations, expected["fixture"].as_str().expect("fixture"));
    if json_body {
        let got: Value =
            serde_json::from_slice(&capture.raw).map_err(|_| "corpo nao e JSON".to_owned())?;
        let want: Value = serde_json::from_slice(&fixture).expect("fixture JSON");
        if got != want {
            return Err("corpo JSON difere da fixture".into());
        }
    } else {
        let volatile: Vec<regex::Regex> = published
            .model
            .normalization
            .volatile_lines
            .iter()
            .map(|p| pattern::compile(p).expect("volatil"))
            .collect();
        if capture.normalized != normalize_text(&fixture, &volatile) {
            return Err("representacao normalizada difere da fixture".into());
        }
    }
    // Segredos conhecidos e marcas sinteticas nunca saem na representacao sanitizada.
    if capture
        .sanitized
        .lines()
        .any(|l| l.contains("REDACTED-SIM-") && !l.contains(SYNTHETIC_PUBLIC_KEY_MARK))
    {
        return Err("segredo sintetico sobrou na representacao sanitizada".into());
    }
    let everything = format!(
        "{outcome:?} {} {} {}",
        String::from_utf8_lossy(&capture.raw),
        capture.normalized,
        capture.sanitized
    );
    if secrets.iter().any(|s| everything.contains(s.as_str())) {
        return Err("credencial apareceu na saida do motor".into());
    }
    let want: BTreeMap<String, String> = expected["facts"]
        .as_object()
        .expect("fatos")
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().expect("valor").to_owned()))
        .collect();
    if outcome.facts != want {
        let differing: Vec<&String> = want
            .keys()
            .chain(outcome.facts.keys())
            .filter(|name| want.get(*name) != outcome.facts.get(*name))
            .collect();
        return Err(format!("fatos diferentes dos esperados: {differing:?}"));
    }
    if !outcome.missing_facts.is_empty() {
        return Err(format!("fatos ausentes: {:?}", outcome.missing_facts));
    }
    Ok(json!({
        "flow": flow,
        "capture": capture.name,
        "bytes_raw": capture.raw.len(),
        "scrubbed": capture.scrubbed,
        "raw_sha256": hex(&capture.hashes.raw),
        "normalized_sha256": hex(&capture.hashes.normalized),
        "sanitized_sha256": hex(&capture.hashes.sanitized),
        "facts": outcome.facts,
        "pages": outcome.steps_log.iter().map(|s| s.pages).max().unwrap_or(0),
        "steps": outcome.steps_log.len(),
    }))
}

struct Ctx<'a> {
    target: &'a Target,
    published: &'a Published,
    expectations: &'a Value,
    secrets: Vec<String>,
}

impl Ctx<'_> {
    fn record(&self, flow: &str, result: Result<Value, String>) -> Value {
        let mut base = json!({
            "kind": "run",
            "model_id": self.target.model_id,
            "model_sha256": self.published.sha256_hex(),
            "transport": self.target.transport.as_str(),
            "persona": self.target.persona,
            "flow": flow,
        });
        let extra = match result {
            Ok(detail) => json!({"status": "passed", "detail": detail}),
            Err(why) => json!({"status": "failed", "reason": why}),
        };
        base.as_object_mut()
            .expect("objeto")
            .extend(extra.as_object().expect("objeto").clone());
        base
    }

    fn flows(&self) -> Vec<(String, Value)> {
        let model = &self.published.model;
        self.expectations["flows"][&self.target.model_id]
            .as_object()
            .expect("fluxos")
            .iter()
            .filter(|(name, _)| {
                model
                    .flows
                    .get(*name)
                    .is_some_and(|f| f.transport == self.target.transport)
            })
            .map(|(n, v)| (n.clone(), v.clone()))
            .collect()
    }

    fn not_executed(&self, why: &str) -> Vec<Value> {
        self.flows()
            .into_iter()
            .map(|(flow, _)| {
                json!({"kind": "run", "model_id": self.target.model_id, "model_sha256": self.published.sha256_hex(),
                       "transport": self.target.transport.as_str(), "persona": self.target.persona,
                       "flow": flow, "status": "not_executed", "reason": why})
            })
            .collect()
    }
}

async fn run_session<T: Transport>(
    ctx: &Ctx<'_>,
    transport: T,
    credentials: Credentials,
) -> Vec<Value> {
    let mut out = Vec::new();
    let mut collector = match Collector::new(ctx.published, transport, credentials, engine()) {
        Ok(collector) => collector,
        Err(error) => {
            return vec![ctx.record("*", Err(format!("Collector::new: {}", error.code())))];
        }
    };
    let mut aborted = false;
    for (flow, expected) in ctx.flows() {
        if aborted {
            out.push(json!({"kind": "run", "model_id": ctx.target.model_id, "model_sha256": ctx.published.sha256_hex(),
                "transport": ctx.target.transport.as_str(), "persona": ctx.target.persona, "flow": flow,
                "status": "not_executed", "reason": "sessao abortada por falha anterior"}));
            continue;
        }
        let result = match collector.run_flow(&flow).await {
            Ok(outcome) => judge(
                ctx.published,
                &flow,
                &expected,
                ctx.expectations,
                &outcome,
                &ctx.secrets,
                false,
            ),
            Err(failure) => {
                if std::env::var("TARANTULA_CATALOG_DEBUG").is_ok() {
                    for c in &failure.partial.captures {
                        let raw = String::from_utf8_lossy(&c.raw).into_owned();
                        let tail: String = raw
                            .chars()
                            .rev()
                            .take(400)
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .collect();
                        eprintln!("DEBUG {} raw={}B tail={:?}", c.name, c.raw.len(), tail);
                    }
                    eprintln!("DEBUG steps {:?}", failure.partial.steps_log);
                }
                Err(format!("run_flow: {}", failure.error.code()))
            }
        };
        aborted = result.is_err();
        out.push(ctx.record(&flow, result));
    }
    collector.close().await;
    out
}

async fn run_ssh(ctx: &Ctx<'_>, runtime: &Path, secrets: &BTreeMap<String, String>) -> Vec<Value> {
    let target = ctx.target;
    let dir = tempfile::tempdir().expect("dir");
    let store = ssh_support::open_store(dir.path()).await;
    let mut config = ssh_support::config(target.port);
    if target.legacy {
        config.profile = AlgorithmProfile::Legacy;
    }
    ssh_support::learn_and_approve(&store, ssh_support::ASSET, &config).await;
    config.known_host_key_algorithms =
        ssh_support::binding(&store, ssh_support::ASSET, HostKeyPolicy::Deny)
            .approved_algorithms()
            .await
            .expect("algoritmos aprovados");
    let credentials = credentials_for(secrets);
    let auth = if target.auth == "public_key" {
        let key = Zeroizing::new(
            std::fs::read_to_string(runtime.join("sim").join("clients").join("id_ed25519"))
                .expect("chave"),
        );
        SshAuth::PublicKey {
            username: credentials.username.clone().expect("usuario"),
            private_key: key,
            passphrase: None,
        }
    } else {
        SshAuth::password_from(&credentials).expect("credenciais")
    };
    let transport = match ssh_support::connect(
        &store,
        ssh_support::ASSET,
        HostKeyPolicy::Deny,
        &config,
        &auth,
        3,
        ssh_support::NOW,
    )
    .await
    {
        Ok(transport) => transport,
        Err(error) => {
            return ctx
                .flows()
                .iter()
                .map(|(f, _)| ctx.record(f, Err(format!("ssh: {error:?}"))))
                .collect();
        }
    };
    run_session(ctx, PagerShim::new(transport), credentials).await
}

async fn run_telnet(ctx: &Ctx<'_>, secrets: &BTreeMap<String, String>) -> Vec<Value> {
    let logger = Logger::stderr();
    let address = SocketAddr::from(([127, 0, 0, 1], ctx.target.port));
    let transport =
        match TelnetTransport::connect(address, &BOTH, &logger, TelnetConfig::default()).await {
            Ok(transport) => transport,
            Err(error) => {
                return ctx
                    .flows()
                    .iter()
                    .map(|(f, _)| ctx.record(f, Err(format!("telnet: {error:?}"))))
                    .collect();
            }
        };
    run_session(ctx, PagerShim::new(transport), credentials_for(secrets)).await
}

async fn run_rest(ctx: &Ctx<'_>, runtime: &Path, secrets: &BTreeMap<String, String>) -> Vec<Value> {
    let ca = std::fs::read(runtime.join("pki").join("root-ca.crt")).expect("CA de teste");
    let address = SocketAddr::from(([127, 0, 0, 1], ctx.target.port));
    let mut config = RestConfig::new(
        address,
        "tarantula-sim.test",
        TlsTrust::ca_pem(&ca).expect("CA"),
    );
    config.auth = RestAuth::Bearer;
    config.time = Some(collector_rest_support::trusted_clock(0));
    let token = Credentials {
        password: secrets
            .get("TSIM_API_TOKEN")
            .map(|v| Zeroizing::new(v.clone())),
        ..Credentials::default()
    };
    let mut collector = match RestCollector::new(ctx.published, config, token, &Logger::stderr()) {
        Ok(collector) => collector,
        Err(error) => {
            return vec![ctx.record("*", Err(format!("RestCollector::new: {}", error.code())))];
        }
    };
    let mut out = Vec::new();
    for (flow, expected) in ctx.flows() {
        let result = match collector.run_flow(&flow).await {
            Ok(outcome) => judge(
                ctx.published,
                &flow,
                &expected,
                ctx.expectations,
                &outcome,
                &ctx.secrets,
                true,
            ),
            Err(failure) => Err(format!("run_flow: {}", failure.error.code())),
        };
        out.push(ctx.record(&flow, result));
    }
    out
}

#[tokio::test]
async fn the_catalog_models_collect_from_the_lab_personas_with_the_agent_engine() {
    let Some(runtime) = runtime() else {
        assert!(
            !required(),
            "laboratorio exigido: TARANTULA_LAB_SIM_RUNTIME ausente"
        );
        eprintln!("PULADO: TARANTULA_LAB_SIM_RUNTIME ausente");
        return;
    };
    let catalog = catalog();
    let expectations = expectations();
    let mut records: Vec<Value> = Vec::new();
    // Declaracao do catalogo: o runner cruza com as execucoes para rotular o que nao foi homologado.
    for (id, published) in &catalog {
        let transports: Vec<&str> = published
            .model
            .transports
            .iter()
            .map(|t| t.kind.as_str())
            .collect();
        let flows: BTreeMap<&str, &str> = published
            .model
            .flows
            .iter()
            .map(|(n, f)| (n.as_str(), f.transport.as_str()))
            .collect();
        records.push(json!({"kind": "model", "model_id": id, "model_sha256": published.sha256_hex(),
            "family": published.model.identity.family, "transports": transports, "flows": flows,
            "extends": published.model.resolved.as_ref().map(|r| r.from.iter().map(|p| p.id.clone()).collect::<Vec<_>>())}));
    }
    for target in targets(&expectations) {
        if std::env::var("TARANTULA_CATALOG_ONLY").is_ok_and(|only| only != target.model_id) {
            continue;
        }
        let published = catalog
            .get(&target.model_id)
            .unwrap_or_else(|| panic!("{}", target.model_id));
        let secrets_map = secrets_of(&runtime, &target.persona);
        let ctx = Ctx {
            target: &target,
            published,
            expectations: &expectations,
            secrets: secret_values(&secrets_map),
        };
        let produced = if target.transport == TransportKind::Telnet && !telnet_enabled() {
            ctx.not_executed(
                "personas Telnet do laboratorio nao habilitadas (TARANTULA_TEST_LAB_TELNET=1)",
            )
        } else if !reachable(target.port) {
            assert!(
                !(required() && target.transport != TransportKind::Telnet),
                "laboratorio exigido: persona {} parada",
                target.persona
            );
            ctx.not_executed("persona parada")
        } else {
            let run = async {
                match target.transport {
                    TransportKind::Ssh => run_ssh(&ctx, &runtime, &secrets_map).await,
                    TransportKind::Telnet => run_telnet(&ctx, &secrets_map).await,
                    TransportKind::Rest => run_rest(&ctx, &runtime, &secrets_map).await,
                    TransportKind::Snmp => Vec::new(),
                }
            };
            run.await
        };
        for record in &produced {
            eprintln!(
                "{} {} {} {} {}",
                record["status"].as_str().unwrap_or("?"),
                target.model_id,
                target.transport.as_str(),
                record["flow"].as_str().unwrap_or("?"),
                record["reason"].as_str().unwrap_or("")
            );
        }
        records.extend(produced);
    }
    if let Ok(out) = std::env::var("TARANTULA_CATALOG_EVIDENCE_OUT") {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&out)
            .expect("saida de evidencia");
        for record in &records {
            writeln!(file, "{record}").expect("grava");
        }
    }
    let runs: Vec<&Value> = records.iter().filter(|r| r["kind"] == "run").collect();
    let failed: Vec<String> = runs
        .iter()
        .filter(|r| r["status"] == "failed")
        .map(|r| {
            format!(
                "{} {} {}: {}",
                r["model_id"], r["transport"], r["flow"], r["reason"]
            )
        })
        .collect();
    assert!(failed.is_empty(), "coletas que falharam: {failed:#?}");
    let passed = runs.iter().filter(|r| r["status"] == "passed").count();
    assert!(!required() || passed > 0, "nenhuma coleta executada");
    eprintln!("executado: {passed} fluxos contra as personas do laboratorio");
}
