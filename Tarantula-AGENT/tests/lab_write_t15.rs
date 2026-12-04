//! LAB2 (13/11/2026), "E3 com persona de escrita" da OND-04 (04-T6/T15): o AGENT inteiro (o `JobSync` real, a porta
//! `write_gate`, o pacote assinado instalado, o cofre local, o SQLite por organizacao, os conectores Telnet e SSH de
//! verdade) executa uma mudanca `change.apply` contra a PERSONA DE ESCRITA do laboratorio (`lab-write-ios`, rotulo
//! `lab`: muta VLANs em memoria e as mostra em `show running-config`; NAO e Cisco IOS nem equipamento de fabricante,
//! DEC-016/113). O modelo e o MODELO DE LABORATORIO `docs/desenvolvimento/lab-sim/models/lab.write-ios.*.json`, fora do
//! catalogo de producao. E3: "validado em simulador", nunca equipamento.
//!
//! O que se exige do ambiente (sem ele o teste pula; com `TARANTULA_TEST_REQUIRE_LAB=1` falha):
//! `TARANTULA_LAB_SIM_RUNTIME` (o `.local/lab-sim`), `lab_sim.py up --telnet` (Telnet `tarantula-sim-telnet-lab-write`,
//! 16326, e SSH `tarantula-sim-ssh-lab-write`, 16240). O estado da persona vive no processo dela e as mudancas deste
//! arquivo usam VLANs proprias de cada teste; o teste SSH reinicia o contêiner para trocar a chave de host.
//!
//! Cada cenario tem controle positivo (a mesma mudanca, valida, aplica) e a leitura de volta e INDEPENDENTE: uma sessao
//! nova do conector le o estado da persona e o hash dela precisa ser o `post_sha256` que o AGENT relatou.

mod change_support;
mod collector_support;
mod ssh_support;

use std::{
    collections::BTreeMap,
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

use change_support::{AGENT, AuthSpec, NOW, public, signer, trusted};
use collector_support::publish;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tarantula_agent::{
    change_executor::Plan,
    collector::{
        Collector, Credentials, EngineConfig, Transport,
        host_keys::HostKeyPolicy,
        ssh::SshAuth,
        telnet::{TelnetConfig, TelnetTransport, TransportPolicy},
    },
    credential_bundle::BundleVerifier,
    intent_log::{self, Intent, State},
    jobs::{JobConfig, JobSync, OrgJobs},
    log::Logger,
    package::{PackageVerifier, accept, key_id_of},
    protocol::{
        AssetAssignment, ChangeParam, ChangeStep, CredentialReference, ExpirationPolicy,
        JobAssignment, OperationPackage, OperationPackageBody,
    },
    spool::{OrganizationId, OrganizationStore},
    trusted_time::TrustedTime,
    vault::{
        CredentialSource, ExpirationScope, LocalVault, OrganizationVaultPolicy, TimeSource,
        VaultMode,
    },
    write_gate::WriteVerifier,
};
use tarantula_contracts::{
    change::{ChangeResult, Outcome, parse_report},
    operation_package::{codec::encode_body, signing_input},
};
use tarantula_device_model::{Published, hex, sha256};
use zeroize::Zeroizing;

const ORG: &str = "org-a";
const ASSET: &str = "asset-1";
const TELNET_PERSONA: &str = "telnet-lab-write";
const SSH_PERSONA: &str = "ssh-lab-write";
const SSH_CONTAINER: &str = "tarantula-sim-ssh-lab-write";
const TELNET_CONTAINER: &str = "tarantula-sim-telnet-lab-write";
const SSH_STATE_FILE: &str = "/tmp/tsim-state-lab-write-ios.json";
// A persona de escrita no estilo IOS que prova a acao `set_vlan` declarada nos modelos `cisco.ios*` do CATALOGO.
const CISCO_TELNET_CONTAINER: &str = "tarantula-sim-telnet-cisco-write";
const CISCO_SSH_CONTAINER: &str = "tarantula-sim-ssh-cisco-write";
const CISCO_STATE_FILE: &str = "/tmp/tsim-state-cisco-ios-write.json";
const BOTH: TransportPolicy = TransportPolicy {
    telnet_organization_enabled: true,
    telnet_asset_enabled: true,
};

fn telnet_port() -> u16 {
    std::env::var("TARANTULA_LAB_WRITE_TELNET_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(16326)
}

fn ssh_port() -> u16 {
    std::env::var("TARANTULA_LAB_WRITE_SSH_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(16240)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Telnet,
    Ssh,
    CiscoTelnet,
    CiscoSsh,
}

impl Kind {
    fn port(self) -> u16 {
        match self {
            Self::Telnet => telnet_port(),
            Self::Ssh => ssh_port(),
            Self::CiscoTelnet => cisco_port("TARANTULA_LAB_CISCO_WRITE_TELNET_PORT", 16327),
            Self::CiscoSsh => cisco_port("TARANTULA_LAB_CISCO_WRITE_SSH_PORT", 16241),
        }
    }

    fn persona(self) -> &'static str {
        match self {
            Self::Telnet => TELNET_PERSONA,
            Self::Ssh => SSH_PERSONA,
            Self::CiscoTelnet => "telnet-cisco-write",
            Self::CiscoSsh => "ssh-cisco-write",
        }
    }

    fn name(self) -> &'static str {
        if self.is_telnet() { "telnet" } else { "ssh" }
    }

    fn is_telnet(self) -> bool {
        matches!(self, Self::Telnet | Self::CiscoTelnet)
    }

    /// A persona e a do catalogo (login com `enable`) e o modelo e o do CATALOGO, nao o de laboratorio.
    fn is_catalog(self) -> bool {
        matches!(self, Self::CiscoTelnet | Self::CiscoSsh)
    }
}

fn cisco_port(variable: &str, default: u16) -> u16 {
    std::env::var(variable)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// O modelo de laboratorio (o mesmo arquivo que o SERVER publicaria), compilado pelo crate do modelo.
fn model(kind: Kind) -> Arc<Published> {
    if kind.is_catalog() {
        return catalog_model(if kind.is_telnet() {
            "cisco.ios.telnet"
        } else {
            "cisco.ios"
        });
    }
    let path = format!(
        "{}/../docs/desenvolvimento/lab-sim/models/lab.write-ios.{}.json",
        env!("CARGO_MANIFEST_DIR"),
        kind.name()
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
    Arc::new(publish(
        &serde_json::from_str(&text).expect("json do modelo"),
    ))
}

/// O modelo do CATALOGO de producao (o arquivo que o SERVER publica), com a heranca `extends` resolvida pelas fontes do
/// proprio catalogo: e ele, nao uma copia de laboratorio, que a mudanca executa.
fn catalog_model(id: &str) -> Arc<Published> {
    let dir = format!(
        "{}/../Tarantula-SERVER/models/catalog",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut sources = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).expect("catalogo") {
        let path = entry.expect("entrada").path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            let bytes = std::fs::read(&path).expect("modelo");
            let source = tarantula_device_model::parse_source(&bytes).expect("fonte");
            sources.insert(source.id, bytes);
        }
    }
    let library: BTreeMap<_, _> = sources
        .iter()
        .map(|(id, bytes)| {
            (
                id.clone(),
                tarantula_device_model::parse_source(bytes).expect("fonte"),
            )
        })
        .collect();
    let published =
        tarantula_device_model::compile(&sources[id], &|parent| library.get(parent).cloned())
            .unwrap_or_else(|error| panic!("{id}: {error}"));
    Arc::new(published)
}

fn engine() -> EngineConfig {
    EngineConfig {
        settle: Duration::from_millis(250),
        chunk_bytes: 4096,
    }
}

struct Clock(Mutex<Option<TrustedTime>>);

impl TimeSource for Clock {
    fn now(&self) -> Option<TrustedTime> {
        *self.0.lock().unwrap()
    }
}

/// Os segredos REAIS da persona (lidos de `.local/lab-sim`, nunca impressos).
struct Secrets {
    user: Zeroizing<String>,
    password: Zeroizing<String>,
    enable: Option<Zeroizing<String>>,
}

fn secrets(lab: &ssh_support::Lab, kind: Kind) -> Secrets {
    Secrets {
        user: lab.secret(kind.persona(), "TSIM_USER"),
        password: lab.secret(kind.persona(), "TSIM_PASSWORD"),
        enable: kind
            .is_catalog()
            .then(|| lab.secret(kind.persona(), "TSIM_ENABLE_PASSWORD")),
    }
}

fn credentials(secrets: &Secrets) -> Credentials {
    Credentials {
        username: Some(Zeroizing::new((*secrets.user).clone())),
        password: Some(Zeroizing::new((*secrets.password).clone())),
        enable_secret: secrets
            .enable
            .as_ref()
            .map(|enable| Zeroizing::new((**enable).clone())),
    }
}

// ---------------------------------------------------------------------------------------------
// O AGENT
// ---------------------------------------------------------------------------------------------

struct Agent {
    _dir: tempfile::TempDir,
    store: Arc<OrganizationStore>,
    jobs: JobSync,
    log: Arc<Mutex<Vec<u8>>>,
}

fn signed_package(kind: Kind) -> OperationPackage {
    let body = encode_body(&OperationPackageBody {
        agent_instance_id: AGENT.to_vec(),
        organization_id: ORG.as_bytes().to_vec(),
        package_revision: 1,
        binding_revision: 1,
        issued_at_unix_seconds: NOW - 10,
        valid_until_unix_seconds: NOW + 30 * 86_400,
        expiration_policy: ExpirationPolicy::AffectedOperations as i32,
        telnet_organization_enabled: kind.is_telnet(),
        assets: vec![AssetAssignment {
            asset_id: ASSET.into(),
            site_id: String::new(),
            telnet_asset_enabled: kind.is_telnet(),
            ..Default::default()
        }],
        credentials: vec![CredentialReference {
            asset_id: ASSET.into(),
            credential_id: "cred-1".into(),
            priority: 1,
            secret_revision: 1,
            expires_at_unix_seconds: 0,
        }],
        ..Default::default()
    });
    let signature = signer(1).sign(&signing_input(&body)).as_ref().to_vec();
    OperationPackage {
        body,
        signature,
        key_id: key_id_of(&public(1)).to_vec(),
    }
}

/// Um AGENT novo (diretorio proprio) com o pacote assinado, a credencial da persona no cofre e, no SSH, a chave de host
/// que a persona apresenta AGORA aprovada (o fluxo do administrador).
async fn agent(kind: Kind, secrets: &Secrets, approve_host_key: bool) -> Agent {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let key = Zeroizing::new([7_u8; 32]);
    let store = Arc::new(
        OrganizationStore::open(&root, OrganizationId::new(ORG).unwrap(), key.clone())
            .await
            .unwrap(),
    );
    let vault = LocalVault::open(&root, OrganizationId::new(ORG).unwrap(), &key)
        .await
        .unwrap();
    let installed = trusted(NOW, NOW);
    let (_, outcome) = accept(
        &store,
        &PackageVerifier::new(public(1), AGENT),
        &signed_package(kind),
        &move || Some(installed),
    )
    .await;
    outcome.expect("the package installs");
    let kind_name = if kind.is_telnet() {
        "telnet_password"
    } else {
        "ssh_password"
    };
    let enable = secrets
        .enable
        .as_ref()
        .map(|enable| format!(r#","enable_secret":"{}""#, **enable))
        .unwrap_or_default();
    vault
        .store(
            "cred-1",
            1,
            NOW - 10,
            NOW + 30 * 86_400,
            format!(
                r#"{{"v":1,"type":"{kind_name}","username":"{}","secret":{{"password":"{}"{enable}}}}}"#,
                *secrets.user, *secrets.password
            )
            .as_bytes(),
        )
        .await
        .expect("the credential is stored");
    if !kind.is_telnet() && approve_host_key {
        ssh_support::learn_and_approve(&store, ASSET, &ssh_support::config(kind.port())).await;
    }
    let credentials = CredentialSource::new(
        OrganizationVaultPolicy {
            mode: VaultMode::LocalOnly,
            expiration: ExpirationScope::AffectedOperations,
        },
        Some(vault),
        None,
    )
    .unwrap();
    let (logger, log) = Logger::memory();
    let time: Arc<dyn TimeSource + Send> = Arc::new(Clock(Mutex::new(Some(trusted(NOW, NOW)))));
    let mut config = JobConfig::new(
        AGENT,
        time,
        BundleVerifier::with_keys(&[public(1)], AGENT).unwrap(),
        vec![OrgJobs {
            store: Arc::clone(&store),
            credentials: Arc::new(credentials),
        }],
        logger,
    );
    config.engine = engine();
    config.write_verifier = Some(WriteVerifier::with_keys(&[public(1)], AGENT).unwrap());
    Agent {
        _dir: dir,
        store,
        jobs: JobSync::new(config),
        log,
    }
}

// ---------------------------------------------------------------------------------------------
// A persona lida por uma sessao nova (a leitura independente)
// ---------------------------------------------------------------------------------------------

/// A configuracao NORMALIZADA que o AGENT le da persona agora, numa sessao nova do mesmo conector do produto.
async fn read_config(
    kind: Kind,
    published: &Published,
    secrets: &Secrets,
    store: &Arc<OrganizationStore>,
) -> String {
    match kind.is_telnet() {
        true => {
            let (logger, _) = Logger::memory();
            let address = ssh_support::addr(kind.port());
            let transport =
                TelnetTransport::connect(address, &BOTH, &logger, TelnetConfig::default())
                    .await
                    .expect("a persona Telnet atende");
            collect(published, transport, secrets).await
        }
        false => {
            let auth = SshAuth::Password {
                username: Zeroizing::new((*secrets.user).clone()),
                password: Zeroizing::new((*secrets.password).clone()),
            };
            let transport = ssh_support::connect(
                store,
                ASSET,
                HostKeyPolicy::Deny,
                &ssh_support::config(kind.port()),
                &auth,
                3,
                NOW,
            )
            .await
            .expect("a persona SSH atende com a chave aprovada");
            collect(published, transport, secrets).await
        }
    }
}

async fn collect<T: Transport>(published: &Published, transport: T, secrets: &Secrets) -> String {
    let mut collector =
        Collector::new(published, transport, credentials(secrets), engine()).expect("collector");
    let outcome = collector
        .run_flow("running_config")
        .await
        .expect("a persona responde a leitura");
    // A BASE que o SERVER guarda e o AGENT confere e a representacao de TODAS as capturas do fluxo (`jobs::combine`):
    // o modelo de laboratorio captura a configuracao e a versao (de onde sai o fato `firmware`, TFIX 48b3463). Com mais
    // de uma captura cada uma vem depois de um cabecalho com o nome; ler so a primeira daria um hash que o AGENT recusa.
    assert!(
        outcome.captures.iter().all(|c| c.complete),
        "leitura incompleta"
    );
    match outcome.captures.as_slice() {
        [only] => only.normalized.clone(),
        many => many
            .iter()
            .map(|c| format!("# --- capture: {} ---\n{}", c.name, c.normalized))
            .collect(),
    }
}

fn hash_of(text: &str) -> [u8; 32] {
    sha256(text.as_bytes())
}

// ---------------------------------------------------------------------------------------------
// A mudanca
// ---------------------------------------------------------------------------------------------

fn steps_for(id: u32, name: &str) -> Vec<(String, BTreeMap<String, String>)> {
    vec![(
        "set_vlan".to_owned(),
        [
            ("id".to_owned(), id.to_string()),
            ("name".to_owned(), name.to_owned()),
        ]
        .into_iter()
        .collect(),
    )]
}

struct Change {
    assignment: JobAssignment,
}

fn ring_id(name: &str) -> [u8; 16] {
    let digest = ring::digest::digest(&ring::digest::SHA256, name.as_bytes());
    digest.as_ref()[..16].try_into().unwrap()
}

/// A mudanca "VLAN `id` com o nome `name`", assinada para uma autorizacao com a base `base` (o que o SERVER teria
/// avaliado), contra a persona. `adjust` muda a autorizacao ANTES de assinar.
fn change(
    kind: Kind,
    published: &Arc<Published>,
    name: &str,
    id: u32,
    vlan_name: &str,
    base: [u8; 32],
    adjust: impl FnOnce(&mut AuthSpec),
) -> Change {
    let steps = steps_for(id, vlan_name);
    let plan = Plan::build(published, &steps).expect("plan");
    let mut spec = AuthSpec::new(ORG, ASSET, name);
    spec.model = published.sha256;
    spec.digest = plan.digest();
    spec.base = base;
    spec.offline_ok = true;
    spec.transport = kind.name().to_owned();
    spec.telnet_org = kind.is_telnet();
    spec.telnet_asset = kind.is_telnet();
    spec.id = ring_id(name);
    adjust(&mut spec);
    let address = ssh_support::addr(kind.port());
    let assignment = JobAssignment {
        job_id: format!("job-{name}"),
        asset_id: ASSET.into(),
        attempt: 1,
        fencing_token: 5,
        lease_seconds: 60,
        authorized_until_unix_seconds: NOW + 900,
        model_sha256: published.sha256.to_vec(),
        model: published.canonical.clone(),
        host: address.ip().to_string(),
        port: u32::from(address.port()),
        kind: "change.apply".into(),
        change_id: name.to_owned(),
        change_steps: steps
            .iter()
            .map(|(action, params)| ChangeStep {
                action: action.clone(),
                params: params
                    .iter()
                    .map(|(name, value)| ChangeParam {
                        name: name.clone(),
                        value: value.clone(),
                    })
                    .collect(),
            })
            .collect(),
        write_authorization: spec.sign(),
        ..Default::default()
    };
    Change { assignment }
}

impl Agent {
    async fn offer(&self, change: &Change) {
        self.jobs
            .diagnostics_take_change(ORG, change.assignment.clone())
            .await;
    }

    /// Espera a mudanca ter uma intencao final com o relatorio (o executor roda numa tarefa propria).
    async fn finished(&self, change_id: &str) -> (Intent, ChangeResult) {
        for _ in 0..800 {
            if let Some(intent) = intent_log::get(&self.store, change_id).await.unwrap()
                && intent.state.is_final()
                && intent.report.is_some()
            {
                let result = parse_report(intent.report.as_deref().unwrap()).unwrap();
                return (intent, result);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("a mudanca {change_id} nao terminou");
    }

    fn log_has(&self, needle: &str) -> bool {
        String::from_utf8_lossy(&self.log.lock().unwrap()).contains(needle)
    }
}

/// O conteudo do estado local da organizacao (intencoes e usos da autorizacao), para a varredura de segredo.
async fn dump(store: &OrganizationStore) -> String {
    use sqlx::{Column, Row};
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(store.directory().join("state.sqlite")))
        .await
        .unwrap();
    let mut text = String::new();
    for table in ["change_intents", "write_authorization_uses"] {
        for row in sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM {table}")))
            .fetch_all(&pool)
            .await
            .unwrap()
        {
            for column in row.columns() {
                if let Ok(value) = row.try_get::<String, _>(column.name()) {
                    text.push_str(&value);
                } else if let Ok(value) = row.try_get::<Vec<u8>, _>(column.name()) {
                    text.push_str(&String::from_utf8_lossy(&value));
                }
                text.push('|');
            }
        }
    }
    text
}

fn lab_for(kind: Kind) -> Option<ssh_support::Lab> {
    ssh_support::lab(&[kind.port()])
}

fn has_vlan(config: &str, id: u32, name: &str) -> bool {
    config.contains(&format!("vlan {id}\n name {name}\n"))
}

fn no_vlan(config: &str, id: u32) -> bool {
    !config.contains(&format!("vlan {id}\n"))
}

// ---------------------------------------------------------------------------------------------
// Provas
// ---------------------------------------------------------------------------------------------

/// Telnet: aplica, le de volta (a leitura do AGENT e a independente concordam), a mesma mudanca reentregue nao reenvia.
#[tokio::test]
async fn a_change_is_applied_to_the_telnet_persona_and_read_back_independently() {
    let _serial = ssh_support::serial().await;
    let Some(lab) = lab_for(Kind::Telnet) else {
        return;
    };
    reset(Kind::Telnet);
    let secrets = secrets(&lab, Kind::Telnet);
    let published = model(Kind::Telnet);
    let agent = agent(Kind::Telnet, &secrets, false).await;
    let before = read_config(Kind::Telnet, &published, &secrets, &agent.store).await;
    assert!(no_vlan(&before, 100), "a persona comeca sem a VLAN 100");
    let change = change(
        Kind::Telnet,
        &published,
        "t100",
        100,
        "USUARIOS-LAB",
        hash_of(&before),
        |_| {},
    );
    agent.offer(&change).await;
    let (intent, result) = agent.finished("t100").await;
    assert_eq!(intent.state, State::Done);
    assert_eq!(result.outcome, Outcome::Applied, "{result:?}");
    assert_eq!((result.commands_attempted, result.commands_acked), (4, 4));
    assert_eq!(result.base_sha256, Some(hex(&hash_of(&before))));
    // a leitura de volta independente e a do AGENT concordam, e o estado MUDOU
    let after = read_config(Kind::Telnet, &published, &secrets, &agent.store).await;
    assert!(has_vlan(&after, 100, "USUARIOS-LAB"), "{after}");
    assert_ne!(before, after);
    assert_eq!(result.post_sha256, Some(hex(&hash_of(&after))));
    // nenhum segredo da persona no relatorio, no estado local nem no log do AGENT
    for leak in [
        dump(&agent.store).await,
        String::from_utf8_lossy(intent.report.as_deref().unwrap()).into_owned(),
        String::from_utf8_lossy(&agent.log.lock().unwrap()).into_owned(),
    ] {
        assert!(!leak.contains(&*secrets.password), "segredo vazou");
    }
    assert!(agent.log_has("change_executed"));
    // a mesma mudanca reentregue nunca recomeca: o estado da persona nao se move
    agent.offer(&change).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        read_config(Kind::Telnet, &published, &secrets, &agent.store).await,
        after
    );
}

/// A persona recusa o que o MODELO aceita (VLAN reservada): o relatorio e `partial` no indice 1, nada depois e enviado e
/// o estado nao muda. Controle: a VLAN vizinha, na mesma persona, aplica.
#[tokio::test]
async fn the_persona_rejecting_a_command_the_model_allows_stops_the_change_and_changes_nothing() {
    let _serial = ssh_support::serial().await;
    let Some(lab) = lab_for(Kind::Telnet) else {
        return;
    };
    reset(Kind::Telnet);
    let secrets = secrets(&lab, Kind::Telnet);
    let published = model(Kind::Telnet);
    let agent = agent(Kind::Telnet, &secrets, false).await;
    let before = read_config(Kind::Telnet, &published, &secrets, &agent.store).await;
    let rejected = change(
        Kind::Telnet,
        &published,
        "t1002",
        1002,
        "RESERVADA",
        hash_of(&before),
        |_| {},
    );
    agent.offer(&rejected).await;
    let (intent, result) = agent.finished("t1002").await;
    assert_eq!(intent.state, State::Rejected);
    assert_eq!(result.outcome, Outcome::Partial, "{result:?}");
    assert_eq!(result.first_failed_index, Some(1));
    // `configure terminal` foi aceito (1) e `vlan 1002` recusado: o `name` e o `end` NUNCA sairam
    assert_eq!((result.commands_attempted, result.commands_acked), (2, 1));
    assert_eq!(result.post_sha256, None, "sem leitura depois de uma falha");
    assert_eq!(
        read_config(Kind::Telnet, &published, &secrets, &agent.store).await,
        before,
        "a persona nao mudou"
    );
    // controle positivo: a VLAN vizinha (1006) aplica na mesma persona
    let ok = change(
        Kind::Telnet,
        &published,
        "t1006",
        1006,
        "VIZINHA",
        hash_of(&before),
        |_| {},
    );
    agent.offer(&ok).await;
    let (_, result) = agent.finished("t1006").await;
    assert_eq!(result.outcome, Outcome::Applied, "{result:?}");
    assert!(has_vlan(
        &read_config(Kind::Telnet, &published, &secrets, &agent.store).await,
        1006,
        "VIZINHA"
    ));
}

/// A base mudou entre a avaliacao e a aplicacao: o AGENT le ANTES, compara e RECUSA sem enviar um comando. Controle: com
/// a base nova a mesma mudanca aplica.
#[tokio::test]
async fn a_base_that_changed_since_the_evaluation_is_refused_before_any_command_is_sent() {
    let _serial = ssh_support::serial().await;
    let Some(lab) = lab_for(Kind::Telnet) else {
        return;
    };
    reset(Kind::Telnet);
    let secrets = secrets(&lab, Kind::Telnet);
    let published = model(Kind::Telnet);
    let agent = agent(Kind::Telnet, &secrets, false).await;
    let stale = read_config(Kind::Telnet, &published, &secrets, &agent.store).await;
    // alguem mexe na persona depois da avaliacao (uma mudanca anterior, valida)
    let first = change(
        Kind::Telnet,
        &published,
        "t102",
        102,
        "ANTERIOR",
        hash_of(&stale),
        |_| {},
    );
    agent.offer(&first).await;
    assert_eq!(agent.finished("t102").await.1.outcome, Outcome::Applied);
    let fresh = read_config(Kind::Telnet, &published, &secrets, &agent.store).await;
    assert_ne!(stale, fresh);
    // a mudanca avaliada sobre a base VELHA e recusada, sem comando enviado e sem gastar a persona
    let old = change(
        Kind::Telnet,
        &published,
        "t103",
        103,
        "BASE-VELHA",
        hash_of(&stale),
        |_| {},
    );
    agent.offer(&old).await;
    let (intent, result) = agent.finished("t103").await;
    assert_eq!(intent.state, State::Refused);
    assert_eq!(result.outcome, Outcome::Refused);
    assert_eq!(result.refusal_code.as_deref(), Some("precondition_failed"));
    assert_eq!(result.commands_attempted, 0);
    let after = read_config(Kind::Telnet, &published, &secrets, &agent.store).await;
    assert!(no_vlan(&after, 103), "{after}");
    assert_eq!(after, fresh);
    // controle positivo: com a base de agora a mesma mudanca aplica
    let again = change(
        Kind::Telnet,
        &published,
        "t103b",
        103,
        "BASE-NOVA",
        hash_of(&fresh),
        |_| {},
    );
    agent.offer(&again).await;
    assert_eq!(agent.finished("t103b").await.1.outcome, Outcome::Applied);
    assert!(has_vlan(
        &read_config(Kind::Telnet, &published, &secrets, &agent.store).await,
        103,
        "BASE-NOVA"
    ));
}

/// Autorizacao vencida e autorizacao assinada por OUTRA chave: nenhuma chega a persona. Controle: a valida aplica.
#[tokio::test]
async fn an_expired_or_foreign_authorization_never_reaches_the_persona() {
    let _serial = ssh_support::serial().await;
    let Some(lab) = lab_for(Kind::Telnet) else {
        return;
    };
    reset(Kind::Telnet);
    let secrets = secrets(&lab, Kind::Telnet);
    let published = model(Kind::Telnet);
    let agent = agent(Kind::Telnet, &secrets, false).await;
    let before = read_config(Kind::Telnet, &published, &secrets, &agent.store).await;
    let expired = change(
        Kind::Telnet,
        &published,
        "t104e",
        104,
        "VENCIDA",
        hash_of(&before),
        |spec| spec.valid_until = NOW - 1,
    );
    let foreign = change(
        Kind::Telnet,
        &published,
        "t104f",
        104,
        "ALHEIA",
        hash_of(&before),
        |spec| spec.seed = 2,
    );
    for (id, change, code) in [
        ("t104e", &expired, "expired"),
        ("t104f", &foreign, "not_authorized"),
    ] {
        agent.offer(change).await;
        let (intent, result) = agent.finished(id).await;
        assert_eq!(intent.state, State::Refused, "{id}");
        assert_eq!(result.outcome, Outcome::Refused, "{id}");
        assert_eq!(result.commands_attempted, 0, "{id}");
        assert_eq!(result.refusal_code.as_deref(), Some(code), "{id}");
    }
    assert_eq!(
        read_config(Kind::Telnet, &published, &secrets, &agent.store).await,
        before,
        "a persona nao foi tocada"
    );
    // controle positivo: a mesma mudanca, valida e assinada pela chave certa, aplica
    let ok = change(
        Kind::Telnet,
        &published,
        "t104",
        104,
        "VALIDA",
        hash_of(&before),
        |_| {},
    );
    agent.offer(&ok).await;
    assert_eq!(agent.finished("t104").await.1.outcome, Outcome::Applied);
    assert!(has_vlan(
        &read_config(Kind::Telnet, &published, &secrets, &agent.store).await,
        104,
        "VALIDA"
    ));
}

/// Queda no meio: a persona APLICA `vlan 4090` e fecha a conexao sem responder. O AGENT nao sabe se valeu: `uncertain`
/// (nunca `rejected`), com os contadores, e NUNCA reenvia: o `name` que vinha depois jamais chega a persona. Uma leitura
/// nova prova que a VLAN foi aplicada (o relatorio incerto nao e uma falha).
#[tokio::test]
async fn a_drop_in_the_middle_leaves_the_change_uncertain_and_nothing_is_resent() {
    let _serial = ssh_support::serial().await;
    let Some(lab) = lab_for(Kind::Telnet) else {
        return;
    };
    reset(Kind::Telnet);
    let secrets = secrets(&lab, Kind::Telnet);
    let published = model(Kind::Telnet);
    let agent = agent(Kind::Telnet, &secrets, false).await;
    let before = read_config(Kind::Telnet, &published, &secrets, &agent.store).await;
    let change = change(
        Kind::Telnet,
        &published,
        "t4090",
        4090,
        "NUNCA-ENVIADO",
        hash_of(&before),
        |_| {},
    );
    agent.offer(&change).await;
    let (intent, result) = agent.finished("t4090").await;
    assert_eq!(intent.state, State::Uncertain);
    assert_eq!(result.outcome, Outcome::Uncertain, "{result:?}");
    // `configure terminal` aceito; `vlan 4090` recebido, sem resposta: 2 tentados e 1 confirmado
    assert_eq!((result.commands_attempted, result.commands_acked), (2, 1));
    assert_eq!(result.post_sha256, None);
    let after = read_config(Kind::Telnet, &published, &secrets, &agent.store).await;
    assert!(
        has_vlan(&after, 4090, "VLAN4090"),
        "a persona aplicou antes de cair: {after}"
    );
    assert!(
        !after.contains("NUNCA-ENVIADO"),
        "o comando depois da queda jamais foi reenviado"
    );
    // a mesma mudanca reentregue (o SERVER reoferecendo) nao recomeca
    agent.offer(&change).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        read_config(Kind::Telnet, &published, &secrets, &agent.store).await,
        after
    );
    assert_eq!(
        intent_log::get(&agent.store, "t4090")
            .await
            .unwrap()
            .unwrap()
            .state,
        State::Uncertain
    );
}

fn podman(args: &[&str]) -> std::process::Output {
    Command::new("podman").args(args).output().expect("podman")
}

/// Estado conhecido: a persona Telnet reinicia (o estado vive na memoria do processo dela) e o arquivo de estado da persona
/// SSH e apagado. Sem isso o teste nao se repete: as VLANs de uma execucao anterior ficariam na persona.
fn reset(kind: Kind) {
    let (container, state_file) = match kind {
        Kind::Telnet => (TELNET_CONTAINER, SSH_STATE_FILE),
        Kind::Ssh => (SSH_CONTAINER, SSH_STATE_FILE),
        Kind::CiscoTelnet => (CISCO_TELNET_CONTAINER, CISCO_STATE_FILE),
        Kind::CiscoSsh => (CISCO_SSH_CONTAINER, CISCO_STATE_FILE),
    };
    if kind.is_telnet() {
        assert!(podman(&["restart", "-t", "0", container]).status.success());
        wait_for_prompt(kind.port(), b"Username:");
    } else {
        assert!(
            podman(&["exec", container, "rm", "-f", state_file])
                .status
                .success()
        );
    }
}

/// Espera o servico responder DE VERDADE (a porta publicada pelo Podman aceita antes de o processo da persona subir).
fn wait_for_prompt(port: u16, expected: &[u8]) {
    use std::io::Read;
    for _ in 0..80 {
        if let Ok(mut socket) = std::net::TcpStream::connect_timeout(
            &ssh_support::addr(port),
            Duration::from_millis(300),
        ) {
            let _ = socket.set_read_timeout(Some(Duration::from_millis(800)));
            let mut buffer = [0_u8; 256];
            let mut seen = Vec::new();
            while let Ok(read) = socket.read(&mut buffer) {
                if read == 0 {
                    break;
                }
                seen.extend_from_slice(&buffer[..read]);
                if seen
                    .windows(expected.len())
                    .any(|window| window == expected)
                {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("a persona nao respondeu na porta {port}");
}

fn persona_state() -> String {
    String::from_utf8_lossy(&podman(&["exec", SSH_CONTAINER, "cat", SSH_STATE_FILE]).stdout)
        .into_owned()
}

/// SSH: aplica com a chave de host aprovada; a persona reinicia (chaves de host novas) e a mesma aprovacao antiga e
/// RECUSADA (`host_key_changed`) sem enviar a senha nem um comando; aprovando a chave nova, a mudanca aplica.
#[tokio::test]
async fn a_write_over_ssh_needs_the_approved_host_key_and_is_refused_when_the_key_changes() {
    let _serial = ssh_support::serial().await;
    let Some(lab) = lab_for(Kind::Ssh) else {
        return;
    };
    reset(Kind::Ssh);
    let secrets = secrets(&lab, Kind::Ssh);
    let published = model(Kind::Ssh);
    // 1. chave aprovada: aplica, e a leitura independente (sessao SSH nova, mesma chave) confirma
    let agent = agent(Kind::Ssh, &secrets, true).await;
    let before = read_config(Kind::Ssh, &published, &secrets, &agent.store).await;
    let first = change(
        Kind::Ssh,
        &published,
        "s110",
        110,
        "VIA-SSH",
        hash_of(&before),
        |_| {},
    );
    agent.offer(&first).await;
    let (_, result) = agent.finished("s110").await;
    assert_eq!(result.outcome, Outcome::Applied, "{result:?}");
    assert_eq!(result.commands_acked, 4);
    let after = read_config(Kind::Ssh, &published, &secrets, &agent.store).await;
    assert!(has_vlan(&after, 110, "VIA-SSH"), "{after}");
    assert_eq!(result.post_sha256, Some(hex(&hash_of(&after))));
    // 2. a persona reinicia: as chaves de host sao regeneradas a cada inicio, a aprovada deixa de ser a apresentada
    assert!(podman(&["restart", SSH_CONTAINER]).status.success());
    wait_for_prompt(Kind::Ssh.port(), b"SSH-2.0");
    let divergent = change(
        Kind::Ssh,
        &published,
        "s111",
        111,
        "CHAVE-TROCADA",
        hash_of(&after),
        |_| {},
    );
    agent.offer(&divergent).await;
    let (intent, result) = agent.finished("s111").await;
    assert_eq!(intent.state, State::Refused);
    assert_eq!(result.refusal_code.as_deref(), Some("host_key_changed"));
    assert_eq!(result.commands_attempted, 0);
    let state = persona_state();
    assert!(
        state.contains("\"110\""),
        "o estado anterior sobrevive: {state}"
    );
    assert!(
        !state.contains("\"111\""),
        "nenhum comando foi enviado: {state}"
    );
    assert!(
        !String::from_utf8_lossy(intent.report.as_deref().unwrap()).contains(&*secrets.password)
    );
    // 3. controle positivo: o administrador aprova a chave NOVA (outro AGENT/organizacao local) e a mudanca aplica
    let renewed = self::agent(Kind::Ssh, &secrets, true).await;
    let now = read_config(Kind::Ssh, &published, &secrets, &renewed.store).await;
    assert!(
        has_vlan(&now, 110, "VIA-SSH"),
        "o estado da persona sobreviveu: {now}"
    );
    let ok = change(
        Kind::Ssh,
        &published,
        "s111b",
        111,
        "CHAVE-NOVA",
        hash_of(&now),
        |_| {},
    );
    renewed.offer(&ok).await;
    assert_eq!(renewed.finished("s111b").await.1.outcome, Outcome::Applied);
    assert!(has_vlan(
        &read_config(Kind::Ssh, &published, &secrets, &renewed.store).await,
        111,
        "CHAVE-NOVA"
    ));
}

/// O modelo de laboratorio e o que a REGRA DO SERVER (`changes::writable_by_model`, a mesma que o SERVER liga em producao
/// com a chave de pacotes) aceita como gravavel; no CATALOGO so a VLAN do Cisco IOS o e. Nao precisa da persona: prova que
/// o modelo `lab` esta fora do catalogo e que nenhum outro modelo do catalogo abre escrita (DEC-016/113).
#[test]
fn the_lab_model_is_writable_by_the_servers_rule_and_the_catalog_only_where_a_persona_proves_it() {
    for kind in [Kind::Telnet, Kind::Ssh] {
        let lab = model(kind);
        assert!(
            tarantula_server::changes::writable_by_model(&lab, "set_vlan"),
            "{kind:?}"
        );
        assert!(!tarantula_server::changes::writable_by_model(
            &lab,
            "inexistente"
        ));
        assert_eq!(lab.model.identity.family, "lab-write-ios");
        assert!(
            lab.model
                .title
                .as_deref()
                .is_some_and(|title| title.starts_with("LAB:"))
        );
    }
    // O catalogo so e gravavel onde a persona de escrita o prova: a VLAN do Cisco IOS (SSH e Telnet), nada mais.
    for entry in std::fs::read_dir(format!(
        "{}/../Tarantula-SERVER/models/catalog",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("catalogo")
    {
        let path = entry.expect("entrada").path();
        let id = path.file_stem().unwrap().to_string_lossy().into_owned();
        let published = catalog_model(&id);
        for action in published.model.actions.keys() {
            let proven =
                matches!(id.as_str(), "cisco.ios" | "cisco.ios.telnet") && action == "set_vlan";
            assert_eq!(
                tarantula_server::changes::writable_by_model(&published, action),
                proven,
                "{id}/{action}"
            );
        }
    }
}

/// O plano do catalogo recusa as VLANs reservadas do IOS (1, 1002-1005) antes de qualquer comando; as vizinhas passam.
#[test]
fn the_catalog_cisco_plan_refuses_the_reserved_vlans() {
    for kind in [Kind::CiscoTelnet, Kind::CiscoSsh] {
        let published = model(kind);
        for id in [1_u32, 1002, 1003, 1004, 1005, 0, 4095] {
            assert!(
                Plan::build(&published, &steps_for(id, "X")).is_err(),
                "{kind:?}: {id}"
            );
        }
        for id in [2_u32, 1001, 1006, 4094] {
            assert!(
                Plan::build(&published, &steps_for(id, "X")).is_ok(),
                "{kind:?}: {id}"
            );
        }
    }
}

/// O MODELO DO CATALOGO (`cisco.ios` por SSH, `cisco.ios.telnet`) executa `set_vlan` contra a persona de escrita no estilo
/// IOS (`cisco-ios-write`: login, `enable`, paginacao e `configure terminal` do catalogo; rotulo lab, E3, nunca
/// equipamento): aplica, e a leitura independente de uma sessao nova mostra a VLAN com o hash que o AGENT relatou. Controle
/// positivo irmao: avisos reais do IOS (VTP em modo cliente, `%Default VLAN 1 ...`) contam como falha e nao viram Applied.
#[tokio::test]
async fn the_catalog_cisco_models_apply_set_vlan_to_the_cisco_write_persona() {
    let _serial = ssh_support::serial().await;
    for kind in [Kind::CiscoTelnet, Kind::CiscoSsh] {
        let Some(lab) = lab_for(kind) else {
            return;
        };
        reset(kind);
        let secrets = secrets(&lab, kind);
        let published = model(kind);
        assert!(tarantula_server::changes::writable_by_model(
            &published, "set_vlan"
        ));
        let agent = agent(kind, &secrets, true).await;
        let before = read_config(kind, &published, &secrets, &agent.store).await;
        assert!(
            no_vlan(&before, 100),
            "{kind:?}: a persona comeca sem a VLAN 100"
        );
        let apply = change(
            kind,
            &published,
            "c100",
            100,
            "USUARIOS-CAT",
            hash_of(&before),
            |_| {},
        );
        agent.offer(&apply).await;
        let (intent, result) = agent.finished("c100").await;
        assert_eq!(intent.state, State::Done, "{kind:?}");
        assert_eq!(result.outcome, Outcome::Applied, "{kind:?}: {result:?}");
        assert_eq!((result.commands_attempted, result.commands_acked), (4, 4));
        let after = read_config(kind, &published, &secrets, &agent.store).await;
        assert!(has_vlan(&after, 100, "USUARIOS-CAT"), "{kind:?}: {after}");
        assert_eq!(result.post_sha256, Some(hex(&hash_of(&after))));
        for leak in [
            dump(&agent.store).await,
            String::from_utf8_lossy(intent.report.as_deref().unwrap()).into_owned(),
            String::from_utf8_lossy(&agent.log.lock().unwrap()).into_owned(),
        ] {
            assert!(!leak.contains(&*secrets.password), "segredo vazou");
            assert!(
                !leak.contains(&***secrets.enable.as_ref().unwrap()),
                "segredo do enable vazou"
            );
        }
        // Textos de AVISO do IOS que nao comecam com `% Invalid input` (o padrao antigo os deixaria passar como aplicados):
        // o `vlan` recusado pelo VTP em modo cliente para no comando 2 e nao abre a VLAN (estado intacto); o aviso `%` ao
        // nomear para no comando 3 (a VLAN ja abriu, o nome NAO muda) e `end` nunca e enviado.
        let vtp = change(
            kind,
            &published,
            "c3001",
            3001,
            "CLIENTE",
            hash_of(&after),
            |_| {},
        );
        agent.offer(&vtp).await;
        let (_, result) = agent.finished("c3001").await;
        assert_ne!(result.outcome, Outcome::Applied, "{kind:?}: {result:?}");
        assert_eq!(
            (result.commands_attempted, result.commands_acked),
            (2, 1),
            "{kind:?}: {result:?}"
        );
        let last = read_config(kind, &published, &secrets, &agent.store).await;
        assert_eq!(last, after, "{kind:?}: a recusa do VTP nao muda o estado");
        let warned = change(
            kind,
            &published,
            "c3002",
            3002,
            "ALVO",
            hash_of(&last),
            |_| {},
        );
        agent.offer(&warned).await;
        let (_, result) = agent.finished("c3002").await;
        assert_ne!(result.outcome, Outcome::Applied, "{kind:?}: {result:?}");
        assert_eq!(
            (result.commands_attempted, result.commands_acked),
            (3, 2),
            "{kind:?}: {result:?}"
        );
        let last = read_config(kind, &published, &secrets, &agent.store).await;
        assert!(
            !last.contains("name ALVO"),
            "{kind:?}: o nome recusado nao entra: {last}"
        );
    }
}
