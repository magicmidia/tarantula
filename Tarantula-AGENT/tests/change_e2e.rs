//! 04-T6, o AGENT inteiro sem o SERVER: o `JobSync` real (porta `write_gate`, pacote assinado instalado, cofre
//! local, SQLite por organizacao, conector Telnet de verdade) recebe uma mudanca `change.apply` com a
//! `WriteAuthorization` assinada por um "SERVER" de teste e a executa contra um "equipamento" de laboratorio em
//! loopback (o mesmo `Device` dos testes do executor, agora atras de um soquete TCP). Mostra: a escrita
//! ponta a ponta; Telnet com uma chave so (nenhum soquete aberto); a autorizacao adulterada, de outra
//! organizacao, com comandos diferentes ou de modelo sem `error_patterns` (recusa terminal, nada gasto, nenhum
//! soquete); o relogio nao comprovado ADIA (nada e recusado nem gasto, a espera nao ganha prazo) e executa quando
//! a prova volta; o disco pausado RECUSA com `storage_full` (03-T5c); a queda no meio e a reinicializacao (incerta, nada reenviado); e duas
//! organizacoes num AGENT compartilhado sem se tocar. Sem sessao com o SERVER: o inicio e o do offline (DEC-020).

mod change_support;
mod collector_support;

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};

use change_support::{
    AGENT, AuthSpec, Lab, NOW, SimTransport, device, lab, public, signer, telnet_model, trusted,
};
use collector_support::{PASSWORD, config, credentials};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tarantula_agent::{
    change_executor::Plan,
    collector::Collector,
    credential_bundle::BundleVerifier,
    intent_log::{self, NewIntent, State},
    jobs::{JobConfig, JobSync, OrgJobs},
    log::Logger,
    package::{PackageVerifier, accept, key_id_of},
    protocol::{
        AssetAssignment, ChangeParam, ChangeStep, CredentialReference, ExpirationPolicy,
        JobAssignment, OperationPackage, OperationPackageBody,
    },
    spool::{OrganizationId, OrganizationStore},
    storage_guard::{MIB, ManualSpaceMeter, StorageGuard, StoragePolicy, StorageState},
    trusted_time::TrustedTime,
    vault::{
        CredentialSource, ExpirationScope, LocalVault, OrganizationVaultPolicy, TimeSource,
        VaultMode,
    },
    write_gate::WriteVerifier,
};
use tarantula_contracts::{
    change::{Outcome, parse_report},
    operation_package::{codec::encode_body, signing_input},
};
use tarantula_device_model::Published;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------------------------
// O AGENT
// ---------------------------------------------------------------------------------------------

/// O relogio comprovado do AGENT, que o teste liga e desliga.
struct Clock(Mutex<Option<TrustedTime>>);

impl Clock {
    fn at(earliest: i64, latest: i64) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Some(trusted(earliest, latest)))))
    }

    fn set(&self, time: Option<TrustedTime>) {
        *self.0.lock().unwrap() = time;
    }
}

impl TimeSource for Clock {
    fn now(&self) -> Option<TrustedTime> {
        *self.0.lock().unwrap()
    }
}

struct Options {
    telnet_org: bool,
    telnet_asset: bool,
    /// Sem verificador de escrita (o AGENT nao confia em nenhuma chave).
    verifier: bool,
    /// DEC-026: a politica `organization` (toda a escrita da organizacao) em vez da padrao (so o afetado).
    org_policy: bool,
    /// Quando a credencial do `asset-1` vence (0: nunca). O `asset-2` tem a sua, que nao vence.
    credential_expires: i64,
}

impl Options {
    fn open() -> Self {
        Self {
            telnet_org: true,
            telnet_asset: true,
            verifier: true,
            org_policy: false,
            credential_expires: 0,
        }
    }
}

struct Agent {
    root: std::path::PathBuf,
    _dir: Option<tempfile::TempDir>,
    stores: Vec<Arc<OrganizationStore>>,
    jobs: JobSync,
    clock: Arc<Clock>,
    log: Arc<Mutex<Vec<u8>>>,
    meter: Option<Arc<ManualSpaceMeter>>,
    guard: Option<Arc<StorageGuard>>,
    _volume: Option<tempfile::TempDir>,
}

fn signed_package(organization: &str, options: &Options) -> OperationPackage {
    let body = encode_body(&OperationPackageBody {
        agent_instance_id: AGENT.to_vec(),
        organization_id: organization.as_bytes().to_vec(),
        package_revision: 1,
        binding_revision: 1,
        issued_at_unix_seconds: NOW - 10,
        valid_until_unix_seconds: NOW + 30 * 86_400,
        expiration_policy: if options.org_policy {
            ExpirationPolicy::Organization
        } else {
            ExpirationPolicy::AffectedOperations
        } as i32,
        telnet_organization_enabled: options.telnet_org,
        assets: ["asset-1", "asset-2"]
            .map(|asset| AssetAssignment {
                asset_id: asset.into(),
                site_id: String::new(),
                telnet_asset_enabled: options.telnet_asset,
                ..Default::default()
            })
            .to_vec(),
        credentials: vec![
            CredentialReference {
                asset_id: "asset-1".into(),
                credential_id: "cred-1".into(),
                priority: 1,
                secret_revision: 1,
                expires_at_unix_seconds: options.credential_expires,
            },
            CredentialReference {
                asset_id: "asset-2".into(),
                credential_id: "cred-2".into(),
                priority: 1,
                secret_revision: 1,
                expires_at_unix_seconds: 0,
            },
        ],
        ..Default::default()
    });
    let signature = signer(1).sign(&signing_input(&body)).as_ref().to_vec();
    OperationPackage {
        body,
        signature,
        key_id: key_id_of(&public(1)).to_vec(),
    }
}

async fn agent(organizations: &[&str], options: &Options, paused: bool) -> Agent {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let mut built = agent_over(&root, organizations, options, paused, Some(true)).await;
    built._dir = Some(dir);
    built
}

/// An AGENT over a root that may already hold state (opening it again is a restart). `install`: whether the
/// package and the credential are written (a restart reuses what is there).
async fn agent_over(
    root: &std::path::Path,
    organizations: &[&str],
    options: &Options,
    paused: bool,
    install: Option<bool>,
) -> Agent {
    let clock = Clock::at(NOW, NOW);
    let (logger, log) = Logger::memory();
    let (meter, guard, volume) = if paused {
        let meter = Arc::new(ManualSpaceMeter::new(100 * MIB, MIB));
        let volume = tempfile::tempdir().unwrap();
        let guard = Arc::new(StorageGuard::new(
            StoragePolicy {
                min_free_bytes: 4 * MIB,
                critical_reserve_bytes: MIB,
                ..StoragePolicy::default()
            },
            Arc::clone(&meter) as Arc<dyn tarantula_agent::storage_guard::SpaceMeter>,
            volume.path(),
            &volume.path().join("storage-reserve.bin"),
            Logger::stderr(),
        ));
        assert_ne!(guard.evaluate().state, StorageState::Normal);
        (Some(meter), Some(guard), Some(volume))
    } else {
        (None, None, None)
    };
    let mut stores = Vec::new();
    let mut orgs = Vec::new();
    for organization in organizations {
        let mut store = OrganizationStore::open(
            root,
            OrganizationId::new(*organization).unwrap(),
            Zeroizing::new([7; 32]),
        )
        .await
        .unwrap();
        if let Some(guard) = &guard {
            store = store.with_storage_guard(Arc::clone(guard));
        }
        let store = Arc::new(store);
        let vault = LocalVault::open(
            root,
            OrganizationId::new(*organization).unwrap(),
            &Zeroizing::new([7; 32]),
        )
        .await
        .unwrap();
        if install == Some(true) {
            let verifier = PackageVerifier::new(public(1), AGENT);
            let installed = trusted(NOW, NOW);
            let (_, outcome) = accept(
                &store,
                &verifier,
                &signed_package(organization, options),
                &move || Some(installed),
            )
            .await;
            outcome.expect("the package installs");
            for (id, expires) in [("cred-1", options.credential_expires), ("cred-2", 0)] {
                vault
                    .store(
                        id,
                        1,
                        NOW - 10,
                        if expires == 0 {
                            NOW + 30 * 86_400
                        } else {
                            expires
                        },
                        format!(
                            r#"{{"v":1,"type":"telnet_password","username":"admin","secret":{{"password":"{PASSWORD}"}}}}"#
                        )
                        .as_bytes(),
                    )
                    .await
                    .expect("the credential is stored");
            }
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
        orgs.push(OrgJobs {
            store: Arc::clone(&store),
            credentials: Arc::new(credentials),
        });
        stores.push(store);
    }
    let time: Arc<dyn TimeSource + Send> = clock.clone();
    let mut config_ = JobConfig::new(
        AGENT,
        time,
        BundleVerifier::with_keys(&[public(1)], AGENT).unwrap(),
        orgs,
        logger,
    );
    config_.engine = config();
    config_.write_verifier = options
        .verifier
        .then(|| WriteVerifier::with_keys(&[public(1)], AGENT).unwrap());
    Agent {
        root: root.to_path_buf(),
        _dir: None,
        stores,
        jobs: JobSync::new(config_),
        clock,
        log,
        meter,
        guard,
        _volume: volume,
    }
}

// ---------------------------------------------------------------------------------------------
// A mudanca
// ---------------------------------------------------------------------------------------------

fn steps_for(id: &str) -> Vec<(String, std::collections::BTreeMap<String, String>)> {
    vec![(
        "set_vlan".to_owned(),
        [("id".to_owned(), id.to_owned())].into_iter().collect(),
    )]
}

struct Change {
    spec: AuthSpec,
    assignment: JobAssignment,
}

/// The change "vlan 10 on asset-1" for `organization`, signed for an authorization that allows offline writing,
/// against the device behind `lab`. `adjust` changes the authorization BEFORE it is signed.
async fn change(
    organization: &str,
    name: &str,
    lab: &Lab,
    published: Arc<Published>,
    adjust: impl FnOnce(&mut AuthSpec),
) -> Change {
    let steps = steps_for("10");
    let plan = Plan::build(&published, &steps).expect("plan");
    // the base the SERVER would have evaluated: the normalized configuration of the device now
    let mut collector = Collector::new(
        &published,
        SimTransport::new(&lab.device),
        credentials(),
        config(),
    )
    .unwrap();
    let base = collector.run_flow("config").await.unwrap();
    let mut spec = AuthSpec::new(organization, "asset-1", name);
    spec.model = published.sha256;
    spec.digest = plan.digest();
    spec.base = tarantula_device_model::sha256(base.captures[0].normalized.as_bytes());
    spec.offline_ok = true;
    spec.transport = "telnet".to_owned();
    spec.telnet_org = true;
    spec.telnet_asset = true;
    spec.id = ring_id(name);
    adjust(&mut spec);
    let assignment = assignment_for(&published, &spec, name, lab.address, &steps);
    Change { spec, assignment }
}

fn ring_id(name: &str) -> [u8; 16] {
    let digest = ring::digest::digest(&ring::digest::SHA256, name.as_bytes());
    digest.as_ref()[..16].try_into().unwrap()
}

fn assignment_for(
    published: &Published,
    spec: &AuthSpec,
    name: &str,
    address: SocketAddr,
    steps: &[(String, std::collections::BTreeMap<String, String>)],
) -> JobAssignment {
    JobAssignment {
        job_id: format!("job-{name}"),
        asset_id: "asset-1".into(),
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
    }
}

impl Agent {
    async fn offer(&self, organization: &str, change: &Change) {
        self.jobs
            .diagnostics_take_change(organization, change.assignment.clone())
            .await;
    }

    fn store(&self, index: usize) -> &OrganizationStore {
        &self.stores[index]
    }

    /// Waits until the change has a final intent with its report (the executor runs in a task of its own).
    async fn finished(&self, index: usize, change_id: &str) -> tarantula_agent::intent_log::Intent {
        for _ in 0..400 {
            if let Some(intent) = intent_log::get(self.store(index), change_id).await.unwrap()
                && intent.state.is_final()
                && intent.report.is_some()
            {
                return intent;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the change {change_id} did not end");
    }

    async fn absent(&self, index: usize, change_id: &str) {
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            intent_log::get(self.store(index), change_id)
                .await
                .unwrap()
                .is_none(),
            "no intent for {change_id}"
        );
    }
}

fn contains(log: &Arc<Mutex<Vec<u8>>>, needle: &str) -> bool {
    String::from_utf8_lossy(&log.lock().unwrap()).contains(needle)
}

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

fn writes(lab: &Lab) -> usize {
    lab.device.lock().unwrap().writes
}

// ---------------------------------------------------------------------------------------------
// Provas
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_offline_write_runs_end_to_end_over_telnet_and_leaves_a_report_with_no_secret() {
    let lab = lab(device()).await;
    let agent = agent(&["org-a"], &Options::open(), false).await;
    let change = change("org-a", "c1", &lab, Arc::new(telnet_model(true)), |_| {}).await;
    agent.offer("org-a", &change).await;
    let intent = agent.finished(0, "c1").await;
    assert_eq!(intent.state, State::Done);
    let result = parse_report(intent.report.as_deref().unwrap()).unwrap();
    assert_eq!(result.outcome, Outcome::Applied);
    assert!(
        result.offline,
        "no JobStart of the SERVER: the offline start of DEC-020"
    );
    assert_eq!(
        result.authorization_id,
        tarantula_device_model::hex(&change.spec.id)
    );
    assert_eq!(writes(&lab), 4);
    assert!(lab.device.lock().unwrap().vlans.contains(&10));
    assert_eq!(
        lab.connections.load(Ordering::SeqCst),
        1,
        "one session: read, write, read"
    );
    assert!(result.post_sha256.is_some());
    // no secret in the local state or in the log
    assert!(!dump(agent.store(0)).await.contains(PASSWORD));
    assert!(!contains(&agent.log, PASSWORD));
    assert!(
        contains(&agent.log, "change_executed"),
        "the log is real: it says what happened"
    );
    // the same change delivered again is never started
    let before = writes(&lab);
    agent.offer("org-a", &change).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(writes(&lab), before);
    assert_eq!(lab.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn telnet_with_one_switch_off_is_refused_and_no_socket_is_opened() {
    for (org, asset) in [(true, false), (false, true), (false, false)] {
        let lab = lab(device()).await;
        let agent = agent(
            &["org-a"],
            &Options {
                telnet_org: org,
                telnet_asset: asset,
                ..Options::open()
            },
            false,
        )
        .await;
        let change = change("org-a", "c1", &lab, Arc::new(telnet_model(true)), |_| {}).await;
        agent.offer("org-a", &change).await;
        let intent = agent.finished(0, "c1").await;
        assert_eq!(intent.state, State::Refused, "{org}/{asset}");
        assert_eq!(intent.refusal_code.as_deref(), Some("telnet_not_enabled"));
        let result = parse_report(intent.report.as_deref().unwrap()).unwrap();
        assert_eq!(
            (result.outcome, result.commands_attempted),
            (Outcome::Refused, 0)
        );
        assert_eq!(
            lab.connections.load(Ordering::SeqCst),
            0,
            "no socket for {org}/{asset}"
        );
        assert_eq!(writes(&lab), 0);
        // a refusal spends nothing
        assert!(!intent_log::authorization_used(agent.store(0), &change.spec.id).await);
    }
    // controle positivo: com as duas chaves do pacote, o mesmo pedido escreve
    let lab = lab(device()).await;
    let agent = agent(&["org-a"], &Options::open(), false).await;
    let change = change("org-a", "c1", &lab, Arc::new(telnet_model(true)), |_| {}).await;
    agent.offer("org-a", &change).await;
    assert_eq!(agent.finished(0, "c1").await.state, State::Done);
}

#[tokio::test]
async fn a_bad_authorization_is_a_terminal_refusal_that_spends_nothing_and_opens_no_socket() {
    let writable = Arc::new(telnet_model(true));
    for (label, code) in [
        ("tampered", "not_authorized"),
        ("package_label", "not_authorized"),
        ("other_organization", "scope"),
        ("other_asset", "scope"),
        ("expired", "expired"),
        ("other_digest", "digest_mismatch"),
        ("other_model", "model_mismatch"),
        ("not_writable", "action_not_writable"),
        ("stale_base", "precondition_failed"),
    ] {
        let lab = lab(device()).await;
        let agent = agent(&["org-a"], &Options::open(), false).await;
        let mut change = change(
            "org-a",
            "c1",
            &lab,
            Arc::clone(&writable),
            |spec| match label {
                "other_organization" => spec.organization = "org-b".into(),
                "other_asset" => spec.asset = "asset-2".into(),
                "expired" => spec.valid_until = NOW - 5,
                "other_digest" => spec.digest = [9; 32],
                "other_model" => spec.model = [9; 32],
                _ => {}
            },
        )
        .await;
        match label {
            "tampered" => {
                let last = change.assignment.write_authorization.len() / 2;
                change.assignment.write_authorization[last] ^= 1;
            }
            "package_label" => {
                change.assignment.write_authorization = change.spec.sign_with_package_label()
            }
            // the SERVER signed for the model that IS writable, but sends one that says nothing about errors
            "not_writable" => {
                let plain = telnet_model(false);
                change.assignment.model = plain.canonical.clone();
                change.assignment.model_sha256 = plain.sha256.to_vec();
                change.spec.model = plain.sha256;
                change.assignment.write_authorization = change.spec.sign();
            }
            _ => {}
        }
        if label == "stale_base" {
            lab.device.lock().unwrap().vlans.insert(77);
        }
        agent.offer("org-a", &change).await;
        let intent = agent.finished(0, "c1").await;
        assert_eq!(intent.state, State::Refused, "{label}");
        assert_eq!(intent.refusal_code.as_deref(), Some(code), "{label}");
        if label != "stale_base" {
            assert_eq!(
                lab.connections.load(Ordering::SeqCst),
                0,
                "{label}: no socket"
            );
        }
        assert_eq!(writes(&lab), 0, "{label}: nothing written");
        assert!(
            !intent_log::authorization_used(agent.store(0), &change.spec.id).await,
            "{label}: the authorization is not spent"
        );
    }
    // controle positivo: a autorizacao certa, no mesmo cenario, escreve
    let lab = lab(device()).await;
    let agent = agent(&["org-a"], &Options::open(), false).await;
    let change = change("org-a", "c1", &lab, writable, |_| {}).await;
    agent.offer("org-a", &change).await;
    assert_eq!(agent.finished(0, "c1").await.state, State::Done);
}

#[tokio::test]
async fn an_agent_without_the_keys_of_the_server_refuses_every_change() {
    let lab = lab(device()).await;
    let agent = agent(
        &["org-a"],
        &Options {
            verifier: false,
            ..Options::open()
        },
        false,
    )
    .await;
    let change = change("org-a", "c1", &lab, Arc::new(telnet_model(true)), |_| {}).await;
    agent.offer("org-a", &change).await;
    let intent = agent.finished(0, "c1").await;
    assert_eq!(intent.refusal_code.as_deref(), Some("not_authorized"));
    assert_eq!(lab.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_unproven_clock_defers_without_refusing_spending_or_opening_a_socket_and_never_lengthens_the_window()
 {
    let lab = lab(device()).await;
    let agent = agent(&["org-a"], &Options::open(), false).await;
    let change = change("org-a", "c1", &lab, Arc::new(telnet_model(true)), |spec| {
        spec.valid_until = NOW + 100;
    })
    .await;
    agent.clock.set(None);
    agent.offer("org-a", &change).await;
    agent.absent(0, "c1").await;
    assert_eq!(
        lab.connections.load(Ordering::SeqCst),
        0,
        "no socket while time is unproven"
    );
    assert!(!intent_log::authorization_used(agent.store(0), &change.spec.id).await);
    assert!(
        contains(&agent.log, "time_untrusted"),
        "the reason is logged"
    );
    // still unproven at the next tick: still waiting
    agent.jobs.run_deferred_changes("org-a").await;
    agent.absent(0, "c1").await;
    assert_eq!(lab.connections.load(Ordering::SeqCst), 0);
    // the proof comes back INSIDE the window: it runs (controle positivo) with the same authorization
    agent.clock.set(Some(trusted(NOW + 10, NOW + 10)));
    agent.jobs.run_deferred_changes("org-a").await;
    assert_eq!(agent.finished(0, "c1").await.state, State::Done);
    assert_eq!(writes(&lab), 4);

    // The same wait, but the proof returns AFTER `valid_until`: the refusal is `expired`; the wait gained nothing.
    let lab = self::lab(device()).await;
    let agent = self::agent(&["org-a"], &Options::open(), false).await;
    let late = change_named("org-a", "c2", &lab, |spec| spec.valid_until = NOW + 100).await;
    agent.clock.set(None);
    agent.offer("org-a", &late).await;
    agent.absent(0, "c2").await;
    agent.clock.set(Some(trusted(NOW + 5_000, NOW + 5_000)));
    agent.jobs.run_deferred_changes("org-a").await;
    let intent = agent.finished(0, "c2").await;
    assert_eq!(intent.refusal_code.as_deref(), Some("expired"));
    assert_eq!(lab.connections.load(Ordering::SeqCst), 0);
    assert_eq!(writes(&lab), 0);
}

async fn change_named(
    organization: &str,
    name: &str,
    lab: &Lab,
    adjust: impl FnOnce(&mut AuthSpec),
) -> Change {
    change(
        organization,
        name,
        lab,
        Arc::new(telnet_model(true)),
        adjust,
    )
    .await
}

/// 03-T5c: a paused disk is a TERMINAL refusal (`storage_full`) with its report kept for the SERVER (it was a silent
/// wait before): no socket, no byte, the authorization not spent. The refused change is final and never runs on its
/// own when space returns; a new change then runs (positive control, same agent and lab).
#[tokio::test]
async fn a_paused_disk_refuses_the_write_with_storage_full_and_a_freed_one_runs_a_new_change() {
    let lab = lab(device()).await;
    let agent = agent(&["org-a"], &Options::open(), true).await;
    let change = change_named("org-a", "c1", &lab, |_| {}).await;
    agent.offer("org-a", &change).await;
    let refused = agent.finished(0, "c1").await;
    assert_eq!(refused.state, State::Refused);
    assert_eq!(refused.refusal_code.as_deref(), Some("storage_full"));
    assert_eq!(refused.report_state, "pending", "kept for the SERVER");
    let result = parse_report(refused.report.as_deref().unwrap()).unwrap();
    assert_eq!(
        (
            result.outcome,
            result.refusal_code.as_deref(),
            result.commands_attempted
        ),
        (Outcome::Refused, Some("storage_full"), 0)
    );
    assert_eq!(
        lab.connections.load(Ordering::SeqCst),
        0,
        "no socket while the disk is paused"
    );
    assert_eq!(writes(&lab), 0);
    assert!(!intent_log::authorization_used(agent.store(0), &change.spec.id).await);
    assert!(contains(&agent.log, "change_refused"));
    assert!(contains(&agent.log, "storage_full"));
    // the space comes back (DEC-025: nothing was dropped): the refusal is final, nothing runs by itself
    agent.meter.as_ref().unwrap().set_available(90 * MIB);
    // the monitor's cycle: with space again it recreates the reserve and the volume is resumed
    assert_eq!(
        agent.guard.as_ref().unwrap().maintain().await.state,
        StorageState::Normal
    );
    agent.jobs.run_deferred_changes("org-a").await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(writes(&lab), 0, "a refused change is never run again");
    // Control: a new change with room runs.
    let again = change_named("org-a", "c2", &lab, |_| {}).await;
    agent.offer("org-a", &again).await;
    assert_eq!(agent.finished(0, "c2").await.state, State::Done);
    assert_eq!(writes(&lab), 4);
}

#[tokio::test]
async fn a_restart_in_the_middle_leaves_the_change_uncertain_and_nothing_is_sent_again() {
    let device = device();
    device.lock().unwrap().knobs.hang_on_write = Some(1);
    let lab = lab(device).await;
    let first = agent(&["org-a"], &Options::open(), false).await;
    let change = change_named("org-a", "c1", &lab, |_| {}).await;
    first.offer("org-a", &change).await;
    // the device RECEIVED the 2nd command and hangs: the intent says `sending(1)`, durable
    for _ in 0..200 {
        if writes(&lab) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(writes(&lab), 2);
    let intent = intent_log::get(first.store(0), "c1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(intent.state, State::Sending);
    // "the process dies": a new AGENT over the same state (the first is still hanging in its task, like a dead one)
    let second = agent_over(&first.root, &["org-a"], &Options::open(), false, None).await;
    second.jobs.run_deferred_changes("org-a").await;
    let intent = second.finished(0, "c1").await;
    assert_eq!(intent.state, State::Uncertain);
    let result = parse_report(intent.report.as_deref().unwrap()).unwrap();
    assert_eq!(
        (
            result.outcome,
            result.commands_attempted,
            result.commands_acked
        ),
        (Outcome::Uncertain, 2, 1)
    );
    // the SERVER offers the change again after the restart: never started
    second.offer("org-a", &change).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(writes(&lab), 2, "ZERO resend");
    assert_eq!(lab.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn two_organizations_in_one_agent_keep_their_writes_and_their_authorizations_apart() {
    let lab = lab(device()).await;
    let agent = agent(&["org-a", "org-b"], &Options::open(), false).await;
    // an authorization signed for org-a, offered to org-b: another scope
    let for_a = change_named("org-a", "c1", &lab, |_| {}).await;
    agent.offer("org-b", &for_a).await;
    let intent = agent.finished(1, "c1").await;
    assert_eq!(intent.refusal_code.as_deref(), Some("scope"));
    assert_eq!(writes(&lab), 0);
    assert_eq!(lab.connections.load(Ordering::SeqCst), 0);
    assert!(
        intent_log::get(agent.store(0), "c1")
            .await
            .unwrap()
            .is_none(),
        "org-a was not touched"
    );
    // controle positivo: o mesmo pedido, para a organizacao certa, escreve
    let for_a2 = change_named("org-a", "c2", &lab, |_| {}).await;
    agent.offer("org-a", &for_a2).await;
    assert_eq!(agent.finished(0, "c2").await.state, State::Done);
    assert!(
        intent_log::get(agent.store(1), "c2")
            .await
            .unwrap()
            .is_none()
    );
}

/// Revisao L6: o conjunto dos executores vivos e por (organizacao, mudanca). Antes um `change_id` igual em outra
/// organizacao escondia dela a duvida de uma intencao aberta (a recuperacao a julgava "viva" e a deixava aberta).
#[tokio::test]
async fn two_organizations_that_use_the_same_change_id_do_not_hide_each_others_doubt() {
    let device = device();
    device.lock().unwrap().knobs.hang_on_write = Some(0);
    let lab = lab(device).await;
    let agent = agent(&["org-a", "org-b"], &Options::open(), false).await;
    // org-a runs `c1` and its executor stays alive (the equipment received the first command and hangs)
    let change = change_named("org-a", "c1", &lab, |_| {}).await;
    agent.offer("org-a", &change).await;
    for _ in 0..200 {
        if writes(&lab) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(writes(&lab), 1);
    // org-b has an intent with the SAME change id that no executor of this process runs (a process that died)
    intent_log::record(
        agent.store(1),
        &NewIntent {
            change_id: "c1",
            job_id: "job-other",
            attempt: 1,
            fencing_token: 1,
            authorization_id: &[3; 16],
            asset_id: "asset-1",
            step_commands: &[4],
            base_sha256: None,
            offline: true,
            now_unix: NOW,
        },
    )
    .await
    .unwrap();
    intent_log::sending(agent.store(1), "c1", 0, NOW)
        .await
        .unwrap();
    agent.jobs.run_deferred_changes("org-b").await;
    let other = intent_log::get(agent.store(1), "c1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(other.state, State::Uncertain, "closed in doubt, not hidden");
    // controle positivo: the one that IS alive in org-a is left alone
    agent.jobs.run_deferred_changes("org-a").await;
    let own = intent_log::get(agent.store(0), "c1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(own.state, State::Sending);
}

/// Revisao M1: com uma sessao conduzindo a organizacao, o tick do escalonador nao repete as mudancas adiadas
/// (quem repete e a sessao, que pode perguntar ao SERVER antes); sem sessao ele repete.
#[tokio::test]
async fn the_scheduler_tick_leaves_the_deferred_changes_of_an_organization_with_a_session_to_that_session()
 {
    let lab = lab(device()).await;
    let agent = agent(&["org-a"], &Options::open(), false).await;
    let change = change_named("org-a", "c1", &lab, |_| {}).await;
    agent.clock.set(None);
    agent.offer("org-a", &change).await;
    agent.absent(0, "c1").await;
    // the proof of time is back, and a session is driving the organization
    agent.clock.set(Some(trusted(NOW, NOW)));
    let session = agent.jobs.diagnostics_hold_session("org-a");
    assert!(agent.jobs.diagnostics_session_active("org-a"));
    agent.jobs.run_deferred_changes("org-a").await;
    agent.absent(0, "c1").await;
    assert_eq!(
        lab.connections.load(Ordering::SeqCst),
        0,
        "the tick did not start it"
    );
    // the session ends: the next tick runs it (controle positivo: it was still waiting)
    drop(session);
    assert!(!agent.jobs.diagnostics_session_active("org-a"));
    agent.jobs.run_deferred_changes("org-a").await;
    assert_eq!(agent.finished(0, "c1").await.state, State::Done);
}

/// Revisao M4: o adiado que nao cabe (a lista e de 64) nao some em silencio: tem evento proprio.
#[tokio::test]
async fn the_deferred_change_that_does_not_fit_is_dropped_with_an_event_of_its_own() {
    let lab = lab(device()).await;
    let agent = agent(&["org-a"], &Options::open(), false).await;
    agent.clock.set(None);
    for index in 0..65 {
        let change = change_named("org-a", &format!("c{index}"), &lab, |_| {}).await;
        agent.offer("org-a", &change).await;
        if index == 63 {
            assert!(
                !contains(&agent.log, "change_deferral_dropped"),
                "the 64 first fit"
            );
        }
    }
    let log = String::from_utf8_lossy(&agent.log.lock().unwrap()).into_owned();
    assert_eq!(log.matches("change_deferral_dropped").count(), 1);
    assert_eq!(
        log.matches("change_deferred").count(),
        65,
        "every one of the 65 was said to be waiting"
    );
}

/// How many changes the local state of organization `index` keeps waiting.
async fn waiting(agent: &Agent, index: usize) -> usize {
    intent_log::deferrals(agent.store(index))
        .await
        .unwrap()
        .len()
}

/// Revisao M4 (04-T6), divida obrigatoria antes de `offline_ok`: a espera sobrevive ao reinicio. A mudanca que
/// esperava prova de tempo e retomada pelo processo novo, dentro da validade, escreve UMA vez e a linha some.
#[tokio::test]
async fn a_deferred_change_survives_a_restart_runs_once_and_leaves_no_row() {
    let lab = lab(device()).await;
    let first = agent(&["org-a"], &Options::open(), false).await;
    let change = change_named("org-a", "c1", &lab, |spec| spec.valid_until = NOW + 100).await;
    first.clock.set(None);
    first.offer("org-a", &change).await;
    first.absent(0, "c1").await;
    assert_eq!(waiting(&first, 0).await, 1, "the wait is durable");
    // "the process dies" before the proof of time came back; a new one starts over the same state, with time proven
    let second = agent_over(&first.root, &["org-a"], &Options::open(), false, None).await;
    assert_eq!(writes(&lab), 0);
    second.jobs.run_deferred_changes("org-a").await;
    let intent = second.finished(0, "c1").await;
    assert_eq!(intent.state, State::Done);
    assert_eq!(writes(&lab), 4, "written once");
    assert_eq!(waiting(&second, 0).await, 0, "decided: the row is gone");
    // the SERVER offers it again, and a tick again: never started a second time
    second.offer("org-a", &change).await;
    second.jobs.run_deferred_changes("org-a").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(writes(&lab), 4);
    assert_eq!(lab.connections.load(Ordering::SeqCst), 1);
}

/// A espera que volta depois do prazo nao ganhou tempo: o portao julga a validade de novo e a recusa e `expired`,
/// sem socket, sem gasto, e a linha some. (O controle positivo, dentro do prazo, e o teste acima.)
#[tokio::test]
async fn a_deferred_change_that_comes_back_after_its_window_is_refused_expired_after_a_restart() {
    let lab = lab(device()).await;
    let first = agent(&["org-a"], &Options::open(), false).await;
    let change = change_named("org-a", "c1", &lab, |spec| spec.valid_until = NOW + 100).await;
    first.clock.set(None);
    first.offer("org-a", &change).await;
    assert_eq!(waiting(&first, 0).await, 1);
    let second = agent_over(&first.root, &["org-a"], &Options::open(), false, None).await;
    second.clock.set(Some(trusted(NOW + 5_000, NOW + 5_000)));
    second.jobs.run_deferred_changes("org-a").await;
    let intent = second.finished(0, "c1").await;
    assert_eq!(intent.refusal_code.as_deref(), Some("expired"));
    assert_eq!(lab.connections.load(Ordering::SeqCst), 0);
    assert_eq!(writes(&lab), 0);
    assert!(!intent_log::authorization_used(second.store(0), &change.spec.id).await);
    assert_eq!(waiting(&second, 0).await, 0);
}

/// Um adiado cuja mudanca JA tem intencao (o processo anterior a iniciou e caiu antes de apagar a linha) nunca e
/// retomado: a intencao `sending` vira `uncertain` e NADA e escrito.
#[tokio::test]
async fn a_waiting_row_of_a_change_that_has_an_intent_is_never_resumed_and_the_doubt_stays() {
    let lab = lab(device()).await;
    let first = agent(&["org-a"], &Options::open(), false).await;
    let change = change_named("org-a", "c1", &lab, |_| {}).await;
    first.clock.set(None);
    first.offer("org-a", &change).await;
    assert_eq!(waiting(&first, 0).await, 1);
    // the previous process had started it (command 0 may have left) and died with the row still there
    intent_log::record(
        first.store(0),
        &NewIntent {
            change_id: "c1",
            job_id: "job-c1",
            attempt: 1,
            fencing_token: 5,
            authorization_id: &change.spec.id,
            asset_id: "asset-1",
            step_commands: &[4],
            base_sha256: None,
            offline: true,
            now_unix: NOW,
        },
    )
    .await
    .unwrap();
    intent_log::sending(first.store(0), "c1", 0, NOW)
        .await
        .unwrap();
    let second = agent_over(&first.root, &["org-a"], &Options::open(), false, None).await;
    second.jobs.run_deferred_changes("org-a").await;
    let intent = second.finished(0, "c1").await;
    assert_eq!(intent.state, State::Uncertain);
    assert_eq!(writes(&lab), 0, "nothing was sent");
    assert_eq!(lab.connections.load(Ordering::SeqCst), 0);
    assert_eq!(waiting(&second, 0).await, 0, "the residue row is dropped");
    assert!(contains(&second.log, "change_deferral_dropped"));
}

/// Estouro de `MAX_DEFERRED` na leitura de volta: cabem 64; o resto e dito no log e a linha sai (nao fica uma linha
/// que ninguem retoma); as que ficam seguem esperando (nada e escrito, o tempo continua nao comprovado).
#[tokio::test]
async fn more_waiting_rows_than_the_list_holds_are_dropped_with_an_event_and_the_rest_keep_waiting()
{
    use prost::Message;
    let lab = lab(device()).await;
    let first = agent(&["org-a"], &Options::open(), false).await;
    for index in 0..66 {
        let change = change_named("org-a", &format!("c{index}"), &lab, |_| {}).await;
        intent_log::defer(
            first.store(0),
            &change.assignment.change_id,
            &change.assignment.encode_to_vec(),
            NOW,
        )
        .await
        .unwrap();
    }
    // a row that is not a JobAssignment of its own change is dropped too
    intent_log::defer(
        first.store(0),
        "garbage",
        b"\xff\xff\xff not a message",
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(waiting(&first, 0).await, 67);
    let second = agent_over(&first.root, &["org-a"], &Options::open(), false, None).await;
    second.clock.set(None);
    second.jobs.run_deferred_changes("org-a").await;
    let log = String::from_utf8_lossy(&second.log.lock().unwrap()).into_owned();
    assert_eq!(
        log.matches("change_deferral_dropped").count(),
        3,
        "two that do not fit and one that does not decode"
    );
    assert_eq!(
        waiting(&second, 0).await,
        64,
        "the ones that fit keep waiting"
    );
    assert_eq!(lab.connections.load(Ordering::SeqCst), 0);
    assert_eq!(writes(&lab), 0);
}

/// Revisao L5: uma recusa que nao consegue ser gravada (aqui o id da mudanca nao cabe na tabela) e DITA no log com
/// o codigo, nao se perde em silencio; a recusa comum e gravada e nao gera o aviso.
#[tokio::test]
async fn a_refusal_that_cannot_be_recorded_is_said_in_the_log_and_an_ordinary_one_is_recorded() {
    let lab = lab(device()).await;
    let agent = agent(&["org-a"], &Options::open(), false).await;
    let ordinary = change_named("org-a", "c1", &lab, |spec| spec.valid_until = NOW - 5).await;
    agent.offer("org-a", &ordinary).await;
    assert_eq!(
        agent.finished(0, "c1").await.refusal_code.as_deref(),
        Some("expired")
    );
    assert!(!contains(&agent.log, "change_refusal_not_recorded"));
    let long = "x".repeat(65);
    let unlucky = change_named("org-a", &long, &lab, |spec| spec.valid_until = NOW - 5).await;
    agent.offer("org-a", &unlucky).await;
    agent.absent(0, &long).await;
    assert!(contains(&agent.log, "change_refusal_not_recorded"));
    assert_eq!(lab.connections.load(Ordering::SeqCst), 0);
}

/// The change of `change()` retargeted at another asset (the SERVER signs for the asset it names).
fn retarget(change: &mut Change, asset: &str) {
    change.spec.asset = asset.to_owned();
    change.assignment.asset_id = asset.to_owned();
    change.assignment.write_authorization = change.spec.sign();
}

#[tokio::test]
async fn an_expired_credential_is_never_used_and_the_policy_of_the_package_decides_how_far_it_reaches()
 {
    // DEC-021/026: the credential of asset-1 ends at NOW+50 and the AGENT's trusted time is NOW+100.
    for (org_policy, first, second) in [
        // default (affected operations): only what depends on the expired credential is refused
        (false, "credential_unavailable", None),
        // policy `organization`: EVERY write of the organization is refused while an item is expired
        (true, "organization_expired", Some("organization_expired")),
    ] {
        let lab = lab(device()).await;
        let agent = agent(
            &["org-a"],
            &Options {
                org_policy,
                credential_expires: NOW + 50,
                ..Options::open()
            },
            false,
        )
        .await;
        agent.clock.set(Some(trusted(NOW + 100, NOW + 100)));
        let one = change_named("org-a", "c1", &lab, |_| {}).await;
        agent.offer("org-a", &one).await;
        let intent = agent.finished(0, "c1").await;
        assert_eq!(
            intent.refusal_code.as_deref(),
            Some(first),
            "org_policy {org_policy}"
        );
        assert_eq!(writes(&lab), 0);
        assert_eq!(
            lab.connections.load(Ordering::SeqCst),
            0,
            "no socket with an expired credential"
        );
        let mut other = change_named("org-a", "c2", &lab, |_| {}).await;
        retarget(&mut other, "asset-2");
        agent.offer("org-a", &other).await;
        let intent = agent.finished(0, "c2").await;
        match second {
            // controle positivo: the other asset, with a live credential, writes
            None => {
                assert_eq!(intent.state, State::Done);
                assert_eq!(writes(&lab), 4);
            }
            Some(code) => {
                assert_eq!(intent.refusal_code.as_deref(), Some(code));
                assert_eq!(writes(&lab), 0);
            }
        }
    }
}

/// 04-T7 debt: an equipment that does not answer is `unreachable` (not `precondition_failed`, which says the
/// read proved something wrong); nothing is written, no intent is opened and the authorization is not spent.
#[tokio::test]
async fn an_equipment_that_does_not_answer_is_unreachable_and_nothing_is_written_or_spent() {
    let lab = lab(device()).await;
    let agent = agent(&["org-a"], &Options::open(), false).await;
    let mut unreachable = change_named("org-a", "c1", &lab, |_| {}).await;
    // a loopback port nobody listens on: the connection is refused
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    unreachable.assignment.port = u32::from(closed);
    agent.offer("org-a", &unreachable).await;
    let intent = agent.finished(0, "c1").await;
    assert_eq!(intent.state, State::Refused);
    assert_eq!(intent.refusal_code.as_deref(), Some("unreachable"));
    let result = parse_report(intent.report.as_deref().unwrap()).unwrap();
    assert_eq!(
        (result.outcome, result.commands_attempted),
        (Outcome::Refused, 0)
    );
    assert_eq!(writes(&lab), 0);
    assert!(!intent_log::authorization_used(agent.store(0), &unreachable.spec.id).await);
    // controle positivo: the same change at the address that answers writes
    let reachable = change_named("org-a", "c2", &lab, |_| {}).await;
    agent.offer("org-a", &reachable).await;
    assert_eq!(agent.finished(0, "c2").await.state, State::Done);
    assert_eq!(writes(&lab), 4);
}
