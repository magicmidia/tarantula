//! Apoio dos testes do transporte SSH (03-T5): armazenamento da organizacao em diretorio temporario
//! e acesso as personas SSH do laboratorio de simuladores (`docs/desenvolvimento/lab-sim`).
//!
//! As senhas das personas sao geradas por `lab_sim.py` em `.local/lab-sim/sim/<persona>/secret.env`
//! (ignorado pelo Git). Os testes que precisam do laboratorio leem a pasta de
//! `TARANTULA_LAB_SIM_RUNTIME` (o `.local/lab-sim` do repositorio que subiu o laboratorio) e, sem
//! ela ou com o laboratorio parado, pulam; com `TARANTULA_TEST_REQUIRE_LAB=1` falham. Nenhum
//! segredo e impresso.
#![allow(dead_code)]

use std::{
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use tarantula_agent::{
    collector::{
        host_keys::{Fingerprint, HostKeyBinding, HostKeyPolicy, KeyState, install, known_keys},
        ssh::{AlgorithmProfile, AuthAttempts, SshAuth, SshConfig, SshError, SshTransport},
    },
    spool::{OrganizationId, OrganizationStore},
};
use zeroize::Zeroizing;

/// Os testes de laboratorio rodam um de cada vez: o `sshd` das personas limita conexoes simultaneas
/// ainda sem autenticar (`MaxStartups`) e as personas sao compartilhadas com outras suites.
static LAB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    LAB_LOCK.lock().await
}

pub const ORG: &str = "org-ssh";
pub const ASSET: &str = "asset-1";
pub const NOW: i64 = 1_800_000_000;

pub const PORT_CISCO_IOS: u16 = 16230;
pub const PORT_CISCO_LEGACY: u16 = 16231;
pub const PORT_FORTIOS: u16 = 16232;
pub const PORT_JUNOS: u16 = 16233;

pub fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

pub struct Lab {
    runtime: PathBuf,
}

/// O laboratorio, ou `None` (teste pulado) se nao ha pasta de segredos ou a persona esta parada.
pub fn lab(ports: &[u16]) -> Option<Lab> {
    let required = std::env::var("TARANTULA_TEST_REQUIRE_LAB").is_ok_and(|value| value == "1");
    let skip = |why: &str| {
        assert!(!required, "laboratorio exigido: {why}");
        eprintln!("PULADO: {why}");
        None
    };
    let Ok(runtime) = std::env::var("TARANTULA_LAB_SIM_RUNTIME") else {
        return skip("TARANTULA_LAB_SIM_RUNTIME ausente");
    };
    for port in ports {
        if TcpStream::connect_timeout(&addr(*port), Duration::from_millis(500)).is_err() {
            return skip("persona SSH do laboratorio parada");
        }
    }
    Some(Lab {
        runtime: PathBuf::from(runtime),
    })
}

impl Lab {
    pub fn secret(&self, persona: &str, key: &str) -> Zeroizing<String> {
        let path = self.runtime.join("sim").join(persona).join("secret.env");
        let text = Zeroizing::new(std::fs::read_to_string(&path).expect("secret.env da persona"));
        let value = text
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key}=")))
            .expect("chave no secret.env");
        Zeroizing::new(value.trim().to_owned())
    }

    pub fn password(&self, persona: &str) -> SshAuth {
        SshAuth::Password {
            username: self.secret(persona, "TSIM_USER"),
            password: self.secret(persona, "TSIM_PASSWORD"),
        }
    }

    pub fn client_private_key(&self) -> Zeroizing<String> {
        Zeroizing::new(
            std::fs::read_to_string(self.runtime.join("sim").join("clients").join("id_ed25519"))
                .expect("chave privada de teste do cliente"),
        )
    }
}

pub async fn open_store(root: &Path) -> Arc<OrganizationStore> {
    Arc::new(
        OrganizationStore::open(
            root,
            OrganizationId::new(ORG).expect("org"),
            Zeroizing::new([7; 32]),
        )
        .await
        .expect("armazenamento da organizacao"),
    )
}

pub fn binding(
    store: &Arc<OrganizationStore>,
    asset: &str,
    policy: HostKeyPolicy,
) -> Box<HostKeyBinding> {
    Box::new(HostKeyBinding::new(store.clone(), asset, policy, NOW).expect("binding"))
}

pub fn attempts<'a>(
    store: &'a OrganizationStore,
    asset: &'a str,
    max_failures: u32,
    now_unix: i64,
) -> AuthAttempts<'a> {
    AuthAttempts {
        store,
        asset_id: asset,
        credential_ref: "cred-1",
        max_failures,
        cooldown_secs: 600,
        now_unix,
    }
}

pub fn config(port: u16) -> SshConfig {
    let mut config = SshConfig::new(addr(port));
    config.connect_timeout = Duration::from_secs(10);
    config.auth_timeout = Duration::from_secs(10);
    config
}

pub async fn connect(
    store: &Arc<OrganizationStore>,
    asset: &str,
    policy: HostKeyPolicy,
    config: &SshConfig,
    auth: &SshAuth,
    max_failures: u32,
    now_unix: i64,
) -> Result<SshTransport, SshError> {
    SshTransport::connect(
        config,
        auth,
        binding(store, asset, policy),
        &attempts(store, asset, max_failures, now_unix),
    )
    .await
}

/// O fluxo do administrador: a chave desconhecida e recusada e reportada como candidata; aqui ela
/// e aprovada. Devolve a impressao digital aprovada.
pub async fn learn_and_approve(
    store: &Arc<OrganizationStore>,
    asset: &str,
    config: &SshConfig,
) -> Fingerprint {
    let never_sent = SshAuth::Password {
        username: Zeroizing::new("nobody".to_owned()),
        password: Zeroizing::new("never-sent".to_owned()),
    };
    let result = connect(
        store,
        asset,
        HostKeyPolicy::Deny,
        config,
        &never_sent,
        3,
        NOW,
    )
    .await;
    assert!(
        matches!(result, Err(SshError::HostKey(_))),
        "a chave desconhecida deve ser recusada"
    );
    let candidates: Vec<_> = known_keys(store, asset)
        .await
        .expect("chaves")
        .into_iter()
        .filter(|key| key.state == KeyState::Candidate)
        .collect();
    let key = candidates.last().expect("candidata registrada");
    install(
        store,
        asset,
        &key.algorithm,
        &key.fingerprint,
        KeyState::Approved,
        NOW,
    )
    .await
    .expect("aprovar");
    key.fingerprint.clone()
}

pub fn modern(config: SshConfig) -> SshConfig {
    SshConfig {
        profile: AlgorithmProfile::Modern,
        ..config
    }
}
