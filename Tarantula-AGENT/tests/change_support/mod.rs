//! Apoio dos testes do executor de mudancas (04-T6): um "equipamento" de laboratorio com estado (VLANs),
//! que conta o que recebe e falha, cala, trava ou fecha no ponto que o teste manda; o mesmo equipamento
//! como `Transport` em memoria e como servidor TCP; e o "SERVER" de teste que assina autorizacoes de escrita
//! com Ed25519 e as bytes canonicos de `tarantula-contracts`. Nada aqui toca rede real.
#![allow(dead_code)]

use std::{
    collections::BTreeSet,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use prost::Message;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use tarantula_agent::{
    collector::{Transport, TransportError},
    package::key_id_of,
    trusted_time::{TimeEvidence, TrustedTime, TrustedTimeGuard},
};
use tarantula_contracts::write_authorization::{
    WriteAuthorizationBody, WriteAuthorizationEnvelope, signing_input,
};
use tarantula_device_model::Published;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use crate::collector_support::{PASSWORD, base_model, publish, with, without_init};

pub const HOST_PROMPT: &str = "SIM-IOS-01";

/// O que o teste manda o equipamento fazer. Os indices contam so comandos de ESCRITA (os `show` nao).
#[derive(Default, Clone)]
pub struct Knobs {
    /// Esta linha exata e recusada com um erro (`% Invalid input`).
    pub fail_on: Option<String>,
    /// Texto extra na mensagem de erro (o teste planta um segredo aqui).
    pub error_text: String,
    /// O n-esimo comando de escrita e RECEBIDO e depois o equipamento trava: nenhuma resposta, nunca.
    pub hang_on_write: Option<usize>,
    /// O n-esimo comando de escrita e recebido e respondido SEM prompt (resposta ambigua).
    pub silent_on_write: Option<usize>,
    /// O n-esimo comando de escrita e recebido e a sessao e fechada.
    pub close_on_write: Option<usize>,
    /// O eco de cada comando de ESCRITA volta com este sufixo (um eco "quebrado": a primeira linha da resposta
    /// deixa de terminar no comando e o motor nao a remove).
    pub echo_suffix: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Exec,
    Config,
    Vlan,
}

pub struct Device {
    pub vlans: BTreeSet<u32>,
    mode: Mode,
    pending_vlan: Option<u32>,
    pub knobs: Knobs,
    /// Toda linha recebida, na ordem.
    pub received: Vec<String>,
    /// Quantos comandos de escrita chegaram.
    pub writes: usize,
    pub firmware: String,
}

pub enum Reaction {
    Reply(String),
    /// Resposta sem prompt.
    Silent(String),
    Hang,
    Close,
}

impl Device {
    pub fn new() -> Self {
        Self {
            vlans: BTreeSet::new(),
            mode: Mode::Exec,
            pending_vlan: None,
            knobs: Knobs::default(),
            received: Vec::new(),
            writes: 0,
            firmware: "15.2".to_owned(),
        }
    }

    /// A new session starts in the exec mode (what a dead session left is not inherited).
    pub fn new_session(&mut self) {
        self.mode = Mode::Exec;
        self.pending_vlan = None;
    }

    fn prompt(&self) -> String {
        match self.mode {
            Mode::Exec => format!("{HOST_PROMPT}# "),
            Mode::Config => format!("{HOST_PROMPT}(config)# "),
            Mode::Vlan => format!("{HOST_PROMPT}(config-vlan)# "),
        }
    }

    fn running_config(&self) -> String {
        let mut text = format!("hostname {HOST_PROMPT}\n");
        for vlan in &self.vlans {
            text.push_str(&format!("vlan {vlan}\n name v{vlan}\n"));
        }
        text.push_str("end");
        text
    }

    /// A reacao do equipamento a uma linha, ja com o eco e (se for o caso) o prompt.
    pub fn handle(&mut self, line: &str) -> Reaction {
        self.received.push(line.to_owned());
        if line.starts_with("show ") {
            let body = match line {
                "show running-config" => self.running_config(),
                "show version" => format!(
                    "Example IOS Software, Version {}(4)M\nProcessor board ID SN123",
                    self.firmware
                ),
                _ => "% Invalid input detected at '^' marker.".to_owned(),
            };
            return Reaction::Reply(format!("{line}\r\n{body}\r\n{}", self.prompt()));
        }
        let index = self.writes;
        self.writes += 1;
        if self.knobs.hang_on_write == Some(index) {
            return Reaction::Hang;
        }
        if self.knobs.close_on_write == Some(index) {
            return Reaction::Close;
        }
        let body = self.apply(line);
        let echo = format!("{line}{}", self.knobs.echo_suffix);
        if self.knobs.silent_on_write == Some(index) {
            return Reaction::Silent(format!("{echo}\r\n{}", body.unwrap_or_default()));
        }
        match body {
            Ok(text) => Reaction::Reply(format!("{echo}\r\n{text}{}", self.prompt())),
            Err(text) => Reaction::Reply(format!("{echo}\r\n{text}\r\n{}", self.prompt())),
        }
    }

    fn apply(&mut self, line: &str) -> Result<String, String> {
        let refused = || {
            Err(format!(
                "% Invalid input detected at '^' marker. {}",
                self.knobs.error_text
            ))
        };
        if self.knobs.fail_on.as_deref() == Some(line) {
            return refused();
        }
        match (self.mode, line) {
            (Mode::Exec, "configure terminal") => {
                self.mode = Mode::Config;
                Ok(String::new())
            }
            (Mode::Config | Mode::Vlan, "end") => {
                self.mode = Mode::Exec;
                Ok(String::new())
            }
            (Mode::Config, other) if other.starts_with("vlan ") => {
                match other[5..].parse::<u32>() {
                    Ok(id) if (1..=4094).contains(&id) => {
                        self.pending_vlan = Some(id);
                        self.vlans.insert(id);
                        self.mode = Mode::Vlan;
                        Ok(String::new())
                    }
                    _ => refused(),
                }
            }
            (Mode::Vlan, other) if other.starts_with("name ") => Ok(String::new()),
            (Mode::Config, other) if other.starts_with("description ") => Ok(String::new()),
            _ => refused(),
        }
    }
}

pub type Shared = Arc<Mutex<Device>>;

pub fn device() -> Shared {
    Arc::new(Mutex::new(Device::new()))
}

/// O equipamento como transporte de sessao em memoria.
pub struct SimTransport {
    device: Shared,
    pending: Vec<u8>,
    hang: bool,
    close: bool,
}

impl SimTransport {
    pub fn new(device: &Shared) -> Self {
        device.lock().expect("device").new_session();
        Self {
            device: Arc::clone(device),
            pending: Vec::new(),
            hang: false,
            close: false,
        }
    }
}

impl Transport for SimTransport {
    async fn send_line(&mut self, line: &str) -> Result<(), TransportError> {
        let reaction = self.device.lock().expect("device").handle(line);
        match reaction {
            Reaction::Reply(text) | Reaction::Silent(text) => self.pending = text.into_bytes(),
            Reaction::Hang => self.hang = true,
            Reaction::Close => self.close = true,
        }
        Ok(())
    }

    async fn send_key(&mut self, _key: &str) -> Result<(), TransportError> {
        Ok(())
    }

    async fn read_chunk(
        &mut self,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        if self.hang {
            std::future::pending::<()>().await;
        }
        if !self.pending.is_empty() {
            let n = self.pending.len().min(max_bytes.max(1));
            return Ok(self.pending.drain(..n).collect());
        }
        if self.close {
            return Err(TransportError::Closed);
        }
        tokio::time::sleep(timeout).await;
        Err(TransportError::Timeout)
    }

    async fn close(&mut self) {}
}

// ---------------------------------------------------------------------------------------------
// O equipamento atras de um soquete TCP
// ---------------------------------------------------------------------------------------------

pub struct Lab {
    pub address: SocketAddr,
    pub device: Shared,
    /// Conexoes aceitas (um soquete que o AGENT abriu).
    pub connections: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn lab(device: Shared) -> Lab {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let (counted, shared) = (Arc::clone(&connections), Arc::clone(&device));
    let task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(session(socket, Arc::clone(&shared)));
        }
    });
    Lab {
        address,
        device,
        connections,
        task,
    }
}

/// Uma sessao Telnet: linhas (sem IAC) viram comandos do `Device`; as respostas voltam com CRLF.
async fn session(mut socket: TcpStream, device: Shared) {
    device.lock().unwrap().new_session();
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let mut buffer = [0_u8; 512];
        match socket.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(read) => pending.extend_from_slice(&buffer[..read]),
        }
        while let Some(end) = pending.iter().position(|byte| *byte == b'\n') {
            let raw: Vec<u8> = pending.drain(..=end).collect();
            let line: String = String::from_utf8_lossy(&raw)
                .chars()
                .filter(|c| !matches!(c, '\r' | '\n' | '\0') && (*c as u32) < 255)
                .collect();
            let reaction = device.lock().unwrap().handle(&line);
            match reaction {
                Reaction::Reply(text) | Reaction::Silent(text) => {
                    let wire = text.replace("\r\n", "\n").replace('\n', "\r\n");
                    if socket.write_all(wire.as_bytes()).await.is_err() {
                        return;
                    }
                }
                Reaction::Hang => std::future::pending::<()>().await,
                Reaction::Close => return,
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// O modelo
// ---------------------------------------------------------------------------------------------

pub const WRITE_PROMPT: &str = "[A-Za-z0-9_-]+(\\([^)]*\\))?# ?$";

/// Os `error_patterns` do modelo de teste.
pub const ERROR_PATTERNS: [&str; 2] = ["% Invalid input", "% Incomplete command"];

fn action(transport: &str, errors: Option<&[&str]>) -> Value {
    let mut action = json!({
        "transport": transport,
        "params": {
            "id": {"type": "integer", "min": 1, "max": 4094},
            "text": {"type": "string", "pattern": "^[A-Za-z0-9{}% _.-]+$", "max_len": 40}
        },
        "preconditions": [{"fact": "firmware", "op": "present"}],
        "commands": ["configure terminal", "vlan {{id}}", "name v{{id}}", "end"]
    });
    if let Some(errors) = errors {
        let object = action.as_object_mut().expect("action");
        object.insert("error_patterns".into(), json!(errors));
        object.insert("prompt".into(), json!(WRITE_PROMPT));
    }
    action
}

/// O modelo de teste: SSH, sem `session_init`, fluxos `config` (configuracao) e `version` (fatos) e duas
/// acoes: `set_vlan` (4 comandos) e `describe` (3, com um texto livre que pode conter `{{password}}`).
pub fn model(writable: bool) -> Published {
    model_with(writable.then_some(&ERROR_PATTERNS[..]))
}

/// O mesmo modelo com os `error_patterns` que o teste escolhe (`None`: nao gravavel).
pub fn model_with(errors: Option<&[&str]>) -> Published {
    let mut actions = json!({
        "set_vlan": action("ssh", errors),
        "describe": action("ssh", errors),
    });
    actions["describe"]["commands"] = json!(["configure terminal", "description {{text}}", "end"]);
    actions["describe"]["params"] = json!({
        "text": {"type": "string", "pattern": "^[A-Za-z0-9{}% _.-]+$", "max_len": 40}
    });
    // Uma acao por Telnet no mesmo modelo (os tres transportes declarados): uma mudanca nao mistura transportes.
    actions["via_telnet"] = action("telnet", errors);
    let mut base = without_init(base_model());
    base["transports"] = json!([{"kind": "ssh", "port": 22}, {"kind": "telnet", "port": 23}, {"kind": "snmp", "snmp_versions": ["v3"]}]);
    publish(&with(
        base,
        json!({"actions": actions, "capabilities": ["config.collect", "facts.collect"]}),
    ))
}

/// O modelo com a acao sobre Telnet (so o Telnet declarado), gravavel ou nao.
pub fn telnet_model(writable: bool) -> Published {
    telnet_model_at(23, None, writable, 1_000)
}

/// O mesmo, na porta `port` (o laboratorio em loopback) e com o `id` que o teste quiser (o SERVER nao aceita dois
/// modelos de mesmo id e bytes diferentes).
pub fn telnet_model_at(
    port: u16,
    id: Option<&str>,
    writable: bool,
    step_timeout_ms: u32,
) -> Published {
    let mut model = without_init(base_model());
    if let Some(id) = id {
        model["id"] = json!(id);
    }
    model["transports"] = json!([{"kind": "telnet", "port": port}]);
    // How long the AGENT waits for the answer of ONE step (a hung device times the write out after this long).
    model["limits"]["step_timeout_ms"] = json!(step_timeout_ms);
    model["limits"]["max_duration_ms"] = json!(step_timeout_ms.max(5_000));
    for flow in ["version", "config", "probe"] {
        model["flows"][flow]["transport"] = json!("telnet");
    }
    model["flows"]
        .as_object_mut()
        .expect("flows")
        .remove("system");
    model["actions"] =
        json!({"set_vlan": action("telnet", writable.then_some(&ERROR_PATTERNS[..]))});
    model["capabilities"] = json!(["config.collect", "facts.collect"]);
    publish(&model)
}

// ---------------------------------------------------------------------------------------------
// O "SERVER" que assina autorizacoes
// ---------------------------------------------------------------------------------------------

/// Tempo comprovado de teste: o intervalo `[earliest, latest]` em segundos.
pub fn trusted(earliest: i64, latest: i64) -> TrustedTime {
    let now = std::time::Instant::now();
    let evidence =
        TimeEvidence::authenticated_sample(earliest * 1_000, latest * 1_000, "boot-change", now)
            .expect("evidence");
    TrustedTimeGuard::new("boot-change")
        .expect("guard")
        .accept(Some(&evidence), now)
        .expect("trusted time")
}

pub const AGENT: [u8; 16] = [0xa1; 16];
pub const NOW: i64 = 1_800_000_000;

pub fn signer(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("signer")
}

pub fn public(seed: u8) -> [u8; 32] {
    signer(seed)
        .public_key()
        .as_ref()
        .try_into()
        .expect("32 bytes")
}

/// O que o SERVER de teste coloca numa autorizacao; tudo pode ser trocado para montar o caso adverso.
#[derive(Clone)]
pub struct AuthSpec {
    pub seed: u8,
    pub id: [u8; 16],
    pub agent: [u8; 16],
    pub organization: String,
    pub asset: String,
    pub change: String,
    pub attempt: u32,
    pub model: [u8; 32],
    pub digest: [u8; 32],
    pub base: [u8; 32],
    pub issued_at: i64,
    pub not_before: i64,
    pub valid_until: i64,
    pub offline_ok: bool,
    pub transport: String,
    pub telnet_org: bool,
    pub telnet_asset: bool,
    pub trigger: String,
    pub verify_read: bool,
}

impl AuthSpec {
    pub fn new(organization: &str, asset: &str, change: &str) -> Self {
        Self {
            seed: 1,
            id: [0x11; 16],
            agent: AGENT,
            organization: organization.to_owned(),
            asset: asset.to_owned(),
            change: change.to_owned(),
            attempt: 1,
            model: [0; 32],
            digest: [0; 32],
            base: [0; 32],
            issued_at: NOW - 10,
            not_before: NOW - 10,
            valid_until: NOW + 900,
            offline_ok: false,
            transport: "ssh".to_owned(),
            telnet_org: false,
            telnet_asset: false,
            trigger: "delivered_change".to_owned(),
            verify_read: true,
        }
    }

    pub fn body(&self) -> WriteAuthorizationBody {
        WriteAuthorizationBody {
            id: self.id.to_vec(),
            organization_id: self.organization.clone(),
            agent_instance_id: self.agent.to_vec(),
            asset_id: self.asset.clone(),
            change_id: self.change.clone(),
            attempt: self.attempt,
            model_sha256: self.model.to_vec(),
            action_digest: self.digest.to_vec(),
            expected_base_sha256: self.base.to_vec(),
            origin: "manual".to_owned(),
            authorized_by: "user-1".to_owned(),
            action_type: "manual".to_owned(),
            offline_ok: self.offline_ok,
            trigger: self.trigger.clone(),
            issued_at: self.issued_at,
            not_before: self.not_before,
            valid_until: self.valid_until,
            verify_read: self.verify_read,
            transport: self.transport.clone(),
            telnet_org_enabled: self.telnet_org,
            telnet_asset_enabled: self.telnet_asset,
            approved_host_keys: Vec::new(),
        }
    }

    /// O envelope assinado com o rotulo de dominio da autorizacao.
    pub fn sign(&self) -> Vec<u8> {
        self.sign_body(self.body().encode_to_vec(), signing_input)
    }

    /// A MESMA autorizacao, integra, assinada com o rotulo do PACOTE: nao pode valer.
    pub fn sign_with_package_label(&self) -> Vec<u8> {
        self.sign_body(
            self.body().encode_to_vec(),
            tarantula_contracts::operation_package::signing_input,
        )
    }

    pub fn sign_body(&self, body: Vec<u8>, input: fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
        let signature = signer(self.seed).sign(&input(&body)).as_ref().to_vec();
        WriteAuthorizationEnvelope {
            body,
            signature,
            key_id: key_id_of(&public(self.seed)).to_vec(),
        }
        .encode_to_vec()
    }
}

/// Um segredo plantado que nenhum relatorio, linha local ou registro pode conter.
pub const SECRET: &str = PASSWORD;
