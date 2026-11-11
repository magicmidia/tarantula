//! Apoio dos testes da descoberta e do verificador de portas (05-T3, 05-T4): uma rede ESPIA que registra cada
//! tentativa (instante, endereco, tipo), mede a concorrencia e responde como o teste manda, e os montadores de
//! escopo e de pedido. Nenhum teste daqui toca uma rede real: o espiao nao abre socket, e os testes com `SystemNet`
//! usam so loopback sob a politica de laboratorio (feature `diagnostics`).
#![allow(dead_code)]

use std::{
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tarantula_agent::{
    discovery::{
        Banner, BatchSink, IcmpReply, Net, Plan, RunOutcome, SnmpCredential, SnmpFacts, TcpReply,
        run,
    },
    discovery_scope::{Admission, Permitted, ScopePolicy, admit},
    protocol::{DiscoveryAssignment, DiscoveryScopeEntry},
};
use tokio::{sync::Semaphore, time::Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IcmpMode {
    /// Um host vivo responde ao eco.
    Alive,
    Silent,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Kind {
    Icmp,
    Tcp(u16),
    Snmp(String),
    Mac,
}

#[derive(Clone, Debug)]
pub struct Call {
    pub at: Instant,
    pub ip: Ipv4Addr,
    pub kind: Kind,
}

type AliveFn = Box<dyn Fn(Ipv4Addr) -> bool + Send + Sync>;
type SnmpFn =
    Box<dyn Fn(&SnmpCredential, Ipv4Addr) -> Result<SnmpFacts, &'static str> + Send + Sync>;

pub struct SpyNet {
    pub alive: AliveFn,
    pub icmp: IcmpMode,
    pub open_ports: Vec<u16>,
    pub delay: Duration,
    pub banner: Option<Vec<u8>>,
    pub snmp: SnmpFn,
    pub mac: Option<[u8; 6]>,
    pub calls: Mutex<Vec<Call>>,
    in_flight: AtomicUsize,
    pub max_in_flight: AtomicUsize,
}

impl SpyNet {
    pub fn new() -> Self {
        Self {
            alive: Box::new(|_| true),
            icmp: IcmpMode::Alive,
            open_ports: vec![22],
            delay: Duration::ZERO,
            banner: None,
            snmp: Box::new(|_, _| Err("snmp_failed")),
            mac: None,
            calls: Mutex::new(Vec::new()),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
        }
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    pub fn count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    pub fn max_in_flight(&self) -> usize {
        self.max_in_flight.load(Ordering::SeqCst)
    }

    fn record(&self, ip: Ipv4Addr, kind: Kind) {
        self.calls.lock().unwrap().push(Call {
            at: Instant::now(),
            ip,
            kind,
        });
    }

    async fn hold(&self) {
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Net for SpyNet {
    async fn icmp(&self, target: &Permitted, _timeout: Duration) -> IcmpReply {
        self.record(target.ip(), Kind::Icmp);
        self.hold().await;
        match self.icmp {
            IcmpMode::Unavailable => IcmpReply::Unavailable,
            IcmpMode::Alive if (self.alive)(target.ip()) => IcmpReply::Alive { latency_ms: 5 },
            _ => IcmpReply::Silent,
        }
    }

    async fn tcp(
        &self,
        target: &Permitted,
        port: u16,
        _timeout: Duration,
        banner: Banner,
    ) -> TcpReply {
        self.record(target.ip(), Kind::Tcp(port));
        self.hold().await;
        if !(self.alive)(target.ip()) {
            return TcpReply::Silent;
        }
        if !self.open_ports.contains(&port) {
            return TcpReply::Refused { latency_ms: 2 };
        }
        TcpReply::Open {
            latency_ms: 3,
            banner: (banner != Banner::None)
                .then(|| self.banner.clone())
                .flatten(),
        }
    }

    async fn snmp(
        &self,
        target: &Permitted,
        credential: &SnmpCredential,
        _allow_v2c: bool,
        _timeout: Duration,
    ) -> Result<SnmpFacts, &'static str> {
        self.record(target.ip(), Kind::Snmp(credential.id.clone()));
        self.hold().await;
        (self.snmp)(credential, target.ip())
    }

    fn neighbor_mac(&self, target: &Permitted) -> Option<[u8; 6]> {
        self.record(target.ip(), Kind::Mac);
        self.mac
    }
}

/// O destino dos lotes na memoria; `fail_from`: a partir deste `seq` o disco "encheu".
/// Os lotes guardados: `(seq, bytes)` em ordem.
pub type Batches = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;

pub struct MemorySink {
    pub batches: Batches,
    pub fail_from: Option<u64>,
}

impl MemorySink {
    pub fn new() -> (Self, Batches) {
        let batches = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                batches: Arc::clone(&batches),
                fail_from: None,
            },
            batches,
        )
    }
}

impl BatchSink for MemorySink {
    async fn put(&mut self, seq: u64, payload: Vec<u8>) -> bool {
        if self.fail_from.is_some_and(|from| seq >= from) {
            return false;
        }
        self.batches.lock().unwrap().push((seq, payload));
        true
    }
}

/// Um escopo do pacote: `10.0.0.0/24` menos `10.0.0.9/32`, TCP 22, 23 e 80, todos os protocolos, ate 256 hosts.
pub fn entry() -> DiscoveryScopeEntry {
    DiscoveryScopeEntry {
        scope_id: "scope-1".into(),
        revision: 3,
        state: "enabled".into(),
        allow: vec!["10.0.0.0/24".into()],
        exclude: vec!["10.0.0.9/32".into()],
        tcp_ports: vec![22, 23, 80],
        protocols: vec![
            "icmp".into(),
            "tcp".into(),
            "ssh_banner".into(),
            "telnet_banner".into(),
            "snmp".into(),
        ],
        max_hosts: 256,
        rate_hosts_per_second: 50,
        concurrency: 64,
        ..Default::default()
    }
}

/// O pedido do SERVER sobre `targets`, com os protocolos e as portas que o teste quer.
pub fn request(targets: &[&str], protocols: &[&str], ports: &[u32]) -> DiscoveryAssignment {
    DiscoveryAssignment {
        run_id: "run-1".into(),
        scope_id: "scope-1".into(),
        scope_revision: 3,
        targets: targets.iter().map(|t| (*t).to_owned()).collect(),
        tcp_ports: ports.to_vec(),
        protocols: protocols.iter().map(|p| (*p).to_owned()).collect(),
        ..Default::default()
    }
}

/// Admite o pedido sobre o escopo (politica de producao) e falha o teste se for recusado.
pub fn admitted(entry: &DiscoveryScopeEntry, request: &DiscoveryAssignment) -> Admission {
    admit(Some(entry), request, &ScopePolicy::production()).expect("the request is admitted")
}

/// Executa o plano sem credenciais, sem janela, sem cancelamento e com os 64 acessos do AGENT.
pub async fn run_plain(
    net: &Arc<SpyNet>,
    admission: Admission,
) -> (RunOutcome, Vec<(u64, Vec<u8>)>) {
    run_with(
        net,
        admission,
        Vec::new(),
        Semaphore::new(64),
        std::future::pending(),
    )
    .await
}

pub async fn run_with(
    net: &Arc<SpyNet>,
    admission: Admission,
    credentials: Vec<SnmpCredential>,
    probes: Semaphore,
    cancel: impl std::future::Future<Output = ()> + Send,
) -> (RunOutcome, Vec<(u64, Vec<u8>)>) {
    let (sink, batches) = MemorySink::new();
    let outcome = run(
        Arc::clone(net),
        Arc::new(probes),
        Plan {
            admission,
            credentials,
            window: None,
        },
        sink,
        cancel,
        std::future::pending(),
    )
    .await;
    let kept = batches.lock().unwrap().clone();
    (outcome, kept)
}

/// Os enderecos distintos que o espiao viu, como texto ordenado.
pub fn seen(net: &SpyNet) -> Vec<String> {
    let mut ips: Vec<Ipv4Addr> = net.calls().iter().map(|call| call.ip).collect();
    ips.sort_unstable();
    ips.dedup();
    ips.iter().map(ToString::to_string).collect()
}
