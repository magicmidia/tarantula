//! O AGENT virtual: o mesmo ciclo do AGENT real (`Tarantula-AGENT/src/runtime.rs` + `session.rs`): a cada `sync_interval`
//! abre uma sessão NOVA (TCP + mTLS + HTTP/2), manda o hello com as referências pendentes, lê `Accepted` e os pacotes
//! de operação, confirma o pacote (`PackageAck`), envia os eventos pendentes UM A UM esperando cada recibo durável
//! (parada-e-espera, com o teto de 30 s da sessão), pede trabalho (`JobPoll`, 1.4+) e fecha.
//!
//! O que NÃO é simulado (declarado no contrato): execução de coleta/sondagem contra equipamento (o evento de status é
//! produzido pelo cronograma do pacote, sem sondar nada), spool SQLite, relógio confiável, renovação de certificado.

use crate::{
    fleet::{self, Member},
    stats::{Col, Metric, Stats},
};
use prost::Message;
use ring::digest::{SHA256, digest};
use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tarantula_contracts::{
    agent_session::{
        AgentEvent, AgentFrame, AgentHello, CollectionScheduleEntry, JobAssignment, JobPoll,
        OperationPackageBody, PackageAck, PackageHeld, PendingEventRef, ScheduleOccurrenceClaim,
        StatusScheduleAssignment, agent_frame, agent_session_client::AgentSessionClient,
        server_frame,
    },
    schedule::{Cadence, ZoneRules, due, occurrence_id},
    status_event::{AgentStatusEvent, ObservedStatus},
};
use tokio::{
    sync::{mpsc, watch},
    time::{sleep, sleep_until, timeout},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Request,
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity},
};

/// Tetos do AGENT real (`session.rs`): referencias pendentes no hello e payload de um evento.
const MAX_PENDING_REFERENCES: usize = 10_000;
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct Cfg {
    pub server: String,
    pub ca_pem: Vec<u8>,
    pub server_name: String,
    pub sync: Duration,
    pub ramp: Duration,
    pub duration: Duration,
    pub drain: Duration,
    /// `Some(s)`: o intervalo de status de TODA agenda do pacote vira `s` (perfil Cadencia); `None`: o do pacote.
    pub status_interval: Option<u64>,
    /// Evento opaco extra de `data_bytes` a cada `data_every` s (perfil Dados, so ate o teto de 64 KiB do evento).
    pub data_bytes: usize,
    pub data_every: u64,
    pub minor: u32,
    /// Tamanho (bytes) de CADA uma das 3 representações de um job de coleta que o AGENT executa quando o SERVER o oferece (0: não executa).
    pub collect_bytes: usize,
    /// Tempo que a sessao fica aberta e ociosa depois do trabalho (o AGENT com terminal mantem o fluxo em `standby`).
    pub hold: Duration,
    pub src_ips: u64,
    pub offline_at: Option<Duration>,
    pub offline_for: Duration,
    pub offline_backlog: u64,
    pub storm_at: Option<Duration>,
    pub sync_timeout: Duration,
    /// Reaproveita o canal (a conexao TCP/mTLS/HTTP2) entre as sincronizacoes: cada sessao e um fluxo novo no mesmo canal. O AGENT real
    /// reconecta a cada ciclo; reusar poupa as portas efemeras do hospedeiro (TIME_WAIT) e NAO mede o custo do handshake.
    pub reuse_channel: bool,
}

enum Kind {
    Status { asset: String, degraded: bool },
    Data { len: usize },
}

struct Pend {
    seq: u64,
    kind: Kind,
    sha: [u8; 32],
    observed: i64,
}

struct Sched {
    asset: String,
    every: Duration,
    next: Instant,
}

/// Uma agenda de COLETA do pacote (config, intervalo): o AGENT a executa sozinho quando o slot vence (03-T14).
struct CollSched {
    id: String,
    revision: u64,
    model: Vec<u8>,
    every: u32,
    anchor: i64,
    ends: i64,
    covered: i64,
    assets: Vec<String>,
}

/// Uma ocorrencia vencida a reportar ao SERVER (`ScheduleOccurrenceClaim`).
struct Claim {
    schedule: String,
    revision: u64,
    asset: String,
    slot: i64,
    absorbed: u64,
    model: Vec<u8>,
}

pub struct Final {
    pub pending: usize,
    pub dropped: u64,
}

struct Agent {
    idx: u64,
    id: [u8; 16],
    boot: [u8; 16],
    org: Vec<u8>,
    ip: IpAddr,
    cert_pem: String,
    key_pem: String,
    seq: u64,
    pending: VecDeque<Pend>,
    scheds: Vec<Sched>,
    coll: Vec<CollSched>,
    claims: VecDeque<Claim>,
    assets: Vec<String>,
    binding: u64,
    held: u64,
    next_data: Option<Instant>,
    backlog_done: bool,
    dropped: u64,
    chan: Option<Channel>,
}

struct OpenGuard<'a>(&'a Stats);
impl<'a> OpenGuard<'a> {
    fn new(stats: &'a Stats) -> Self {
        stats.open_delta(true);
        Self(stats)
    }
}
impl Drop for OpenGuard<'_> {
    fn drop(&mut self) {
        self.0.open_delta(false);
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Payload deterministico: reenviar o mesmo evento reenvia os MESMOS bytes (a idempotencia do SERVER depende do hash).
fn payload(idx: u64, p: &Pend) -> Vec<u8> {
    match &p.kind {
        Kind::Status { asset, degraded } => AgentStatusEvent {
            asset_id: asset.clone(),
            status: if *degraded {
                ObservedStatus::Degraded
            } else {
                ObservedStatus::Reachable
            },
        }
        .encode()
        .unwrap_or_default(),
        Kind::Data { len } => {
            let mut v = Vec::with_capacity(*len + 8);
            v.extend_from_slice(b"LOADGEN_OPAQUE\n");
            let mut x = idx.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ p.seq.wrapping_mul(0xD1B5_4A32_D192_ED03)
                | 1;
            while v.len() < *len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                v.extend_from_slice(&x.to_le_bytes());
            }
            v.truncate(*len);
            v
        }
    }
}

impl Agent {
    fn new(m: &Member, cfg: &Cfg) -> Option<Self> {
        let id = fleet::id16(&m.id)?;
        let mut boot = [0_u8; 16];
        boot[..8].copy_from_slice(&m.i.to_be_bytes());
        boot[8..].copy_from_slice(&unix_now().to_be_bytes());
        boot[0] |= 0x80; // nunca todo zero
        let k = cfg.src_ips.max(1);
        let slot = m.i % k;
        Some(Self {
            idx: m.i,
            id,
            boot,
            org: m.org.clone().into_bytes(),
            ip: IpAddr::V4(Ipv4Addr::new(
                127,
                20,
                (slot / 250) as u8,
                (slot % 250) as u8 + 1,
            )),
            cert_pem: m.chain.clone(),
            key_pem: m.key_pem()?,
            seq: 0,
            pending: VecDeque::new(),
            scheds: Vec::new(),
            coll: Vec::new(),
            claims: VecDeque::new(),
            assets: Vec::new(),
            binding: 1,
            held: 0,
            next_data: None,
            backlog_done: false,
            dropped: 0,
            chan: None,
        })
    }

    fn create(&mut self, kind: Kind, st: &Stats) {
        self.seq += 1;
        let mut p = Pend {
            seq: self.seq,
            kind,
            sha: [0; 32],
            observed: unix_now(),
        };
        let sha = digest(&SHA256, &payload(self.idx, &p));
        p.sha.copy_from_slice(sha.as_ref());
        self.pending.push_back(p);
        st.created.fetch_add(1, Relaxed);
        st.tick(Col::EventsCreated, 1);
    }

    fn apply_schedules(&mut self, list: &[StatusScheduleAssignment], cfg: &Cfg, now: Instant) {
        let mut scheds = Vec::new();
        let mut assets = Vec::new();
        for s in list.iter().filter(|s| s.status == "active") {
            let secs = cfg.status_interval.unwrap_or(s.interval_seconds).max(1);
            // Escalona a primeira ocorrencia dentro do intervalo, como as agendas reais de um AGENT com muitos ativos.
            let phase =
                (self.idx.wrapping_mul(2_654_435_761) ^ (scheds.len() as u64 * 40_503)) % secs;
            scheds.push(Sched {
                asset: s.asset_id.clone(),
                every: Duration::from_secs(secs),
                next: now + Duration::from_secs(phase),
            });
            assets.push(s.asset_id.clone());
        }
        self.scheds = scheds;
        self.assets = assets;
    }

    /// Troca as agendas de coleta pelas do pacote, guardando o ponto ja coberto das que continuam (mesma agenda e revisao).
    fn apply_collection(&mut self, entries: &[CollectionScheduleEntry]) {
        let mut next = Vec::new();
        for e in entries.iter().filter(|e| {
            e.state == "active"
                && e.kind == "config"
                && e.cadence == "interval"
                && !e.assets.is_empty()
        }) {
            let covered = self
                .coll
                .iter()
                .find(|c| c.id == e.schedule_id && c.revision == e.revision)
                .map_or(
                    e.effective_from_unix_seconds
                        .max(e.starts_at_unix_seconds - 1),
                    |c| c.covered,
                );
            next.push(CollSched {
                id: e.schedule_id.clone(),
                revision: e.revision,
                model: e.model_sha256.clone(),
                every: e.interval_seconds,
                anchor: e.anchor_unix_seconds,
                ends: e.ends_at_unix_seconds,
                covered,
                assets: e.assets.iter().map(|a| a.asset_id.clone()).collect(),
            });
        }
        self.coll = next;
    }

    /// As ocorrencias de coleta que venceram ate agora viram reivindicacoes (uma por ativo); o slot mais recente vale e os anteriores
    /// contam em `absorbed` (coalescencia, a mesma funcao do SERVER).
    fn due_collections(&mut self) {
        let now = unix_now();
        for c in &mut self.coll {
            let Ok(cadence) = Cadence::interval(c.every, c.anchor) else {
                continue;
            };
            let Ok(Some(d)) = due(&cadence, &ZoneRules::utc(), c.covered, now) else {
                continue;
            };
            c.covered = d.slot;
            if c.ends != 0 && d.slot >= c.ends {
                continue;
            }
            for asset in &c.assets {
                self.claims.push_back(Claim {
                    schedule: c.id.clone(),
                    revision: c.revision,
                    asset: asset.clone(),
                    slot: d.slot,
                    absorbed: d.absorbed,
                    model: c.model.clone(),
                });
            }
        }
    }

    /// Produz os eventos que o cronograma local ja devia ter produzido ate `now`.
    fn generate(&mut self, now: Instant, cfg: &Cfg, st: &Stats) {
        let mut due: Vec<String> = Vec::new();
        for s in &mut self.scheds {
            while s.next <= now {
                due.push(s.asset.clone());
                s.next += s.every;
            }
        }
        for asset in due {
            let degraded = (self.seq + 1).is_multiple_of(7);
            self.create(Kind::Status { asset, degraded }, st);
        }
        if cfg.data_every > 0 && cfg.data_bytes > 0 {
            let next = *self
                .next_data
                .get_or_insert(now + Duration::from_secs(self.idx % cfg.data_every));
            if next <= now {
                self.create(
                    Kind::Data {
                        len: cfg.data_bytes.min(MAX_EVENT_PAYLOAD_BYTES - 1),
                    },
                    st,
                );
                self.next_data = Some(next + Duration::from_secs(cfg.data_every));
            }
        }
    }

    /// Eventos acumulados enquanto o AGENT esteve isolado (perfil Offline): vira pendencia de uma vez.
    fn offline_backlog(&mut self, n: u64, st: &Stats) {
        if self.assets.is_empty() {
            return;
        }
        for k in 0..n {
            let asset = self.assets[(k as usize) % self.assets.len()].clone();
            self.create(
                Kind::Status {
                    asset,
                    degraded: k % 5 == 0,
                },
                st,
            );
        }
    }

    fn endpoint(&self, cfg: &Cfg) -> Result<Endpoint, String> {
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(&cfg.ca_pem))
            .identity(Identity::from_pem(&self.cert_pem, &self.key_pem))
            .domain_name(cfg.server_name.clone());
        Endpoint::from_shared(cfg.server.clone())
            .map_err(|_| "endpoint".to_owned())?
            .tls_config(tls)
            .map_err(|_| "tls_config".to_owned())
            .map(|e| {
                e.connect_timeout(Duration::from_secs(15))
                    .tcp_nodelay(true)
                    .local_address(Some(self.ip))
            })
    }

    async fn sync(&mut self, cfg: &Cfg, st: &Stats) -> Result<(), String> {
        let t_sess = Instant::now();
        let deadline = t_sess + cfg.sync_timeout;
        let left = || deadline.saturating_duration_since(Instant::now());
        // `take`: se a sessao falhar, o canal nao volta (a proxima reconecta).
        let channel = if let Some(c) = self.chan.take() {
            c
        } else {
            let t_conn = Instant::now();
            let c = match timeout(left(), self.endpoint(cfg)?.connect()).await {
                Ok(Ok(c)) => c,
                Ok(Err(_)) => return Err("connect".into()),
                Err(_) => return Err("connect_timeout".into()),
            };
            st.record(Metric::Connect, t_conn);
            c
        };
        let _open = OpenGuard::new(st);
        let mut client =
            AgentSessionClient::new(channel.clone()).max_decoding_message_size(4 * 1024 * 1024);
        let (tx, rx) = mpsc::channel::<AgentFrame>(4);
        let refs = self
            .pending
            .iter()
            .take(MAX_PENDING_REFERENCES)
            .map(|p| PendingEventRef {
                organization_id: self.org.clone(),
                event_id: event_id(self.idx, p.seq).to_vec(),
                payload_sha256: p.sha.to_vec(),
            })
            .collect();
        let hello = AgentHello {
            protocol_major: 1,
            protocol_minor: cfg.minor,
            agent_instance_id: self.id.to_vec(),
            boot_id: self.boot.to_vec(),
            pending: refs,
            organizations: vec![self.org.clone()],
            enrollment_token: Vec::new(),
            packages_held: if self.held > 0 {
                vec![PackageHeld {
                    organization_id: self.org.clone(),
                    revision: self.held,
                }]
            } else {
                Vec::new()
            },
        };
        tx.send(AgentFrame {
            body: Some(agent_frame::Body::Hello(hello)),
        })
        .await
        .map_err(|_| "send_hello")?;
        let t_open = Instant::now();
        let mut resp = match timeout(
            left(),
            client.stream_session(Request::new(ReceiverStream::new(rx))),
        )
        .await
        {
            Ok(Ok(r)) => r.into_inner(),
            Ok(Err(s)) => return Err(format!("open_{:?}", s.code())),
            Err(_) => return Err("open_timeout".into()),
        };
        let first = match timeout(left(), resp.message()).await {
            Ok(Ok(Some(f))) => f.body,
            Ok(Ok(None)) => return Err("closed_before_accepted".into()),
            Ok(Err(s)) => return Err(format!("accept_{:?}", s.code())),
            Err(_) => return Err("accept_timeout".into()),
        };
        let accepted = match first {
            Some(server_frame::Body::Accepted(a)) => a,
            Some(server_frame::Body::Rejected(r)) => return Err(format!("rejected_{}", r.code)),
            _ => return Err("no_accepted".into()),
        };
        st.record(Metric::Open, t_open);
        let minor = accepted.protocol_minor;
        if !accepted.status_schedules.is_empty() {
            self.apply_schedules(&accepted.status_schedules, cfg, Instant::now());
        }
        let mut acks = Vec::new();
        for _ in 0..accepted.package_frames {
            let body = match timeout(left(), resp.message()).await {
                Ok(Ok(Some(f))) => f.body,
                _ => return Err("package_frame".into()),
            };
            match body {
                Some(server_frame::Body::OperationPackage(package)) => {
                    // O gerador confia no SERVER do laboratorio: nao verifica a assinatura Ed25519 (o AGENT real verifica).
                    let b = OperationPackageBody::decode(&package.body[..])
                        .map_err(|_| "package_decode")?;
                    self.binding = b.binding_revision.max(1);
                    self.held = b.package_revision;
                    self.apply_schedules(&b.status_schedules, cfg, Instant::now());
                    self.apply_collection(&b.collection_schedules);
                    acks.push(PackageAck {
                        organization_id: self.org.clone(),
                        package_revision: b.package_revision,
                        stored: true,
                        reason_code: String::new(),
                    });
                }
                Some(server_frame::Body::PackageWithheld(_)) => {}
                _ => return Err("package_unexpected".into()),
            }
        }
        for ack in acks {
            tx.send(AgentFrame {
                body: Some(agent_frame::Body::PackageAck(ack)),
            })
            .await
            .map_err(|_| "send_ack")?;
        }
        // Eventos: parada-e-espera, na ordem, ate o teto de 30 s da sessao.
        while let Some(p) = self.pending.front() {
            if left().is_zero() {
                break;
            }
            let data = payload(self.idx, p);
            let event = AgentEvent {
                organization_id: self.org.clone(),
                event_id: event_id(self.idx, p.seq).to_vec(),
                payload_sha256: p.sha.to_vec(),
                payload: data,
                boot_id: self.boot.to_vec(),
                observed_at_unix_seconds: p.observed,
                binding_revision: self.binding,
            };
            let size = event.payload.len() as u64;
            let t_ev = Instant::now();
            tx.send(AgentFrame {
                body: Some(agent_frame::Body::Event(event)),
            })
            .await
            .map_err(|_| "send_event")?;
            st.bytes_sent.fetch_add(size, Relaxed);
            let reply = match timeout(left(), resp.message()).await {
                Ok(Ok(Some(f))) => f.body,
                Ok(Ok(None)) => return Err("closed_in_events".into()),
                Ok(Err(s)) => return Err(format!("event_{:?}", s.code())),
                Err(_) => return Err("event_timeout".into()),
            };
            match reply {
                Some(server_frame::Body::Receipt(r))
                    if r.event_id == event_id(self.idx, p.seq) && r.payload_sha256 == p.sha =>
                {
                    st.record(Metric::Event, t_ev);
                    st.confirmed.fetch_add(1, Relaxed);
                    st.tick(Col::EventOk, 1);
                    self.pending.pop_front();
                }
                Some(server_frame::Body::Receipt(_)) => return Err("receipt_mismatch".into()),
                Some(server_frame::Body::Rejected(r)) => {
                    st.tick(Col::EventErr, 1);
                    st.error(&format!("event_rejected_{}:{}", r.code, r.safe_message));
                    if r.retryable {
                        break;
                    }
                    // Rejeicao definitiva (evento ruim): o gerador a conta e descarta; o AGENT real ficaria parado nela.
                    self.dropped += 1;
                    self.pending.pop_front();
                    if r.code == 4 || r.code == 3 || r.code == 2 {
                        return Err(format!("rejected_{}", r.code)); // sessao/identidade/vinculo: encerra a sessao
                    }
                }
                _ => return Err("event_unexpected".into()),
            }
        }
        if minor >= 4 && cfg.collect_bytes > 0 {
            // Agendas de coleta vencidas (o AGENT as executa sozinho, mesmo sem o SERVER): reivindica a ocorrencia, recebe o token do job
            // adotado e segue o mesmo caminho de um job (ticket, envio, `JobFinish`), sem `JobStart`.
            self.due_collections();
            let org_text = String::from_utf8_lossy(&self.org).into_owned();
            let mut retry = VecDeque::new();
            while let Some(claim) = self.claims.pop_front() {
                if left().is_zero() {
                    retry.push_back(claim);
                    continue;
                }
                let id = occurrence_id(
                    &org_text,
                    &claim.asset,
                    &claim.schedule,
                    claim.revision,
                    claim.slot,
                );
                tx.send(AgentFrame {
                    body: Some(agent_frame::Body::ScheduleClaim(ScheduleOccurrenceClaim {
                        organization_id: self.org.clone(),
                        occurrence_id: id.clone(),
                        schedule_id: claim.schedule.clone(),
                        revision: claim.revision,
                        asset_id: claim.asset.clone(),
                        scheduled_at_unix_seconds: claim.slot,
                        absorbed: claim.absorbed,
                    })),
                })
                .await
                .map_err(|_| "send_claim")?;
                let answer = match timeout(left().max(Duration::from_secs(5)), resp.message()).await
                {
                    Ok(Ok(Some(f))) => match f.body {
                        Some(server_frame::Body::JobReply(r)) => r,
                        _ => return Err("claim_unexpected".into()),
                    },
                    _ => return Err("claim".into()),
                };
                match answer.code {
                    1 => {
                        let job = JobAssignment {
                            job_id: id,
                            asset_id: claim.asset.clone(),
                            attempt: 1,
                            fencing_token: answer.fencing_token,
                            model_sha256: claim.model.clone(),
                            ..Default::default()
                        };
                        match crate::collect::run(
                            &job,
                            &self.org,
                            cfg.collect_bytes,
                            &tx,
                            &mut resp,
                            channel.clone(),
                            st,
                            deadline,
                            true,
                        )
                        .await
                        {
                            Ok(()) => {
                                st.jobs_ok.fetch_add(1, Relaxed);
                            }
                            Err(class) => {
                                st.jobs_err.fetch_add(1, Relaxed);
                                st.error(&format!("job:{class}"));
                                return Err(class);
                            }
                        }
                    }
                    6 => retry.push_back(claim), // UNAVAILABLE: tenta de novo na proxima sessao
                    code => {
                        st.jobs_err.fetch_add(1, Relaxed);
                        st.error(&format!("claim_reply_{code}"));
                    }
                }
            }
            self.claims = retry;
        }
        if minor >= 4 {
            // Como o AGENT real: pede trabalho; se vier, executa e pede de novo ate a oferta vir vazia.
            for _round in 0..16 {
                let t_poll = Instant::now();
                tx.send(AgentFrame {
                    body: Some(agent_frame::Body::JobPoll(JobPoll {
                        organization_id: self.org.clone(),
                        capacity: 4,
                    })),
                })
                .await
                .map_err(|_| "send_poll")?;
                let offer = match timeout(left().max(Duration::from_secs(5)), resp.message()).await
                {
                    Ok(Ok(Some(f))) => match f.body {
                        Some(server_frame::Body::JobOffer(o)) => o,
                        Some(server_frame::Body::JobReply(_)) => break,
                        _ => return Err("poll".into()),
                    },
                    _ => return Err("poll".into()),
                };
                st.record(Metric::Poll, t_poll);
                if offer.assignments.is_empty() || cfg.collect_bytes == 0 {
                    break;
                }
                for job in &offer.assignments {
                    if !(job.kind.is_empty() || job.kind == "config.collect") {
                        continue;
                    }
                    match crate::collect::run(
                        job,
                        &self.org,
                        cfg.collect_bytes,
                        &tx,
                        &mut resp,
                        channel.clone(),
                        st,
                        deadline,
                        false,
                    )
                    .await
                    {
                        Ok(()) => {
                            st.jobs_ok.fetch_add(1, Relaxed);
                        }
                        Err(class) => {
                            st.jobs_err.fetch_add(1, Relaxed);
                            st.error(&format!("job:{class}"));
                            return Err(class);
                        }
                    }
                }
                if left().is_zero() {
                    break;
                }
            }
        }
        st.record(Metric::Session, t_sess);
        if !cfg.hold.is_zero() {
            sleep(cfg.hold).await;
        }
        drop(tx);
        let _ = timeout(Duration::from_secs(5), async {
            while let Ok(Some(_)) = resp.message().await {}
        })
        .await;
        if cfg.reuse_channel {
            self.chan = Some(channel);
        }
        Ok(())
    }
}

fn event_id(idx: u64, seq: u64) -> [u8; 16] {
    let mut id = [0_u8; 16];
    id[..8].copy_from_slice(&(idx + 1).to_be_bytes());
    id[8..].copy_from_slice(&seq.to_be_bytes());
    id
}

pub async fn run_agent(
    m: Member,
    rank: u64,
    count: u64,
    cfg: Arc<Cfg>,
    st: Arc<Stats>,
    start: Instant,
    mut storm: watch::Receiver<u32>,
) -> Option<Final> {
    let mut a = Agent::new(&m, &cfg)?;
    let begin = start + cfg.ramp.mul_f64(rank as f64 / count.max(1) as f64);
    sleep_until(begin.into()).await;
    let gen_end = start + cfg.ramp + cfg.duration;
    let hard_end = gen_end + cfg.drain;
    let mut next = Instant::now();
    loop {
        let now = Instant::now();
        let elapsed = now.duration_since(start);
        if now >= hard_end || (now >= gen_end && a.pending.is_empty()) {
            break;
        }
        if now < gen_end {
            a.generate(now, &cfg, &st);
        }
        let offline = cfg
            .offline_at
            .is_some_and(|at| elapsed >= at && elapsed < at + cfg.offline_for);
        if offline && !a.backlog_done {
            a.backlog_done = true;
            a.offline_backlog(cfg.offline_backlog, &st);
        }
        if !offline {
            match a.sync(&cfg, &st).await {
                Ok(()) => {
                    st.sessions_ok.fetch_add(1, Relaxed);
                    st.tick(Col::SessionOk, 1);
                }
                Err(class) => {
                    st.sessions_err.fetch_add(1, Relaxed);
                    st.tick(Col::SessionErr, 1);
                    st.error(&class);
                }
            }
        }
        next += cfg.sync;
        while next <= Instant::now() {
            next += cfg.sync;
        }
        tokio::select! {
            () = sleep_until(next.into()) => {}
            _ = storm.changed() => { next = Instant::now(); }
        }
    }
    Some(Final {
        pending: a.pending.len(),
        dropped: a.dropped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pend(seq: u64, kind: Kind) -> Pend {
        Pend {
            seq,
            kind,
            sha: [0; 32],
            observed: 0,
        }
    }

    #[test]
    fn a_resent_event_carries_exactly_the_same_bytes() {
        let a = payload(7, &pend(3, Kind::Data { len: 50_000 }));
        let b = payload(7, &pend(3, Kind::Data { len: 50_000 }));
        let c = payload(7, &pend(4, Kind::Data { len: 50_000 }));
        assert_eq!(a.len(), 50_000);
        assert_eq!(a, b, "o reenvio deve ser identico (idempotencia por hash)");
        assert_ne!(a, c, "eventos distintos tem conteudo distinto");
    }

    #[test]
    fn event_ids_are_unique_per_agent_and_sequence_and_never_zero() {
        assert_ne!(event_id(0, 1), event_id(1, 1));
        assert_ne!(event_id(1, 1), event_id(1, 2));
        assert_ne!(event_id(0, 0), [0; 16]);
    }

    #[test]
    fn status_payload_is_a_valid_status_event_of_the_contract() {
        let bytes = payload(
            1,
            &pend(
                1,
                Kind::Status {
                    asset: "asset-1".into(),
                    degraded: true,
                },
            ),
        );
        let decoded = AgentStatusEvent::decode(&bytes).unwrap().unwrap();
        assert_eq!(decoded.asset_id, "asset-1");
        assert_eq!(decoded.status, ObservedStatus::Degraded);
    }
}
