//! The probes of discovery (05-T3): the part of the AGENT that touches the network of a run. It knows nothing about
//! the session, the vault or the package: it receives an [`Admission`](crate::discovery_scope::Admission) (the
//! scope of the SIGNED package crossed with the request) and the credentials already resolved, and hands back
//! batches of evidence and a summary.
//!
//! * **Nothing opens a socket without a [`Permitted`].** Every method of [`Net`] takes `&Permitted`, which only
//!   [`Scope::permit`](crate::discovery_scope::Scope::permit) makes, and the host task asks the gate AGAIN right
//!   before each attempt (the run may have been cancelled, its window closed, in the meantime).
//! * **No privilege, no raw socket.** Liveness is an ICMP echo through the unprivileged ping socket where the OS has
//!   one (`discovery_icmp`), else a plain `connect()`; no SYN, no ARP, no pcap. The MAC is only read from the cache
//!   of neighbours the OS already holds, for the addresses of THIS run, and is evidence, never identity.
//! * **What comes back is data.** A banner is read with a ceiling BEFORE it is kept, controls are removed, telnet
//!   negotiation is discarded unanswered; nothing is allocated in proportion to what the remote sends.
//! * **Honest partial result.** Cancelled, deadline, window or a full disk stop NEW addresses at once; what was
//!   already learned is delivered and the summary says why it stopped (DEC-025).

use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::{StreamExt, stream};
use tarantula_contracts::{
    cidr::Cidr,
    discovery_batch::{
        Batch, Host, MAC_SOURCE, MAX_CHASSIS, MAX_SERIAL, MAX_SSH_BANNER, MAX_SYS_DESCR,
        MAX_SYS_NAME, MAX_TELNET_BANNER, Snmp, Summary, clean_text, is_oid, parse_summary,
    },
    discovery_result::{MAX_BATCH_BYTES, MAX_BATCH_HOSTS, PAYLOAD_PREFIX},
};
use tokio::{
    io::AsyncReadExt,
    net::TcpStream,
    sync::Semaphore,
    task::JoinSet,
    time::{MissedTickBehavior, interval, timeout},
};
use zeroize::Zeroizing;

use crate::{
    collector::snmp::{
        Limits as SnmpLimits, Policy, Profile, SnmpClient, SnmpError,
        ber::Oid,
        pdu::{Value, VarBind},
        usm::{AuthProto, UsmCredentials},
        value_text,
    },
    discovery_icmp,
    discovery_scope::{Admission, Permitted, Protocols, Scope, WindowState},
};

/// Probes in flight in the whole AGENT (all organizations together; P-51, provisional).
pub const PROBE_PERMITS: usize = 64;
const ICMP_TIMEOUT: Duration = Duration::from_secs(1);
/// 2 s per port (05-T4, provisional). On Windows a connect to a CLOSED port reports the refusal only after about 2.04 s
/// (the stack retries before giving up, measured on loopback 11/11/2026), so with 2 s a closed port would read as
/// `filtered`: there the timeout is 3 s. The difference is declared in the task file (debt).
pub const TCP_TIMEOUT: Duration = Duration::from_secs(if cfg!(windows) { 3 } else { 2 });
const BANNER_TIMEOUT: Duration = Duration::from_secs(2);
const SNMP_TIMEOUT: Duration = Duration::from_secs(2);
const PORTS_IN_PARALLEL: usize = 4;
/// In-flight probes of a stopped run finish or are aborted within this.
const STOP_GRACE: Duration = Duration::from_secs(3);
const WINDOW_TICK: Duration = Duration::from_secs(1);
/// A batch is closed before it reaches the ceiling of the SERVER (`MAX_BATCH_BYTES`): the rest of the room is the
/// envelope and the host that closes it.
const BATCH_SOFT_BYTES: usize = MAX_BATCH_BYTES - 8 * 1024;
/// One byte over the ceiling, to tell a line that fits from one that was cut.
const BANNER_SSH_READ: usize = MAX_SSH_BANNER + 1;
const BANNER_TELNET_READ: usize = MAX_TELNET_BANNER;

// ---------------------------------------------------------------------------------------------
// The network, as the engine sees it (the real one below; a spy in the tests)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IcmpReply {
    Alive {
        latency_ms: u32,
    },
    Silent,
    /// No unprivileged mechanism here (or no permission): the run falls back to TCP and says so.
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Banner {
    None,
    Ssh,
    Telnet,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TcpReply {
    Open {
        latency_ms: u32,
        banner: Option<Vec<u8>>,
    },
    /// RST: the host is there and the port is closed.
    Refused { latency_ms: u32 },
    /// No answer in the timeout.
    Silent,
    /// Route or network error.
    Error,
}

/// A resolved SNMP credential (the material comes from the local vault; it never leaves the AGENT).
pub struct SnmpCredential {
    pub id: String,
    pub secret: SnmpSecret,
}

pub enum SnmpSecret {
    V2c(Zeroizing<String>),
    V3 {
        user: String,
        auth: Option<Zeroizing<String>>,
        privacy: Option<Zeroizing<String>>,
    },
}

impl SnmpCredential {
    fn version(&self) -> &'static str {
        match self.secret {
            SnmpSecret::V2c(_) => "v2c",
            SnmpSecret::V3 { .. } => "v3",
        }
    }
}

impl std::fmt::Debug for SnmpCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SnmpCredential")
            .field("version", &self.version())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SnmpFacts {
    pub sys_object_id: Option<String>,
    pub sys_descr: Option<String>,
    pub sys_name: Option<String>,
    pub serial: Option<String>,
    pub chassis_id: Option<String>,
}

pub trait Net: Send + Sync + 'static {
    fn icmp(&self, target: &Permitted, timeout: Duration)
    -> impl Future<Output = IcmpReply> + Send;

    fn tcp(
        &self,
        target: &Permitted,
        port: u16,
        timeout: Duration,
        banner: Banner,
    ) -> impl Future<Output = TcpReply> + Send;

    fn snmp(
        &self,
        target: &Permitted,
        credential: &SnmpCredential,
        allow_v2c: bool,
        timeout: Duration,
    ) -> impl Future<Output = Result<SnmpFacts, &'static str>> + Send;

    /// The MAC of an address the OS already knows (its cache of neighbours), if any.
    fn neighbor_mac(&self, target: &Permitted) -> Option<[u8; 6]>;
}

/// The real network of the AGENT.
pub struct SystemNet {
    snmp_port: u16,
}

impl SystemNet {
    pub const fn new() -> Self {
        Self { snmp_port: 161 }
    }

    /// Laboratory and tests ONLY (feature `diagnostics`): a simulated SNMP agent listens on another port.
    #[cfg(any(test, feature = "diagnostics"))]
    pub const fn with_snmp_port(snmp_port: u16) -> Self {
        Self { snmp_port }
    }
}

impl Default for SystemNet {
    fn default() -> Self {
        Self::new()
    }
}

impl Net for SystemNet {
    async fn icmp(&self, target: &Permitted, wait: Duration) -> IcmpReply {
        discovery_icmp::echo(target, wait).await
    }

    async fn tcp(&self, target: &Permitted, port: u16, wait: Duration, banner: Banner) -> TcpReply {
        connect(target, port, wait, banner).await
    }

    async fn snmp(
        &self,
        target: &Permitted,
        credential: &SnmpCredential,
        allow_v2c: bool,
        wait: Duration,
    ) -> Result<SnmpFacts, &'static str> {
        snmp_get(target, self.snmp_port, credential, allow_v2c, wait).await
    }

    fn neighbor_mac(&self, target: &Permitted) -> Option<[u8; 6]> {
        discovery_icmp::neighbor_mac(target)
    }
}

/// `connect()` (never a raw SYN), with the banner when asked for. The stream is closed when this returns.
pub async fn connect(target: &Permitted, port: u16, wait: Duration, banner: Banner) -> TcpReply {
    let started = Instant::now();
    let address = SocketAddr::new(IpAddr::V4(target.ip()), port);
    match timeout(wait, TcpStream::connect(address)).await {
        Ok(Ok(mut stream)) => {
            let latency_ms = elapsed_ms(started);
            let banner = match banner {
                Banner::None => None,
                kind => read_banner(&mut stream, kind).await,
            };
            TcpReply::Open { latency_ms, banner }
        }
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            TcpReply::Refused {
                latency_ms: elapsed_ms(started),
            }
        }
        Ok(Err(_)) => TcpReply::Error,
        Err(_) => TcpReply::Silent,
    }
}

fn elapsed_ms(started: Instant) -> u32 {
    u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX)
}

/// Reads at most the ceiling of the banner, in at most `BANNER_TIMEOUT`: the buffer is fixed, nothing grows with
/// what the remote sends (A3-8). SSH stops at the end of the identification line.
async fn read_banner(stream: &mut TcpStream, kind: Banner) -> Option<Vec<u8>> {
    let capacity = match kind {
        Banner::Ssh => BANNER_SSH_READ,
        Banner::Telnet => BANNER_TELNET_READ,
        Banner::None => return None,
    };
    let mut buffer = vec![0_u8; capacity];
    let mut length = 0;
    let _ = timeout(BANNER_TIMEOUT, async {
        while length < capacity {
            match stream.read(&mut buffer[length..]).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    length += read;
                    if kind == Banner::Ssh && buffer[..length].contains(&b'\n') {
                        break;
                    }
                }
            }
        }
    })
    .await;
    buffer.truncate(length);
    (length > 0).then_some(buffer)
}

fn arcs(arcs: &[u32]) -> Result<Oid, &'static str> {
    Oid::from_arcs(arcs.to_vec()).map_err(|_| "snmp_oid")
}

const SYS_OBJECT_ID: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 2, 0];
const SYS_DESCR: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 1, 0];
const SYS_NAME: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 5, 0];
const SERIAL: [u32; 13] = [1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 11, 1];
const CHASSIS: [u32; 10] = [1, 0, 8802, 1, 1, 2, 1, 3, 2, 0];

/// What a device answered, as the SERVER accepts it (B1): each text is cut to the SAME ceiling the SERVER enforces
/// (`discovery_batch`), WITH the mark, and an OID that is not one is dropped. Without this a single hostile `sysName`
/// would make the SERVER refuse the whole batch of 200 hosts.
fn facts_of(answer: &[VarBind]) -> SnmpFacts {
    let text = |value: &Value, maximum: usize| {
        value_text(value).and_then(|found| clean_text(found.as_bytes(), maximum))
    };
    let mut facts = SnmpFacts::default();
    for varbind in answer {
        let found_arcs = varbind.oid.arcs();
        if found_arcs == SYS_OBJECT_ID {
            facts.sys_object_id = matches!(varbind.value, Value::Oid(_))
                .then(|| value_text(&varbind.value))
                .flatten()
                .filter(|found| is_oid(found));
        } else if found_arcs == SYS_DESCR {
            facts.sys_descr = text(&varbind.value, MAX_SYS_DESCR);
        } else if found_arcs == SYS_NAME {
            facts.sys_name = text(&varbind.value, MAX_SYS_NAME);
        } else if found_arcs == SERIAL {
            facts.serial = text(&varbind.value, MAX_SERIAL);
        } else if found_arcs == CHASSIS {
            facts.chassis_id = text(&varbind.value, MAX_CHASSIS);
        }
    }
    facts
}

/// One GET with the identity objects; one attempt, no retry (A3-7). v2c is denied by the client's own policy
/// unless the scope allows it (nothing leaves the host in that case).
async fn snmp_get(
    target: &Permitted,
    port: u16,
    credential: &SnmpCredential,
    allow_v2c: bool,
    wait: Duration,
) -> Result<SnmpFacts, &'static str> {
    let profile = match &credential.secret {
        SnmpSecret::V2c(community) => Profile::v2c(community).map_err(|_| "snmp_profile")?,
        SnmpSecret::V3 {
            user,
            auth,
            privacy,
        } => Profile::V3(
            match (auth, privacy) {
                (Some(auth), Some(privacy)) => {
                    UsmCredentials::auth_priv(user, AuthProto::Sha256, auth, privacy)
                }
                (Some(auth), None) => UsmCredentials::auth_no_priv(user, AuthProto::Sha256, auth),
                (None, _) => UsmCredentials::no_auth_no_priv(user),
            }
            .map_err(|_| "snmp_profile")?,
        ),
    };
    let policy = Policy {
        allow_v2c,
        ..Policy::default()
    };
    let limits = SnmpLimits {
        timeout: wait,
        retries: 0,
        ..SnmpLimits::default()
    };
    let address = SocketAddr::new(IpAddr::V4(target.ip()), port);
    let work = async {
        let mut client = SnmpClient::connect(address, profile, policy, limits)
            .await
            .map_err(|error| match error {
                SnmpError::Denied(_) => "snmp_denied",
                _ => "snmp_failed",
            })?;
        let asked = [&SYS_OBJECT_ID[..], &SYS_DESCR, &SYS_NAME, &SERIAL, &CHASSIS]
            .into_iter()
            .map(arcs)
            .collect::<Result<Vec<_>, _>>()?;
        let answer = client.get(&asked).await.map_err(|_| "snmp_failed")?;
        Ok(facts_of(&answer))
    };
    // The v3 session may take two exchanges (the discovery of the engine, then the request).
    timeout(wait * 3, work).await.map_err(|_| "snmp_timeout")?
}

// ---------------------------------------------------------------------------------------------
// What a remote sends is data (A3-8)
// ---------------------------------------------------------------------------------------------

/// The identification line of an SSH server: up to the first `\n`, at most `MAX_SSH_BANNER` bytes.
pub fn ssh_banner_text(bytes: &[u8]) -> Option<String> {
    let line = bytes.split(|byte| *byte == b'\n').next().unwrap_or(&[]);
    clean_text(line, MAX_SSH_BANNER)
}

/// What a telnet server said, WITHOUT its option negotiation (IAC sequences are discarded and never answered).
pub fn telnet_banner_text(bytes: &[u8]) -> Option<String> {
    clean_text(&strip_telnet(bytes), MAX_TELNET_BANNER)
}

fn strip_telnet(bytes: &[u8]) -> Vec<u8> {
    const IAC: u8 = 255;
    const SB: u8 = 250;
    const SE: u8 = 240;
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != IAC {
            out.push(bytes[index]);
            index += 1;
            continue;
        }
        match bytes.get(index + 1) {
            // WILL, WONT, DO, DONT: three bytes.
            Some(251..=254) => index += 3,
            // Sub-negotiation: until IAC SE (or the end).
            Some(&SB) => {
                index += 2;
                while index < bytes.len()
                    && !(bytes[index] == IAC && bytes.get(index + 1) == Some(&SE))
                {
                    index += 1;
                }
                index += 2;
            }
            // IAC IAC is a literal 255 (not text); any other command is two bytes.
            Some(_) => index += 2,
            None => index += 1,
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------------------------

/// Where the batches go. A `false` is a batch that could NOT be kept (the disk): the run stops, honestly partial.
pub trait BatchSink: Send {
    fn put(&mut self, seq: u64, payload: Vec<u8>) -> impl Future<Output = bool> + Send;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ended {
    Finished,
    Cancelled,
}

pub struct RunOutcome {
    pub summary: Summary,
    pub ended: Ended,
}

pub type WindowCheck = Box<dyn Fn() -> WindowState + Send + Sync>;

pub struct Plan {
    pub admission: Admission,
    pub credentials: Vec<SnmpCredential>,
    /// `Some`: the run stops when this is not `Open` (checked every second with proven time).
    pub window: Option<WindowCheck>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stop {
    Cancelled,
    Lease,
    Deadline,
    Window,
    Sink,
    Hosts,
}

struct Context<N> {
    net: Arc<N>,
    scope: Arc<Scope>,
    probes: Arc<Semaphore>,
    run_probes: Arc<Semaphore>,
    protocols: Protocols,
    ports: Vec<u16>,
    credentials: Vec<SnmpCredential>,
    allow_v2c: bool,
}

struct HostDone {
    host: Option<Host>,
    icmp_unavailable: bool,
}

/// Merged `[first, last]` intervals of a list of CIDRs (sorted, disjoint).
fn merged(list: &[Cidr]) -> Vec<(u32, u32)> {
    let mut ranges: Vec<(u32, u32)> = list
        .iter()
        .map(|cidr| (cidr.first(), cidr.last()))
        .collect();
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (first, last) in ranges {
        match out.last_mut() {
            Some((_, end)) if u64::from(first) <= u64::from(*end) + 1 => *end = (*end).max(last),
            _ => out.push((first, last)),
        }
    }
    out
}

/// The addresses of the targets, merged (an address in two targets is probed once), in order, SKIPPING the
/// exclusions by interval (a /8 target whose exclusions leave a few thousand hosts costs a few jumps, never a walk
/// over sixteen million addresses that would stall the run). `Scope::permit` still decides each address.
struct Addresses {
    ranges: Vec<(u32, u32)>,
    skip: Vec<(u32, u32)>,
    next: Option<u32>,
    index: usize,
}

impl Addresses {
    fn new(targets: &[Cidr], exclude: &[Cidr]) -> Self {
        let mut addresses = Self {
            ranges: merged(targets),
            skip: merged(exclude),
            next: None,
            index: 0,
        };
        addresses.seek(0);
        addresses
    }

    /// Puts `next` on the first address at or after `from` that is inside a target and outside every exclusion.
    fn seek(&mut self, mut from: u32) {
        loop {
            while self.index < self.ranges.len() && self.ranges[self.index].1 < from {
                self.index += 1;
            }
            let Some(&(first, _)) = self.ranges.get(self.index) else {
                self.next = None;
                return;
            };
            let candidate = from.max(first);
            let Some(&(_, end)) = self
                .skip
                .iter()
                .find(|(start, end)| *start <= candidate && candidate <= *end)
            else {
                self.next = Some(candidate);
                return;
            };
            match end.checked_add(1) {
                Some(after) => from = after,
                None => {
                    self.next = None;
                    return;
                }
            }
        }
    }
}

impl Iterator for Addresses {
    type Item = Ipv4Addr;

    fn next(&mut self) -> Option<Ipv4Addr> {
        let current = self.next?;
        match current.checked_add(1) {
            Some(after) => self.seek(after),
            None => self.next = None,
        }
        Some(Ipv4Addr::from(current))
    }
}

impl<N: Net> Context<N> {
    /// ONE attempt: the gate answers again for this address, then a permit of the run and one of the AGENT.
    async fn attempt<T, F, Fut>(&self, ip: Ipv4Addr, probe: F) -> Option<T>
    where
        F: FnOnce(Permitted) -> Fut,
        Fut: Future<Output = T>,
    {
        let target = self.scope.permit(IpAddr::V4(ip)).ok()?;
        let _run = self.run_probes.acquire().await.ok()?;
        let _agent = self.probes.acquire().await.ok()?;
        // The permits may have taken a while: the gate is asked once more before anything leaves.
        let target = self.scope.permit(IpAddr::V4(target.ip())).ok()?;
        Some(probe(target).await)
    }

    async fn probe_host(&self, ip: Ipv4Addr) -> HostDone {
        let mut host = Host {
            ip: ip.to_string(),
            via: "tcp".to_owned(),
            ..Host::default()
        };
        let mut alive = false;
        let mut icmp_unavailable = false;
        let mut latency: Option<u32> = None;
        if self.protocols.icmp {
            let net = &self.net;
            match self
                .attempt(
                    ip,
                    |target| async move { net.icmp(&target, ICMP_TIMEOUT).await },
                )
                .await
            {
                Some(IcmpReply::Alive { latency_ms }) => {
                    alive = true;
                    host.via = "icmp".to_owned();
                    latency = Some(latency_ms);
                }
                Some(IcmpReply::Unavailable) => icmp_unavailable = true,
                Some(IcmpReply::Silent) | None => {}
            }
        }
        if self.protocols.tcp && !self.ports.is_empty() {
            let replies: Vec<(u16, Option<TcpReply>)> = stream::iter(self.ports.iter().copied())
                .map(|port| async move {
                    let banner = match port {
                        22 if self.protocols.ssh_banner => Banner::Ssh,
                        23 if self.protocols.telnet_banner => Banner::Telnet,
                        _ => Banner::None,
                    };
                    let net = &self.net;
                    let reply = self
                        .attempt(ip, |target| async move {
                            net.tcp(&target, port, TCP_TIMEOUT, banner).await
                        })
                        .await;
                    (port, reply)
                })
                .buffer_unordered(PORTS_IN_PARALLEL)
                .collect()
                .await;
            for (port, reply) in replies {
                match reply {
                    Some(TcpReply::Open { latency_ms, banner }) => {
                        alive = true;
                        host.ports.push(u32::from(port));
                        latency = Some(latency.map_or(latency_ms, |known| known.min(latency_ms)));
                        match (port, banner) {
                            (22, Some(bytes)) => host.ssh_banner = ssh_banner_text(&bytes),
                            (23, Some(bytes)) => host.telnet_banner = telnet_banner_text(&bytes),
                            _ => {}
                        }
                    }
                    Some(TcpReply::Refused { latency_ms }) => {
                        alive = true;
                        latency = Some(latency.map_or(latency_ms, |known| known.min(latency_ms)));
                    }
                    Some(TcpReply::Silent | TcpReply::Error) | None => {}
                }
            }
            host.ports.sort_unstable();
        }
        if !alive {
            return HostDone {
                host: None,
                icmp_unavailable,
            };
        }
        host.latency_ms = latency;
        // SNMP only on a host proven alive (it limits where a community crosses the wire), one attempt per
        // credential, in order, stopping at the first that answers.
        if self.protocols.snmp {
            for credential in &self.credentials {
                // v2c needs the explicit mark of the scope: without it the credential is not even tried.
                if matches!(credential.secret, SnmpSecret::V2c(_)) && !self.allow_v2c {
                    continue;
                }
                let net = &self.net;
                let allow = self.allow_v2c;
                let answer = self
                    .attempt(ip, |target| async move {
                        net.snmp(&target, credential, allow, SNMP_TIMEOUT).await
                    })
                    .await;
                if let Some(Ok(facts)) = answer {
                    host.snmp = Some(Snmp {
                        version: credential.version().to_owned(),
                        credential_id: credential.id.clone(),
                        sys_object_id: facts.sys_object_id,
                        sys_descr: facts.sys_descr,
                        sys_name: facts.sys_name,
                        serial: facts.serial,
                        chassis_id: facts.chassis_id,
                    });
                    break;
                }
            }
        }
        // The MAC: evidence from the neighbour cache of the OS, for THIS address, read now and not kept.
        if let Ok(target) = self.scope.permit(IpAddr::V4(ip))
            && let Some(mac) = self.net.neighbor_mac(&target)
        {
            host.mac = Some(format_mac(mac));
            host.mac_source = Some(MAC_SOURCE.to_owned());
        }
        HostDone {
            host: Some(host),
            icmp_unavailable,
        }
    }
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// The batch on the wire: prefix plus the JSON of the hosts.
fn encode_batch(hosts: Vec<Host>) -> Option<Vec<u8>> {
    let mut payload = PAYLOAD_PREFIX.to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&Batch { hosts }).ok()?);
    (payload.len() <= MAX_BATCH_BYTES).then_some(payload)
}

/// `JobFinish.report` of a run: the prefix and the summary.
pub fn summary_report(summary: &Summary) -> Vec<u8> {
    let mut payload = PAYLOAD_PREFIX.to_vec();
    payload.extend_from_slice(&serde_json::to_vec(summary).unwrap_or_default());
    payload
}

/// The report of a run closed after batches the SERVER refused for good (B1): the count goes in the summary and the run
/// is `partial` (`agent_limit`) unless it already stopped for another reason; never a clean `completed`.
/// `None`: the report does not parse (it is left as it was).
pub fn report_with_rejections(report: &[u8], rejected_batches: u32) -> Option<Vec<u8>> {
    let mut summary = parse_summary(report).ok()?;
    if rejected_batches == 0 {
        return Some(report.to_vec());
    }
    summary.rejected_batches = rejected_batches;
    summary
        .stopped_reason
        .get_or_insert_with(|| "agent_limit".to_owned());
    Some(summary_report(&summary))
}

struct Batcher<S> {
    sink: S,
    hosts: Vec<Host>,
    bytes: usize,
    seq: u64,
}

impl<S: BatchSink> Batcher<S> {
    /// `false`: the batch could not be kept.
    async fn add(&mut self, host: Host) -> bool {
        let size = serde_json::to_vec(&host).map_or(0, |bytes| bytes.len() + 1);
        if (self.hosts.len() >= MAX_BATCH_HOSTS || self.bytes + size > BATCH_SOFT_BYTES)
            && !self.flush().await
        {
            return false;
        }
        self.bytes += size;
        self.hosts.push(host);
        true
    }

    async fn flush(&mut self) -> bool {
        if self.hosts.is_empty() {
            return true;
        }
        let hosts = std::mem::take(&mut self.hosts);
        self.bytes = 0;
        let Some(payload) = encode_batch(hosts) else {
            return false;
        };
        self.seq += 1;
        self.sink.put(self.seq, payload).await
    }
}

/// Runs the plan. `cancel` and `lease` complete when the SERVER asked to cancel and when the lease lapsed.
pub async fn run<N: Net, S: BatchSink>(
    net: Arc<N>,
    probes: Arc<Semaphore>,
    plan: Plan,
    sink: S,
    cancel: impl Future<Output = ()> + Send,
    lease: impl Future<Output = ()> + Send,
) -> RunOutcome {
    let Plan {
        admission,
        credentials,
        window,
    } = plan;
    let Admission {
        scope,
        targets,
        protocols,
        tcp_ports,
        limits,
        allow_snmp_v2c,
        deadline,
        ..
    } = admission;
    let scope = Arc::new(scope);
    let context = Arc::new(Context {
        net,
        scope: Arc::clone(&scope),
        probes,
        run_probes: Arc::new(Semaphore::new(limits.concurrency.max(1) as usize)),
        protocols,
        ports: tcp_ports,
        credentials,
        allow_v2c: allow_snmp_v2c,
    });
    let mut addresses = Addresses::new(&targets, scope.exclude());
    let rate = limits.rate_hosts_per_second.max(1);
    let mut pace = interval(Duration::from_secs(1) / rate);
    pace.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut window_tick = interval(WINDOW_TICK);
    window_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let expiry = tokio::time::sleep(deadline);
    tokio::pin!(cancel, lease, expiry);

    let mut batcher = Batcher {
        sink,
        hosts: Vec::new(),
        bytes: 0,
        seq: 0,
    };
    let mut summary = Summary::default();
    let mut tasks: JoinSet<HostDone> = JoinSet::new();
    let mut candidate: Option<Permitted>;
    let mut started: u32 = 0;
    let mut stop: Option<Stop> = None;
    let host_cap = limits.concurrency.max(1) as usize;

    // Advances to the next address the gate lets through (an excluded one costs neither a tick nor a probe).
    macro_rules! advance {
        () => {
            candidate = None;
            for ip in addresses.by_ref() {
                match scope.permit(IpAddr::V4(ip)) {
                    Ok(permitted) => {
                        candidate = Some(permitted);
                        break;
                    }
                    Err(crate::discovery_scope::Denied::Stopped) => break,
                    Err(_) => {}
                }
            }
        };
    }
    advance!();

    loop {
        if stop.is_some() || (candidate.is_none() && tasks.is_empty()) {
            break;
        }
        tokio::select! {
            biased;
            () = &mut cancel => stop = Some(Stop::Cancelled),
            () = &mut lease => stop = Some(Stop::Lease),
            () = &mut expiry => stop = Some(Stop::Deadline),
            _ = window_tick.tick(), if window.is_some() => {
                if window.as_ref().is_some_and(|check| check() != WindowState::Open) {
                    stop = Some(Stop::Window);
                }
            }
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Ok(done)) = joined {
                    summary.probed += 1;
                    summary.icmp_unavailable |= done.icmp_unavailable;
                    if let Some(host) = done.host {
                        summary.alive += 1;
                        if !batcher.add(host).await {
                            stop = Some(Stop::Sink);
                        }
                    }
                }
            }
            _ = pace.tick(), if candidate.is_some() && tasks.len() < host_cap => {
                if started >= limits.max_hosts {
                    stop = Some(Stop::Hosts);
                } else if let Some(target) = candidate.take() {
                    started += 1;
                    let context = Arc::clone(&context);
                    tasks.spawn(async move { context.probe_host(target.ip()).await });
                    advance!();
                }
            }
        }
    }

    // Stopped: no NEW address from here on (the gate denies); the probes in flight finish or are aborted.
    if stop.is_some() {
        scope.stop();
    }
    let drain = async {
        while let Some(joined) = tasks.join_next().await {
            if let Ok(done) = joined {
                summary.probed += 1;
                summary.icmp_unavailable |= done.icmp_unavailable;
                if let Some(host) = done.host {
                    summary.alive += 1;
                    if !batcher.add(host).await {
                        stop = stop.or(Some(Stop::Sink));
                    }
                }
            }
        }
    };
    if timeout(STOP_GRACE, drain).await.is_err() {
        tasks.abort_all();
    }
    if !batcher.flush().await {
        stop = stop.or(Some(Stop::Sink));
    }
    summary.stopped_reason = match stop {
        Some(Stop::Deadline | Stop::Lease) => Some("deadline".to_owned()),
        Some(Stop::Window) => Some("window_closed".to_owned()),
        Some(Stop::Sink | Stop::Hosts) => Some("agent_limit".to_owned()),
        Some(Stop::Cancelled) | None => None,
    };
    RunOutcome {
        summary,
        ended: if stop == Some(Stop::Cancelled) {
            Ended::Cancelled
        } else {
            Ended::Finished
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ssh_banner_is_the_first_line_without_controls_and_is_cut_with_a_mark() {
        assert_eq!(
            ssh_banner_text(b"SSH-2.0-OpenSSH_9.6\r\nrest").as_deref(),
            Some("SSH-2.0-OpenSSH_9.6")
        );
        assert_eq!(
            ssh_banner_text(b"SSH-2.0-x\x1b[31m\x07y\n").as_deref(),
            Some("SSH-2.0-x[31my")
        );
        let long = vec![b'a'; 1 << 20];
        let cut = ssh_banner_text(&long).unwrap();
        assert!(
            cut.len() <= MAX_SSH_BANNER && cut.ends_with('…'),
            "{}",
            cut.len()
        );
        // Binary noise never panics and never exceeds the ceiling (the replacement character is 3 bytes).
        let noise: Vec<u8> = (0..4096_u32).map(|n| (n * 97 % 251) as u8).collect();
        assert!(ssh_banner_text(&noise).is_none_or(|text| text.len() <= MAX_SSH_BANNER));
        assert!(ssh_banner_text(b"").is_none() && ssh_banner_text(b"\n\n").is_none());
    }

    #[test]
    fn telnet_negotiation_is_discarded_and_what_remains_is_text() {
        let mut raw = vec![255, 251, 1, 255, 253, 24, 255, 250, 24, 1, 255, 240];
        raw.extend_from_slice(b"login: ");
        raw.extend_from_slice(&[255, 255, 255, 254]);
        assert_eq!(telnet_banner_text(&raw).as_deref(), Some("login:"));
        // A flood of IAC and a truncated sequence at the end: no panic, nothing left.
        let flood = vec![255_u8; 4096];
        assert_eq!(telnet_banner_text(&flood), None);
        assert_eq!(telnet_banner_text(&[255]), None);
        assert_eq!(telnet_banner_text(&[255, 250, 1, 2, 3]), None);
        assert!(
            telnet_banner_text(&vec![b'x'; 5000])
                .is_some_and(|text| text.len() <= MAX_TELNET_BANNER)
        );
    }

    #[test]
    fn addresses_are_merged_so_a_host_in_two_targets_is_probed_once() {
        let targets = [
            Cidr::parse("10.0.0.0/30").unwrap(),
            Cidr::parse("10.0.0.0/31").unwrap(),
            Cidr::parse("10.0.0.4/32").unwrap(),
            Cidr::parse("10.0.0.8/31").unwrap(),
        ];
        let listed: Vec<String> = Addresses::new(&targets, &[])
            .map(|ip| ip.to_string())
            .collect();
        assert_eq!(
            listed,
            [
                "10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.8", "10.0.0.9"
            ]
        );
        assert_eq!(Addresses::new(&[], &[]).count(), 0);
        let last = [Cidr::parse("255.255.255.255/32").unwrap()];
        assert_eq!(
            Addresses::new(&last, &[]).count(),
            1,
            "no overflow at the end of the space"
        );
    }

    #[test]
    fn exclusions_are_skipped_by_interval_and_a_huge_target_with_a_few_hosts_left_costs_nothing() {
        let big = [Cidr::parse("10.0.0.0/8").unwrap()];
        let exclude = [
            Cidr::parse("10.0.0.0/9").unwrap(),
            Cidr::parse("10.128.0.0/10").unwrap(),
            Cidr::parse("10.192.0.0/11").unwrap(),
            Cidr::parse("10.224.0.0/12").unwrap(),
            Cidr::parse("10.240.0.0/13").unwrap(),
            Cidr::parse("10.248.0.0/14").unwrap(),
            Cidr::parse("10.252.0.0/15").unwrap(),
            Cidr::parse("10.254.0.0/16").unwrap(),
            Cidr::parse("10.255.0.0/17").unwrap(),
        ];
        let started = Instant::now();
        let left: Vec<String> = Addresses::new(&big, &exclude)
            .take(3)
            .map(|ip| ip.to_string())
            .collect();
        assert_eq!(left, ["10.255.128.0", "10.255.128.1", "10.255.128.2"]);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "it walked the excluded space"
        );
        // Exclusions at the very end of the space and in the middle of a range.
        let tail = [Cidr::parse("255.255.255.0/24").unwrap()];
        let end = [Cidr::parse("255.255.255.128/25").unwrap()];
        assert_eq!(Addresses::new(&tail, &end).count(), 128);
        let middle = Addresses::new(
            &[Cidr::parse("10.0.0.0/29").unwrap()],
            &[Cidr::parse("10.0.0.2/31").unwrap()],
        )
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>();
        assert_eq!(
            middle,
            [
                "10.0.0.0", "10.0.0.1", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7"
            ]
        );
    }

    fn varbind(arcs: &[u32], value: Value) -> VarBind {
        VarBind {
            oid: Oid::from_arcs(arcs.to_vec()).unwrap(),
            value,
        }
    }

    /// A host whose SNMP block holds `facts`, encoded and read back by the parser of the SERVER.
    fn parsed_snmp(facts: SnmpFacts) -> Result<Snmp, &'static str> {
        let host = Host {
            ip: "10.0.0.5".to_owned(),
            via: "tcp".to_owned(),
            snmp: Some(Snmp {
                version: "v3".to_owned(),
                credential_id: "cred-1".to_owned(),
                sys_object_id: facts.sys_object_id,
                sys_descr: facts.sys_descr,
                sys_name: facts.sys_name,
                serial: facts.serial,
                chassis_id: facts.chassis_id,
            }),
            ..Host::default()
        };
        let payload = encode_batch(vec![host]).expect("it encodes");
        tarantula_contracts::discovery_batch::parse_batch(&payload)
            .map(|batch| batch.hosts[0].snmp.clone().expect("the snmp block stays"))
    }

    #[test]
    fn hostile_snmp_values_are_cut_to_the_ceilings_of_the_server_so_it_accepts_the_batch() {
        // Control: an ordinary answer is kept as it is and accepted.
        let ordinary = facts_of(&[
            varbind(&SYS_NAME, Value::OctetString(b"sw-core-1".to_vec())),
            varbind(
                &SYS_OBJECT_ID,
                Value::Oid(Oid::from_arcs(vec![1, 3, 6, 1, 4, 1, 9]).unwrap()),
            ),
            varbind(
                &CHASSIS,
                Value::OctetString(vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            ),
        ]);
        let kept = parsed_snmp(ordinary).expect("an ordinary answer is accepted");
        assert_eq!(
            (
                kept.sys_name.as_deref(),
                kept.sys_object_id.as_deref(),
                kept.chassis_id.as_deref()
            ),
            (
                Some("sw-core-1"),
                Some("1.3.6.1.4.1.9"),
                Some("aa:bb:cc:dd:ee:ff")
            )
        );
        // Hostile: a sysName of 150 characters, a binary chassis of 30 bytes (its hex is 89 characters), a serial of
        // 100, a sysDescr of 250 and an OID of 40 arcs (over the 128 bytes of the SERVER).
        let mut arcs = vec![1, 3, 6, 1, 4, 1];
        arcs.extend(std::iter::repeat_n(12_345, 34));
        let hostile = facts_of(&[
            varbind(&SYS_NAME, Value::OctetString(vec![b'n'; 150])),
            varbind(&CHASSIS, Value::OctetString((1..=30).collect())),
            varbind(&SERIAL, Value::OctetString(vec![b'9'; 100])),
            varbind(&SYS_DESCR, Value::OctetString(vec![b'd'; 250])),
            varbind(&SYS_OBJECT_ID, Value::Oid(Oid::from_arcs(arcs).unwrap())),
        ]);
        assert!(
            hostile.sys_object_id.is_none(),
            "an OID the SERVER would refuse is dropped"
        );
        let accepted = parsed_snmp(hostile).expect("the SERVER accepts what the AGENT wrote");
        assert!(
            accepted
                .sys_name
                .as_deref()
                .is_some_and(|name| name.len() <= 128 && name.ends_with('…'))
        );
        assert!(
            accepted
                .chassis_id
                .as_deref()
                .is_some_and(|id| id.len() <= 64 && id.ends_with('…'))
        );
        assert!(
            accepted
                .serial
                .as_deref()
                .is_some_and(|serial| serial.len() <= 64 && serial.ends_with('…'))
        );
        assert_eq!(
            accepted.sys_descr.as_deref().map(str::len),
            Some(250),
            "under its ceiling: not cut"
        );
    }

    #[test]
    fn a_run_with_rejected_batches_never_closes_clean() {
        let clean = summary_report(&Summary {
            probed: 4,
            alive: 2,
            ..Summary::default()
        });
        // Nothing rejected: the report is untouched.
        assert_eq!(
            report_with_rejections(&clean, 0).as_deref(),
            Some(clean.as_slice())
        );
        let counted = parse_summary(&report_with_rejections(&clean, 2).unwrap()).unwrap();
        assert_eq!(
            (
                counted.rejected_batches,
                counted.stopped_reason.as_deref(),
                counted.probed
            ),
            (2, Some("agent_limit"), 4)
        );
        // A run that already stopped for another reason keeps that reason.
        let late = summary_report(&Summary {
            stopped_reason: Some("deadline".to_owned()),
            ..Summary::default()
        });
        let counted = parse_summary(&report_with_rejections(&late, 1).unwrap()).unwrap();
        assert_eq!(
            (counted.rejected_batches, counted.stopped_reason.as_deref()),
            (1, Some("deadline"))
        );
        assert_eq!(report_with_rejections(b"not a report", 1), None);
    }

    #[test]
    fn a_mac_is_written_in_lowercase_pairs() {
        assert_eq!(format_mac([0xaa, 0xBB, 0, 1, 2, 0xff]), "aa:bb:00:01:02:ff");
    }
}
