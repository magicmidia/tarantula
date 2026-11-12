//! The scope gate of discovery and of the port check (05-T3, 05-T4): the ONE place that decides whether the AGENT
//! may touch an address.
//!
//! * [`Scope::permit`] is the only way to obtain a [`Permitted`] (its constructor is private to this module), and
//!   every function that opens a socket takes a `&Permitted`, never a bare `IpAddr`. It runs per address, right
//!   before each probe (defence in depth against a mistake of the enumeration), and it checks, in this order: IPv4,
//!   the fixed deny list (`tarantula_contracts::cidr::HARD_DENIED`, the SAME one as the SERVER), the `allow` of the
//!   scope of the SIGNED package, the `exclude` of the scope, and whether the run was stopped (cancelled, window
//!   closed, deadline).
//! * [`admit`] crosses the request of the SERVER (a PROPOSAL) with the scope of the package. One target outside the
//!   scope refuses the WHOLE job, nothing is trimmed in silence. It is pure: no I/O, no socket.
//! * The scope comes from the package, never from the request. A revision of the package that differs from the one
//!   the run was authorized on is refused (`scope_changed`, L6: the run is not executed over a scope that moved).

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tarantula_contracts::{
    agent_session::{DiscoveryAssignment, DiscoveryScopeEntry, DiscoveryWindow},
    cidr::{self, Cidr, HARD_DENIED, PRIVATE_RANGES},
    discovery_result::{
        MAX_CONCURRENCY_CEILING, MAX_HOSTS_CEILING, MAX_RATE_CEILING, check_assignment,
        check_scope_entry,
    },
};

/// The prazo of one execution (P-51, provisional: 30 minutes).
pub const MAX_DEADLINE: Duration = Duration::from_secs(1_800);

/// What the gate refuses and what it lets through. `production()` is the only policy of the binary.
#[derive(Clone, Debug)]
pub struct ScopePolicy {
    deny: Vec<Cidr>,
    private_only: bool,
}

impl ScopePolicy {
    pub fn production() -> Self {
        Self {
            deny: HARD_DENIED.to_vec(),
            private_only: true,
        }
    }

    /// Laboratory and tests ONLY (feature `diagnostics`, never in the binary): loopback is probeable and an `allow`
    /// need not be a private range, so that listeners in 127.0.0.1 can play the equipment. Every other entry of the
    /// deny list stays.
    #[cfg(any(test, feature = "diagnostics"))]
    pub fn lab_loopback() -> Self {
        let loopback = Cidr::parse("127.0.0.0/8").unwrap_or(HARD_DENIED[1]);
        Self {
            deny: HARD_DENIED
                .iter()
                .copied()
                .filter(|denied| *denied != loopback)
                .collect(),
            private_only: false,
        }
    }

    fn overlaps_deny(&self, range: Cidr) -> bool {
        self.deny.iter().any(|denied| denied.overlaps(range))
    }
}

/// Why an address is not sondable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denied {
    NotIpv4,
    HardDenied,
    OutsideScope,
    Excluded,
    /// The run was cancelled, its window closed or its deadline passed: no NEW address is probed.
    Stopped,
}

/// An address the gate let through. Only [`Scope::permit`] makes one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permitted {
    ip: Ipv4Addr,
}

impl Permitted {
    pub fn ip(&self) -> Ipv4Addr {
        self.ip
    }
}

/// A scope of the signed package, ready to gate addresses.
#[derive(Debug)]
pub struct Scope {
    id: String,
    revision: u64,
    allow: Vec<Cidr>,
    exclude: Vec<Cidr>,
    deny: Vec<Cidr>,
    stop: Arc<AtomicBool>,
}

impl Scope {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn allow(&self) -> &[Cidr] {
        &self.allow
    }

    pub fn exclude(&self) -> &[Cidr] {
        &self.exclude
    }

    /// The flag that makes [`Scope::permit`] deny from now on (set by the runner on cancel, deadline, window).
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// The gate. Nothing in the AGENT opens a socket to an address this did not return.
    pub fn permit(&self, ip: IpAddr) -> Result<Permitted, Denied> {
        let IpAddr::V4(ip) = ip else {
            return Err(Denied::NotIpv4);
        };
        if self.stop.load(Ordering::SeqCst) {
            return Err(Denied::Stopped);
        }
        let number = u32::from(ip);
        if self.deny.iter().any(|denied| denied.contains_ip(number)) {
            return Err(Denied::HardDenied);
        }
        if !self.allow.iter().any(|allow| allow.contains_ip(number)) {
            return Err(Denied::OutsideScope);
        }
        if self
            .exclude
            .iter()
            .any(|excluded| excluded.contains_ip(number))
        {
            return Err(Denied::Excluded);
        }
        Ok(Permitted { ip })
    }

    /// The port check does not need the run flag: it permits ONE address and the stop of a run is not its stop.
    fn from_entry(entry: &DiscoveryScopeEntry, policy: &ScopePolicy) -> Result<Self, Refusal> {
        let parse = |texts: &[String]| -> Result<Vec<Cidr>, Refusal> {
            texts
                .iter()
                .map(|text| Cidr::parse(text).map_err(|_| Refusal::OutOfScope))
                .collect()
        };
        let allow = parse(&entry.allow)?;
        let exclude = parse(&entry.exclude)?;
        for range in &allow {
            // An `allow` that touches the deny list (or, in production, leaves the private ranges) is a package
            // the AGENT does not trust: the scope is refused whole.
            if policy.overlaps_deny(*range)
                || (policy.private_only
                    && !PRIVATE_RANGES
                        .iter()
                        .any(|private| private.contains(*range)))
            {
                return Err(Refusal::OutOfScope);
            }
        }
        Ok(Self {
            id: entry.scope_id.clone(),
            revision: entry.revision,
            allow,
            exclude,
            deny: policy.deny.clone(),
            stop: Arc::new(AtomicBool::new(false)),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Admission
// ---------------------------------------------------------------------------------------------

/// Why a job is refused BEFORE any socket (the whole job, never a trimmed one). `code()` is one of the closed
/// codes the SERVER accepts in `JobFinish.code` (`discovery::FAILURE_CODES`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// No scope with this id in the package (or removed): the SERVER does not dispatch before the package, so
    /// this is a stale or forged hand-out.
    ScopeNotInPackage,
    /// The package holds an OLDER revision than the one the run was authorized on.
    PackageOlder,
    ScopeDisabled,
    /// The package holds a NEWER revision: the run was authorized on the old one and is not executed on the new
    /// (L6); the SERVER closes it and a person redoes it.
    ScopeChanged,
    /// A target, a protocol or a port outside the scope, a malformed request, or a package the AGENT does not
    /// trust.
    OutOfScope,
    /// More hosts than the effective limit.
    Limits,
}

impl Refusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::ScopeNotInPackage | Self::PackageOlder => "scope_not_in_package",
            Self::ScopeDisabled => "scope_disabled",
            Self::ScopeChanged => "scope_changed",
            Self::OutOfScope | Self::Limits => "agent_out_of_scope",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Protocols {
    pub icmp: bool,
    pub tcp: bool,
    pub ssh_banner: bool,
    pub telnet_banner: bool,
    pub snmp: bool,
}

impl Protocols {
    fn of(names: &[String]) -> Self {
        let has = |wanted: &str| names.iter().any(|name| name == wanted);
        Self {
            icmp: has("icmp"),
            tcp: has("tcp"),
            ssh_banner: has("ssh_banner"),
            telnet_banner: has("telnet_banner"),
            snmp: has("snmp"),
        }
    }
}

/// The effective limits: `min(request, scope, AGENT)` (P-51).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_hosts: u32,
    pub rate_hosts_per_second: u32,
    pub concurrency: u32,
}

fn pick(request: u32, scope: u32, ceiling: u32) -> u32 {
    [request, scope]
        .into_iter()
        .filter(|value| *value > 0)
        .fold(ceiling, u32::min)
}

pub struct CredentialRef {
    pub credential_id: String,
    pub secret_revision: u64,
}

/// A request that passed. Holds the gate of its scope.
pub struct Admission {
    pub scope: Scope,
    pub targets: Vec<Cidr>,
    pub protocols: Protocols,
    pub tcp_ports: Vec<u16>,
    pub limits: Limits,
    pub credentials: Vec<CredentialRef>,
    pub allow_snmp_v2c: bool,
    pub window: Option<DiscoveryWindow>,
    pub effective_hosts: u64,
    pub deadline: Duration,
}

/// Crosses the request with the scope of the package (`entry`: the one with the request's `scope_id`, or none).
/// Pure; the order is fixed and the first failure refuses the job.
pub fn admit(
    entry: Option<&DiscoveryScopeEntry>,
    request: &DiscoveryAssignment,
    policy: &ScopePolicy,
) -> Result<Admission, Refusal> {
    check_assignment(request).map_err(|_| Refusal::OutOfScope)?;
    let entry = entry.ok_or(Refusal::ScopeNotInPackage)?;
    match entry.state.as_str() {
        "enabled" => {}
        "disabled" => return Err(Refusal::ScopeDisabled),
        _ => return Err(Refusal::ScopeNotInPackage),
    }
    check_scope_entry(entry).map_err(|_| Refusal::OutOfScope)?;
    match entry.revision.cmp(&request.scope_revision) {
        std::cmp::Ordering::Less => return Err(Refusal::PackageOlder),
        std::cmp::Ordering::Greater => return Err(Refusal::ScopeChanged),
        std::cmp::Ordering::Equal => {}
    }
    let scope = Scope::from_entry(entry, policy)?;
    // Every target INSIDE one `allow` and clear of the deny list: one outside refuses the whole job.
    let targets = request
        .targets
        .iter()
        .map(|text| Cidr::parse(text).map_err(|_| Refusal::OutOfScope))
        .collect::<Result<Vec<_>, _>>()?;
    for target in &targets {
        if !scope.allow.iter().any(|allow| allow.contains(*target)) || policy.overlaps_deny(*target)
        {
            return Err(Refusal::OutOfScope);
        }
    }
    // Protocols and ports of the request are a subset of the scope's.
    if request
        .protocols
        .iter()
        .any(|name| !entry.protocols.contains(name))
        || request
            .tcp_ports
            .iter()
            .any(|port| !entry.tcp_ports.contains(port))
    {
        return Err(Refusal::OutOfScope);
    }
    let limits = Limits {
        max_hosts: pick(request.max_hosts, entry.max_hosts, MAX_HOSTS_CEILING),
        rate_hosts_per_second: pick(
            request.rate_hosts_per_second,
            entry.rate_hosts_per_second,
            MAX_RATE_CEILING,
        ),
        concurrency: pick(
            request.concurrency,
            entry.concurrency,
            MAX_CONCURRENCY_CEILING,
        ),
    };
    let effective_hosts = cidr::effective_hosts(&targets, &scope.exclude);
    if effective_hosts > u64::from(limits.max_hosts) {
        return Err(Refusal::Limits);
    }
    let asked = u64::from(request.deadline_seconds);
    let deadline = if asked == 0 {
        MAX_DEADLINE
    } else {
        Duration::from_secs(asked).min(MAX_DEADLINE)
    };
    let mut credentials: Vec<(u32, &str, u64)> = entry
        .credentials
        .iter()
        .map(|credential| {
            (
                credential.priority,
                credential.credential_id.as_str(),
                credential.secret_revision,
            )
        })
        .collect();
    credentials.sort_by_key(|(priority, id, _)| (*priority, *id));
    Ok(Admission {
        protocols: Protocols::of(&request.protocols),
        tcp_ports: request
            .tcp_ports
            .iter()
            .filter_map(|port| u16::try_from(*port).ok())
            .collect(),
        credentials: credentials
            .into_iter()
            .map(|(_, id, revision)| CredentialRef {
                credential_id: id.to_owned(),
                secret_revision: revision,
            })
            .collect(),
        allow_snmp_v2c: entry.allow_snmp_v2c,
        window: entry.window,
        scope,
        targets,
        limits,
        effective_hosts,
        deadline,
    })
}

/// The scope of a port check (05-T4): the package entry must exist, be `enabled` and have the revision the check
/// was authorized on. Returns the gate of that scope.
pub fn scope_of_package(
    entry: Option<&DiscoveryScopeEntry>,
    revision: u64,
    policy: &ScopePolicy,
) -> Result<Scope, Refusal> {
    let entry = entry.ok_or(Refusal::ScopeNotInPackage)?;
    match entry.state.as_str() {
        "enabled" => {}
        "disabled" => return Err(Refusal::ScopeDisabled),
        _ => return Err(Refusal::ScopeNotInPackage),
    }
    check_scope_entry(entry).map_err(|_| Refusal::OutOfScope)?;
    match entry.revision.cmp(&revision) {
        std::cmp::Ordering::Less => return Err(Refusal::PackageOlder),
        std::cmp::Ordering::Greater => return Err(Refusal::ScopeChanged),
        std::cmp::Ordering::Equal => {}
    }
    Scope::from_entry(entry, policy)
}

// ---------------------------------------------------------------------------------------------
// Window (DEC-036: judged by PROVEN time; unproven does not start and does not renew)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowState {
    Open,
    Closed,
    /// No proven time (or an interval that straddles the edge of the window): never read as open.
    Unproven,
}

/// `proven`: the interval `[earliest, latest]` (Unix seconds) the trusted time proves the instant is in, or `None`.
/// The verdict is about the WHOLE interval (B9): it must lie in ONE UTC day and be narrower than the window, or the
/// instant could be anywhere between two windows (a day apart, or on both sides of one) and nothing is proven.
/// Open only when the whole interval is inside the window, closed only when it is outside. Days: bit 0 Monday ...
/// bit 6 Sunday; minutes of the UTC day, `start <= minute < end` (the same rule as the SERVER's
/// `discovery_dispatch_candidates`).
pub fn window_state(window: &DiscoveryWindow, proven: Option<(i64, i64)>) -> WindowState {
    let Some((earliest, latest)) = proven.filter(|(low, high)| low <= high) else {
        return WindowState::Unproven;
    };
    let width = i64::from(
        window
            .end_minute_utc
            .saturating_sub(window.start_minute_utc),
    ) * 60;
    if earliest.div_euclid(86_400) != latest.div_euclid(86_400) || latest - earliest >= width {
        return WindowState::Unproven;
    }
    let inside = |instant: i64| -> bool {
        let day = instant.div_euclid(86_400);
        // 1970-01-01 was a Thursday (index 3 with Monday as 0).
        let weekday = (day + 3).rem_euclid(7) as u32;
        let minute = (instant.rem_euclid(86_400) / 60) as u32;
        (window.days_mask >> weekday) & 1 == 1
            && minute >= window.start_minute_utc
            && minute < window.end_minute_utc
    };
    match (inside(earliest), inside(latest)) {
        (true, true) => WindowState::Open,
        (false, false) => WindowState::Closed,
        _ => WindowState::Unproven,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> DiscoveryScopeEntry {
        DiscoveryScopeEntry {
            scope_id: "scope-1".into(),
            revision: 3,
            state: "enabled".into(),
            allow: vec!["10.0.0.0/24".into()],
            exclude: vec!["10.0.0.9/32".into()],
            tcp_ports: vec![22, 80],
            protocols: vec!["icmp".into(), "tcp".into()],
            max_hosts: 256,
            rate_hosts_per_second: 10,
            concurrency: 16,
            ..Default::default()
        }
    }

    fn request() -> DiscoveryAssignment {
        DiscoveryAssignment {
            run_id: "run-1".into(),
            scope_id: "scope-1".into(),
            scope_revision: 3,
            targets: vec!["10.0.0.0/25".into()],
            tcp_ports: vec![22],
            protocols: vec!["icmp".into(), "tcp".into()],
            ..Default::default()
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_per_address_gate_applies_its_rules_in_order() {
        let admission = admit(Some(&entry()), &request(), &ScopePolicy::production()).unwrap();
        let scope = &admission.scope;
        // Control: an address in the scope and clear of everything is let through.
        assert_eq!(
            scope.permit(ip("10.0.0.5")).unwrap().ip(),
            "10.0.0.5".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(scope.permit(ip("10.0.0.9")), Err(Denied::Excluded));
        assert_eq!(scope.permit(ip("10.0.1.5")), Err(Denied::OutsideScope));
        assert_eq!(scope.permit(ip("::1")), Err(Denied::NotIpv4));
        assert_eq!(scope.permit(ip("::ffff:10.0.0.5")), Err(Denied::NotIpv4));
        scope.stop();
        assert_eq!(scope.permit(ip("10.0.0.5")), Err(Denied::Stopped));
    }

    #[test]
    fn the_deny_list_wins_over_a_scope_that_includes_it_and_the_neighbour_of_the_metadata_address_is_probeable()
     {
        // A (forged) package whose scope covers the whole shared space and the link-local range: the SERVER would
        // never sign it, the AGENT does not trust it either.
        let mut wide = entry();
        wide.allow = vec!["100.64.0.0/10".into()];
        wide.exclude.clear();
        let mut ask = request();
        ask.targets = vec!["100.100.100.0/24".into()];
        assert_eq!(
            admit(Some(&wide), &ask, &ScopePolicy::production()).err(),
            Some(Refusal::OutOfScope),
            "the allow itself touches the deny list: the scope is refused whole"
        );
        // The per-address gate of a scope that does NOT include the metadata address: the exact address is denied
        // by the list even when a hand-built scope contains it; the neighbour is probeable.
        let mut policy = ScopePolicy::production();
        policy.private_only = false;
        let mut scope = Scope::from_entry(&entry(), &policy).unwrap();
        scope.allow = vec![Cidr::parse("100.64.0.0/10").unwrap()];
        scope.exclude.clear();
        for denied in [
            "127.0.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "0.0.0.1",
            "240.0.0.1",
        ] {
            // Not in the (hand-built) allow either: never permitted, whatever the reason.
            assert!(scope.permit(ip(denied)).is_err(), "{denied}");
        }
        assert_eq!(scope.permit(ip("100.100.100.200")), Err(Denied::HardDenied));
        assert!(
            scope.permit(ip("100.100.100.201")).is_ok(),
            "the neighbour is not on the list"
        );
        assert!(scope.permit(ip("100.100.100.199")).is_ok());
    }

    #[test]
    fn one_target_outside_the_scope_refuses_the_whole_job() {
        // Control first: the request inside the scope is admitted.
        assert!(admit(Some(&entry()), &request(), &ScopePolicy::production()).is_ok());
        for target in [
            "10.0.1.0/24",
            "10.0.0.0/23",
            "0.0.0.0/0",
            "10.0.0.0/24",
            "192.168.0.0/24",
        ] {
            let mut ask = request();
            // The first target is fine; the second is the one outside (or too wide): nothing is trimmed.
            ask.targets = vec!["10.0.0.0/25".into(), target.into()];
            let outcome = admit(Some(&entry()), &ask, &ScopePolicy::production());
            if target == "10.0.0.0/24" {
                assert!(outcome.is_ok(), "{target}: exactly the allow is inside it");
            } else {
                assert_eq!(outcome.err(), Some(Refusal::OutOfScope), "{target}");
            }
        }
    }

    #[test]
    fn protocols_and_ports_outside_the_scope_refuse_the_job() {
        let mut ask = request();
        ask.tcp_ports = vec![22, 8080];
        assert_eq!(
            admit(Some(&entry()), &ask, &ScopePolicy::production()).err(),
            Some(Refusal::OutOfScope)
        );
        let mut ask = request();
        ask.protocols.push("snmp".into());
        assert_eq!(
            admit(Some(&entry()), &ask, &ScopePolicy::production()).err(),
            Some(Refusal::OutOfScope)
        );
    }

    #[test]
    fn the_revision_decides_between_running_refusing_and_scope_changed() {
        for (held, asked, expected) in [
            (3, 3, None),
            (2, 3, Some(Refusal::PackageOlder)),
            (4, 3, Some(Refusal::ScopeChanged)),
        ] {
            let mut package = entry();
            package.revision = held;
            let mut ask = request();
            ask.scope_revision = asked;
            assert_eq!(
                admit(Some(&package), &ask, &ScopePolicy::production()).err(),
                expected
            );
        }
        assert_eq!(Refusal::ScopeChanged.code(), "scope_changed");
        assert_eq!(Refusal::PackageOlder.code(), "scope_not_in_package");
    }

    #[test]
    fn a_missing_disabled_or_removed_scope_is_refused_by_name() {
        let ask = request();
        assert_eq!(
            admit(None, &ask, &ScopePolicy::production()).err(),
            Some(Refusal::ScopeNotInPackage)
        );
        let mut disabled = entry();
        disabled.state = "disabled".into();
        disabled.allow.clear();
        disabled.exclude.clear();
        disabled.tcp_ports.clear();
        disabled.protocols.clear();
        assert_eq!(
            admit(Some(&disabled), &ask, &ScopePolicy::production()).err(),
            Some(Refusal::ScopeDisabled)
        );
        disabled.state = "removed".into();
        assert_eq!(
            admit(Some(&disabled), &ask, &ScopePolicy::production()).err(),
            Some(Refusal::ScopeNotInPackage)
        );
    }

    #[test]
    fn the_effective_limit_is_the_smallest_and_more_hosts_than_it_refuses() {
        let mut package = entry();
        package.max_hosts = 100;
        let mut ask = request();
        ask.targets = vec!["10.0.0.0/25".into()]; // 128 addresses, 1 excluded = 127
        assert_eq!(
            admit(Some(&package), &ask, &ScopePolicy::production()).err(),
            Some(Refusal::Limits)
        );
        package.max_hosts = 127;
        let admitted = admit(Some(&package), &ask, &ScopePolicy::production()).unwrap();
        assert_eq!(admitted.effective_hosts, 127);
        assert_eq!(admitted.limits.max_hosts, 127);
        // The request may be stricter than the scope; the scope stricter than the AGENT's ceiling.
        ask.rate_hosts_per_second = 5;
        let admitted = admit(Some(&package), &ask, &ScopePolicy::production()).unwrap();
        assert_eq!(admitted.limits.rate_hosts_per_second, 5);
        package.rate_hosts_per_second = 3;
        let admitted = admit(Some(&package), &ask, &ScopePolicy::production()).unwrap();
        assert_eq!(admitted.limits.rate_hosts_per_second, 3);
        // Nothing asks more than the AGENT allows.
        assert_eq!(pick(0, 0, MAX_RATE_CEILING), MAX_RATE_CEILING);
        assert_eq!(pick(9_999, 9_999, 50), 50);
    }

    #[test]
    fn the_window_is_open_only_when_the_whole_proven_interval_is_inside_it() {
        // Monday 2026-11-09 10:00 UTC.
        let monday_ten = 1_794_218_400_i64;
        assert_eq!(
            (monday_ten.div_euclid(86_400) + 3).rem_euclid(7),
            0,
            "Monday is bit 0"
        );
        let window = DiscoveryWindow {
            days_mask: 0b000_0001,
            start_minute_utc: 9 * 60,
            end_minute_utc: 11 * 60,
        };
        assert_eq!(
            window_state(&window, Some((monday_ten, monday_ten + 5))),
            WindowState::Open
        );
        // Control: the same minute on a Tuesday is outside.
        assert_eq!(
            window_state(&window, Some((monday_ten + 86_400, monday_ten + 86_405))),
            WindowState::Closed
        );
        // The end is exclusive, and an interval that straddles it is not proof of anything.
        assert_eq!(
            window_state(&window, Some((monday_ten + 3_600, monday_ten + 3_605))),
            WindowState::Closed
        );
        assert_eq!(
            window_state(&window, Some((monday_ten + 3_590, monday_ten + 3_610))),
            WindowState::Unproven
        );
        assert_eq!(window_state(&window, None), WindowState::Unproven);
    }

    #[test]
    fn an_interval_wider_than_the_window_or_across_midnight_proves_nothing() {
        let monday_ten = 1_794_218_400_i64;
        // Monday and Tuesday both open, 09:00-11:00 (width 2 h).
        let window = DiscoveryWindow {
            days_mask: 0b000_0011,
            start_minute_utc: 9 * 60,
            end_minute_utc: 11 * 60,
        };
        // Control: a narrow interval inside the window is open.
        assert_eq!(
            window_state(&window, Some((monday_ten, monday_ten + 60))),
            WindowState::Open
        );
        // Both ends are INSIDE a window, but a day apart: the interval is not "inside" anything.
        assert_eq!(
            window_state(&window, Some((monday_ten, monday_ten + 86_400))),
            WindowState::Unproven
        );
        // Both ends are OUTSIDE (08:00 and 12:00) with the whole window between them: not "closed".
        assert_eq!(
            window_state(&window, Some((monday_ten - 7_200, monday_ten + 7_200))),
            WindowState::Unproven
        );
        // Across midnight (Sunday 23:59 to Monday 00:01): two days, nothing is proven.
        let monday_midnight = monday_ten - 10 * 3_600;
        assert_eq!(
            window_state(&window, Some((monday_midnight - 60, monday_midnight + 60))),
            WindowState::Unproven
        );
        // Control: a narrow interval fully outside the window is closed.
        assert_eq!(
            window_state(&window, Some((monday_ten - 7_200, monday_ten - 7_100))),
            WindowState::Closed
        );
    }
}
