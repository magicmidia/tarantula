//! The port check (05-T4): from the AGENT, a TCP `connect()` to up to 16 ports of ONE address, inside a discovery
//! scope of the signed package. TCP only (no UDP, no ICMP, no SYN), no range, nothing is read from the target.
//!
//! The request is a PROPOSAL of the SERVER. Both forms are crossed with the package and with the gate of
//! `discovery_scope` before the first socket (S4-1, three layers: API, database, AGENT):
//!
//! * **`scope`:** the address is inside an `allow` of the scope `scope_id` and outside its `exclude` and the deny
//!   list.
//!
//! The scope also bounds WHEN and HOW (B4): its window is respected (the caller judges `Admitted::window` by proven
//! time) and `tcp` must be one of its protocols. The ports asked need NOT be in the scope's `tcp_ports` (those are
//! the ports a discovery probes, not the ones a person may look at).
//! * **`asset` (H4):** the asset is in the package, its approved `management_address` IS the address of the request
//!   (never an address the request chose: S4-2) **and** that address is inside the scope the request names (which
//!   is private by construction: an `allow` outside RFC 1918 and 100.64.0.0/10 refuses the scope) and clear of the
//!   deny list. A grant on the asset alone does not reach outside what the administrator declared.
//!
//! Every attempt goes through `Scope::permit` and takes one of the 64 permits of the AGENT, shared with discovery.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use futures_util::{StreamExt, stream};
use serde::Serialize;
use tarantula_contracts::{
    agent_session::{DiscoveryScopeEntry, DiscoveryWindow, PortCheckAssignment},
    port_check::{MAX_REPORT_BYTES, REPORT_PREFIX, check_assignment},
};
use tokio::sync::Semaphore;

use crate::{
    discovery::{Banner, Net, TCP_TIMEOUT, TcpReply},
    discovery_scope::{Refusal, Scope, ScopePolicy, scope_of_package},
};

/// Ports checked at once for one verification.
const PORTS_IN_PARALLEL: usize = 4;

/// Why a check is refused before any socket. `code()` is a closed code of `JobFinish.code`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortRefusal {
    /// The scope (absent, disabled, another revision, a package the AGENT does not trust).
    Scope(Refusal),
    /// Malformed request, address outside the scope, an address of the `asset` form that is not the approved one,
    /// an asset that is not in the package.
    OutOfScope,
}

impl PortRefusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Scope(refusal) => refusal.code(),
            Self::OutOfScope => "agent_out_of_scope",
        }
    }
}

/// A request that passed.
pub struct Admitted {
    pub scope: Scope,
    pub ip: Ipv4Addr,
    pub ports: Vec<u16>,
    /// The window of the scope, if it has one: the check runs only while it is open (proven time).
    pub window: Option<DiscoveryWindow>,
}

/// `entry`: the package's scope with the request's `scope_id` (or none). `approved_address`: for the `asset` form,
/// the `management_address` the package holds for the request's asset (`None`: the asset is not in the package, or
/// has no address).
pub fn admit(
    request: &PortCheckAssignment,
    entry: Option<&DiscoveryScopeEntry>,
    approved_address: Option<&str>,
    policy: &ScopePolicy,
) -> Result<Admitted, PortRefusal> {
    check_assignment(request).map_err(|_| PortRefusal::OutOfScope)?;
    let scope =
        scope_of_package(entry, request.scope_revision, policy).map_err(PortRefusal::Scope)?;
    // `scope_of_package` returned, so the entry exists; a scope that does not list `tcp` is not a scope for this tool.
    let entry = entry.ok_or(PortRefusal::OutOfScope)?;
    if !entry.protocols.iter().any(|name| name == "tcp") {
        return Err(PortRefusal::OutOfScope);
    }
    let ip: Ipv4Addr = request.ip.parse().map_err(|_| PortRefusal::OutOfScope)?;
    if request.mode == "asset" {
        // S4-2: the address of this form comes from the package, never from what the request says.
        let approved: Ipv4Addr = approved_address
            .and_then(|text| text.parse().ok())
            .ok_or(PortRefusal::OutOfScope)?;
        if approved != ip {
            return Err(PortRefusal::OutOfScope);
        }
    }
    // Both forms: inside the scope, outside the exclusions and the deny list (and so inside a private range).
    scope
        .permit(IpAddr::V4(ip))
        .map_err(|_| PortRefusal::OutOfScope)?;
    Ok(Admitted {
        scope,
        ip,
        ports: request
            .ports
            .iter()
            .filter_map(|port| u16::try_from(*port).ok())
            .collect(),
        window: entry.window,
    })
}

#[derive(Serialize)]
struct PortResult {
    port: u16,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_ms: Option<u32>,
}

#[derive(Serialize)]
struct Report<'a> {
    check_id: &'a str,
    ip: String,
    results: Vec<PortResult>,
}

/// Runs the check: one `connect()` per port, in the order asked (the report keeps it). `None`: the gate refused an
/// attempt (it cannot, for an admitted address; a defence in depth that fails closed with no partial result).
pub async fn run<N: Net>(
    net: &Arc<N>,
    probes: &Semaphore,
    admitted: &Admitted,
    check_id: &str,
) -> Option<Vec<u8>> {
    let ip = admitted.ip;
    let replies: Vec<Option<(u16, TcpReply)>> = stream::iter(admitted.ports.iter().copied())
        .map(|port| async move {
            let target = admitted.scope.permit(IpAddr::V4(ip)).ok()?;
            let _permit = probes.acquire().await.ok()?;
            // The gate is asked again after the wait for the permit: nothing leaves for a stale decision.
            let target = admitted.scope.permit(IpAddr::V4(target.ip())).ok()?;
            Some((
                port,
                net.tcp(&target, port, TCP_TIMEOUT, Banner::None).await,
            ))
        })
        .buffered(PORTS_IN_PARALLEL)
        .collect()
        .await;
    let mut results = Vec::with_capacity(replies.len());
    for reply in replies {
        let (port, reply) = reply?;
        results.push(match reply {
            TcpReply::Open { latency_ms, .. } => PortResult {
                port,
                state: "open",
                latency_ms: Some(latency_ms),
            },
            TcpReply::Refused { latency_ms } => PortResult {
                port,
                state: "closed",
                latency_ms: Some(latency_ms),
            },
            TcpReply::Silent => PortResult {
                port,
                state: "filtered",
                latency_ms: None,
            },
            TcpReply::Error => PortResult {
                port,
                state: "unreachable",
                latency_ms: None,
            },
        });
    }
    let mut payload = REPORT_PREFIX.to_vec();
    payload.extend_from_slice(
        &serde_json::to_vec(&Report {
            check_id,
            ip: ip.to_string(),
            results,
        })
        .ok()?,
    );
    (payload.len() <= MAX_REPORT_BYTES).then_some(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> DiscoveryScopeEntry {
        DiscoveryScopeEntry {
            scope_id: "scope-1".into(),
            revision: 2,
            state: "enabled".into(),
            allow: vec!["10.0.0.0/24".into()],
            exclude: vec!["10.0.0.9/32".into()],
            tcp_ports: vec![22],
            protocols: vec!["tcp".into()],
            ..Default::default()
        }
    }

    fn scope_form(ip: &str) -> PortCheckAssignment {
        PortCheckAssignment {
            check_id: "check-1".into(),
            mode: "scope".into(),
            scope_id: "scope-1".into(),
            scope_revision: 2,
            ip: ip.into(),
            ports: vec![22, 80],
            ..Default::default()
        }
    }

    fn asset_form(ip: &str) -> PortCheckAssignment {
        PortCheckAssignment {
            mode: "asset".into(),
            asset_id: "asset-1".into(),
            ..scope_form(ip)
        }
    }

    #[test]
    fn the_scope_form_needs_the_address_inside_the_scope_and_clear_of_its_exclusions() {
        let policy = ScopePolicy::production();
        assert!(admit(&scope_form("10.0.0.5"), Some(&entry()), None, &policy).is_ok());
        for outside in [
            "10.0.1.5",
            "10.0.0.9",
            "192.168.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert_eq!(
                admit(&scope_form(outside), Some(&entry()), None, &policy).err(),
                Some(PortRefusal::OutOfScope),
                "{outside}"
            );
        }
        // IPv6 and a malformed address never get that far.
        for malformed in ["::1", "10.0.0.5/32", "10.0.0", "", "a.b.c.d"] {
            assert_eq!(
                admit(&scope_form(malformed), Some(&entry()), None, &policy).err(),
                Some(PortRefusal::OutOfScope),
                "{malformed:?}"
            );
        }
    }

    #[test]
    fn the_asset_form_uses_the_address_of_the_package_and_still_needs_the_scope() {
        let policy = ScopePolicy::production();
        // Control: the approved address equals the request's and is inside the scope.
        assert!(
            admit(
                &asset_form("10.0.0.5"),
                Some(&entry()),
                Some("10.0.0.5"),
                &policy
            )
            .is_ok()
        );
        // An address that is not the approved one (the request chose it), an asset not in the package (no address).
        assert_eq!(
            admit(
                &asset_form("10.0.0.6"),
                Some(&entry()),
                Some("10.0.0.5"),
                &policy
            )
            .err(),
            Some(PortRefusal::OutOfScope)
        );
        assert_eq!(
            admit(&asset_form("10.0.0.5"), Some(&entry()), None, &policy).err(),
            Some(PortRefusal::OutOfScope)
        );
        // H4: the approved address is the request's, but it is OUTSIDE every scope (private or not), or on the
        // deny list: refused, with the grant of the asset irrelevant.
        for approved in [
            "10.9.9.9",
            "8.8.8.8",
            "169.254.169.254",
            "127.0.0.1",
            "100.100.100.200",
        ] {
            assert_eq!(
                admit(
                    &asset_form(approved),
                    Some(&entry()),
                    Some(approved),
                    &policy
                )
                .err(),
                Some(PortRefusal::OutOfScope),
                "{approved}"
            );
        }
        // The excluded address is out for the asset form too.
        assert_eq!(
            admit(
                &asset_form("10.0.0.9"),
                Some(&entry()),
                Some("10.0.0.9"),
                &policy
            )
            .err(),
            Some(PortRefusal::OutOfScope)
        );
    }

    #[test]
    fn the_scope_of_the_request_must_exist_be_enabled_and_have_the_authorized_revision() {
        let policy = ScopePolicy::production();
        assert_eq!(
            admit(&scope_form("10.0.0.5"), None, None, &policy).err(),
            Some(PortRefusal::Scope(Refusal::ScopeNotInPackage))
        );
        let mut moved = entry();
        moved.revision = 3;
        assert_eq!(
            admit(&scope_form("10.0.0.5"), Some(&moved), None, &policy).err(),
            Some(PortRefusal::Scope(Refusal::ScopeChanged))
        );
        moved.revision = 1;
        assert_eq!(
            admit(&scope_form("10.0.0.5"), Some(&moved), None, &policy).err(),
            Some(PortRefusal::Scope(Refusal::PackageOlder))
        );
        let mut off = entry();
        off.state = "disabled".into();
        off.allow.clear();
        off.exclude.clear();
        off.tcp_ports.clear();
        off.protocols.clear();
        assert_eq!(
            admit(&scope_form("10.0.0.5"), Some(&off), None, &policy).err(),
            Some(PortRefusal::Scope(Refusal::ScopeDisabled))
        );
    }

    #[test]
    fn the_scope_must_list_tcp_but_the_ports_asked_need_not_be_in_its_ports() {
        let policy = ScopePolicy::production();
        // Control: the scope lists `tcp` and only port 22; ports 80 and 8443 are not its ports and are accepted.
        let mut request = scope_form("10.0.0.5");
        request.ports = vec![22, 80, 8_443];
        let admitted = admit(&request, Some(&entry()), None, &policy).expect("ports are free");
        assert_eq!(admitted.ports, [22, 80, 8_443]);
        assert!(admitted.window.is_none());
        // A scope for ICMP and SNMP only is not a scope for a TCP check (B4), in both forms.
        let mut icmp_only = entry();
        icmp_only.protocols = vec!["icmp".into(), "snmp".into()];
        assert_eq!(
            admit(&scope_form("10.0.0.5"), Some(&icmp_only), None, &policy).err(),
            Some(PortRefusal::OutOfScope)
        );
        assert_eq!(
            admit(
                &asset_form("10.0.0.5"),
                Some(&icmp_only),
                Some("10.0.0.5"),
                &policy
            )
            .err(),
            Some(PortRefusal::OutOfScope)
        );
        // The window of the scope travels with the admission for the caller to judge.
        let mut windowed = entry();
        windowed.window = Some(DiscoveryWindow {
            days_mask: 0x7f,
            start_minute_utc: 60,
            end_minute_utc: 120,
        });
        assert_eq!(
            admit(&scope_form("10.0.0.5"), Some(&windowed), None, &policy)
                .unwrap()
                .window
                .map(|window| window.end_minute_utc),
            Some(120)
        );
    }

    #[test]
    fn a_port_asked_twice_is_refused() {
        let policy = ScopePolicy::production();
        let mut request = scope_form("10.0.0.5");
        request.ports = vec![22, 80, 22];
        assert_eq!(
            admit(&request, Some(&entry()), None, &policy).err(),
            Some(PortRefusal::OutOfScope)
        );
    }

    #[test]
    fn more_than_sixteen_ports_or_none_is_refused() {
        let policy = ScopePolicy::production();
        let mut request = scope_form("10.0.0.5");
        request.ports = (1..=16).collect();
        assert!(admit(&request, Some(&entry()), None, &policy).is_ok());
        request.ports = (1..=17).collect();
        assert_eq!(
            admit(&request, Some(&entry()), None, &policy).err(),
            Some(PortRefusal::OutOfScope)
        );
        request.ports = Vec::new();
        assert_eq!(
            admit(&request, Some(&entry()), None, &policy).err(),
            Some(PortRefusal::OutOfScope)
        );
        request.ports = vec![0];
        assert_eq!(
            admit(&request, Some(&entry()), None, &policy).err(),
            Some(PortRefusal::OutOfScope)
        );
    }
}
