//! As mensagens da descoberta (05-T0; o conteudo e de 05-T2 no SERVER e 05-T3 no AGENT): o prefixo do lote, os
//! tetos de cada mensagem e a checagem de forma que SERVER e AGENT aplicam (nunca confiam no outro lado).
//!
//! O que fica aqui e so a forma: tamanhos, quantidades e o prefixo. O vocabulario do JSON do lote
//! (`ip`, `via`, `snmp`, `mac`...) e a logica de escopo (`cidr`, `Scope::permit`) sao de T2/T3. Cada
//! recusa nomeia o campo (`Err("targets")`), nunca corta em silencio (LICOES 6).

/// Prefixo do `payload` de `DiscoveryResult` (JSON depois do `\n`).
pub const PAYLOAD_PREFIX: &[u8] = b"TARANTULA_AGENT_DISCOVERY_V1\n";
/// Lote: ate 200 hosts e 128 KiB (P-51; 05-T2).
pub const MAX_BATCH_HOSTS: usize = 200;
pub const MAX_BATCH_BYTES: usize = 128 * 1024;
/// Pedido (`DiscoveryAssignment`) e escopo do pacote (`DiscoveryScopeEntry`).
pub const MAX_TARGETS: usize = 64;
pub const MAX_ALLOW: usize = 64;
pub const MAX_EXCLUDE: usize = 256;
pub const MAX_TCP_PORTS: usize = 16;
pub const MAX_PROTOCOLS: usize = 5;
pub const MAX_CREDENTIALS: usize = 3;
pub const MAX_HOSTS_CEILING: u32 = 4_096;
pub const MAX_RATE_CEILING: u32 = 50;
pub const MAX_CONCURRENCY_CEILING: u32 = 64;
/// Um CIDR IPv4 textual (`255.255.255.255/32`) e uma lista de nomes curtos: o teto de cada texto.
pub const MAX_CIDR_CHARS: usize = 18;
pub const MAX_ID_CHARS: usize = 64;
/// O vocabulario fechado dos protocolos de sonda.
pub const PROTOCOLS: [&str; 5] = ["icmp", "tcp", "ssh_banner", "telnet_banner", "snmp"];
/// Estados de um escopo no pacote.
pub const SCOPE_STATES: [&str; 3] = ["enabled", "disabled", "removed"];

#[cfg(not(feature = "proto-gen"))]
pub use checks::*;

#[cfg(not(feature = "proto-gen"))]
mod checks {
    use super::*;
    use crate::agent_session::{DiscoveryAssignment, DiscoveryResult, DiscoveryScopeEntry};

    fn texts_ok(values: &[String], max_items: usize, max_chars: usize) -> bool {
        values.len() <= max_items
            && values
                .iter()
                .all(|value| !value.is_empty() && value.len() <= max_chars)
    }

    fn ports_ok(ports: &[u32]) -> bool {
        ports.len() <= MAX_TCP_PORTS && ports.iter().all(|port| (1..=65_535).contains(port))
    }

    fn protocols_ok(values: &[String]) -> bool {
        values.len() <= MAX_PROTOCOLS
            && values
                .iter()
                .all(|value| PROTOCOLS.contains(&value.as_str()))
    }

    /// O pedido do SERVER ao AGENT (uma PROPOSTA: o AGENT ainda a cruza com o escopo do pacote).
    pub fn check_assignment(assignment: &DiscoveryAssignment) -> Result<(), &'static str> {
        if assignment.run_id.is_empty() || assignment.run_id.len() > MAX_ID_CHARS {
            return Err("run_id");
        }
        if assignment.scope_id.is_empty() || assignment.scope_id.len() > MAX_ID_CHARS {
            return Err("scope_id");
        }
        if assignment.targets.is_empty()
            || !texts_ok(&assignment.targets, MAX_TARGETS, MAX_CIDR_CHARS)
        {
            return Err("targets");
        }
        if !ports_ok(&assignment.tcp_ports) {
            return Err("tcp_ports");
        }
        if !protocols_ok(&assignment.protocols) {
            return Err("protocols");
        }
        if assignment.max_hosts > MAX_HOSTS_CEILING {
            return Err("max_hosts");
        }
        if assignment.rate_hosts_per_second > MAX_RATE_CEILING {
            return Err("rate_hosts_per_second");
        }
        if assignment.concurrency > MAX_CONCURRENCY_CEILING {
            return Err("concurrency");
        }
        Ok(())
    }

    /// Um escopo do pacote. Uma lapide (`removed`/`disabled`) nao carrega listas.
    pub fn check_scope_entry(entry: &DiscoveryScopeEntry) -> Result<(), &'static str> {
        if entry.scope_id.is_empty() || entry.scope_id.len() > MAX_ID_CHARS {
            return Err("scope_id");
        }
        if !SCOPE_STATES.contains(&entry.state.as_str()) {
            return Err("state");
        }
        if entry.state != "enabled"
            && (!entry.allow.is_empty()
                || !entry.exclude.is_empty()
                || !entry.credentials.is_empty())
        {
            return Err("tombstone");
        }
        if !texts_ok(&entry.allow, MAX_ALLOW, MAX_CIDR_CHARS) {
            return Err("allow");
        }
        if !texts_ok(&entry.exclude, MAX_EXCLUDE, MAX_CIDR_CHARS) {
            return Err("exclude");
        }
        if !ports_ok(&entry.tcp_ports) {
            return Err("tcp_ports");
        }
        if !protocols_ok(&entry.protocols) {
            return Err("protocols");
        }
        if entry.credentials.len() > MAX_CREDENTIALS
            || entry.credentials.iter().any(|credential| {
                credential.credential_id.is_empty() || credential.credential_id.len() > MAX_ID_CHARS
            })
        {
            return Err("credentials");
        }
        if entry.max_hosts > MAX_HOSTS_CEILING
            || entry.rate_hosts_per_second > MAX_RATE_CEILING
            || entry.concurrency > MAX_CONCURRENCY_CEILING
        {
            return Err("limits");
        }
        if let Some(window) = &entry.window
            && (window.days_mask == 0
                || window.days_mask > 0x7f
                || window.start_minute_utc > 1_439
                || window.end_minute_utc > 1_439)
        {
            return Err("window");
        }
        Ok(())
    }

    /// Um lote do AGENT: o prefixo e o teto de bytes (o teto de hosts e do JSON, que e de T2/T3).
    pub fn check_result(result: &DiscoveryResult) -> Result<(), &'static str> {
        if result.job_id.is_empty() || result.job_id.len() > MAX_ID_CHARS {
            return Err("job_id");
        }
        if result.organization_id.is_empty() || result.organization_id.len() > MAX_ID_CHARS {
            return Err("organization_id");
        }
        if result.payload.len() > MAX_BATCH_BYTES {
            return Err("payload");
        }
        if !result.payload.starts_with(PAYLOAD_PREFIX) {
            return Err("prefix");
        }
        Ok(())
    }
}
