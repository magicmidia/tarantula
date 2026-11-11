//! A coleta de vizinhos (05-T0 fixou o prefixo e os tetos; 05-T5 o registro canonico). O relatorio viaja em
//! `JobFinish.report` (`TARANTULA_AGENT_NEIGHBORS_V1\n` + JSON), um por ativo e coleta, e
//! `JobAssignment.kind = "neighbors.collect"` nao tem campo proprio (usa o fluxo e o modelo do ativo).
//!
//! **Tudo o que um vizinho informa e dado de um terceiro, forjavel por qualquer equipamento do segmento**
//! (LICOES 13, M6): o parser e estrito (campo desconhecido recusa o relatorio), o vocabulario e fechado, o
//! controle e removido e CONTADO, e um campo acima do teto recusa o lote inteiro: nunca se corta em silencio
//! (LICOES 6). O mesmo tipo e o que o AGENT escreve e o que o SERVER le.

use std::{collections::BTreeSet, net::Ipv4Addr};

use serde::{Deserialize, Serialize};

pub const REPORT_PREFIX: &[u8] = b"TARANTULA_AGENT_NEIGHBORS_V1\n";
/// Ate 512 vizinhos e 128 KiB por relatorio; acima disso o AGENT falha o job com `neighbors_over_limit`
/// (nunca corta em silencio, LICOES 6).
pub const MAX_NEIGHBORS: usize = 512;
pub const MAX_REPORT_BYTES: usize = 128 * 1024;
/// As fontes do registro canonico.
pub const SOURCES: [&str; 3] = ["snmp_lldp_mib", "session_lldp", "session_cdp"];
pub const PROTOCOLS: [&str; 2] = ["lldp", "cdp"];
/// Subtipos do identificador de chassi (IEEE 802.1AB, tabela 8-2) e `device_id` do CDP.
pub const CHASSIS_SUBTYPES: [&str; 8] = [
    "chassis_component",
    "interface_alias",
    "port_component",
    "mac_address",
    "network_address",
    "interface_name",
    "local",
    "device_id",
];
/// O vocabulario fechado das capacidades LLDP (IEEE 802.1AB, `lldpSystemCapabilitiesMap`).
pub const CAPABILITIES: [&str; 8] = [
    "other",
    "repeater",
    "bridge",
    "wlan_access_point",
    "router",
    "telephone",
    "docsis_cable_device",
    "station_only",
];
pub const MAX_PORT_CHARS: usize = 64;
pub const MAX_CHASSIS_CHARS: usize = 64;
pub const MAX_DESC_CHARS: usize = 128;
pub const MAX_NAME_CHARS: usize = 128;
const MAX_ID_CHARS: usize = 64;
const MAX_REPORT_ID_CHARS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Neighbor {
    pub local_port: String,
    pub protocol: String,
    /// A identidade do vizinho quando o equipamento a informa (sempre os dois, ou nenhum: sem eles a identidade e o
    /// nome, e um vizinho sem nenhum dos dois nao tem identidade e o relatorio e recusado).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_chassis_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_chassis_subtype: Option<String>,
    pub remote_port_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port_desc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_sysname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_mgmt_address: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub asset_id: String,
    /// `<job>:<attempt>`, como os outros relatorios.
    pub report_id: String,
    pub job_id: String,
    pub observed_at_unix_seconds: i64,
    pub source: String,
    /// `true` so se a tabela foi lida INTEIRA: um passeio cortado por limite ou tempo e `false` (so acrescenta,
    /// nunca "substitui").
    pub complete: bool,
    pub neighbors: Vec<Neighbor>,
}

impl Report {
    /// O que o AGENT envia em `JobFinish.report`.
    pub fn encode(&self) -> Vec<u8> {
        let mut payload = REPORT_PREFIX.to_vec();
        payload.extend_from_slice(&serde_json::to_vec(self).unwrap_or_default());
        payload
    }
}

/// Por que um relatorio e recusado. O codigo e estavel (vai a auditoria): nunca texto do equipamento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Sem o prefixo (nao e um relatorio de vizinhos).
    NotNeighbors,
    /// Acima de 128 KiB.
    TooLarge,
    /// JSON invalido, campo desconhecido ou de tipo errado.
    Malformed,
    /// Mais de 512 vizinhos.
    TooMany,
    /// Um campo acima do seu teto.
    FieldTooLong(&'static str),
    /// Um campo fora do vocabulario fechado ou de forma invalida.
    FieldInvalid(&'static str),
}

impl Refusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotNeighbors => "not_neighbors_report",
            Self::TooLarge => "report_too_large",
            Self::Malformed => "malformed_report",
            Self::TooMany => "neighbors_over_limit",
            Self::FieldTooLong(_) => "field_too_long",
            Self::FieldInvalid(_) => "field_invalid",
        }
    }

    /// O campo, para o diagnostico (so o nome do campo, nunca o valor).
    pub const fn field(self) -> Option<&'static str> {
        match self {
            Self::FieldTooLong(field) | Self::FieldInvalid(field) => Some(field),
            _ => None,
        }
    }
}

/// Um relatorio que passou pela checagem: o texto sem controle e quantos caracteres de controle sairam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub report: Report,
    pub controls_removed: u32,
}

/// Controle ou caractere invisivel/bidirecional (o mesmo conjunto que o AGENT filtra nos fatos): fora do texto.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{061C}'
                | '\u{2060}'..='\u{2064}'
        )
}

fn clean(
    field: &'static str,
    value: &str,
    max: usize,
    removed: &mut u32,
) -> Result<String, Refusal> {
    // O tamanho julga o que VEIO (um nome de 10 KiB e recusado mesmo que quase tudo fosse controle).
    if value.chars().count() > max {
        return Err(Refusal::FieldTooLong(field));
    }
    let kept: String = value.chars().filter(|c| !hidden(*c)).collect();
    *removed = removed.saturating_add(
        u32::try_from(value.chars().count() - kept.chars().count()).unwrap_or(u32::MAX),
    );
    Ok(kept)
}

fn required(
    field: &'static str,
    value: &str,
    max: usize,
    removed: &mut u32,
) -> Result<String, Refusal> {
    let kept = clean(field, value, max, removed)?;
    if kept.trim().is_empty() {
        return Err(Refusal::FieldInvalid(field));
    }
    Ok(kept)
}

fn optional(
    field: &'static str,
    value: Option<&String>,
    max: usize,
    removed: &mut u32,
) -> Result<Option<String>, Refusal> {
    let Some(value) = value else { return Ok(None) };
    let kept = clean(field, value, max, removed)?;
    Ok((!kept.trim().is_empty()).then_some(kept))
}

fn token(value: &str, max: usize, extra: &[u8]) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

/// `aa:bb:cc:dd:ee:ff`, minusculas: a forma normalizada que o AGENT escreve e o SERVER confere.
pub fn is_normalized_mac(value: &str) -> bool {
    value.len() == 17
        && value.bytes().enumerate().all(|(index, byte)| {
            if index % 3 == 2 {
                byte == b':'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

/// A checagem estrita do relatorio (o SERVER roda isto antes de tocar o banco).
pub fn parse(payload: &[u8]) -> Result<Parsed, Refusal> {
    let body = payload
        .strip_prefix(REPORT_PREFIX)
        .ok_or(Refusal::NotNeighbors)?;
    if payload.len() > MAX_REPORT_BYTES {
        return Err(Refusal::TooLarge);
    }
    let mut report: Report = serde_json::from_slice(body).map_err(|_| Refusal::Malformed)?;
    if report.neighbors.len() > MAX_NEIGHBORS {
        return Err(Refusal::TooMany);
    }
    if !token(&report.asset_id, MAX_ID_CHARS, b"_-")
        || !token(&report.job_id, MAX_ID_CHARS, b"_-")
        || !token(&report.report_id, MAX_REPORT_ID_CHARS, b"._:-")
        || !(0..=4_102_444_800).contains(&report.observed_at_unix_seconds)
    {
        return Err(Refusal::Malformed);
    }
    if !SOURCES.contains(&report.source.as_str()) {
        return Err(Refusal::FieldInvalid("source"));
    }
    let mut removed = 0_u32;
    for neighbor in &mut report.neighbors {
        neighbor.local_port = required(
            "local_port",
            &neighbor.local_port,
            MAX_PORT_CHARS,
            &mut removed,
        )?;
        if !PROTOCOLS.contains(&neighbor.protocol.as_str()) {
            return Err(Refusal::FieldInvalid("protocol"));
        }
        match (
            neighbor.remote_chassis_id.as_deref(),
            neighbor.remote_chassis_subtype.as_deref(),
        ) {
            (None, None) => {}
            (Some(id), Some(subtype)) if CHASSIS_SUBTYPES.contains(&subtype) => {
                if subtype == "mac_address" {
                    // O AGENT normaliza; um MAC fora da forma e recusado, nao "consertado" aqui.
                    if !is_normalized_mac(id) {
                        return Err(Refusal::FieldInvalid("remote_chassis_id"));
                    }
                } else {
                    neighbor.remote_chassis_id = Some(required(
                        "remote_chassis_id",
                        id,
                        MAX_CHASSIS_CHARS,
                        &mut removed,
                    )?);
                }
            }
            (Some(_), Some(_)) => return Err(Refusal::FieldInvalid("remote_chassis_subtype")),
            _ => return Err(Refusal::FieldInvalid("remote_chassis_id")),
        }
        neighbor.remote_port_id = required(
            "remote_port_id",
            &neighbor.remote_port_id,
            MAX_PORT_CHARS,
            &mut removed,
        )?;
        neighbor.remote_port_desc = optional(
            "remote_port_desc",
            neighbor.remote_port_desc.as_ref(),
            MAX_DESC_CHARS,
            &mut removed,
        )?;
        neighbor.remote_sysname = optional(
            "remote_sysname",
            neighbor.remote_sysname.as_ref(),
            MAX_NAME_CHARS,
            &mut removed,
        )?;
        if neighbor.remote_chassis_id.is_none() && neighbor.remote_sysname.is_none() {
            return Err(Refusal::FieldInvalid("remote_chassis_id"));
        }
        if let Some(address) = &neighbor.remote_mgmt_address {
            let parsed: Ipv4Addr = address
                .parse()
                .map_err(|_| Refusal::FieldInvalid("remote_mgmt_address"))?;
            if parsed.to_string() != *address {
                return Err(Refusal::FieldInvalid("remote_mgmt_address"));
            }
        }
        let distinct: BTreeSet<&String> = neighbor.capabilities.iter().collect();
        if neighbor.capabilities.len() > CAPABILITIES.len()
            || distinct.len() != neighbor.capabilities.len()
            || neighbor
                .capabilities
                .iter()
                .any(|capability| !CAPABILITIES.contains(&capability.as_str()))
        {
            return Err(Refusal::FieldInvalid("capabilities"));
        }
    }
    Ok(Parsed {
        report,
        controls_removed: removed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn neighbor() -> Neighbor {
        Neighbor {
            local_port: "Gi1/0/1".into(),
            protocol: "lldp".into(),
            remote_chassis_id: Some("aa:bb:cc:00:11:22".into()),
            remote_chassis_subtype: Some("mac_address".into()),
            remote_port_id: "Gi0/2".into(),
            remote_port_desc: Some("uplink".into()),
            remote_sysname: Some("sw-core".into()),
            remote_mgmt_address: Some("192.0.2.10".into()),
            capabilities: vec!["bridge".into(), "router".into()],
        }
    }

    fn report(neighbors: Vec<Neighbor>) -> Report {
        Report {
            asset_id: "asset-1".into(),
            report_id: "job-1:1".into(),
            job_id: "job-1".into(),
            observed_at_unix_seconds: 1_800_000_000,
            source: "snmp_lldp_mib".into(),
            complete: true,
            neighbors,
        }
    }

    fn refused(report: &Report) -> Refusal {
        parse(&report.encode()).expect_err("must be refused")
    }

    #[test]
    fn a_report_of_the_canonical_form_is_accepted_unchanged() {
        let original = report(vec![neighbor()]);
        let parsed = parse(&original.encode()).expect("accepted");
        assert_eq!(parsed.report, original);
        assert_eq!(parsed.controls_removed, 0);
    }

    #[test]
    fn controls_are_removed_and_counted_never_kept() {
        let mut dirty = neighbor();
        dirty.remote_sysname = Some("sw\u{1b}[31m-core\u{202e}".into());
        dirty.remote_port_desc = Some("up\nlink".into());
        let parsed = parse(&report(vec![dirty]).encode()).expect("accepted");
        let kept = &parsed.report.neighbors[0];
        assert_eq!(kept.remote_sysname.as_deref(), Some("sw[31m-core"));
        assert_eq!(kept.remote_port_desc.as_deref(), Some("uplink"));
        assert_eq!(parsed.controls_removed, 3);
    }

    #[test]
    fn a_field_above_its_ceiling_refuses_the_whole_report_and_the_ceiling_itself_passes() {
        let mut at = neighbor();
        at.remote_sysname = Some("n".repeat(MAX_NAME_CHARS));
        at.remote_port_desc = Some("d".repeat(MAX_DESC_CHARS));
        assert!(parse(&report(vec![at]).encode()).is_ok());
        let mut over = neighbor();
        over.remote_sysname = Some("n".repeat(MAX_NAME_CHARS + 1));
        assert_eq!(
            refused(&report(vec![neighbor(), over])),
            Refusal::FieldTooLong("remote_sysname")
        );
        // 10 KiB of controls is not "mostly removed": it is over the ceiling.
        let mut huge = neighbor();
        huge.remote_sysname = Some("\u{1}".repeat(10 * 1024));
        assert_eq!(
            refused(&report(vec![huge])),
            Refusal::FieldTooLong("remote_sysname")
        );
    }

    #[test]
    fn the_closed_vocabularies_refuse_what_they_do_not_know() {
        type Break = fn(&mut Neighbor);
        let cases: [(Break, &str); 7] = [
            (|n| n.protocol = "ospf".into(), "protocol"),
            (
                |n| n.remote_chassis_subtype = Some("x".into()),
                "remote_chassis_subtype",
            ),
            (
                |n| n.remote_chassis_id = Some("AA:BB:CC:00:11:22".into()),
                "remote_chassis_id",
            ),
            (|n| n.remote_chassis_subtype = None, "remote_chassis_id"),
            (
                |n| n.remote_mgmt_address = Some("192.0.2.010".into()),
                "remote_mgmt_address",
            ),
            (
                |n| n.capabilities = vec!["bridge".into(), "bridge".into()],
                "capabilities",
            ),
            (|n| n.capabilities = vec!["toaster".into()], "capabilities"),
        ];
        for (mutate, field) in cases {
            let mut bad = neighbor();
            mutate(&mut bad);
            assert_eq!(
                refused(&report(vec![bad])),
                Refusal::FieldInvalid(field),
                "{field}"
            );
        }
        let mut other_source = report(vec![neighbor()]);
        other_source.source = "snmp".into();
        assert_eq!(refused(&other_source), Refusal::FieldInvalid("source"));
        let mut empty_port = neighbor();
        empty_port.local_port = "\u{1}".into();
        assert_eq!(
            refused(&report(vec![empty_port])),
            Refusal::FieldInvalid("local_port")
        );
    }

    #[test]
    fn a_neighbor_without_a_chassis_needs_a_name_to_have_an_identity() {
        let mut named = neighbor();
        named.remote_chassis_id = None;
        named.remote_chassis_subtype = None;
        assert!(parse(&report(vec![named.clone()]).encode()).is_ok());
        named.remote_sysname = None;
        assert_eq!(
            refused(&report(vec![named])),
            Refusal::FieldInvalid("remote_chassis_id")
        );
    }

    #[test]
    fn an_unknown_field_malformed_json_and_a_missing_prefix_are_refused() {
        let mut value = serde_json::to_value(report(vec![neighbor()])).unwrap();
        value["note"] = "x".into();
        let mut payload = REPORT_PREFIX.to_vec();
        payload.extend_from_slice(value.to_string().as_bytes());
        assert_eq!(parse(&payload).unwrap_err(), Refusal::Malformed);
        let mut inner = serde_json::to_value(report(vec![neighbor()])).unwrap();
        inner["neighbors"][0]["extra"] = 1.into();
        let mut payload = REPORT_PREFIX.to_vec();
        payload.extend_from_slice(inner.to_string().as_bytes());
        assert_eq!(parse(&payload).unwrap_err(), Refusal::Malformed);
        assert_eq!(parse(b"nope").unwrap_err(), Refusal::NotNeighbors);
        let mut garbage = REPORT_PREFIX.to_vec();
        garbage.extend_from_slice(b"{not json");
        assert_eq!(parse(&garbage).unwrap_err(), Refusal::Malformed);
    }

    #[test]
    fn five_hundred_and_twelve_neighbors_pass_and_five_hundred_and_thirteen_are_refused_not_cut() {
        let mut many = neighbor();
        many.remote_port_desc = None;
        many.remote_sysname = None;
        many.remote_mgmt_address = None;
        many.capabilities = vec![];
        let at = report(vec![many.clone(); MAX_NEIGHBORS]);
        assert_eq!(
            parse(&at.encode()).expect("512").report.neighbors.len(),
            MAX_NEIGHBORS
        );
        let over = report(vec![many; MAX_NEIGHBORS + 1]);
        assert_eq!(refused(&over), Refusal::TooMany);
    }

    #[test]
    fn the_size_ceiling_is_on_the_payload() {
        let mut payload = report(vec![neighbor()]).encode();
        payload.resize(MAX_REPORT_BYTES, b' ');
        assert!(parse(&payload).is_ok(), "exactly at the ceiling");
        payload.push(b' ');
        assert_eq!(parse(&payload).unwrap_err(), Refusal::TooLarge);
    }
}
