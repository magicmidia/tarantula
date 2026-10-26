//! Transporte SNMP v2c/v3 de LEITURA do AGENT (OND-03, 03-T8; DEC-127: BER e USM proprios sobre
//! `ring`/`aes`, nenhuma crate SNMP de terceiros). Ainda NAO ligado ao motor de coleta: a
//! interface proposta (`RequestTransport`) esta em `docs/desenvolvimento/agent-snmp.md`.
//!
//! * `ber`: parser/codificador BER estrito (entrada hostil).
//! * `pdu`: valores, PDUs, mensagens v2c/v3.
//! * `usm`: chaves, MAC, AES-CFB e janela de tempo.
//! * `client`: UDP assincrono (`get`, `get_next`, `get_bulk`) com politica de opt-in.
//! * `walk`: varredura com limites.
//! * este modulo: fatos tipados (sistema, interfaces, vizinhos LLDP) e a linha `<oid> = <valor>`
//!   que o extrator `oid` do motor (collector/facts.rs) ja entende.

pub mod ber;
pub mod client;
pub mod pdu;
pub mod usm;
pub mod walk;

use std::collections::BTreeMap;

pub use client::{Limits, Policy, Profile, SnmpClient, SnmpError};
pub use walk::{WalkError, WalkFailure, WalkLimits, walk};

use self::{
    ber::Oid,
    pdu::{Value, VarBind},
};
use super::MAX_FACT_VALUE_CHARS;

const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const SYS_OBJECT_ID: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 2, 0];
const SYS_UPTIME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];
const SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
const IF_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2];
const IF_ADMIN_STATUS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7];
const IF_OPER_STATUS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8];
const IF_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1];
const LLDP_REM_CHASSIS_ID: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 5];
const LLDP_REM_PORT_ID: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 7];
const LLDP_REM_SYS_NAME: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 9];

fn oid(arcs: &[u32]) -> Result<Oid, SnmpError> {
    Oid::from_arcs(arcs.to_vec()).map_err(|_| SnmpError::InvalidRequest("oid"))
}

/// Texto de um valor para fatos: texto imprimivel UTF-8 como esta; binario (MAC, Opaque) em hex
/// `aa:bb:..`; inteiros em decimal. `None` para o que nao e valor (Null, noSuch*, endOfMibView) e
/// para o que passa de `MAX_FACT_VALUE_CHARS` (coerente com o extrator `oid` do motor).
pub fn value_text(value: &Value) -> Option<String> {
    let text = match value {
        Value::Integer(v) => v.to_string(),
        Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => v.to_string(),
        Value::Counter64(v) => v.to_string(),
        Value::Oid(v) => v.to_string(),
        Value::IpAddress([a, b, c, d]) => format!("{a}.{b}.{c}.{d}"),
        Value::OctetString(bytes) | Value::Opaque(bytes) => match std::str::from_utf8(bytes) {
            Ok(text)
                if !text.is_empty()
                    && !text.chars().any(|ch| ch.is_control() || ch == '\u{FFFD}') =>
            {
                text.trim().to_owned()
            }
            _ => bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(":"),
        },
        Value::Null | Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView => {
            return None;
        }
    };
    (!text.is_empty() && text.chars().count() <= MAX_FACT_VALUE_CHARS).then_some(text)
}

/// Linha `<oid> = <valor>` (formato provisorio que o extrator `oid` do motor le).
pub fn fact_line(varbind: &VarBind) -> Option<String> {
    Some(format!("{} = {}", varbind.oid, value_text(&varbind.value)?))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SystemFacts {
    pub sys_descr: Option<String>,
    pub sys_object_id: Option<String>,
    pub sys_name: Option<String>,
    pub sys_uptime_ticks: Option<u32>,
}

pub async fn system_facts(client: &mut SnmpClient) -> Result<SystemFacts, SnmpError> {
    let asked = [SYS_DESCR, SYS_OBJECT_ID, SYS_NAME, SYS_UPTIME]
        .map(oid)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let mut facts = SystemFacts::default();
    for varbind in client.get(&asked).await? {
        let arcs = varbind.oid.arcs();
        if arcs == SYS_DESCR {
            facts.sys_descr = value_text(&varbind.value);
        } else if arcs == SYS_OBJECT_ID {
            facts.sys_object_id = matches!(varbind.value, Value::Oid(_))
                .then(|| value_text(&varbind.value))
                .flatten();
        } else if arcs == SYS_NAME {
            facts.sys_name = value_text(&varbind.value);
        } else if arcs == SYS_UPTIME {
            facts.sys_uptime_ticks = if let Value::TimeTicks(ticks) = varbind.value {
                Some(ticks)
            } else {
                None
            };
        }
    }
    Ok(facts)
}

/// Linhas de uma coluna: `indice (arcos depois da coluna)` -> valor.
async fn column(
    client: &mut SnmpClient,
    base: &[u32],
    limits: &WalkLimits,
) -> Result<BTreeMap<Vec<u32>, Value>, WalkFailure> {
    let base = oid(base).map_err(|error| WalkFailure {
        error: WalkError::Snmp(error),
        partial: Vec::new(),
    })?;
    let rows = walk(client, &base, limits).await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.oid.arcs()[base.arcs().len()..].to_vec(), row.value))
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceFact {
    pub index: u32,
    pub descr: Option<String>,
    pub name: Option<String>,
    /// 1 up, 2 down, 3 testing (RFC 2863).
    pub admin_status: Option<i64>,
    pub oper_status: Option<i64>,
}

/// ifTable/ifXTable basicos, ordenados por `ifIndex`. Os limites valem POR coluna.
pub async fn interface_facts(
    client: &mut SnmpClient,
    limits: &WalkLimits,
) -> Result<Vec<InterfaceFact>, WalkFailure> {
    let descr = column(client, IF_DESCR, limits).await?;
    let name = column(client, IF_NAME, limits).await?;
    let admin = column(client, IF_ADMIN_STATUS, limits).await?;
    let oper = column(client, IF_OPER_STATUS, limits).await?;
    let integer = |map: &BTreeMap<Vec<u32>, Value>, key: &Vec<u32>| match map.get(key) {
        Some(Value::Integer(v)) => Some(*v),
        _ => None,
    };
    Ok(descr
        .iter()
        .filter_map(|(key, value)| {
            let [index] = key.as_slice() else { return None };
            Some(InterfaceFact {
                index: *index,
                descr: value_text(value),
                name: name.get(key).and_then(value_text),
                admin_status: integer(&admin, key),
                oper_status: integer(&oper, key),
            })
        })
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LldpNeighbor {
    pub local_port: u32,
    pub index: u32,
    pub chassis_id: Option<String>,
    pub port_id: Option<String>,
    pub sys_name: Option<String>,
}

/// lldpRemTable (chave `timeMark.localPortNum.index`; o `timeMark` e ignorado).
pub async fn lldp_neighbors(
    client: &mut SnmpClient,
    limits: &WalkLimits,
) -> Result<Vec<LldpNeighbor>, WalkFailure> {
    let chassis = column(client, LLDP_REM_CHASSIS_ID, limits).await?;
    let port = column(client, LLDP_REM_PORT_ID, limits).await?;
    let names = column(client, LLDP_REM_SYS_NAME, limits).await?;
    let mut keys: Vec<&Vec<u32>> = chassis
        .keys()
        .chain(port.keys())
        .chain(names.keys())
        .collect();
    keys.sort();
    keys.dedup();
    Ok(keys
        .into_iter()
        .filter_map(|key| {
            let [_, local_port, index] = key.as_slice() else {
                return None;
            };
            Some(LldpNeighbor {
                local_port: *local_port,
                index: *index,
                chassis_id: chassis.get(key).and_then(value_text),
                port_id: port.get(key).and_then(value_text),
                sys_name: names.get(key).and_then(value_text),
            })
        })
        .collect())
}
