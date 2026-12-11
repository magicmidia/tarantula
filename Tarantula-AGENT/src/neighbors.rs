//! A coleta de vizinhos do AGENT (05-T5, parte AGENT): a LLDP-MIB lida por SNMP com o cliente existente e escrita no
//! registro canonico `TARANTULA_AGENT_NEIGHBORS_V1` (`tarantula_contracts::neighbors`). **Somente leitura**: so
//! GETBULK (o `walk` do cliente, com os limites de varbinds, iteracoes e prazo que ele ja tem), nenhum `set`.
//!
//! * `complete = true` so se TODAS as colunas foram lidas inteiras: um passeio cortado por limite ou prazo devolve
//!   o que leu com `complete = false` (so acrescenta; nunca "substitui" o que o SERVER ja sabe).
//! * Mais de 512 vizinhos, ou um relatorio acima de 128 KiB: o job FALHA com `neighbors_over_limit` (nada e cortado em
//!   silencio, LICOES 6).
//! * O que o vizinho diz e DADO de um terceiro (LICOES 13, M6): o texto sai sem controle e dentro dos tetos do
//!   campo. Um vizinho cujo campo nao cabe nao entra (e o relatorio fica `complete = false`, o que o SERVER le como
//!   "nao conclua nada por ausencia"): um equipamento hostil nao derruba a coleta de todos os outros, e a falta fica
//!   visivel no contador `skipped`.
//! * O endereco de gestao do vizinho (`lldpRemManAddrTable`, indice composto) nao e lido na v1: o campo e opcional.

use std::collections::BTreeMap;

use tarantula_contracts::neighbors::{
    self, MAX_CHASSIS_CHARS, MAX_DESC_CHARS, MAX_NAME_CHARS, MAX_NEIGHBORS, MAX_PORT_CHARS,
    Neighbor, Report,
};

use std::net::SocketAddr;

use crate::collector::snmp::{
    Limits, Policy, Profile, SnmpClient, SnmpError, WalkError, WalkLimits, ber::Oid, pdu::Value,
    walk,
};
use crate::spool::OrganizationStore;

const REM: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1];
const LOC: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 3, 7, 1];
const IF_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1];
/// Colunas de `lldpRemEntry`.
const REM_CHASSIS_SUBTYPE: u32 = 4;
const REM_CHASSIS_ID: u32 = 5;
const REM_PORT_SUBTYPE: u32 = 6;
const REM_PORT_ID: u32 = 7;
const REM_PORT_DESC: u32 = 8;
const REM_SYS_NAME: u32 = 9;
const REM_CAP_ENABLED: u32 = 12;
/// Colunas de `lldpLocPortEntry`.
const LOC_PORT_SUBTYPE: u32 = 2;
const LOC_PORT_ID: u32 = 3;
const LOC_PORT_DESC: u32 = 4;

/// Os codigos fechados com que o job falha (nunca texto do equipamento).
pub const OVER_LIMIT: &str = "neighbors_over_limit";

/// O que a leitura da tabela devolveu.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Read {
    pub neighbors: Vec<Neighbor>,
    /// A tabela foi lida INTEIRA e nenhum vizinho ficou de fora.
    pub complete: bool,
    /// Vizinhos que nao entraram porque um campo nao cabe no registro (contado, nunca em silencio).
    pub skipped: usize,
}

type Rows = BTreeMap<Vec<u32>, Value>;

fn arcs(base: &[u32], column: u32) -> Vec<u32> {
    let mut all = base.to_vec();
    all.push(column);
    all
}

fn snmp_code(error: SnmpError) -> &'static str {
    match error {
        SnmpError::Timeout => "snmp_timeout",
        SnmpError::Denied(_) => "snmp_denied",
        SnmpError::EngineIdChanged => "snmp_engine_id_changed",
        SnmpError::Agent { .. } => "snmp_agent_error",
        _ => "snmp_error",
    }
}

/// Uma coluna: chave (os arcos depois da coluna) -> valor. `Ok((linhas, completa))`; so um erro de SNMP SEM nenhuma
/// linha lida falha (um passeio cortado depois de ler algo e uma leitura incompleta, nao uma falha).
async fn column(
    client: &mut SnmpClient,
    root: Vec<u32>,
    limits: &WalkLimits,
) -> Result<(Rows, bool), &'static str> {
    let root = Oid::from_arcs(root).map_err(|_| "snmp_error")?;
    match walk(client, &root, limits).await {
        Ok(rows) => Ok((keyed(&root, rows), true)),
        Err(failure) => match failure.error {
            WalkError::Snmp(error) if failure.partial.is_empty() => Err(snmp_code(error)),
            _ => Ok((keyed(&root, failure.partial), false)),
        },
    }
}

fn keyed(root: &Oid, rows: Vec<crate::collector::snmp::pdu::VarBind>) -> Rows {
    rows.into_iter()
        .map(|row| (row.oid.arcs()[root.arcs().len()..].to_vec(), row.value))
        .collect()
}

fn octets(value: &Value) -> Option<&[u8]> {
    match value {
        Value::OctetString(bytes) | Value::Opaque(bytes) => Some(bytes),
        _ => None,
    }
}

fn integer(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Integer(number)) => Some(*number),
        _ => None,
    }
}

fn text_of(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    (!text.is_empty() && !text.chars().any(char::is_control)).then(|| text.to_owned())
}

fn hex_colon(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// `aa:bb:cc:dd:ee:ff` quando o identificador e um endereco (6 octetos); o resto como texto, ou em hexadecimal se nao for
/// texto imprimivel.
fn identifier(subtype: &str, bytes: &[u8]) -> Option<String> {
    match subtype {
        "mac_address" => (bytes.len() == 6).then(|| hex_colon(bytes)),
        // Familia (1 = IPv4) e os quatro octetos.
        "network_address" if bytes.len() == 5 && bytes[0] == 1 => Some(format!(
            "{}.{}.{}.{}",
            bytes[1], bytes[2], bytes[3], bytes[4]
        )),
        _ => Some(text_of(bytes).unwrap_or_else(|| hex_colon(bytes))),
    }
}

/// IEEE 802.1AB, `LldpChassisIdSubtype`.
fn chassis_subtype(code: i64) -> Option<&'static str> {
    Some(match code {
        1 => "chassis_component",
        2 => "interface_alias",
        3 => "port_component",
        4 => "mac_address",
        5 => "network_address",
        6 => "interface_name",
        7 => "local",
        _ => return None,
    })
}

/// IEEE 802.1AB, `LldpPortIdSubtype` (o texto vira o que a pessoa le: o nome ou o endereco).
fn port_subtype(code: i64) -> Option<&'static str> {
    Some(match code {
        1 => "interface_alias",
        2 => "port_component",
        3 => "mac_address",
        4 => "network_address",
        5 => "interface_name",
        6 => "agent_circuit_id",
        7 => "local",
        _ => return None,
    })
}

/// `lldpSystemCapabilitiesMap`: o bit 0 e o mais significativo do primeiro octeto.
fn capabilities(bytes: &[u8]) -> Vec<String> {
    let names = [
        "other",
        "repeater",
        "bridge",
        "wlan_access_point",
        "router",
        "telephone",
        "docsis_cable_device",
        "station_only",
    ];
    let first = bytes.first().copied().unwrap_or(0);
    names
        .iter()
        .enumerate()
        .filter(|(bit, _)| first & (0x80 >> bit) != 0)
        .map(|(_, name)| (*name).to_owned())
        .collect()
}

fn fits(value: &str, max: usize) -> bool {
    value.chars().count() <= max
}

/// B7: a coleta de vizinhos de UM ativo, de ponta a ponta. Em v3 fecha o ciclo do engine ID fixado: o fixado (pacote, ou o
/// aprendido aqui) e exigido ANTES de qualquer mensagem autenticada (`snmp_engine_id_changed`, falha fechada, e o engine
/// apresentado fica guardado para o relato ao SERVER); sem fixado, o primeiro engine confirmado por resposta autenticada e
/// aprendido (confianca no primeiro uso). Em v2c nao ha engine: o ciclo nao existe.
#[allow(clippy::too_many_arguments)]
pub async fn collect(
    store: &OrganizationStore,
    package_pin: Option<&[u8]>,
    asset_id: &str,
    address: SocketAddr,
    profile: Profile,
    policy: Policy,
    limits: Limits,
    walk_limits: &WalkLimits,
) -> Result<Read, &'static str> {
    let v3 = matches!(profile, Profile::V3(_));
    let mut client = SnmpClient::connect(address, profile, policy, limits)
        .await
        .map_err(|error| match error {
            SnmpError::Denied(_) => "snmp_denied",
            SnmpError::Timeout => "snmp_timeout",
            _ => "snmp_error",
        })?;
    if v3 {
        // Sem ler o fixado nao ha como saber se o engine e o certo: falha fechada.
        let pin = crate::snmp_engines::pinned(store, package_pin, asset_id)
            .await
            .map_err(|_| "snmp_error")?;
        client.expect_engine_id(pin);
    }
    let result = read(&mut client, walk_limits).await;
    if v3 {
        // Guardar e best effort: a coleta ja decidiu; o que nao ficou gravado e visto de novo no proximo contato.
        match &result {
            Err("snmp_engine_id_changed") => {
                if let Some(refused) = client.refused_engine_id() {
                    let _ = crate::snmp_engines::record_changed(store, asset_id, refused).await;
                }
            }
            _ => {
                if let Some(confirmed) = client.confirmed_engine_id() {
                    let _ =
                        crate::snmp_engines::learn(store, package_pin, asset_id, confirmed).await;
                }
            }
        }
    }
    result
}

/// Le a LLDP-MIB do equipamento (somente GETBULK).
pub async fn read(client: &mut SnmpClient, limits: &WalkLimits) -> Result<Read, &'static str> {
    let (chassis_ids, mut complete) = column(client, arcs(REM, REM_CHASSIS_ID), limits).await?;
    let mut columns: BTreeMap<u32, Rows> = BTreeMap::new();
    for wanted in [
        REM_CHASSIS_SUBTYPE,
        REM_PORT_SUBTYPE,
        REM_PORT_ID,
        REM_PORT_DESC,
        REM_SYS_NAME,
        REM_CAP_ENABLED,
    ] {
        let (rows, whole) = column(client, arcs(REM, wanted), limits).await?;
        complete &= whole;
        columns.insert(wanted, rows);
    }
    // As portas locais: o nome da porta (o identificador do `lldpLocPortTable`; sem ele a descricao; sem ela o `ifName`).
    let mut locals: BTreeMap<u32, Rows> = BTreeMap::new();
    for wanted in [LOC_PORT_SUBTYPE, LOC_PORT_ID, LOC_PORT_DESC] {
        let (rows, whole) = column(client, arcs(LOC, wanted), limits).await?;
        complete &= whole;
        locals.insert(wanted, rows);
    }
    // O `ifName` e so um nome melhor: a falta dele nao falha a coleta (a porta local cai para o numero).
    let (if_names, whole) = column(client, IF_NAME.to_vec(), limits)
        .await
        .unwrap_or((Rows::new(), false));
    complete &= whole;
    let mut result = Read {
        complete,
        ..Read::default()
    };
    for (key, chassis) in &chassis_ids {
        // Chave: timeMark . localPortNum . index.
        let [_, local_port, _] = key.as_slice() else {
            result.skipped += 1;
            continue;
        };
        let get = |wanted: u32| columns.get(&wanted).and_then(|rows| rows.get(key));
        let subtype = integer(get(REM_CHASSIS_SUBTYPE)).and_then(chassis_subtype);
        let remote_chassis = subtype
            .zip(octets(chassis))
            .and_then(|(subtype, bytes)| identifier(subtype, bytes).map(|id| (subtype, id)));
        let port_kind = integer(get(REM_PORT_SUBTYPE)).and_then(port_subtype);
        let port_id = port_kind
            .zip(get(REM_PORT_ID).and_then(octets))
            .and_then(|(kind, bytes)| match kind {
                "mac_address" => (bytes.len() == 6).then(|| hex_colon(bytes)),
                other => identifier(other, bytes),
            });
        let Some(((chassis_kind, chassis_text), port_id)) = remote_chassis.zip(port_id) else {
            result.skipped += 1;
            continue;
        };
        let local_name = local_port_name(&locals, &if_names, *local_port);
        let sysname = get(REM_SYS_NAME).and_then(octets).and_then(text_of);
        let desc = get(REM_PORT_DESC).and_then(octets).and_then(text_of);
        let fitting = fits(&chassis_text, MAX_CHASSIS_CHARS)
            && fits(&port_id, MAX_PORT_CHARS)
            && fits(&local_name, MAX_PORT_CHARS)
            && sysname
                .as_ref()
                .is_none_or(|name| fits(name, MAX_NAME_CHARS))
            && desc.as_ref().is_none_or(|text| fits(text, MAX_DESC_CHARS));
        if !fitting {
            result.skipped += 1;
            continue;
        }
        result.neighbors.push(Neighbor {
            local_port: local_name,
            protocol: "lldp".to_owned(),
            remote_chassis_id: Some(chassis_text),
            remote_chassis_subtype: Some(chassis_kind.to_owned()),
            remote_port_id: port_id,
            remote_port_desc: desc,
            remote_sysname: sysname,
            remote_mgmt_address: None,
            capabilities: get(REM_CAP_ENABLED)
                .and_then(octets)
                .map(capabilities)
                .unwrap_or_default(),
        });
        if result.neighbors.len() > MAX_NEIGHBORS {
            return Err(OVER_LIMIT);
        }
    }
    // Um vizinho que ficou de fora: nao se conclui nada pela ausencia dele.
    if result.skipped > 0 {
        result.complete = false;
    }
    Ok(result)
}

fn local_port_name(locals: &BTreeMap<u32, Rows>, if_names: &Rows, number: u32) -> String {
    let key = vec![number];
    let from = |wanted: u32| locals.get(&wanted).and_then(|rows| rows.get(&key));
    let by_id = integer(from(LOC_PORT_SUBTYPE))
        .and_then(port_subtype)
        .zip(from(LOC_PORT_ID).and_then(octets))
        .filter(|(kind, _)| matches!(*kind, "interface_name" | "interface_alias" | "local"))
        .and_then(|(_, bytes)| text_of(bytes));
    by_id
        .or_else(|| from(LOC_PORT_DESC).and_then(octets).and_then(text_of))
        .or_else(|| if_names.get(&key).and_then(octets).and_then(text_of))
        .unwrap_or_else(|| format!("port{number}"))
}

/// O relatorio do job (um por ativo e coleta). Acima de 128 KiB (ou de 512 vizinhos) o job falha, nunca corta.
pub fn report(
    asset_id: &str,
    job_id: &str,
    attempt: u32,
    observed_at_unix_seconds: i64,
    read: Read,
) -> Result<Vec<u8>, &'static str> {
    if read.neighbors.len() > MAX_NEIGHBORS {
        return Err(OVER_LIMIT);
    }
    let payload = Report {
        asset_id: asset_id.to_owned(),
        report_id: format!("{job_id}:{attempt}"),
        job_id: job_id.to_owned(),
        observed_at_unix_seconds,
        source: "snmp_lldp_mib".to_owned(),
        complete: read.complete,
        neighbors: read.neighbors,
    }
    .encode();
    if payload.len() > neighbors::MAX_REPORT_BYTES {
        return Err(OVER_LIMIT);
    }
    Ok(payload)
}
