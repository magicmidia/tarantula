//! O JSON do lote de descoberta (05-T2): vocabulario fechado, tetos de tamanho e controle removido. O SERVER e o
//! AGENT usam ESTE codigo: o AGENT escreve (`Host`), o SERVER valida o que recebeu como se viesse de um
//! desconhecido (evidencia e dado, nunca instrucao: LICOES 13). O prefixo, o teto de bytes e o de hosts por lote
//! sao de `discovery_result` (05-T0).

use serde::{Deserialize, Serialize};

use crate::discovery_result::{
    MAX_BATCH_BYTES, MAX_BATCH_HOSTS, MAX_ID_CHARS, MAX_TCP_PORTS, PAYLOAD_PREFIX,
};

/// Tetos de texto em bytes (P-51; 05-T2, tabela de evidencia). Acima do teto o lote e RECUSADO, nunca cortado.
pub const MAX_SSH_BANNER: usize = 255;
pub const MAX_TELNET_BANNER: usize = 512;
pub const MAX_SYS_DESCR: usize = 512;
pub const MAX_SYS_NAME: usize = 128;
pub const MAX_SERIAL: usize = 64;
pub const MAX_CHASSIS: usize = 64;
pub const MAX_OID: usize = 128;
pub const MAX_OUI_VENDOR: usize = 128;
pub const MAX_OUI_VERSION: usize = 32;
pub const MAX_LATENCY_MS: u32 = 60_000;
/// A fonte do MAC: o cache de vizinhos do SO. E evidencia nao verificada (proxy ARP), nunca identidade.
pub const MAC_SOURCE: &str = "os_neighbor_cache";

/// O lote: ate 200 hosts.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub hosts: Vec<Host>,
}

/// A evidencia de UM IP. Um campo desconhecido recusa o lote (`deny_unknown_fields`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub ip: String,
    /// `icmp` ou `tcp`.
    pub via: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telnet_banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp: Option<Snmp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oui_vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oui_version: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snmp {
    /// `v2c` ou `v3`.
    pub version: String,
    /// Um perfil de credencial do escopo (o SERVER confere que e dele).
    pub credential_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sys_object_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sys_descr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sys_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chassis_id: Option<String>,
}

/// O resumo que o AGENT manda em `JobFinish.report` (prefixo + JSON): contagens e o motivo de parada cedo.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub probed: u32,
    pub alive: u32,
    #[serde(default)]
    pub icmp_unavailable: bool,
    /// Pedidos recusados pelo proprio AGENT (alvo fora do escopo do pacote, janela, limite): so a contagem.
    #[serde(default)]
    pub refused: u32,
    /// `window_closed`, `deadline` ou `agent_limit`: a execucao parou cedo e fica `partial`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_reason: Option<String>,
}

pub const STOPPED_REASONS: [&str; 3] = ["window_closed", "deadline", "agent_limit"];

/// O lote validado: os hosts ja SEM caracteres de controle e quantos campos de texto tiveram algum removido.
#[derive(Debug, Clone)]
pub struct ParsedBatch {
    pub hosts: Vec<Host>,
    pub sanitized_fields: u32,
}

fn body(payload: &[u8]) -> Result<&[u8], &'static str> {
    if payload.len() > MAX_BATCH_BYTES {
        return Err("payload");
    }
    payload.strip_prefix(PAYLOAD_PREFIX).ok_or("prefix")
}

/// Caractere que nao pode chegar a uma tela nem a um log (S2-8): controle (Cc), os de formato (Cf: marcas e
/// sobreposicoes bidirecionais como U+202E e U+061C, largura zero, BOM, hifen opcional, tags) e os separadores de
/// linha e de paragrafo (U+2028/U+2029, categorias Zl/Zp). Lista das faixas da categoria Cf do Unicode 16, sem
/// dependencia nova.
pub fn unsafe_char(character: char) -> bool {
    character.is_control()
        || matches!(
            u32::from(character),
            0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2 | 0x180E
                | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F
                | 0xFEFF | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F
                | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F
        )
}

/// Texto de evidencia: acima do teto (em bytes, ANTES de remover) o lote e recusado; depois, todo caractere de
/// controle sai e o campo conta em `sanitized`.
fn text(
    value: &mut Option<String>,
    maximum: usize,
    field: &'static str,
    sanitized: &mut u32,
) -> Result<(), &'static str> {
    let Some(text) = value.as_mut() else {
        return Ok(());
    };
    if text.len() > maximum {
        return Err(field);
    }
    if text.chars().any(unsafe_char) {
        text.retain(|character| !unsafe_char(character));
        *sanitized += 1;
    }
    if text.is_empty() {
        *value = None;
    }
    Ok(())
}

fn token(value: &str, maximum: usize) -> bool {
    (1..=maximum).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// `1.3.6.1.4.1...`: digitos e pontos, ao menos dois arcos.
fn oid(value: &str) -> bool {
    value.len() <= MAX_OID
        && value.split('.').count() >= 2
        && value.split('.').all(|arc| {
            !arc.is_empty() && arc.len() <= 10 && arc.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// `aa:bb:cc:dd:ee:ff` (qualquer caixa) vira minusculo.
fn mac(value: &str) -> Option<String> {
    let parts: Vec<&str> = value.split(':').collect();
    (parts.len() == 6
        && parts
            .iter()
            .all(|part| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit())))
    .then(|| value.to_ascii_lowercase())
}

fn host(host: &mut Host, sanitized: &mut u32) -> Result<(), &'static str> {
    crate::cidr::parse_ip(&host.ip).map_err(|_| "ip")?;
    if host.via != "icmp" && host.via != "tcp" {
        return Err("via");
    }
    if host
        .latency_ms
        .is_some_and(|latency| latency > MAX_LATENCY_MS)
    {
        return Err("latency_ms");
    }
    if host.ports.len() > MAX_TCP_PORTS
        || host.ports.iter().any(|port| !(1..=65_535).contains(port))
    {
        return Err("ports");
    }
    text(
        &mut host.ssh_banner,
        MAX_SSH_BANNER,
        "ssh_banner",
        sanitized,
    )?;
    text(
        &mut host.telnet_banner,
        MAX_TELNET_BANNER,
        "telnet_banner",
        sanitized,
    )?;
    text(
        &mut host.oui_vendor,
        MAX_OUI_VENDOR,
        "oui_vendor",
        sanitized,
    )?;
    if let Some(version) = &host.oui_version
        && !token(version, MAX_OUI_VERSION)
    {
        return Err("oui_version");
    }
    match (&host.mac, &host.mac_source) {
        (None, None) => {}
        (Some(address), Some(source)) if source == MAC_SOURCE => {
            host.mac = Some(mac(address).ok_or("mac")?);
        }
        _ => return Err("mac_source"),
    }
    if let Some(snmp) = &mut host.snmp {
        if snmp.version != "v2c" && snmp.version != "v3" {
            return Err("snmp.version");
        }
        if !token(&snmp.credential_id, MAX_ID_CHARS) {
            return Err("snmp.credential_id");
        }
        if snmp
            .sys_object_id
            .as_deref()
            .is_some_and(|value| !oid(value))
        {
            return Err("snmp.sys_object_id");
        }
        text(
            &mut snmp.sys_descr,
            MAX_SYS_DESCR,
            "snmp.sys_descr",
            sanitized,
        )?;
        text(&mut snmp.sys_name, MAX_SYS_NAME, "snmp.sys_name", sanitized)?;
        text(&mut snmp.serial, MAX_SERIAL, "snmp.serial", sanitized)?;
        text(
            &mut snmp.chassis_id,
            MAX_CHASSIS,
            "snmp.chassis_id",
            sanitized,
        )?;
    }
    Ok(())
}

/// Valida e limpa um lote. O erro e o NOME do campo (nunca texto do que veio): o lote inteiro e recusado, sem
/// efeito parcial. Um IP repetido no mesmo lote tambem o recusa.
pub fn parse_batch(payload: &[u8]) -> Result<ParsedBatch, &'static str> {
    let mut batch: Batch = serde_json::from_slice(body(payload)?).map_err(|_| "shape")?;
    if batch.hosts.len() > MAX_BATCH_HOSTS {
        return Err("hosts");
    }
    let mut sanitized = 0_u32;
    let mut seen = std::collections::HashSet::with_capacity(batch.hosts.len());
    for entry in &mut batch.hosts {
        host(entry, &mut sanitized)?;
        if !seen.insert(crate::cidr::parse_ip(&entry.ip).map_err(|_| "ip")?) {
            return Err("ip");
        }
    }
    Ok(ParsedBatch {
        hosts: batch.hosts,
        sanitized_fields: sanitized,
    })
}

/// O resumo do fim de uma execucao (`JobFinish.report`).
pub fn parse_summary(payload: &[u8]) -> Result<Summary, &'static str> {
    let summary: Summary = serde_json::from_slice(body(payload)?).map_err(|_| "shape")?;
    if summary
        .stopped_reason
        .as_deref()
        .is_some_and(|reason| !STOPPED_REASONS.contains(&reason))
    {
        return Err("stopped_reason");
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(json: &str) -> Vec<u8> {
        let mut bytes = PAYLOAD_PREFIX.to_vec();
        bytes.extend_from_slice(json.as_bytes());
        bytes
    }

    #[test]
    fn a_good_batch_parses_and_a_host_needs_only_ip_and_via() {
        let parsed =
            parse_batch(&payload(r#"{"hosts":[{"ip":"10.0.0.5","via":"icmp"}]}"#)).unwrap();
        assert_eq!(parsed.hosts.len(), 1);
        assert_eq!(parsed.sanitized_fields, 0);
        assert!(parse_batch(&payload(r#"{"hosts":[]}"#)).is_ok());
    }

    #[test]
    fn control_characters_are_removed_and_counted_and_html_is_kept_as_text() {
        let parsed = parse_batch(&payload(
            r#"{"hosts":[{"ip":"10.0.0.5","via":"tcp","ssh_banner":"SSH-2.0-<script>alert(1)</script>\u001b[31m\r\n","snmp":{"version":"v3","credential_id":"c-1","sys_name":"sw\u0000\u0007-1","serial":"AB 12"}}]}"#,
        ))
        .unwrap();
        let entry = &parsed.hosts[0];
        assert_eq!(
            entry.ssh_banner.as_deref(),
            Some("SSH-2.0-<script>alert(1)</script>[31m")
        );
        assert_eq!(
            entry.snmp.as_ref().unwrap().sys_name.as_deref(),
            Some("sw-1")
        );
        // Two text fields had controls; the serial (a space is not a control) did not.
        assert_eq!(parsed.sanitized_fields, 2);
    }

    #[test]
    fn format_characters_that_disguise_text_are_removed_and_counted_too() {
        // Bidi override (U+202E), Arabic letter mark (U+061C), zero width (U+200B), BOM (U+FEFF), line and paragraph
        // separators (U+2028/2029): none of them is a control (Cc), all of them reach a screen unseen.
        for (name, character) in [
            ("bidi override", "\\u202e"),
            ("arabic letter mark", "\\u061c"),
            ("zero width space", "\\u200b"),
            ("byte order mark", "\\ufeff"),
            ("line separator", "\\u2028"),
            ("paragraph separator", "\\u2029"),
        ] {
            let parsed = parse_batch(&with_text("ssh_banner", &format!("SSH{character}-2.0")))
                .unwrap_or_else(|field| panic!("{name}: refused ({field})"));
            assert_eq!(
                parsed.hosts[0].ssh_banner.as_deref(),
                Some("SSH-2.0"),
                "{name}"
            );
            assert_eq!(parsed.sanitized_fields, 1, "{name}");
        }
        // The control: plain text, accents and a non-Latin script are kept and counted as clean.
        let clean = parse_batch(&with_text("ssh_banner", "SSH-2.0-conexão-日本")).unwrap();
        assert_eq!(
            clean.hosts[0].ssh_banner.as_deref(),
            Some("SSH-2.0-conexão-日本")
        );
        assert_eq!(clean.sanitized_fields, 0);
    }

    fn with_text(field: &str, value: &str) -> Vec<u8> {
        payload(&format!(
            r#"{{"hosts":[{{"ip":"10.0.0.5","via":"tcp","{field}":"{value}"}}]}}"#
        ))
    }

    #[test]
    fn a_text_over_its_ceiling_refuses_the_batch_and_the_ceiling_itself_is_accepted() {
        assert!(parse_batch(&with_text("ssh_banner", &"a".repeat(MAX_SSH_BANNER))).is_ok());
        assert_eq!(
            parse_batch(&with_text("ssh_banner", &"a".repeat(MAX_SSH_BANNER + 1))).unwrap_err(),
            "ssh_banner"
        );
        assert_eq!(
            parse_batch(&with_text("telnet_banner", &"b".repeat(4096))).unwrap_err(),
            "telnet_banner"
        );
        let snmp = |serial: &str| {
            payload(&format!(
                r#"{{"hosts":[{{"ip":"10.0.0.5","via":"tcp","snmp":{{"version":"v3","credential_id":"c","serial":"{serial}"}}}}]}}"#
            ))
        };
        assert!(parse_batch(&snmp(&"9".repeat(MAX_SERIAL))).is_ok());
        assert_eq!(
            parse_batch(&snmp(&"9".repeat(MAX_SERIAL + 1))).unwrap_err(),
            "snmp.serial"
        );
    }

    #[test]
    fn the_vocabulary_is_closed() {
        for (json, field) in [
            (
                r#"{"hosts":[{"ip":"10.0.0.5","via":"icmp","surprise":1}]}"#,
                "shape",
            ),
            (r#"{"hosts":[{"ip":"10.0.0.5","via":"arp"}]}"#, "via"),
            (r#"{"hosts":[{"ip":"::1","via":"icmp"}]}"#, "ip"),
            (
                r#"{"hosts":[{"ip":"10.0.0.5","via":"icmp","latency_ms":60001}]}"#,
                "latency_ms",
            ),
            (
                r#"{"hosts":[{"ip":"10.0.0.5","via":"tcp","ports":[0]}]}"#,
                "ports",
            ),
            (
                r#"{"hosts":[{"ip":"10.0.0.5","via":"tcp","ports":[65536]}]}"#,
                "ports",
            ),
            (
                r#"{"hosts":[{"ip":"10.0.0.5","via":"icmp","mac":"aa:bb:cc:dd:ee:ff"}]}"#,
                "mac_source",
            ),
            (
                r#"{"hosts":[{"ip":"10.0.0.5","via":"icmp","mac":"zz:bb:cc:dd:ee:ff","mac_source":"os_neighbor_cache"}]}"#,
                "mac",
            ),
            (
                r#"{"hosts":[{"ip":"10.0.0.5","via":"icmp","mac":"aa:bb:cc:dd:ee:ff","mac_source":"arp_scan"}]}"#,
                "mac_source",
            ),
            (
                r#"{"hosts":[{"ip":"10.0.0.5","via":"icmp","snmp":{"version":"v1","credential_id":"c"}}]}"#,
                "snmp.version",
            ),
            (
                r#"{"hosts":[{"ip":"10.0.0.5","via":"icmp","snmp":{"version":"v3","credential_id":"c","sys_object_id":"not an oid"}}]}"#,
                "snmp.sys_object_id",
            ),
            (
                r#"{"hosts":[{"ip":"10.0.0.5","via":"icmp"},{"ip":"10.0.0.5","via":"tcp"}]}"#,
                "ip",
            ),
            (
                r#"{"hosts":[{"ip":"10.0.0.5","via":"icmp"}],"extra":true}"#,
                "shape",
            ),
            (r#"not json"#, "shape"),
        ] {
            assert_eq!(parse_batch(&payload(json)).unwrap_err(), field, "{json}");
        }
        assert_eq!(parse_batch(b"no prefix").unwrap_err(), "prefix");
        assert_eq!(
            parse_batch(&vec![b'x'; MAX_BATCH_BYTES + 1]).unwrap_err(),
            "payload"
        );
    }

    #[test]
    fn a_batch_has_at_most_200_hosts() {
        let hosts = |count: usize| {
            let list: Vec<String> = (0..count)
                .map(|index| {
                    format!(
                        r#"{{"ip":"10.0.{}.{}","via":"icmp"}}"#,
                        index / 256,
                        index % 256
                    )
                })
                .collect();
            payload(&format!(r#"{{"hosts":[{}]}}"#, list.join(",")))
        };
        assert!(parse_batch(&hosts(MAX_BATCH_HOSTS)).is_ok());
        assert_eq!(
            parse_batch(&hosts(MAX_BATCH_HOSTS + 1)).unwrap_err(),
            "hosts"
        );
    }

    #[test]
    fn the_summary_names_why_a_run_stopped_early() {
        let stopped = parse_summary(&payload(
            r#"{"probed":10,"alive":2,"stopped_reason":"deadline"}"#,
        ))
        .unwrap();
        assert_eq!(stopped.stopped_reason.as_deref(), Some("deadline"));
        assert!(
            parse_summary(&payload(r#"{"probed":10,"alive":2}"#))
                .unwrap()
                .stopped_reason
                .is_none()
        );
        assert_eq!(
            parse_summary(&payload(
                r#"{"probed":1,"alive":0,"stopped_reason":"boredom"}"#
            ))
            .unwrap_err(),
            "stopped_reason"
        );
    }
}
