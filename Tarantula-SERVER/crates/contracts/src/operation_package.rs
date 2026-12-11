//! O pacote de operacao assinado (02-T13, protocolo 1.3): o que o Ed25519 do SERVER assina e os
//! tetos que SERVER e AGENT aplicam. Sem criptografia aqui: so a fonte unica dos bytes e dos limites.
//!
//! A assinatura cobre EXATAMENTE os bytes de `OperationPackage.body` (a mensagem serializada), com
//! um rotulo proprio (dominio separado da assinatura de credenciais, que usa outro rotulo). O AGENT
//! verifica a assinatura antes de decodificar qualquer campo; por isso nenhum campo e confiado sem
//! o selo, e nao ha reserializacao canonica a manter igual nos dois lados.

/// O pacote existe a partir da versao menor 3 do protocolo.
pub const MIN_PROTOCOL_MINOR: u32 = 3;
pub const SIGNATURE_LEN: usize = 64;
pub const AGENT_ID_LEN: usize = 16;
/// Teto do corpo serializado. Medido (CONTRATO-OND-03, "Pacote de operacao"): um ativo com 1 agenda,
/// 1 chave e 1 referencia pesa ~450 bytes com identificadores UUID, entao 5 000 ativos ocupam ~2,2 MiB;
/// todas as secoes cheias ao mesmo tempo (tetos de itens abaixo) ocupam ~3,4 MiB.
///
/// 03-T14: 4 -> 5 MiB. The collection schedules (entries, asset references, the canonical models they
/// name and the zone rules) add ~1.2 MiB when their own ceilings below are full at the same time as
/// every other section.
pub const MAX_BODY_BYTES: usize = 5 * 1024 * 1024;
/// Teto de UMA mensagem do SERVER que o AGENT aceita (`max_decoding_message_size` do cliente tonic,
/// configurado explicitamente: o padrao do tonic nao e uma decisao do produto) e que o SERVER emite
/// (`max_encoding_message_size`). Cada pacote vai no seu proprio quadro, entao o teto vale por
/// organizacao e nao pela soma delas.
pub const MAX_SERVER_MESSAGE_BYTES: usize = 6 * 1024 * 1024;
/// Margem do envelope (assinatura, identificador de chave, quadro) sobre o corpo.
pub const MAX_ENVELOPE_OVERHEAD_BYTES: usize = 64 * 1024;
const _: () = assert!(MAX_BODY_BYTES + MAX_ENVELOPE_OVERHEAD_BYTES <= MAX_SERVER_MESSAGE_BYTES);
/// Validade minima e maxima aceita pelo AGENT, a partir da emissao. A minima e a que o SERVER sabe
/// emitir (as rotinas SQL recusam menos).
pub const MIN_PACKAGE_VALIDITY_SECONDS: i64 = 3_600;
pub const MAX_PACKAGE_VALIDITY_SECONDS: i64 = 400 * 86_400;
/// Tolerancia entre o relogio do SERVER e o tempo comprovado do AGENT para uma emissao "no futuro".
pub const MAX_ISSUE_SKEW_SECONDS: i64 = 300;
/// Tetos de itens por secao (o corpo tambem e limitado em bytes). Coerentes com o teto de bytes:
/// com identificadores UUID, TODAS as secoes cheias ao mesmo tempo cabem em `MAX_BODY_BYTES` (teste
/// `the_item_ceilings_fit_the_byte_ceiling`); com identificadores maiores vale o teto de bytes.
pub const MAX_ASSETS: usize = 5_000;
pub const MAX_STATUS_SCHEDULES: usize = 6_000;
pub const MAX_HOST_KEYS: usize = 10_000;
pub const MAX_CREDENTIAL_REFERENCES: usize = 10_000;
/// 03-T14: collection schedules (latest revision of each, active, paused and recent tombstones), the
/// assets they name (an asset counts once per schedule), the distinct models (and the sum of their
/// canonical bytes) and the distinct time zones.
pub const MAX_COLLECTION_SCHEDULES: usize = 300;
pub const MAX_SCHEDULE_ASSET_REFS: usize = 6_000;
pub const MAX_SCHEDULE_MODELS: usize = 16;
/// 0.9.0: 768 -> 512 KiB. The worst-case body (every section at its cap, UUIDs) passed 5 MiB (5 366 302 B) after
/// `organization_state`, `snmp_engine_id` (32 B x 5 000 assets) and `management_port` joined the package. The sum of the
/// canonical models is the only ceiling not tied to the number of assets (DEC-015): the 14 models of the catalog weigh
/// 90 KB together (largest 9.8 KB; `models/`, 11/12/2026), so 512 KiB (32 KiB per model) keeps 3x headroom.
pub const MAX_SCHEDULE_MODEL_BYTES: usize = 512 * 1024;
pub const MAX_SCHEDULE_ZONES: usize = 16;
/// Chaves revogadas entregues por ativo (as mais recentes): as aprovadas sao uma por algoritmo.
pub const MAX_REVOKED_KEYS_PER_ASSET: usize = 8;
/// Tamanho do identificador de chave (`key_id`): os primeiros bytes do SHA-256 da chave PUBLICA.
pub const KEY_ID_LEN: usize = 16;
/// 05-T0 (protocolo 1.5): escopos de descoberta do AGENT na organizacao (so os `enabled` e as lapides
/// recentes) e credenciais somente-leitura do terminal. **Medido (05-T0, 11/11/2026, teste dos tetos):** com
/// UUIDs e TODAS as secoes antigas cheias ao mesmo tempo o corpo pesa 4,84 MB de 5 MiB (5 242 880, fixo
/// tambem no CHECK de `operation_packages`, migracao 0181: subi-lo exige migracao nova); os enderecos de
/// gestao de 5 000 ativos somam ~85 KB, um escopo cheio (64 permitidos, 256 exclusoes) ~6,8 KB e uma
/// referencia ~92 B.
///
/// 05-T8 (TAG2): as referencias de leitura do terminal sao de ate 2 por ativo, entao o teto de ITENS e o das
/// referencias de coleta (`MAX_CREDENTIAL_REFERENCES`, 5 000 ativos x 2). Um teto menor (1 500) recusava o pacote
/// INTEIRO, coleta incluida, com uma configuracao normal (751 ativos x 2). O que ainda pode faltar e BYTES: com
/// todas as outras secoes cheias a folga e ~400 KB (~4 000 referencias); o SERVER deixa o excedente de LEITURA fora
/// do pacote, visivel e auditado (`terminal_withheld`), nunca descarta o pacote nem a coleta, e o terminal fica
/// indisponivel so para esses ativos (falha fechada).
pub const MAX_DISCOVERY_SCOPES: usize = 16;
pub const MAX_TERMINAL_READ_CREDENTIALS: usize = MAX_CREDENTIAL_REFERENCES;

const SIGNING_LABEL: &[u8] = b"tarantula/operation-package/signature/v1\0";

/// O que a assinatura Ed25519 do SERVER cobre: o rotulo de dominio e o corpo inteiro, com prefixo de
/// comprimento (u32 big-endian).
pub fn signing_input(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SIGNING_LABEL.len() + 4 + body.len());
    out.extend_from_slice(SIGNING_LABEL);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// As secoes da OND-05 (protocolo 1.5): quantidade e forma, aplicadas pelo SERVER ao emitir e pelo AGENT ao
/// abrir (nunca se confia no outro lado). Um escopo repetido ou mal formado, um endereco de gestao que nao
/// e IPv4 literal ou uma secao acima do teto recusa o pacote inteiro: nada e cortado em silencio.
#[cfg(not(feature = "proto-gen"))]
pub fn check_ond05_sections(
    body: &crate::agent_session::OperationPackageBody,
) -> Result<(), &'static str> {
    if body.discovery_scopes.len() > MAX_DISCOVERY_SCOPES {
        return Err("discovery_scopes");
    }
    let mut seen = std::collections::HashSet::with_capacity(body.discovery_scopes.len());
    for scope in &body.discovery_scopes {
        crate::discovery_result::check_scope_entry(scope)?;
        if !seen.insert(scope.scope_id.as_str()) {
            return Err("discovery_scopes");
        }
    }
    if body.terminal_read_credentials.len() > MAX_TERMINAL_READ_CREDENTIALS {
        return Err("terminal_read_credentials");
    }
    if body.assets.iter().any(|asset| {
        !asset.management_address.is_empty()
            && asset
                .management_address
                .parse::<std::net::Ipv4Addr>()
                .is_err()
    }) {
        return Err("management_address");
    }
    Ok(())
}

/// Serializacao e leitura do corpo (fora da geracao do binding, que compila este crate vazio).
#[cfg(not(feature = "proto-gen"))]
pub mod codec {
    use prost::Message;

    use crate::agent_session::OperationPackageBody;

    pub fn encode_body(body: &OperationPackageBody) -> Vec<u8> {
        body.encode_to_vec()
    }

    /// Le o corpo ja autenticado. Erro: bytes que nao sao uma mensagem valida (o chamador trata
    /// como pacote malformado).
    pub fn decode_body(bytes: &[u8]) -> Result<OperationPackageBody, prost::DecodeError> {
        OperationPackageBody::decode(bytes)
    }
}

#[cfg(all(test, not(feature = "proto-gen")))]
mod ceiling_tests {
    use super::*;
    use crate::agent_session::{
        AssetAssignment, CollectionScheduleEntry, CredentialReference, DiscoveryCredentialRef,
        DiscoveryScopeEntry, DiscoveryWindow, HostKeyEntry, OperationPackageBody, ScheduleAssetRef,
        ScheduleModel, ScheduleZoneRules, StatusScheduleAssignment, ZoneTransition,
    };
    use crate::discovery_result::{MAX_ALLOW, MAX_CREDENTIALS, MAX_EXCLUDE, MAX_TCP_PORTS};

    const UUID: &str = "0b0e7a52-6c1f-4d3e-9a47-2f8c5d1b7e90";

    /// What fits with EVERY other section at its cap (measured 11/11/2026): the terminal references beyond it are
    /// bounded by BYTES, and the SERVER leaves the excess out of the package (05-T8, TAG2).
    const TERMINAL_ALWAYS_FITS: usize = 1_500;

    fn full_body(id: &str) -> OperationPackageBody {
        full_body_with(id, TERMINAL_ALWAYS_FITS)
    }

    fn full_body_with(id: &str, terminal: usize) -> OperationPackageBody {
        OperationPackageBody {
            agent_instance_id: vec![7; AGENT_ID_LEN],
            organization_id: id.as_bytes().to_vec(),
            package_revision: 1_000_000,
            binding_revision: 1_000,
            issued_at_unix_seconds: 1_800_000_000,
            valid_until_unix_seconds: 1_803_888_000,
            expiration_policy: 2,
            telnet_organization_enabled: true,
            organization_state: 1,
            assets: (0..MAX_ASSETS)
                .map(|_| AssetAssignment {
                    asset_id: id.to_owned(),
                    site_id: id.to_owned(),
                    telnet_asset_enabled: true,
                    management_address: "255.255.255.255".to_owned(),
                    snmp_engine_id: vec![0xFF; 32],
                })
                .collect(),
            status_schedules: (0..MAX_STATUS_SCHEDULES)
                .map(|_| StatusScheduleAssignment {
                    organization_id: id.as_bytes().to_vec(),
                    schedule_id: id.to_owned(),
                    revision: 1_000_000,
                    asset_id: id.to_owned(),
                    host: "255.255.255.255".to_owned(),
                    port: 65_535,
                    interval_seconds: 86_400,
                    next_due_at_unix_seconds: 1_800_000_000,
                    expires_at_unix_seconds: 1_803_888_000,
                    timeout_millis: 30_000,
                    status: "active".to_owned(),
                })
                .collect(),
            host_keys: (0..MAX_HOST_KEYS)
                .map(|_| HostKeyEntry {
                    asset_id: id.to_owned(),
                    algorithm: "ecdsa-sha2-nistp256".to_owned(),
                    fingerprint: format!("SHA256:{}", "A".repeat(43)),
                    state: "approved".to_owned(),
                    revision: 1_000_000,
                })
                .collect(),
            credentials: (0..MAX_CREDENTIAL_REFERENCES)
                .map(|_| CredentialReference {
                    asset_id: id.to_owned(),
                    credential_id: id.to_owned(),
                    priority: 100,
                    secret_revision: 1_000_000,
                    expires_at_unix_seconds: 1_803_888_000,
                })
                .collect(),
            // 05-T0: the sections of OND-05 at their caps, with the longest identifiers the SERVER issues.
            discovery_scopes: (0..MAX_DISCOVERY_SCOPES)
                .map(|index| DiscoveryScopeEntry {
                    scope_id: format!("{index:02}{}", &id[..id.len().min(36)]),
                    revision: 1_000_000,
                    state: "enabled".to_owned(),
                    allow: vec!["255.255.255.255/32".to_owned(); MAX_ALLOW],
                    exclude: vec!["255.255.255.255/32".to_owned(); MAX_EXCLUDE],
                    tcp_ports: vec![65_535; MAX_TCP_PORTS],
                    protocols: vec!["telnet_banner".to_owned(); 5],
                    credentials: (0..MAX_CREDENTIALS)
                        .map(|_| DiscoveryCredentialRef {
                            credential_id: id.to_owned(),
                            priority: 100,
                            secret_revision: 1_000_000,
                            expires_at_unix_seconds: 1_803_888_000,
                        })
                        .collect(),
                    allow_snmp_v2c: true,
                    window: Some(DiscoveryWindow {
                        days_mask: 0x7f,
                        start_minute_utc: 1_439,
                        end_minute_utc: 1_439,
                    }),
                    max_hosts: 4_096,
                    rate_hosts_per_second: 50,
                    concurrency: 64,
                })
                .collect(),
            terminal_read_credentials: (0..terminal)
                .map(|_| CredentialReference {
                    asset_id: id.to_owned(),
                    credential_id: id.to_owned(),
                    priority: 100,
                    secret_revision: 1_000_000,
                    expires_at_unix_seconds: 1_803_888_000,
                })
                .collect(),
            // 03-T14: the schedules at their caps (an asset reference counts once per schedule: the
            // cap is on the sum), the distinct models with their bytes, and the zones with the
            // largest table of transitions.
            collection_schedules: (0..MAX_COLLECTION_SCHEDULES)
                .map(|index| CollectionScheduleEntry {
                    schedule_id: id.to_owned(),
                    revision: 1_000_000,
                    kind: "config".to_owned(),
                    state: "active".to_owned(),
                    model_sha256: vec![9; 32],
                    flow: "running_config".to_owned(),
                    cadence: "cron".to_owned(),
                    cron_expression: "*/5 0-23 1-31 1-12 0-6 ".repeat(5)[..64].to_owned(),
                    time_zone: "America/Argentina/ComodRivadavia".to_owned(),
                    interval_seconds: 0,
                    anchor_unix_seconds: 0,
                    starts_at_unix_seconds: 1_800_000_000,
                    ends_at_unix_seconds: 1_900_000_000,
                    effective_from_unix_seconds: 1_800_000_000,
                    authorized_until_unix_seconds: 1_810_000_000,
                    assets: (0..MAX_SCHEDULE_ASSET_REFS / MAX_COLLECTION_SCHEDULES)
                        .map(|_| ScheduleAssetRef {
                            asset_id: id.to_owned(),
                            rest_tls_sha256: if index % 2 == 0 {
                                vec![3; 32]
                            } else {
                                Vec::new()
                            },
                            management_port: 65_535,
                        })
                        .collect(),
                })
                .collect(),
            schedule_models: (0..MAX_SCHEDULE_MODELS)
                .map(|_| ScheduleModel {
                    sha256: vec![5; 32],
                    canonical: vec![0x7b; MAX_SCHEDULE_MODEL_BYTES / MAX_SCHEDULE_MODELS],
                })
                .collect(),
            schedule_zones: (0..MAX_SCHEDULE_ZONES)
                .map(|_| ScheduleZoneRules {
                    name: "America/Argentina/ComodRivadavia".to_owned(),
                    valid_from_unix_seconds: 1_800_000_000,
                    valid_to_unix_seconds: 1_900_000_000,
                    initial_offset_seconds: -64_800,
                    transitions: (0..128)
                        .map(|step| ZoneTransition {
                            at_unix_seconds: 1_800_000_000 + step,
                            offset_seconds: -64_800,
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    #[test]
    fn the_item_ceilings_fit_the_byte_ceiling_for_the_identifiers_the_server_issues() {
        // Every section at its cap AT THE SAME TIME, with UUID identifiers (the format of assets,
        // sites, organizations and credential profiles) and worst-case numbers.
        let size = codec::encode_body(&full_body(UUID)).len();
        assert!(size < MAX_BODY_BYTES, "{size} bytes");
        // And with the identifiers at their maximum length the BYTE ceiling is what binds, which is
        // the point of having both.
        let long = "a".repeat(64);
        assert!(codec::encode_body(&full_body(&long)).len() > MAX_BODY_BYTES);
    }

    #[test]
    fn the_terminal_references_beyond_what_always_fits_are_bound_by_bytes_not_by_items() {
        // 05-T8 (TAG2): the item ceiling of the terminal references is the one of the collection references (2 per asset
        // of 5 000). With every OTHER section full, the references over `TERMINAL_ALWAYS_FITS` do not fit in bytes, which
        // is why the SERVER leaves the excess of the terminal out (and never the package or the collection).
        assert_eq!(MAX_TERMINAL_READ_CREDENTIALS, MAX_CREDENTIAL_REFERENCES);
        let at_the_ceiling = full_body_with(UUID, MAX_TERMINAL_READ_CREDENTIALS);
        assert_eq!(check_ond05_sections(&at_the_ceiling), Ok(()));
        assert!(codec::encode_body(&at_the_ceiling).len() > MAX_BODY_BYTES);
        // The control: the amount that always fits does.
        assert!(codec::encode_body(&full_body(UUID)).len() < MAX_BODY_BYTES);
    }

    #[test]
    fn the_sections_of_ond05_are_accepted_at_their_caps_and_refused_above_without_cutting_anything()
    {
        // At the cap of every section (the body of the test above): accepted, and the check does not cut.
        let at_the_cap = full_body(UUID);
        assert_eq!(check_ond05_sections(&at_the_cap), Ok(()));
        assert_eq!(at_the_cap.discovery_scopes.len(), MAX_DISCOVERY_SCOPES);
        let at_the_terminal_cap = full_body_with(UUID, MAX_TERMINAL_READ_CREDENTIALS);
        assert_eq!(check_ond05_sections(&at_the_terminal_cap), Ok(()));

        let mut too_many_scopes = full_body(UUID);
        let extra = DiscoveryScopeEntry {
            scope_id: "extra".to_owned(),
            state: "enabled".to_owned(),
            ..Default::default()
        };
        too_many_scopes.discovery_scopes.push(extra.clone());
        assert_eq!(
            check_ond05_sections(&too_many_scopes),
            Err("discovery_scopes")
        );

        let mut too_many_credentials = full_body_with(UUID, MAX_TERMINAL_READ_CREDENTIALS);
        too_many_credentials
            .terminal_read_credentials
            .push(CredentialReference::default());
        assert_eq!(
            check_ond05_sections(&too_many_credentials),
            Err("terminal_read_credentials")
        );

        // One scope over its own list ceilings, a repeated scope id and a management address that is not an
        // IPv4 literal each refuse the whole package.
        let mut over_allow = full_body(UUID);
        over_allow.discovery_scopes[0]
            .allow
            .push("10.0.0.0/8".to_owned());
        assert_eq!(check_ond05_sections(&over_allow), Err("allow"));
        let mut repeated = full_body(UUID);
        repeated.discovery_scopes[1].scope_id = repeated.discovery_scopes[0].scope_id.clone();
        assert_eq!(check_ond05_sections(&repeated), Err("discovery_scopes"));
        let mut hostname = full_body(UUID);
        hostname.assets[0].management_address = "router.example".to_owned();
        assert_eq!(check_ond05_sections(&hostname), Err("management_address"));
        // The empty address is "none", and a tombstone carries no lists.
        let mut none = full_body(UUID);
        none.assets[0].management_address.clear();
        assert_eq!(check_ond05_sections(&none), Ok(()));
        let mut tombstone = full_body(UUID);
        tombstone.discovery_scopes[0].state = "removed".to_owned();
        assert_eq!(check_ond05_sections(&tombstone), Err("tombstone"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_signature_covers_the_label_and_every_body_byte() {
        let input = signing_input(b"abc");
        assert!(input.starts_with(b"tarantula/operation-package/signature/v1\0"));
        assert!(input.ends_with(b"abc"));
        assert_ne!(signing_input(b"abc"), signing_input(b"abd"));
        // A body cannot be read as the prefix of a longer one.
        assert_ne!(
            signing_input(b"ab"),
            signing_input(b"abc")[..input.len() - 1].to_vec()
        );
    }
}
